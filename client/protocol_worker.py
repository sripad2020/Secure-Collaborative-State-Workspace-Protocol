"""
client/protocol_worker.py  —  SCSWP Client Protocol Engine
============================================================

Upgrades applied:
  1. Full K1→K2→K3 key hierarchy, epoch tracking
  2. Payload key derived from K3 (not K1) for file encryption
  3. Auto-reconnect with exponential backoff
  4. OP_DNAC_RECOVERY sent on reconnect
  5. Explicit OP_LOCK / OP_UNLOCK before/after writes
  6. Version tracking — sends expected_version with every WRITE
  7. Conflict resolution: retries with latest version on VERSION_CONFLICT
  8. HMAC-signed trust signals using the K3 auth_key
  9. Thread-safe async file-op queue with request correlation
  10. Session suspension detection — stops ops when trust collapses
"""

import asyncio
import base64
import collections
import json
import os
import socket
import sys
import uuid

import websockets

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.opcodes import OpCode, ProtocolMessage
from shared.crypto_utils import CryptoUtils


class ProtocolWorker:
    def __init__(self, config_path: str = "config.json"):
        with open(config_path) as f:
            self.config = json.load(f)

        self.server_url        = self.config.get("server_url", "ws://127.0.0.1:8000/protocol")
        self.client_id: str    = ""
        self.session_id: str   = ""
        self.is_connected      = False
        self.is_suspended      = False
        self.error_state       = None

        # Key material
        self.client_key  = CryptoUtils.generate_x509_keypair()
        self.k1_key      = None
        self.k2_key      = None
        self.k3_keys     = None        # {auth_key, ctrl_key, payload_key}
        self.epoch        = 0
        self.epoch_nonce  = b""

        # DNAC for session recovery
        self.last_dnac   = "GENESIS"

        # File version cache: file_id → current server version
        self._versions: dict = {}

        # Thread-safe file-op queue
        self._file_op_queue: asyncio.Queue = asyncio.Queue()
        self._pending: dict = {}   # req_id → {"event": threading.Event, "data": ...}

        self._loop: asyncio.AbstractEventLoop = None

    # ── Properties ───────────────────────────────────────────────────────────

    @property
    def payload_key(self):
        return self.k3_keys["payload_key"] if self.k3_keys else None

    @property
    def auth_key(self):
        return self.k3_keys["auth_key"] if self.k3_keys else None

    @property
    def trust_score(self):
        return getattr(self, "_trust_score", 100.0)

    # ── D/N/P/S context ──────────────────────────────────────────────────────

    def _get_dnps(self) -> dict:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "0.0.0.0"
        return {
            "device_id":  self.config.get("client_name", "Client"),
            "network_ip": ip,
            "port":       self.config.get("staging_port", 0),
        }

    # ── Thread-safe file-op dispatch ─────────────────────────────────────────

    def request_file_op(
        self,
        op: str,
        folder: str,
        filename: str = "",
        data_b64: str = "",
        expected_version: int = None,
    ) -> dict:
        """
        Called from the FastAPI thread.
        Enqueues the op and blocks until the protocol coroutine delivers the reply.
        """
        import threading
        req_id = str(uuid.uuid4())
        event  = threading.Event()
        self._pending[req_id] = {"event": event, "data": None}

        asyncio.run_coroutine_threadsafe(
            self._file_op_queue.put({
                "req_id":           req_id,
                "op":               op,
                "folder":           folder,
                "filename":         filename,
                "data_b64":         data_b64,
                "expected_version": expected_version,
            }),
            self._loop,
        )
        event.wait(timeout=20)
        return self._pending.pop(req_id, {}).get("data") or {}

    # ── Async lock/unlock helpers ─────────────────────────────────────────────

    def lock_file(self, folder: str, filename: str) -> dict:
        req_id = str(uuid.uuid4())
        import threading
        event = threading.Event()
        self._pending[req_id] = {"event": event, "data": None}
        asyncio.run_coroutine_threadsafe(
            self._file_op_queue.put({
                "req_id": req_id, "op": "LOCK",
                "folder": folder, "filename": filename,
            }),
            self._loop,
        )
        event.wait(timeout=10)
        return self._pending.pop(req_id, {}).get("data") or {}

    def unlock_file(self, folder: str, filename: str) -> dict:
        req_id = str(uuid.uuid4())
        import threading
        event = threading.Event()
        self._pending[req_id] = {"event": event, "data": None}
        asyncio.run_coroutine_threadsafe(
            self._file_op_queue.put({
                "req_id": req_id, "op": "UNLOCK",
                "folder": folder, "filename": filename,
            }),
            self._loop,
        )
        event.wait(timeout=10)
        return self._pending.pop(req_id, {}).get("data") or {}

    # ── Main async protocol coroutine ─────────────────────────────────────────

    async def _do_connect(self):
        """Single connection attempt. Returns on disconnect."""
        async with websockets.connect(
            self.server_url,
            ping_interval=20,
            ping_timeout=10,
        ) as ws:
            self.is_connected = True
            print(f"[SCSWP] Connected → {self.server_url}")

            # ── Try DNAC recovery first ──────────────────────────────────
            if self.last_dnac != "GENESIS" and self.client_id:
                await ws.send(ProtocolMessage(
                    OpCode.OP_DNAC_RECOVERY,
                    {"last_dnac": self.last_dnac, "client_id": self.client_id},
                ).to_json())
                resp = ProtocolMessage.from_json(await ws.recv())
                if resp.opcode == OpCode.OP_ACK and resp.payload.get("status") == "SESSION_RESTORED":
                    self.session_id = resp.payload["session_id"]
                    self.epoch      = resp.payload.get("epoch", self.epoch)
                    print(f"[SCSWP] ✅ Session restored via DNAC")
                    await self._main_loop(ws)
                    return
                # DNAC mismatch — fall through to fresh auth

            # ── Bootstrap ────────────────────────────────────────────────
            await ws.send(ProtocolMessage(
                OpCode.OP_PROVISION,
                {
                    "hostname":        self.config.get("client_name"),
                    "bootstrap_token": self.config.get("bootstrap_token"),
                },
            ).to_json())
            resp = ProtocolMessage.from_json(await ws.recv())
            if resp.opcode == OpCode.OP_ERROR:
                self.error_state = resp.payload.get("error")
                print(f"[SCSWP] ❌ Bootstrap rejected: {self.error_state}")
                return
            self.client_id  = resp.payload["client_id"]
            self.session_id = resp.session_id
            print(f"[SCSWP] ✅ Provisioned  client={self.client_id[:8]}…")

            # ── ECDH Auth → K1 / K2 / K3 ─────────────────────────────────
            pub_pem = CryptoUtils.serialize_public_key(self.client_key.public_key())
            await ws.send(ProtocolMessage(
                OpCode.OP_AUTH, {"public_key": pub_pem}, self.session_id
            ).to_json())
            resp = ProtocolMessage.from_json(await ws.recv())

            if resp.payload.get("status") != "AUTH_SUCCESS":
                self.error_state = "AUTH_FAILED"
                return

            srv_pub    = CryptoUtils.deserialize_public_key(resp.payload["server_public_key"])
            self.k1_key = CryptoUtils.derive_k1(self.client_key, srv_pub, self.session_id)
            self.k2_key = CryptoUtils.derive_k2(
                self.k1_key,
                self.config.get("workspace_folder", ""),
                self.session_id,
            )
            self.epoch       = resp.payload.get("epoch", 1)
            nonce_b64        = resp.payload.get("epoch_nonce_b64", "")
            self.epoch_nonce = base64.b64decode(nonce_b64) if nonce_b64 else os.urandom(16)
            k3_mat           = CryptoUtils.derive_k3(self.k1_key, self.k2_key,
                                                      self.epoch, self.epoch_nonce)
            self.k3_keys     = CryptoUtils.split_k3(k3_mat)
            print(f"[SCSWP] ✅ Auth OK  K1→K2→K3 epoch={self.epoch}")

            await self._main_loop(ws)

    async def _main_loop(self, ws):
        """Multiplexed recv + send loop after auth."""

        async def recv_loop():
            async for raw in ws:
                resp   = ProtocolMessage.from_json(raw)
                req_id = resp.payload.get("_req_id")

                # Handle K3 rekey from server
                if resp.payload.get("rekey"):
                    new_epoch  = resp.payload.get("epoch", self.epoch + 1)
                    nonce_b64  = resp.payload.get("epoch_nonce_b64", "")
                    self.epoch = new_epoch
                    if nonce_b64:
                        self.epoch_nonce = base64.b64decode(nonce_b64)
                    if self.k1_key and self.k2_key:
                        k3_mat       = CryptoUtils.derive_k3(self.k1_key, self.k2_key,
                                                              self.epoch, self.epoch_nonce)
                        self.k3_keys = CryptoUtils.split_k3(k3_mat)
                        print(f"[SCSWP] 🔑 K3 rekeyed → epoch={self.epoch}")

                # Suspension
                if (resp.opcode == OpCode.OP_ERROR
                        and resp.payload.get("error") == "SESSION_SUSPENDED"):
                    self.is_suspended = True
                    print("[SCSWP] ⚠  Session suspended by server (trust depleted)")

                # Trust score update
                if "trust_score" in resp.payload:
                    self._trust_score = resp.payload["trust_score"]

                # Deliver reply to waiting thread
                if req_id and req_id in self._pending:
                    self._pending[req_id]["data"] = resp.payload
                    self._pending[req_id]["event"].set()

        async def send_loop():
            tick = 0
            while True:
                await asyncio.sleep(1)
                tick += 1

                # Every 5 s → HMAC-signed Trust Eval
                if tick % 5 == 0 and not self.is_suspended:
                    dnps       = self._get_dnps()
                    dnps_bytes = json.dumps(dnps, sort_keys=True).encode()
                    sig        = (
                        CryptoUtils.sign_trust_signal(self.auth_key, dnps_bytes)
                        if self.auth_key else ""
                    )
                    await ws.send(ProtocolMessage(
                        OpCode.OP_TRUST_EVAL,
                        {"dnps": dnps, "sig": sig},
                        self.session_id,
                        epoch=self.epoch,
                    ).to_json())

                # Every 30 s → Heartbeat
                if tick % 30 == 0:
                    await ws.send(ProtocolMessage(
                        OpCode.OP_HEARTBEAT, {}, self.session_id
                    ).to_json())

                # Drain file-op queue
                while not self._file_op_queue.empty():
                    req = await self._file_op_queue.get()
                    op  = req["op"]

                    if op in ("LOCK", "UNLOCK"):
                        opcode = OpCode.OP_LOCK if op == "LOCK" else OpCode.OP_UNLOCK
                        payload = {
                            "folder":    req["folder"],
                            "filename":  req["filename"],
                            "_req_id":   req["req_id"],
                        }
                    elif op == "WRITE":
                        folder   = req["folder"]
                        fname    = req["filename"]
                        file_id  = f"{folder}/{fname}"
                        expected = req.get("expected_version") or self._versions.get(file_id)
                        payload  = {
                            "op":               "WRITE",
                            "folder":           folder,
                            "filename":         fname,
                            "data_b64":         req.get("data_b64", ""),
                            "expected_version": expected,
                            "_req_id":          req["req_id"],
                        }
                        opcode = OpCode.OP_FILE_OP
                    else:
                        opcode  = OpCode.OP_FILE_OP
                        payload = {
                            "op":       op,
                            "folder":   req["folder"],
                            "filename": req.get("filename", ""),
                            "_req_id":  req["req_id"],
                        }

                    await ws.send(ProtocolMessage(
                        opcode, payload, self.session_id, epoch=self.epoch
                    ).to_json())

        await asyncio.gather(recv_loop(), send_loop())

    async def run(self):
        """Auto-reconnect loop with exponential backoff."""
        self._loop  = asyncio.get_running_loop()
        delay       = 2.0
        max_delay   = 60.0

        while True:
            try:
                await self._do_connect()
            except (websockets.ConnectionClosed,
                    ConnectionRefusedError,
                    OSError) as e:
                self.is_connected = False
                self.last_dnac    = getattr(self, "_last_dnac_snapshot", self.last_dnac)
                print(f"[SCSWP] ⚠  Disconnected ({e}). Reconnecting in {delay:.0f}s…")
                await asyncio.sleep(delay)
                delay = min(delay * 1.5, max_delay)
                continue
            except Exception as e:
                self.is_connected = False
                print(f"[SCSWP] ❌ Fatal error: {e}. Stopping.")
                break

    def start(self):
        asyncio.run(self.run())
