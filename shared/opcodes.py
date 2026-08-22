"""
shared/opcodes.py  —  SCSWP Protocol OPcode Definitions
"""
import json
from enum import IntEnum
from typing import Any, Dict, Optional


class OpCode(IntEnum):
    # ── Core lifecycle ────────────────────────────────────────────────────────
    OP_PROVISION     = 0x01   # Bootstrap / Key-Dissolving activation
    OP_BOOTSTRAP     = 0x02   # (alias — used in spec text)
    OP_AUTH          = 0x03   # Mutual ECDH identity authentication → K1
    OP_TRUST_EVAL    = 0x04   # Continuous D/N/P/S context signal
    OP_WORKSPACE_AUTH = 0x05  # Workspace authorization → K2/K3

    # ── Operations ────────────────────────────────────────────────────────────
    OP_FILE_OP       = 0x06   # File concurrency: LIST / READ / WRITE
    OP_LOCK          = 0x0B   # Acquire a file lock
    OP_UNLOCK        = 0x0C   # Release a file lock

    # ── Session management ────────────────────────────────────────────────────
    OP_DNAC_RECOVERY = 0x07   # Session continuity / DNAC recovery
    OP_REKEY         = 0x0D   # Trigger new K3 epoch

    # ── Transport ─────────────────────────────────────────────────────────────
    OP_HEARTBEAT     = 0x08   # Keep-alive
    OP_ERROR         = 0x09   # Error response
    OP_ACK           = 0x0A   # Generic acknowledgement


class ProtocolMessage:
    """
    SCSWP wire message — JSON envelope over a WebSocket connection.

    Wire format:
        {
            "opcode":     <int>,
            "session_id": <str | null>,
            "epoch":      <int>,          ← key epoch for K3 rotation
            "payload":    { … }
        }
    """

    def __init__(
        self,
        opcode: OpCode,
        payload: Dict[str, Any],
        session_id: Optional[str] = None,
        epoch: int = 0,
    ):
        self.opcode     = opcode
        self.payload    = payload
        self.session_id = session_id
        self.epoch      = epoch

    def to_json(self) -> str:
        return json.dumps({
            "opcode":     int(self.opcode),
            "session_id": self.session_id,
            "epoch":      self.epoch,
            "payload":    self.payload,
        })

    @classmethod
    def from_json(cls, data: str) -> "ProtocolMessage":
        p = json.loads(data)
        return cls(
            opcode=OpCode(p["opcode"]),
            payload=p.get("payload", {}),
            session_id=p.get("session_id"),
            epoch=p.get("epoch", 0),
        )

    def __repr__(self) -> str:
        return (
            f"ProtocolMessage(op={self.opcode.name}, epoch={self.epoch}, "
            f"session={self.session_id!r:.16}, keys={list(self.payload.keys())})"
        )
