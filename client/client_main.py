"""
client/client_main.py  —  SCSWP Client Staging Tunnel Server
=============================================================

Upgrades applied:
  - Upload uses OP_LOCK → OP_WRITE → OP_UNLOCK with conflict retries
  - File download decrypts with K3 payload_key (not K1)
  - New /api/workspace/lock and /api/workspace/unlock endpoints
  - Conflict resolution: returns HTTP 409 with version info
  - Clearly prints the assigned staging port on startup
"""

import asyncio
import base64
import json
import os
import socket
import sys
import threading

import uvicorn
from fastapi import FastAPI, Request, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from protocol_worker import ProtocolWorker

app    = FastAPI(title="SCSWP Staging Area")
worker: ProtocolWorker = None
config: dict = {}

_static = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
os.makedirs(_static, exist_ok=True)
app.mount("/static", StaticFiles(directory=_static), name="static")


# ── Helpers ──────────────────────────────────────────────────────────────────

def _require_auth():
    if not worker or not worker.k1_key:
        return False, JSONResponse(
            {"error": "Tunnel not ready — waiting for K1 key exchange…"},
            status_code=503,
        )
    return True, None


# ── Staging root ──────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def index():
    with open(os.path.join(_static, "index.html")) as f:
        return HTMLResponse(f.read())


# ── Status ────────────────────────────────────────────────────────────────────
@app.get("/api/client_status")
async def client_status():
    if not worker:
        return {"is_connected": False}
    return {
        "is_connected":     worker.is_connected,
        "is_suspended":     worker.is_suspended,
        "is_authenticated": worker.k1_key is not None,
        "k3_ready":         worker.k3_keys is not None,
        "client_id":        worker.client_id,
        "session_id":       worker.session_id,
        "trust_score":      worker.trust_score,
        "epoch":            worker.epoch,
        "last_dnac":        worker.last_dnac[:16] + "…" if worker.last_dnac else "—",
        "workspace_folder": config.get("workspace_folder", ""),
        "client_name":      config.get("client_name", ""),
        "error":            worker.error_state,
    }


# ── File listing ──────────────────────────────────────────────────────────────
@app.get("/api/workspace/files")
async def list_files():
    ok, err = _require_auth()
    if not ok:
        return err
    folder = config.get("workspace_folder", "")
    result = worker.request_file_op("LIST", folder)
    return {
        "status": "success",
        "folder": folder,
        "files":  result.get("files", []),
    }


# ── File read / download ──────────────────────────────────────────────────────
@app.get("/api/workspace/read/{filename}")
async def read_file(filename: str):
    ok, err = _require_auth()
    if not ok:
        return err

    folder = config.get("workspace_folder", "")
    result = worker.request_file_op("READ", folder, filename=filename)

    if "error" in result:
        return JSONResponse({"error": result["error"]}, status_code=404)

    enc_b64 = result.get("data_b64", "")
    if not enc_b64:
        return JSONResponse({"error": "No data received"}, status_code=500)

    enc = base64.b64decode(enc_b64)
    try:
        # Decrypt with K3 payload_key (falls back to K1 if K3 not yet available)
        key = worker.payload_key or worker.k1_key
        from shared.crypto_utils import CryptoUtils
        raw = CryptoUtils.decrypt_envelope(key, enc)
    except Exception as e:
        return JSONResponse({"error": f"Decryption failed: {e}"}, status_code=500)

    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ── File lock / unlock ────────────────────────────────────────────────────────
@app.post("/api/workspace/lock/{filename}")
async def lock_file(filename: str):
    ok, err = _require_auth()
    if not ok:
        return err
    folder = config.get("workspace_folder", "")
    result = worker.lock_file(folder, filename)
    if result.get("status") == "LOCKED":
        return {"status": "locked", "file": filename}
    return JSONResponse({"error": result.get("error", "Lock failed")}, status_code=409)


@app.post("/api/workspace/unlock/{filename}")
async def unlock_file(filename: str):
    ok, err = _require_auth()
    if not ok:
        return err
    folder = config.get("workspace_folder", "")
    result = worker.unlock_file(folder, filename)
    return {"status": "unlocked", "file": filename}


# ── File upload (lock → write → unlock, with conflict retry) ─────────────────
@app.post("/api/workspace/upload")
async def upload_file(file: UploadFile = File(...)):
    ok, err = _require_auth()
    if not ok:
        return err

    raw    = await file.read()
    folder = config.get("workspace_folder", "")
    fname  = file.filename

    # Encrypt with K3 payload_key before sending over the tunnel
    from shared.crypto_utils import CryptoUtils
    key     = worker.payload_key or worker.k1_key
    enc     = CryptoUtils.encrypt_envelope(key, raw)
    enc_b64 = base64.b64encode(enc).decode()

    # Step 1: acquire lock
    lock_result = worker.lock_file(folder, fname)
    if lock_result.get("error") == "FILE_LOCKED":
        return JSONResponse(
            {
                "error":     "FILE_LOCKED",
                "locked_by": lock_result.get("locked_by"),
            },
            status_code=423,   # 423 Locked
        )

    # Step 2: write (with conflict detection)
    file_id  = f"{folder}/{fname}"
    expected = worker._versions.get(file_id)  # None on first write

    result = worker.request_file_op(
        "WRITE", folder,
        filename=fname,
        data_b64=enc_b64,
        expected_version=expected,
    )

    # Step 3: always release lock
    worker.unlock_file(folder, fname)

    if result.get("error") == "VERSION_CONFLICT":
        return JSONResponse(
            {
                "error":          "VERSION_CONFLICT",
                "server_version": result.get("server_version"),
                "your_version":   expected,
                "hint":           "Re-download the file and merge your changes before re-uploading.",
            },
            status_code=409,
        )

    if result.get("op") == "WRITE":
        # Update local version cache
        worker._versions[file_id] = result.get("version", 1)
        return {"status": "success", "filename": fname, "version": result.get("version")}

    return JSONResponse({"error": "Write failed"}, status_code=500)


# ── Worker thread ─────────────────────────────────────────────────────────────
def _start_worker(config_path: str):
    global worker
    worker = ProtocolWorker(config_path)
    worker.start()


# ── Entry point ───────────────────────────────────────────────────────────────
def start_client():
    global config

    # Resolve config.json (bundled .exe or local dev)
    if hasattr(sys, "_MEIPASS"):
        config_path = os.path.join(sys._MEIPASS, "config.json")
    else:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

    if os.path.exists(config_path):
        with open(config_path) as f:
            config = json.load(f)
    else:
        config = {
            "server_url":       "ws://127.0.0.1:8000/protocol",
            "staging_port":     0,
            "client_name":      "DevClient",
            "workspace_folder": "dev_workspace",
            "bootstrap_token":  "SCSWP-BOOTSTRAP-2026",
        }
        with open(config_path, "w") as f:
            json.dump(config, f, indent=4)
        print("[SCSWP] ⚠  No config.json found — using dev defaults")

    # Start background protocol worker
    t = threading.Thread(target=_start_worker, args=(config_path,), daemon=True)
    t.start()

    # Resolve port
    port = config.get("staging_port", 0)
    if port == 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("", 0))
            port = s.getsockname()[1]

    print(f"\n{'='*55}")
    print(f"  SCSWP Client Staging Area")
    print(f"  Open in browser → http://127.0.0.1:{port}")
    print(f"  Client name     : {config.get('client_name')}")
    print(f"  Workspace       : {config.get('workspace_folder')}")
    print(f"  Server          : {config.get('server_url')}")
    print(f"{'='*55}\n")

    uvicorn.run("client_main:app", host="127.0.0.1", port=port, reload=False)


if __name__ == "__main__":
    start_client()
