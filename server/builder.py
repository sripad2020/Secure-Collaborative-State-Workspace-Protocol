"""
server/builder.py  —  Async Client Executable Builder
=======================================================
Upgrade: PyInstaller now runs via asyncio.create_subprocess_exec
so the server event loop is NOT blocked during the build.
The caller awaits the coroutine from a background task.
"""

import asyncio
import json
import os
import sys
import uuid


async def generate_client_exe_async(
    client_name: str,
    folder_name: str,
    server_url: str,
    client_port: int,
    bootstrap_token: str,
) -> str:
    """
    Asynchronously build a custom SCSWP Client executable.

    Steps:
      1. Write config.json with the provided parameters.
      2. Invoke PyInstaller as an async subprocess.
      3. Return the path to the .exe on success, or "" on failure.
    """
    build_dir = os.path.join(os.path.dirname(__file__), "builds", client_name)
    os.makedirs(build_dir, exist_ok=True)

    # 1. Write the bundled configuration
    config_data = {
        "client_name":      client_name,
        "workspace_folder": folder_name,
        "server_url":       server_url,
        "staging_port":     client_port,
        "bootstrap_token":  bootstrap_token,
        "client_id":        str(uuid.uuid4()),
    }
    config_path = os.path.join(build_dir, "config.json")
    with open(config_path, "w") as f:
        json.dump(config_data, f, indent=4)

    # 2. Paths
    root_dir       = os.path.dirname(os.path.dirname(__file__))
    client_src_dir = os.path.join(root_dir, "client")
    dist_dir       = os.path.join(build_dir, "dist")
    work_dir       = os.path.join(build_dir, "build")

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--add-data", f"{config_path};.",          # Windows uses ;
        "--add-data", f"{os.path.join(client_src_dir,'static')};static",
        "--paths", root_dir,
        "--distpath", dist_dir,
        "--workpath", work_dir,
        "--name", f"{client_name}_SCSWP",
        os.path.join(client_src_dir, "client_main.py"),
    ]

    print(f"[Builder] Starting PyInstaller for '{client_name}'…")

    # 3. Run as async subprocess — doesn't block the event loop
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()

    if proc.returncode != 0:
        print(f"[Builder] ❌ PyInstaller failed:\n{stderr.decode()[-2000:]}")
        return ""

    exe_path = os.path.join(dist_dir, f"{client_name}_SCSWP.exe")
    print(f"[Builder] ✅ Built → {exe_path}")
    return exe_path


# ── Sync wrapper for callers that are not async ───────────────────────────────
def generate_client_exe(
    client_name: str,
    folder_name: str,
    server_url: str,
    client_port: int,
    bootstrap_token: str,
) -> str:
    """Blocking convenience wrapper (used only outside the FastAPI event loop)."""
    return asyncio.run(generate_client_exe_async(
        client_name, folder_name, server_url, client_port, bootstrap_token,
    ))
