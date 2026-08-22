"""
server/acl.py  —  Per-Client Capability / Access Control List
==============================================================
Spec requirement (SCSWP.txt §9):
  "Authorization may include READ, WRITE, APPEND, CREATE, DELETE, RENAME,
   LOCK, and ADMIN capabilities. Two clients can possess completely different
   permissions within the same workspace."

Usage:
    acl = ACL.from_db(db, client_id, workspace_folder)
    acl.require(Capability.WRITE)   # raises PermissionError if not granted
"""

from __future__ import annotations
from enum import Flag, auto
from typing import Optional
import datetime


class Capability(Flag):
    """Bitfield of per-client workspace capabilities."""
    NONE   = 0
    READ   = auto()   # Download files
    WRITE  = auto()   # Upload / overwrite files
    APPEND = auto()   # Append-only (log files etc.)
    CREATE = auto()   # Create new files
    DELETE = auto()   # Delete files
    RENAME = auto()   # Rename files
    LOCK   = auto()   # Acquire / release file locks
    ADMIN  = auto()   # Full control (implies all above)

    # Convenience presets
    @classmethod
    def read_only(cls) -> "Capability":
        return cls.READ

    @classmethod
    def read_write(cls) -> "Capability":
        return cls.READ | cls.WRITE | cls.CREATE | cls.LOCK

    @classmethod
    def full(cls) -> "Capability":
        return (cls.READ | cls.WRITE | cls.APPEND | cls.CREATE
                | cls.DELETE | cls.RENAME | cls.LOCK | cls.ADMIN)


# Map op-type string → required capability
OP_CAPABILITY: dict[str, Capability] = {
    "LIST":   Capability.READ,
    "READ":   Capability.READ,
    "WRITE":  Capability.WRITE,
    "APPEND": Capability.APPEND,
    "CREATE": Capability.CREATE,
    "DELETE": Capability.DELETE,
    "RENAME": Capability.RENAME,
    "LOCK":   Capability.LOCK,
    "UNLOCK": Capability.LOCK,
}


class ACL:
    """In-memory ACL for a single client's workspace session."""

    def __init__(self, client_id: str, workspace_folder: str, caps: Capability):
        self.client_id       = client_id
        self.workspace_folder = workspace_folder
        self.capabilities    = caps

    def can(self, cap: Capability) -> bool:
        if Capability.ADMIN in self.capabilities:
            return True
        return cap in self.capabilities

    def require(self, cap: Capability):
        if not self.can(cap):
            raise PermissionError(
                f"Client {self.client_id!r} lacks {cap.name} "
                f"on workspace {self.workspace_folder!r}"
            )

    def require_op(self, op_type: str):
        cap = OP_CAPABILITY.get(op_type.upper())
        if cap:
            self.require(cap)

    @classmethod
    def from_db(cls, db, client_id: str, workspace_folder: str) -> "ACL":
        """Load capabilities from the ClientCapability DB table."""
        from server.database import ClientCapability
        row = (
            db.query(ClientCapability)
              .filter_by(client_id=client_id, workspace_folder=workspace_folder)
              .first()
        )
        if row is None:
            # Default: read + write (backward compat)
            caps = Capability.read_write()
        else:
            caps = Capability(row.capability_bits)
        return cls(client_id, workspace_folder, caps)

    @classmethod
    def default_admin(cls, client_id: str, workspace_folder: str) -> "ACL":
        return cls(client_id, workspace_folder, Capability.full())
