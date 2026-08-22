"""
server/database.py  —  SQLAlchemy Models (Full Production Schema)
=================================================================
New tables:
  - AdminAccount      : bcrypt-hashed multi-admin credentials
  - ClientCapability  : per-client ACL capability bits
  - FileVersion       : version history blobs for rollback
  - OperationIdempotency: dedup table keyed on operation_id
"""

import datetime
import os
from sqlalchemy import (
    create_engine, Column, Integer, String,
    Float, DateTime, Text, Boolean, LargeBinary,
)
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


# ── Admin accounts (multi-admin with bcrypt) ──────────────────────────────────
class AdminAccount(Base):
    __tablename__ = "admin_accounts"
    id            = Column(Integer, primary_key=True)
    username      = Column(String, unique=True, index=True)
    password_hash = Column(String)              # bcrypt hash
    is_superadmin = Column(Boolean, default=False)
    created_at    = Column(DateTime, default=datetime.datetime.utcnow)
    last_login    = Column(DateTime, nullable=True)


# ── Client identities ─────────────────────────────────────────────────────────
class ClientIdentity(Base):
    __tablename__    = "client_identities"
    id               = Column(Integer, primary_key=True)
    client_id        = Column(String, unique=True, index=True)
    common_name      = Column(String)
    workspace_folder = Column(String, default="")
    bootstrap_token  = Column(String, default="")
    token_expires_at = Column(DateTime, nullable=True)   # NEW: token expiry
    is_active        = Column(Boolean, default=False)
    cert_pem         = Column(Text, nullable=True)        # NEW: issued X.509 cert
    created_at       = Column(DateTime, default=datetime.datetime.utcnow)


# ── Per-client ACL ─────────────────────────────────────────────────────────────
class ClientCapability(Base):
    __tablename__     = "client_capabilities"
    id                = Column(Integer, primary_key=True)
    client_id         = Column(String, index=True)
    workspace_folder  = Column(String)
    capability_bits   = Column(Integer, default=0)   # Capability Flag bitmask
    granted_at        = Column(DateTime, default=datetime.datetime.utcnow)
    granted_by        = Column(String, default="admin")


# ── Audit records (hash-chained) ──────────────────────────────────────────────
class AuditRecord(Base):
    __tablename__  = "audit_records"
    id             = Column(Integer, primary_key=True)
    operation_id   = Column(String, index=True)
    client_id      = Column(String, index=True)
    session_id     = Column(String)
    file_id        = Column(String, nullable=True)
    operation_type = Column(String)
    timestamp      = Column(DateTime, default=datetime.datetime.utcnow)
    result         = Column(String)
    trust_score    = Column(Float, default=100.0)
    key_epoch      = Column(Integer, default=0)          # NEW: epoch at time of op
    prev_version   = Column(Integer, nullable=True)      # NEW: file version before
    new_version    = Column(Integer, nullable=True)      # NEW: file version after
    prev_hash      = Column(String, default="GENESIS")
    record_hash    = Column(String, default="")
    dnac           = Column(String, default="")


# ── Workspace file state ──────────────────────────────────────────────────────
class WorkspaceState(Base):
    __tablename__ = "workspace_state"
    id            = Column(Integer, primary_key=True)
    file_id       = Column(String, unique=True, index=True)
    file_name     = Column(String)
    version       = Column(Integer, default=1)
    lock_state    = Column(String, default="UNLOCKED")
    locked_by     = Column(String, nullable=True)
    updated_at    = Column(DateTime, default=datetime.datetime.utcnow)


# ── File version history (blobs) ──────────────────────────────────────────────
class FileVersion(Base):
    """Stores encrypted blobs of each file version for rollback."""
    __tablename__ = "file_versions"
    id            = Column(Integer, primary_key=True)
    file_id       = Column(String, index=True)
    version       = Column(Integer)
    data          = Column(LargeBinary)          # Raw bytes (encrypted at rest)
    written_by    = Column(String)               # client_id
    written_at    = Column(DateTime, default=datetime.datetime.utcnow)
    size_bytes    = Column(Integer, default=0)


# ── Idempotency table ─────────────────────────────────────────────────────────
class OperationIdempotency(Base):
    """Stores operation_ids to prevent duplicate execution on retry."""
    __tablename__  = "op_idempotency"
    id             = Column(Integer, primary_key=True)
    operation_id   = Column(String, unique=True, index=True)
    session_id     = Column(String)
    result_summary = Column(String)
    created_at     = Column(DateTime, default=datetime.datetime.utcnow)


# ── DNAC persistence ──────────────────────────────────────────────────────────
class DNACRecord(Base):
    __tablename__  = "dnac_records"
    id             = Column(Integer, primary_key=True)
    session_id     = Column(String, index=True)
    client_id      = Column(String, index=True)
    dnac_hash      = Column(String)
    prev_dnac      = Column(String, default="GENESIS")
    operation_id   = Column(String)
    created_at     = Column(DateTime, default=datetime.datetime.utcnow)


# ── Database manager ──────────────────────────────────────────────────────────
class DatabaseManager:
    def __init__(self, db_path: str = "sqlite:///server_state.db"):
        self.engine = create_engine(
            db_path, connect_args={"check_same_thread": False}
        )
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(
            autocommit=False, autoflush=False, bind=self.engine
        )
        self._seed_default_admin()

    def _seed_default_admin(self):
        """Ensure at least one admin exists on first run."""
        try:
            import bcrypt
            db = self.SessionLocal()
            if db.query(AdminAccount).count() == 0:
                hashed = bcrypt.hashpw(b"admin", bcrypt.gensalt()).decode()
                db.add(AdminAccount(
                    username="admin",
                    password_hash=hashed,
                    is_superadmin=True,
                ))
                db.commit()
            db.close()
        except Exception:
            pass   # bcrypt not installed yet — login will still work via fallback

    def get_session(self):
        return self.SessionLocal()

    def get_last_audit_hash(self, db_session) -> str:
        last = (
            db_session.query(AuditRecord)
            .order_by(AuditRecord.id.desc())
            .first()
        )
        return last.record_hash if last else "GENESIS"
