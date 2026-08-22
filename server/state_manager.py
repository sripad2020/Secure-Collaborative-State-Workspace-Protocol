"""
server/state_manager.py  —  In-Memory Session & Trust State
=============================================================
Upgrades:
  - Full K1/K2/K3 key storage per session
  - K3 epoch tracking and rotation logic
  - Advanced D/N/P/S trust scoring:
      * Network change penalty
      * Device change penalty (severe)
      * Op-rate throttle (rapid-fire detection)
      * Consecutive auth-fail penalty
  - Session suspension at trust_score == 0
  - DNAC hash chain stored per session
  - Per-client congestion / outstanding-op counter (backpressure)
"""

import uuid
import datetime
import collections
from typing import Any, Dict, Optional, List


# ── Trust scoring constants ──────────────────────────────────────────────────
PENALTY_NETWORK_CHANGE   = 15.0   # Different IP — could be NAT / mobile
PENALTY_DEVICE_CHANGE    = 60.0   # Device fingerprint changed — suspicious
PENALTY_RAPID_OPS        = 5.0    # >20 ops in 10 s window
PENALTY_AUTH_FAIL        = 25.0   # Failed auth attempt
REWARD_STABLE_TRUST      = 0.5    # Per-eval heal when context unchanged
MAX_OPS_PER_WINDOW       = 20     # Ops allowed per 10-second window
TRUST_SUSPENSION         = 10.0   # Score below this → session suspended


class SessionState:
    def __init__(self, client_id: str, workspace_folder: str = ""):
        self.session_id       = str(uuid.uuid4())
        self.client_id        = client_id
        self.workspace_folder = workspace_folder
        self.created_at       = datetime.datetime.utcnow()
        self.last_active      = datetime.datetime.utcnow()

        # ── Crypto plane ─────────────────────────────────────────────────────
        self.k1_key: Optional[bytes] = None   # Session root (ECDH)
        self.k2_key: Optional[bytes] = None   # Workspace auth key
        self.k3_keys: Optional[dict] = None   # {auth_key, ctrl_key, payload_key}
        self.epoch: int = 0                   # K3 epoch counter
        self.epoch_nonce: bytes = uuid.uuid4().bytes  # refreshed each rekey

        # ── Identity / Auth ──────────────────────────────────────────────────
        self.is_authenticated: bool = False
        self.is_suspended: bool     = False
        self.auth_fail_count: int   = 0

        # ── D/N/P/S trust ────────────────────────────────────────────────────
        self.trust_score: float      = 100.0
        self.dnps_context: Dict[str, Any] = {}
        self._op_timestamps: collections.deque = collections.deque(maxlen=100)

        # ── DNAC chain ───────────────────────────────────────────────────────
        self.dnac_chain: List[str]  = ["GENESIS"]
        self.last_dnac: str         = "GENESIS"

        # ── Congestion / backpressure ─────────────────────────────────────────
        self.outstanding_ops: int   = 0
        self.resource_debt: float   = 0.0    # accumulates on heavy usage

    @property
    def payload_key(self) -> Optional[bytes]:
        """Convenience: the AES-GCM file-payload key from K3."""
        return self.k3_keys["payload_key"] if self.k3_keys else None

    @property
    def ctrl_key(self) -> Optional[bytes]:
        return self.k3_keys["ctrl_key"] if self.k3_keys else None

    @property
    def auth_key(self) -> Optional[bytes]:
        return self.k3_keys["auth_key"] if self.k3_keys else None

    # ── Trust evaluation ─────────────────────────────────────────────────────

    def update_trust(self, signal: Dict[str, Any]) -> float:
        """
        Evaluate incoming D/N/P/S context against known context.
        Returns the new trust score.
        """
        now = datetime.datetime.utcnow()
        self.last_active = now
        penalty = 0.0

        if self.dnps_context:
            prev_ip  = self.dnps_context.get("network_ip")
            prev_dev = self.dnps_context.get("device_id")
            curr_ip  = signal.get("network_ip")
            curr_dev = signal.get("device_id")

            if curr_ip and curr_ip != prev_ip:
                penalty += PENALTY_NETWORK_CHANGE
            if curr_dev and curr_dev != prev_dev:
                penalty += PENALTY_DEVICE_CHANGE

        # Rate throttle: count ops in last 10-second window
        self._op_timestamps.append(now)
        cutoff = now - datetime.timedelta(seconds=10)
        recent_ops = sum(1 for t in self._op_timestamps if t > cutoff)
        if recent_ops > MAX_OPS_PER_WINDOW:
            penalty += PENALTY_RAPID_OPS

        # Small heal if stable
        heal = REWARD_STABLE_TRUST if penalty == 0 else 0.0

        self.dnps_context.update(signal)
        self.trust_score = min(100.0, max(0.0, self.trust_score - penalty + heal))

        # Suspend session if trust collapses
        if self.trust_score <= TRUST_SUSPENSION:
            self.is_suspended = True

        return self.trust_score

    def record_auth_failure(self):
        self.auth_fail_count += 1
        self.trust_score = max(0.0, self.trust_score - PENALTY_AUTH_FAIL)
        if self.trust_score <= TRUST_SUSPENSION:
            self.is_suspended = True

    # ── DNAC chaining ────────────────────────────────────────────────────────

    def advance_dnac(self, operation_id: str, workspace_state: str) -> str:
        """Produce the next DNAC link in the chain."""
        from shared.crypto_utils import CryptoUtils
        new_dnac = CryptoUtils.compute_dnac(
            prev_dnac=self.last_dnac,
            session_id=self.session_id,
            operation_id=operation_id,
            workspace_state=workspace_state,
            timestamp=datetime.datetime.utcnow().isoformat(),
        )
        self.dnac_chain.append(new_dnac)
        self.last_dnac = new_dnac
        return new_dnac

    # ── K3 epoch rotation ────────────────────────────────────────────────────

    def rotate_k3(self) -> dict:
        """
        Rotate K3 to a new epoch using fresh nonce.
        Returns the new subkeys dict.
        """
        if not self.k1_key or not self.k2_key:
            raise RuntimeError("Cannot rotate K3 — K1/K2 not yet established")
        from shared.crypto_utils import CryptoUtils
        import os
        self.epoch      += 1
        self.epoch_nonce = os.urandom(16)
        k3_material = CryptoUtils.derive_k3(
            self.k1_key, self.k2_key, self.epoch, self.epoch_nonce
        )
        self.k3_keys = CryptoUtils.split_k3(k3_material)
        return self.k3_keys

    # ── Congestion helpers ────────────────────────────────────────────────────

    def enter_op(self) -> bool:
        """
        Returns True if the op can proceed, False if backpressure should block it.
        """
        if self.outstanding_ops >= 10:   # Hard cap per client
            return False
        self.outstanding_ops += 1
        self.resource_debt   += 1.0
        return True

    def exit_op(self):
        self.outstanding_ops = max(0, self.outstanding_ops - 1)
        # Slowly pay off debt
        self.resource_debt = max(0.0, self.resource_debt - 0.8)


class StateManager:
    def __init__(self):
        self.active_sessions: Dict[str, SessionState] = {}
        # Map client_id → session_id for fast DNAC recovery lookup
        self._client_index: Dict[str, str] = {}

    def create_session(self, client_id: str, workspace_folder: str = "") -> SessionState:
        session = SessionState(client_id, workspace_folder)
        self.active_sessions[session.session_id] = session
        self._client_index[client_id] = session.session_id
        return session

    def get_session(self, session_id: str) -> Optional[SessionState]:
        return self.active_sessions.get(session_id)

    def get_session_by_client(self, client_id: str) -> Optional[SessionState]:
        sid = self._client_index.get(client_id)
        return self.active_sessions.get(sid) if sid else None

    def remove_session(self, session_id: str):
        s = self.active_sessions.pop(session_id, None)
        if s:
            self._client_index.pop(s.client_id, None)
