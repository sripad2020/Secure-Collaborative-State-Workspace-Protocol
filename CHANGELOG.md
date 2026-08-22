# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] — 2026-08-22

### Added
- Initial public release of the SCSWP reference implementation.
- FastAPI-based server hub with WebSocket transport (TLS 1.3).
- Key-Dissolving bootstrap mechanism with single-use token validation.
- Mutual X.509 certificate authentication (ECDSA P-384).
- ECDH P-384 ephemeral key exchange with HKDF-SHA256 three-level key hierarchy (K1, K2, K3).
- Continuous D/N/P/S trust evaluation with HMAC-SHA-256 signed signals.
- Trust Score engine with configurable REKEY (80.0) and SUSPEND (10.0) thresholds.
- Per-client capability bitmask ACL (READ, WRITE, APPEND, CREATE, DELETE, RENAME, LOCK, ADMIN).
- AES-256-GCM secure envelope for file payload and control messages.
- Priority-scheduled min-heap worker pool (N_WORKERS=8) with resource-debt fairness.
- Server-side mandatory exclusive write locks (OP_LOCK / OP_UNLOCK).
- Optimistic version control with five conflict policies: REJECT, RETRY, MERGE, REBASE, CONFLICT VERSION.
- UUID-keyed operation idempotency with 24-hour deduplication window.
- DNAC hash-chain construction and session recovery (OP_DNAC_RECOVERY).
- Hash-chained tamper-evident audit ledger with CSV export.
- SQLite persistent storage via SQLAlchemy.
- bcrypt-hashed admin credentials.
- psutil-based server health monitoring.
- Server-side glassmorphism dashboard UI (HTML/CSS/JS).
- Client-side glassmorphism workspace UI with file preview modal.
- Console entry points: `scswp-server` and `scswp-client`.
- Internet Draft: `draft-hebbar-hiremani-scswp-secure-collaborative-workspace-00`.

[0.1.0]: https://github.com/sripadkarthik/scswp/releases/tag/v0.1.0
