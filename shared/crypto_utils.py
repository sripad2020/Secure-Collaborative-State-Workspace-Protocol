"""
shared/crypto_utils.py  —  SCSWP Cryptographic Utilities
==========================================================

Implements the full key hierarchy described in SCSWP.txt:

    ECDH secret
         ↓  HKDF
        K1  (session root — identity plane)
         ↓  KDF(K1, workspace, session_id)
        K2  (workspace authorization key)
         ↓  KDF(K1, K2, nonce, epoch)
        K3  (active session key)
         ↓  purpose split
      ┌──────────────────────┐
      auth_key  ctrl_key  payload_key
"""

import hashlib
import hmac
import os
import datetime
import struct

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.x509.oid import NameOID


class CryptoUtils:

    # ── X.509 / Key-pair helpers ──────────────────────────────────────────────

    @staticmethod
    def generate_x509_keypair():
        """Generate an ECDSA P-384 private key (used for both CA and ECDH)."""
        return ec.generate_private_key(ec.SECP384R1())

    @staticmethod
    def create_self_signed_cert(private_key, common_name: str = "SCSWP-Server"):
        """Server acts as CA and issues its own certificate."""
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now  = datetime.datetime.utcnow()
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(private_key, hashes.SHA256())
        )

    @staticmethod
    def create_signed_client_cert(ca_key, ca_cert, client_name: str):
        """
        Server CA issues a signed X.509 certificate to a client during provisioning.
        This enables future mutual TLS / X.509 authentication.
        """
        client_private = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, client_name)])
        now     = datetime.datetime.utcnow()
        cert    = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(client_private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(client_name)]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        return cert


    @staticmethod
    def serialize_cert(cert) -> str:
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    @staticmethod
    def deserialize_cert(pem: str):
        return x509.load_pem_x509_certificate(pem.encode())

    @staticmethod
    def serialize_public_key(pub_key) -> str:
        return pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    @staticmethod
    def deserialize_public_key(pem: str):
        return serialization.load_pem_public_key(pem.encode())

    # ── Key Hierarchy: K1 → K2 → K3 ─────────────────────────────────────────

    @staticmethod
    def derive_k1(private_key, peer_public_key, session_id: str) -> bytes:
        """
        K1 = HKDF(ECDH(private, peer) | session_id)
        The session root key — identity plane.
        """
        raw_shared = private_key.exchange(ec.ECDH(), peer_public_key)
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"SCSWP_K1:{session_id}".encode(),
        ).derive(raw_shared)

    @staticmethod
    def derive_k2(k1: bytes, workspace_folder: str, session_id: str) -> bytes:
        """
        K2 = HKDF(K1, info="K2:workspace:session_id")
        Workspace authorization key — authorization plane.
        """
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"SCSWP_K2:{workspace_folder}:{session_id}".encode(),
        ).derive(k1)

    @staticmethod
    def derive_k3(k1: bytes, k2: bytes, epoch: int, nonce: bytes) -> bytes:
        """
        K3 = HKDF(K1 || K2, info="K3:epoch:nonce")
        Active session key — rotated per epoch.
        """
        combined = k1 + k2
        return HKDF(
            algorithm=hashes.SHA256(),
            length=96,              # 3 × 32-byte subkeys
            salt=nonce,
            info=f"SCSWP_K3:epoch:{epoch}".encode(),
        ).derive(combined)

    @staticmethod
    def split_k3(k3_material: bytes) -> dict:
        """
        Split 96-byte K3 material into purpose-specific subkeys:
          - auth_key    (bytes 0-31)   — MAC for control messages
          - ctrl_key    (bytes 32-63)  — encryption for control messages
          - payload_key (bytes 64-95)  — encryption for file payloads
        """
        assert len(k3_material) == 96, "K3 must be 96 bytes"
        return {
            "auth_key":    k3_material[0:32],
            "ctrl_key":    k3_material[32:64],
            "payload_key": k3_material[64:96],
        }

    # ── Backward-compatible wrapper used in older code paths ──────────────────
    @staticmethod
    def derive_shared_secret(private_key, peer_public_key, session_id: str = "legacy") -> bytes:
        """Convenience alias — derives K1 from an ECDH exchange."""
        return CryptoUtils.derive_k1(private_key, peer_public_key, session_id)

    # ── AES-GCM Envelope ─────────────────────────────────────────────────────

    @staticmethod
    def encrypt_envelope(key: bytes, plaintext: bytes) -> bytes:
        """AES-256-GCM encryption. Returns nonce(12) || ciphertext+tag."""
        nonce = os.urandom(12)
        return nonce + AESGCM(key).encrypt(nonce, plaintext, None)

    @staticmethod
    def decrypt_envelope(key: bytes, envelope: bytes) -> bytes:
        """AES-256-GCM decryption. Expects nonce(12) || ciphertext+tag."""
        return AESGCM(key).decrypt(envelope[:12], envelope[12:], None)

    # ── DNAC — Dynamic Network and Access Continuity ──────────────────────────

    @staticmethod
    def compute_dnac(
        prev_dnac: str,
        session_id: str,
        operation_id: str,
        workspace_state: str,
        timestamp: str,
    ) -> str:
        """
        DNAC = SHA-256( prev_dnac || session_id || operation_id
                        || workspace_state || timestamp )

        Forms a hash-chained continuity record per SCSWP.txt.
        """
        material = "|".join([
            prev_dnac, session_id, operation_id,
            workspace_state, timestamp,
        ]).encode()
        return hashlib.sha256(material).hexdigest()

    # ── Audit Record Hash Chaining ────────────────────────────────────────────

    @staticmethod
    def chain_audit_hash(prev_hash: str, operation_id: str, result: str) -> str:
        """
        audit_hash_N = SHA-256( audit_hash_{N-1} || operation_id || result )
        Creates a tamper-evident operation ledger.
        """
        material = f"{prev_hash}|{operation_id}|{result}".encode()
        return hashlib.sha256(material).hexdigest()

    # ── Trust Signal MAC ──────────────────────────────────────────────────────

    @staticmethod
    def sign_trust_signal(auth_key: bytes, dnps_payload: bytes) -> str:
        """
        HMAC-SHA256 over the D/N/P/S context using the session auth_key.
        Prevents a compromised network from injecting fake trust signals.
        """
        return hmac.new(auth_key, dnps_payload, hashlib.sha256).hexdigest()
