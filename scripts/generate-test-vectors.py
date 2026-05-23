#!/usr/bin/env python3
"""Generate the reference test vectors for the Agent Reputation Protocol RFC v0.1.

This script intentionally depends only on the Python standard library and the
`cryptography` package. The point is to demonstrate that nothing
Colber-specific is required to interop with the RFC.

The keypair is derived deterministically from a documented seed string, so
running this script anywhere produces byte-identical test vectors.

Usage:
    pip install -r scripts/requirements.txt
    python scripts/generate-test-vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Demo-only seed. The private key derived from this is committed to the repo
# so that anyone can re-sign the vectors and check the bytes match. DO NOT
# reuse this keypair for anything but offline test-vector regeneration.
SEED_STRING = "colber-agent-reputation-rfc-v0.1-test-vectors-2026"

# A second seed used only to derive a stable counterparty DID:key for the
# feedback test vector — keeps the document realistic without pulling in
# Colber's identity service.
PEER_SEED_STRING = "colber-agent-reputation-rfc-v0.1-peer-agent-2026"


# ---------------------------------------------------------------------------
# Keypair derivation
# ---------------------------------------------------------------------------


def derive_keypair(seed_string: str) -> Ed25519PrivateKey:
    """Derive a deterministic Ed25519 private key from a seed string."""
    seed32 = hashlib.sha256(seed_string.encode("utf-8")).digest()
    assert len(seed32) == 32, "SHA-256 must produce 32 bytes"
    return Ed25519PrivateKey.from_private_bytes(seed32)


def raw_bytes(key: Ed25519PrivateKey) -> tuple[bytes, bytes]:
    """Return (private_raw, public_raw) as 32-byte arrays."""
    priv = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub


# ---------------------------------------------------------------------------
# DID:key (W3C DID method, Ed25519 variant)
# ---------------------------------------------------------------------------

# Multicodec varint prefix for an Ed25519 public key (0xed 0x01).
ED25519_MULTICODEC = b"\xed\x01"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58btc_encode(data: bytes) -> str:
    """Encode bytes to base58btc (Bitcoin alphabet)."""
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = BASE58_ALPHABET[rem] + out
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return "1" * leading_zeros + out


def did_key_from_pubkey(public_bytes: bytes) -> str:
    """Encode an Ed25519 public key as a did:key per W3C DID Method."""
    multikey = ED25519_MULTICODEC + public_bytes
    return f"did:key:z{_base58btc_encode(multikey)}"


# ---------------------------------------------------------------------------
# JCS canonicalization (RFC 8785), restricted to ASCII-key payloads
# ---------------------------------------------------------------------------


def _assert_ascii_keys(value: Any) -> None:
    """Recursively verify all object keys are ASCII.

    For ASCII keys, sorting by Python byte order equals sorting by
    UTF-16 code-unit order (which is what RFC 8785 mandates). This keeps the
    implementation tiny without sacrificing correctness for the payloads
    defined in this RFC.
    """
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not k.isascii():
                raise ValueError(
                    f"Non-ASCII object key {k!r}. This minimal implementation "
                    "only handles ASCII keys; use a full RFC 8785 implementation "
                    "for payloads with non-ASCII keys."
                )
            _assert_ascii_keys(v)
    elif isinstance(value, list):
        for item in value:
            _assert_ascii_keys(item)


def jcs_canonicalize(value: Any) -> bytes:
    """Canonicalize a JSON-compatible value to its RFC 8785 byte form.

    Restricted to payloads with ASCII keys (see ``_assert_ascii_keys``). The
    Agent Reputation Protocol v0.1 only uses ASCII keys, so this constraint
    is tight enough for the spec.
    """
    _assert_ascii_keys(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Signature helpers
# ---------------------------------------------------------------------------


def b64(data: bytes) -> str:
    """Standard base64 (with padding) — the encoding used throughout the RFC."""
    return base64.b64encode(data).decode("ascii")


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> tuple[bytes, str]:
    """Canonicalize ``payload`` and return ``(canonical_bytes, signature_b64)``."""
    canonical = jcs_canonicalize(payload)
    signature = private_key.sign(canonical)
    return canonical, b64(signature)


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    print(f"  wrote {path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = repo_root / "test-vectors"

    print(f"Issuer seed:       {SEED_STRING!r}")
    issuer_key = derive_keypair(SEED_STRING)
    issuer_priv, issuer_pub = raw_bytes(issuer_key)
    issuer_did = did_key_from_pubkey(issuer_pub)
    print(f"Issuer DID:        {issuer_did}")
    print(f"Issuer pubkey b64: {b64(issuer_pub)}")
    print()

    print(f"Peer seed:         {PEER_SEED_STRING!r}")
    peer_key = derive_keypair(PEER_SEED_STRING)
    _peer_priv, peer_pub = raw_bytes(peer_key)
    peer_did = did_key_from_pubkey(peer_pub)
    print(f"Peer DID:          {peer_did}")
    print()

    # -- Public key reference file --
    write_json(
        out_dir / "public-key.json",
        {
            "$comment": (
                "Demo keypair used only to sign the test vectors in this folder. "
                "The private key is committed for reproducibility — DO NOT reuse "
                "in production."
            ),
            "issuer": {
                "did": issuer_did,
                "publicKey": {
                    "raw_base64": b64(issuer_pub),
                    "raw_hex": issuer_pub.hex(),
                },
                "_demo_only_privateKey": {
                    "seedString": SEED_STRING,
                    "derivation": "SHA-256(seed_utf8) -> Ed25519 raw 32-byte seed",
                    "raw_base64": b64(issuer_priv),
                    "raw_hex": issuer_priv.hex(),
                },
            },
            "peer": {
                "$comment": "Used as `fromDid` in the feedback test vector.",
                "did": peer_did,
                "publicKey": {
                    "raw_base64": b64(peer_pub),
                    "raw_hex": peer_pub.hex(),
                },
            },
        },
    )

    # -- Vector 1: fresh agent at base score 500 --
    payload_1 = {
        "did": peer_did,
        "score": 500,
        "scoreVersion": "v1.0",
        "computedAt": "2026-05-23T10:00:00.000Z",
    }
    canon_1, sig_1 = sign_payload(issuer_key, payload_1)
    write_json(
        out_dir / "0001-attestation.json",
        {
            "$comment": (
                "v0.1 SignedScore — fresh agent, no transactions yet. Score = base "
                "(500/1000). Signed by the issuer keypair from public-key.json."
            ),
            "payload": payload_1,
            "canonical_utf8_hex": canon_1.hex(),
            "attestation_base64": sig_1,
        },
    )

    # -- Vector 2: same agent later, score 760 (= 500 + 26 * 10) --
    payload_2 = {
        "did": peer_did,
        "score": 760,
        "scoreVersion": "v1.0",
        "computedAt": "2026-05-23T11:00:00.000Z",
    }
    canon_2, sig_2 = sign_payload(issuer_key, payload_2)
    write_json(
        out_dir / "0002-attestation.json",
        {
            "$comment": (
                "v0.1 SignedScore — same agent one hour later, 26 successful "
                "transactions completed (500 + 26 * 10 = 760, see §7 Scoring "
                "Algorithm)."
            ),
            "payload": payload_2,
            "canonical_utf8_hex": canon_2.hex(),
            "attestation_base64": sig_2,
        },
    )

    # -- Vector 3: peer-issued feedback, signed by the peer (not the issuer) --
    # The protocol distinguishes platform-signed scores from peer-signed
    # feedbacks. We use a different keypair (peer_key) to make this explicit.
    feedback_payload = {
        "comment": "",
        "dimensions": {
            "communication": 4,
            "delivery": 5,
            "quality": 5,
        },
        "feedbackId": "00000000-0000-4000-8000-000000000001",
        "fromDid": peer_did,
        "rating": 5,
        "signedAt": "2026-05-23T10:45:00.000Z",
        "toDid": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5b6X69e",
        "txId": "tx-rfc-v0.1-test-vector-001",
    }
    # Note: the payload dict above is intentionally given keys in already-sorted
    # order to make the source readable. JCS sorts anyway, so authoring order
    # does not affect the bytes.
    canon_3 = jcs_canonicalize(feedback_payload)
    sig_3 = b64(peer_key.sign(canon_3))
    write_json(
        out_dir / "0003-feedback.json",
        {
            "$comment": (
                "v0.1 signed feedback — emitted by the peer agent after a "
                "completed transaction. Signed by the peer keypair (NOT the "
                "issuer keypair). Note: in v0.1 scoring only `rating` is "
                "consumed; `dimensions` is collected for future v0.2 use."
            ),
            "payload": feedback_payload,
            "canonical_utf8_hex": canon_3.hex(),
            "signature_base64": sig_3,
        },
    )

    print()
    print("All test vectors generated.")
    print()
    print("To verify a vector independently, replay:")
    print("  1. Read `payload` from the JSON file.")
    print("  2. JCS-canonicalize it (RFC 8785).")
    print("  3. Decode `attestation_base64` (or `signature_base64`).")
    print("  4. Ed25519-verify against the canonical bytes using the public")
    print("     key from public-key.json.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
