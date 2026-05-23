#!/usr/bin/env python3
"""Verify the test vectors offline using only `cryptography` + stdlib.

The point of this script is to demonstrate that an independent implementer
can validate the test vectors *without* running the generator and *without*
touching any Colber-specific code. Drop these JSON files and this script on
a fresh machine, `pip install cryptography`, and the verifier passes.

Usage:
    python scripts/verify-test-vectors.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# ---------------------------------------------------------------------------
# Self-contained JCS canonicalization (RFC 8785), ASCII-keys subset.
# Copied verbatim from generate-test-vectors.py so this file is standalone.
# ---------------------------------------------------------------------------


def _assert_ascii_keys(value: Any) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not k.isascii():
                raise ValueError(f"Non-ASCII key {k!r} not supported by this minimal verifier")
            _assert_ascii_keys(v)
    elif isinstance(value, list):
        for item in value:
            _assert_ascii_keys(item)


def jcs_canonicalize(value: Any) -> bytes:
    _assert_ascii_keys(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def b64_decode(s: str) -> bytes:
    return base64.b64decode(s)


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def load_public_key(vec_dir: Path) -> tuple[Ed25519PublicKey, Ed25519PublicKey]:
    """Return ``(issuer_pubkey, peer_pubkey)`` from public-key.json."""
    data = json.loads((vec_dir / "public-key.json").read_text(encoding="utf-8"))
    issuer = Ed25519PublicKey.from_public_bytes(
        b64_decode(data["issuer"]["publicKey"]["raw_base64"])
    )
    peer = Ed25519PublicKey.from_public_bytes(
        b64_decode(data["peer"]["publicKey"]["raw_base64"])
    )
    return issuer, peer


def verify_vector(
    *,
    path: Path,
    public_key: Ed25519PublicKey,
    signature_field: str,
) -> tuple[bool, str | None]:
    """Verify a single test vector. Returns ``(ok, reason_if_not_ok)``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    payload = data["payload"]
    sig = b64_decode(data[signature_field])

    canonical = jcs_canonicalize(payload)

    # Cross-check the embedded canonical_utf8_hex against our recomputed one.
    expected_hex = data.get("canonical_utf8_hex")
    if expected_hex is not None and canonical.hex() != expected_hex:
        return (
            False,
            (
                "canonical bytes mismatch: file claims "
                f"{expected_hex[:32]}…, recomputed {canonical.hex()[:32]}…"
            ),
        )

    try:
        public_key.verify(sig, canonical)
    except InvalidSignature as e:
        return False, f"Ed25519 verify failed: {e}"

    return True, None


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    vec_dir = repo_root / "test-vectors"

    issuer_pk, peer_pk = load_public_key(vec_dir)

    cases = [
        ("0001-attestation.json", issuer_pk, "attestation_base64"),
        ("0002-attestation.json", issuer_pk, "attestation_base64"),
        ("0003-feedback.json", peer_pk, "signature_base64"),
    ]

    all_ok = True
    for filename, pubkey, sig_field in cases:
        ok, reason = verify_vector(
            path=vec_dir / filename,
            public_key=pubkey,
            signature_field=sig_field,
        )
        status = "OK" if ok else "FAIL"
        print(f"  [{status}] {filename}")
        if not ok:
            print(f"         reason: {reason}")
            all_ok = False

    if all_ok:
        print()
        print("All test vectors verified successfully.")
        return 0
    print()
    print("One or more vectors FAILED verification.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
