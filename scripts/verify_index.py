#!/usr/bin/env python3
"""Verify v1/index.json + 64-byte raw v1/index.json.sig against keys/*.pub.der."""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from market_schema import (
    ED25519_SIG_LEN,
    ED25519_SPKI_DER_LEN,
    MarketValidationError,
    validate_index_bytes,
)

# Fixed 12-byte ASN.1 SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def load_trusted_der_keys(keys_dir: pathlib.Path) -> list[pathlib.Path]:
    if not keys_dir.is_dir():
        raise MarketValidationError(f"Keys directory not found: {keys_dir}")
    der_files = sorted(keys_dir.glob("*.pub.der"))
    if not (1 <= len(der_files) <= 16):
        raise MarketValidationError(
            f"Expected 1..16 *.pub.der files in {keys_dir}, found {len(der_files)}"
        )
    for der in der_files:
        raw = der.read_bytes()
        if len(raw) != ED25519_SPKI_DER_LEN or not raw.startswith(ED25519_SPKI_PREFIX):
            raise MarketValidationError(
                f"{der} is not a valid 44-byte X.509 SPKI DER Ed25519 public key"
            )
        pem_companion = der.with_suffix(".pem")
        if pem_companion.is_file():
            proc = subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-pubin",
                    "-in",
                    str(pem_companion),
                    "-outform",
                    "DER",
                ],
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0 or proc.stdout != raw:
                raise MarketValidationError(
                    f"Companion PEM {pem_companion.name} does not match {der.name}"
                )
    return der_files


def verify_signature_against_keys(
    raw_index: bytes, signature: bytes, der_keys: list[pathlib.Path]
) -> pathlib.Path:
    if len(signature) != ED25519_SIG_LEN:
        raise MarketValidationError(
            f"Signature must be {ED25519_SIG_LEN} raw bytes, got {len(signature)}"
        )
    with tempfile.TemporaryDirectory() as td:
        idx_path = pathlib.Path(td) / "index.json"
        sig_path = pathlib.Path(td) / "index.json.sig"
        idx_path.write_bytes(raw_index)
        sig_path.write_bytes(signature)
        for key_path in der_keys:
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    str(key_path),
                    "-rawin",
                    "-in",
                    str(idx_path),
                    "-sigfile",
                    str(sig_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return key_path
    raise MarketValidationError("Ed25519 signature did not match any trusted public key")


def verify_index_files(
    index_path: pathlib.Path,
    sig_path: pathlib.Path,
    keys_dir: pathlib.Path,
    *,
    now_ms: int | None = None,
) -> dict:
    raw = index_path.read_bytes()
    sig = sig_path.read_bytes()
    keys = load_trusted_der_keys(keys_dir)
    matched = verify_signature_against_keys(raw, sig, keys)
    parsed = validate_index_bytes(raw)
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if not (parsed["generatedAtEpochMs"] <= now <= parsed["expiresAtEpochMs"]):
        raise MarketValidationError(
            f"Index not within validity window: now={now}, "
            f"generated={parsed['generatedAtEpochMs']}, expires={parsed['expiresAtEpochMs']}"
        )
    key_fp = hashlib.sha256(matched.read_bytes()).hexdigest()
    return {
        "matchedKey": matched.name,
        "keySha256": key_fp,
        "entries": len(parsed["entries"]),
        "generatedAtEpochMs": parsed["generatedAtEpochMs"],
        "expiresAtEpochMs": parsed["expiresAtEpochMs"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Theta signed market index")
    parser.add_argument("--index", type=pathlib.Path, required=True)
    parser.add_argument("--sig", type=pathlib.Path, required=True)
    parser.add_argument("--keys-dir", type=pathlib.Path, default=SCRIPT_DIR.parent / "keys")
    parser.add_argument("--now-ms", type=int, default=None)
    args = parser.parse_args(argv)

    info = verify_index_files(args.index, args.sig, args.keys_dir, now_ms=args.now_ms)
    print(
        f"OK: verified {args.index} with {info['matchedKey']} "
        f"(sha256={info['keySha256'][:16]}..., entries={info['entries']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
