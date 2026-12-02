#!/usr/bin/env python3
"""Sign v1/index.json with an Ed25519 private key and emit 64-byte raw v1/index.json.sig."""
from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import tempfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from market_schema import ED25519_SIG_LEN, MarketValidationError, validate_index_bytes
from verify_index import load_trusted_der_keys, verify_signature_against_keys


def sign_bytes_with_openssl(index_path: pathlib.Path, key_pem_path: pathlib.Path) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        sig_path = pathlib.Path(td) / "index.json.sig"
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(key_pem_path),
                "-rawin",
                "-in",
                str(index_path),
                "-out",
                str(sig_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise MarketValidationError(
                f"openssl Ed25519 signing failed (rc={proc.returncode}): {proc.stderr.strip()}"
            )
        sig = sig_path.read_bytes()
    if len(sig) != ED25519_SIG_LEN:
        raise MarketValidationError(
            f"Expected {ED25519_SIG_LEN}-byte raw Ed25519 signature, got {len(sig)}"
        )
    return sig


def sign_index_file(
    index_path: pathlib.Path,
    sig_out: pathlib.Path,
    *,
    key_file: pathlib.Path | None = None,
    key_env: str = "INDEX_SIGNING_KEY_PEM",
    keys_dir: pathlib.Path | None = None,
) -> bytes:
    raw = index_path.read_bytes()
    validate_index_bytes(raw)

    with tempfile.TemporaryDirectory() as td:
        if key_file is not None:
            pem_path = key_file
        else:
            pem_text = os.environ.get(key_env, "").strip()
            if not pem_text:
                raise MarketValidationError(
                    f"Missing signing key: supply --key-file or set {key_env}"
                )
            pem_path = pathlib.Path(td) / "signing.pem"
            fd = os.open(pem_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(pem_text + "\n")
        sig = sign_bytes_with_openssl(index_path, pem_path)

    if keys_dir is not None:
        trusted = load_trusted_der_keys(keys_dir)
        matched = verify_signature_against_keys(raw, sig, trusted)
        print(f"Verified 64-byte signature against trusted public key: {matched.name}")

    sig_out.parent.mkdir(parents=True, exist_ok=True)
    sig_out.write_bytes(sig)
    return sig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign Theta index.json with Ed25519")
    parser.add_argument("--index", type=pathlib.Path, required=True)
    parser.add_argument("--sig-out", type=pathlib.Path, required=True)
    parser.add_argument("--key-file", type=pathlib.Path, default=None)
    parser.add_argument("--key-env", type=str, default="INDEX_SIGNING_KEY_PEM")
    parser.add_argument("--keys-dir", type=pathlib.Path, default=SCRIPT_DIR.parent / "keys")
    args = parser.parse_args(argv)

    sig = sign_index_file(
        args.index,
        args.sig_out,
        key_file=args.key_file,
        key_env=args.key_env,
        keys_dir=args.keys_dir,
    )
    print(f"Wrote {args.sig_out} ({len(sig)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
