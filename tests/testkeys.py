"""Test Ed25519 keys through OpenSSL: generate a pair and sign with it (tests only; the release scripts only
verify, see scripts/relcore/ed25519.py)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def generate() -> tuple:
    """A fresh key pair for tests: (priv_raw, pub_raw)."""
    proc = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-outform", "DER"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    if proc.returncode != 0 or len(proc.stdout) < 32:
        raise RuntimeError("openssl genpkey failed")
    priv = proc.stdout[-32:]
    return priv, public_of(priv)


def public_of(priv_raw: bytes) -> bytes:
    if len(priv_raw) != 32:
        raise ValueError("an Ed25519 private key is 32 bytes")
    proc = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                          input=PKCS8_PREFIX + priv_raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0 or len(proc.stdout) < 32:
        raise RuntimeError("openssl pkey failed")
    return proc.stdout[-32:]


def sign(priv_raw: bytes, data: bytes) -> bytes:
    """A signature of data with a test key."""
    tmp = tempfile.mkdtemp(prefix="ed25519-")
    try:
        dpath = os.path.join(tmp, "data")
        with open(dpath, "wb") as f:
            f.write(data)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", "/dev/stdin", "-keyform", "DER", "-rawin", "-in", dpath],
            input=PKCS8_PREFIX + priv_raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0 or len(proc.stdout) != 64:
            raise RuntimeError("openssl pkeyutl -sign failed")
        return proc.stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
