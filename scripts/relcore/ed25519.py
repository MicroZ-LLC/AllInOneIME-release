"""Ed25519 through OpenSSL (pure Ed25519, RFC 8032, no prehash).

Only public keys pass through here (verification); the manifest key itself is
handled by sign-manifest.sh and never reaches Python.
"""
from __future__ import annotations

import base64
import binascii
import os
import shutil
import subprocess
import tempfile

from .errors import unexpected

SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _openssl() -> str:
    path = shutil.which("openssl")
    if not path:
        raise unexpected("openssl is not on PATH")
    return path


def decode_b64(text: str, size: int) -> bytes | None:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == size else None


def verify(pub_b64: str, data: bytes, sig_b64: str) -> bool:
    """True if sig_b64 (whitespace trimmed, as the app does) is a valid signature of data."""
    pub = decode_b64(pub_b64, 32)
    sig = decode_b64(sig_b64, 64)
    if pub is None or sig is None:
        return False
    tmp = tempfile.mkdtemp(prefix="ed25519-")
    try:
        paths = {}
        for name, content in (("pub.der", SPKI_PREFIX + pub), ("data", data), ("sig", sig)):
            paths[name] = os.path.join(tmp, name)
            with open(paths[name], "wb") as f:
                f.write(content)
        proc = subprocess.run(
            [_openssl(), "pkeyutl", "-verify", "-pubin", "-inkey", paths["pub.der"], "-keyform", "DER",
             "-rawin", "-in", paths["data"], "-sigfile", paths["sig"]],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        )
        if proc.returncode == 0:
            return True
        if b"Verification Failure" in proc.stdout + proc.stderr:
            return False
        # Not a verdict: this openssl cannot do the check (for example macOS's LibreSSL has no -rawin).
        raise unexpected("openssl could not verify an Ed25519 signature here (OpenSSL 3 is needed)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
