"""Keyfile format: a single text line `PMKEY1:<base64 of 64 random bytes>:<checksum>`.
The checksum (4 bytes of SHA-256) distinguishes a CORRUPTED keyfile from an INCORRECT one.
Encoding/decoding only: reading/writing to disk is handled in vault/keyfiles.py."""
from __future__ import annotations

import base64
import binascii
import hashlib
import secrets

from passmgr.common.errors import KeyfileError

PREFIX = "PMKEY1"
SECRET_SIZE = 64


def generate_secret() -> bytes:
    return secrets.token_bytes(SECRET_SIZE)


def _checksum(secret: bytes) -> str:
    return hashlib.sha256(b"passmgr/keyfile/v1" + secret).hexdigest()[:8]


def encode(secret: bytes) -> str:
    if len(secret) != SECRET_SIZE:
        raise KeyfileError("Keyfile secret has an incorrect size.")
    return f"{PREFIX}:{base64.b64encode(secret).decode('ascii')}:{_checksum(secret)}\n"


def decode(text: str) -> bytes:
    parts = text.strip().split(":")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise KeyfileError("The specified file is not a valid keyfile.")
    try:
        secret = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyfileError("Corrupted keyfile (invalid encoding).") from exc
    if len(secret) != SECRET_SIZE or _checksum(secret) != parts[2]:
        raise KeyfileError("Corrupted keyfile (invalid checksum).")
    return secret