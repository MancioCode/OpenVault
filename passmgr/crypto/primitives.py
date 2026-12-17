"""The only point of contact with cryptographic primitives. No primitives are implemented
in-house: Argon2id from argon2-cffi; HKDF-SHA256 and AES-256-GCM from `cryptography`."""
from __future__ import annotations

import hashlib
import hmac
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from passmgr.common.config import KdfParams
from passmgr.common.errors import UnsupportedError

KEY_SIZE = 32
NONCE_SIZE = 12


class TagMismatch(Exception):
    """Invalid GCM authentication tag (incorrect key, nonce, AAD or data)."""


def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def argon2id(secret: bytes, salt: bytes, params: KdfParams, length: int = KEY_SIZE) -> bytes:
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError as exc:  # pragma: no cover
        raise UnsupportedError("Missing dependency 'argon2-cffi' (pip install argon2-cffi).") from exc
    return hash_secret_raw(secret=secret, salt=salt, time_cost=params.time_cost,
                           memory_cost=params.memory_kib, parallelism=params.parallelism,
                           hash_len=length, type=Type.ID)


def hkdf(ikm: bytes, *, salt: bytes, info: bytes, length: int = KEY_SIZE) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, data, aad)


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise TagMismatch from exc


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def constant_time_equals(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)