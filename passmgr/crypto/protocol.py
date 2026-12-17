"""Vault cryptographic protocol (documented in docs/FORMATO_E_PROTOCOLLO.md).

  pw  = NFKC(master password) in UTF-8
  A   = Argon2id(pw, salt_slot, t, m, p)               (32 bytes)
  KEK = HKDF-SHA256(ikm = A || keyfile_secret, salt = salt_slot, info = "passmgr/v1/kek")
  slot.wrapped = AES-256-GCM(KEK, nonce, VK, aad = slot params + vault_id)
  VK  = random vault key (never derived from the password)
  key for each record = HKDF(VK, salt = vault_id, info = "passmgr/v1/entry" || kind || rec_id)
  record = AES-256-GCM(key, random nonce, padding(plaintext), aad = vault_id || kind || rec_id || rev)
"""
from __future__ import annotations

import struct
import unicodedata

from passmgr.common.config import KdfParams
from passmgr.common.errors import AuthenticationError, IntegrityError, KeyfileError
from passmgr.crypto import container as C
from passmgr.crypto import primitives as P

INDEX_ID = bytes(C.REC_ID_SIZE)
_PAD = 256


def new_vault_key() -> bytes:
    return P.random_bytes(P.KEY_SIZE)


def new_vault_id() -> bytes:
    return P.random_bytes(C.VAULT_ID_SIZE)


def _kek(password: str, secret: bytes, salt: bytes, params: KdfParams) -> bytes:
    pw = unicodedata.normalize("NFKC", password).encode("utf-8")
    a = P.argon2id(pw, salt, params)
    return P.hkdf(a + secret, salt=salt, info=b"passmgr/v1/kek")


def _slot_aad(vault_id: bytes, salt: bytes, params: KdfParams) -> bytes:
    return b"passmgr/v1/slot" + vault_id + salt + struct.pack(">III", params.time_cost,
                                                              params.memory_kib, params.parallelism)


def _kc(secret: bytes, salt: bytes) -> bytes:
    return P.hmac_sha256(secret, b"passmgr/v1/kc" + salt)[:C.KC_SIZE]


def make_slot(vault_id: bytes, vk: bytes, password: str, secret: bytes, params: KdfParams) -> C.Slot:
    salt, nonce = P.random_bytes(C.SALT_SIZE), P.random_bytes(C.NONCE_SIZE)
    wrapped = P.aead_encrypt(_kek(password, secret, salt, params), nonce, vk,
                             _slot_aad(vault_id, salt, params))
    return C.Slot(salt, params, _kc(secret, salt), nonce, wrapped)


def unlock(header: C.Header, password: str, secret: bytes) -> tuple[bytes, int]:
    """Returns (VK, slot index). Distinguishes a non-matching keyfile (detected without
    running Argon2) from an incorrect password/altered vault (indistinguishable by design)."""
    candidates = [(i, s) for i, s in enumerate(header.slots)
                  if P.constant_time_equals(s.kc, _kc(secret, s.salt))]
    if not candidates:
        raise KeyfileError("The keyfile does not match this vault.")
    for index, slot in candidates:
        try:
            vk = P.aead_decrypt(_kek(password, secret, slot.salt, slot.params), slot.nonce,
                                slot.wrapped, _slot_aad(header.vault_id, slot.salt, slot.params))
        except P.TagMismatch:
            continue
        return vk, index
    raise AuthenticationError("Incorrect master password (or altered vault).")


def _entry_key(vk: bytes, vault_id: bytes, kind: int, rec_id: bytes) -> bytes:
    return P.hkdf(vk, salt=vault_id, info=b"passmgr/v1/entry" + bytes([kind]) + rec_id)


def _entry_aad(vault_id: bytes, kind: int, rec_id: bytes, rev: int) -> bytes:
    return b"passmgr/v1/aad" + vault_id + struct.pack(">B16sQ", kind, rec_id, rev)


def _pad(data: bytes) -> bytes:
    body = struct.pack(">I", len(data)) + data
    return body + bytes((-len(body)) % _PAD)


def _unpad(buf: bytes) -> bytes:
    (n,) = struct.unpack(">I", buf[:4])
    if 4 + n > len(buf) or any(buf[4 + n:]):
        raise IntegrityError("Invalid record.")
    return buf[4:4 + n]


def seal_entry(vk: bytes, vault_id: bytes, kind: int, rec_id: bytes, rev: int, plaintext: bytes) -> C.Entry:
    nonce = P.random_bytes(C.NONCE_SIZE)
    ct = P.aead_encrypt(_entry_key(vk, vault_id, kind, rec_id), nonce, _pad(plaintext),
                        _entry_aad(vault_id, kind, rec_id, rev))
    return C.Entry(kind, rec_id, rev, nonce, ct)


def open_entry(vk: bytes, vault_id: bytes, entry: C.Entry) -> bytes:
    try:
        buf = P.aead_decrypt(_entry_key(vk, vault_id, entry.kind, entry.rec_id), entry.nonce,
                             entry.ct, _entry_aad(vault_id, entry.kind, entry.rec_id, entry.rev))
    except P.TagMismatch:
        raise IntegrityError("Unauthenticated record: vault modified or corrupted.") from None
    return _unpad(buf)


def entry_digest(entry: C.Entry) -> bytes:
    return P.sha256(b"passmgr/v1/digest" + bytes([entry.kind]) + entry.rec_id
                    + struct.pack(">Q", entry.rev) + entry.nonce + entry.ct)