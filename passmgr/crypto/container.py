"""Vault binary format (pure: no I/O, no keys).

  "PMVLT" | version u16 | header_len u32 | canonical JSON header | n_entries u32 | entry*
  entry = kind u8 | rec_id 16 | rev u64 | nonce 12 | ct_len u32 | ct
All integers are big-endian. See docs/FORMAT_AND_PROTOCOL.md."""
from __future__ import annotations

import base64
import binascii
import json
import struct
from dataclasses import dataclass

from passmgr.common.config import KdfLimits, KdfParams
from passmgr.common.errors import IntegrityError, UnsupportedError

MAGIC = b"PMVLT"
FORMAT_VERSION = 1
KIND_INDEX = 1
KIND_ACCOUNT = 2
VAULT_ID_SIZE = 16
REC_ID_SIZE = 16
SALT_SIZE = 16
NONCE_SIZE = 12
KC_SIZE = 16
WRAPPED_SIZE = 32 + 16
MAX_HEADER = 64 * 1024
MAX_ENTRIES = 100_000
MAX_CT = 16 * 1024 * 1024
MAX_SLOTS = 4
_ENTRY = struct.Struct(">B16sQ12sI")


@dataclass(frozen=True)
class Slot:
    salt: bytes
    params: KdfParams
    kc: bytes  # keyfile indicator (HMAC): avoids running Argon2 on non-matching slots/keyfiles
    nonce: bytes
    wrapped: bytes


@dataclass(frozen=True)
class Header:
    vault_id: bytes
    slots: tuple[Slot, ...]


@dataclass(frozen=True)
class Entry:
    kind: int
    rec_id: bytes
    rev: int
    nonce: bytes
    ct: bytes


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _corrupt(msg: str = "Invalid or corrupted vault.") -> IntegrityError:
    return IntegrityError(msg)


def serialize(header: Header, entries: list[Entry]) -> bytes:
    doc = {
        "cipher": "AES-256-GCM",
        "kdf": "argon2id+hkdf-sha256",
        "vault_id": header.vault_id.hex(),
        "slots": [{"salt": _b64(s.salt), "t": s.params.time_cost, "m": s.params.memory_kib,
                   "p": s.params.parallelism, "kc": _b64(s.kc), "nonce": _b64(s.nonce),
                   "wrapped": _b64(s.wrapped)} for s in header.slots],
    }
    hb = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    out = [MAGIC, struct.pack(">HI", FORMAT_VERSION, len(hb)), hb, struct.pack(">I", len(entries))]
    for e in entries:
        out.append(_ENTRY.pack(e.kind, e.rec_id, e.rev, e.nonce, len(e.ct)))
        out.append(e.ct)
    return b"".join(out)


def _unb64(value: object, size: int) -> bytes:
    if not isinstance(value, str):
        raise _corrupt()
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise _corrupt() from None
    if len(data) != size:
        raise _corrupt()
    return data


def _int_in(value: object, lo: int, hi: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise _corrupt("KDF parameters outside permitted limits: vault rejected.")
    return value


def parse(blob: bytes, limits: KdfLimits) -> tuple[Header, list[Entry]]:
    view = memoryview(blob)
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if n < 0 or pos + n > len(view):
            raise _corrupt()
        chunk = bytes(view[pos:pos + n])
        pos += n
        return chunk

    if take(len(MAGIC)) != MAGIC:
        raise _corrupt("The file is not a recognized vault.")
    version, hlen = struct.unpack(">HI", take(6))
    if version != FORMAT_VERSION:
        raise UnsupportedError(f"Unsupported format version: {version}.")
    if hlen > MAX_HEADER:
        raise _corrupt()
    try:
        doc = json.loads(take(hlen).decode("utf-8"))
        if set(doc) != {"cipher", "kdf", "vault_id", "slots"} or doc["cipher"] != "AES-256-GCM" \
                or doc["kdf"] != "argon2id+hkdf-sha256" or not isinstance(doc["slots"], list):
            raise _corrupt()
        vault_id = bytes.fromhex(doc["vault_id"])
    except (ValueError, TypeError, KeyError):
        raise _corrupt() from None
    if len(vault_id) != VAULT_ID_SIZE or not 1 <= len(doc["slots"]) <= MAX_SLOTS:
        raise _corrupt()
    slots = []
    for s in doc["slots"]:
        if not isinstance(s, dict) or set(s) != {"salt", "t", "m", "p", "kc", "nonce", "wrapped"}:
            raise _corrupt()
        params = KdfParams(_int_in(s["t"], limits.min_time, limits.max_time),
                           _int_in(s["m"], limits.min_memory_kib, limits.max_memory_kib),
                           _int_in(s["p"], limits.min_parallelism, limits.max_parallelism))
        slots.append(Slot(_unb64(s["salt"], SALT_SIZE), params, _unb64(s["kc"], KC_SIZE),
                          _unb64(s["nonce"], NONCE_SIZE), _unb64(s["wrapped"], WRAPPED_SIZE)))
    (count,) = struct.unpack(">I", take(4))
    if count > MAX_ENTRIES:
        raise _corrupt()
    entries: list[Entry] = []
    seen: set[bytes] = set()
    for _ in range(count):
        kind, rec_id, rev, nonce, ct_len = _ENTRY.unpack(take(_ENTRY.size))
        if kind not in (KIND_INDEX, KIND_ACCOUNT) or ct_len > MAX_CT or rec_id in seen:
            raise _corrupt()
        seen.add(rec_id)
        entries.append(Entry(kind, rec_id, rev, nonce, take(ct_len)))
    if pos != len(view):
        raise _corrupt("Unexpected trailing data in vault.")
    return Header(vault_id, tuple(slots)), entries