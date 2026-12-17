"""VaultRepository: the only read/write port for the vault. It combines binary format, cryptography, and atomic writing; 
every change goes through 'VaultSession.transaction()' (validate -> encrypt -> verify -> write atomically)."""
from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from passmgr.common.config import Settings
from passmgr.common.errors import ConflictError, IntegrityError, NotFoundError, StorageError
from passmgr.common.log import get_logger
from passmgr.crypto import container as C
from passmgr.crypto import primitives as P
from passmgr.crypto import protocol as proto
from passmgr.domain.model import Account, Vault, validate_vault
from passmgr.domain.rules import now_iso
from passmgr.ports import VaultAccess, VerifyReport
from passmgr.storage.atomic import atomic_write_bytes
from passmgr.storage.lock import file_lock, lock_path_for
from passmgr.vault.keyfiles import KeyfileStore

log = get_logger("vault")
MAX_VAULT_BYTES = 256 * 1024 * 1024


def _dumps(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


@dataclass
class _Loaded:
    header: C.Header
    vk: bytes
    slot_index: int
    index: dict
    generation: int
    accounts: dict[bytes, C.Entry]
    index_entry: C.Entry


class VaultSession:
    """Vault unlocked in memory for the duration of ONE command (no persistence)."""

    def __init__(self, repo: "VaultRepository", path: Path, blob: bytes, loaded: _Loaded):
        self._repo, self._path, self._blob, self._loaded = repo, path, blob, loaded

    @property
    def is_pristine(self) -> bool:
        i = self._loaded.index
        return not i["persons"] and i["created_at"] == i["updated_at"]

    def names(self) -> dict[str, list[str]]:
        """People - > account names, without decrypting any account."""
        return {p: list(d["accounts"]) for p, d in self._loaded.index["persons"].items()}

    def read_account(self, person: str, name: str) -> Account:
        """Decrypt ONLY the required record."""
        try:
            uid = self._loaded.index["persons"][person]["accounts"][name]
        except KeyError:
            raise NotFoundError(f"Account '{name}' not found for '{person}'.") from None
        return self._repo._decrypt_account(self._loaded, uid)

    def load(self) -> Vault:
        return self._repo._load_vault(self._loaded)

    @contextmanager
    def transaction(self) -> Iterator[Vault]:
        repo, loaded = self._repo, self._loaded
        with file_lock(lock_path_for(self._path)):
            if repo._read(self._path) != self._blob:
                raise ConflictError("The vault was modified by another process: retry.")
            vault = repo._load_vault(loaded)
            yield vault  # an exception below prevents any write
            validate_vault(vault)
            result = repo._build(loaded, vault)
            if result is None:
                return
            new_blob, new_loaded = result
            atomic_write_bytes(self._path, new_blob, verify=lambda b: repo._verify_blob(b, loaded.vk))
            self._blob, self._loaded = new_blob, new_loaded
            log.info("Vault updated (generation %d)", new_loaded.generation)

    def close(self) -> None:
        self._loaded = None  # type: ignore[assignment]  # releases key references


class VaultRepository:
    def __init__(self, settings: Settings, keyfiles: KeyfileStore):
        self._s, self._keyfiles = settings, keyfiles

    # -- helper low level -----------------------------------------
    def _read(self, path: Path) -> bytes:
        path = Path(path)
        if not path.is_file():
            raise NotFoundError(f"Vault not found: {path}")
        if path.stat().st_size > MAX_VAULT_BYTES:
            raise IntegrityError("File vault too large.")
        try:
            return path.read_bytes()
        except OSError as exc:
            raise StorageError(f"Failed to read the vault ({type(exc).__name__}).") from exc

    def check_container(self, data: bytes) -> None:
        """Keyless structural verification (used to validate backups)."""
        C.parse(data, self._s.kdf_limits)

    def _decode(self, header: C.Header, entries: list[C.Entry], vk: bytes, slot_index: int) -> _Loaded:
        idx = [e for e in entries if e.kind == C.KIND_INDEX]
        if len(idx) != 1 or idx[0].rec_id != proto.INDEX_ID:
            raise IntegrityError("Missing or duplicate vault index.")
        try:
            index = json.loads(proto.open_entry(vk, header.vault_id, idx[0]))
            records = index["records"]
            expected = {bytes.fromhex(u) for u in records}
            refs = [u for p in index["persons"].values() for u in p["accounts"].values()]
            if set(refs) != set(records) or len(refs) != len(set(refs)):
                raise ValueError
            _ = index["created_at"], index["updated_at"]
        except (ValueError, KeyError, TypeError, AttributeError):
            raise IntegrityError("Vault index not valid.") from None
        accounts = {e.rec_id: e for e in entries if e.kind == C.KIND_ACCOUNT}
        if set(accounts) != expected:
            raise IntegrityError("Missing or unplanned records: vault modified.")
        for uid, meta in records.items():
            e = accounts[bytes.fromhex(uid)]
            if e.rev != meta["rev"] or proto.entry_digest(e).hex() != meta["digest"]:
                raise IntegrityError("A record does not match the index: vault modified.")
        return _Loaded(header, vk, slot_index, index, idx[0].rev, accounts, idx[0])

    def _decrypt_account(self, loaded: _Loaded, uid: str) -> Account:
        entry = loaded.accounts[bytes.fromhex(uid)]
        try:
            fields = json.loads(proto.open_entry(loaded.vk, loaded.header.vault_id, entry))
        except ValueError:
            raise IntegrityError("Record not valid.") from None
        if not isinstance(fields, dict) or not all(isinstance(v, str) for v in fields.values()):
            raise IntegrityError("Record not valid.")
        return Account(uid, fields)

    def _load_vault(self, loaded: _Loaded) -> Vault:
        i = loaded.index
        persons = {p: {a: self._decrypt_account(loaded, uid) for a, uid in d["accounts"].items()}
                   for p, d in i["persons"].items()}
        return Vault(i["created_at"], i["updated_at"], persons)

    def _verify_blob(self, blob: bytes, vk: bytes) -> None:
        """Reread the produced blob and decipher everything: nothing is declared completed without this."""
        header, entries = C.parse(blob, self._s.kdf_limits)
        loaded = self._decode(header, entries, vk, 0)
        self._load_vault(loaded)

    # -- Construction of the new state -------------------------------------
    def _build(self, loaded: _Loaded, vault: Vault) -> tuple[bytes, _Loaded] | None:
        old = loaded.index
        persons: dict = {}
        records: dict = {}
        accounts: dict[bytes, C.Entry] = {}
        for pname, accts in vault.persons.items():
            persons[pname] = {"accounts": {}}
            for aname, acc in accts.items():
                persons[pname]["accounts"][aname] = acc.uid
                payload = _dumps(acc.fields)
                phash = P.sha256(payload).hex()
                prev = old["records"].get(acc.uid)
                rid = bytes.fromhex(acc.uid)
                if prev and prev["phash"] == phash:
                    entry, meta = loaded.accounts[rid], dict(prev)
                else:
                    rev = prev["rev"] + 1 if prev else 1
                    entry = proto.seal_entry(loaded.vk, loaded.header.vault_id, C.KIND_ACCOUNT, rid, rev, payload)
                    meta = {"rev": rev, "digest": proto.entry_digest(entry).hex(), "phash": phash}
                records[acc.uid] = meta
                accounts[rid] = entry
        index = {"created_at": vault.created_at, "updated_at": vault.updated_at,
                 "persons": persons, "records": records}
        if index == old:
            return None
        gen = loaded.generation + 1
        idx_entry = proto.seal_entry(loaded.vk, loaded.header.vault_id, C.KIND_INDEX, proto.INDEX_ID, gen, _dumps(index))
        entries = [idx_entry] + [accounts[k] for k in sorted(accounts)]
        blob = C.serialize(loaded.header, entries)
        return blob, _Loaded(loaded.header, loaded.vk, loaded.slot_index, index, gen, accounts, idx_entry)

    # -- public API  ----------------------------------------------------
    def exists(self, path: Path) -> bool:
        return Path(path).exists()

    def initialize(self, access: VaultAccess) -> None:
        path = Path(access.vault_path)
        secret = self._keyfiles.read(access.keyfile_path)
        with file_lock(lock_path_for(path)):
            if path.exists():
                raise ConflictError(f"The vault already exists (I won't overwrite it): {path}")
            vid, vk = proto.new_vault_id(), proto.new_vault_key()
            slot = proto.make_slot(vid, vk, access.password, secret, self._s.kdf)
            now = now_iso()
            index = {"created_at": now, "updated_at": now, "persons": {}, "records": {}}
            entry = proto.seal_entry(vk, vid, C.KIND_INDEX, proto.INDEX_ID, 1, _dumps(index))
            blob = C.serialize(C.Header(vid, (slot,)), [entry])
            atomic_write_bytes(path, blob, exclusive=True, verify=lambda b: self._verify_blob(b, vk))
        self.verify(access)

    def open(self, access: VaultAccess) -> VaultSession:
        blob = self._read(access.vault_path)
        header, entries = C.parse(blob, self._s.kdf_limits)
        secret = self._keyfiles.read(access.keyfile_path)
        vk, slot_index = proto.unlock(header, access.password, secret)
        return VaultSession(self, Path(access.vault_path), blob, self._decode(header, entries, vk, slot_index))

    def verify(self, access: VaultAccess) -> VerifyReport:
        session = self.open(access)
        vault = session.load()  # decrypt and authenticate all records
        report = VerifyReport(len(session._loaded.header.slots), sum(len(a) for a in vault.persons.values()))
        session.close()
        return report

    # -- Credential rotation (slot) ------------------------------
    def _rewrite_slots(self, access: VaultAccess, session: VaultSession, slots: tuple[C.Slot, ...],
                       check: list[tuple[str, bytes]]) -> None:
        loaded = session._loaded
        entries = [loaded.index_entry] + [loaded.accounts[k] for k in sorted(loaded.accounts)]
        blob = C.serialize(C.Header(loaded.header.vault_id, slots), entries)

        def verify(data: bytes) -> None:
            header, _ = C.parse(data, self._s.kdf_limits)
            for pw, sec in check:  # each required credential must unlock the SAME key
                vk, _i = proto.unlock(header, pw, sec)
                if not P.constant_time_equals(vk, loaded.vk):
                    raise IntegrityError("Unlock verification failed: operation canceled.")
            self._verify_blob(data, loaded.vk)

        with file_lock(lock_path_for(Path(access.vault_path))):
            if self._read(Path(access.vault_path)) != session._blob:
                raise ConflictError("The vault was modified by another process: retry.")
            atomic_write_bytes(Path(access.vault_path), blob, verify=verify)

    def change_password(self, access: VaultAccess, new_password: str) -> None:
        session = self.open(access)
        secret = self._keyfiles.read(access.keyfile_path)
        loaded = session._loaded
        slot = proto.make_slot(loaded.header.vault_id, loaded.vk, new_password, secret, self._s.kdf)
        self._rewrite_slots(access, session, (slot,), [(new_password, secret)])
        log.info("Master password replaced")

    def add_keyfile_slot(self, access: VaultAccess, new_secret: bytes) -> None:
        """The vault accepts both the current keyfile and the new one simultaneously."""
        session = self.open(access)
        secret = self._keyfiles.read(access.keyfile_path)
        loaded = session._loaded
        current = loaded.header.slots[loaded.slot_index]
        new_slot = proto.make_slot(loaded.header.vault_id, loaded.vk, access.password, new_secret, self._s.kdf)
        self._rewrite_slots(access, session, (current, new_slot),
                            [(access.password, secret), (access.password, new_secret)])

    def drop_other_slots(self, access: VaultAccess) -> None:
        """It only keeps the slot it unlocks with current credentials."""
        session = self.open(access)
        secret = self._keyfiles.read(access.keyfile_path)
        loaded = session._loaded
        self._rewrite_slots(access, session, (loaded.header.slots[loaded.slot_index],),
                            [(access.password, secret)])
