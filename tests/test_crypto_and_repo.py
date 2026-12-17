import os
import struct

import pytest

from conftest import FAST, PW
from passmgr.common.config import KdfLimits, KdfParams
from passmgr.common.errors import (AuthenticationError, ConflictError, IntegrityError, KeyfileError,
                                   StorageError)
from passmgr.crypto import container as C
from passmgr.crypto import keyfile as K
from passmgr.ports import VaultAccess


def test_keyfile_format():
    s = K.generate_secret()
    assert K.decode(K.encode(s)) == s
    with pytest.raises(KeyfileError):
        K.decode(K.encode(s).replace("PMKEY1:A", "PMKEY1:B", 1) if "PMKEY1:A" in K.encode(s) else "PMKEY1:AAAA:00000000")
    with pytest.raises(KeyfileError):
        K.decode("rubbish")


def add_data(repo, access):
    s = repo.open(access)
    with s.transaction() as v:
        v.add_person("Mario")
        v.add_account("Mario", "gmail", {"password": "pw1", "username": "m"})
        v.add_account("Mario", "bank", {"password": "pw2"})
    s.close()


def test_roundtrip_and_selective_read(repo_env):
    repo, access, _ = repo_env
    add_data(repo, access)
    s = repo.open(access)
    assert s.names() == {"Mario": ["gmail", "bank"]}
    assert s.read_account("Mario", "gmail").fields["password"] == "pw1"
    assert repo.verify(access).account_count == 2


def test_wrong_password_and_keyfile_leave_vault_untouched(repo_env, tmp_path):
    repo, access, ks = repo_env
    add_data(repo, access)
    before = access.vault_path.read_bytes()
    with pytest.raises(AuthenticationError):
        repo.open(VaultAccess(access.vault_path, access.keyfile_path, "wrong wrong"))
    ks.create(tmp_path / "other.key")
    with pytest.raises(KeyfileError):
        repo.open(VaultAccess(access.vault_path, tmp_path / "other.key", PW))
    with pytest.raises(KeyfileError):
        repo.open(VaultAccess(access.vault_path, tmp_path / "missing.key", PW))
    assert access.vault_path.read_bytes() == before


def entries(repo, path):
    return C.parse(path.read_bytes(), FAST.kdf_limits)


def test_tampering_detected(repo_env):
    repo, access, _ = repo_env
    add_data(repo, access)
    path = access.vault_path
    orig = path.read_bytes()
    header, es = entries(repo, path)
    acc = [e for e in es if e.kind == C.KIND_ACCOUNT]

    def write(new_entries):
        path.write_bytes(C.serialize(header, new_entries))
        with pytest.raises(IntegrityError):
            repo.open(access)

    write([e for e in es if e is not acc[0]])                                   # record deleted
    write(es + [C.Entry(C.KIND_ACCOUNT, os.urandom(16), 1, os.urandom(12), os.urandom(40))])  # inserted
    a, b = acc
    swapped = [e for e in es if e.kind == C.KIND_INDEX] + [C.Entry(a.kind, a.rec_id, a.rev, b.nonce, b.ct), b]
    write(swapped)                                                              # substitution
    bad = C.Entry(a.kind, a.rec_id, a.rev, a.nonce, bytes([a.ct[0] ^ 1]) + a.ct[1:])
    write([e for e in es if e.kind == C.KIND_INDEX] + [bad, b])                 # bit flip
    bad_nonce = C.Entry(a.kind, a.rec_id, a.rev, bytes(12), a.ct)
    write([e for e in es if e.kind == C.KIND_INDEX] + [bad_nonce, b])           # nonce not valid
    old_rev = C.Entry(a.kind, a.rec_id, a.rev + 1, a.nonce, a.ct)
    write([e for e in es if e.kind == C.KIND_INDEX] + [old_rev, b])             # alternative revision
    path.write_bytes(orig)
    assert repo.verify(access).account_count == 2                               # the original remains valid


def test_single_record_rollback_detected(repo_env):
    repo, access, _ = repo_env
    add_data(repo, access)
    old = access.vault_path.read_bytes()
    s = repo.open(access)
    with s.transaction() as v:
        v.update_account("Mario", "gmail", {"password": "nuova"})
    new_header, new_es = entries(repo, access.vault_path)
    _, old_es = C.parse(old, FAST.kdf_limits)
    old_acc = next(e for e in old_es if e.rec_id in {x.rec_id for x in new_es} and e.kind == 2 and
                   e not in new_es)
    mixed = [old_acc if e.rec_id == old_acc.rec_id else e for e in new_es]
    access.vault_path.write_bytes(C.serialize(new_header, mixed))
    with pytest.raises(IntegrityError):
        repo.open(access)


@pytest.mark.parametrize("mutate", [
    lambda b: b[:10], lambda b: b"XXXXX" + b[5:], lambda b: b + b"x",
    lambda b: b[:5] + struct.pack(">H", 9) + b[7:],
])
def test_malformed_files(repo_env, mutate):
    repo, access, _ = repo_env
    access.vault_path.write_bytes(mutate(access.vault_path.read_bytes()))
    with pytest.raises(Exception) as e:
        repo.open(access)
    assert type(e.value).__name__ in ("IntegrityError", "UnsupportedError")


def test_malicious_kdf_params_rejected(repo_env):
    repo, access, _ = repo_env
    h, es = entries(repo, access.vault_path)
    s = h.slots[0]
    evil = C.Slot(s.salt, KdfParams(3, 64 * 1024 * 1024, 1), s.kc, s.nonce, s.wrapped)  # 64 GiB
    access.vault_path.write_bytes(C.serialize(C.Header(h.vault_id, (evil,)), es))
    with pytest.raises(IntegrityError):
        repo.open(access)


def test_transaction_failure_changes_nothing(repo_env):
    repo, access, _ = repo_env
    before = access.vault_path.read_bytes()
    s = repo.open(access)
    with pytest.raises(RuntimeError):
        with s.transaction() as v:
            v.add_person("X")
            raise RuntimeError
    with pytest.raises(Exception):
        with s.transaction() as v:  # Invalid data: rejected before writing
            v.add_person("Y")
            v.persons["Y"]["a"] = None
    assert access.vault_path.read_bytes() == before


def test_interrupted_write_keeps_vault_valid(repo_env, monkeypatch):
    repo, access, _ = repo_env
    add_data(repo, access)
    before = access.vault_path.read_bytes()

    def boom(*a, **k):
        raise OSError("disco pieno")
    s = repo.open(access)
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(StorageError):
        with s.transaction() as v:
            v.add_person("Nuova")
    monkeypatch.undo()
    assert access.vault_path.read_bytes() == before
    assert not [p for p in access.vault_path.parent.iterdir() if p.name.endswith(".tmp")]
    assert repo.verify(access).account_count == 2


def test_concurrent_modification_refused(repo_env):
    repo, access, _ = repo_env
    s1, s2 = repo.open(access), repo.open(access)
    with s1.transaction() as v:
        v.add_person("A")
    with pytest.raises(ConflictError):
        with s2.transaction() as v:
            v.add_person("B")


def test_change_password(repo_env):
    repo, access, _ = repo_env
    add_data(repo, access)
    repo.change_password(access, "new long password")
    with pytest.raises(AuthenticationError):
        repo.open(access)
    new = VaultAccess(access.vault_path, access.keyfile_path, "new long password")
    assert repo.verify(new).account_count == 2


def test_keyfile_rotation_is_recoverable_at_every_step(repo_env):
    from passmgr.crypto import keyfile as K
    repo, access, ks = repo_env
    add_data(repo, access)
    old_secret = ks.read(access.keyfile_path)
    staged = ks.stage_replacement(access.keyfile_path)
    repo.add_keyfile_slot(access, staged.secret)           # Break here: both work
    assert repo.verify(access).slot_count == 2
    both = VaultAccess(access.vault_path, staged.path, PW)
    assert repo.verify(both).account_count == 2
    ks.install(staged, access.keyfile_path)                # Break here: both work
    assert ks.read(access.keyfile_path) != old_secret
    assert repo.verify(access).account_count == 2
    repo.drop_other_slots(access)
    assert repo.verify(access).slot_count == 1
