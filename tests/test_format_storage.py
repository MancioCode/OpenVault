import random

import pytest

from passmgr.common.errors import ConflictError, NotFoundError, ValidationError
from passmgr.formats import textformat as T
from passmgr.storage.atomic import atomic_write_bytes
from passmgr.storage.files import FileOps
from passmgr.storage.secure_delete import secure_delete

SAMPLE = """[Person: ciao]

[Account: gmail]
password = zzzz
password_changed_at = 2026-09-27T19:53:36.057494+00:00
[Account: ginoooo]
pin = 47474747474

[Person: Giorgione]

[Account: goooooo]
password = aaa
"""


def test_sample_parses():
    d = T.loads(SAMPLE)
    assert list(d) == ["ciao", "Giorgione"] and d["ciao"]["accounts"]["ginoooo"] == {"pin": "47474747474"}


def test_roundtrip_fuzz():
    rnd = random.Random(1)
    alphabet = list("ab =[]\\\n\r\t#\u2028é€ ") + ["\x00", "\x7f"]
    for _ in range(300):
        val = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 20)))
        name = "".join(rnd.choice("ab ]\\[:é") for _ in range(rnd.randint(1, 8))).strip() or "x"
        doc = {name: {"accounts": {name: {"k": val, "k 2": val}}}}
        assert T.loads(T.dumps(doc)) == doc


@pytest.mark.parametrize("text", [
    "x = 1", "[Account: a]", "[Person: p]\nx = 1", "[Person: p]\n[Person: p]",
    "[Person: p]\n[Account: a]\nk = 1\nk = 2", "[Person: p]\n[Account: a]\nk =",
    "[Person: p]\n[Account: a]\nk = \\q", "[Person: p]\n[Account: a]\nsolo testo",
    "[Person: p]\n[Account: a]\n= v", "[Foo: p]",
])
def test_invalid_files_rejected(text):
    with pytest.raises(ValidationError):
        T.loads(text)


def test_atomic_exclusive_and_cleanup(tmp_path):
    p = tmp_path / "f"
    atomic_write_bytes(p, b"a", exclusive=True)
    with pytest.raises(ConflictError):
        atomic_write_bytes(p, b"b", exclusive=True)

    def bad(_):
        raise ValueError
    with pytest.raises(ValueError):
        atomic_write_bytes(p, b"c", verify=bad)
    assert p.read_bytes() == b"a" and [x.name for x in tmp_path.iterdir()] == ["f"]


def test_secure_delete(tmp_path):
    p = tmp_path / "s.txt"
    p.write_text("secrete")
    rep = secure_delete(p)
    assert rep.removed and rep.overwritten and not p.exists() and "garantisc" in rep.warnings[0]
    with pytest.raises(NotFoundError):
        secure_delete(p)
    with pytest.raises(ValidationError):
        secure_delete(tmp_path)


def test_backup_overwrite_policy(tmp_path):
    src, dst = tmp_path / "v", tmp_path / "b"
    src.write_bytes(b"encrypted")
    dst.write_bytes(b"old")
    f = FileOps()
    r = f.backup(src, dst, lambda p: False)
    assert not r.performed and dst.read_bytes() == b"old"
    r = f.backup(src, dst, lambda p: True)
    assert r.performed and dst.read_bytes() == b"encrypted" and src.read_bytes() == b"encrypted"
    with pytest.raises(ConflictError):
        f.backup(src, src, lambda p: True)
    f2 = FileOps(lambda d: (_ for _ in ()).throw(ValidationError("no")))
    with pytest.raises(ValidationError):
        f2.backup(src, tmp_path / "n", lambda p: True)
    assert not (tmp_path / "n").exists()
