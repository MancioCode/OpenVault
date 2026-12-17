import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from passmgr.bootstrap import build_container
from passmgr.cli.app import run_cli
from passmgr.common.config import KdfLimits, KdfParams, Settings
from passmgr.ports import VaultAccess

FAST = Settings(kdf=KdfParams(1, 16, 1), kdf_limits=KdfLimits(min_memory_kib=8))
PW = "correct horse battery"


class FakePrompter:
    """Sequential responses; fails if the program asks for more than expected."""
    def __init__(self, answers=()):
        self.answers = list(answers)
        self.asked = []
        self.kinds = []   # "text" | "secret" | "confirm" for each prompt

    def _next(self, prompt, kind="text"):
        self.asked.append(prompt)
        self.kinds.append(kind)
        assert self.answers, f"Unexpected prompt: {prompt!r}"
        return self.answers.pop(0)

    def text(self, prompt): return self._next(prompt)
    def secret(self, prompt): return self._next(prompt, "secret")

    def confirm(self, prompt, default=False):
        a = str(self._next(prompt, "confirm")).lower()
        return default if a == "" else a in ("s", "y", "si", "yes", "true")


class FakeClipboard:
    def __init__(self): self.value = None; self.cleared = False
    def copy(self, text): self.value = text; self.cleared = False
    def clear_if_unchanged(self, text):
        if self.value == text:
            self.value = None; self.cleared = True
        return self.cleared


class Cli:
    def __init__(self, tmp):
        self.vault, self.keyfile = tmp / "v.vault", tmp / "k.key"
        self.clip = FakeClipboard()

    def run(self, *args, answers=(), global_opts=True):
        out, err = io.StringIO(), io.StringIO()
        pr = FakePrompter(answers)
        self.sleeps = []
        c = build_container(FAST, pr, self.clip, out, err, sleep=self.sleeps.append)
        self.last_prompter = pr
        argv = (["--keyfile", str(self.keyfile), "--vault", str(self.vault)] if global_opts else []) + list(args)
        rc = run_cli(argv, c)
        if rc == 0:
            assert not pr.answers, f"Unused responses: {pr.answers}"
        return rc, out.getvalue(), err.getvalue()

    def setup(self):
        assert self.run("manage", "keyfile")[0] == 0
        assert self.run("manage", "init", answers=[PW, PW])[0] == 0
        return self


@pytest.fixture
def cli(tmp_path):
    return Cli(tmp_path)


@pytest.fixture
def ready(tmp_path):
    return Cli(tmp_path).setup()


@pytest.fixture
def repo_env(tmp_path):
    from passmgr.vault.keyfiles import KeyfileStore
    from passmgr.vault.repository import VaultRepository
    ks = KeyfileStore()
    ks.create(tmp_path / "k.key")
    repo = VaultRepository(FAST, ks)
    access = VaultAccess(tmp_path / "v.vault", tmp_path / "k.key", PW)
    repo.initialize(access)
    return repo, access, ks