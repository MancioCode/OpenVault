"""Composition root: the ONLY place that knows concrete implementations and connects them."""
from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from typing import Any, TextIO

from passmgr.app.accounts import AccountService
from passmgr.app.generator import PasswordGeneratorService
from passmgr.app.manage import ManageService
from passmgr.app.persons import PersonService
from passmgr.app.vaults import VaultService
from passmgr.common.config import Settings
from passmgr.platform.clipboard import SystemClipboard
from passmgr.platform.prompt import ConsolePrompter
from passmgr.storage.files import FileOps
from passmgr.vault.keyfiles import KeyfileStore
from passmgr.vault.repository import VaultRepository


@dataclass
class Container:
    settings: Settings
    vaults: VaultService
    persons: PersonService
    accounts: AccountService
    manage: ManageService
    generator: PasswordGeneratorService
    prompter: Any
    clipboard: Any
    sleep: Any
    out: TextIO
    err: TextIO


def build_container(settings: Settings | None = None, prompter=None, clipboard=None,
                    out: TextIO | None = None, err: TextIO | None = None, sleep=None) -> Container:
    settings = settings or Settings()
    keyfiles = KeyfileStore()
    repo = VaultRepository(settings, keyfiles)
    files = FileOps(repo.check_container)
    return Container(settings, VaultService(repo), PersonService(), AccountService(),
                     ManageService(repo, keyfiles, files, settings), PasswordGeneratorService(settings),
                     prompter or ConsolePrompter(), clipboard or SystemClipboard(), sleep or time.sleep,
                     out or sys.stdout, err or sys.stderr)
