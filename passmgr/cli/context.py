"""Context passed to commands: global options, services, and I/O. Commands do not know about
encryption, files, or the data model: they only call application services."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from passmgr.common.errors import AmbiguousError, UsageError
from passmgr.ports import VaultAccess


@dataclass
class CommandContext:
    c: Any                      # service container (see bootstrap.Container)
    keyfile: Path | None
    vault: Path | None

    # -- I/O -------------------------------------------------------------
    def say(self, message: str = "") -> None:
        print(message, file=self.c.out)

    def warn(self, message: str) -> None:
        print(message, file=self.c.err)

    @property
    def ask(self):
        return self.c.prompter

    # -- paths and credentials -------------------------------------------
    def keyfile_path(self) -> Path:
        if self.keyfile is None:
            raise UsageError("The --keyfile option is required for this command.")
        return self.keyfile

    def vault_path(self) -> Path:
        if self.vault is None:
            raise UsageError("The --vault option is required for this command.")
        return self.vault

    def access(self, password: str | None = None) -> VaultAccess:
        if password is None:
            password = self.ask.secret("Master password: ")
        return VaultAccess(self.vault_path(), self.keyfile_path(), password)

    @contextmanager
    def session(self) -> Iterator[Any]:
        """Prompts for the master password and unlocks ONCE; no session survives the command."""
        session = self.c.vaults.open(self.access())
        try:
            yield session
        finally:
            session.close()

    def resolve_account(self, session, name: str, person: str | None):
        """If the name is not unique, asks for the person (never makes an arbitrary choice)."""
        try:
            return self.c.accounts.resolve(session, name, person)
        except AmbiguousError as exc:
            owners = sorted({p for p, _ in exc.candidates})
            if person or len(owners) < 2:
                raise
            self.say(f"The name '{name}' exists for multiple people: {', '.join(owners)}.")
            chosen = self.ask.text("Specify the person: ")
            return self.c.accounts.resolve(session, name, chosen)