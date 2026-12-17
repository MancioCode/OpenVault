"""Management use cases: init, backup, export/import, credential changes, verification, deletion.
File operations are handled by FilePort/KeyfilePort; cryptography is handled by VaultStorePort."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from passmgr.common.config import Settings
from passmgr.common.errors import ConflictError, ValidationError
from passmgr.domain.model import Vault
from passmgr.formats import textformat
from passmgr.ports import FilePort, KeyfilePort, SessionPort, VaultAccess, VaultStorePort, VerifyReport


@dataclass(frozen=True)
class ImportSummary:
    persons: int
    accounts: int


class ManageService:
    def __init__(self, vaults: VaultStorePort, keyfiles: KeyfilePort, files: FilePort, settings: Settings):
        self._vaults, self._keyfiles, self._files, self._s = vaults, keyfiles, files, settings

    def check_master_password(self, password: str) -> None:
        if len(password) < self._s.min_master_password_length:
            raise ValidationError(f"The master password must contain at least "
                                  f"{self._s.min_master_password_length} characters.")
        if len(set(password)) < 4:
            raise ValidationError("The master password is too repetitive.")

    def create_keyfile(self, keyfile: Path) -> None:
        self._keyfiles.create(keyfile)

    def init(self, access: VaultAccess) -> None:
        self.check_master_password(access.password)
        self._vaults.initialize(access)

    def backup(self, vault: Path, dest: Path, confirm_overwrite: Callable[[Path], bool]):
        """Copies the encrypted file without decrypting or modifying it; verifies the copy."""
        return self._files.backup(vault, dest, confirm_overwrite)

    def export(self, session: SessionPort, dest: Path, confirm_overwrite: Callable[[Path], bool]) -> bool:
        text = textformat.dumps(session.load().to_json()["persons"])
        return self._files.write_text(dest, text, confirm_overwrite, sensitive=True)

    def import_(self, session: SessionPort, source: Path) -> ImportSummary:
        parsed = textformat.loads(self._files.read_text(source))  # complete syntactic validation
        Vault.new().import_persons(parsed)                        # complete semantic validation
        with session.transaction() as vault:
            if not vault.is_pristine:
                raise ConflictError("Import is allowed only into a newly created and empty vault.")
            persons, accounts = vault.import_persons(parsed)
        return ImportSummary(persons, accounts)

    def change_master(self, access: VaultAccess, new_password: str) -> VerifyReport:
        self.check_master_password(new_password)
        if new_password == access.password:
            raise ValidationError("The new master password matches the current one.")
        self._vaults.change_password(access, new_password)  # verifies unlocking before replacing
        return self._vaults.verify(VaultAccess(access.vault_path, access.keyfile_path, new_password))

    def change_keyfile(self, access: VaultAccess) -> VerifyReport:
        """Recoverable procedure: at every moment at least one keyfile (old or new) can open the vault.
          1 writes the new keyfile to <keyfile>.new;  2 the vault accepts both old AND new (verified);
          3 atomically replaces the keyfile;          4 the vault accepts only the new one (verified);
          5 final unlock using the installed keyfile."""
        keyfile = Path(access.keyfile_path)
        leftover = self._keyfiles.staged_path(keyfile)
        self._vaults.open(access).close()            # authenticates using current credentials
        self._keyfiles.discard(leftover)             # leftover from an interrupted operation, never installed
        staged = self._keyfiles.stage_replacement(keyfile)
        try:
            self._vaults.add_keyfile_slot(access, staged.secret)
            self._keyfiles.install(staged, keyfile)
        except BaseException:
            self._keyfiles.discard(staged.path)      # the old keyfile remains valid
            raise
        self._vaults.drop_other_slots(access)
        return self._vaults.verify(access)

    def verify(self, access: VaultAccess) -> VerifyReport:
        return self._vaults.verify(access)

    def secure_delete(self, path: Path, overwrite: bool = True):
        return self._files.secure_delete(path, overwrite)