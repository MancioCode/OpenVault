"""Disk management of the keyfile (the format is crypto/keyfile.py)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from passmgr.common.errors import ConflictError, KeyfileError, StorageError
from passmgr.crypto import keyfile as K
from passmgr.storage.atomic import atomic_replace, atomic_write_bytes
from passmgr.storage.secure_delete import secure_delete

MAX_KEYFILE_BYTES = 4096


@dataclass(frozen=True)
class StagedKeyfile:
    path: Path
    secret: bytes


class KeyfileStore:
    def read(self, path: Path) -> bytes:
        path = Path(path)
        if not path.is_file():
            raise KeyfileError(f"Keyfile not found: {path}")
        if path.stat().st_size > MAX_KEYFILE_BYTES:
            raise KeyfileError("The specified file is not a valid keyfile.")
        try:
            return K.decode(path.read_text(encoding="ascii"))
        except (UnicodeDecodeError, OSError):
            raise KeyfileError("The specified file is not a valid keyfile.") from None

    def create(self, path: Path) -> None:
        path = Path(path)
        if path.exists():
            raise ConflictError(f"The keyfile already exists (I am not overwriting it): {path}")
        secret = K.generate_secret()
        atomic_write_bytes(path, K.encode(secret).encode("ascii"), exclusive=True, sensitive=True)
        if self.read(path) != secret:
            raise StorageError("Verification of the newly created keyfile failed.")

    def staged_path(self, path: Path) -> Path:
        path = Path(path)
        return path.with_name(path.name + ".new")

    def stage_replacement(self, path: Path) -> StagedKeyfile:
        staged = self.staged_path(path)
        secret = K.generate_secret()
        atomic_write_bytes(staged, K.encode(secret).encode("ascii"), sensitive=True)
        if self.read(staged) != secret:
            raise StorageError("New keyfile verification failed.")
        return StagedKeyfile(staged, secret)

    def install(self, staged: StagedKeyfile, target: Path) -> None:
        atomic_replace(staged.path, target)
        if self.read(target) != staged.secret:
            raise StorageError("The installed keyfile does not match the generated one.")

    def discard(self, path: Path) -> None:
        path = Path(path)
        if path.exists():
            secure_delete(path)
