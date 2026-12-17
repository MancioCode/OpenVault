"""Operations on non-encrypted files (backup, text, deletion): no knowledge of the
vault format. Backup structural verification is injected externally."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from passmgr.common.errors import ConflictError, NotFoundError, StorageError, ValidationError
from passmgr.storage.atomic import atomic_write_bytes
from passmgr.storage.secure_delete import DeleteReport, secure_delete

MAX_TEXT_BYTES = 64 * 1024 * 1024


@dataclass
class BackupResult:
    destination: Path
    performed: bool
    sha256: str | None = None


class FileOps:
    def __init__(self, backup_verifier: Callable[[bytes], None] | None = None):
        self._verifier = backup_verifier

    def backup(self, src: Path, dst: Path, confirm_overwrite: Callable[[Path], bool]) -> BackupResult:
        src, dst = Path(src), Path(dst)
        if not src.is_file():
            raise NotFoundError(f"Source file not found: {src}")
        if dst.is_dir():
            dst = dst / src.name
        if not dst.parent.is_dir():
            raise StorageError(f"Destination directory does not exist: {dst.parent}")
        if dst.exists():
            if dst.samefile(src):
                raise ConflictError("The destination is the same as the source file.")
            if not confirm_overwrite(dst):
                return BackupResult(dst, performed=False)
        data = src.read_bytes()
        atomic_write_bytes(dst, data, verify=self._verifier)
        digest = hashlib.sha256(data).hexdigest()
        if hashlib.sha256(dst.read_bytes()).hexdigest() != digest:
            raise StorageError("Backup verification failed: the copy differs from the original.")
        return BackupResult(dst, performed=True, sha256=digest)

    def write_text(self, path: Path, text: str, confirm_overwrite: Callable[[Path], bool],
                   *, sensitive: bool = True) -> bool:
        path = Path(path)
        if path.is_dir():
            raise ValidationError("The destination is a directory: specify a file name.")
        if path.exists() and not confirm_overwrite(path):
            return False
        atomic_write_bytes(path, text.encode("utf-8"), sensitive=sensitive)
        return True

    def read_text(self, path: Path) -> str:
        path = Path(path)
        if not path.is_file():
            raise NotFoundError(f"File not found: {path}")
        if path.stat().st_size > MAX_TEXT_BYTES:
            raise ValidationError("File is too large.")
        try:
            return path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            raise ValidationError("The file is not valid UTF-8 text.") from None

    def secure_delete(self, path: Path, overwrite: bool = True) -> DeleteReport:
        return secure_delete(path, overwrite=overwrite)