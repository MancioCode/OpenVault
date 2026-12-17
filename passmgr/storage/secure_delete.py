"""Deletion of sensitive files, reusable by any module.
DECLARED LIMITATION: on SSDs, flash/USB storage, copy-on-write filesystems (btrfs, APFS, ZFS),
journaling filesystems, snapshots, or network drives, overwriting does NOT guarantee physical data erasure."""
from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from passmgr.common.errors import NotFoundError, StorageError, ValidationError

LIMITATION = ("Warning: on SSDs, flash/USB storage, copy-on-write filesystems, or systems with snapshots, "
              "overwriting does not guarantee physical data erasure.")


@dataclass
class DeleteReport:
    path: Path
    removed: bool = False
    overwritten: bool = False
    warnings: list[str] = field(default_factory=lambda: [LIMITATION])


def secure_delete(path: str | Path, *, overwrite: bool = True, passes: int = 1,
                  chunk: int = 1 << 20) -> DeleteReport:
    p = Path(path)
    if p.is_symlink():
        raise ValidationError("Refusing to delete a symbolic link: specify the actual file.")
    if not p.exists():
        raise NotFoundError(f"File not found: {p}")
    if not p.is_file():
        raise ValidationError("Only regular files can be deleted.")
    report = DeleteReport(p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    if overwrite:
        try:
            size = p.stat().st_size
            digest = hashlib.sha256()
            with open(p, "r+b") as fh:
                for _ in range(max(1, passes)):
                    digest = hashlib.sha256()
                    fh.seek(0)
                    left = size
                    while left > 0:
                        block = os.urandom(min(chunk, left))
                        digest.update(block)
                        fh.write(block)
                        left -= len(block)
                    fh.flush()
                    os.fsync(fh.fileno())
            check = hashlib.sha256()
            with open(p, "rb") as fh:
                while block := fh.read(chunk):
                    check.update(block)
            if check.digest() == digest.digest():
                report.overwritten = True
            else:
                report.warnings.append("Read-back verification after overwriting failed.")
        except OSError as exc:
            report.warnings.append(f"Overwriting failed ({type(exc).__name__}): "
                                   f"only ordinary deletion was performed.")
    target = p
    try:  # hides the original filename (best effort)
        target = p.with_name(f".del-{secrets.token_hex(6)}")
        os.replace(p, target)
    except OSError:
        target = p
    try:
        os.unlink(target)
    except OSError as exc:
        raise StorageError(f"Unable to delete file: {type(exc).__name__}.") from exc
    if p.exists() or target.exists():
        raise StorageError("The file is still present after deletion.")
    report.removed = True
    return report