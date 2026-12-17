"""Atomic write: temporary file -> fsync -> verification -> os.replace -> fsync directory.
Never leaves a partially written file: either the old content remains or the new, already verified content is in place."""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Callable

from passmgr.common.errors import ConflictError, StorageError
from passmgr.storage.secure_delete import secure_delete


def fsync_dir(directory: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _discard(tmp: Path, sensitive: bool) -> None:
    try:
        if sensitive:
            secure_delete(tmp)
        else:
            tmp.unlink(missing_ok=True)
    except Exception:  # pragma: no cover - best-effort cleanup
        pass


def atomic_write_bytes(path: str | Path, data: bytes, *, mode: int = 0o600,
                       verify: Callable[[bytes], None] | None = None,
                       sensitive: bool = False, exclusive: bool = False) -> None:
    path = Path(path)
    parent = path.parent
    if not parent.is_dir():
        raise StorageError(f"Destination directory does not exist: {parent}")
    if exclusive and path.exists():
        raise ConflictError(f"File already exists: {path}")
    tmp = parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if tmp.read_bytes() != data:
            raise StorageError("Write verification failed: the temporary file does not match.")
        if verify is not None:
            verify(data)
        os.replace(tmp, path)
    except OSError as exc:
        _discard(tmp, sensitive)
        raise StorageError(f"Disk write error ({type(exc).__name__}).") from exc
    except BaseException:
        _discard(tmp, sensitive)
        raise
    fsync_dir(parent)


def atomic_replace(src: str | Path, dst: str | Path) -> None:
    try:
        os.replace(src, dst)
    except OSError as exc:
        raise StorageError(f"File replacement failed ({type(exc).__name__}).") from exc
    fsync_dir(Path(dst).parent)