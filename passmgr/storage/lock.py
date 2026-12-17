"""Process-level lock on the `<vault>.lock` file: automatically released by the operating system, even in the event of a crash."""
from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path

from passmgr.common.errors import ConflictError, StorageError


def lock_path_for(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


@contextmanager
def file_lock(path: Path):
    try:
        fh = open(path, "a+b")
    except OSError as exc:
        raise StorageError(f"Unable to create lock file ({type(exc).__name__}).") from exc
    try:
        try:
            if os.name == "nt":
                import msvcrt
                if os.fstat(fh.fileno()).st_size == 0:
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ConflictError("The vault is being used by another process. Please try again shortly.") from None
        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:  # pragma: no cover
                pass
    finally:
        fh.close()