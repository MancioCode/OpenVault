"""Reduces the risk of a crash writing a memory image to disk (core/crash dump)
containing passwords or keys. Best effort, platform-specific:
  Linux and Termux/Android : RLIMIT_CORE=0 + prctl(PR_SET_DUMPABLE, 0)
  macOS                   : RLIMIT_CORE=0
  Windows                 : classic core dumps do not exist; Windows error reporting is disabled
                            (SetErrorMode) and the heap is excluded from reports (WerSetFlags).
LIMITATIONS: an administrator can force system dumps (e.g. LocalDumps on Windows, core_pattern
on Linux); a process with sufficient privileges can still read memory; swap and hibernation are
not covered."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

from passmgr.common.log import get_logger

log = get_logger("hardening")


@dataclass
class HardeningReport:
    applied: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)

    @property
    def effective(self) -> bool:
        return bool(self.applied)


def _posix(rep: HardeningReport) -> None:
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # soft and hard limits: cannot be raised again
        rep.applied.append("RLIMIT_CORE=0")
    except (ImportError, ValueError, OSError) as exc:
        rep.failed.append(f"RLIMIT_CORE ({type(exc).__name__})")
    if sys.platform.startswith(("linux", "android")):  # includes Termux
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
            if libc.prctl(4, 0, 0, 0, 0) == 0:  # PR_SET_DUMPABLE = 4
                rep.applied.append("PR_SET_DUMPABLE=0")
            else:
                rep.failed.append("PR_SET_DUMPABLE (errno %d)" % ctypes.get_errno())
        except (OSError, AttributeError, ImportError) as exc:
            rep.failed.append(f"PR_SET_DUMPABLE ({type(exc).__name__})")


def _windows(rep: HardeningReport) -> None:
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX = 0x1, 0x2
        k32.SetErrorMode.argtypes, k32.SetErrorMode.restype = [ctypes.c_uint], ctypes.c_uint
        previous = k32.SetErrorMode(0)
        k32.SetErrorMode(previous | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)
        rep.applied.append("SetErrorMode(NOGPFAULTERRORBOX)")
    except (OSError, AttributeError, ImportError) as exc:
        rep.failed.append(f"SetErrorMode ({type(exc).__name__})")
    try:
        import ctypes
        WER_FAULT_REPORTING_FLAG_NOHEAP = 0x1
        ctypes.windll.wer.WerSetFlags.argtypes = [ctypes.c_ulong]
        if ctypes.windll.wer.WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) == 0:  # S_OK
            rep.applied.append("WerSetFlags(NOHEAP)")
        else:
            rep.failed.append("WerSetFlags")
    except (OSError, AttributeError, ImportError) as exc:
        rep.failed.append(f"WerSetFlags ({type(exc).__name__})")


def disable_core_dumps() -> HardeningReport:
    rep = HardeningReport()
    (_windows if os.name == "nt" else _posix)(rep)
    log.debug("hardening applied=%s failed=%s", rep.applied, rep.failed)
    return rep