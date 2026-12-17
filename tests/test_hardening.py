import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(sys.platform == "win32", reason="rlimit/prctl solo POSIX")
def test_core_dumps_disabled_in_fresh_process():
    code = ("import sys, resource; sys.path.insert(0, %r)\n"
            "from passmgr.platform.hardening import disable_core_dumps\n"
            "r = disable_core_dumps()\n"
            "print(r.effective, resource.getrlimit(resource.RLIMIT_CORE))\n"
            "if sys.platform.startswith('linux'):\n"
            "    import ctypes; print('dumpable', ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"
            % str(ROOT))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert "True (0, 0)" in out
    if sys.platform.startswith("linux"):
        assert "dumpable 0" in out


def test_report_never_raises():
    from passmgr.platform.hardening import disable_core_dumps
    rep = disable_core_dumps()
    assert isinstance(rep.applied, list) and isinstance(rep.failed, list)
