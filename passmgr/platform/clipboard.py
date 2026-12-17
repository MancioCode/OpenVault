"""Cross-platform clipboard without Python dependencies: Windows (native API via ctypes), macOS
(pbcopy/pbpaste), Termux (termux-api), Linux (wl-clipboard, xclip, xsel).
Text is ALWAYS passed via stdin, never through process arguments.
Clearing takes place inside the command process (which remains waiting): no background processes.
LIMITATIONS: clearing is best effort; if the terminal is forcibly closed before the timeout, it will not happen. Clipboard history managers
(Windows+V, Klipper, etc.), cloud synchronization, and third-party apps may have already
stored a copy. On Windows, exclusion from history/cloud synchronization is requested, but not guaranteed."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time

from passmgr.common.errors import UnsupportedError



class _CommandBackend:
    def __init__(self, name: str, copy_cmd: list[str], paste_cmd: list[str] | None):
        self.name, self._copy, self._paste = name, copy_cmd, paste_cmd

    def set(self, text: str) -> None:
        try:
            subprocess.run(self._copy, input=text.encode("utf-8"), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            raise UnsupportedError(f"Clipboard copy failed ({self.name}).") from exc

    def get(self) -> str | None:
        if not self._paste:
            return None
        try:
            r = subprocess.run(self._paste, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""


class _WindowsBackend:
    name = "Windows"
    _CF_UNICODETEXT, _GMEM_MOVEABLE = 13, 2

    def _api(self):
        import ctypes
        from ctypes import wintypes
        u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
        k32.GlobalAlloc.argtypes, k32.GlobalAlloc.restype = [wintypes.UINT, ctypes.c_size_t], ctypes.c_void_p
        k32.GlobalLock.argtypes, k32.GlobalLock.restype = [ctypes.c_void_p], ctypes.c_void_p
        k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        u32.OpenClipboard.argtypes = [wintypes.HWND]
        u32.SetClipboardData.argtypes, u32.SetClipboardData.restype = [wintypes.UINT, ctypes.c_void_p], ctypes.c_void_p
        u32.GetClipboardData.argtypes, u32.GetClipboardData.restype = [wintypes.UINT], ctypes.c_void_p
        return ctypes, u32, k32

    def _open(self, u32) -> None:
        for _ in range(10):
            if u32.OpenClipboard(None):
                return
            time.sleep(0.05)
        raise UnsupportedError("Windows clipboard is busy.")

    def set(self, text: str) -> None:
        ctypes, u32, k32 = self._api()
        data = (text + "\0").encode("utf-16-le")
        self._open(u32)
        try:
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(self._GMEM_MOVEABLE, len(data))
            ptr = k32.GlobalLock(h)
            ctypes.memmove(ptr, data, len(data))
            k32.GlobalUnlock(h)
            u32.SetClipboardData(self._CF_UNICODETEXT, h)
            if text:  # requests exclusion of the content from clipboard history and cloud synchronization
                for name in ("ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory",
                             "CanUploadToCloudClipboard"):
                    fmt = u32.RegisterClipboardFormatW(name)
                    flag = k32.GlobalAlloc(self._GMEM_MOVEABLE, 4)
                    p = k32.GlobalLock(flag)
                    ctypes.memmove(p, (b"\x01\x00\x00\x00" if name.startswith("Exclude") else bytes(4)), 4)
                    k32.GlobalUnlock(flag)
                    u32.SetClipboardData(fmt, flag)
        finally:
            u32.CloseClipboard()

    def get(self) -> str | None:
        ctypes, u32, k32 = self._api()
        self._open(u32)
        try:
            h = u32.GetClipboardData(self._CF_UNICODETEXT)
            if not h:
                return ""
            ptr = k32.GlobalLock(h)
            try:
                return ctypes.wstring_at(ptr)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()


def detect_backend():
    if os.name == "nt":
        return _WindowsBackend()
    has = shutil.which
    if sys.platform == "darwin" and has("pbcopy"):
        return _CommandBackend("macOS", ["pbcopy"], ["pbpaste"])
    if (os.environ.get("TERMUX_VERSION") or "com.termux" in os.environ.get("PREFIX", "")) \
            and has("termux-clipboard-set"):
        return _CommandBackend("Termux", ["termux-clipboard-set"], ["termux-clipboard-get"])
    if os.environ.get("WAYLAND_DISPLAY") and has("wl-copy"):
        return _CommandBackend("Wayland", ["wl-copy"], ["wl-paste", "--no-newline"])
    if has("xclip"):
        return _CommandBackend("X11/xclip", ["xclip", "-selection", "clipboard"],
                               ["xclip", "-selection", "clipboard", "-o"])
    if has("xsel"):
        return _CommandBackend("X11/xsel", ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"])
    if has("wl-copy"):
        return _CommandBackend("Wayland", ["wl-copy"], ["wl-paste", "--no-newline"])
    raise UnsupportedError("No clipboard support found. Install 'termux-api' (Termux), "
                           "'wl-clipboard' (Wayland), or 'xclip'/'xsel' (X11), "
                           "or use 'account get --show'.")


class SystemClipboard:
    def copy(self, text: str) -> None:
        detect_backend().set(text)

    def clear_if_unchanged(self, text: str) -> bool:
        """Clear the clipboard ONLY if it still contains `text` (or if its content cannot be read),
        then read it again to verify. Returns True if the clipboard appears to be empty.
        Runs inside the command process itself: no background processes."""
        backend = detect_backend()
        current = backend.get()
        if current is not None and current != text:
            return False  # the user copied something else in the meantime: leave it untouched
        backend.set("")
        after = backend.get()
        return after is None or after == ""