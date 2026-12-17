"""Console adapter for user input. Password with hidden input (getpass: Windows, Linux, macOS, Termux)."""
from __future__ import annotations

import getpass

from passmgr.common.errors import CancelledError

_YES = {"s", "si", "sì", "y", "yes"}


class ConsolePrompter:
    def text(self, prompt: str) -> str:
        try:
            return input(prompt).strip()
        except EOFError:
            raise CancelledError("Input completed before completion.") from None

    def secret(self, prompt: str) -> str:
        try:
            return getpass.getpass(prompt)
        except EOFError:
            raise CancelledError("Input completed before completion.") from None

    def confirm(self, prompt: str, default: bool = False) -> bool:
        suffix = " [Y/n] " if default else " [y/N] "
        answer = self.text(prompt + suffix).lower()
        return default if not answer else answer in _YES
