"""Password generation service (encapsulates the domain generator)."""
from __future__ import annotations

from passmgr.common.config import Settings
from passmgr.domain import passwordgen


class PasswordGeneratorService:
    def __init__(self, settings: Settings):
        self.default_length = settings.generated_password_length

    def generate(self, length: int, *, lower: bool = True, upper: bool = True,
                 digits: bool = True, symbols: bool = True) -> str:
        return passwordgen.generate(length, lower=lower, upper=upper, digits=digits, symbols=symbols)
