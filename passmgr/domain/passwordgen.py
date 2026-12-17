"""Password generator using CSPRNG (`secrets`) and requirement validation."""
from __future__ import annotations

import secrets
import string

from passmgr.common.errors import ValidationError

SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/~"
MAX_LENGTH = 1024


def generate(length: int, *, lower: bool = True, upper: bool = True,
             digits: bool = True, symbols: bool = True) -> str:
    sets = [s for flag, s in ((lower, string.ascii_lowercase), (upper, string.ascii_uppercase),
                              (digits, string.digits), (symbols, SYMBOLS)) if flag]
    if not sets:
        raise ValidationError("Select at least one character category.")
    if not isinstance(length, int) or length < len(sets) or length > MAX_LENGTH:
        raise ValidationError(f"Invalid length (from {len(sets)} to {MAX_LENGTH}).")
    pool = "".join(sets)
    chars = [secrets.choice(s) for s in sets] + [secrets.choice(pool) for _ in range(length - len(sets))]
    secrets.SystemRandom().shuffle(chars)
    pwd = "".join(chars)
    if len(pwd) != length or not all(any(c in s for c in pwd) for s in sets):
        raise ValidationError("The generated password does not meet the requirements.")  # should never happen
    return pwd