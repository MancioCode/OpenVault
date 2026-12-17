"""Data model rules: reserved fields, names, dates. No external dependencies."""
from __future__ import annotations

import unicodedata
from datetime import datetime, timezone

from passmgr.common.errors import ValidationError

SYSTEM_FIELDS = ("created_at", "updated_at", "password_changed_at")
STANDARD_FIELDS = ("username", "email", "password", "notes")
PASSWORD_FIELD = "password"
SENSITIVE_FIELDS = ("password", "pin")
MAX_NAME = 100
MAX_FIELD_NAME = 64
MAX_VALUE = 65536
MAX_FIELDS = 200
_SYSTEM_CF = frozenset(f.casefold() for f in SYSTEM_FIELDS)
_BAD_CATEGORIES = ("Cc", "Cs", "Zl", "Zp")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_timestamp(value: object) -> datetime:
    try:
        dt = datetime.fromisoformat(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("Invalid date: expected ISO 8601 with timezone.") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError("Invalid date: missing timezone.")
    return dt


def normalize_timestamp(value: object) -> str:
    return parse_timestamp(value).astimezone(timezone.utc).isoformat()


def _has_bad_chars(text: str) -> bool:
    return any(unicodedata.category(c) in _BAD_CATEGORIES for c in text)


def is_sensitive(field_name: str) -> bool:
    return field_name.casefold() in SENSITIVE_FIELDS


def normalize_name(raw: object, what: str) -> str:
    """Person/account name: NFC, no leading or trailing spaces, no control characters.
    Uppercase and lowercase are significant (search ignores them, see lookup)."""
    if not isinstance(raw, str):
        raise ValidationError(f"{what}: invalid value.")
    name = unicodedata.normalize("NFC", raw).strip()
    if not name:
        raise ValidationError(f"{what}: name cannot be empty.")
    if len(name) > MAX_NAME:
        raise ValidationError(f"{what}: name too long (max {MAX_NAME}).")
    if _has_bad_chars(name):
        raise ValidationError(f"{what}: name contains control characters.")
    return name


def validate_field_name(name: object) -> str:
    if not isinstance(name, str) or not name:
        raise ValidationError("Invalid field name.")
    if name in SYSTEM_FIELDS:
        return name
    if name != name.strip() or unicodedata.normalize("NFC", name) != name:
        raise ValidationError(f"Invalid field name: '{name}'.")
    if len(name) > MAX_FIELD_NAME or "=" in name or name[0] in "[#" or _has_bad_chars(name):
        raise ValidationError(f"Invalid field name: '{name}'.")
    if name.casefold() in _SYSTEM_CF:
        raise ValidationError(f"The name '{name}' is reserved for the system.")
    return name


def user_field_name(raw: object) -> str:
    """Name of a user-defined field: system fields are forbidden."""
    if not isinstance(raw, str):
        raise ValidationError("Invalid field name.")
    name = unicodedata.normalize("NFC", raw).strip()
    if name in SYSTEM_FIELDS:
        raise ValidationError(f"The field '{name}' is managed automatically.")
    return validate_field_name(name)


def validate_field_value(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"Field '{name}': value must be text.")
    if value == "":
        raise ValidationError(f"Field '{name}': empty value not allowed (use deletion).")
    if len(value) > MAX_VALUE:
        raise ValidationError(f"Field '{name}': value too long.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(f"Field '{name}': invalid characters.") from exc
    return value