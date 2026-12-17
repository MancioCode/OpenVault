"""Text format for import/export (UTF-8, LF line endings). Formal rules (see docs):

  # comment                    blank lines and lines starting with '#' are ignored
  [Person: name]               opens a person (name with escaping)
  [Account: name]               opens an account belonging to the current person (name with escaping)
  field = value                field of the current account; the separator is the FIRST '='
                                (field names cannot contain '=')
Escaping in names and values:  \\\\  \\n  \\r  \\t  \\s (space)  \\]  \\uXXXX
Leading/trailing spaces in values are always written as \\s; when reading, raw surrounding
whitespace is ignored. Empty values, duplicates, and misplaced lines are errors (with line number).
The entire file must be validated BEFORE modifying the vault; it contains passwords in plaintext."""
from __future__ import annotations

import re
import unicodedata
from typing import Mapping

from passmgr.common.errors import ValidationError
from passmgr.domain import rules as R

HEADER = ("# passmgr export v1\n"
          "# WARNING: this file contains passwords in plaintext. Keep it safe and delete it\n"
          "# using 'manage secure-delete' when it is no longer needed.\n")
_HDR = re.compile(r"^\[(Person|Account): ?(.*)\]$")
_ESC = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_SIMPLE = {"\\": "\\", "n": "\n", "r": "\r", "t": "\t", "s": " ", "]": "]"}


def escape(value: str, *, header: bool = False) -> str:
    out = []
    for ch in value:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            out.append(f"\\u{ord(ch):04x}")
        elif header and ch == "]":
            out.append("\\]")
        else:
            out.append(ch)
    s = "".join(out)
    core = s.strip(" ")
    if not core:
        return "\\s" * len(s)
    return "\\s" * (len(s) - len(s.lstrip(" "))) + core + "\\s" * (len(s) - len(s.rstrip(" ")))


def unescape(raw: str, line: int) -> str:
    out, i = [], 0
    while i < len(raw):
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1:i + 2]
        if nxt in _SIMPLE and nxt:
            out.append(_SIMPLE[nxt])
            i += 2
        elif nxt == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", raw[i + 2:i + 6] or ""):
            out.append(chr(int(raw[i + 2:i + 6], 16)))
            i += 6
        else:
            raise ValidationError(f"Line {line}: invalid escape sequence.")
    return "".join(out)


def dumps(persons: Mapping[str, Mapping]) -> str:
    """`persons` = logical object {person: {"accounts": {account: {field: value}}}}."""
    parts = [HEADER]
    for pname, pdata in persons.items():
        parts.append(f"\n[Person: {escape(pname, header=True)}]\n")
        for aname, fields in pdata["accounts"].items():
            parts.append(f"\n[Account: {escape(aname, header=True)}]\n")
            for key, value in fields.items():
                parts.append(f"{key} = {escape(value)}\n")
    return "".join(parts)


def loads(text: str) -> dict[str, dict]:
    """Parses and validates the syntax of the entire file; semantic validation is handled by the domain."""
    persons: dict[str, dict] = {}
    person: dict | None = None
    account: dict | None = None
    for lineno, raw in enumerate(re.split(r"\r\n|\n", text), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if any(unicodedata.category(c) in ("Cc",) for c in line):
            raise ValidationError(f"Line {lineno}: control character not allowed.")
        m = _HDR.match(line)
        if m:
            kind, name = m.group(1), unescape(m.group(2), lineno)
            try:
                name = R.normalize_name(name, kind)
            except ValidationError as exc:
                raise ValidationError(f"Line {lineno}: {exc}") from None
            if kind == "Person":
                if name in persons:
                    raise ValidationError(f"Line {lineno}: duplicate person '{name}'.")
                person = persons[name] = {"accounts": {}}
                account = None
            else:
                if person is None:
                    raise ValidationError(f"Line {lineno}: [Account] before any [Person].")
                if name in person["accounts"]:
                    raise ValidationError(f"Line {lineno}: duplicate account '{name}'.")
                account = person["accounts"][name] = {}
            continue
        if line.startswith("["):
            raise ValidationError(f"Line {lineno}: invalid section header.")
        if account is None:
            raise ValidationError(f"Line {lineno}: field outside an [Account] section.")
        key, sep, rest = line.partition("=")
        if not sep:
            raise ValidationError(f"Line {lineno}: expected 'field = value'.")
        key = key.rstrip()
        try:
            R.validate_field_name(key)
        except ValidationError as exc:
            raise ValidationError(f"Line {lineno}: {exc}") from None
        value = unescape(rest.strip(" \t"), lineno)
        if value == "":
            raise ValidationError(f"Line {lineno}: empty value for '{key}' (omit the field).")
        if key in account:
            raise ValidationError(f"Line {lineno}: duplicate field '{key}'.")
        account[key] = value
    return persons