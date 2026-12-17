"""Vault logical model (the JSON structure after decryption).
created_at/updated_at/persons -> persons -> accounts -> flat fields + 3 metadata fields."""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Mapping

from passmgr.common.errors import ConflictError, NotFoundError, ValidationError
from passmgr.domain import rules as R


def _ordered(fields: Mapping[str, str]) -> dict[str, str]:
    user = {k: v for k, v in fields.items() if k not in R.SYSTEM_FIELDS}
    system = {k: fields[k] for k in R.SYSTEM_FIELDS if k in fields}
    return {**user, **system}


def _clean_user_fields(raw: Mapping[str, str], *, drop_empty: bool) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in raw.items():
        name = R.user_field_name(key)
        if name in out:
            raise ValidationError(f"Duplicate field: '{name}'.")
        if drop_empty and value == "":
            continue  # empty optional fields are not saved
        out[name] = R.validate_field_value(name, value)
    if len(out) > R.MAX_FIELDS - len(R.SYSTEM_FIELDS):
        raise ValidationError("Too many fields in the account.")
    return out


@dataclass
class Account:
    uid: str  # stable internal identifier (not logical data, must not go into JSON)
    fields: dict[str, str]

    @classmethod
    def create(cls, user_fields: Mapping[str, str], now: str) -> "Account":
        clean = _clean_user_fields(user_fields, drop_empty=True)
        meta = {"created_at": now, "updated_at": now, "password_changed_at": now}
        return cls(secrets.token_hex(16), _ordered({**clean, **meta}))

    @classmethod
    def from_import(cls, raw: Mapping[str, str], now: str) -> "Account":
        user = {k: v for k, v in raw.items() if k not in R.SYSTEM_FIELDS}
        fields = _clean_user_fields(user, drop_empty=False)
        for key in R.SYSTEM_FIELDS:  # existing dates are preserved; missing dates are not invented
            if key in raw:
                fields[key] = R.normalize_timestamp(raw[key])
        fields.setdefault("created_at", now)
        fields.setdefault("updated_at", now)
        return cls(secrets.token_hex(16), _ordered(fields))


@dataclass
class Vault:
    created_at: str
    updated_at: str
    persons: dict[str, dict[str, Account]] = field(default_factory=dict)

    @classmethod
    def new(cls, now: str | None = None) -> "Vault":
        now = now or R.now_iso()
        return cls(now, now)

    @property
    def is_pristine(self) -> bool:
        return not self.persons and self.created_at == self.updated_at

    # -- persons ---------------------------------------------------------
    def add_person(self, name: str, now: str | None = None) -> str:
        name = R.normalize_name(name, "Person")
        if name in self.persons:
            raise ConflictError(f"Person '{name}' already exists.")
        self.persons[name] = {}
        self.updated_at = now or R.now_iso()
        return name

    def rename_person(self, old: str, new: str, now: str | None = None) -> str:
        new = R.normalize_name(new, "Person")
        if old not in self.persons:
            raise NotFoundError(f"Person '{old}' not found.")
        if new == old:
            return new
        if new in self.persons:
            raise ConflictError(f"Person '{new}' already exists.")
        self.persons = {(new if k == old else k): v for k, v in self.persons.items()}
        self.updated_at = now or R.now_iso()
        return new

    def delete_person(self, name: str, with_accounts: bool = False, now: str | None = None) -> int:
        if name not in self.persons:
            raise NotFoundError(f"Person '{name}' not found.")
        count = len(self.persons[name])
        if count and not with_accounts:
            raise ConflictError(f"Person '{name}' has {count} accounts: deletion rejected "
                                f"without explicit consent.")
        del self.persons[name]
        self.updated_at = now or R.now_iso()
        return count

    # -- accounts ---------------------------------------------------------
    def _account(self, person: str, name: str) -> Account:
        try:
            return self.persons[person][name]
        except KeyError:
            raise NotFoundError(f"Account '{name}' not found for '{person}'.") from None

    def get_account(self, person: str, name: str) -> Account:
        return self._account(person, name)

    def add_account(self, person: str, name: str, user_fields: Mapping[str, str],
                    now: str | None = None) -> Account:
        if person not in self.persons:
            raise NotFoundError(f"Person '{person}' not found.")
        name = R.normalize_name(name, "Account")
        if name in self.persons[person]:
            raise ConflictError(f"Account '{name}' already exists for '{person}'.")
        now = now or R.now_iso()
        account = Account.create(user_fields, now)
        self.persons[person][name] = account
        self.updated_at = now
        return account

    def rename_account(self, person: str, old: str, new: str, now: str | None = None) -> str:
        account = self._account(person, old)
        new = R.normalize_name(new, "Account")
        if new == old:
            return new
        if new in self.persons[person]:
            raise ConflictError(f"Account '{new}' already exists for '{person}'.")
        now = now or R.now_iso()
        self.persons[person] = {(new if k == old else k): v for k, v in self.persons[person].items()}
        account.fields["updated_at"] = now
        self.updated_at = now
        return new

    def delete_account(self, person: str, name: str, now: str | None = None) -> None:
        self._account(person, name)
        del self.persons[person][name]
        self.updated_at = now or R.now_iso()

    def update_account(self, person: str, name: str, changes: Mapping[str, str | None],
                       now: str | None = None) -> bool:
        """changes: name -> new value, or None to delete the field.
        Returns True if something actually changed."""
        account = self._account(person, name)
        new = dict(account.fields)
        changed = pw_changed = False
        for raw_key, value in changes.items():
            key = R.user_field_name(raw_key)
            if value is None:
                if key in new:
                    del new[key]
                    changed = True
                    pw_changed |= key == R.PASSWORD_FIELD
            else:
                R.validate_field_value(key, value)
                if new.get(key) != value:
                    new[key] = value
                    changed = True
                    pw_changed |= key == R.PASSWORD_FIELD
        if not changed:
            return False
        if len(new) > R.MAX_FIELDS:
            raise ValidationError("Too many fields in the account.")
        now = now or R.now_iso()
        new["updated_at"] = now
        if pw_changed:
            new["password_changed_at"] = now
        account.fields = _ordered(new)
        self.updated_at = now
        return True

    # -- import / JSON ---------------------------------------------------
    def import_persons(self, persons: Mapping[str, Mapping], now: str | None = None) -> tuple[int, int]:
        """Validates and inserts `{person: {"accounts": {account: {field: value}}}}`.
        Rejects any collisions with existing data (no implicit merging)."""
        now = now or R.now_iso()
        staged: dict[str, dict[str, Account]] = {}
        for pname, pdata in persons.items():
            pname = R.normalize_name(pname, "Person")
            if pname in self.persons or pname in staged:
                raise ConflictError(f"Duplicate person: '{pname}'.")
            staged[pname] = {}
            for aname, fields in pdata.get("accounts", {}).items():
                aname = R.normalize_name(aname, "Account")
                if aname in staged[pname]:
                    raise ConflictError(f"Duplicate account: '{aname}' under '{pname}'.")
                try:
                    staged[pname][aname] = Account.from_import(fields, now)
                except ValidationError as exc:
                    raise ValidationError(f"[{pname} / {aname}] {exc}") from exc
        self.persons.update(staged)
        self.updated_at = now
        return len(staged), sum(len(a) for a in staged.values())

    def to_json(self) -> dict:
        return {
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "persons": {p: {"accounts": {a: dict(acc.fields) for a, acc in accts.items()}}
                        for p, accts in self.persons.items()},
        }


def validate_vault(vault: Vault) -> None:
    """Complete structural validation, performed before every write."""
    R.parse_timestamp(vault.created_at)
    R.parse_timestamp(vault.updated_at)
    uids: set[str] = set()
    for pname, accounts in vault.persons.items():
        if R.normalize_name(pname, "Person") != pname:
            raise ValidationError(f"Person name is not normalized: '{pname}'.")
        for aname, acc in accounts.items():
            if R.normalize_name(aname, "Account") != aname:
                raise ValidationError(f"Account name is not normalized: '{aname}'.")
            if acc.uid in uids or len(acc.uid) != 32:
                raise ValidationError("Invalid or duplicate internal identifier.")
            uids.add(acc.uid)
            if len(acc.fields) > R.MAX_FIELDS:
                raise ValidationError(f"[{pname} / {aname}] too many fields.")
            for key, value in acc.fields.items():
                R.validate_field_name(key)
                if key in R.SYSTEM_FIELDS:
                    R.parse_timestamp(value)
                else:
                    R.validate_field_value(key, value)
            for req in ("created_at", "updated_at"):
                if req not in acc.fields:
                    raise ValidationError(f"[{pname} / {aname}] missing system field '{req}'.")