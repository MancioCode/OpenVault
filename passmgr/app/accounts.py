"""Account use cases (including search, browsing, and reading a field)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Mapping

from passmgr.common.errors import NotFoundError, ValidationError
from passmgr.domain import lookup, rules
from passmgr.ports import SessionPort

STANDARD_FIELDS = rules.STANDARD_FIELDS
PASSWORD_FIELD = rules.PASSWORD_FIELD
SYSTEM_FIELDS = rules.SYSTEM_FIELDS


@dataclass(frozen=True)
class AccountRef:
    person: str
    name: str


@dataclass(frozen=True)
class AccountView:
    person: str
    name: str
    fields: dict[str, str]
    password_changed_on: str | None = None   # YYYY-MM-DD (UTC), only if the account has a password
    password_age_days: int | None = None


@dataclass(frozen=True)
class AgeFilter:
    """Password not changed for at least `days` days, or changed before the date `before` (UTC)."""
    days: int | None = None
    before: date | None = None


_DMY = re.compile(r"(\d{1,2})-(\d{1,2})-(\d{4})")
_YMD = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})")


def parse_age_filter(text: str, today: date | None = None) -> AgeFilter:
    t = text.strip()
    if re.fullmatch(r"-?\d+", t):
        if int(t) < 0:
            raise ValidationError("The number of days cannot be negative.")
        return AgeFilter(days=int(t))
    if m := _DMY.fullmatch(t):
        day, month, year = (int(x) for x in m.groups())
    elif m := _YMD.fullmatch(t):
        year, month, day = (int(x) for x in m.groups())
    else:
        raise ValidationError("Unrecognized format. Use a number of days or a date "
                              "DD-MM-YYYY (or YYYY-MM-DD).")
    try:
        when = date(year, month, day)
    except ValueError:
        raise ValidationError(f"Invalid date: {t} does not exist.") from None
    if when > (today or datetime.now(timezone.utc).date()):
        raise ValidationError("The date is in the future: no password can be older (check the year).")
    return AgeFilter(before=when)


@dataclass(frozen=True)
class SearchCriteria:
    text: str | None = None                      # substring in the account or person name
    person: str | None = None
    where: tuple[tuple[str, str], ...] = ()      # (field, substring) - never on sensitive fields
    has_fields: tuple[str, ...] = ()
    password_older_than: AgeFilter | None = None
    now: datetime | None = None


@dataclass(frozen=True)
class SearchHit:
    ref: AccountRef
    password_changed_at: str | None = None
    age_days: int | None = None


@dataclass
class SearchResult:
    matches: list[SearchHit] = field(default_factory=list)
    unknown_date: list[AccountRef] = field(default_factory=list)  # passwords without password_changed_at


class AccountService:
    # -- CLI utilities ------------------------------------------------
    def validate_new_field_name(self, raw: str) -> str:
        return rules.user_field_name(raw)

    def is_sensitive(self, field_name: str) -> bool:
        return rules.is_sensitive(field_name)

    # -- resolution -----------------------------------------------------
    def resolve(self, session: SessionPort, name: str, person: str | None = None) -> AccountRef:
        p, a = lookup.resolve_account(session.names(), name, person)
        return AccountRef(p, a)

    def list(self, session: SessionPort, person: str | None = None) -> list[AccountRef]:
        names = session.names()
        persons = [lookup.resolve_person(names, person)] if person else list(names)
        return [AccountRef(p, a) for p in persons for a in names[p]]

    # -- reading (decrypts only the requested record) ------------------------
    def get(self, session: SessionPort, ref: AccountRef, now: datetime | None = None) -> AccountView:
        fields = dict(session.read_account(ref.person, ref.name).fields)
        stamp = fields.get("password_changed_at")
        if rules.PASSWORD_FIELD not in fields or stamp is None:
            return AccountView(ref.person, ref.name, fields)
        age = (now or datetime.now(timezone.utc)) - rules.parse_timestamp(stamp)
        return AccountView(ref.person, ref.name, fields, stamp[:10], age.days)

    def field_value(self, session: SessionPort, ref: AccountRef, field_name: str) -> str:
        fields = session.read_account(ref.person, ref.name).fields
        key = field_name if field_name in fields else next(
            (k for k in fields if k.casefold() == field_name.casefold()), None)
        if key is None:
            raise NotFoundError(f"Field '{field_name}' does not exist in this account.")
        return fields[key]

    # -- writing -----------------------------------------------------------
    def add(self, session: SessionPort, person: str, name: str, fields: Mapping[str, str],
            *, create_person: bool = False) -> AccountRef:
        with session.transaction() as vault:
            existing = lookup.find_person(vault.persons, person)
            if existing is None:
                if not create_person:
                    raise NotFoundError(f"Person '{person}' not found.")
                existing = vault.add_person(person)
            vault.add_account(existing, name, fields)
            return AccountRef(existing, rules.normalize_name(name, "Account"))

    def rename(self, session: SessionPort, ref: AccountRef, new_name: str) -> str:
        with session.transaction() as vault:
            return vault.rename_account(ref.person, ref.name, new_name)

    def delete(self, session: SessionPort, ref: AccountRef) -> None:
        with session.transaction() as vault:
            vault.delete_account(ref.person, ref.name)

    def update(self, session: SessionPort, ref: AccountRef, changes: Mapping[str, str | None]) -> bool:
        with session.transaction() as vault:
            return vault.update_account(ref.person, ref.name, changes)

    # -- search (decrypts all records: dates are encrypted) --------------
    def parse_age_filter(self, text: str) -> AgeFilter:
        return parse_age_filter(text)

    def search(self, session: SessionPort, criteria: SearchCriteria) -> SearchResult:
        """Result ordering: if ONLY the password age filter is present, by ascending age in days;
        in all other cases, alphabetical (person, then account, case-insensitive)."""
        vault = session.load()
        now = criteria.now or datetime.now(timezone.utc)
        age_filter = criteria.password_older_than
        for fname, _ in criteria.where:
            if rules.is_sensitive(fname):
                raise ValidationError(f"Filtering by sensitive field '{fname}' is not allowed.")
        persons = list(vault.persons)
        if criteria.person:
            persons = [lookup.resolve_person(vault.persons, criteria.person)]
        text = criteria.text.casefold() if criteria.text else None
        result = SearchResult()
        for p in persons:
            for a, acc in vault.persons[p].items():
                if text and text not in a.casefold() and text not in p.casefold():
                    continue
                if not all(_has(acc.fields, f) for f in criteria.has_fields):
                    continue
                if not all(_contains(acc.fields, f, v) for f, v in criteria.where):
                    continue
                ref = AccountRef(p, a)
                if age_filter is None:
                    result.matches.append(SearchHit(ref))
                    continue
                if rules.PASSWORD_FIELD not in acc.fields:
                    continue  # no password: the filter does not apply
                stamp = acc.fields.get("password_changed_at")
                if stamp is None:
                    result.unknown_date.append(ref)  # handled explicitly, no date is invented
                    continue
                changed = rules.parse_timestamp(stamp)
                age = now - changed
                if age_filter.days is not None:
                    selected = age >= timedelta(days=age_filter.days)
                else:
                    selected = changed.astimezone(timezone.utc).date() < age_filter.before
                if selected:
                    result.matches.append(SearchHit(ref, stamp, age.days))
        only_age = age_filter is not None and not (criteria.text or criteria.person
                                                   or criteria.where or criteria.has_fields)
        alpha = lambda r: (r.person.casefold(), r.name.casefold(), r.person, r.name)  # noqa: E731
        if only_age:
            result.matches.sort(key=lambda h: (h.age_days, *alpha(h.ref)))
        else:
            result.matches.sort(key=lambda h: alpha(h.ref))
        result.unknown_date.sort(key=alpha)
        return result


def _has(fields: Mapping[str, str], name: str) -> bool:
    return any(k.casefold() == name.casefold() for k in fields)


def _contains(fields: Mapping[str, str], name: str, needle: str) -> bool:
    return any(k.casefold() == name.casefold() and needle.casefold() in v.casefold()
               for k, v in fields.items())