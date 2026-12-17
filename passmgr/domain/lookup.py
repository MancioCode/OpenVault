"""Name resolution in queries. Rule: for identical names, the exact match
(including uppercase/lowercase) takes precedence; otherwise, uppercase/lowercase
is ignored. If more than one candidate remains, AmbiguousError is raised:
a choice is never made arbitrarily."""
from __future__ import annotations

import unicodedata
from typing import Iterable, Mapping

from passmgr.common.errors import AmbiguousError, NotFoundError


def _norm(q: str) -> str:
    return unicodedata.normalize("NFC", q).strip()


def _pick(items: list, key, query: str) -> list:
    exact = [i for i in items if key(i) == query]
    if exact:
        return exact
    cf = query.casefold()
    return [i for i in items if key(i).casefold() == cf]


def resolve_person(names: Iterable[str], query: str) -> str:
    q = _norm(query)
    found = _pick(list(names), lambda n: n, q)
    if not found:
        raise NotFoundError(f"Person '{q}' not found.")
    if len(found) > 1:
        raise AmbiguousError(f"'{q}' matches multiple persons: {', '.join(found)}.",
                             [(p, "") for p in found])
    return found[0]


def find_person(names: Iterable[str], query: str) -> str | None:
    try:
        return resolve_person(names, query)
    except NotFoundError:
        return None


def resolve_account(index: Mapping[str, Iterable[str]], query: str,
                    person: str | None = None) -> tuple[str, str]:
    q = _norm(query)
    persons = [resolve_person(index, person)] if person else list(index)
    pairs = [(p, a) for p in persons for a in index[p]]
    found = _pick(pairs, lambda pa: pa[1], q)
    if not found:
        raise NotFoundError(f"Account '{q}' not found.")
    if len(found) > 1:
        owners = sorted({p for p, _ in found})
        hint = ("Specify the person with --person." if len(owners) > 1
                else "Multiple accounts differ only in uppercase/lowercase: use the exact name.")
        raise AmbiguousError(f"The name '{q}' is not unique (persons: {', '.join(owners)}). {hint}", found)
    return found[0]