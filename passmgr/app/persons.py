"""Use cases for persons. No direct I/O: operates on an already unlocked session."""
from __future__ import annotations

from dataclasses import dataclass

from passmgr.domain import lookup
from passmgr.ports import SessionPort


@dataclass(frozen=True)
class PersonSummary:
    name: str
    account_count: int


class PersonService:
    def list(self, session: SessionPort) -> list[PersonSummary]:
        return [PersonSummary(p, len(a)) for p, a in session.names().items()]

    def find(self, session: SessionPort, name: str) -> str | None:
        return lookup.find_person(session.names(), name)

    def describe(self, session: SessionPort, name: str) -> PersonSummary:
        canonical = lookup.resolve_person(session.names(), name)
        return PersonSummary(canonical, len(session.names()[canonical]))

    def add(self, session: SessionPort, name: str) -> str:
        with session.transaction() as vault:
            return vault.add_person(name)

    def rename(self, session: SessionPort, name: str, new_name: str) -> str:
        with session.transaction() as vault:
            canonical = lookup.resolve_person(vault.persons, name)
            return vault.rename_person(canonical, new_name)

    def delete(self, session: SessionPort, name: str, with_accounts: bool = False) -> int:
        """Rejects deletion if accounts exist, unless with_accounts=True (explicit consent)."""
        with session.transaction() as vault:
            canonical = lookup.resolve_person(vault.persons, name)
            return vault.delete_person(canonical, with_accounts)