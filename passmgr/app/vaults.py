"""Vault opening: A key derivation by command, then everything happens on the session."""
from __future__ import annotations

from passmgr.ports import SessionPort, VaultAccess, VaultStorePort


class VaultService:
    def __init__(self, store: VaultStorePort):
        self._store = store

    def open(self, access: VaultAccess) -> SessionPort:
        return self._store.open(access)
