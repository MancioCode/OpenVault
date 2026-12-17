"""CENTRAL command placement. To move a command, simply change the line HERE:
    "account.copy": (None, "copy")       -> becomes a main command: vault copy gmail
    "account.search": ("manage", "find") -> moves to the manage group with a different name
The command logic does not change. Commands not listed remain where the registry declared them."""
from __future__ import annotations

GROUPS = {
    "person": "Operations on people.",
    "account": "Account operations: search, browsing, and copying data.",
    "manage": "Vault initialization and maintenance, master credentials, and auxiliary tools.",
}

LAYOUT: dict[str, tuple[str | None, str]] = {
    "person.add": ("person", "add"),
    "person.list": ("person", "list"),
    "person.rename": ("person", "rename"),
    "person.delete": ("person", "delete"),
    "account.add": ("account", "add"),
    "account.edit": ("account", "edit"),
    "account.list": ("account", "list"),
    "account.rename": ("account", "rename"),
    "account.delete": ("account", "delete"),
    "account.search": ("account", "search"),
    "account.copy": ("account", "copy"),
    "account.get": ("account", "get"),
    "manage.keyfile": ("manage", "keyfile"),
    "manage.init": ("manage", "init"),
    "manage.backup": ("manage", "backup"),
    "manage.import": ("manage", "import"),
    "manage.export": ("manage", "export"),
    "manage.verify": ("manage", "verify"),
    "manage.secure-delete": ("manage", "secure-delete"),
    "manage.change-master": ("manage", "change-master"),
    "manage.change-keyfile": ("manage", "change-keyfile"),
}