"""Central command registry: each command declares its name, description, parameters, group, and
function. The parser and help are GENERATED from here; the final position is determined by cli/layout.py."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from passmgr.common.errors import UsageError


class ArgParser(argparse.ArgumentParser):
    def error(self, message: str):  # noqa: D401 - argparse calls sys.exit: we convert it into our own error
        raise UsageError(message)


@dataclass(frozen=True)
class Param:
    name: str                      # "name" (positional) or "--option"
    help: str
    type: str = "str"              # str | int | flag
    default: Any = None
    required: bool = False
    metavar: str | None = None
    multiple: bool = False
    optional_value: bool = False   # "--option" alone uses `const`; the value is always a list
    const: str | None = None

    @property
    def positional(self) -> bool:
        return not self.name.startswith("-")

    @property
    def dest(self) -> str:
        return self.name.lstrip("-").replace("-", "_")

    def add_to(self, parser: argparse.ArgumentParser) -> None:
        conv = int if self.type == "int" else str
        if self.type == "flag":
            parser.add_argument(self.name, dest=self.dest, action="store_true")
        elif self.positional:
            parser.add_argument(self.name, type=conv, nargs=None if self.required else "?", default=self.default)
        elif self.optional_value:
            parser.add_argument(self.name, dest=self.dest, type=conv, nargs="?", const=self.const,
                                default=[], action="append", metavar=self.metavar)
        else:
            parser.add_argument(self.name, dest=self.dest, type=conv, required=self.required,
                                default=[] if self.multiple else self.default,
                                action="append" if self.multiple else "store", metavar=self.metavar)


@dataclass(frozen=True)
class CommandSpec:
    group: str | None              # default group (can be overridden by layout.LAYOUT)
    name: str
    description: str
    handler: Callable[..., int | None]
    params: tuple[Param, ...] = ()
    examples: tuple[str, ...] = ()  # '{cmd}' = command path in the current position
    needs_vault: bool = True
    needs_keyfile: bool = True

    @property
    def key(self) -> str:
        return f"{self.group}.{self.name}" if self.group else self.name

    def build_parser(self, prog: str) -> argparse.ArgumentParser:
        parser = ArgParser(prog=prog, add_help=False, allow_abbrev=False)
        for p in self.params:
            p.add_to(parser)
        return parser


class Registry:
    def __init__(self, groups: Mapping[str, str], layout: Mapping[str, tuple[str | None, str]]):
        self.groups = dict(groups)
        self._layout = dict(layout)
        self._specs: dict[str, CommandSpec] = {}

    def register(self, spec: CommandSpec) -> None:
        if spec.key in self._specs:
            raise ValueError(f"Command registered more than once: {spec.key}")
        self._specs[spec.key] = spec

    def placement(self, spec: CommandSpec) -> tuple[str | None, str]:
        return self._layout.get(spec.key, (spec.group, spec.name))

    def validate(self) -> None:
        seen: set[tuple] = set()
        for spec in self._specs.values():
            group, name = self.placement(spec)
            if group is not None and group not in self.groups:
                raise ValueError(f"Group not defined in layout: {group}")
            if (group, name) in seen or (group is None and name in self.groups):
                raise ValueError(f"Name collision in layout: {group} {name}")
            seen.add((group, name))

    def all(self) -> list[tuple[str | None, str, CommandSpec]]:
        return [(*self.placement(s), s) for s in self._specs.values()]

    def top_level(self) -> list[tuple[str, CommandSpec]]:
        return [(n, s) for g, n, s in self.all() if g is None]

    def in_group(self, group: str) -> list[tuple[str, CommandSpec]]:
        return [(n, s) for g, n, s in self.all() if g == group]

    def is_group(self, token: str) -> bool:
        return token in self.groups

    def find(self, group: str | None, name: str) -> CommandSpec | None:
        return next((s for g, n, s in self.all() if g == group and n == name), None)