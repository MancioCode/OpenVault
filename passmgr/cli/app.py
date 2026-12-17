"""CLI parsing, routing, and error handling. No application logic."""
from __future__ import annotations

import os
from pathlib import Path

from passmgr.cli import helptext
from passmgr.cli.commands import register_all
from passmgr.cli.context import CommandContext
from passmgr.cli.layout import GROUPS, LAYOUT
from passmgr.cli.registry import ArgParser, Registry
from passmgr.common.errors import ExitCode, PassmgrError, UsageError


def build_registry() -> Registry:
    reg = Registry(GROUPS, LAYOUT)
    register_all(reg)
    reg.validate()
    return reg


def _global_parser() -> ArgParser:
    p = ArgParser(add_help=False, allow_abbrev=False)
    p.add_argument("--keyfile")
    p.add_argument("--vault")
    p.add_argument("-h", "--help", action="store_true")
    return p


def _route(argv, container) -> int:
    reg = build_registry()
    out = container.out
    ns, rest = _global_parser().parse_known_args(argv)
    if not rest:
        print(helptext.general(reg), file=out)
        return ExitCode.OK if ns.help else ExitCode.USAGE
    first = rest[0]
    if first.startswith("-"):
        raise UsageError(f"Unknown option: {first}. Use --help.")
    if reg.is_group(first):
        if len(rest) == 1 or rest[1].startswith("-"):
            print(helptext.group(reg, first), file=out)
            return ExitCode.OK if ns.help else ExitCode.USAGE
        spec, tokens, label = reg.find(first, rest[1]), rest[2:], f"{first} {rest[1]}"
    else:
        spec, tokens, label = reg.find(None, first), rest[1:], first
    if spec is None:
        raise UsageError(f"Unknown command: {label}. Use --help for the list.")
    if ns.help:
        print(helptext.command(reg, spec), file=out)
        return ExitCode.OK
    args = spec.build_parser(label).parse_args(tokens)
    if spec.needs_keyfile and not ns.keyfile:
        raise UsageError("The --keyfile option is required for this command.")
    if spec.needs_vault and not ns.vault:
        raise UsageError("The --vault option is required for this command.")
    ctx = CommandContext(container, Path(ns.keyfile) if ns.keyfile else None, Path(ns.vault) if ns.vault else None)
    return spec.handler(ctx, args) or ExitCode.OK


def run_cli(argv: list[str], container) -> int:
    try:
        return _route(argv, container)
    except PassmgrError as exc:
        print(f"Error: {exc}", file=container.err)
        return exc.exit_code
    except (KeyboardInterrupt, EOFError):
        print("\nOperation interrupted.", file=container.err)
        return ExitCode.CANCELLED
    except Exception as exc:  # no sensitive details: traceback only with PASSMGR_DEBUG
        if os.environ.get("PASSMGR_DEBUG"):
            raise
        print(f"Internal error ({type(exc).__name__}). Set PASSMGR_DEBUG=1 for details.", file=container.err)
        return ExitCode.ERROR