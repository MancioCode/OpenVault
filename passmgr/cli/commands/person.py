"""Commands in the 'person' group (interface only: arguments -> services)."""
from __future__ import annotations

from passmgr.cli.registry import CommandSpec, Param
from passmgr.common.errors import CancelledError, ConflictError, ExitCode


def _add(ctx, args) -> int:
    name = args.name or ctx.ask.text("Person name: ")
    with ctx.session() as s:
        created = ctx.c.persons.add(s, name)
    ctx.say(f"Person '{created}' created.")
    return ExitCode.OK


def _list(ctx, args) -> int:
    with ctx.session() as s:
        people = ctx.c.persons.list(s)
    if not people:
        ctx.say("No people found.")
    for p in people:
        ctx.say(f"{p.name}  ({p.account_count} accounts)")
    return ExitCode.OK


def _rename(ctx, args) -> int:
    with ctx.session() as s:
        new = ctx.c.persons.rename(s, args.name, args.new_name)
    ctx.say(f"Person renamed to '{new}'.")
    return ExitCode.OK


def _delete(ctx, args) -> int:
    with ctx.session() as s:
        info = ctx.c.persons.describe(s, args.name)
        if info.account_count and not args.with_accounts:
            raise ConflictError(
                f"Person '{info.name}' has {info.account_count} accounts. Deleting it would also delete "
                f"all its accounts: repeat the command with --with-accounts to explicitly confirm "
                f"or delete the accounts first.")
        if info.account_count:
            ctx.say(f"Person '{info.name}' and {info.account_count} accounts will be deleted.")
            if ctx.ask.text(f"Type the name '{info.name}' to confirm: ") != info.name:
                raise CancelledError("Confirmation does not match: no changes made.")
        elif not ctx.ask.confirm(f"Delete person '{info.name}'?"):
            raise CancelledError("Operation cancelled.")
        removed = ctx.c.persons.delete(s, info.name, with_accounts=bool(info.account_count))
    ctx.say(f"Person '{info.name}' deleted ({removed} accounts removed).")
    return ExitCode.OK


def register(reg) -> None:
    reg.register(CommandSpec("person", "add", "Create a new person.", _add,
                             (Param("name", "Person name (if omitted, it will be prompted)."),),
                             ("{cmd} Mario",)))
    reg.register(CommandSpec("person", "list", "List the people in the vault.", _list,
                             examples=("{cmd}",)))
    reg.register(CommandSpec("person", "rename", "Rename a person.", _rename,
                             (Param("name", "Current name.", required=True),
                              Param("new_name", "New name.", required=True)),
                             ("{cmd} Mario Marco",)))
    reg.register(CommandSpec("person", "delete",
                             "Delete a person (with confirmation; refused if they have accounts, unless --with-accounts is specified).",
                             _delete,
                             (Param("name", "Person name.", required=True),
                              Param("--with-accounts", "Allows deleting their accounts too, "
                                    "after displaying how many there are and requesting confirmation.", type="flag")),
                             ("{cmd} Mario", "{cmd} Mario --with-accounts")))