"""Commands of the 'account' group (interface only: prompts and output; logic is in app/)."""
from __future__ import annotations

from passmgr.app.accounts import PASSWORD_FIELD, STANDARD_FIELDS, SYSTEM_FIELDS, SearchCriteria
from passmgr.cli.registry import CommandSpec, Param
from passmgr.common.errors import CancelledError, ExitCode, NotFoundError, UsageError, ValidationError

MASK = "********"


def _age_text(date: str, days: int) -> str:
    return f"password changed on {date}, {days} days ago"


# -- interaction helpers -------------------------------------------------
def _yes(ctx, prompt: str, default: bool = True) -> bool:
    return ctx.ask.confirm(prompt, default)


def _read(ctx, prompt: str, show: bool) -> str:
    """Field that is normally hidden: with --show it is entered in plain text."""
    return ctx.ask.text(prompt) if show else ctx.ask.secret(prompt)


def _generate(ctx, show: bool = False) -> str:
    gen = ctx.c.generator
    while True:
        raw = ctx.ask.text(f"Length [{gen.default_length}]: ")
        try:
            length = int(raw) if raw else gen.default_length
            pwd = gen.generate(length,
                               lower=_yes(ctx, "Lowercase letters?"), upper=_yes(ctx, "Uppercase letters?"),
                               digits=_yes(ctx, "Numbers?"), symbols=_yes(ctx, "Symbols?"))
        except (ValueError, ValidationError) as exc:
            ctx.say(f"Error: {exc if isinstance(exc, ValidationError) else 'invalid length'}")
            continue
        if show or ctx.ask.confirm("Show generated password?", False):
            ctx.say(f"Generated password: {pwd}")
        else:
            ctx.say("Password generated (not displayed: use 'account copy' to copy it).")
        return pwd


def _ask_password(ctx, label: str = "password", show: bool = False) -> str | None:
    while True:
        value = _read(ctx, f"{label} (Enter = skip, g = generate): ", show)
        if value == "":
            return None
        if value == "g":
            return _generate(ctx, show)
        if _read(ctx, "Confirm password: ", show) == value:
            return value
        ctx.say("The two passwords do not match, please try again.")


def _extra_fields(ctx, fields: dict, existing=(), show: bool = False) -> None:
    while True:
        raw = ctx.ask.text("Additional field name (Enter to finish): ")
        if not raw:
            return
        try:
            name = ctx.c.accounts.validate_new_field_name(raw)
        except ValidationError as exc:
            ctx.say(f"Error: {exc}")
            continue
        if name in fields or name in existing:
            ctx.say("Field already exists: edit it using 'account edit'.")
            continue
        sensitive = ctx.c.accounts.is_sensitive(name)
        value = _read(ctx, f"Value of '{name}': ", show) if sensitive else ctx.ask.text(f"Value of '{name}': ")
        if value == "":
            ctx.say("Empty value: field skipped.")
            continue
        fields[name] = value


def _show_fields(ctx, view, show: bool) -> None:
    ctx.say(f"Person: {view.person}")
    ctx.say(f"Account: {view.name}")
    for key, value in view.fields.items():
        if key in SYSTEM_FIELDS:
            continue  # created_at/updated_at/password_changed_at are not displayed as fields
        if ctx.c.accounts.is_sensitive(key) and not show:
            value = MASK
        lines = value.split("\n")
        ctx.say(f"  {key}: {lines[0]}")
        for extra in lines[1:]:
            ctx.say(f"    {extra}")
    if view.password_changed_on is not None:
        ctx.say(f"  {_age_text(view.password_changed_on, view.password_age_days).capitalize()}")
    elif PASSWORD_FIELD in view.fields:
        ctx.say("  Password: change date not recorded")


# -- commands ---------------------------------------------------------------
def _add(ctx, args) -> int:
    with ctx.session() as s:
        raw_person = args.person or ctx.ask.text("Person: ")
        existing = ctx.c.persons.find(s, raw_person)
        create = existing is None
        if create and not ctx.ask.confirm(f"Person '{raw_person}' does not exist. Create it?", True):
            raise CancelledError("Operation cancelled.")
        name = args.name or ctx.ask.text("Account name: ")
        fields: dict[str, str] = {}
        for std in STANDARD_FIELDS:
            if std == PASSWORD_FIELD:
                value = _ask_password(ctx, show=args.show)
            else:
                value = ctx.ask.text(f"{std} (Enter = skip): ")
            if value:
                fields[std] = value
        _extra_fields(ctx, fields, show=args.show)
        ref = ctx.c.accounts.add(s, existing or raw_person, name, fields, create_person=create)
    ctx.say(f"Account '{ref.name}' created for '{ref.person}'.")
    return ExitCode.OK


def _edit(ctx, args) -> int:
    show = args.show
    with ctx.session() as s:
        ref = ctx.resolve_account(s, args.name, args.person)
        view = ctx.c.accounts.get(s, ref)
        changes: dict[str, str | None] = {}
        ctx.say(f"Editing '{ref.name}' ({ref.person}). Enter = keep, - = delete, new value = replace.")
        for key, value in view.fields.items():
            if key in SYSTEM_FIELDS:
                continue
            sensitive = ctx.c.accounts.is_sensitive(key)
            shown = value.replace("\n", " ⏎ ") if (show or not sensitive) else None
            current = shown if shown is not None else "hidden"
            if key == PASSWORD_FIELD:
                answer = _read(ctx, f"password [{current}] (Enter = keep, - = delete, g = generate): ", show)
                if answer == "g":
                    answer = _generate(ctx, show)
                elif answer not in ("", "-") and _read(ctx, "Confirm password: ", show) != answer:
                    raise ValidationError("The two passwords do not match: no changes saved.")
            elif sensitive:
                answer = _read(ctx, f"{key} [{current}] (Enter = keep, - = delete): ", show)
            else:
                answer = ctx.ask.text(f"{key} [{current}] (Enter = keep, - = delete): ")
            if answer == "":
                continue
            changes[key] = None if answer == "-" else answer
        new_fields: dict[str, str] = {}
        _extra_fields(ctx, new_fields, existing=view.fields, show=show)
        changes.update(new_fields)
        changed = ctx.c.accounts.update(s, ref, changes)
    ctx.say("Account updated." if changed else "No changes made.")
    return ExitCode.OK


def _list(ctx, args) -> int:
    with ctx.session() as s:
        refs = ctx.c.accounts.list(s, args.person)
    if not refs:
        ctx.say("No accounts found.")
    current = None
    for ref in refs:
        if ref.person != current:
            current = ref.person
            ctx.say(f"{current}:")
        ctx.say(f"  {ref.name}")
    return ExitCode.OK


def _rename(ctx, args) -> int:
    with ctx.session() as s:
        ref = ctx.resolve_account(s, args.name, args.person)
        new = ctx.c.accounts.rename(s, ref, args.new_name)
    ctx.say(f"Account '{ref.name}' renamed to '{new}'.")
    return ExitCode.OK


def _delete(ctx, args) -> int:
    with ctx.session() as s:
        ref = ctx.resolve_account(s, args.name, args.person)
        if not ctx.ask.confirm(f"Permanently delete account '{ref.name}' belonging to '{ref.person}'?"):
            raise CancelledError("Operation cancelled.")
        ctx.c.accounts.delete(s, ref)
    ctx.say(f"Account '{ref.name}' deleted.")
    return ExitCode.OK


def _search(ctx, args) -> int:
    where = []
    for item in args.where:
        name, sep, value = item.partition("=")
        if not sep or not name.strip() or not value:
            raise UsageError(f"Invalid --where filter: '{item}' (use field=value).")
        where.append((name.strip(), value))
    age = None
    if args.password_older_than:   # validated BEFORE asking for the master password
        if len(args.password_older_than) > 1:
            raise ValidationError("--password-older-than cannot be repeated.")
        raw = args.password_older_than[0]
        try:
            age = ctx.c.accounts.parse_age_filter(raw)
        except ValidationError as exc:
            if any(ch.isalpha() for ch in raw):
                raise ValidationError(f'{exc}\nIf you intended to search for "{raw}", write the text before '
                                      f'the option (e.g.: search {raw} --password-older-than).') from None
            raise
    criteria = SearchCriteria(args.query, args.person, tuple(where), tuple(args.has_field), age)
    with ctx.session() as s:
        result = ctx.c.accounts.search(s, criteria)
    for hit in result.matches:
        extra = f"  ({_age_text(hit.password_changed_at[:10], hit.age_days)})" if hit.password_changed_at else ""
        ctx.say(f"{hit.ref.person} / {hit.ref.name}{extra}")
    if not result.matches:
        ctx.say("No accounts match the criteria.")
    if result.unknown_date:
        ctx.say("")
        ctx.say("Unable to evaluate (passwords without a recorded change date):")
        for ref in result.unknown_date:
            ctx.say(f"  {ref.person} / {ref.name}")
    return ExitCode.OK


def _copy(ctx, args) -> int:
    field = args.field or PASSWORD_FIELD
    timeout = ctx.c.settings.clipboard_timeout if args.timeout is None else args.timeout
    with ctx.session() as s:
        ref = ctx.resolve_account(s, args.name, args.person)
        value = ctx.c.accounts.field_value(s, ref, field)
    ctx.c.clipboard.copy(value)
    ctx.say(f"Field '{field}' of '{ref.name}' ({ref.person}) copied to the clipboard.")
    if timeout <= 0:
        ctx.say("Automatic clearing disabled: clear the clipboard manually.")
    else:
        ctx.say(f"Paste it wherever you need it. Waiting for {timeout} seconds, then the clipboard will be cleared "
                f"(Ctrl+C = clear immediately). Do not close this terminal.")
        try:
            for _ in range(timeout):
                ctx.c.sleep(1)
        except KeyboardInterrupt:
            pass
        try:
            done = ctx.c.clipboard.clear_if_unchanged(value)
        except Exception:
            done = False
        ctx.say("Clipboard cleared." if done else
                "Clipboard NOT cleared (content changed in the meantime or is inaccessible): check it.")
    ctx.say("Note: clipboard history managers or external applications may retain a copy.")
    return ExitCode.OK


def _get(ctx, args) -> int:
    with ctx.session() as s:
        ref = ctx.resolve_account(s, args.name, args.person)
        view = ctx.c.accounts.get(s, ref)
    _show_fields(ctx, view, args.show)
    return ExitCode.OK


_PERSON = Param("--person", "Owner person (required if the name is used by multiple people).", metavar="NAME")


def register(reg) -> None:
    reg.register(CommandSpec("account", "add", "Create an account using the guided procedure.", _add,
                             (Param("name", "Account name (prompted if omitted)."),
                              Param("--person", "Person to associate the account with (prompted if omitted).", metavar="NAME"),
                              Param("--show", "Enter normally hidden fields in plain text (including password, PIN, and confirmation) "
                                    "and display the generated password.", type="flag")),
                             ("{cmd}", "{cmd} gmail --person Mario", "{cmd} gmail --person Mario --show")))
    reg.register(CommandSpec("account", "edit", "Edit an account's fields (including custom fields).", _edit,
                             (Param("name", "Account name.", required=True), _PERSON,
                              Param("--show", "Display current sensitive field values and enter new ones in plain text "
                                    "(password, PIN); display the generated password.", type="flag")),
                             ("{cmd} gmail", "{cmd} gmail --show")))
    reg.register(CommandSpec("account", "list", "List accounts, optionally filtered by person.", _list,
                             (_PERSON,), ("{cmd}", "{cmd} --person Mario")))
    reg.register(CommandSpec("account", "rename", "Rename an account.", _rename,
                             (Param("name", "Current name.", required=True),
                              Param("new_name", "New name.", required=True), _PERSON),
                             ("{cmd} gmail gmail-work",)))
    reg.register(CommandSpec("account", "delete", "Delete an account after explicit confirmation.", _delete,
                             (Param("name", "Account name.", required=True), _PERSON), ("{cmd} gmail",)))
    reg.register(CommandSpec(
        "account", "search", "Search accounts and apply data filters (decrypts all records).", _search,
        (Param("query", "Text to search in the account or person name (case-insensitive)."),
         Param("--person", "Limit the search to one person.", metavar="NAME"),
         Param("--where", "Field=value filter (substring; not allowed on sensitive fields).",
               metavar="FIELD=VALUE", multiple=True),
         Param("--has-field", "Require the presence of the specified field.", metavar="FIELD", multiple=True),
         Param("--password-older-than",
               "Accounts whose password has not changed for at least N days, or was changed before a date "
               "(DD-MM-YYYY or YYYY-MM-DD). No value = 0 days. If this is the only parameter, sort by increasing "
               "number of days; otherwise, use alphabetical order.",
               metavar="DAYS|DATE", optional_value=True, const="0")),
        ("{cmd} --password-older-than", "{cmd} --password-older-than 50", "{cmd} --password-older-than 23-12-2016",
         "{cmd} mail --person Mario --password-older-than 30", "{cmd} --where username=mario")))
    reg.register(CommandSpec(
        "account", "copy", "Copy a field to the clipboard (default: password) and clear it after an interval.",
        _copy,
        (Param("name", "Account name.", required=True), _PERSON,
         Param("--field", "Field to copy (default: password).", metavar="FIELD"),
         Param("--timeout", "Seconds before clearing (0 = never; default 20).", type="int", metavar="SECONDS")),
        ("{cmd} gmail", "{cmd} gmail --field username")))
    reg.register(CommandSpec("account", "get", "Display all account data (password redacted).", _get,
                             (Param("name", "Account name.", required=True), _PERSON,
                              Param("--show", "Display sensitive fields in plain text (password, PIN).", type="flag")),
                             ("{cmd} gmail", "{cmd} gmail --show")))
