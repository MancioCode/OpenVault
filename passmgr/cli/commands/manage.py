"""Commands of the 'manage' group (interface only)."""
from __future__ import annotations

from pathlib import Path

from passmgr.cli.registry import CommandSpec, Param
from passmgr.common.errors import CancelledError, ExitCode, ValidationError


def _new_password(ctx, label: str = "New master password: ") -> str:
    pwd = ctx.ask.secret(label)
    if ctx.ask.secret("Confirm master password: ") != pwd:
        raise ValidationError("The two passwords do not match.")
    ctx.c.manage.check_master_password(pwd)
    return pwd


def _confirm_overwrite(ctx):
    return lambda path: ctx.ask.confirm(f"The file '{path}' already exists. Overwrite it?", False)


def _keyfile(ctx, args) -> int:
    ctx.c.manage.create_keyfile(ctx.keyfile_path())
    ctx.say(f"Keyfile created: {ctx.keyfile_path()}")
    ctx.say("Keep it SEPARATE from the vault and make a secure backup: without the keyfile and master "
            "password, the vault cannot be recovered.")
    return ExitCode.OK


def _init(ctx, args) -> int:
    ctx.c.manage.init(ctx.access(_new_password(ctx, "Master password: ")))
    ctx.say(f"Vault created and verified: {ctx.vault_path()}")
    return ExitCode.OK


def _backup(ctx, args) -> int:
    res = ctx.c.manage.backup(ctx.vault_path(), Path(args.destination), _confirm_overwrite(ctx))
    if not res.performed:
        ctx.say("Backup not performed: the existing file was left unchanged.")
        return ExitCode.CANCELLED
    ctx.say(f"Backup verified (SHA-256 {res.sha256[:16]}…): {res.destination}")
    ctx.say("Remember to also save the keyfile separately.")
    return ExitCode.OK


def _export(ctx, args) -> int:
    ctx.warn("WARNING: the exported file will contain passwords in PLAINTEXT.")
    if not ctx.ask.confirm("Proceed with the export?", False):
        raise CancelledError("Operation cancelled.")
    with ctx.session() as s:
        done = ctx.c.manage.export(s, Path(args.destination), _confirm_overwrite(ctx))
    if not done:
        ctx.say("Export not performed: the existing file was left unchanged.")
        return ExitCode.CANCELLED
    ctx.say(f"Export completed: {args.destination}")
    ctx.say("Delete it using 'manage secure-delete' when it is no longer needed.")
    return ExitCode.OK


def _import(ctx, args) -> int:
    with ctx.session() as s:
        res = ctx.c.manage.import_(s, Path(args.source))
    ctx.say(f"Imported {res.persons} people and {res.accounts} accounts.")
    ctx.warn("The imported file may contain plaintext passwords: delete it using 'manage secure-delete'.")
    return ExitCode.OK


def _verify(ctx, args) -> int:
    rep = ctx.c.manage.verify(ctx.access())
    ctx.say(f"Vault integrity verified: {rep.account_count} authenticated accounts.")
    if rep.slot_count > 1:
        ctx.warn("Residual alternative credentials found (keyfile change interrupted): "
                 "run 'manage change-keyfile' to clean them up.")
    return ExitCode.OK


def _secure_delete(ctx, args) -> int:
    path = Path(args.path)
    ctx.warn("Limitation: on SSDs, flash/USB storage devices, and copy-on-write filesystems, physical deletion is not guaranteed.")
    if not ctx.ask.confirm(f"Permanently delete '{path}'?", False):
        raise CancelledError("Operation cancelled.")
    rep = ctx.c.manage.secure_delete(path, overwrite=not args.no_overwrite)
    ctx.say(f"File deleted (overwrite {'performed' if rep.overwritten else 'not performed'}).")
    for w in rep.warnings:
        ctx.warn(w)
    return ExitCode.OK


def _change_master(ctx, args) -> int:
    access = ctx.access()
    new = _new_password(ctx)
    rep = ctx.c.manage.change_master(access, new)
    ctx.say(f"Master password changed and verified ({rep.account_count} accounts, no re-encryption).")
    return ExitCode.OK


def _change_keyfile(ctx, args) -> int:
    ctx.warn("The old keyfile will no longer be valid. Back up your vault and keyfile first.")
    if not ctx.ask.confirm("Proceed?", False):
        raise CancelledError("Operation cancelled.")
    rep = ctx.c.manage.change_keyfile(ctx.access())
    ctx.say(f"Keyfile replaced at {ctx.keyfile_path()} and unlock verified ({rep.account_count} accounts).")
    ctx.say("Update any copies of the keyfile that you keep elsewhere.")
    return ExitCode.OK


def register(reg) -> None:
    reg.register(CommandSpec("manage", "keyfile", "Generate a random keyfile at the --keyfile path.", _keyfile,
                             needs_vault=False, examples=("{cmd}",)))
    reg.register(CommandSpec("manage", "init", "Initialize an empty vault (prompts for and confirms the master password).",
                             _init, examples=("{cmd}",)))
    reg.register(CommandSpec("manage", "backup", "Copy the encrypted vault (without decrypting it) and verify the copy.", _backup,
                             (Param("destination", "Destination file or directory.", required=True),),
                             ("{cmd} /path/to/backup.vault",), needs_keyfile=False))
    reg.register(CommandSpec("manage", "import", "Import a text file into a newly created, empty vault.", _import,
                             (Param("source", "File to import.", required=True),), ("{cmd} data.txt",)))
    reg.register(CommandSpec("manage", "export", "Export the vault in text format (passwords in PLAINTEXT).", _export,
                             (Param("destination", "Destination file.", required=True),), ("{cmd} data.txt",)))
    reg.register(CommandSpec("manage", "verify", "Verify the cryptographic integrity of the entire vault.", _verify,
                             examples=("{cmd}",)))
    reg.register(CommandSpec("manage", "secure-delete", "Delete a file using overwriting (limitations disclosed).",
                             _secure_delete,
                             (Param("path", "File to delete.", required=True),
                              Param("--no-overwrite", "Skip overwriting (ordinary deletion).", type="flag")),
                             ("{cmd} data.txt",), needs_vault=False, needs_keyfile=False))
    reg.register(CommandSpec("manage", "change-master", "Change the master password without changing the keyfile.",
                             _change_master, examples=("{cmd}",)))
    reg.register(CommandSpec("manage", "change-keyfile", "Generate a new keyfile (same name and path) and update the vault.",
                             _change_keyfile, examples=("{cmd}",)))
