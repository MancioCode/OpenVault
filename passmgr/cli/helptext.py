"""Help in Italian GENERATED from the registry (no duplicated text for commands)."""
from __future__ import annotations

import textwrap

from passmgr.cli.registry import CommandSpec, Registry

PROG = "python main.py"


def invocation(spec: CommandSpec, path: tuple[str, ...]) -> str:
    parts = [PROG]
    if spec.needs_keyfile:
        parts.append("--keyfile KEYFILE_PATH")
    if spec.needs_vault:
        parts.append("--vault VAULT_PATH")
    return " ".join(parts + list(path))


def _row(label: str, text: str, width: int = 24) -> str:
    if len(label) >= width:  # long label: description wraps to the next line, aligned
        return f"  {label}\n  {'':<{width}}{text}"
    return f"  {label:<{width}}{text}"


def general(reg: Registry) -> str:
    lines = ["Local, encrypted, cross-platform password manager.", "",
             "Usage:", f"  {PROG} --keyfile KEYFILE_PATH --vault VAULT_PATH COMMAND [options]", "",
             "Global options:",
             _row("--keyfile PATH", "keyfile path (required for almost all commands)"),
             _row("--vault PATH", "vault file path"),
             _row("-h, --help", "show this help (also available for groups and individual commands)"), ""]
    top = reg.top_level()
    if top:
        lines.append("Main commands:")
        lines += [_row(n, s.description) for n, s in top]
        lines.append("")
    lines.append("Command groups:")
    for group, desc in reg.groups.items():
        lines.append(_row(group, desc))
        lines += [_row("  " + n, s.description, 24) for n, s in reg.in_group(group)]
    lines += ["", f"Details: {PROG} GROUP --help   |   {PROG} GROUP COMMAND --help"]
    return "\n".join(lines)


def group(reg: Registry, name: str) -> str:
    lines = [f"Group '{name}': {reg.groups[name]}", "", "Commands:"]
    lines += [_row(n, s.description) for n, s in reg.in_group(name)]
    lines += ["", f"Details: {PROG} {name} COMMAND --help"]
    return "\n".join(lines)


def command(reg: Registry, spec: CommandSpec) -> str:
    g, n = reg.placement(spec)
    path = tuple(x for x in (g, n) if x)
    pos = [f"<{p.name}>" if p.required else f"[{p.name}]" for p in spec.params if p.positional]
    def opt_usage(p):
        if p.type == "flag":
            return f"[{p.name}]"
        meta = p.metavar or p.dest.upper()
        return f"[{p.name} [{meta}]]" if p.optional_value else f"[{p.name} {meta}]"
    opts = [opt_usage(p) for p in spec.params if not p.positional]
    lines = [" ".join(path) + f" - {spec.description}", "", "Usage:",
             "  " + " ".join([invocation(spec, path)] + pos + opts)]
    if spec.params:
        lines += ["", "Parameters:"]
        for p in spec.params:
            meta = p.metavar or p.dest.upper()
            label = (p.name if p.type == "flag" or p.positional else
                     f"{p.name} [{meta}]" if p.optional_value else f"{p.name} {meta}")
            extra = " (required)" if p.required else ""
            extra += " (repeatable)" if p.multiple else ""
            wrapped = textwrap.fill(p.help + extra, 56, subsequent_indent=" " * 28)
            lines.append(_row(label, wrapped, 26))
    if spec.examples:
        lines += ["", "Examples:"]
        base = invocation(spec, path)
        for ex in spec.examples:
            lines.append("  " + ex.replace("{cmd}", base))
        lines += ["", "With an alias (e.g. 'vault'): " + spec.examples[0].replace("{cmd}", "vault " + " ".join(path))]
    return "\n".join(lines)