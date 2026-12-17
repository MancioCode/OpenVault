"""Fails the build if a layer imports the wrong one (strictly isolated architecture)."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "passmgr"
ALLOWED = {
    "common": set(), "domain": {"common"}, "crypto": {"common"}, "storage": {"common"},
    "platform": {"common"}, "formats": {"common", "domain"}, "ports": {"common", "domain"},
    "vault": {"common", "domain", "crypto", "storage", "ports"},
    "app": {"common", "domain", "formats", "ports"},
    "cli": {"common", "app", "ports"},
}


def layer(path):
    parts = path.relative_to(ROOT).parts
    return parts[0].removesuffix(".py")


def test_layering():
    errors = []
    for f in ROOT.rglob("*.py"):
        lay = layer(f)
        if lay in ("bootstrap", "__init__"):
            continue
        for node in ast.walk(ast.parse(f.read_text())):
            mods = []
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.level == 0, f"relative import in {f}"
                mods = [node.module]
            elif isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            for m in mods:
                if m.startswith("passmgr."):
                    target = m.split(".")[1]
                    if target != lay and target not in ALLOWED[lay]:
                        errors.append(f"{f.relative_to(ROOT)} ({lay}) imports {m}")
    assert not errors, "\n".join(errors)