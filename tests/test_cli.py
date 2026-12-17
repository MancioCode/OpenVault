import json
from datetime import datetime, timedelta, timezone

from conftest import PW

GEN = ["g", "20", "s", "s", "s", "s", "n"]


def test_full_flow(ready):
    c = ready
    rc, out, err = c.run("account", "add", answers=[PW, "Mario", "s", "gmail", "mario", "m@x.it", "segreta-1", "segreta-1", "",
                                                    "pin", "1234", ""])
    assert rc == 0, err
    rc, out, _ = c.run("account", "get", "GMAIL", answers=[PW])
    assert "********" in out and "segreta-1" not in out and "1234" not in out and "username: mario" in out
    assert "Password changed on " in out and ", 0 days ago" in out
    assert "created_at" not in out and "updated_at" not in out and "password_changed_at" not in out
    rc, out, _ = c.run("account", "get", "gmail", "--show", answers=[PW])
    assert "segreta-1" in out and "pin: 1234" in out
    rc, out, _ = c.run("account", "copy", "gmail", answers=[PW])
    assert c.clip.cleared and len(c.sleeps) == 20 and "segreta-1" not in out and "cleared" in out
    c.run("account", "copy", "gmail", "--field", "username", "--timeout", "5", answers=[PW])
    assert c.clip.cleared and len(c.sleeps) == 5
    c.run("account", "copy", "gmail", "--timeout", "0", answers=[PW])
    assert c.clip.value == "segreta-1" and not c.clip.cleared and not c.sleeps
    rc, _, err = c.run("account", "copy", "gmail", "--field", "nope", answers=[PW])
    assert rc == 4 and "nope" in err


def test_wrong_credentials_exit_codes(ready):
    rc, _, err = ready.run("person", "list", answers=["wrong wrong"])
    assert rc == 3 and "wrong" not in err
    rc, _, _ = ready.run("person", "list", answers=[PW], global_opts=False)
    assert rc == 2
    assert ready.run("nonexistent")[0] == 2


def test_ambiguity_prompts_for_person(ready):
    c = ready
    for p in ("Anna", "Bruno"):
        c.run("account", "add", "mail", "--person", p, answers=[PW, "s", "", "", "pw-" + p, "pw-" + p, "", ""])
    rc, _, err = c.run("account", "copy", "mail", "--person", "zzz", answers=[PW])
    assert rc == 4
    rc, out, _ = c.run("account", "get", "mail", "--show", answers=[PW, "bruno"])
    assert rc == 0 and "pw-Bruno" in out and "Person: Bruno" in out


def test_generated_password_and_search(ready):
    c = ready
    rc, out, _ = c.run("account", "add", "g", "--person", "Mario", answers=[PW, "s", "", "", *GEN, "", ""])
    assert rc == 0 and "Generated password" in out
    rc, out, _ = c.run("account", "copy", "g", "--timeout", "0", answers=[PW])
    assert len(c.clip.value) == 20
    rc, out, _ = c.run("account", "search", "--password-older-than", "50", answers=[PW])
    assert "No accounts" in out
    rc, out, _ = c.run("account", "search", "--password-older-than", "0", answers=[PW])
    assert "Mario / g" in out
    rc, _, err = c.run("account", "search", "--where", "password=x", answers=[PW])
    assert rc == 10


def test_edit_semantics(ready):
    c = ready
    c.run("account", "add", "a", "--person", "P", answers=[PW, "s", "u1", "", "pw1", "pw1", "", "extra", "v1", ""])
    # unchanged username, missing email, unchanged password, removed extra field, new field
    rc, out, _ = c.run("account", "edit", "a", answers=[PW, "", "", "-", "n2", "val", ""])
    # field order: username, password, extra -> Enter, Enter (password), "-" (extra); then new field
    assert rc == 0
    rc, out, _ = c.run("account", "get", "a", "--show", answers=[PW])
    assert "username: u1" in out and "password: pw1" in out and "extra" not in out


def test_person_delete_policy(ready):
    c = ready
    c.run("account", "add", "a", "--person", "P", answers=[PW, "s", "", "", "", "", ""])
    rc, _, err = c.run("person", "delete", "P", answers=[PW])
    assert rc == 5 and "1 account" in err
    rc, _, _ = c.run("person", "delete", "P", "--with-accounts", answers=[PW, "wrong"])
    assert rc == 8
    rc, out, _ = c.run("person", "delete", "P", "--with-accounts", answers=[PW, "P"])
    assert rc == 0 and c.run("person", "list", answers=[PW])[1].startswith("No people")


def test_export_import_roundtrip_and_pristine_rule(ready, tmp_path):
    c = ready
    c.run("account", "add", "a b", "--person", "Mario", answers=[PW, "s", "u", "", "p;w=1", "p;w=1", "n\\x", "k", "multi", ""])
    exp = tmp_path / "e.txt"
    rc, _, err = c.run("manage", "export", str(exp), answers=["s", PW])
    assert rc == 0 and "PLAINTEXT" in err and "p;w=1" in exp.read_text()
    c2 = type(c)(tmp_path / "second"); (tmp_path / "second").mkdir(); c2.setup()
    rc, out, _ = c2.run("manage", "import", str(exp), answers=[PW])
    assert rc == 0 and "1 people and 1 account" in out
    a = c.run("account", "get", "a b", "--show", answers=[PW])[1]
    b = c2.run("account", "get", "a b", "--show", answers=[PW])[1]
    assert a == b
    rc, _, err = c2.run("manage", "import", str(exp), answers=[PW])
    assert rc == 5
    bad = tmp_path / "bad.txt"; bad.write_text("[Persona: X]\n[Account: a]\ncreated_at = ieri\n")
    c3 = type(c)(tmp_path / "third"); (tmp_path / "third").mkdir(); c3.setup()
    rc, _, _ = c3.run("manage", "import", str(bad), answers=[PW])
    assert rc == 10 and c3.run("person", "list", answers=[PW])[1].startswith("No people")


def test_backup_asks_before_overwrite(ready, tmp_path):
    dst = tmp_path / "bk.vault"
    assert ready.run("manage", "backup", str(dst))[0] == 0
    original = ready.vault.read_bytes()
    assert dst.read_bytes() == original
    dst.write_bytes(b"old")
    rc, out, _ = ready.run("manage", "backup", str(dst), answers=["n"])
    assert rc == 8 and dst.read_bytes() == b"old"
    assert ready.run("manage", "backup", str(dst), answers=["s"])[0] == 0 and dst.read_bytes() == original


def test_change_master_and_keyfile_end_to_end(ready):
    c = ready
    c.run("account", "add", "a", "--person", "P", answers=[PW, "s", "", "", "pw", "pw", "", ""])
    old_key = c.keyfile.read_text()
    assert c.run("manage", "change-master", answers=[PW, "a new long password", "a new long password"])[0] == 0
    assert c.run("person", "list", answers=[PW])[0] == 3
    NEW = "a new long password"
    rc, _, err = c.run("manage", "change-master", answers=[NEW, "short", "short"])
    assert rc == 10
    rc, _, _ = c.run("manage", "change-keyfile", answers=["s", NEW])
    assert rc == 0 and c.keyfile.read_text() != old_key
    assert not c.keyfile.with_name(c.keyfile.name + ".new").exists()
    assert "pw" in c.run("account", "get", "a", "--show", answers=[NEW])[1]
    rc, out, err = c.run("manage", "verify", answers=[NEW])
    assert rc == 0 and "1 account" in out and not err


def test_secure_delete_cmd_and_help(ready, tmp_path):
    f = tmp_path / "x"; f.write_text("data")
    rc, _, err = ready.run("manage", "secure-delete", str(f), answers=["s"], global_opts=False)
    assert rc == 0 and not f.exists() and "not guaranteed" in err
    rc, out, _ = ready.run("--help", global_opts=False)
    assert rc == 0 and "person" in out and "account" in out and "manage" in out and "change-keyfile" in out
    rc, out, _ = ready.run("account", "--help")
    assert "search" in out and "copy" in out and "keyfile" not in out.split("Details")[0]
    rc, out, _ = ready.run("account", "add", "--help")
    assert "Examples" in out and "alias" in out


def test_command_relocation_only_needs_layout(monkeypatch, ready):
    from passmgr.cli import layout
    monkeypatch.setitem(layout.LAYOUT, "account.copy", (None, "copy"))
    rc, out, _ = ready.run("--help")
    assert "Main commands" in out
    ready.run("account", "add", "a", "--person", "P", answers=[PW, "s", "", "", "zz", "zz", "", ""])
    assert ready.run("copy", "a", "--timeout", "0", answers=[PW])[0] == 0 and ready.clip.value == "zz"
    assert ready.run("account", "copy", "a", answers=[PW])[0] == 2


def test_add_name_is_positional_like_other_commands(ready):
    c = ready
    rc, out, _ = c.run("account", "add", "gmail", "--person", "Mario", answers=[PW, "s", "", "", "", "", ""])
    assert rc == 0 and "Account 'gmail' created" in out
    rc, _, err = c.run("account", "add", "--name", "x", "--person", "Mario", answers=[])
    assert rc == 2  # the old --name option no longer exists
    rc, out, _ = c.run("account", "add", "--help")
    assert "--name" not in out and "[name]" in out and "--show" in out


def test_add_hidden_by_default_visible_with_show(ready):
    c = ready
    # without --show: master password + password + confirmation + PIN are all hidden inputs
    c.run("account", "add", "a", "--person", "P", answers=[PW, "s", "", "", "pw-segreta", "pw-segreta", "", "pin", "1234", ""])
    secrets_hidden = [p for p, k in zip(c.last_prompter.asked, c.last_prompter.kinds) if k == "secret"]
    assert len(secrets_hidden) == 4  # master password, password, confirmation, PIN
    # with --show: only the master password is hidden; password, confirmation and PIN are entered in plaintext
    rc, out, _ = c.run("account", "add", "b", "--person", "P", "--show",
                       answers=[PW, "", "", "pw-visibile", "pw-visibile", "", "pin", "9999", ""])
    pr = c.last_prompter
    assert rc == 0 and pr.kinds.count("secret") == 1
    assert any("Confirm" in p for p in pr.asked)          # double confirmation is retained
    rc, _, err = c.run("account", "add", "c", "--person", "P", "--show",
                       answers=[PW, "", "", "one", "two", "three", "three", "", ""])
    assert rc == 0  # first confirmation is incorrect -> retry, then it matches
    assert "pw-visibile" in c.run("account", "get", "b", "--show", answers=[PW])[1]
    assert "pin: 9999" in c.run("account", "get", "b", "--show", answers=[PW])[1]


def test_add_show_displays_generated_password_without_asking(ready):
    c = ready
    rc, out, _ = c.run("account", "add", "g", "--person", "P", "--show",
                       answers=[PW, "s", "", "", "g", "16", "s", "s", "s", "s", "", ""])
    assert rc == 0 and "Generated password: " in out
    shown = out.split("Generated password: ")[1].splitlines()[0]
    assert len(shown) == 16
    assert c.run("account", "get", "g", "--show", answers=[PW])[1].count(shown) == 1


def test_edit_show_reveals_current_sensitive_values_and_keeps_confirmation(ready):
    c = ready
    c.run("account", "add", "a", "--person", "P", answers=[PW, "s", "u1", "", "pw1", "pw1", "", "pin", "1234", ""])
    # without --show: values are hidden, input is hidden
    c.run("account", "edit", "a", answers=[PW, "", "", "", ""])
    pr = c.last_prompter
    assert any("[hidden]" in p for p in pr.asked) and not any("[pw1]" in p or "[1234]" in p for p in pr.asked)
    assert pr.kinds.count("secret") == 3  # master password, password, PIN
    # with --show: current values are visible, input is in plaintext, password confirmation is retained
    rc, out, _ = c.run("account", "edit", "a", "--show",
                       answers=[PW, "", "pw2", "pw2", "5678", ""])
    pr = c.last_prompter
    assert rc == 0 and pr.kinds.count("secret") == 1
    assert any("[pw1]" in p for p in pr.asked) and any("[1234]" in p for p in pr.asked)
    assert any("Confirm" in p for p in pr.asked)
    got = c.run("account", "get", "a", "--show", answers=[PW])[1]
    assert "password: pw2" in got and "pin: 5678" in got
    # different confirmation -> error, no changes saved
    rc, _, err = c.run("account", "edit", "a", "--show", answers=[PW, "", "x1", "x2"])
    assert rc == 10 and "password: pw2" in c.run("account", "get", "a", "--show", answers=[PW])[1]
    # g with --show: password is displayed without prompting
    rc, out, _ = c.run("account", "edit", "a", "--show", answers=[PW, "", "g", "12", "s", "s", "s", "s", "", ""])
    assert rc == 0 and "Generated password: " in out