from datetime import date, datetime, timedelta, timezone

import pytest

from conftest import PW
from passmgr.app.accounts import parse_age_filter
from passmgr.common.errors import ValidationError


def iso(days_ago, hour=12):
    d = datetime.now(timezone.utc).replace(hour=hour, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    return d.isoformat()


@pytest.fixture
def populated(cli, tmp_path):
    """Vault with controlled dates (imported from files): Zed comes BEFORE Anna in the order of insertion."""
    cli.setup()
    f = tmp_path / "in.txt"
    f.write_text(f"""[Person: Zed]
[Account: gmail]
password = a
password_changed_at = {iso(2)}
[Account: amazon]
password = a
password_changed_at = {iso(90)}
[Account: nodate]
password = a
[Account: nopwd]
username = x

[Person: Anna]
[Account: bank]
password = a
password_changed_at = 2016-05-10T12:00:00+00:00
[Account: mail]
password = a
password_changed_at = 2016-12-23T12:00:00+00:00
[Account: spotify]
password = a
password_changed_at = {iso(1042)}
""")
    assert cli.run("manage", "import", str(f), answers=[PW])[0] == 0
    return cli


def names(out):
    return [l.split("  (")[0] for l in out.splitlines() if " / " in l and "(" in l]


def test_only_flag_defaults_to_zero_and_sorts_by_days_ascending(populated):
    rc, out, _ = populated.run("account", "search", "--password-older-than", answers=[PW])
    assert rc == 0
    assert names(out) == ["Zed / gmail", "Zed / amazon", "Anna / spotify", "Anna / mail", "Anna / bank"]
    assert "2 days ago" in out and "password changed on" in out
    assert "Zed / nodate" in out.split("Impossible to evaluate")[1]   # without a date: listed separately
    assert "nopwd" not in out                                          # without a password: not applicable


def test_only_flag_with_number(populated):
    rc, out, _ = populated.run("account", "search", "--password-older-than", "100", answers=[PW])
    assert names(out) == ["Anna / spotify", "Anna / mail", "Anna / bank"]


def test_date_is_exclusive_and_dmy_equals_ymd(populated):
    a = populated.run("account", "search", "--password-older-than", "23-12-2016", answers=[PW])[1]
    b = populated.run("account", "search", "--password-older-than", "2016-12-23", answers=[PW])[1]
    assert names(a) == names(b) == ["bank"]          # 23-12-2016 is excluded
    c = populated.run("account", "search", "--password-older-than", "24-12-2016", answers=[PW])[1]
    assert names(c) == ["Anna / mail", "Anna / bank"]       # sorted by days ascending


def test_combined_params_are_alphabetical_not_by_days(populated):
    out = populated.run("account", "search", "--person", "Anna", "--password-older-than", answers=[PW])[1]
    assert names(out) == ["Anna / bank", "Anna / mail", "Anna / spotify"]
    out = populated.run("account", "search", "a", "--password-older-than", "0", answers=[PW])[1]
    assert names(out) == sorted(names(out), key=str.casefold) and "Zed / gmail" in out
    out = populated.run("account", "search", "a", answers=[PW])[1]   # alphabetical order even without an age filter
    assert out.splitlines()[0].startswith("Anna / ")


def test_zero_is_a_valid_explicit_value(populated):
    a = populated.run("account", "search", "--password-older-than", "0", answers=[PW])[1]
    b = populated.run("account", "search", "--password-older-than", answers=[PW])[1]
    assert a == b


@pytest.mark.parametrize("value, fragment", [
    ("-5", "negative"), ("31-02-2016", "does not exist"), ("23/12/2016", "Unrecognized format"),
    ("01-01-2999", "future"), ("gmail", "If you meant to search"), ("ieri", "Format"),
])
def test_errors_exit_10_before_asking_password(populated, value, fragment):
    rc, _, err = populated.run("account", "search", "--password-older-than", value, answers=[])  # no prompt
    assert rc == 10 and fragment in err


def test_repeated_option_rejected(populated):
    rc, _, err = populated.run("account", "search", "--password-older-than", "10",
                               "--password-older-than", "20", answers=[])
    assert rc == 10 and "repeated" in err


def test_query_before_flag_works(populated):
    out = populated.run("account", "search", "gmail", "--password-older-than", answers=[PW])[1]
    assert names(out) == ["Zed / gmail"]


def test_parse_age_filter_units():
    t = date(2026, 10, 30)
    assert parse_age_filter("50", t).days == 50 and parse_age_filter(" 0 ", t).days == 0
    assert parse_age_filter("3-4-2020", t).before == date(2020, 4, 3)
    assert parse_age_filter("2020-04-03", t).before == date(2020, 4, 3)
    assert parse_age_filter("30-10-2026", t).before == t
    for bad in ("", "1.5", "2020/04/03", "32-01-2020", "1-1-20", "10 days"):
        with pytest.raises(ValidationError):
            parse_age_filter(bad, t)


def test_help_documents_optional_value(populated):
    out = populated.run("account", "search", "--help")[1]
    assert "[--password-older-than [DAYS|DATE]]" in out and "DD-MM-YYYY" in out
    assert "repeatable" not in out.split("--password-older-than")[1].split("--where")[0]
