import pytest

from passmgr.common.errors import AmbiguousError, ConflictError, NotFoundError, ValidationError
from passmgr.domain import lookup, passwordgen
from passmgr.domain.model import Vault, validate_vault

T0, T1, T2 = "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00"


def vault():
    v = Vault.new(T0)
    v.add_person("Mario", T0)
    v.add_account("Mario", "gmail", {"username": "m", "password": "p", "notes": ""}, T0)
    return v


def test_empty_optional_not_saved_and_metadata():
    f = vault().persons["Mario"]["gmail"].fields
    assert "notes" not in f and f["created_at"] == f["updated_at"] == f["password_changed_at"] == T0


def test_dates_rules():
    v = vault()
    assert v.update_account("Mario", "gmail", {"username": "x"}, T1)
    f = v.persons["Mario"]["gmail"].fields
    assert f["updated_at"] == T1 and f["password_changed_at"] == T0 and v.updated_at == T1
    assert not v.update_account("Mario", "gmail", {"username": "x"}, T2)  # no change
    assert v.updated_at == T1
    v.update_account("Mario", "gmail", {"password": "nuova"}, T2)
    assert v.persons["Mario"]["gmail"].fields["password_changed_at"] == T2


def test_reserved_fields_protected():
    v = vault()
    for bad in ("created_at", "Updated_At", "password_changed_at"):
        with pytest.raises(ValidationError):
            v.update_account("Mario", "gmail", {bad: "x"})
        with pytest.raises(ValidationError):
            v.add_account("Mario", "b", {bad: "x"})


def test_delete_field_and_person_policy():
    v = vault()
    v.update_account("Mario", "gmail", {"username": None})
    assert "username" not in v.persons["Mario"]["gmail"].fields
    with pytest.raises(ConflictError):
        v.delete_person("Mario")
    assert v.delete_person("Mario", with_accounts=True) == 1


def test_case_sensitive_names_and_lookup():
    v = vault()
    v.add_account("Mario", "Gmail", {})
    assert lookup.resolve_account({"Mario": ["gmail", "Gmail"]}, "gmail") == ("Mario", "gmail")  # same win
    with pytest.raises(AmbiguousError):
        lookup.resolve_account({"Mario": ["gmail", "Gmail"]}, "GMAIL")
    idx = {"A": ["gmail"], "B": ["gmail"]}
    with pytest.raises(AmbiguousError):
        lookup.resolve_account(idx, "gmail")
    assert lookup.resolve_account(idx, "GMAIL", "b") == ("B", "gmail")  # query case-insensitive
    with pytest.raises(NotFoundError):
        lookup.resolve_account(idx, "x")


def test_import_rejects_collisions_and_keeps_dates():
    v = Vault.new(T0)
    v.import_persons({"P": {"accounts": {"a": {"password": "x", "password_changed_at": "2026-01-05T10:00:00+02:00"}}}}, T1)
    f = v.persons["P"]["a"].fields
    assert f["password_changed_at"] == "2026-01-05T08:00:00+00:00" and f["created_at"] == T1
    with pytest.raises(ConflictError):
        v.import_persons({"P": {"accounts": {}}})
    with pytest.raises(ValidationError):
        Vault.new().import_persons({"Q": {"accounts": {"a": {"password_changed_at": "ieri"}}}})
    with pytest.raises(ValidationError):
        Vault.new().import_persons({"Q": {"accounts": {"a": {"created_at": "2026-01-01T00:00:00"}}}})  # without time zone


def test_validate_vault_rejects_bad_data():
    v = vault()
    v.persons["Mario"]["gmail"].fields["updated_at"] = "boh"
    with pytest.raises(ValidationError):
        validate_vault(v)


@pytest.mark.parametrize("kw", [dict(lower=False, upper=False, digits=False, symbols=False)])
def test_generator_requirements(kw):
    with pytest.raises(ValidationError):
        passwordgen.generate(10, **kw)
    for _ in range(50):
        p = passwordgen.generate(8)
        assert len(p) == 8 and any(c.isdigit() for c in p) and any(c.isupper() for c in p)
    assert passwordgen.generate(30, symbols=False).isalnum()
    with pytest.raises(ValidationError):
        passwordgen.generate(2)
