import pytest

from app.verifier import (
    is_disposable_domain,
    is_role_account,
    validate_and_normalize_syntax,
)


def test_normalizes_idn_domain():
    valid, normalized, local, domain = validate_and_normalize_syntax(" Person@bücher.de ")
    assert valid
    assert local == "Person"
    assert domain == "xn--bcher-kva.de"
    assert normalized == "Person@xn--bcher-kva.de"


@pytest.mark.parametrize("email", ["", "a@@example.com", ".a@example.com", "a..b@example.com", "a@-bad.example", "a@example", "a b@example.com"])
def test_rejects_invalid_syntax(email):
    assert validate_and_normalize_syntax(email)[0] is False


def test_role_and_disposable_data():
    assert is_role_account("support+campaign")
    assert is_disposable_domain("mailinator.com")
    assert is_disposable_domain("sub.mailinator.com")
    assert not is_disposable_domain("example.com")
