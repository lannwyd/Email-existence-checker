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


@pytest.mark.parametrize(
    "email",
    [
        "",
        "a@@example.com",
        ".a@example.com",
        "a..b@example.com",
        "a@-bad.example",
        "a@example",
        "a b@example.com",
        "a@ example.com",
        "a@example\n.com",
        f"{'a' * 65}@example.com",
        f"{'a' * 64}@{'b' * 63}.{'c' * 63}.{'d' * 63}.{'e' * 60}.com",
    ],
)
def test_rejects_invalid_syntax(email):
    assert validate_and_normalize_syntax(email)[0] is False


def test_outer_whitespace_is_trimmed():
    valid, normalized, _, _ = validate_and_normalize_syntax("  person@example.com\n")
    assert valid
    assert normalized == "person@example.com"


def test_role_and_disposable_data():
    assert is_role_account("support+campaign")
    assert is_disposable_domain("mailinator.com")
    assert is_disposable_domain("sub.mailinator.com")
    assert not is_disposable_domain("example.com")


@pytest.mark.asyncio
async def test_dns_lookup_distinguishes_null_mx_from_transient_failure(monkeypatch):
    import dns.exception
    import dns.resolver

    from app import dns_check

    class Resolver:
        async def resolve(self, domain, record_type):
            if record_type == "MX":
                return [type("Record", (), {"exchange": ".", "preference": 0})()]
            raise AssertionError("Null MX must not fall back to A/AAAA")

    monkeypatch.setattr(dns_check, "_create_resolver", Resolver)
    assert await dns_check.lookup_mx_or_fallback("null.example", use_cache=False) == []

    class FailingResolver:
        async def resolve(self, domain, record_type):
            raise dns.exception.Timeout

    monkeypatch.setattr(dns_check, "_create_resolver", FailingResolver)
    assert await dns_check.lookup_mx_or_fallback("timeout.example", use_cache=False) is None


@pytest.mark.asyncio
async def test_verification_uses_domain_routing_when_smtp_disabled(monkeypatch):
    from app import verifier
    from app.dns_check import MXRecord

    async def fake_lookup(domain, use_cache=True):
        assert domain == "example.com"
        return [MXRecord(priority=10, exchange="mx.example.com")]

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", fake_lookup)
    monkeypatch.setattr(verifier.settings, "SMTP_ENABLED", False)
    await verifier.result_cache.clear()
    result = await verifier.verify_email("person@example.com", use_cache=False)

    assert result.result == "deliverable"
    assert result.reason == "domain_accepts_mail"
    assert result.checks.syntax is True
    assert result.checks.mx is True
    assert result.checks.disposable is False
    assert result.checks.role is False
    assert result.checks.smtp is False
    assert result.mx_host == "mx.example.com"


@pytest.mark.asyncio
async def test_verification_smtp_deliverable(monkeypatch):
    from app import verifier
    from app.dns_check import MXRecord
    from app.smtp_check import SmtpResult

    async def fake_lookup(domain, use_cache=True):
        return [MXRecord(priority=10, exchange="mx.example.com")]

    async def fake_verify_smtp(email, mx_hosts, domain):
        return SmtpResult(verdict="deliverable", smtp_code=250, smtp_message="250 OK")

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", fake_lookup)
    monkeypatch.setattr(verifier.settings, "SMTP_ENABLED", True)
    import app.smtp_check
    monkeypatch.setattr(app.smtp_check, "verify_smtp", fake_verify_smtp)

    await verifier.result_cache.clear()
    result = await verifier.verify_email("person@example.com", use_cache=False)

    assert result.result == "deliverable"
    assert result.reason == "mailbox_exists"
    assert result.checks.syntax is True
    assert result.checks.mx is True
    assert result.checks.smtp is True
    assert result.smtp_code == 250


@pytest.mark.asyncio
async def test_verification_smtp_undeliverable_mailbox_not_found(monkeypatch):
    from app import verifier
    from app.dns_check import MXRecord
    from app.smtp_check import SmtpResult

    async def fake_lookup(domain, use_cache=True):
        return [MXRecord(priority=10, exchange="mx.example.com")]

    async def fake_verify_smtp(email, mx_hosts, domain):
        return SmtpResult(
            verdict="undeliverable",
            smtp_code=550,
            smtp_message="550 5.1.1 User unknown",
        )

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", fake_lookup)
    monkeypatch.setattr(verifier.settings, "SMTP_ENABLED", True)
    import app.smtp_check
    monkeypatch.setattr(app.smtp_check, "verify_smtp", fake_verify_smtp)

    await verifier.result_cache.clear()
    result = await verifier.verify_email("jhon.doe@example.com", use_cache=False)

    assert result.result == "undeliverable"
    assert result.reason == "mailbox_not_found"
    assert result.checks.syntax is True
    assert result.checks.mx is True
    assert result.checks.smtp is True
    assert result.smtp_code == 550


@pytest.mark.asyncio
async def test_verification_smtp_catch_all(monkeypatch):
    from app import verifier
    from app.dns_check import MXRecord
    from app.smtp_check import SmtpResult

    async def fake_lookup(domain, use_cache=True):
        return [MXRecord(priority=10, exchange="mx.example.com")]

    async def fake_verify_smtp(email, mx_hosts, domain):
        return SmtpResult(
            verdict="catch_all",
            smtp_code=250,
            smtp_message="catch_all_detected",
            is_catch_all=True,
        )

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", fake_lookup)
    monkeypatch.setattr(verifier.settings, "SMTP_ENABLED", True)
    import app.smtp_check
    monkeypatch.setattr(app.smtp_check, "verify_smtp", fake_verify_smtp)

    await verifier.result_cache.clear()
    result = await verifier.verify_email("someone@example.com", use_cache=False)

    assert result.result == "catch_all"
    assert result.reason == "catch_all_domain"
    assert result.checks.catch_all is True


@pytest.mark.asyncio
async def test_dns_failure_is_unknown_not_invalid(monkeypatch):
    from app import verifier

    async def failed_lookup(domain, use_cache=True):
        return None

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", failed_lookup)
    result = await verifier.verify_email("person@example.com", use_cache=False)
    assert result.result == "unknown"
    assert result.reason == "dns_lookup_failed"


@pytest.mark.asyncio
async def test_result_cache_does_not_store_plaintext_address(monkeypatch):
    from app import verifier
    from app.dns_check import MXRecord

    async def fake_lookup(domain, use_cache=True):
        return [MXRecord(priority=10, exchange="mx.example.com")]

    monkeypatch.setattr(verifier, "lookup_mx_or_fallback", fake_lookup)
    monkeypatch.setattr(verifier.settings, "SMTP_ENABLED", False)
    await verifier.result_cache.clear()
    await verifier.verify_email("private.person@example.com")

    assert all(
        "email" not in payload
        for _, payload in verifier.result_cache._memory.values()
    )
    assert all(
        "private.person" not in key
        for key in verifier.result_cache._memory
    )
    await verifier.result_cache.clear()
