import asyncio
import pytest
from unittest.mock import AsyncMock, MagicMock

from app.config import settings
from app import smtp_check
from app.smtp_check import DomainThrottler, SmtpResult, verify_smtp


@pytest.fixture(autouse=True)
def reset_throttler():
    smtp_check.domain_throttler = DomainThrottler(max_concurrent=2, min_interval=0.01)


class MockStreamWriter:
    def __init__(self):
        self.written = []
        self.closed = False

    def write(self, data: bytes):
        self.written.append(data)

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def create_mock_stream_reader(lines: list[bytes]) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for line in lines:
        reader.feed_data(line)
    reader.feed_eof()
    return reader


@pytest.mark.asyncio
async def test_read_multiline():
    lines = [
        b"250-smtp.google.com at your service\r\n",
        b"250-SIZE 35882577\r\n",
        b"250 8BITMIME\r\n",
    ]
    reader = create_mock_stream_reader(lines)
    result = await smtp_check._read_multiline(reader, timeout=1.0)
    assert "250-smtp.google.com" in result
    assert "250 8BITMIME" in result


@pytest.mark.asyncio
async def test_smtp_session_deliverable(monkeypatch):
    responses = [
        b"220 mx.example.com ESMTP\r\n",
        b"250-mx.example.com\r\n250 HELP\r\n",
        b"250 2.1.0 OK\r\n",
        b"250 2.1.5 Recipient OK\r\n",
        b"221 2.0.0 Bye\r\n",
    ]
    reader = create_mock_stream_reader(responses)
    writer = MockStreamWriter()

    async def fake_open_connection(host, port):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    result = await smtp_check._smtp_session("mx.example.com", "user@example.com", timeout=2.0)
    assert result.verdict == "deliverable"
    assert result.smtp_code == 250
    assert writer.closed


@pytest.mark.asyncio
async def test_smtp_session_undeliverable_550(monkeypatch):
    responses = [
        b"220 mx.example.com ESMTP\r\n",
        b"250-mx.example.com\r\n250 HELP\r\n",
        b"250 2.1.0 OK\r\n",
        b"550 5.1.1 User unknown\r\n",
        b"221 2.0.0 Bye\r\n",
    ]
    reader = create_mock_stream_reader(responses)
    writer = MockStreamWriter()

    async def fake_open_connection(host, port):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    result = await smtp_check._smtp_session("mx.example.com", "jhon.doe@example.com", timeout=2.0)
    assert result.verdict == "undeliverable"
    assert result.smtp_code == 550
    assert "User unknown" in result.smtp_message


@pytest.mark.asyncio
async def test_smtp_session_connect_timeout(monkeypatch):
    async def fake_open_connection(host, port):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    result = await smtp_check._smtp_session("mx.example.com", "user@example.com", timeout=0.1)
    assert result.verdict == "unknown"
    assert "connect_failed" in result.smtp_message


@pytest.mark.asyncio
async def test_verify_smtp_catch_all_detection(monkeypatch):
    # First call: real email -> deliverable
    # Second call: catch-all probe -> deliverable
    calls = []

    async def fake_smtp_session(mx_host, email, timeout):
        calls.append(email)
        return SmtpResult(verdict="deliverable", smtp_code=250, smtp_message="250 OK")

    monkeypatch.setattr(smtp_check, "_smtp_session", fake_smtp_session)

    result = await verify_smtp("real@example.com", ["mx.example.com"], "example.com")
    assert result.verdict == "catch_all"
    assert result.is_catch_all is True
    assert len(calls) == 2
    assert calls[0] == "real@example.com"
    assert "agy-probe-" in calls[1]


@pytest.mark.asyncio
async def test_verify_smtp_not_catch_all(monkeypatch):
    # First call: real email -> deliverable
    # Second call: catch-all probe -> undeliverable
    calls = []

    async def fake_smtp_session(mx_host, email, timeout):
        calls.append(email)
        if "agy-probe-" in email:
            return SmtpResult(verdict="undeliverable", smtp_code=550, smtp_message="550 Unknown")
        return SmtpResult(verdict="deliverable", smtp_code=250, smtp_message="250 OK")

    monkeypatch.setattr(smtp_check, "_smtp_session", fake_smtp_session)

    result = await verify_smtp("real@example.com", ["mx.example.com"], "example.com")
    assert result.verdict == "deliverable"
    assert result.is_catch_all is False
    assert result.smtp_code == 250


@pytest.mark.asyncio
async def test_verify_smtp_fallback_mx(monkeypatch):
    # MX 1 fails with unknown, MX 2 succeeds
    hosts_contacted = []

    async def fake_smtp_session(mx_host, email, timeout):
        hosts_contacted.append(mx_host)
        if mx_host == "mx1.example.com":
            return SmtpResult(verdict="unknown", smtp_message="connect timeout")
        if "agy-probe-" in email:
            return SmtpResult(verdict="undeliverable", smtp_code=550)
        return SmtpResult(verdict="deliverable", smtp_code=250)

    monkeypatch.setattr(smtp_check, "_smtp_session", fake_smtp_session)

    result = await verify_smtp("user@example.com", ["mx1.example.com", "mx2.example.com"], "example.com")
    assert result.verdict == "deliverable"
    assert "mx1.example.com" in hosts_contacted
    assert "mx2.example.com" in hosts_contacted
