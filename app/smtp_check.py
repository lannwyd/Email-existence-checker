"""SMTP envelope verification — checks whether a mailbox exists."""

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Literal, Optional

from app.config import settings

logger = logging.getLogger("email_verifier.smtp")

SmtpVerdict = Literal["deliverable", "undeliverable", "catch_all", "unknown"]


@dataclass(frozen=True)
class SmtpResult:
    verdict: SmtpVerdict
    smtp_code: Optional[int] = None
    smtp_message: str = ""
    is_catch_all: bool = False
    duration_ms: int = 0


class DomainThrottler:
    """Per-domain concurrency limiter with minimum interval."""

    def __init__(self, max_concurrent: int = 2, min_interval: float = 1.0) -> None:
        self._semaphores: Dict[str, asyncio.Semaphore] = {}
        self._last_access: Dict[str, float] = {}
        self._lock = asyncio.Lock()
        self._max = max_concurrent
        self._interval = min_interval

    async def acquire(self, domain: str) -> None:
        async with self._lock:
            if domain not in self._semaphores:
                self._semaphores[domain] = asyncio.Semaphore(self._max)
            sem = self._semaphores[domain]
        await sem.acquire()
        try:
            async with self._lock:
                last = self._last_access.get(domain, 0.0)
                now = time.monotonic()
                wait = self._interval - (now - last)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last_access[domain] = time.monotonic()
        except BaseException:
            sem.release()
            raise

    def release(self, domain: str) -> None:
        sem = self._semaphores.get(domain)
        if sem:
            sem.release()


domain_throttler = DomainThrottler(
    max_concurrent=settings.SMTP_MAX_CONCURRENT_PER_DOMAIN,
    min_interval=settings.SMTP_MIN_INTERVAL_SECONDS,
)


async def _read_response(reader: asyncio.StreamReader, timeout: float) -> str:
    """Read a single SMTP response line."""
    raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace").strip()


async def _read_multiline(reader: asyncio.StreamReader, timeout: float) -> str:
    """Read a multi-line SMTP response (e.g. EHLO or multiline error)."""
    lines: List[str] = []
    while True:
        raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not raw:
            break
        text = raw.decode("utf-8", errors="replace").strip()
        lines.append(text)
        # In SMTP: "250-..." is continuation, "250 ..." or "250" is terminal line.
        if len(text) >= 4 and text[3] != "-":
            break
        elif len(text) == 3 and text.isdigit():
            break
    return "\n".join(lines)


async def _smtp_session(
    mx_host: str, email: str, timeout: float
) -> SmtpResult:
    """Single SMTP RCPT TO probe against one MX host."""
    start = time.perf_counter()

    def elapsed_ms() -> int:
        return int((time.perf_counter() - start) * 1000)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(mx_host, 25), timeout=timeout
        )
    except (asyncio.TimeoutError, OSError) as exc:
        return SmtpResult(
            verdict="unknown",
            smtp_message=f"connect_failed: {exc}",
            duration_ms=elapsed_ms(),
        )

    try:
        # Read server greeting banner
        banner = await _read_multiline(reader, timeout)
        if not banner.startswith("220"):
            code = int(banner[:3]) if banner[:3].isdigit() else 0
            return SmtpResult(
                verdict="unknown",
                smtp_code=code,
                smtp_message=banner,
                duration_ms=elapsed_ms(),
            )

        # EHLO greeting
        ehlo_domain = settings.SMTP_EHLO_DOMAIN or "localhost"
        writer.write(f"EHLO {ehlo_domain}\r\n".encode("utf-8"))
        await writer.drain()
        ehlo_resp = await _read_multiline(reader, timeout)
        if not ehlo_resp.startswith("250"):
            # Fallback to HELO if EHLO not accepted
            writer.write(f"HELO {ehlo_domain}\r\n".encode("utf-8"))
            await writer.drain()
            helo_resp = await _read_multiline(reader, timeout)
            if not helo_resp.startswith("250"):
                return SmtpResult(
                    verdict="unknown",
                    smtp_message=f"greeting_rejected: {helo_resp}",
                    duration_ms=elapsed_ms(),
                )

        # MAIL FROM (RFC 5321 reverse-path, default null <>)
        sender = settings.SMTP_SENDER_ADDRESS
        writer.write(f"MAIL FROM:<{sender}>\r\n".encode("utf-8"))
        await writer.drain()
        mail_resp = await _read_multiline(reader, timeout)
        if not mail_resp.startswith("250"):
            return SmtpResult(
                verdict="unknown",
                smtp_message=f"mail_from_rejected: {mail_resp}",
                duration_ms=elapsed_ms(),
            )

        # RCPT TO — the mailbox existence check
        writer.write(f"RCPT TO:<{email}>\r\n".encode("utf-8"))
        await writer.drain()
        rcpt_resp = await _read_multiline(reader, timeout)
        code_str = rcpt_resp[:3]
        code = int(code_str) if code_str.isdigit() else 0

        if code in (250, 251):
            return SmtpResult(
                verdict="deliverable",
                smtp_code=code,
                smtp_message=rcpt_resp,
                duration_ms=elapsed_ms(),
            )
        elif code in (550, 551, 552, 553, 554):
            return SmtpResult(
                verdict="undeliverable",
                smtp_code=code,
                smtp_message=rcpt_resp,
                duration_ms=elapsed_ms(),
            )
        else:
            # 4xx temporary failure, greylisting, or unexpected status
            return SmtpResult(
                verdict="unknown",
                smtp_code=code,
                smtp_message=rcpt_resp,
                duration_ms=elapsed_ms(),
            )

    except (asyncio.TimeoutError, OSError, UnicodeDecodeError) as exc:
        return SmtpResult(
            verdict="unknown",
            smtp_message=f"session_error: {exc}",
            duration_ms=elapsed_ms(),
        )
    finally:
        try:
            writer.write(b"QUIT\r\n")
            await writer.drain()
            try:
                await asyncio.wait_for(reader.readline(), timeout=1.0)
            except Exception:
                pass
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _is_catch_all(mx_host: str, domain: str, timeout: float) -> bool:
    """Probe with a random non-existent address to detect catch-all servers."""
    probe_local = f"agy-probe-{secrets.token_hex(8)}"
    probe_email = f"{probe_local}@{domain}"
    result = await _smtp_session(mx_host, probe_email, timeout)
    return result.verdict == "deliverable"


async def verify_smtp(
    email: str, mx_hosts: List[str], domain: str
) -> SmtpResult:
    """Full SMTP verification: tries MX hosts in order, detects catch-all."""
    if not mx_hosts:
        return SmtpResult(verdict="unknown", smtp_message="no_mx_hosts")

    await domain_throttler.acquire(domain)
    try:
        last_result: Optional[SmtpResult] = None
        for mx_host in mx_hosts[:3]:
            result = await _smtp_session(mx_host, email, settings.SMTP_TIMEOUT)
            last_result = result

            if result.verdict == "deliverable":
                # Check if domain is catch-all
                is_catch_all = await _is_catch_all(mx_host, domain, settings.SMTP_TIMEOUT)
                if is_catch_all:
                    return SmtpResult(
                        verdict="catch_all",
                        smtp_code=result.smtp_code,
                        smtp_message="catch_all_detected",
                        is_catch_all=True,
                        duration_ms=result.duration_ms,
                    )
                return result

            if result.verdict == "undeliverable":
                return result  # Definitive rejection

            # For "unknown", continue to next MX host
            continue

        return last_result or SmtpResult(verdict="unknown", smtp_message="all_mx_hosts_exhausted")
    finally:
        domain_throttler.release(domain)
