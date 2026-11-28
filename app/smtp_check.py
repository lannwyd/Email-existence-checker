import asyncio
import logging
import secrets
import string
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Tuple
import aiosmtplib

from app.config import settings
from app.dns_check import MXRecord

logger = logging.getLogger("email_verifier.smtp")


class SMTPStatus(str, Enum):
    DELIVERABLE = "deliverable"
    UNDELIVERABLE = "undeliverable"
    CATCH_ALL = "catch_all"
    UNKNOWN = "unknown"


@dataclass
class SMTPProbeResult:
    status: SMTPStatus
    mx_host: Optional[str] = None
    smtp_code: Optional[int] = None
    reason: str = ""
    catch_all: Optional[bool] = None


class MXRateLimiter:
    """
    Limits both concurrent connections and requests-per-minute to each MX host
    so the server IP does not get greylisted or blacklisted.
    """

    def __init__(self, max_per_minute: int = 30, max_concurrent: int = 3) -> None:
        self.max_per_minute = max_per_minute
        self.max_concurrent = max_concurrent
        self._semaphores: Dict[str, asyncio.Semaphore] = {}
        self._windows: Dict[str, deque] = {}
        self._lock = asyncio.Lock()

    async def _get_host_primitives(self, host: str) -> Tuple[asyncio.Semaphore, deque]:
        key = host.lower()
        async with self._lock:
            if key not in self._semaphores:
                self._semaphores[key] = asyncio.Semaphore(self.max_concurrent)
                self._windows[key] = deque()
            return self._semaphores[key], self._windows[key]

    async def acquire(self, host: str) -> bool:
        sem, window = await self._get_host_primitives(host)
        async with self._lock:
            now = time.monotonic()
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= self.max_per_minute:
                return False
            window.append(now)
        await sem.acquire()
        return True

    async def release(self, host: str) -> None:
        sem, _ = await self._get_host_primitives(host)
        sem.release()


mx_rate_limiter = MXRateLimiter(
    max_per_minute=settings.MX_RATE_LIMIT_PER_MINUTE,
    max_concurrent=settings.MX_MAX_CONCURRENT_PER_HOST,
)


def _generate_random_email(domain: str) -> str:
    alphabet = string.ascii_lowercase + string.digits
    token = "".join(secrets.choice(alphabet) for _ in range(18))
    return f"verify-probe-{token}@{domain}"


async def _probe_single_mx(
    mx_host: str,
    target_email: str,
    domain: str,
    check_catch_all: bool = True,
) -> SMTPProbeResult:
    """
    Connect to `mx_host` on port 25 and run:
      EHLO -> STARTTLS (opportunistic if offered) -> MAIL FROM -> RCPT TO -> QUIT
    Also tests a random address on the same connection (or second RCPT TO after RSET)
    to detect catch-all servers.
    """
    acquired = await mx_rate_limiter.acquire(mx_host)
    if not acquired:
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            reason="mx_rate_limited",
        )

    smtp = aiosmtplib.SMTP(
        hostname=mx_host,
        port=settings.SMTP_PORT,
        timeout=settings.SMTP_TIMEOUT,
        local_hostname=settings.HELO_HOSTNAME,
        start_tls=False,
        validate_certs=False,
    )

    try:
        await smtp.connect()
        await smtp.ehlo()

        # Opportunistic STARTTLS if supported by the server
        if smtp.supports_extension("starttls"):
            try:
                await smtp.starttls(validate_certs=False)
                await smtp.ehlo()
            except Exception:
                # If STARTTLS negotiation fails, continue or reconnect plain if still open
                if not smtp.is_connected:
                    await smtp.connect()
                    await smtp.ehlo()

        mail_code, mail_msg = await smtp.mail(settings.MAIL_FROM)
        if mail_code < 200 or mail_code >= 300:
            return SMTPProbeResult(
                status=SMTPStatus.UNKNOWN,
                mx_host=mx_host,
                smtp_code=mail_code,
                reason="smtp_mail_from_rejected",
            )

        rcpt_code, rcpt_msg = await smtp.rcpt(target_email)

        # 250 / 251: server accepted the recipient
        if rcpt_code in (250, 251):
            is_catch_all = False
            if check_catch_all and settings.ENABLE_CATCH_ALL_CHECK:
                random_email = _generate_random_email(domain)
                try:
                    # Probe random recipient to detect catch-all domain
                    ca_code, _ = await smtp.rcpt(random_email)
                    if ca_code in (250, 251):
                        is_catch_all = True
                except aiosmtplib.SMTPRecipientRefused:
                    is_catch_all = False
                except Exception:
                    # Try after RSET if server only allows 1 RCPT per transaction
                    try:
                        await smtp.rset()
                        m_code, _ = await smtp.mail(settings.MAIL_FROM)
                        if 200 <= m_code < 300:
                            ca_code, _ = await smtp.rcpt(random_email)
                            if ca_code in (250, 251):
                                is_catch_all = True
                    except Exception:
                        is_catch_all = False

            if is_catch_all:
                return SMTPProbeResult(
                    status=SMTPStatus.CATCH_ALL,
                    mx_host=mx_host,
                    smtp_code=rcpt_code,
                    reason="catch_all",
                    catch_all=True,
                )

            return SMTPProbeResult(
                status=SMTPStatus.DELIVERABLE,
                mx_host=mx_host,
                smtp_code=rcpt_code,
                reason="accepted",
                catch_all=False,
            )

        # Definitive mailbox rejection codes
        if rcpt_code in (550, 551, 553) or (500 <= rcpt_code < 600):
            return SMTPProbeResult(
                status=SMTPStatus.UNDELIVERABLE,
                mx_host=mx_host,
                smtp_code=rcpt_code,
                reason="mailbox_not_found",
                catch_all=False,
            )

        # 4xx temporary failure / greylisting
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            smtp_code=rcpt_code,
            reason="smtp_temporary_error",
        )

    except aiosmtplib.SMTPRecipientRefused as exc:
        code = getattr(exc, "code", 550)
        if code in (550, 551, 553) or (500 <= code < 600):
            return SMTPProbeResult(
                status=SMTPStatus.UNDELIVERABLE,
                mx_host=mx_host,
                smtp_code=code,
                reason="mailbox_not_found",
                catch_all=False,
            )
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            smtp_code=code,
            reason="smtp_temporary_error",
        )
    except aiosmtplib.SMTPResponseException as exc:
        code = getattr(exc, "code", 450)
        if code in (550, 551, 553):
            return SMTPProbeResult(
                status=SMTPStatus.UNDELIVERABLE,
                mx_host=mx_host,
                smtp_code=code,
                reason="mailbox_not_found",
                catch_all=False,
            )
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            smtp_code=code,
            reason="smtp_error",
        )
    except (asyncio.TimeoutError, TimeoutError):
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            reason="smtp_timeout",
        )
    except OSError:
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            reason="smtp_connection_error",
        )
    except Exception:
        return SMTPProbeResult(
            status=SMTPStatus.UNKNOWN,
            mx_host=mx_host,
            reason="smtp_unexpected_error",
        )
    finally:
        try:
            if smtp.is_connected:
                await smtp.quit()
        except Exception:
            try:
                smtp.close()
            except Exception:
                pass
        await mx_rate_limiter.release(mx_host)


async def verify_smtp_with_fallback(
    mx_records: List[MXRecord],
    target_email: str,
    domain: str,
    check_catch_all: bool = True,
) -> SMTPProbeResult:
    """
    Iterate through MX servers in priority order.
    - Stop immediately on DELIVERABLE, UNDELIVERABLE, or CATCH_ALL.
    - On UNKNOWN (4xx, timeout, connection refusal), try the next MX server.
    """
    last_result = SMTPProbeResult(status=SMTPStatus.UNKNOWN, reason="no_mx_reachable")
    for record in mx_records:
        result = await _probe_single_mx(
            mx_host=record.exchange,
            target_email=target_email,
            domain=domain,
            check_catch_all=check_catch_all,
        )
        if result.status in (
            SMTPStatus.DELIVERABLE,
            SMTPStatus.UNDELIVERABLE,
            SMTPStatus.CATCH_ALL,
        ):
            return result
        last_result = result
    return last_result
