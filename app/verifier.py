import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
import idna
from pydantic import BaseModel, Field

from app.config import settings
from app.dns_check import lookup_mx_or_fallback

logger = logging.getLogger("email_verifier")
_CACHE_HMAC_KEY = (settings.CACHE_KEY_SECRET or secrets.token_hex(32)).encode("utf-8")

ResultCategory = Literal[
    "deliverable", "undeliverable", "valid", "invalid", "risky", "catch_all", "unknown"
]

# Local-part RFC 5321/5322 unquoted atom characters
_LOCAL_PART_RE = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+$"
)
_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


class ChecksDetail(BaseModel):
    syntax: bool = False
    mx: bool = False
    disposable: bool = False
    role: bool = False
    smtp: bool = False
    catch_all: bool = False


class VerificationResponse(BaseModel):
    email: str
    result: ResultCategory
    reason: str
    checks: ChecksDetail
    mx_host: Optional[str] = None
    smtp_code: Optional[int] = None
    duration_ms: int = Field(ge=0)


@lru_cache(maxsize=1)
def load_disposable_domains() -> Set[str]:
    path: Path = settings.DATA_DIR / "disposable.txt"
    domains: Set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip().lower()
            if cleaned and not cleaned.startswith("#"):
                domains.add(cleaned)
    return domains


@lru_cache(maxsize=1)
def load_role_prefixes() -> Set[str]:
    path: Path = settings.DATA_DIR / "roles.txt"
    roles: Set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip().lower()
            if cleaned and not cleaned.startswith("#"):
                roles.add(cleaned)
    return roles


def validate_and_normalize_syntax(raw_email: str) -> Tuple[bool, str, str, str]:
    """
    Validate email syntax and normalize it:
    - Strip surrounding whitespace
    - Ensure single '@'
    - Validate local part length (<=64), no leading/trailing/consecutive dots
    - Convert IDN domain to ASCII punycode via idna and lowercase it
    - Validate domain labels and TLD

    Returns: (is_valid, normalized_email, local_part, ascii_domain)
    """
    if not isinstance(raw_email, str):
        return False, "", "", ""

    candidate = raw_email.strip()
    if not candidate or len(candidate) > 320 or any(ch.isspace() for ch in candidate):
        return False, candidate, "", ""

    if candidate.count("@") != 1:
        return False, candidate, "", ""

    local_part, domain_part = candidate.split("@", 1)
    if not local_part or not domain_part:
        return False, candidate, "", ""

    if len(local_part) > 64:
        return False, candidate, "", ""

    if (
        local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
        or not _LOCAL_PART_RE.match(local_part)
    ):
        return False, candidate, "", ""

    domain_part = domain_part.lower()
    if (
        domain_part.startswith(".")
        or domain_part.endswith(".")
        or ".." in domain_part
    ):
        return False, candidate, "", ""

    try:
        ascii_domain = idna.encode(domain_part).decode("ascii").lower()
    except idna.IDNAError:
        return False, candidate, "", ""

    if len(ascii_domain) > 253 or "." not in ascii_domain:
        return False, candidate, "", ""

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False, candidate, "", ""

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            return False, candidate, "", ""

    # TLD cannot be all-numeric
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False, candidate, "", ""

    normalized_email = f"{local_part}@{ascii_domain}"
    if len(normalized_email.encode("ascii")) > 254:
        return False, candidate, "", ""
    return True, normalized_email, local_part, ascii_domain


def is_disposable_domain(domain: str) -> bool:
    disposables = load_disposable_domains()
    parts = domain.lower().split(".")
    # Check exact domain and parent domains (e.g. sub.mailinator.com)
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in disposables:
            return True
    return False


def is_role_account(local_part: str) -> bool:
    roles = load_role_prefixes()
    # Strip sub-addressing tag (+...)
    base_local = local_part.split("+", 1)[0].lower()
    return base_local in roles


class ResultCache:
    """In-memory TTL cache with optional Redis backing for verification results."""

    def __init__(self, ttl: int = 3600, redis_url: Optional[str] = None) -> None:
        self.ttl = ttl
        self.redis_url = redis_url
        self._memory: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._lock = asyncio.Lock()
        self._redis = None

    async def _get_redis(self):
        if not self.redis_url:
            return None
        if self._redis is None:
            import redis.asyncio as aioredis
            self._redis = aioredis.from_url(self.redis_url, decode_responses=True)
        return self._redis

    async def get(self, email_key: str) -> Optional[Dict[str, Any]]:
        if self.ttl <= 0:
            return None
        r = await self._get_redis()
        if r is not None:
            try:
                raw = await r.get(f"email_verify:{email_key}")
                if raw:
                    return json.loads(raw)
            except Exception:
                pass

        now = time.monotonic()
        async with self._lock:
            entry = self._memory.get(email_key)
            if not entry:
                return None
            expires_at, payload = entry
            if now >= expires_at:
                del self._memory[email_key]
                return None
            return dict(payload)

    async def set(self, email_key: str, data: Dict[str, Any]) -> None:
        if self.ttl <= 0:
            return
        r = await self._get_redis()
        # The submitted address is supplied by the caller on a cache hit; never
        # persist it in Redis or in the in-process result cache.
        payload = {key: value for key, value in data.items() if key != "email"}
        if r is not None:
            try:
                await r.setex(f"email_verify:{email_key}", self.ttl, json.dumps(payload))
            except Exception:
                pass

        expires_at = time.monotonic() + self.ttl
        async with self._lock:
            if len(self._memory) >= 10_000:
                oldest_key = min(self._memory, key=lambda key: self._memory[key][0])
                del self._memory[oldest_key]
            self._memory[email_key] = (expires_at, dict(payload))

    async def clear(self) -> None:
        async with self._lock:
            self._memory.clear()


result_cache = ResultCache(ttl=settings.CACHE_TTL, redis_url=settings.REDIS_URL)


async def verify_email(raw_email: str, use_cache: bool = True) -> VerificationResponse:
    """Check syntax, disposable/role flags, and domain mail routing.

    DNS cannot establish whether a particular mailbox exists. No SMTP probes
    or mail delivery are performed.
    """
    start_time = time.perf_counter()
    checks = ChecksDetail()

    # Step 1: Syntax & normalization
    syntax_ok, normalized_email, local_part, domain = validate_and_normalize_syntax(raw_email)
    if not syntax_ok:
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        return VerificationResponse(
            email=raw_email.strip() if isinstance(raw_email, str) else "",
            result="invalid",
            reason="invalid_syntax",
            checks=checks,
            mx_host=None,
            duration_ms=duration_ms,
        )

    checks.syntax = True
    cache_key = hmac.new(
        _CACHE_HMAC_KEY, normalized_email.lower().encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if use_cache:
        cached = await result_cache.get(cache_key)
        if cached is not None:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            cached["email"] = normalized_email
            cached["duration_ms"] = duration_ms
            return VerificationResponse(**cached)

    # Step 2: Disposable domain detection
    checks.disposable = is_disposable_domain(domain)

    # Step 3: Role account detection
    checks.role = is_role_account(local_part)

    # Step 4: DNS MX / A / AAAA lookup
    mx_records = await lookup_mx_or_fallback(domain, use_cache=use_cache)
    if mx_records is None:
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        return VerificationResponse(
            email=normalized_email,
            result="unknown",
            reason="dns_lookup_failed",
            checks=checks,
            mx_host=None,
            duration_ms=duration_ms,
        )

    if not mx_records:
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        resp = VerificationResponse(
            email=normalized_email,
            result="invalid",
            reason="no_mx_records",
            checks=checks,
            mx_host=None,
            duration_ms=duration_ms,
        )
        if use_cache:
            await result_cache.set(cache_key, resp.model_dump())
        return resp

    checks.mx = True
    primary_mx = mx_records[0].exchange
    smtp_code: Optional[int] = None

    # Step 5: SMTP mailbox verification (if enabled)
    if settings.SMTP_ENABLED:
        from app.smtp_check import verify_smtp

        mx_host_list = [rec.exchange for rec in mx_records]
        smtp_result = await verify_smtp(normalized_email, mx_host_list, domain)

        checks.smtp = smtp_result.verdict in ("deliverable", "undeliverable")
        checks.catch_all = smtp_result.is_catch_all
        smtp_code = smtp_result.smtp_code

        if smtp_result.verdict == "undeliverable":
            final_result = "undeliverable"
            final_reason = "mailbox_not_found"
        elif smtp_result.verdict == "catch_all":
            final_result = "catch_all"
            final_reason = "catch_all_domain"
        elif smtp_result.verdict == "deliverable":
            if checks.disposable:
                final_result = "risky"
                final_reason = "disposable_domain"
            elif checks.role:
                final_result = "risky"
                final_reason = "role_account"
            else:
                final_result = "deliverable"
                final_reason = "mailbox_exists"
        else:
            final_result = "unknown"
            final_reason = "smtp_verification_inconclusive"
    else:
        if checks.disposable:
            final_result = "risky"
            final_reason = "disposable_domain"
        elif checks.role:
            final_result = "risky"
            final_reason = "role_account"
        else:
            final_result = "deliverable"
            final_reason = "domain_accepts_mail"

    duration_ms = int((time.perf_counter() - start_time) * 1000)
    response = VerificationResponse(
        email=normalized_email,
        result=final_result,
        reason=final_reason,
        checks=checks,
        mx_host=primary_mx,
        smtp_code=smtp_code,
        duration_ms=duration_ms,
    )

    # Only cache deterministic outcomes (deliverable, undeliverable, valid, invalid, risky, catch_all)
    if use_cache and final_result in (
        "deliverable",
        "undeliverable",
        "valid",
        "invalid",
        "risky",
        "catch_all",
    ):
        await result_cache.set(cache_key, response.model_dump())

    logger.info(
        json.dumps(
            {
                "event": "email_verified",
                "result": final_result,
                "reason": final_reason,
                "duration_ms": duration_ms,
            }
        )
    )

    return response
