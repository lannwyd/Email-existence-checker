import asyncio
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import dns.asyncresolver
import dns.exception
import dns.rdatatype

from app.config import settings


@dataclass(frozen=True)
class MXRecord:
    priority: int
    exchange: str


class DNSCache:
    """In-memory TTL cache for DNS/MX records."""

    def __init__(self, ttl: int = 3600) -> None:
        self.ttl = ttl
        self._store: Dict[str, Tuple[float, List[MXRecord]]] = {}
        self._lock = asyncio.Lock()

    async def get(self, domain: str) -> Optional[List[MXRecord]]:
        if self.ttl <= 0:
            return None
        now = time.monotonic()
        async with self._lock:
            entry = self._store.get(domain)
            if not entry:
                return None
            expires_at, records = entry
            if now >= expires_at:
                del self._store[domain]
                return None
            return list(records)

    async def set(self, domain: str, records: List[MXRecord]) -> None:
        if self.ttl <= 0:
            return
        expires_at = time.monotonic() + self.ttl
        async with self._lock:
            if len(self._store) >= 10_000:
                oldest_domain = min(self._store, key=lambda key: self._store[key][0])
                del self._store[oldest_domain]
            self._store[domain] = (expires_at, list(records))

    async def clear(self) -> None:
        async with self._lock:
            self._store.clear()


dns_cache = DNSCache(ttl=settings.DNS_CACHE_TTL)


def _create_resolver() -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = settings.DNS_TIMEOUT
    resolver.lifetime = settings.DNS_TIMEOUT
    if settings.DNS_NAMESERVERS:
        resolver.nameservers = settings.DNS_NAMESERVERS
    return resolver


async def lookup_mx_or_fallback(
    domain: str, use_cache: bool = True
) -> Optional[List[MXRecord]]:
    """Resolve mail routing; return None when DNS failed transiently.

    Null MX and NXDOMAIN are definitive negative results. A domain without an
    MX record may receive mail at its A/AAAA address (RFC 5321 fallback).
    """
    domain_key = domain.lower().strip(".")
    if use_cache:
        cached = await dns_cache.get(domain_key)
        if cached is not None:
            return cached

    resolver = _create_resolver()
    try:
        mx_answers = await resolver.resolve(domain_key, "MX")
    except dns.resolver.NXDOMAIN:
        if use_cache:
            await dns_cache.set(domain_key, [])
        return []
    except dns.resolver.NoAnswer:
        mx_answers = None
    except dns.exception.DNSException:
        return None

    if mx_answers is not None:
        records: List[MXRecord] = []
        for rdata in mx_answers:
            exchange = str(rdata.exchange).rstrip(".")
            if not exchange:  # RFC 7505 Null MX: explicitly accepts no mail.
                if use_cache:
                    await dns_cache.set(domain_key, [])
                return []
            records.append(
                MXRecord(priority=int(rdata.preference), exchange=exchange.lower())
            )
        records.sort(key=lambda record: record.priority)
        if use_cache:
            await dns_cache.set(domain_key, records)
        return records

    # No MX: check the implicit-MX address fallback. Keep transient failures
    # distinct from a domain that definitively has no address records.
    transient_failure = False
    for record_type in ("A", "AAAA"):
        try:
            answers = await resolver.resolve(domain_key, record_type)
            if len(answers) > 0:
                records = [MXRecord(priority=0, exchange=domain_key)]
                if use_cache:
                    await dns_cache.set(domain_key, records)
                return records
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.DNSException:
            transient_failure = True

    if transient_failure:
        return None
    if use_cache:
        await dns_cache.set(domain_key, [])
    return []
