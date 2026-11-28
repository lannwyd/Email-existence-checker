from pathlib import Path
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # DNS configuration
    DNS_TIMEOUT: float = 5.0
    DNS_NAMESERVERS: Optional[List[str]] = None

    # SMTP Verification
    SMTP_ENABLED: bool = True
    SMTP_TIMEOUT: float = 10.0
    SMTP_SENDER_ADDRESS: str = ""  # empty string = RFC 5321 null reverse-path (<>)
    SMTP_EHLO_DOMAIN: str = "localhost"
    SMTP_MAX_CONCURRENT_PER_DOMAIN: int = 2
    SMTP_MIN_INTERVAL_SECONDS: float = 1.0

    # Security & Auth
    # Comma-separated list of allowed API keys. The API fails closed if empty.
    API_KEYS: str = ""
    # Stable secret for keyed cache identifiers across restarts/replicas.
    CACHE_KEY_SECRET: Optional[str] = None

    # Caching & Concurrency
    CACHE_TTL: int = 3600  # seconds for verification result cache
    DNS_CACHE_TTL: int = 3600  # seconds for MX record cache
    REDIS_URL: Optional[str] = None
    MAX_CONCURRENCY: int = Field(default=20, ge=1, le=500)
    MAX_BATCH_SIZE: int = Field(default=100, ge=1, le=100)

    # Rate Limiting
    # Request limit; DNS checks do not contact mail servers.
    API_KEY_RATE_LIMIT_PER_MINUTE: int = Field(default=120, ge=0)

    # Paths to bundled data files
    DATA_DIR: Path = Path(__file__).resolve().parent / "data"

    @property
    def api_keys_set(self) -> set[str]:
        if not self.API_KEYS or not self.API_KEYS.strip():
            return set()
        return {k.strip() for k in self.API_KEYS.split(",") if k.strip()}


settings = Settings()
