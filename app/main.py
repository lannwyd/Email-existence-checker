import asyncio
from collections import deque
import hashlib
import hmac
import json
import logging
import sys
import time
from typing import Dict, List, Optional
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.config import settings
from app.verifier import VerificationResponse, verify_email


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        msg = record.getMessage()
        # If the message is already a JSON object string, attach timestamp & level
        try:
            parsed = json.loads(msg)
            if isinstance(parsed, dict):
                return json.dumps(
                    {
                        "timestamp": self.formatTime(record, self.datefmt),
                        "level": record.levelname,
                        "logger": record.name,
                        **parsed,
                    }
                )
        except Exception:
            pass
        return json.dumps(
            {
                "timestamp": self.formatTime(record, self.datefmt),
                "level": record.levelname,
                "logger": record.name,
                "message": msg,
            }
        )


def configure_logging() -> None:
    root_logger = logging.getLogger("email_verifier")
    root_logger.setLevel(logging.INFO)
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JSONFormatter())
        root_logger.addHandler(handler)
    root_logger.propagate = False


configure_logging()
logger = logging.getLogger("email_verifier.api")


class APIKeyRateLimiter:
    """Sliding-window rate limiter per API key (or client IP when unauthenticated)."""

    def __init__(self) -> None:
        self._windows: Dict[str, deque] = {}
        self._lock = asyncio.Lock()

    async def check_and_record(self, identifier: str, limit_per_minute: int) -> bool:
        if limit_per_minute <= 0:
            return True
        now = time.monotonic()
        async with self._lock:
            window = self._windows.setdefault(identifier, deque())
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= limit_per_minute:
                return False
            window.append(now)
            return True

    async def clear(self) -> None:
        async with self._lock:
            self._windows.clear()


api_key_limiter = APIKeyRateLimiter()
verification_semaphore = asyncio.Semaphore(settings.MAX_CONCURRENCY)


async def bounded_verify(email: str) -> VerificationResponse:
    async with verification_semaphore:
        return await verify_email(email)


async def require_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> str:
    configured_keys = settings.api_keys_set
    if configured_keys:
        if not x_api_key or not any(
            hmac.compare_digest(x_api_key, key) for key in configured_keys
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-API-Key header",
            )
        identifier = "key:" + hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()
    else:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API key authentication is not configured",
        )

    allowed = await api_key_limiter.check_and_record(
        identifier, settings.API_KEY_RATE_LIMIT_PER_MINUTE
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
        )
    return identifier


class VerifySingleRequest(BaseModel):
    email: str = Field(..., min_length=1, max_length=320, description="Email address to check")


class VerifyBatchRequest(BaseModel):
    emails: List[str] = Field(
        ...,
        min_length=1,
        max_length=100,
        description="List of up to 100 email addresses to check",
    )


class VerifyBatchResponse(BaseModel):
    total: int
    results: List[VerificationResponse]
    duration_ms: int


app = FastAPI(
    title="Email Existence Checker Microservice",
    description="Checks email syntax and domain mail routing. This service does not probe individual mailboxes.",
    version="1.0.0",
)


@app.get("/")
async def root():
    return {
        "service": "email-existence-checker",
        "docs": "/docs",
        "health": "/health",
        "endpoints": {"verify": "POST /verify", "batch": "POST /verify/batch"},
    }


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "service": "email-existence-checker",
    }


@app.post("/verify", response_model=VerificationResponse)
async def verify_single_endpoint(
    payload: VerifySingleRequest,
    _caller: str = Depends(require_api_key),
) -> VerificationResponse:
    return await bounded_verify(payload.email)


@app.post("/verify/batch", response_model=VerifyBatchResponse)
async def verify_batch_endpoint(
    payload: VerifyBatchRequest,
    _caller: str = Depends(require_api_key),
) -> VerifyBatchResponse:
    if len(payload.emails) > settings.MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Batch size exceeds maximum of {settings.MAX_BATCH_SIZE}",
        )

    start_time = time.perf_counter()
    results = await asyncio.gather(*(bounded_verify(email) for email in payload.emails))
    duration_ms = int((time.perf_counter() - start_time) * 1000)

    return VerifyBatchResponse(
        total=len(results),
        results=list(results),
        duration_ms=duration_ms,
    )
