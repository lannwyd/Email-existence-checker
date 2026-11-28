# Email Existence Checker

FastAPI microservice for email syntax normalization, disposable/role address detection, DNS mail routing (MX with fallback), and **SMTP mailbox existence verification (RCPT TO)**.

Unlike DNS-only validators that only check if a domain has mail servers, this service performs an interactive SMTP handshake to verify whether the **individual mailbox (local part)** actually exists on the recipient mail server without sending any message. This catches common user typos such as `jhon.doe@gmail.com` vs `john.doe@gmail.com`.

## Run locally

Requires Python 3.12+ and outbound port 25 access for SMTP verification.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export API_KEYS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`GET /health` reports service status. `POST /verify` accepts `{"email":"person@example.com"}`. `POST /verify/batch` accepts `{"emails":["one@example.com","two@example.com"]}`. Interactive API docs are at `/docs`.

### Verification Results

- `deliverable`: Syntax is valid, MX exists, and the remote mail server confirmed the specific mailbox exists (SMTP 250).
- `undeliverable`: Mailbox does not exist (remote server returned SMTP 550/55x).
- `catch_all`: The domain accepts all incoming addresses; specific mailbox existence cannot be confirmed.
- `risky`: Address is deliverable but belongs to a known role-based account or disposable email provider.
- `invalid`: Syntax is malformed or the domain has no mail routing.
- `unknown`: Transient DNS failure, SMTP connection timeout, or server greylisting.

## Configuration

Settings can be supplied as environment variables or in a local `.env` file:

- `API_KEYS`: Comma-separated list of random credentials. Fails closed with HTTP 503 if empty. Pass via `X-API-Key` header.
- `SMTP_ENABLED`: `True` by default to enable mailbox-level checking. Set to `False` for DNS-only mode.
- `SMTP_TIMEOUT`: Seconds before timing out an SMTP connection (default `10.0`).
- `SMTP_SENDER_ADDRESS`: Probe sender address for `MAIL FROM` (default `""` for null reverse-path `<>`).
- `SMTP_EHLO_DOMAIN`: Hostname sent in `EHLO` (default `localhost`).
- `SMTP_MAX_CONCURRENT_PER_DOMAIN`: Maximum concurrent SMTP connections to any single destination domain (default `2`).
- `SMTP_MIN_INTERVAL_SECONDS`: Cooldown interval between successive SMTP probes to the same domain (default `1.0`).
- `MAX_BATCH_SIZE`: Maximum batch size for `/verify/batch` (default `100`).
- `MAX_CONCURRENCY`: Global concurrency semaphore for verification (default `20`).
- `API_KEY_RATE_LIMIT_PER_MINUTE`: Sliding window rate limit per API key (default `120`).
- `CACHE_TTL`: TTL in seconds for verification results cache (default `3600`).
- `DNS_CACHE_TTL`: TTL in seconds for MX records cache (default `3600`).
- `REDIS_URL`: Optional Redis connection string for persistent/shared caching.
- `CACHE_KEY_SECRET`: Secret key used to HMAC-hash cached email addresses (prevents plaintext storage).

Logs are structured JSON and exclude email addresses, domains, and MX hosts.

## Docker

```sh
docker build -t email-checker .
docker run --rm -p 8000:8000 \
  -e API_KEYS='replace-with-a-long-random-key' \
  email-checker
```

## Tests

Install development-only dependencies and run the test suite:

```sh
pip install -r requirements-dev.txt
pytest -v
```

Unit tests mock both DNS and SMTP network connections; they execute instantly and make zero live network calls.
