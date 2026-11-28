# Email domain readiness microservice

FastAPI service for syntax/IDN normalization, disposable and role-address flags, and DNS mail-routing checks (MX with A/AAAA fallback). It does **not** connect to mail servers, probe recipients, or send email. DNS can establish that a domain advertises mail routing; it cannot establish whether a specific mailbox exists. For reliable confirmation, send an opt-in verification message and require the recipient to follow its link.

## Run locally

Requires Python 3.12 and outbound DNS access.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export API_KEYS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`GET /health` reports service status. `POST /verify` accepts `{"email":"person@example.com"}`. `POST /verify/batch` accepts `{"emails":["one@example.com","two@example.com"]}`. Interactive API docs are at `/docs`. A `valid` result means syntax is valid and the domain has mail routing; it does **not** mean that the mailbox exists. `risky` marks role/disposable addresses; `invalid` means syntax is malformed or the domain has no mail routing; `unknown` means DNS could not be checked reliably.

## Configuration

Settings can be supplied as environment variables or in a local `.env` file. Set `API_KEYS` to comma-separated random credentials; verification endpoints fail closed with HTTP 503 if no keys are configured. Send the key in `X-API-Key`. `MAX_BATCH_SIZE` (up to 100), `MAX_CONCURRENCY`, and `API_KEY_RATE_LIMIT_PER_MINUTE` configure in-process limits. Limits and caches are per process; use an external gateway/shared limiter for multi-worker deployments. `CACHE_TTL`, `DNS_CACHE_TTL`, optional `REDIS_URL`, and optional `CACHE_KEY_SECRET` configure caching. The keyed cache stores no plaintext address; set `CACHE_KEY_SECRET` to a stable secret if Redis cache keys should persist across restarts. This service never probes SMTP.

Logs are structured JSON and exclude email addresses, domains, and MX hosts. Responses necessarily contain the submitted/normalized address.

## Docker

```sh
docker build -t email-checker .
docker run --rm -p 8000:8000 \
  -e API_KEYS='replace-with-a-long-random-key' \
  email-checker
```

Do not expose the service publicly without configuring API keys and TLS/reverse-proxy protections. For production, configure resource limits, monitoring, secret management, and a shared rate limiter/cache as appropriate. Avoid running multiple workers with the in-memory limits if strict global quotas are required.

## Tests

Install development-only dependencies and run the test suite:

```sh
pip install -r requirements-dev.txt
pytest -q
```

Unit tests mock DNS; they do not send network traffic. The Docker image installs only `requirements.txt`.
