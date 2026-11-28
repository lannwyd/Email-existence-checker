# Email checking microservice

FastAPI service for syntax/IDN normalization, disposable and role-address flags, DNS MX (with A/AAAA fallback), and optional SMTP recipient probing. SMTP verification is inherently heuristic: servers may defer, accept all recipients, or block probes. Do not treat it as proof of mailbox existence. Only probe domains where you have a legitimate basis and comply with their policies.

## Run locally

Requires Python 3.12 and outbound DNS/SMTP access (SMTP typically requires port 25, often blocked by hosting providers).

```sh
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`GET /health` reports service status. `POST /verify` accepts `{"email":"person@example.com"}`. `POST /verify/batch` accepts `{"emails":["one@example.com","two@example.com"]}`. Interactive API docs are at `/docs`.

## Configuration

Settings can be supplied as environment variables or in a local `.env` file. Set `API_KEYS` to comma-separated credentials to require `X-API-Key`; when unset, authentication is disabled (use a trusted network boundary). `MAX_BATCH_SIZE` controls batch size; `MAX_CONCURRENCY` bounds concurrent checks within a batch. `API_KEY_RATE_LIMIT_PER_MINUTE`, `MX_RATE_LIMIT_PER_MINUTE`, and `MX_MAX_CONCURRENT_PER_HOST` apply in-process limits. Limits and caches are per process; use an external gateway/shared limiter for multi-worker deployments. `CACHE_TTL`, `DNS_CACHE_TTL`, and optional `REDIS_URL` configure result/DNS caching. SMTP can be disabled with `ENABLE_SMTP_CHECK=false`. Configure `SMTP_PORT`, `SMTP_TIMEOUT`, `HELO_HOSTNAME`, and `MAIL_FROM` for your environment.

Logs are structured JSON and mask the local part of addresses; domains and MX hosts are still logged. Protect log access and retention accordingly. Responses necessarily contain submitted addresses.

## Docker

```sh
docker build -t email-checker .
docker run --rm -p 8000:8000 \
  -e API_KEYS='replace-with-a-long-random-key' \
  -e ENABLE_SMTP_CHECK=false \
  email-checker
```

Do not expose the service publicly without configuring API keys and TLS/reverse-proxy protections. SMTP checks require outbound network access. For production, configure resource limits, monitoring, secret management, and a shared rate limiter/cache as appropriate. Avoid running multiple workers with the in-memory limits if strict global quotas are required.

## Tests

Run `pytest` from the project root. Unit tests mock DNS and SMTP; they do not send network traffic.
