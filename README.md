# Email Existence Checker

FastAPI microservice for email syntax normalization, disposable/role address detection, DNS mail routing (MX with fallback), and **interactive SMTP mailbox existence verification (RCPT TO)**.

Unlike DNS-only validators that only check if a domain has mail servers, this service performs an interactive SMTP handshake to verify whether the **individual mailbox (local part)** actually exists on the recipient mail server without sending any message. This catches common user typos such as `jhon.doe@gmail.com` vs `john.doe@gmail.com`.

---

## How Mailbox Verification Works

1. **Syntax & IDN Normalization**: Validates RFC 5321/5322 rules, converts internationalized domains (IDN) to punycode.
2. **Disposable & Role Check**: Checks local parts against role accounts (`admin@`, `support@`) and domains against disposable lists.
3. **DNS MX Lookup**: Finds mail exchange servers with A/AAAA fallback, caching records for 1 hour.
4. **SMTP Envelope Verification**: Opens a TCP connection on port 25 to the destination MX host:
   - Issues `EHLO` and `MAIL FROM:<...>`
   - Issues `RCPT TO:<target_email>`
   - Analyzes response: `250` (mailbox exists) or `550` (mailbox not found).
5. **Catch-All Probe**: When a server returns `250`, the service tests a randomized probe (`agy-probe-<hex>@domain`). If the server accepts that too, the domain is flagged as `catch_all` instead of falsely reporting a confirmed mailbox.
6. **No Email Sent**: The connection is closed with `QUIT` before any message data is transmitted.

---

## Result Categories & Recommended App Actions

| Result | Meaning | How your app should handle it |
| :--- | :--- | :--- |
| `deliverable` | Mailbox confirmed to exist (SMTP 250). | **Accept** signup / input. |
| `undeliverable` | Mailbox does not exist (SMTP 550/55x). | **Reject** and prompt user: *"Email not found, please check for typos."* |
| `catch_all` | Domain accepts any address (cannot verify individual box). | **Accept** (or warn user). Common with custom company domains. |
| `risky` | Mailbox exists, but is disposable or a role account (`support@`, `billing@`). | **Your policy** (allow or prompt for personal email). |
| `invalid` | Malformed syntax or domain has no mail routing. | **Reject** immediately. |
| `unknown` | Temporary failure (DNS timeout, server greylisting `4xx`, rate-limited). | **Accept conditionally** or queue background retry. Do not block signup. |

---

## Operational Details & Tricky Edge Cases

### 1. Directory Harvest Attack (DHA) Rate Limiting
Major providers (especially **Google/Gmail** and **Microsoft/Outlook**) protect their servers against spammers probing for valid mailboxes.
- **Normal Usage (Spread over time)**: Hundreds or thousands of checks per day spread across normal user traffic will run seamlessly.
- **Bulk Testing Warning**: If you run an automated test script that sends **50+ non-existent Gmail addresses in under a minute** from a single IP, Google will flag this as a Directory Harvest Attack and temporarily return:
  `421 4.7.0 Try again later`
- When this happens, this service returns `"result": "unknown"` (it will not crash or give false results). Once the cool-down expires (usually 5–15 minutes), checks resume normally.

### 2. Built-in Safeguards
To prevent your server's IP from being blocked, the service includes:
- **`DomainThrottler`**: Limits concurrent connections to the same provider (default `2`) and enforces a cooldown between consecutive probes (default `1.0s`).
- **Global Concurrency Semaphore**: Restricts simultaneous verifications across all workers (default `20`).
- **Keyed Result Cache**: Hashes email addresses and caches deterministic outcomes for 1 hour (`CACHE_TTL`). Duplicate lookups return in `<1ms` with 0 network calls.

### 3. Outbound Port 25 Requirements
SMTP verification connects to mail servers over **port 25**.
- **Self-hosted / VPS**: Most VPS providers (Hetzner, OVH, etc.) and home servers have port 25 open.
- **Public Clouds**: AWS EC2, Google Cloud, and Azure block outbound port 25 by default to prevent spam. If deploying to cloud VMs, you must request port 25 unblocking from the cloud provider support.
- **Quick port 25 check**:
  ```sh
  python3 -c "import socket; s = socket.create_connection(('gmail-smtp-in.l.google.com', 25), timeout=5); print(s.recv(1024)); s.close()"
  ```

---

## Run Locally

Requires Python 3.12+ and outbound port 25 access.

```sh
# 1. Activate environment
source .venv/bin/activate

# 2. Configure .env with an API key
echo "API_KEYS=your-secret-api-key" > .env

# 3. Start the server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Interactive API documentation (Swagger) is available at **http://localhost:8000/docs**.

### Example API Requests

#### Single Verification (`POST /verify`)
```sh
curl -X POST http://localhost:8000/verify \
  -H "X-API-Key: your-secret-api-key" \
  -H "Content-Type: application/json" \
  -d '{"email": "test.user@gmail.com"}'
```

#### Batch Verification (`POST /verify/batch`)
```sh
curl -X POST http://localhost:8000/verify/batch \
  -H "X-API-Key: your-secret-api-key" \
  -H "Content-Type: application/json" \
  -d '{"emails": ["alice@gmail.com", "bob@example.com", "typo.person.123@gmail.com"]}'
```

---

## Configuration Reference

Settings can be set in `.env` or as environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `API_KEYS` | *Required* | Comma-separated list of valid `X-API-Key` headers. Fails closed (HTTP 503) if unset. |
| `SMTP_ENABLED` | `True` | Set `False` to fall back to DNS-only routing mode without connecting to mail servers. |
| `SMTP_TIMEOUT` | `10.0` | Socket connect/read timeout in seconds for SMTP handshakes. |
| `SMTP_SENDER_ADDRESS` | `""` | Address used in `MAIL FROM:<...>`. Default `""` sends RFC 5321 null reverse-path `<>`. |
| `SMTP_EHLO_DOMAIN` | `"localhost"` | Hostname announced in `EHLO`. Use your domain if available. |
| `SMTP_MAX_CONCURRENT_PER_DOMAIN` | `2` | Max concurrent SMTP sessions open to any single destination domain. |
| `SMTP_MIN_INTERVAL_SECONDS` | `1.0` | Cooldown period between successive connections to the same domain. |
| `MAX_CONCURRENCY` | `20` | Max simultaneous email verifications across the entire service. |
| `MAX_BATCH_SIZE` | `100` | Max emails allowed in a single `/verify/batch` request. |
| `CACHE_TTL` | `3600` | Results cache duration in seconds. |
| `DNS_CACHE_TTL` | `3600` | DNS MX record cache duration in seconds. |
| `REDIS_URL` | `None` | Optional Redis URL (e.g. `redis://localhost:6379/0`) for shared multi-worker cache. |

---

## Running Automated Tests

The test suite runs with fully mocked sockets and DNS — executing instantaneously with zero external network traffic:

```sh
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v
```
