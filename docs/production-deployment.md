# Production deployment baseline

Keygate must run behind a maintained TLS reverse proxy. Bind the application
listener to loopback or a private service network, keep PostgreSQL and Redis off
the public network, and configure the proxy with body/header limits no looser
than `MAX_REQUEST_BODY_KB`, `STRIPE_WEBHOOK_MAX_KB`, and
`HTTP_MAX_HEADER_KB`.

## Client address (`TRUSTED_PROXIES`)

Rate limits and brute-force lockouts are counted per client IP. Keygate
believes `X-Forwarded-For` / `X-Real-Ip` only from the proxies listed in
`TRUSTED_PROXIES` (IPs or CIDRs, comma separated; unset = private networks,
`none` = no proxy).

- Proxy on the same host, app bound to loopback (the layout above): set
  `TRUSTED_PROXIES=127.0.0.1,::1`. Loopback is **not** trusted by default, so
  without this every client is seen as `127.0.0.1` and a single lockout or
  rate-limit bucket applies to all of them.
- Proxy on a private network (Docker, Kubernetes): the default works, but
  naming the proxy's exact address is tighter.
- No HTTP proxy in front: set `none`.
- Never list a plain TCP forwarder or `0.0.0.0/0`; any client could then pick
  the address its limits are counted under.

## Required secrets

Generate independent secrets for every environment and store them in a secrets
manager rather than an image, Compose file, or Git repository:

- `JWT_SECRET` — at least 32 random bytes.
- `LICENSE_SIGNING_KEY` — an Ed25519 seed (`openssl rand -hex 32`).
- `RELEASE_KEY_ENCRYPTION_KEY` — 32-byte hex master key. Startup fails without
  it because license-key storage is ciphertext-only.
- `OTP_PEPPER` — at least 32 random bytes, distinct from all other secrets.
- `METRICS_TOKEN` — at least 32 random bytes for `/metrics` and `/ready`.
- database, Redis, SMTP, storage, and Stripe credentials.

To rotate `RELEASE_KEY_ENCRYPTION_KEY`, deploy the new value together with the
old value in `RELEASE_KEY_ENCRYPTION_PREVIOUS_KEY`. Startup verifies and
compare-and-swap re-encrypts both license ciphertexts and release-signing seeds;
the procedure is restart-safe. After a successful restart and backup, remove
the previous key and restart once more to verify recovery no longer depends on
it. Losing both keys fails startup/reveal and never falls back to plaintext.

Per-product release signing keys can be generated, rotated and exported as soon
as `RELEASE_KEY_ENCRYPTION_KEY` is set — object storage is not required for key
management. Signing artifacts at publish time does read the uploaded bytes, so
it additionally needs `STORAGE_BUCKET`, `STORAGE_ACCESS_KEY` and
`STORAGE_SECRET_KEY`; without them publish returns `STORAGE_DISABLED`.

For first-run setup only, set `SETUP_ENABLED=true` and provide a random
`BOOTSTRAP_SECRET` of at least 32 characters out of band. Send it in the
`bootstrap_secret` field of `POST /api/v1/setup/initialize`. After the request
succeeds, set `SETUP_ENABLED=false`, remove `BOOTSTRAP_SECRET`, and restart.
Wrong or concurrent requests cannot consume the real secret; owner creation and
the consumed marker commit in one transaction. Do not expose setup routes
outside a private administration network.

OTP login is closed to unknown users by default in production. Keep
`OTP_OPEN_REGISTRATION=false`; existing users, license owners, invited seats,
and domains in `OTP_ALLOWED_DOMAINS` remain eligible. Production startup fails
when OTP is enabled without SMTP delivery.

`POST /auth/otp/send` carries its own budget, `RATE_LIMIT_OTP_SEND` (default 30)
per IP per **hour** — not per minute like the other limits. It is the only
endpoint that mails a caller-supplied address, so a loose budget turns the
install into a mail cannon aimed at third parties and the bounces land on your
sending reputation. Without `REDIS_URL` the counter is per process, so N
replicas allow N × the configured budget; set `REDIS_URL` to make it one shared
budget. Raise the default only for an install whose users sit behind a large
NAT, and prefer `OTP_OPEN_REGISTRATION=false` as the actual stop on mailing
strangers — the cap only bounds the damage.

## Offline token and key rotation policy

`OFFLINE_TOKEN_TTL` defaults to 24 hours. A dated license token expires at the
earlier of that TTL and `valid_until + OFFLINE_GRACE_PERIOD`; the grace default
is zero. Perpetual licenses receive only the configured TTL and must refresh
periodically. This TTL plus any configured grace is the maximum revocation
delay for a client that is offline when a license is revoked.

Set `LICENSE_SIGNING_KEY_ID` explicitly for managed rotations. Before switching
the current key, publish the old public key with
`LICENSE_PREVIOUS_PUBLIC_KEY`, `LICENSE_PREVIOUS_KEY_ID`, and
`LICENSE_PREVIOUS_KEY_VALID_UNTIL`. Keep the overlap longer than the maximum
outstanding offline-token lifetime (an anonymous trial's token lasts for the
whole trial, not `OFFLINE_TOKEN_TTL`), verify `/api/v1/license/keys`, rotate the
current seed, and remove the previous key only after the overlap expires.

## Operations

- `/health` is minimal public liveness. Authenticate to `/ready` and `/metrics`
  with `Authorization: Bearer $METRICS_TOKEN`.
- A configured `REDIS_URL` is checked at startup. Runtime Redis failures fail
  rate limits closed; alert on `keygate_rate_limit_backend_errors_total`,
  `keygate_rate_limit_rejections_total`, and HTTP 429s, then restore Redis
  rather than bypassing protection.
- Redis backs the request rate limiter only. The failed-activation lockout
  (`BF_MAX_FAILS`, `BF_LOCKOUT_SECONDS`) keeps its counters in process memory,
  so the effective threshold across N replicas is N × `BF_MAX_FAILS` and
  counters reset on restart. Size `BF_MAX_FAILS` for the replica count, and
  treat the per-IP rate limit — not the lockout — as the distributed control.
- Startup key maintenance (master-key rotation, plaintext finalization, and the
  ciphertext-only constraint DDL) runs under a Postgres advisory lock, so a
  rolling deploy serialises instead of racing. A replica that starts while
  another is still finalizing blocks until the work completes, then observes it
  as a no-op; size deployment readiness timeouts above the time a full
  rotation takes on your licence table.
- Encrypt PostgreSQL volumes and backups, enable point-in-time recovery, and
  perform scheduled restore tests. Record RPO/RTO and rollback owners.
- Use read-only root filesystems, a writable `noexec,nosuid` `/tmp`, dropped
  Linux capabilities, and the non-root UID embedded in the image.
- Centralize redacted logs. Alert on OTP failures, rate limiting, license export,
  activation churn, webhook retry exhaustion, signing failures, and database
  readiness failures.
- Exercise database restore, signing-key overlap, revocation, Redis/SMTP/Stripe
  outage, and rollback procedures in staging before rollout.

Client-reported `/license/usage` updates quota information but cannot enqueue
Stripe billing events. Billable usage must use the scoped, authenticated
`POST /api/v1/admin/usage` endpoint with an `Idempotency-Key`.

`GET /api/v1/admin/licenses/export` writes a synchronous audit record before
returning and prefixes spreadsheet-formula characters (`=`, `+`, `-`, `@`, tab,
CR) in tenant-supplied columns with an apostrophe. Tools that re-parse the CSV
should strip that prefix; it exists so a hostile customer email cannot execute
a formula when an operator opens the export.

The prescribed **Powered by Keygate** UI, email, config-response, and
`X-Powered-By` attribution is mandatory under the project's AGPL Section 7(b)
terms. Network deployment of a modified build also requires the corresponding
source-availability process described by the AGPL and `NOTICE`.
