# ZeroBunker server

Backend of ZeroBunker, a zero-knowledge cold-storage marketplace: customers encrypt files on
their own computer with the desktop app, pick 1–3 independent storage providers, upload the same
ciphertext to each provider's S3 staging bucket, seal the vault, and every provider writes its copy
to LTO tape. Providers set their own prices and are paid directly (card through their own Stripe
key, Bitcoin to their own wallet); the platform never holds money. This repository holds `zerobunkerd`, a single Go
binary that serves the HTTP API, runs the background jobs and offers an admin CLI.

- API contract and design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- OpenAPI description: [api/openapi.yaml](api/openapi.yaml)
- Configuration (environment variables only): [deploy/.env.example](deploy/.env.example)

Licence: [GNU AGPL-3.0](LICENSE).

Repository: https://github.com/ZeroBunker/backend (Go module `github.com/ZeroBunker/backend`).
The desktop app lives at https://github.com/ZeroBunker/ZeroBunker.

## Prerequisites

- Go 1.27 or newer
- Docker with Compose v2 (local Postgres, MinIO and Mailpit)
- GNU make

## Run in development

All commands run from this folder.

```sh
make dev-up        # Postgres :54329, MinIO :9000 (console :9001), Mailpit SMTP :1025 / UI :8025
make migrate       # apply database migrations
make dev-admin     # DEV ONLY: platform admin ops@krakiun.local / operator-dev-pass
make dev-provider  # DEV ONLY: approved demo providers + a demo customer (see below)
make run           # API on http://localhost:8080 + background jobs
```

`make dev-provider` creates (idempotently) two APPROVED demo providers on the compose MinIO, with
the mock card gateway and mock Bitcoin, and a verified demo customer. All are public DEV-ONLY values:

| Login | Password | What |
|---|---|---|
| `provider1@krakiun.local` | `provider-dev-pass` | "Krakiun Vault", RO, bucket `zerobunker-staging`; 50 c/TB/day staging, 2500 c/TB archive, restore d7 1000 c/TB; Bitcoin by xpub (BIP49 testnet vector key) |
| `provider2@krakiun.local` | `provider-dev-pass` | "Nordlicht Tape", DE, bucket `zerobunker-staging-2`; 40 c/TB/day, 3000 c/TB, restore h24 4000 / d30 800 c/TB, 14 download days; Bitcoin single address (BIP173 example) |
| `customer@krakiun.local` | `customer-dev-pass` | verified customer |
| `ops@krakiun.local` | `operator-dev-pass` | platform admin (`make dev-admin`) |

Mock card checkouts open `http://localhost:8080/v1/dev/pay/{payment_id}` (Pay / Fail); mock Bitcoin
payments are driven from `http://localhost:8080/v1/dev/bitcoin/{payment_id}` (seen, underpaid,
+1 confirmation, confirm). The schema was squashed into a fresh v2 baseline: an older dev database
must be reset once with `make dev-reset-db` (then `make migrate`).

With no `deploy/.env` the dev defaults are used (mock card + mock Bitcoin on testnet, mail to Mailpit). To change
settings, copy `deploy/.env.example` to `deploy/.env` (ignored by git) and edit it; the Makefile
loads it. Verification codes and other mails are visible at http://localhost:8025.

Check it is up: `curl http://localhost:8080/healthz`, `curl http://localhost:8080/v1/platform` and
`curl http://localhost:8080/v1/providers`.

`make dev-down` stops the stack. The dev credentials in `deploy/docker-compose.yml`,
`deploy/.env.example` and the Makefile are public dev-only values; never use them in production.

## Test

```sh
make test          # unit tests, no external services
make dev-up        # integration tests need the compose stack
make test-e2e      # go test -tags integration ./e2e/ against Postgres, MinIO (two buckets) and Mailpit
make vet
```

`make test-e2e` runs against its own database, `vault_e2e` on the compose Postgres (created on
first use; override with `E2E_DATABASE_URL`), so the providers, customers and vaults it creates
never appear in the dev database used by `make run` and the desktop app.
`make run-e2e` serves the API on :8080 against that same database, with the demo providers seeded
there: use it for the desktop app's opt-in e2e test.

## Build

```sh
make build         # bin/zerobunkerd
./bin/zerobunkerd serve [--no-jobs] | migrate | admin create --email E --password P --name N | dev seed
./bin/zerobunkerd mcp-token create --email E --name N [--expires 90d] | mcp-token list | mcp-token revoke ID
```

In production set `APP_ENV=prod`; the server then refuses insecure defaults (see the
`REQUIRED IN PROD` entries in `deploy/.env.example`): `JWT_SECRET`, `ARCHIVE_CODE_KEY`, `SECRETS_KEY`;
`CARD_GATEWAY` defaults to `stripe`; Bitcoin is enabled only when `BTC_RATE_URL` and `ESPLORA_URL`
are set; provider S3 endpoints must be https on public addresses.

## E-mail via Amazon SES

Verification codes, password-reset codes and notifications go out through the driver chosen with
`MAILER`: `smtp` (default; Mailpit in dev), `ses` (Amazon SES API v2 over HTTPS) or `log` (nothing is
delivered: users cannot verify their address or reset a password; outside dev the server logs a
warning at startup). `MAIL_FROM` is the sender for every driver (`SMTP_FROM` is still read when
`MAIL_FROM` is unset). Password reset (`POST /v1/auth/password/forgot` then `/reset`) works for every
role, admins included, and signs the account out on every device.

`MAILER=ses` calls `POST https://email.{AWS_REGION}.amazonaws.com/v2/email/outbound-emails`
(SendEmail, plain-text body), signed with AWS Signature V4 by the server itself (no AWS SDK, no
shared AWS config files or instance metadata: only the variables below are used). Timeout 15 s; up
to 2 retries on throttling / 5xx, none on other errors. Failures are logged with the mail kind, the
user id and the SES error type / redacted message only, never addresses, codes or credentials.

```sh
MAILER=ses
MAIL_FROM=ZeroBunker <no-reply@zerobunker.eu>
AWS_REGION=eu-central-1
AWS_ACCESS_KEY_ID=<access-key-id>
AWS_SECRET_ACCESS_KEY=<secret-access-key>
# AWS_SESSION_TOKEN=<only with temporary credentials>
# SES_CONFIGURATION_SET=<optional configuration set>
```

The server refuses to start with `MAILER=ses` and a missing region, key id or secret, a malformed
region or an unparseable `MAIL_FROM`.

**One-time setup in AWS** (in the same region as `AWS_REGION`):

1. SES > Identities: create a **domain identity** for the sender domain (e.g. `zerobunker.eu`) with
   **Easy DKIM** (RSA 2048) and publish the three DKIM CNAME records in DNS; wait for "Verified".
   Recommended: a custom MAIL FROM domain (e.g. `mail.zerobunker.eu`: MX + SPF TXT records) and a
   DMARC record (`_dmarc.zerobunker.eu TXT "v=DMARC1; p=quarantine; ..."`).
2. **Leave the SES sandbox** (Account dashboard > Request production access). In the sandbox SES
   only sends to verified addresses and rejects everything else with `MessageRejected`.
3. Create an IAM user (or role) for the server with only this policy, then an access key for it.
   Put the key in the server's `.env` only.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ZeroBunkerSendOnly",
      "Effect": "Allow",
      "Action": "ses:SendEmail",
      "Resource": [
        "arn:aws:ses:<region>:<account-id>:identity/<sender-domain>",
        "arn:aws:ses:<region>:<account-id>:configuration-set/<configuration-set-name>"
      ],
      "Condition": {
        "StringEquals": { "ses:FromAddress": "<no-reply@sender-domain>" }
      }
    }
  ]
}
```

   Drop the `configuration-set` line when `SES_CONFIGURATION_SET` is not used. (SES v2 SendEmail
   is authorised against the sending identity and, if set, the configuration set; while the account
   is still in the sandbox the verified recipient identities must be listed as well.)
4. Optional: a configuration set with SNS/EventBridge destinations for bounces and complaints, and
   keep an eye on the account's bounce/complaint rates in the SES console.

### Payment notifications

When a payment becomes paid (card, Bitcoin, or a provider accepting a payment in review) the server
mails every platform admin ("Plată nouă": amount, method, purpose, provider, the customer's account
e-mail and whether it is their first payment) and the provider's owner ("Ai primit o plată": amount,
method, purpose and what to do next, never the customer's identity), each in the recipient's
language. Each payment is notified once: an outbox row written in the payment's own transaction,
sent after commit and retried by the background job; mail errors never affect the payment.

```sh
NOTIFY_PAYMENTS=true                                 # default; false turns both mails off
ADMIN_NOTIFY_EMAILS=finance@example.com,ops@example.com   # optional extra recipients of the admin mail (Romanian)
```

## Operator MCP endpoint (manage the platform from Claude)

`POST /admin/mcp` is a remote MCP server (Model Context Protocol, Streamable HTTP, stateless) that
lets a platform admin manage ZeroBunker from Claude Code or Claude Desktop. It exposes exactly the
platform admin API `/admin/v1`, nothing more: each tool runs the same handler, with the same
validation and admin check, as the REST route it mirrors.

| Tool | Admin API |
|---|---|
| `get_stats` | `GET /admin/v1/stats` |
| `list_users`, `get_user`, `update_user` (disable / enable) | `GET /admin/v1/users`, `GET`/`PATCH /admin/v1/users/{id}` |
| `list_vaults`, `get_vault` | `GET /admin/v1/vaults`, `GET /admin/v1/vaults/{id}` |
| `list_payments` (read-only) | `GET /admin/v1/payments` |
| `get_platform`, `update_platform` | `GET /v1/platform`, `PUT /admin/v1/platform` |
| `list_providers`, `get_provider` | `GET /admin/v1/providers`, `GET /admin/v1/providers/{id}` |
| `create_provider` (draft; creates the owner account and mails it a password set-up code if needed) | `POST /admin/v1/providers` |
| `update_provider` (public profile and prices only, same rules as the provider's own edit) | `PATCH /admin/v1/providers/{id}` |
| `delete_provider` (only providers that never held customer data or money; needs `confirm_name`) | `DELETE /admin/v1/providers/{id}` |
| `approve_provider`, `reject_provider`, `suspend_provider`, `reinstate_provider` | `POST /admin/v1/providers/{id}/approve\|reject\|suspend\|reinstate` |
| `annotate_incident` | `POST /admin/v1/providers/{id}/incidents/{iid}/annotate` |
| `list_audit_log` | `GET /admin/v1/audit-log` |

**Authentication.** Only admin MCP tokens (`zbmcp_...`) work there, and they work nowhere else
(access tokens are refused on `/admin/mcp`, MCP tokens on every other route). Only the SHA-256 of a
token is stored. Every request re-checks that the token is neither revoked nor expired (401) and
that its owner is still an enabled platform admin (403). Changes made through MCP appear in the
audit log under the operator's account with `details.via = "mcp"` and `details.mcp_token_id`;
creating and revoking tokens is audited too (`mcp_token.create`, `mcp_token.revoke`).

**Hardening.** No CORS; requests carrying an `Origin` header are refused unless listed in
`ADMIN_MCP_ALLOWED_ORIGINS` (default: none); 1 MiB body limit; failed authentications are rate
limited per IP and per token. Set `ADMIN_MCP_ENABLED=false` to turn the endpoint off (404).

**Create a token** on the server (production runs the binary as `/zerobunkerd` in the `api`
service of `deploy/prod/docker-compose.yml`; run from `deploy/prod`):

```sh
docker compose exec api /zerobunkerd mcp-token create --email <admin-email> --name "<label, e.g. laptop>" --expires 90d
```

The owner must be a platform admin (`zerobunkerd admin create`). The token is printed once: copy it
straight into your MCP client and do not store it anywhere else. Locally: `./bin/zerobunkerd mcp-token create ...`.

**Connect Claude Code:**

```sh
claude mcp add --transport http zerobunker-admin https://api.zerobunker.eu/admin/mcp \
  --header "Authorization: Bearer <token>"
```

(For Claude Desktop, add the same URL and `Authorization` header as a remote MCP server.) Then ask,
for example, "show the platform stats" or "list pending providers".

**List and revoke:**

```sh
docker compose exec api /zerobunkerd mcp-token list
docker compose exec api /zerobunkerd mcp-token revoke <token-id>
```

A revoked or expired token gets 401 at once. Disabling the owner's account or taking away its admin
role stops all of its tokens (403).
