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

Licence: to be decided.

The Go module path `github.com/zerobunker/server` is a placeholder (no such organisation is
published yet); change it in `go.mod` and the imports once the repository has its final home.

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
```

In production set `APP_ENV=prod`; the server then refuses insecure defaults (see the
`REQUIRED IN PROD` entries in `deploy/.env.example`): `JWT_SECRET`, `ARCHIVE_CODE_KEY`, `SECRETS_KEY`;
`CARD_GATEWAY` defaults to `stripe`; Bitcoin is enabled only when `BTC_RATE_URL` and `ESPLORA_URL`
are set; provider S3 endpoints must be https on public addresses.
