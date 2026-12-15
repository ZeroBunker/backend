# ZeroBunker server. Run from the repository root (the folder holding this Makefile).
COMPOSE  := docker compose -f deploy/docker-compose.yml
ENV_FILE ?= deploy/.env
BIN      := bin/zerobunkerd

# Load deploy/.env if present (copy it from deploy/.env.example).
ifneq (,$(wildcard $(ENV_FILE)))
include $(ENV_FILE)
export
endif

.PHONY: dev-up dev-down dev-reset-db build migrate run admin dev-admin dev-provider test e2e-db test-e2e run-e2e vet fmt

dev-up:            ## start postgres, minio (+2 demo buckets) and mailpit
	$(COMPOSE) up -d --wait postgres minio mailpit
	$(COMPOSE) up minio-init

dev-down:
	$(COMPOSE) down

# DEV ONLY: wipe the dev database schema (v2 squashed the migrations into a fresh baseline).
dev-reset-db:
	$(COMPOSE) exec -T postgres psql -U vault -d vault -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public;'

build:
	go build -o $(BIN) ./cmd/zerobunkerd

migrate: build
	./$(BIN) migrate

run: build         ## API on :8080 + background jobs
	./$(BIN) serve

# make admin EMAIL=ops@example.com PASSWORD='...' NAME='Operator'
admin: build
	./$(BIN) admin create --email "$(EMAIL)" --password "$(PASSWORD)" --name "$(NAME)"

# DEV ONLY: demo platform admin on the local stack. These credentials are public; never use in prod.
dev-admin: build
	-./$(BIN) admin create --email ops@krakiun.local --password operator-dev-pass --name "Dev Platform Admin"

# DEV ONLY: two APPROVED demo providers on the compose MinIO with mock card + mock Bitcoin
# ("Krakiun Vault", RO, bucket zerobunker-staging; "Nordlicht Tape", DE, bucket zerobunker-staging-2)
# and a verified demo customer. Logins (public dev values): provider1@krakiun.local,
# provider2@krakiun.local / provider-dev-pass; customer@krakiun.local / customer-dev-pass. Idempotent.
dev-provider: build
	./$(BIN) dev seed

test:              ## unit tests (no external services)
	go test ./...

# End-to-end tests use their own database (vault_e2e on the compose Postgres), so the providers,
# vaults and users they create never show up in the dev database the app and `make run` use.
E2E_DB           ?= vault_e2e
E2E_DATABASE_URL ?= postgres://vault:vault@localhost:54329/$(E2E_DB)?sslmode=disable

e2e-db:            ## create the e2e database if missing
	@$(COMPOSE) exec -T postgres psql -U vault -d vault -tAc "SELECT 1 FROM pg_database WHERE datname = '$(E2E_DB)'" | grep -q 1 \
		|| $(COMPOSE) exec -T postgres psql -U vault -d vault -c 'CREATE DATABASE $(E2E_DB)'

test-e2e: e2e-db   ## end-to-end against the compose stack (make dev-up first), database vault_e2e
	DATABASE_URL='$(E2E_DATABASE_URL)' go test -tags integration -count=1 -v ./e2e/

# API on :8080 against the e2e database with the demo providers seeded there: target for the
# desktop app's opt-in e2e test (ZB_E2E=1 cargo test e2e -- --ignored), which then leaves its
# customers, vaults and tapes in vault_e2e instead of the dev database.
run-e2e: e2e-db build
	DATABASE_URL='$(E2E_DATABASE_URL)' ./$(BIN) migrate
	DATABASE_URL='$(E2E_DATABASE_URL)' ./$(BIN) dev seed
	DATABASE_URL='$(E2E_DATABASE_URL)' ./$(BIN) serve

vet:
	go vet ./... && go vet -tags integration ./...

fmt:
	gofmt -w .
