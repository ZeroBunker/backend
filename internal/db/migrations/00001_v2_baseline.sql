-- ZeroBunker v2 baseline (marketplace of storage providers). The v1 single-operator migrations
-- were squashed into this file; there was no production data. See docs/ARCHITECTURE.md.

-- +goose Up
CREATE TABLE users (
    id                 uuid PRIMARY KEY,
    email              text NOT NULL UNIQUE,
    name               text NOT NULL,
    locale             text NOT NULL DEFAULT 'ro',
    role               text NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    password_hash      text NOT NULL,
    email_verified_at  timestamptz,
    disabled_at        timestamptz,
    deleted_at         timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE email_codes (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     text NOT NULL CHECK (purpose IN ('verify','reset')),
    code_hash   bytea NOT NULL,
    attempts    int NOT NULL DEFAULT 0,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX email_codes_user_idx ON email_codes(user_id, purpose, created_at DESC);
CREATE INDEX email_codes_expires_idx ON email_codes(expires_at);

CREATE TABLE refresh_tokens (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id    uuid NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX refresh_tokens_user_idx ON refresh_tokens(user_id);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens(family_id);
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens(expires_at);

-- Platform-wide limits (GET /platform, PUT /admin/v1/platform). Prices belong to providers.
CREATE TABLE platform_settings (
    id                        int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    size_tiers_gb             bigint[] NOT NULL,
    period_days               int[] NOT NULL,
    max_providers_per_vault   int NOT NULL CHECK (max_providers_per_vault BETWEEN 1 AND 3),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    updated_by                uuid REFERENCES users(id)
);
INSERT INTO platform_settings (size_tiers_gb, period_days, max_providers_per_vault)
VALUES ('{250,500,1000,2000,5000}', '{7,14,30}', 3);

-- A storage provider, owned by one user. Secrets (*_enc) are AES-256-GCM ciphertexts that carry
-- the id of the master key that sealed them; the API never returns them.
CREATE TABLE providers (
    id                     uuid PRIMARY KEY,
    owner_user_id          uuid NOT NULL UNIQUE REFERENCES users(id),
    status                 text NOT NULL CHECK (status IN ('draft','pending','approved','rejected','suspended','delisted')),
    review_note            text,
    public_name            text NOT NULL DEFAULT '',
    country                text NOT NULL DEFAULT '',
    languages              text[] NOT NULL DEFAULT '{}',
    description            text NOT NULL DEFAULT '',
    contact_email          text NOT NULL DEFAULT '',
    contact_phone          text NOT NULL DEFAULT '',
    currency               text NOT NULL DEFAULT 'EUR',
    staging_rate_cents_per_tb_day  bigint,
    archive_rate_cents_per_tb      bigint,
    restore_rate_h24_cents_per_tb  bigint,
    restore_rate_d7_cents_per_tb   bigint,
    restore_rate_d30_cents_per_tb  bigint,
    restore_download_days  int NOT NULL DEFAULT 7,
    storage_endpoint       text,
    storage_region         text,
    storage_bucket         text,
    storage_force_path_style boolean NOT NULL DEFAULT false,
    storage_access_key_enc bytea,
    storage_secret_key_enc bytea,
    storage_access_key_hint text,
    storage_version        int NOT NULL DEFAULT 0,
    storage_check_ok       boolean,
    storage_check_at       timestamptz,
    storage_check_error    text,
    stripe_key_enc         bytea,
    stripe_key_hint        text,
    stripe_check_ok        boolean,
    stripe_check_at        timestamptz,
    stripe_check_error     text,
    btc_kind               text CHECK (btc_kind IN ('xpub','address')),
    btc_value_enc          bytea,
    btc_hint               text,
    btc_network            text,
    btc_next_index         int NOT NULL DEFAULT 0,
    last_verified_at       timestamptz,
    reminded_7d_at         timestamptz,
    reminded_1d_at         timestamptz,
    submitted_at           timestamptz,
    approved_at            timestamptz,
    first_approved_at      timestamptz,
    delisted_at            timestamptz,
    deleted_at             timestamptz,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX providers_status_idx ON providers(status);

CREATE TABLE provider_verifications (
    id             uuid PRIMARY KEY,
    provider_id    uuid NOT NULL REFERENCES providers(id),
    verified_by    uuid REFERENCES users(id),
    all_available  boolean NOT NULL,
    lost_copies    int NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_verifications_idx ON provider_verifications(provider_id, created_at DESC);

-- Data-loss incidents: written once by the server from the provider's declaration; the provider
-- can never edit or delete them. A platform admin can annotate (admin_note).
CREATE TABLE provider_incidents (
    id                     uuid PRIMARY KEY,
    provider_id            uuid NOT NULL REFERENCES providers(id),
    verification_id        uuid REFERENCES provider_verifications(id),
    occurred_at            timestamptz NOT NULL DEFAULT now(),
    summary                text NOT NULL,
    report                 text NOT NULL,
    vault_copies_affected  int NOT NULL,
    admin_note             text,
    annotated_at           timestamptz,
    annotated_by           uuid REFERENCES users(id),
    created_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_incidents_idx ON provider_incidents(provider_id, occurred_at DESC);

CREATE TABLE vaults (
    id                            uuid PRIMARY KEY,
    user_id                       uuid NOT NULL REFERENCES users(id),
    name                          text NOT NULL,
    status                        text NOT NULL CHECK (status IN
        ('pending_payment','open','sealed','archived','expired','deleted')),
    key_mode                      text NOT NULL CHECK (key_mode IN ('passphrase','age')),
    recipient                     text NOT NULL,
    wrapped_identity              text,
    quota_bytes                   bigint NOT NULL,
    period_days                   int NOT NULL,
    staging_expires_at            timestamptz,
    expired_at                    timestamptz,
    purged_at                     timestamptz,
    archive_bytes                 bigint,
    sealed_at                     timestamptz,
    archived_at                   timestamptz,
    archive_code_hash             bytea,
    archive_code_hint             text,
    archive_code_enc              bytea,
    archive_code_acknowledged_at  timestamptz,
    warned_48h_at                 timestamptz,
    warned_24h_at                 timestamptz,
    deleted_at                    timestamptz,
    created_at                    timestamptz NOT NULL DEFAULT now(),
    updated_at                    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vaults_user_idx ON vaults(user_id, created_at DESC, id DESC);
CREATE INDEX vaults_status_idx ON vaults(status);

-- One full copy of a vault at one provider, with the prices it was sold at (snapshot).
CREATE TABLE vault_copies (
    id             uuid PRIMARY KEY,
    vault_id       uuid NOT NULL REFERENCES vaults(id),
    provider_id    uuid NOT NULL REFERENCES providers(id),
    status         text NOT NULL CHECK (status IN ('pending_payment','open','sealed','archived','lost','cancelled')),
    staging_cents  bigint NOT NULL,
    archive_cents  bigint NOT NULL,
    total_cents    bigint NOT NULL,
    rates          jsonb NOT NULL,
    payment_id     uuid,
    opened_at      timestamptz,
    archived_at    timestamptz,
    lost_at        timestamptz,
    cancelled_at   timestamptz,
    purged_at      timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (vault_id, provider_id)
);
CREATE INDEX vault_copies_provider_idx ON vault_copies(provider_id, status);

CREATE TABLE objects (
    id             uuid PRIMARY KEY,
    vault_id       uuid NOT NULL REFERENCES vaults(id),
    kind           text NOT NULL CHECK (kind IN ('data','manifest')),
    status         text NOT NULL CHECK (status IN ('uploading','complete')),
    declared_size  bigint NOT NULL,
    size           bigint,
    sha256         text,
    part_size      bigint NOT NULL,
    part_count     int NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    completed_at   timestamptz
);
CREATE INDEX objects_vault_idx ON objects(vault_id, created_at, id);
CREATE INDEX objects_uploading_idx ON objects(created_at) WHERE status = 'uploading';

-- The same ciphertext in each copy's (provider's) bucket.
CREATE TABLE object_copies (
    object_id     uuid NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    copy_id       uuid NOT NULL REFERENCES vault_copies(id),
    status        text NOT NULL CHECK (status IN ('uploading','complete')),
    s3_key        text NOT NULL,
    upload_id     text,
    size          bigint,
    purged_at     timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    completed_at  timestamptz,
    PRIMARY KEY (object_id, copy_id)
);
CREATE INDEX object_copies_copy_idx ON object_copies(copy_id);

CREATE TABLE extensions (
    id          uuid PRIMARY KEY,
    vault_id    uuid NOT NULL REFERENCES vaults(id),
    days        int NOT NULL,
    status      text NOT NULL CHECK (status IN ('pending','applied','cancelled')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    applied_at  timestamptz
);
CREATE UNIQUE INDEX extensions_one_pending_per_vault ON extensions(vault_id) WHERE status = 'pending';

CREATE TABLE restores (
    id                   uuid PRIMARY KEY,
    vault_id             uuid NOT NULL REFERENCES vaults(id),
    copy_id              uuid NOT NULL REFERENCES vault_copies(id),
    provider_id          uuid NOT NULL REFERENCES providers(id),
    user_id              uuid NOT NULL REFERENCES users(id),
    status               text NOT NULL CHECK (status IN
        ('pending_payment','queued','in_progress','ready','expired','failed','cancelled')),
    speed                text NOT NULL CHECK (speed IN ('h24','d7','d30')),
    price_cents          bigint NOT NULL,
    bytes                bigint NOT NULL,
    download_days        int NOT NULL,
    paid_at              timestamptz,
    due_at               timestamptz,
    ready_at             timestamptz,
    download_expires_at  timestamptz,
    claimed_by           uuid REFERENCES users(id),
    claimed_at           timestamptz,
    failure_reason       text,
    cancel_reason        text,
    cancelled_at         timestamptz,
    purged_at            timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX restores_one_active_per_vault ON restores(vault_id)
    WHERE status IN ('pending_payment','queued','in_progress','ready');
CREATE INDEX restores_user_idx ON restores(user_id, created_at DESC, id DESC);
CREATE INDEX restores_provider_idx ON restores(provider_id, created_at, id);

CREATE TABLE restore_objects (
    restore_id    uuid NOT NULL REFERENCES restores(id),
    object_id     uuid NOT NULL REFERENCES objects(id),
    status        text NOT NULL CHECK (status IN ('uploading','complete')),
    s3_key        text NOT NULL,
    upload_id     text,
    part_size     bigint NOT NULL,
    part_count    int NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    completed_at  timestamptz,
    PRIMARY KEY (restore_id, object_id)
);

-- Every payment goes to one provider (card via the provider's Stripe key, or Bitcoin to its wallet).
CREATE TABLE payments (
    id             uuid PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES users(id),
    provider_id    uuid NOT NULL REFERENCES providers(id),
    vault_id       uuid REFERENCES vaults(id),
    vault_copy_id  uuid REFERENCES vault_copies(id),
    restore_id     uuid REFERENCES restores(id),
    extension_id   uuid REFERENCES extensions(id),
    purpose        text NOT NULL CHECK (purpose IN ('vault','staging_extend','restore')),
    amount_cents   bigint NOT NULL CHECK (amount_cents > 0),
    currency       text NOT NULL,
    method         text CHECK (method IN ('card','bitcoin')),
    status         text NOT NULL CHECK (status IN ('pending','confirming','paid','failed','expired','needs_review')),
    card_gateway   text,
    card_ref       text,
    checkout_url   text,
    expires_at     timestamptz NOT NULL,
    extend_days    int,
    review_reason  text,
    reviewed_at    timestamptz,
    reviewed_by    uuid REFERENCES users(id),
    review_note    text,
    last_polled_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    paid_at        timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX payments_user_idx ON payments(user_id, created_at DESC, id DESC);
CREATE INDEX payments_provider_idx ON payments(provider_id, created_at DESC, id DESC);
CREATE INDEX payments_open_idx ON payments(expires_at) WHERE status IN ('pending','confirming');
CREATE UNIQUE INDEX payments_card_ref_idx ON payments(card_gateway, card_ref) WHERE card_ref IS NOT NULL;
ALTER TABLE vault_copies ADD CONSTRAINT vault_copies_payment_fk FOREIGN KEY (payment_id) REFERENCES payments(id);

-- A Bitcoin quote: the address, the exact amount in satoshi (rounded up) and the rate it was
-- computed at. A payment can have several quotes over time (re-quote after expiry); all are watched.
CREATE TABLE bitcoin_quotes (
    id                 uuid PRIMARY KEY,
    payment_id         uuid NOT NULL REFERENCES payments(id),
    provider_id        uuid NOT NULL REFERENCES providers(id),
    address            text NOT NULL,
    derivation_index   int,
    network            text NOT NULL,
    amount_sats        bigint NOT NULL CHECK (amount_sats > 0),
    rate_cents_per_btc bigint NOT NULL CHECK (rate_cents_per_btc > 0),
    expires_at         timestamptz NOT NULL,
    status             text NOT NULL CHECK (status IN ('open','seen','confirmed','expired','superseded','reviewed')),
    received_sats      bigint NOT NULL DEFAULT 0,
    txid               text,
    confirmations      int NOT NULL DEFAULT 0,
    first_seen_at      timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX bitcoin_quotes_payment_idx ON bitcoin_quotes(payment_id, created_at DESC);
CREATE INDEX bitcoin_quotes_watch_idx ON bitcoin_quotes(expires_at) WHERE status IN ('open','seen');
CREATE UNIQUE INDEX bitcoin_quotes_xpub_index ON bitcoin_quotes(provider_id, derivation_index) WHERE derivation_index IS NOT NULL;

-- Transactions attributed to quotes (an address may be reused in single-address mode: a txid is
-- attributed once, to the quote that was open when it was first seen).
CREATE TABLE bitcoin_txs (
    address        text NOT NULL,
    txid           text NOT NULL,
    quote_id       uuid NOT NULL REFERENCES bitcoin_quotes(id),
    value_sats     bigint NOT NULL,
    confirmations  int NOT NULL DEFAULT 0,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (address, txid)
);
CREATE INDEX bitcoin_txs_quote_idx ON bitcoin_txs(quote_id);

-- DEV ONLY: the mock chain (ESPLORA_URL=mock). Filled by the /v1/dev/btc page.
CREATE TABLE mock_chain_txs (
    address        text NOT NULL,
    txid           text NOT NULL,
    value_sats     bigint NOT NULL,
    confirmations  int NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (address, txid)
);

CREATE TABLE archive_jobs (
    id              uuid PRIMARY KEY,
    vault_id        uuid NOT NULL REFERENCES vaults(id),
    copy_id         uuid NOT NULL UNIQUE REFERENCES vault_copies(id),
    provider_id     uuid NOT NULL REFERENCES providers(id),
    status          text NOT NULL CHECK (status IN ('queued','claimed','done','failed','cancelled')),
    claimed_by      uuid REFERENCES users(id),
    claimed_at      timestamptz,
    completed_at    timestamptz,
    failure_reason  text,
    cancel_reason   text,
    cancelled_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX archive_jobs_provider_idx ON archive_jobs(provider_id, created_at, id);

CREATE TABLE tapes (
    id              uuid PRIMARY KEY,
    provider_id     uuid NOT NULL REFERENCES providers(id),
    label           text NOT NULL,
    generation      text NOT NULL,
    capacity_bytes  bigint NOT NULL,
    location        text NOT NULL DEFAULT '',
    notes           text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, label)
);

CREATE TABLE tape_copies (
    id              uuid PRIMARY KEY,
    vault_id        uuid NOT NULL REFERENCES vaults(id),
    copy_id         uuid NOT NULL REFERENCES vault_copies(id),
    provider_id     uuid NOT NULL REFERENCES providers(id),
    tape_id         uuid NOT NULL REFERENCES tapes(id),
    archive_job_id  uuid NOT NULL REFERENCES archive_jobs(id),
    position        text NOT NULL DEFAULT '',
    notes           text NOT NULL DEFAULT '',
    verified_at     timestamptz NOT NULL DEFAULT now(),
    orphaned_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tape_copies_copy_idx ON tape_copies(copy_id);
CREATE INDEX tape_copies_tape_idx ON tape_copies(tape_id);

CREATE TABLE transfers (
    id            uuid PRIMARY KEY,
    vault_id      uuid NOT NULL REFERENCES vaults(id),
    from_user_id  uuid NOT NULL REFERENCES users(id),
    to_email      text NOT NULL,
    to_user_id    uuid REFERENCES users(id),
    status        text NOT NULL CHECK (status IN ('pending','accepted','declined','cancelled','expired')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    responded_at  timestamptz
);
CREATE UNIQUE INDEX transfers_one_pending_per_vault ON transfers(vault_id) WHERE status = 'pending';
CREATE INDEX transfers_to_idx ON transfers(to_email, created_at DESC);
CREATE INDEX transfers_from_idx ON transfers(from_user_id, created_at DESC);

CREATE TABLE audit_log (
    id           uuid PRIMARY KEY,
    actor_id     uuid REFERENCES users(id),
    actor_email  text,
    provider_id  uuid REFERENCES providers(id),
    action       text NOT NULL,
    target_type  text NOT NULL DEFAULT '',
    target_id    text NOT NULL DEFAULT '',
    details      jsonb NOT NULL DEFAULT '{}',
    ip           text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_created_idx ON audit_log(created_at DESC, id DESC);

-- +goose Down
DROP TABLE audit_log, transfers, tape_copies, tapes, archive_jobs, mock_chain_txs, bitcoin_txs, bitcoin_quotes,
    restore_objects, restores, extensions, object_copies, objects;
ALTER TABLE vault_copies DROP CONSTRAINT vault_copies_payment_fk;
DROP TABLE payments, vault_copies, vaults, provider_incidents, provider_verifications, providers,
    platform_settings, refresh_tokens, email_codes, users;
