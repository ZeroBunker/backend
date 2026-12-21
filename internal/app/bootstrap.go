package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ZeroBunker/backend/internal/auth"
	"github.com/ZeroBunker/backend/internal/config"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/secrets"
	"github.com/ZeroBunker/backend/internal/storage"
)

// BuildDeps wires the env-selected implementations.
func BuildDeps(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) (Deps, error) {
	box, err := secrets.NewBox(cfg.SecretsKeyID, cfg.SecretsKeyHex, cfg.SecretsOldKeys)
	if err != nil {
		return Deps{}, err
	}
	var card payments.CardGateway
	if cfg.CardGateway == "stripe" {
		card = &payments.Stripe{SuccessURL: cfg.StripeSuccessURL, CancelURL: cfg.StripeCancelURL}
	} else {
		card = payments.MockCard{BaseURL: cfg.PublicBaseURL}
	}
	var rate payments.RateSource
	switch cfg.BTCRateURL {
	case "":
	case "mock":
		rate = payments.MockRate{CentsPerBTC: cfg.BTCMockRateCents}
	default:
		rate = payments.HTTPRate{URL: cfg.BTCRateURL, Path: cfg.BTCRatePath, Client: payments.NewHTTPClient()}
	}
	var chain payments.Chain
	switch cfg.EsploraURL {
	case "":
	case "mock":
		chain = &mockChain{db: pool}
	default:
		chain = payments.Esplora{BaseURL: cfg.EsploraURL, Client: payments.NewHTTPClient()}
	}
	if rate == nil || chain == nil {
		rate, chain = nil, nil // bitcoin needs both
	}
	var m mailer.Mailer
	switch cfg.MailerKind {
	case "smtp":
		m = mailer.SMTP{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword,
			From: cfg.MailFrom, StartTLS: cfg.SMTPStartTLS}
	case "ses":
		ses, err := mailer.NewSES(mailer.SESConfig{Region: cfg.AWSRegion, AccessKeyID: cfg.AWSAccessKeyID,
			SecretAccessKey: cfg.AWSSecretAccessKey, SessionToken: cfg.AWSSessionToken, From: cfg.MailFrom,
			ConfigurationSet: cfg.SESConfigurationSet})
		if err != nil {
			return Deps{}, fmt.Errorf("mailer: %w", err)
		}
		m = ses
	default:
		if cfg.Env != "dev" {
			log.Warn("MAILER=log: e-mails (verification and password-reset codes included) are NOT delivered; set MAILER=ses or smtp")
		}
		m = mailer.Log{Logger: log, LogBodies: cfg.MailLogBodies}
	}
	return Deps{Config: cfg, DB: pool, Box: box, Card: card, Rate: rate, Chain: chain, Mail: m, Log: log}, nil
}

// CreateAdmin creates a verified platform admin account (zerobunkerd admin create).
func CreateAdmin(ctx context.Context, pool *pgxpool.Pool, email, password, name string) (string, error) {
	return createVerifiedUser(ctx, pool, email, password, name, "admin")
}

func createVerifiedUser(ctx context.Context, pool *pgxpool.Pool, email, password, name, role string) (string, error) {
	e, err := normalizeEmail(email)
	if err != nil {
		return "", errors.New("invalid email")
	}
	n, err := validName(name)
	if err != nil {
		return "", errors.New("name must be 1-100 characters")
	}
	if err := auth.ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", err
	}
	id := uuid.New()
	_, err = pool.Exec(ctx, `INSERT INTO users (id, email, name, locale, role, password_hash, email_verified_at) VALUES ($1,$2,$3,'en',$4,$5, now())`,
		id, e, n, role, hash)
	if isUniqueViolation(err, "") {
		return "", fmt.Errorf("a user with email %s already exists", e)
	}
	return id.String(), err
}

// DemoProvider describes a dev-only demo provider (make dev-provider).
type DemoProvider struct {
	OwnerEmail, OwnerPassword, OwnerName string
	PublicName, Country, Description     string
	Languages                            []string
	ContactEmail                         string
	StagingRate, ArchiveRate             int64
	RestoreH24, RestoreD7, RestoreD30    *int64
	DownloadDays                         int
	Endpoint, Region, Bucket             string
	AccessKey, SecretKey                 secrets.Secret
	StripeKey                            secrets.Secret // mock gateway: any rk_test_… key
	BitcoinKind                          string         // xpub | address
	Bitcoin                              secrets.Secret
}

// SeedDemoProvider creates (or refreshes) an APPROVED demo provider owned by a verified account,
// wired to a (dev) bucket, with credentials encrypted exactly like the API does. Idempotent.
// DEV ONLY: the caller refuses outside APP_ENV=dev.
func SeedDemoProvider(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, d DemoProvider) (string, error) {
	box, err := secrets.NewBox(cfg.SecretsKeyID, cfg.SecretsKeyHex, cfg.SecretsOldKeys)
	if err != nil {
		return "", err
	}
	st := storage.NewS3(storage.S3Config{Endpoint: d.Endpoint, PublicEndpoint: d.Endpoint, Region: d.Region, Bucket: d.Bucket,
		AccessKey: d.AccessKey.Reveal(), SecretKey: d.SecretKey.Reveal(), PathStyle: true})
	if err := st.EnsureBucket(ctx); err != nil {
		return "", fmt.Errorf("create bucket %s: %w", d.Bucket, err)
	}
	if err := storage.Check(ctx, st); err != nil {
		return "", fmt.Errorf("storage check: %w", err)
	}
	var userID string
	err = pool.QueryRow(ctx, `SELECT id::text FROM users WHERE email = $1`, d.OwnerEmail).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		if userID, err = createVerifiedUser(ctx, pool, d.OwnerEmail, d.OwnerPassword, d.OwnerName, "user"); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	var pid string
	err = pool.QueryRow(ctx, `SELECT id::text FROM providers WHERE owner_user_id = $1`, userID).Scan(&pid)
	if errors.Is(err, pgx.ErrNoRows) {
		pid = uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO providers (id, owner_user_id, status) VALUES ($1,$2,'draft')`, pid, userID); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	err = nil
	seal := func(v secrets.Secret, aad string) []byte {
		if err != nil {
			return nil
		}
		var b []byte
		b, err = box.Seal(v, aad)
		return b
	}
	acc, sec := seal(d.AccessKey, aadStorageAccess(pid)), seal(d.SecretKey, aadStorageSecret(pid))
	stripe, bitcoin := seal(d.StripeKey, aadStripe(pid)), seal(d.Bitcoin, aadBitcoin(pid))
	if err != nil {
		return "", err
	}
	_, err = pool.Exec(ctx, `UPDATE providers SET status = 'approved', review_note = NULL, public_name = $2, country = $3, languages = $4,
		description = $5, contact_email = $6, contact_phone = '', currency = 'EUR', staging_rate_cents_per_tb_day = $7, archive_rate_cents_per_tb = $8,
		restore_rate_h24_cents_per_tb = $9, restore_rate_d7_cents_per_tb = $10, restore_rate_d30_cents_per_tb = $11, restore_download_days = $12,
		storage_endpoint = $13, storage_region = $14, storage_bucket = $15, storage_force_path_style = true, storage_access_key_enc = $16,
		storage_secret_key_enc = $17, storage_access_key_hint = $18, storage_version = storage_version + 1, storage_check_ok = true,
		storage_check_at = now(), storage_check_error = NULL, stripe_key_enc = $19, stripe_key_hint = $20, stripe_check_ok = true,
		stripe_check_at = now(), stripe_check_error = NULL, btc_kind = $21, btc_value_enc = $22, btc_hint = $23, btc_network = $24,
		submitted_at = COALESCE(submitted_at, now()), approved_at = COALESCE(approved_at, now()), first_approved_at = COALESCE(first_approved_at, now()),
		last_verified_at = now(), delisted_at = NULL, deleted_at = NULL, updated_at = now() WHERE id = $1`,
		pid, d.PublicName, d.Country, d.Languages, d.Description, d.ContactEmail, d.StagingRate, d.ArchiveRate, d.RestoreH24, d.RestoreD7,
		d.RestoreD30, d.DownloadDays, d.Endpoint, d.Region, d.Bucket, acc, sec, d.AccessKey.Hint4(), stripe, d.StripeKey.Hint4(),
		d.BitcoinKind, bitcoin, d.Bitcoin.Hint4(), cfg.BTCNetwork)
	return pid, err
}

// SeedCustomer creates a verified customer account (dev demo); existing accounts are left alone.
func SeedCustomer(ctx context.Context, pool *pgxpool.Pool, email, password, name string) error {
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = $1`, email).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := createVerifiedUser(ctx, pool, email, password, name, "user")
	return err
}
