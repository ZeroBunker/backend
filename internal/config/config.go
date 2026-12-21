// Package config loads zerobunkerd configuration from environment variables only.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ZeroBunker/backend/internal/mailer"
)

type Config struct {
	Env           string // dev | prod
	HTTPAddr      string
	PublicBaseURL string // externally reachable base URL of the API (used for mock pay links)
	DatabaseURL   string
	LogLevel      string

	JWTSecret       []byte
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	CodeKey         []byte // 32 bytes, AES-256-GCM key for archive-code plaintext until ack

	CORSAllowedOrigins []string
	TrustProxyHeaders  bool

	// Operator MCP endpoint (POST /admin/mcp, admin MCP tokens only). AdminMCPAllowedOrigins lists
	// the Origin header values accepted there; empty = any request carrying Origin is refused.
	AdminMCPEnabled        bool
	AdminMCPAllowedOrigins []string

	// Secrets: provider credentials are sealed with AES-256-GCM under SecretsKey (id SecretsKeyID);
	// SecretsOldKeys (id -> hex) can still open older ciphertexts after a rotation.
	SecretsKeyID   string
	SecretsKeyHex  string
	SecretsOldKeys map[string]string

	// Provider S3 endpoints: private/loopback addresses and plain http are only allowed in dev.
	AllowPrivateEndpoints bool
	PresignTTL            time.Duration

	CardGateway         string // stripe | mock
	StripeSuccessURL    string
	StripeCancelURL     string
	PaymentTTL          time.Duration // unpaid card payments / payments without a method expire after this
	PaymentPollInterval time.Duration // min interval between Stripe retrievals of one payment

	BTCNetwork       string // mainnet | testnet
	BTCRateURL       string // "mock" | URL of a JSON document | "" (bitcoin disabled)
	BTCRatePath      string // dotted path to the EUR price in that document
	BTCMockRateCents int64  // mock rate, euro cents per BTC
	EsploraURL       string // "mock" | Esplora base URL | "" (bitcoin disabled)
	BTCQuoteTTL      time.Duration
	BTCConfirmations int
	BTCLateWatch     time.Duration // expired quotes are still watched this long (late payments -> needs_review)

	MailerKind    string // smtp | log | ses
	MailLogBodies bool   // log mailer prints bodies (one-time codes): dev only, opt-in
	MailFrom      string // sender for every driver: MAIL_FROM, else the legacy SMTP_FROM
	SMTPHost      string
	SMTPPort      int
	SMTPUsername  string
	SMTPPassword  string
	SMTPStartTLS  bool

	// Amazon SES (MAILER=ses), API v2 over HTTPS signed with SigV4.
	AWSRegion           string
	AWSAccessKeyID      string
	AWSSecretAccessKey  string
	AWSSessionToken     string // optional
	SESConfigurationSet string // optional

	// Payment notifications: when a payment is paid, mail the platform admins (plus
	// AdminNotifyEmails) and the provider. NOTIFY_PAYMENTS (default true), ADMIN_NOTIFY_EMAILS.
	NotifyPayments    bool
	AdminNotifyEmails []string

	JobsInterval        time.Duration
	RestoreHashMaxBytes int64 // restored objects up to this size are re-hashed server-side
	MinPartSize         int64
}

func getenv(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func Load() (*Config, error) {
	c := &Config{
		Env:           getenv("APP_ENV", "dev"),
		HTTPAddr:      getenv("HTTP_ADDR", ":8080"),
		PublicBaseURL: strings.TrimRight(getenv("PUBLIC_BASE_URL", "http://localhost:8080"), "/"),
		DatabaseURL:   getenv("DATABASE_URL", "postgres://vault:vault@localhost:54329/vault?sslmode=disable"),
		LogLevel:      getenv("LOG_LEVEL", "info"),
		MailerKind:    getenv("MAILER", "smtp"),
		SMTPHost:      getenv("SMTP_HOST", "localhost"),
		SMTPUsername:  getenv("SMTP_USERNAME", ""),
		SMTPPassword:  getenv("SMTP_PASSWORD", ""),
		MailFrom:      getenv("MAIL_FROM", getenv("SMTP_FROM", "ZeroBunker <no-reply@zerobunker.local>")),

		AWSRegion:           getenv("AWS_REGION", ""),
		AWSAccessKeyID:      getenv("AWS_ACCESS_KEY_ID", ""),
		AWSSecretAccessKey:  getenv("AWS_SECRET_ACCESS_KEY", ""),
		AWSSessionToken:     getenv("AWS_SESSION_TOKEN", ""),
		SESConfigurationSet: getenv("SES_CONFIGURATION_SET", ""),
	}
	dev := c.Env == "dev"
	devOr := func(d, p string) string {
		if dev {
			return d
		}
		return p
	}
	c.CardGateway = getenv("CARD_GATEWAY", devOr("mock", "stripe"))
	c.BTCNetwork = getenv("BTC_NETWORK", devOr("testnet", "mainnet"))
	c.BTCRateURL = getenv("BTC_RATE_URL", devOr("mock", ""))
	c.BTCRatePath = getenv("BTC_RATE_JSON_PATH", "bitcoin.eur")
	c.EsploraURL = getenv("ESPLORA_URL", devOr("mock", ""))
	c.SecretsKeyID = getenv("SECRETS_KEY_ID", "k1")
	c.SecretsKeyHex = getenv("SECRETS_KEY", "")
	c.StripeSuccessURL = getenv("STRIPE_SUCCESS_URL", c.PublicBaseURL+"/v1/payments/return?result=success")
	c.StripeCancelURL = getenv("STRIPE_CANCEL_URL", c.PublicBaseURL+"/v1/payments/return?result=cancel")

	var err error
	if c.AccessTokenTTL, err = dur("ACCESS_TOKEN_TTL", "15m"); err != nil {
		return nil, err
	}
	if c.RefreshTokenTTL, err = dur("REFRESH_TOKEN_TTL", "720h"); err != nil {
		return nil, err
	}
	if c.PresignTTL, err = dur("PRESIGN_TTL", "1h"); err != nil {
		return nil, err
	}
	if c.JobsInterval, err = dur("JOBS_INTERVAL", "1m"); err != nil {
		return nil, err
	}
	if c.PaymentTTL, err = dur("PAYMENT_TTL", "1h"); err != nil {
		return nil, err
	}
	if c.PaymentPollInterval, err = dur("PAYMENT_POLL_INTERVAL", "10s"); err != nil {
		return nil, err
	}
	if c.BTCLateWatch, err = dur("BTC_LATE_WATCH", "168h"); err != nil {
		return nil, err
	}
	qm, err := strconv.Atoi(getenv("BTC_QUOTE_MINUTES", "30"))
	if err != nil || qm < 5 || qm > 24*60 {
		return nil, errors.New("BTC_QUOTE_MINUTES must be 5-1440")
	}
	c.BTCQuoteTTL = time.Duration(qm) * time.Minute
	if c.BTCConfirmations, err = strconv.Atoi(getenv("BTC_CONFIRMATIONS", "2")); err != nil || c.BTCConfirmations < 1 || c.BTCConfirmations > 100 {
		return nil, errors.New("BTC_CONFIRMATIONS must be 1-100")
	}
	if c.BTCMockRateCents, err = strconv.ParseInt(getenv("BTC_MOCK_RATE_CENTS", "9000000"), 10, 64); err != nil || c.BTCMockRateCents <= 0 {
		return nil, errors.New("BTC_MOCK_RATE_CENTS must be a positive integer (euro cents per BTC)")
	}
	if c.SMTPPort, err = strconv.Atoi(getenv("SMTP_PORT", "1025")); err != nil {
		return nil, fmt.Errorf("SMTP_PORT: %w", err)
	}
	c.SMTPStartTLS = boolenv("SMTP_STARTTLS", false)
	c.MailLogBodies = c.Env == "dev" && boolenv("MAILER_LOG_BODIES", false)
	c.AllowPrivateEndpoints = dev && boolenv("ALLOW_PRIVATE_ENDPOINTS", true)
	c.TrustProxyHeaders = boolenv("TRUST_PROXY_HEADERS", false)
	if c.RestoreHashMaxBytes, err = strconv.ParseInt(getenv("RESTORE_HASH_MAX_BYTES", "5368709120"), 10, 64); err != nil {
		return nil, fmt.Errorf("RESTORE_HASH_MAX_BYTES: %w", err)
	}
	if c.MinPartSize, err = strconv.ParseInt(getenv("S3_MIN_PART_SIZE", "16777216"), 10, 64); err != nil {
		return nil, fmt.Errorf("S3_MIN_PART_SIZE: %w", err)
	}
	if c.MinPartSize < 5<<20 {
		return nil, errors.New("S3_MIN_PART_SIZE must be >= 5 MiB")
	}

	origins := getenv("CORS_ALLOWED_ORIGINS", "")
	if origins == "" && c.Env == "dev" {
		origins = "tauri://localhost,http://tauri.localhost,https://tauri.localhost,http://localhost:1420,http://localhost:1421,http://127.0.0.1:1420,http://127.0.0.1:1421,http://localhost:1422,http://127.0.0.1:1422"
	}
	for _, o := range strings.Split(origins, ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.CORSAllowedOrigins = append(c.CORSAllowedOrigins, o)
		}
	}

	c.NotifyPayments = boolenv("NOTIFY_PAYMENTS", true)
	if c.AdminNotifyEmails, err = parseEmailList(getenv("ADMIN_NOTIFY_EMAILS", "")); err != nil {
		return nil, err
	}

	c.AdminMCPEnabled = boolenv("ADMIN_MCP_ENABLED", true)
	for _, o := range strings.Split(getenv("ADMIN_MCP_ALLOWED_ORIGINS", ""), ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.AdminMCPAllowedOrigins = append(c.AdminMCPAllowedOrigins, o)
		}
	}

	secret := getenv("JWT_SECRET", "")
	if secret == "" {
		if c.Env != "dev" {
			return nil, errors.New("JWT_SECRET is required outside dev")
		}
		secret = "dev-only-insecure-jwt-secret-change-me-0123456789"
	}
	if len(secret) < 32 {
		return nil, errors.New("JWT_SECRET must be at least 32 characters")
	}
	c.JWTSecret = []byte(secret)

	ck := getenv("ARCHIVE_CODE_KEY", "")
	if ck == "" {
		if c.Env != "dev" {
			return nil, errors.New("ARCHIVE_CODE_KEY (64 hex chars) is required outside dev")
		}
		ck = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	}
	if c.CodeKey, err = hex.DecodeString(ck); err != nil || len(c.CodeKey) != 32 {
		return nil, errors.New("ARCHIVE_CODE_KEY must be 64 hex chars (32 bytes)")
	}

	if c.SecretsKeyHex == "" {
		if !dev {
			return nil, errors.New("SECRETS_KEY (64 hex chars) is required outside dev")
		}
		c.SecretsKeyHex = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" // DEV ONLY
	}
	if k, err := hex.DecodeString(c.SecretsKeyHex); err != nil || len(k) != 32 {
		return nil, errors.New("SECRETS_KEY must be 64 hex chars (32 bytes)")
	}
	if c.SecretsKeyHex == hex.EncodeToString(c.CodeKey) {
		return nil, errors.New("SECRETS_KEY must differ from ARCHIVE_CODE_KEY")
	}
	if c.SecretsOldKeys, err = parseOldKeys(getenv("SECRETS_OLD_KEYS", "")); err != nil {
		return nil, err
	}
	allowMock := dev || boolenv("ALLOW_MOCK_PAYMENTS", false)
	switch c.CardGateway {
	case "mock":
		if !allowMock {
			return nil, errors.New("CARD_GATEWAY=mock is only allowed with APP_ENV=dev (or ALLOW_MOCK_PAYMENTS=true)")
		}
	case "stripe":
	default:
		return nil, fmt.Errorf("CARD_GATEWAY must be stripe or mock, got %q", c.CardGateway)
	}
	if c.BTCNetwork != "mainnet" && c.BTCNetwork != "testnet" {
		return nil, errors.New("BTC_NETWORK must be mainnet or testnet")
	}
	for name, v := range map[string]string{"BTC_RATE_URL": c.BTCRateURL, "ESPLORA_URL": c.EsploraURL} {
		if v == "mock" && !allowMock {
			return nil, fmt.Errorf("%s=mock is only allowed with APP_ENV=dev (or ALLOW_MOCK_PAYMENTS=true)", name)
		}
		if v != "" && v != "mock" && !strings.HasPrefix(v, "https://") && !(dev && strings.HasPrefix(v, "http://")) {
			return nil, fmt.Errorf("%s must be an https URL", name)
		}
	}
	switch c.MailerKind {
	case "log":
	case "smtp", "ses":
		if _, err := mail.ParseAddress(c.MailFrom); err != nil {
			return nil, fmt.Errorf("MAIL_FROM (or SMTP_FROM) is not a valid address: %w", err)
		}
	default:
		return nil, fmt.Errorf("MAILER must be smtp, log or ses, got %q", c.MailerKind)
	}
	if c.MailerKind == "ses" {
		if c.AWSRegion == "" {
			return nil, errors.New("MAILER=ses needs AWS_REGION (e.g. eu-central-1)")
		}
		if !mailer.ValidRegion(c.AWSRegion) {
			return nil, fmt.Errorf("AWS_REGION %q is not a valid AWS region name (e.g. eu-central-1)", c.AWSRegion)
		}
		if c.AWSAccessKeyID == "" || c.AWSSecretAccessKey == "" {
			return nil, errors.New("MAILER=ses needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
		}
		if n := len(c.SESConfigurationSet); n > 64 || strings.ContainsAny(c.SESConfigurationSet, " \t\r\n") {
			return nil, errors.New("SES_CONFIGURATION_SET must be a configuration set name (max 64 chars, no spaces)")
		}
	}
	return c, nil
}

// BitcoinEnabled: both a rate source and a chain source are configured.
func (c *Config) BitcoinEnabled() bool { return c.BTCRateURL != "" && c.EsploraURL != "" }

// parseEmailList parses a comma-separated list of bare addresses (lower-cased, duplicates dropped).
func parseEmailList(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		a, err := mail.ParseAddress(part)
		if err != nil || a.Name != "" || a.Address != part {
			return nil, errors.New("ADMIN_NOTIFY_EMAILS must be a comma-separated list of e-mail addresses")
		}
		addr := strings.ToLower(a.Address)
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

func parseOldKeys(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, hx, ok := strings.Cut(part, ":")
		if !ok {
			return nil, errors.New("SECRETS_OLD_KEYS must be id:hex pairs separated by commas")
		}
		out[strings.TrimSpace(id)] = strings.TrimSpace(hx)
	}
	return out, nil
}

func dur(k, def string) (time.Duration, error) {
	d, err := time.ParseDuration(getenv(k, def))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return d, nil
}

func boolenv(k string, def bool) bool {
	v := strings.ToLower(getenv(k, ""))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}
