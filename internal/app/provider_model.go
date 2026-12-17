package app

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/secrets"
	"github.com/ZeroBunker/backend/internal/state"
	"github.com/ZeroBunker/backend/internal/storage"
)

// ProviderPricing is a provider's price list as stored; rates are null until set (drafts).
type ProviderPricing struct {
	Currency                 string          `json:"currency"`
	StagingRateCentsPerTBDay *int64          `json:"staging_rate_cents_per_tb_day"`
	ArchiveRateCentsPerTB    *int64          `json:"archive_rate_cents_per_tb"`
	RestoreRatesCentsPerTB   pricing.Restore `json:"restore_rates_cents_per_tb"`
	RestoreDownloadDays      int             `json:"restore_download_days"`
}

// Rates returns the complete price list, or false if a rate is missing or it does not validate.
func (p ProviderPricing) Rates() (pricing.Rates, bool) {
	if p.StagingRateCentsPerTBDay == nil || p.ArchiveRateCentsPerTB == nil {
		return pricing.Rates{}, false
	}
	r := pricing.Rates{Currency: p.Currency, StagingRateCentsPerTBDay: *p.StagingRateCentsPerTBDay, ArchiveRateCentsPerTB: *p.ArchiveRateCentsPerTB,
		RestoreRatesCentsPerTB: p.RestoreRatesCentsPerTB, RestoreDownloadDays: p.RestoreDownloadDays}
	return r, r.Validate() == nil
}

type CheckResult struct {
	OK    bool       `json:"ok"`
	At    *time.Time `json:"at"`
	Error *string    `json:"error"`
}

type ProviderStorage struct {
	Configured     bool         `json:"configured"`
	Endpoint       *string      `json:"endpoint"`
	Region         *string      `json:"region"`
	Bucket         *string      `json:"bucket"`
	ForcePathStyle bool         `json:"force_path_style"`
	AccessKeyHint  *string      `json:"access_key_hint"`
	LastCheck      *CheckResult `json:"last_check"`
}

type ProviderStripe struct {
	Configured bool         `json:"configured"`
	KeyHint    *string      `json:"key_hint"`
	LastCheck  *CheckResult `json:"last_check"`
}

type ProviderBitcoin struct {
	Configured bool    `json:"configured"`
	Kind       *string `json:"kind"` // xpub | address
	Hint       *string `json:"hint"`
	Network    *string `json:"network"`
}

type ProviderPayments struct {
	Stripe  ProviderStripe  `json:"stripe"`
	Bitcoin ProviderBitcoin `json:"bitcoin"`
}

type ProviderVerification struct {
	LastVerifiedAt *time.Time `json:"last_verified_at"`
	NextDueAt      *time.Time `json:"next_due_at"`
	Overdue        bool       `json:"overdue"`
}

type Incident struct {
	ID                  string     `json:"id"`
	OccurredAt          time.Time  `json:"occurred_at"`
	Summary             string     `json:"summary"`
	ReportURLOrText     string     `json:"report_url_or_text"`
	VaultCopiesAffected int        `json:"vault_copies_affected"`
	AdminNote           *string    `json:"admin_note"`
	AnnotatedAt         *time.Time `json:"annotated_at"`
}

type ProviderHistory struct {
	FirstVaultAt          *time.Time `json:"first_vault_at"`
	SealedBytesTotal      int64      `json:"sealed_bytes_total"`
	VerificationsDone     int64      `json:"verifications_done"`
	VerificationsExpected int64      `json:"verifications_expected"`
	Incidents             []Incident `json:"incidents"`
}

// Provider is the owner's (and, with Owner set, the platform admin's) view. Never secrets.
type Provider struct {
	ID               string               `json:"id"`
	OwnerUserID      string               `json:"owner_user_id"`
	Status           string               `json:"status"`
	ReviewNote       *string              `json:"review_note"`
	PublicName       string               `json:"public_name"`
	Country          string               `json:"country"`
	Languages        []string             `json:"languages"`
	Description      string               `json:"description"`
	ContactEmail     string               `json:"contact_email"`
	ContactPhone     string               `json:"contact_phone"`
	Pricing          ProviderPricing      `json:"pricing"`
	Storage          ProviderStorage      `json:"storage"`
	Payments         ProviderPayments     `json:"payments"`
	Verification     ProviderVerification `json:"verification"`
	History          ProviderHistory      `json:"history"`
	MissingForSubmit []string             `json:"missing_for_submit"`
	CreatedAt        time.Time            `json:"created_at"`
	SubmittedAt      *time.Time           `json:"submitted_at"`
	ApprovedAt       *time.Time           `json:"approved_at"`

	firstApprovedAt *time.Time
	deletedAt       *time.Time
	storageVersion  int
	btcNextIndex    int
	reminded7d      *time.Time
	reminded1d      *time.Time
}

// AdminProvider adds the owner's identity (platform admins only).
type AdminProvider struct {
	*Provider
	OwnerEmail string     `json:"owner_email"`
	DeletedAt  *time.Time `json:"deleted_at"`
}

// ProviderPublic is what customers (and anyone, without auth) see.
type ProviderPublic struct {
	ID             string          `json:"id"`
	PublicName     string          `json:"public_name"`
	Country        string          `json:"country"`
	Languages      []string        `json:"languages"`
	Description    string          `json:"description"`
	ContactEmail   string          `json:"contact_email"`
	ContactPhone   string          `json:"contact_phone"`
	Pricing        ProviderPricing `json:"pricing"`
	PaymentMethods []string        `json:"payment_methods"`
	History        ProviderHistory `json:"history"`
	Listed         bool            `json:"listed"` // approved: can receive new vaults
	ApprovedAt     *time.Time      `json:"approved_at"`
}

func (p *Provider) Public(methods []string) ProviderPublic {
	return ProviderPublic{ID: p.ID, PublicName: p.PublicName, Country: p.Country, Languages: p.Languages, Description: p.Description,
		ContactEmail: p.ContactEmail, ContactPhone: p.ContactPhone, Pricing: p.Pricing, PaymentMethods: methods, History: p.History,
		Listed: state.ProviderListed(p.Status), ApprovedAt: p.firstApprovedAt}
}

func (p *Provider) Brief() ProviderBrief {
	return ProviderBrief{ID: p.ID, PublicName: p.PublicName, Country: p.Country}
}

const providerCols = `p.id::text, p.owner_user_id::text, p.status, p.review_note, p.public_name, p.country, p.languages, p.description,
  p.contact_email, p.contact_phone, p.currency, p.staging_rate_cents_per_tb_day, p.archive_rate_cents_per_tb,
  p.restore_rate_h24_cents_per_tb, p.restore_rate_d7_cents_per_tb, p.restore_rate_d30_cents_per_tb, p.restore_download_days,
  p.storage_endpoint, p.storage_region, p.storage_bucket, p.storage_force_path_style, p.storage_access_key_hint,
  p.storage_secret_key_enc IS NOT NULL, p.storage_check_ok, p.storage_check_at, p.storage_check_error, p.storage_version,
  p.stripe_key_enc IS NOT NULL, p.stripe_key_hint, p.stripe_check_ok, p.stripe_check_at, p.stripe_check_error,
  p.btc_value_enc IS NOT NULL, p.btc_kind, p.btc_hint, p.btc_network, p.btc_next_index,
  p.last_verified_at, p.reminded_7d_at, p.reminded_1d_at, p.created_at, p.submitted_at, p.approved_at, p.first_approved_at, p.deleted_at`

func check(ok *bool, at *time.Time, e *string) *CheckResult {
	if ok == nil {
		return nil
	}
	return &CheckResult{OK: *ok, At: at, Error: e}
}

func (s *Server) scanProvider(row pgx.Row, extra ...any) (*Provider, error) {
	var p Provider
	var stOK, stripeOK *bool
	var stAt, stripeAt *time.Time
	var stErr, stripeErr *string
	dest := []any{&p.ID, &p.OwnerUserID, &p.Status, &p.ReviewNote, &p.PublicName, &p.Country, &p.Languages, &p.Description,
		&p.ContactEmail, &p.ContactPhone, &p.Pricing.Currency, &p.Pricing.StagingRateCentsPerTBDay, &p.Pricing.ArchiveRateCentsPerTB,
		&p.Pricing.RestoreRatesCentsPerTB.H24, &p.Pricing.RestoreRatesCentsPerTB.D7, &p.Pricing.RestoreRatesCentsPerTB.D30, &p.Pricing.RestoreDownloadDays,
		&p.Storage.Endpoint, &p.Storage.Region, &p.Storage.Bucket, &p.Storage.ForcePathStyle, &p.Storage.AccessKeyHint,
		&p.Storage.Configured, &stOK, &stAt, &stErr, &p.storageVersion,
		&p.Payments.Stripe.Configured, &p.Payments.Stripe.KeyHint, &stripeOK, &stripeAt, &stripeErr,
		&p.Payments.Bitcoin.Configured, &p.Payments.Bitcoin.Kind, &p.Payments.Bitcoin.Hint, &p.Payments.Bitcoin.Network, &p.btcNextIndex,
		&p.Verification.LastVerifiedAt, &p.reminded7d, &p.reminded1d, &p.CreatedAt, &p.SubmittedAt, &p.ApprovedAt, &p.firstApprovedAt, &p.deletedAt}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return nil, err
	}
	if p.Languages == nil {
		p.Languages = []string{}
	}
	p.Storage.LastCheck = check(stOK, stAt, stErr)
	p.Payments.Stripe.LastCheck = check(stripeOK, stripeAt, stripeErr)
	p.Verification.NextDueAt = nextVerificationDue(p.Verification.LastVerifiedAt, p.firstApprovedAt)
	p.Verification.Overdue = p.Verification.NextDueAt != nil && s.now().After(*p.Verification.NextDueAt)
	p.MissingForSubmit = p.missing()
	p.History.Incidents = []Incident{}
	return &p, nil
}

// nextVerificationDue: one month after the last verification (first one: one month after the
// first approval). Nil before approval.
func nextVerificationDue(last, firstApproved *time.Time) *time.Time {
	base := last
	if base == nil {
		base = firstApproved
	}
	if base == nil {
		return nil
	}
	t := base.AddDate(0, 1, 0)
	return &t
}

// missing lists what POST /provider/submit still needs: profile, pricing, storage, payments.
func (p *Provider) missing() []string {
	out := []string{}
	if p.PublicName == "" || p.Country == "" || len(p.Languages) == 0 || (p.ContactEmail == "" && p.ContactPhone == "") {
		out = append(out, "profile")
	}
	if _, ok := p.Pricing.Rates(); !ok {
		out = append(out, "pricing")
	}
	if !p.Storage.Configured || p.Storage.LastCheck == nil || !p.Storage.LastCheck.OK {
		out = append(out, "storage")
	}
	stripeOK := p.Payments.Stripe.Configured && p.Payments.Stripe.LastCheck != nil && p.Payments.Stripe.LastCheck.OK
	if !stripeOK && !p.Payments.Bitcoin.Configured {
		out = append(out, "payments")
	}
	return out
}

// methodsFor lists the payment methods a provider accepts right now.
func (s *Server) methodsFor(status string, cardOK, btcOK bool) []string {
	out := []string{}
	if !state.ProviderTakesPayments(status) {
		return out
	}
	if cardOK {
		out = append(out, "card")
	}
	if btcOK && s.cfg.BitcoinEnabled() {
		out = append(out, "bitcoin")
	}
	return out
}

func (s *Server) providerMethods(p *Provider) []string {
	return s.methodsFor(p.Status, p.Payments.Stripe.Configured && p.Payments.Stripe.LastCheck != nil && p.Payments.Stripe.LastCheck.OK,
		p.Payments.Bitcoin.Configured)
}

func (s *Server) loadProvider(ctx context.Context, q querier, where string, args ...any) (*Provider, error) {
	p, err := s.scanProvider(q.QueryRow(ctx, `SELECT `+providerCols+` FROM providers p WHERE `+where, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("provider")
	}
	if err != nil {
		return nil, err
	}
	return p, s.fillHistory(ctx, q, p)
}

// fillHistory computes the public history; nothing in it is editable by anyone.
func (s *Server) fillHistory(ctx context.Context, q querier, ps ...*Provider) error {
	for _, p := range ps {
		h := &p.History
		if err := q.QueryRow(ctx, `SELECT
			(SELECT min(opened_at) FROM vault_copies WHERE provider_id = $1),
			COALESCE((SELECT sum(v.archive_bytes) FROM vault_copies c JOIN vaults v ON v.id = c.vault_id
			   WHERE c.provider_id = $1 AND c.status IN ('sealed','archived','lost') AND v.archive_bytes IS NOT NULL), 0)::bigint,
			(SELECT count(*) FROM provider_verifications WHERE provider_id = $1)`, p.ID).
			Scan(&h.FirstVaultAt, &h.SealedBytesTotal, &h.VerificationsDone); err != nil {
			return err
		}
		h.VerificationsExpected = monthsBetween(p.firstApprovedAt, s.now())
		rows, err := q.Query(ctx, `SELECT id::text, occurred_at, summary, report, vault_copies_affected, admin_note, annotated_at
			FROM provider_incidents WHERE provider_id = $1 ORDER BY occurred_at DESC, id`, p.ID)
		if err != nil {
			return err
		}
		h.Incidents, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Incident, error) {
			var i Incident
			err := r.Scan(&i.ID, &i.OccurredAt, &i.Summary, &i.ReportURLOrText, &i.VaultCopiesAffected, &i.AdminNote, &i.AnnotatedAt)
			return i, err
		})
		if err != nil {
			return err
		}
		if h.Incidents == nil {
			h.Incidents = []Incident{}
		}
	}
	return nil
}

// monthsBetween counts whole months from since to now (verifications that were due).
func monthsBetween(since *time.Time, now time.Time) int64 {
	if since == nil {
		return 0
	}
	n := 0
	for n < 100000 && !since.AddDate(0, n+1, 0).After(now) {
		n++
	}
	return int64(n)
}

// ---- decrypted credentials and per-provider storage clients --------------------------------

func aadStorageAccess(pid string) string { return "provider/" + pid + "/storage_access_key" }
func aadStorageSecret(pid string) string { return "provider/" + pid + "/storage_secret_key" }
func aadStripe(pid string) string        { return "provider/" + pid + "/stripe_key" }
func aadBitcoin(pid string) string       { return "provider/" + pid + "/bitcoin" }

// providerSecret decrypts one secret column of a provider. column is a fixed identifier.
func (s *Server) providerSecret(ctx context.Context, q querier, providerID, column, aad string) (secrets.Secret, error) {
	var blob []byte
	if err := q.QueryRow(ctx, `SELECT `+column+` FROM providers WHERE id = $1`, providerID).Scan(&blob); err != nil {
		return "", err
	}
	if blob == nil {
		return "", errNotConfigured
	}
	return s.box.Open(blob, aad)
}

var errNotConfigured = errors.New("not configured")

type cachedStore struct {
	version int
	store   storage.Storage
}

// storeCache keeps one S3 client per provider, keyed by the provider's storage_version, which is
// bumped whenever its storage settings or credentials change (so a stale client is never reused).
type storeCache struct {
	mu sync.Mutex
	m  map[string]cachedStore
}

func (c *storeCache) get(pid string, version int) storage.Storage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[pid]; ok && e.version == version {
		return e.store
	}
	return nil
}

func (c *storeCache) put(pid string, version int, st storage.Storage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]cachedStore{}
	}
	c.m[pid] = cachedStore{version: version, store: st}
}

func (c *storeCache) invalidate(pid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, pid)
}

type storageCreds struct {
	endpoint, region, bucket string
	pathStyle                bool
	access, secret           secrets.Secret
}

func (s *Server) newProviderStore(c storageCreds) *storage.S3 {
	return storage.NewS3(storage.S3Config{Endpoint: c.endpoint, PublicEndpoint: c.endpoint, Region: c.region, Bucket: c.bucket,
		AccessKey: c.access.Reveal(), SecretKey: c.secret.Reveal(), PathStyle: c.pathStyle, HTTPClient: s.guard.HTTPClient(0)})
}

// ProviderStorage returns the S3 client of a provider's staging bucket (built from its decrypted
// credentials, cached per credentials version). Presigned URLs are signed for its endpoint.
// Inside a background job run every call it makes is bounded (see jobStorageGuard).
func (s *Server) ProviderStorage(ctx context.Context, providerID string) (storage.Storage, error) {
	st, err := s.providerStorage(ctx, providerID)
	if err != nil {
		return nil, err
	}
	if g, ok := ctx.Value(jobStorageGuardKey{}).(*jobStorageGuard); ok {
		return boundedStore{Storage: st, pid: providerID, g: g}, nil
	}
	return st, nil
}

func (s *Server) providerStorage(ctx context.Context, providerID string) (storage.Storage, error) {
	if s.storeOverride != nil {
		return s.storeOverride(providerID), nil
	}
	var version int
	var endpoint, region, bucket *string
	var pathStyle bool
	var accessEnc, secretEnc []byte
	if err := s.db.QueryRow(ctx, `SELECT storage_version, storage_endpoint, storage_region, storage_bucket, storage_force_path_style,
		storage_access_key_enc, storage_secret_key_enc FROM providers WHERE id = $1`, providerID).
		Scan(&version, &endpoint, &region, &bucket, &pathStyle, &accessEnc, &secretEnc); err != nil {
		return nil, err
	}
	if st := s.stores.get(providerID, version); st != nil {
		return st, nil
	}
	if endpoint == nil || bucket == nil || accessEnc == nil || secretEnc == nil {
		return nil, errors.New("provider storage is not configured")
	}
	access, err := s.box.Open(accessEnc, aadStorageAccess(providerID))
	if err != nil {
		return nil, err
	}
	secret, err := s.box.Open(secretEnc, aadStorageSecret(providerID))
	if err != nil {
		return nil, err
	}
	reg := "us-east-1"
	if region != nil && *region != "" {
		reg = *region
	}
	st := s.newProviderStore(storageCreds{endpoint: *endpoint, region: reg, bucket: *bucket, pathStyle: pathStyle, access: access, secret: secret})
	s.stores.put(providerID, version, st)
	return st, nil
}

// copyStore returns the storage of the provider holding a vault copy.
func (s *Server) copyStore(ctx context.Context, q querier, copyID string) (storage.Storage, error) {
	var pid string
	if err := q.QueryRow(ctx, `SELECT provider_id::text FROM vault_copies WHERE id = $1`, copyID).Scan(&pid); err != nil {
		return nil, err
	}
	return s.ProviderStorage(ctx, pid)
}
