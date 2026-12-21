package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/btc"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/secrets"
	"github.com/ZeroBunker/backend/internal/state"
	"github.com/ZeroBunker/backend/internal/storage"
)

var (
	countryRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	languageRe = regexp.MustCompile(`^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$`)
	phoneRe    = regexp.MustCompile(`^\+?[0-9 ()\-]{6,40}$`)
	bucketRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`)
	regionRe   = regexp.MustCompile(`^[a-z0-9\-]{1,40}$`)
)

// insertProvider creates a draft provider for a user (registration as "provider" or POST /provider).
func insertProvider(ctx context.Context, tx pgx.Tx, userID string) (string, error) {
	id := uuid.New()
	_, err := tx.Exec(ctx, `INSERT INTO providers (id, owner_user_id, status) VALUES ($1,$2,'draft')`, id, userID)
	if isUniqueViolation(err, "") {
		return "", errConflict("provider_exists", "this account already owns a provider")
	}
	return id.String(), err
}

// ownProvider loads the caller's provider (lock it first with lockProvider when writing).
func (s *Server) ownProvider(ctx context.Context, q querier, r *http.Request, _ bool) (*Provider, error) {
	pid := currentProviderID(r)
	return s.loadProvider(ctx, q, `p.id = $1 AND p.deleted_at IS NULL`, pid)
}

func (s *Server) lockProvider(ctx context.Context, tx pgx.Tx, pid string) error {
	var d int
	err := tx.QueryRow(ctx, `SELECT 1 FROM providers WHERE id = $1 FOR UPDATE`, pid).Scan(&d)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound("provider")
	}
	return err
}

// POST /provider: an existing customer account becomes a provider (draft).
func (s *Server) createOwnProvider(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	if u.Role == "admin" {
		return errForbidden("forbidden", "platform admin accounts cannot own a provider")
	}
	if u.Provider != nil {
		return errConflict("provider_exists", "this account already owns a provider")
	}
	var pid string
	err := s.inTx(r.Context(), func(tx pgx.Tx) (err error) {
		pid, err = insertProvider(r.Context(), tx, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	p, err := s.loadProvider(r.Context(), s.db, `p.id = $1`, pid)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, p)
	return nil
}

func (s *Server) getOwnProvider(w http.ResponseWriter, r *http.Request) error {
	p, err := s.ownProvider(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

type providerInput struct {
	PublicName   *string   `json:"public_name"`
	Country      *string   `json:"country"`
	Languages    *[]string `json:"languages"`
	Description  *string   `json:"description"`
	ContactEmail *string   `json:"contact_email"`
	ContactPhone *string   `json:"contact_phone"`
	Pricing      *struct {
		Currency                 *string          `json:"currency"`
		StagingRateCentsPerTBDay *int64           `json:"staging_rate_cents_per_tb_day"`
		ArchiveRateCentsPerTB    *int64           `json:"archive_rate_cents_per_tb"`
		RestoreRatesCentsPerTB   *pricing.Restore `json:"restore_rates_cents_per_tb"`
		RestoreDownloadDays      *int             `json:"restore_download_days"`
	} `json:"pricing"`
}

// applyProviderInput validates a profile/pricing change against the current provider and returns
// the provider as it would be after it, plus the names of the fields whose value changes. It is the
// single set of rules for the provider's own PUT /provider and the platform admin's create and edit.
func applyProviderInput(p *Provider, in providerInput) (Provider, []string, error) {
	next := *p
	changed := []string{}
	if in.PublicName != nil {
		n := strings.TrimSpace(*in.PublicName)
		if l := len([]rune(n)); l < 2 || l > 100 {
			return next, nil, errValidation("public_name must be 2-100 characters")
		}
		if n != p.PublicName {
			changed = append(changed, "public_name")
		}
		next.PublicName = n
	}
	if in.Country != nil {
		c := strings.ToUpper(strings.TrimSpace(*in.Country))
		if !countryRe.MatchString(c) {
			return next, nil, errValidation("country must be an ISO 3166-1 alpha-2 code")
		}
		if c != p.Country {
			changed = append(changed, "country")
		}
		next.Country = c
	}
	if in.Languages != nil {
		langs := []string{}
		seen := map[string]bool{}
		for _, l := range *in.Languages {
			l = strings.TrimSpace(l)
			if !languageRe.MatchString(l) {
				return next, nil, errValidation("languages must be BCP-47 tags like ro, en, de-AT")
			}
			if !seen[strings.ToLower(l)] {
				seen[strings.ToLower(l)] = true
				langs = append(langs, l)
			}
		}
		if len(langs) > 10 {
			return next, nil, errValidation("at most 10 languages")
		}
		if !slices.Equal(langs, p.Languages) {
			changed = append(changed, "languages")
		}
		next.Languages = langs
	}
	if in.Description != nil {
		d := strings.TrimSpace(*in.Description)
		if len([]rune(d)) > 500 {
			return next, nil, errValidation("description must be at most 500 characters")
		}
		if d != p.Description {
			changed = append(changed, "description")
		}
		next.Description = d
	}
	if in.ContactEmail != nil {
		e := strings.TrimSpace(*in.ContactEmail)
		if e != "" {
			var err error
			if e, err = normalizeEmail(e); err != nil {
				return next, nil, errValidation("contact_email is not a valid email")
			}
		}
		if e != p.ContactEmail {
			changed = append(changed, "contact_email")
		}
		next.ContactEmail = e
	}
	if in.ContactPhone != nil {
		ph := strings.TrimSpace(*in.ContactPhone)
		if ph != "" && !phoneRe.MatchString(ph) {
			return next, nil, errValidation("contact_phone must be 6-40 digits, spaces, (), - and an optional leading +")
		}
		if ph != p.ContactPhone {
			changed = append(changed, "contact_phone")
		}
		next.ContactPhone = ph
	}
	if p.Status != state.ProviderDraft && next.ContactEmail == "" && next.ContactPhone == "" {
		return next, nil, errValidation("at least one of contact_email and contact_phone must be set")
	}
	if in.Pricing != nil {
		np := ProviderPricing{Currency: "EUR", StagingRateCentsPerTBDay: in.Pricing.StagingRateCentsPerTBDay,
			ArchiveRateCentsPerTB: in.Pricing.ArchiveRateCentsPerTB, RestoreDownloadDays: p.Pricing.RestoreDownloadDays}
		if in.Pricing.Currency != nil {
			np.Currency = *in.Pricing.Currency
		}
		if in.Pricing.RestoreRatesCentsPerTB != nil {
			np.RestoreRatesCentsPerTB = *in.Pricing.RestoreRatesCentsPerTB
		}
		if in.Pricing.RestoreDownloadDays != nil {
			np.RestoreDownloadDays = *in.Pricing.RestoreDownloadDays
		}
		rates, _ := np.Rates()
		if np.StagingRateCentsPerTBDay == nil || np.ArchiveRateCentsPerTB == nil {
			return next, nil, errValidation("pricing needs staging_rate_cents_per_tb_day and archive_rate_cents_per_tb")
		}
		if err := rates.Validate(); err != nil {
			return next, nil, errValidation(err.Error())
		}
		if !samePricing(np, p.Pricing) {
			changed = append(changed, "pricing")
		}
		next.Pricing = np
	}
	return next, changed, nil
}

func samePricing(a, b ProviderPricing) bool {
	eq := func(x, y *int64) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.Currency == b.Currency && a.RestoreDownloadDays == b.RestoreDownloadDays &&
		eq(a.StagingRateCentsPerTBDay, b.StagingRateCentsPerTBDay) && eq(a.ArchiveRateCentsPerTB, b.ArchiveRateCentsPerTB) &&
		eq(a.RestoreRatesCentsPerTB.H24, b.RestoreRatesCentsPerTB.H24) && eq(a.RestoreRatesCentsPerTB.D7, b.RestoreRatesCentsPerTB.D7) &&
		eq(a.RestoreRatesCentsPerTB.D30, b.RestoreRatesCentsPerTB.D30)
}

// providerFieldValue is the (non-secret) value of a profile field, for audit old/new values.
func providerFieldValue(p *Provider, field string) any {
	switch field {
	case "public_name":
		return p.PublicName
	case "country":
		return p.Country
	case "languages":
		return p.Languages
	case "description":
		return p.Description
	case "contact_email":
		return p.ContactEmail
	case "contact_phone":
		return p.ContactPhone
	case "pricing":
		return p.Pricing
	}
	return nil
}

// saveProviderProfile writes the profile and pricing of next (from applyProviderInput) and the
// status newStatus. Prices apply to new vaults only: existing copies keep their price snapshot.
func saveProviderProfile(ctx context.Context, tx pgx.Tx, next *Provider, newStatus string) error {
	pr := next.Pricing
	_, err := tx.Exec(ctx, `UPDATE providers SET public_name = $2, country = $3, languages = $4, description = $5,
		contact_email = $6, contact_phone = $7, currency = $8, staging_rate_cents_per_tb_day = $9, archive_rate_cents_per_tb = $10,
		restore_rate_h24_cents_per_tb = $11, restore_rate_d7_cents_per_tb = $12, restore_rate_d30_cents_per_tb = $13,
		restore_download_days = $14, status = $15,
		submitted_at = CASE WHEN $15 = 'pending' AND status <> 'pending' THEN now() ELSE submitted_at END,
		approved_at = CASE WHEN $15 = 'pending' THEN NULL ELSE approved_at END, updated_at = now() WHERE id = $1`,
		next.ID, next.PublicName, next.Country, next.Languages, next.Description, next.ContactEmail, next.ContactPhone,
		pr.Currency, pr.StagingRateCentsPerTBDay, pr.ArchiveRateCentsPerTB, pr.RestoreRatesCentsPerTB.H24, pr.RestoreRatesCentsPerTB.D7,
		pr.RestoreRatesCentsPerTB.D30, pr.RestoreDownloadDays, newStatus)
	return err
}

// PUT /provider (partial). Changing the public name or country of a listed provider sends it back
// to `pending` for re-approval. Prices apply to new vaults only (copies keep their snapshot).
func (s *Server) putOwnProvider(w http.ResponseWriter, r *http.Request) error {
	var in providerInput
	if err := decode(r, &in); err != nil {
		return err
	}
	var out *Provider
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, currentProviderID(r)); err != nil {
			return err
		}
		p, err := s.ownProvider(r.Context(), tx, r, false)
		if err != nil {
			return err
		}
		next, changed, err := applyProviderInput(p, in)
		if err != nil {
			return err
		}
		newStatus := p.Status
		if (slices.Contains(changed, "public_name") || slices.Contains(changed, "country")) &&
			(p.Status == state.ProviderApproved || p.Status == state.ProviderDelisted) {
			newStatus = state.ProviderPending
		}
		if err := saveProviderProfile(r.Context(), tx, &next, newStatus); err != nil {
			return err
		}
		details := map[string]any{"changed": changed}
		if newStatus != p.Status {
			details["status"] = newStatus
		}
		if err := s.auditP(r.Context(), tx, r, p.ID, "provider.update", "provider", p.ID, details); err != nil {
			return err
		}
		out, err = s.loadProvider(r.Context(), tx, `p.id = $1`, p.ID)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) rateLimitCheck(r *http.Request) error {
	if ok, wait := s.checkLimiter.Allow("check:" + currentProviderID(r)); !ok {
		return apiErr(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("too many credential checks, retry in %d s", int(wait.Seconds())+1))
	}
	return nil
}

// providerHasStagingData: copies whose staging objects live in the current bucket (switching
// endpoint/bucket would strand them).
func providerHasStagingData(ctx context.Context, q querier, pid string) (bool, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM object_copies oc JOIN vault_copies c ON c.id = oc.copy_id WHERE c.provider_id = $1 AND oc.purged_at IS NULL)
		+ (SELECT count(*) FROM restores WHERE provider_id = $1 AND purged_at IS NULL AND status IN ('queued','in_progress','ready'))`, pid).Scan(&n)
	return n > 0, err
}

// PUT /provider/storage: validates the endpoint (SSRF rules), runs the storage check with the new
// settings and only then stores them (credentials encrypted). Omitted keys keep the stored ones.
func (s *Server) putProviderStorage(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Endpoint       string         `json:"endpoint"`
		Region         string         `json:"region"`
		Bucket         string         `json:"bucket"`
		AccessKey      secrets.Secret `json:"access_key"`
		SecretKey      secrets.Secret `json:"secret_key"`
		ForcePathStyle bool           `json:"force_path_style"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.rateLimitCheck(r); err != nil {
		return err
	}
	pid := currentProviderID(r)
	endpoint, err := s.guard.ValidateEndpoint(r.Context(), in.Endpoint)
	if err != nil {
		return apiErr(http.StatusUnprocessableEntity, "invalid_endpoint", err.Error())
	}
	in.Bucket = strings.TrimSpace(in.Bucket)
	if !bucketRe.MatchString(in.Bucket) {
		return errValidation("bucket must be a valid S3 bucket name (3-63 lowercase letters, digits, dots, hyphens)")
	}
	in.Region = strings.TrimSpace(in.Region)
	if in.Region == "" {
		in.Region = "us-east-1"
	}
	if !regionRe.MatchString(in.Region) {
		return errValidation("region must be like eu-central-1")
	}
	if len(in.AccessKey.Reveal()) > 256 || len(in.SecretKey.Reveal()) > 256 {
		return errValidation("keys must be at most 256 characters")
	}
	cur, err := s.loadProvider(r.Context(), s.db, `p.id = $1`, pid)
	if err != nil {
		return err
	}
	access, secret := in.AccessKey, in.SecretKey
	if access.Empty() || secret.Empty() {
		if !cur.Storage.Configured || !(access.Empty() && secret.Empty()) {
			return errValidation("access_key and secret_key are required")
		}
		// Keep the stored keys (e.g. only the region changed).
		if access, err = s.providerSecret(r.Context(), s.db, pid, "storage_access_key_enc", aadStorageAccess(pid)); err != nil {
			return err
		}
		if secret, err = s.providerSecret(r.Context(), s.db, pid, "storage_secret_key_enc", aadStorageSecret(pid)); err != nil {
			return err
		}
	}
	moved := cur.Storage.Configured && (deref(cur.Storage.Endpoint) != endpoint || deref(cur.Storage.Bucket) != in.Bucket)
	if moved {
		if busy, err := providerHasStagingData(r.Context(), s.db, pid); err != nil {
			return err
		} else if busy {
			return errConflict("storage_in_use", "staging objects of vault copies or restores are in the current bucket; only the credentials can change until they are purged")
		}
	}
	st := s.newProviderStore(storageCreds{endpoint: endpoint, region: in.Region, bucket: in.Bucket, pathStyle: in.ForcePathStyle, access: access, secret: secret})
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := storage.Check(ctx, st); err != nil {
		return apiErr(http.StatusUnprocessableEntity, "storage_check_failed", err.Error())
	}
	accessEnc, err := s.box.Seal(access, aadStorageAccess(pid))
	if err != nil {
		return err
	}
	secretEnc, err := s.box.Seal(secret, aadStorageSecret(pid))
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET storage_endpoint = $2, storage_region = $3, storage_bucket = $4,
			storage_force_path_style = $5, storage_access_key_enc = $6, storage_secret_key_enc = $7, storage_access_key_hint = $8,
			storage_version = storage_version + 1, storage_check_ok = true, storage_check_at = now(), storage_check_error = NULL,
			updated_at = now() WHERE id = $1`, pid, endpoint, in.Region, in.Bucket, in.ForcePathStyle, accessEnc, secretEnc, access.Hint4()); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.storage.update", "provider", pid, map[string]any{"endpoint": endpoint, "bucket": in.Bucket, "moved": moved})
	})
	if err != nil {
		return err
	}
	s.stores.invalidate(pid)
	return s.getOwnProvider(w, r)
}

// POST /provider/storage/check re-runs the check with the stored settings and records the result.
func (s *Server) checkProviderStorage(w http.ResponseWriter, r *http.Request) error {
	if err := s.rateLimitCheck(r); err != nil {
		return err
	}
	pid := currentProviderID(r)
	s.stores.invalidate(pid)
	st, err := s.ProviderStorage(r.Context(), pid)
	if err != nil {
		return errConflict("storage_not_configured", "configure the storage first")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	cerr := storage.Check(ctx, st)
	var msg *string
	if cerr != nil {
		m := cerr.Error()
		msg = &m
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE providers SET storage_check_ok = $2, storage_check_at = now(), storage_check_error = $3, updated_at = now() WHERE id = $1`,
		pid, cerr == nil, msg); err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

// PUT /provider/payments/stripe {restricted_key}: the key is checked with a harmless read call
// before it is stored (encrypted).
func (s *Server) putProviderStripe(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		RestrictedKey secrets.Secret `json:"restricted_key"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !payments.ValidStripeKeyFormat(in.RestrictedKey) {
		return apiErr(http.StatusUnprocessableEntity, "invalid_stripe_key", "paste a Stripe restricted key (rk_live_… or rk_test_…) with Checkout Sessions write + read")
	}
	if err := s.rateLimitCheck(r); err != nil {
		return err
	}
	pid := currentProviderID(r)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.card.CheckKey(ctx, in.RestrictedKey); err != nil {
		return apiErr(http.StatusUnprocessableEntity, "stripe_check_failed", err.Error())
	}
	enc, err := s.box.Seal(in.RestrictedKey, aadStripe(pid))
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET stripe_key_enc = $2, stripe_key_hint = $3, stripe_check_ok = true,
			stripe_check_at = now(), stripe_check_error = NULL, updated_at = now() WHERE id = $1`, pid, enc, in.RestrictedKey.Hint4()); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.stripe.update", "provider", pid, nil)
	})
	if err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

func (s *Server) deleteProviderStripe(w http.ResponseWriter, r *http.Request) error {
	pid := currentProviderID(r)
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, pid); err != nil {
			return err
		}
		if err := s.keepOnePaymentMethod(r.Context(), tx, pid, "stripe"); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET stripe_key_enc = NULL, stripe_key_hint = NULL, stripe_check_ok = NULL,
			stripe_check_at = NULL, stripe_check_error = NULL, updated_at = now() WHERE id = $1`, pid); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.stripe.delete", "provider", pid, nil)
	})
	if err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

// keepOnePaymentMethod refuses to remove the last payment method of a provider that is (or is
// waiting to be) listed.
func (s *Server) keepOnePaymentMethod(ctx context.Context, tx pgx.Tx, pid, removing string) error {
	var st string
	var stripe, bitcoin bool
	if err := tx.QueryRow(ctx, `SELECT status, stripe_key_enc IS NOT NULL, btc_value_enc IS NOT NULL FROM providers WHERE id = $1`, pid).
		Scan(&st, &stripe, &bitcoin); err != nil {
		return err
	}
	if st == state.ProviderDraft || st == state.ProviderRejected {
		return nil
	}
	if (removing == "stripe" && !bitcoin) || (removing == "bitcoin" && !stripe) {
		return errConflict("last_payment_method", "a provider needs at least one payment method; configure the other one first")
	}
	return nil
}

// PUT /provider/payments/bitcoin {xpub} | {address}
func (s *Server) putProviderBitcoin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Xpub    secrets.Secret `json:"xpub"`
		Address secrets.Secret `json:"address"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Xpub.Empty() == in.Address.Empty() {
		return errValidation("send exactly one of xpub and address")
	}
	net, err := btc.ParseNetwork(s.cfg.BTCNetwork)
	if err != nil {
		return err
	}
	kind, value := "xpub", in.Xpub
	if in.Xpub.Empty() {
		kind, value = "address", in.Address
		if err := btc.ValidateAddress(value.Reveal(), net); errors.Is(err, btc.ErrWrongNetwork) {
			return apiErr(http.StatusUnprocessableEntity, "wrong_network", "this address is for another Bitcoin network than the server's ("+string(net)+")")
		} else if err != nil {
			return apiErr(http.StatusUnprocessableEntity, "invalid_bitcoin_address", "not a valid Bitcoin address")
		}
		value = secrets.Secret(btc.CanonicalAddress(value.Reveal()))
	} else {
		k, err := btc.ParseExtendedKey(value.Reveal(), net)
		if errors.Is(err, btc.ErrWrongNetwork) {
			return apiErr(http.StatusUnprocessableEntity, "wrong_network", "this key is for another Bitcoin network than the server's ("+string(net)+")")
		} else if err != nil {
			return apiErr(http.StatusUnprocessableEntity, "invalid_bitcoin_key", "not a valid extended public key (xpub/ypub/zpub, account level)")
		}
		if _, err := k.ReceiveAddress(0); err != nil {
			return apiErr(http.StatusUnprocessableEntity, "invalid_bitcoin_key", "cannot derive addresses from this key")
		}
	}
	pid := currentProviderID(r)
	enc, err := s.box.Seal(value, aadBitcoin(pid))
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, pid); err != nil {
			return err
		}
		if err := s.bitcoinValueUnused(r.Context(), tx, pid, kind, value); err != nil {
			return err
		}
		// Same xpub again keeps the derivation index (never reuse an address); a new key starts at 0.
		same := false
		if old, err := s.providerSecret(r.Context(), tx, pid, "btc_value_enc", aadBitcoin(pid)); err == nil {
			same = old.Reveal() == value.Reveal()
		}
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET btc_kind = $2, btc_value_enc = $3, btc_hint = $4, btc_network = $5,
			btc_next_index = CASE WHEN $6 THEN btc_next_index ELSE 0 END, updated_at = now() WHERE id = $1`,
			pid, kind, enc, value.Hint4(), string(net), same); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.bitcoin.update", "provider", pid, map[string]any{"kind": kind})
	})
	if err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

// btcConfigLockKey serialises Bitcoin configuration changes across providers (uniqueness check).
const btcConfigLockKey = 0x4b5642544301 // "KVBTC" + 1

// bitcoinIdentity is what makes two configured values the same receiver: the canonical address,
// or the key material of an extended key (whatever its version bytes).
func bitcoinIdentity(kind, value string, net btc.Network) (string, bool) {
	if kind == "address" {
		return "address:" + btc.CanonicalAddress(value), true
	}
	k, err := btc.ParseExtendedKey(value, net)
	if err != nil {
		return "", false
	}
	return "xpub:" + hex.EncodeToString(k.Identity()), true
}

// bitcoinValueUnused refuses an address or key that another provider has configured: payments
// to a shared address cannot be attributed to one provider. Values are stored encrypted, so the
// other providers' values are opened and compared; a transaction-scoped advisory lock serialises
// concurrent changes. Runs inside the caller's transaction.
func (s *Server) bitcoinValueUnused(ctx context.Context, tx pgx.Tx, pid, kind string, value secrets.Secret) error {
	mine, ok := bitcoinIdentity(kind, value.Reveal(), btc.Network(s.cfg.BTCNetwork))
	if !ok {
		return apiErr(http.StatusUnprocessableEntity, "invalid_bitcoin_key", "not a valid extended public key (xpub/ypub/zpub, account level)")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(btcConfigLockKey)); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, btc_kind, btc_network, btc_value_enc FROM providers
		WHERE btc_value_enc IS NOT NULL AND btc_kind IS NOT NULL AND btc_network IS NOT NULL AND id <> $1`, pid)
	if err != nil {
		return err
	}
	type other struct {
		id, kind, network string
		enc               []byte
	}
	others, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (other, error) {
		var o other
		err := r.Scan(&o.id, &o.kind, &o.network, &o.enc)
		return o, err
	})
	if err != nil {
		return err
	}
	for _, o := range others {
		v, err := s.box.Open(o.enc, aadBitcoin(o.id))
		if err != nil {
			s.log.Warn("bitcoin uniqueness: cannot open another provider's value; skipped", "provider_id", o.id)
			continue
		}
		if id, ok := bitcoinIdentity(o.kind, v.Reveal(), btc.Network(o.network)); ok && id == mine {
			return errConflict("bitcoin_in_use", "this Bitcoin address or key is already used by another provider")
		}
	}
	return nil
}

func (s *Server) deleteProviderBitcoin(w http.ResponseWriter, r *http.Request) error {
	pid := currentProviderID(r)
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, pid); err != nil {
			return err
		}
		if err := s.keepOnePaymentMethod(r.Context(), tx, pid, "bitcoin"); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET btc_kind = NULL, btc_value_enc = NULL, btc_hint = NULL, btc_network = NULL,
			updated_at = now() WHERE id = $1`, pid); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.bitcoin.delete", "provider", pid, nil)
	})
	if err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

// POST /provider/submit: draft|rejected -> pending when everything is in place.
func (s *Server) submitProvider(w http.ResponseWriter, r *http.Request) error {
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, currentProviderID(r)); err != nil {
			return err
		}
		p, err := s.ownProvider(r.Context(), tx, r, false)
		if err != nil {
			return err
		}
		if !state.ProviderSubmittable(p.Status) {
			return errConflict("invalid_state", "provider is "+p.Status)
		}
		if len(p.MissingForSubmit) > 0 {
			return apiErr(http.StatusUnprocessableEntity, "provider_incomplete", "complete these first: "+strings.Join(p.MissingForSubmit, ", "))
		}
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET status = 'pending', submitted_at = now(), updated_at = now() WHERE id = $1`, p.ID); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, p.ID, "provider.submit", "provider", p.ID, nil)
	})
	if err != nil {
		return err
	}
	return s.getOwnProvider(w, r)
}

// POST /provider/verification {all_available:true} | {lost:[{vault_copy_id, summary, report}]}
func (s *Server) verifyProvider(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		AllAvailable bool `json:"all_available"`
		Lost         []struct {
			VaultCopyID string `json:"vault_copy_id"`
			Summary     string `json:"summary"`
			Report      string `json:"report"`
		} `json:"lost"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.AllAvailable == (len(in.Lost) > 0) {
		return errValidation("send either all_available:true or a non-empty lost list")
	}
	if len(in.Lost) > 1000 {
		return errValidation("at most 1000 lost copies per verification")
	}
	pid := currentProviderID(r)
	type lostCopy struct {
		copyID, vaultID, ownerID, vaultName string
	}
	var lost []lostCopy
	var providerName string
	var cancelledRestores []string
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.lockProvider(r.Context(), tx, pid); err != nil {
			return err
		}
		p, err := s.ownProvider(r.Context(), tx, r, false)
		if err != nil {
			return err
		}
		providerName = p.PublicName
		if p.firstApprovedAt == nil || p.Status == state.ProviderDraft || p.Status == state.ProviderPending || p.Status == state.ProviderRejected {
			return errConflict("invalid_state", "verification starts after the provider is approved")
		}
		vid := uuid.New()
		if _, err := tx.Exec(r.Context(), `INSERT INTO provider_verifications (id, provider_id, verified_by, all_available, lost_copies) VALUES ($1,$2,$3,$4,$5)`,
			vid, pid, currentUser(r).ID, in.AllAvailable, len(in.Lost)); err != nil {
			return err
		}
		// Group identical declarations into one incident.
		type group struct {
			summary, report string
			n               int
		}
		groups := []*group{}
		seen := map[string]bool{}
		for _, l := range in.Lost {
			l.Summary, l.Report = strings.TrimSpace(l.Summary), strings.TrimSpace(l.Report)
			if l.Summary == "" || len(l.Summary) > 300 || l.Report == "" || len(l.Report) > 10000 {
				return errValidation("each lost copy needs a summary (1-300 chars) and a public report (1-10000 chars)")
			}
			if seen[l.VaultCopyID] {
				return errValidation("duplicate vault_copy_id")
			}
			seen[l.VaultCopyID] = true
			if _, err := uuid.Parse(l.VaultCopyID); err != nil {
				return errNotFound("vault copy")
			}
			var lc lostCopy
			var cst string
			err := tx.QueryRow(r.Context(), `SELECT c.id::text, c.vault_id::text, v.user_id::text, v.name, c.status FROM vault_copies c
				JOIN vaults v ON v.id = c.vault_id WHERE c.id = $1 AND c.provider_id = $2 FOR UPDATE OF c`, l.VaultCopyID, pid).
				Scan(&lc.copyID, &lc.vaultID, &lc.ownerID, &lc.vaultName, &cst)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound("vault copy") // also for another provider's copy
			}
			if err != nil {
				return err
			}
			if !state.CanCopy(cst, state.CopyLost) {
				return errConflict("invalid_state", "copy "+lc.copyID+" is "+cst+"; only sealed or archived copies can be declared lost")
			}
			if _, err := tx.Exec(r.Context(), `UPDATE vault_copies SET status = 'lost', lost_at = now(), updated_at = now() WHERE id = $1`, lc.copyID); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE archive_jobs SET status = 'cancelled', cancel_reason = 'copy_lost', cancelled_at = now(), updated_at = now()
				WHERE copy_id = $1 AND status IN ('queued','claimed','failed')`, lc.copyID); err != nil {
				return err
			}
			rows, err := tx.Query(r.Context(), `UPDATE restores SET status = 'failed', failure_reason = 'copy_lost', updated_at = now()
				WHERE copy_id = $1 AND status IN ('pending_payment','queued','in_progress') RETURNING id::text`, lc.copyID)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			cancelledRestores = append(cancelledRestores, ids...)
			if _, err := tx.Exec(r.Context(), `UPDATE payments SET status = 'expired', updated_at = now() WHERE restore_id = ANY($1::uuid[]) AND status = 'pending'`, ids); err != nil {
				return err
			}
			if err := s.refreshVaultArchived(r.Context(), tx, lc.vaultID); err != nil {
				return err
			}
			lost = append(lost, lc)
			found := false
			for _, g := range groups {
				if g.summary == l.Summary && g.report == l.Report {
					g.n++
					found = true
				}
			}
			if !found {
				groups = append(groups, &group{summary: l.Summary, report: l.Report, n: 1})
			}
		}
		for _, g := range groups {
			if _, err := tx.Exec(r.Context(), `INSERT INTO provider_incidents (id, provider_id, verification_id, summary, report, vault_copies_affected)
				VALUES ($1,$2,$3,$4,$5,$6)`, uuid.New(), pid, vid, g.summary, g.report, g.n); err != nil {
				return err
			}
		}
		// Verifying returns a delisted provider to approved.
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET last_verified_at = now(), reminded_7d_at = NULL, reminded_1d_at = NULL,
			status = CASE WHEN status = 'delisted' THEN 'approved' ELSE status END,
			delisted_at = CASE WHEN status = 'delisted' THEN NULL ELSE delisted_at END, updated_at = now() WHERE id = $1`, pid); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.verification", "provider", pid, map[string]any{"all_available": in.AllAvailable, "lost_copies": len(in.Lost)})
	})
	if err != nil {
		return err
	}
	for _, id := range cancelledRestores {
		if err := s.purgeRestore(r.Context(), id); err != nil {
			s.log.Error("purge restore of lost copy (will retry)", "restore_id", id, "err", err)
		}
	}
	for _, l := range lost {
		if err := s.purgeCopyStaging(r.Context(), l.copyID, false); err != nil {
			s.log.Error("purge lost copy staging (will retry)", "copy_id", l.copyID, "err", err)
		}
		if u, err := getUser(r.Context(), s.db, "u.id = $1", l.ownerID); err == nil && !u.deleted() {
			s.sendMail(u.ID, mailer.CopyLost(u.Email, u.Locale, l.vaultName, providerName))
		}
	}
	return s.getOwnProvider(w, r)
}

// refreshVaultArchived sets a sealed vault to archived once every copy that is neither lost nor
// cancelled is archived. Returns nothing; the caller holds the transaction.
func (s *Server) refreshVaultArchived(ctx context.Context, tx pgx.Tx, vaultID string) error {
	var vst string
	if err := tx.QueryRow(ctx, `SELECT status FROM vaults WHERE id = $1 FOR UPDATE`, vaultID).Scan(&vst); err != nil {
		return err
	}
	if vst != state.VaultSealed {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT status FROM vault_copies WHERE vault_id = $1`, vaultID)
	if err != nil {
		return err
	}
	sts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if state.AllCopiesArchived(sts) {
		_, err = tx.Exec(ctx, `UPDATE vaults SET status = 'archived', archived_at = now(), updated_at = now() WHERE id = $1`, vaultID)
	}
	return err
}

// GET /provider/stats
func (s *Server) providerStats(w http.ResponseWriter, r *http.Request) error {
	pid := currentProviderID(r)
	ctx := r.Context()
	out := map[string]any{}
	var hosted, staging int64
	if err := s.db.QueryRow(ctx, `SELECT
		COALESCE((SELECT sum(v.archive_bytes) FROM vault_copies c JOIN vaults v ON v.id = c.vault_id WHERE c.provider_id = $1 AND c.status IN ('sealed','archived')), 0)::bigint,
		COALESCE((SELECT sum(oc.size) FROM object_copies oc JOIN vault_copies c ON c.id = oc.copy_id WHERE c.provider_id = $1 AND oc.status = 'complete' AND oc.purged_at IS NULL), 0)::bigint`,
		pid).Scan(&hosted, &staging); err != nil {
		return err
	}
	out["hosted_bytes"] = hosted
	out["staging_used_bytes"] = staging
	byStatus := map[string]int64{}
	for _, st := range []string{"pending_payment", "open", "sealed", "archived", "lost", "cancelled"} {
		byStatus[st] = 0
	}
	rows, err := s.db.Query(ctx, `SELECT status, count(*) FROM vault_copies WHERE provider_id = $1 GROUP BY status`, pid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return err
		}
		byStatus[st] = n
	}
	rows.Close()
	out["copies_by_status"] = byStatus
	type month struct {
		Month    string `json:"month"`
		Cents    int64  `json:"amount_cents"`
		Payments int64  `json:"payments"`
	}
	rows, err = s.db.Query(ctx, `SELECT to_char(date_trunc('month', paid_at), 'YYYY-MM'), sum(amount_cents)::bigint, count(*)
		FROM payments WHERE provider_id = $1 AND status = 'paid' GROUP BY 1 ORDER BY 1 DESC LIMIT 24`, pid)
	if err != nil {
		return err
	}
	months, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (month, error) {
		var m month
		err := r.Scan(&m.Month, &m.Cents, &m.Payments)
		return m, err
	})
	if err != nil {
		return err
	}
	if months == nil {
		months = []month{}
	}
	out["income_by_month"] = months
	var ajq, ajc, ajf, rjq, rji, rjo, tapes, review int64
	if err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM archive_jobs WHERE provider_id = $1 AND status = 'queued'),
		(SELECT count(*) FROM archive_jobs WHERE provider_id = $1 AND status = 'claimed'),
		(SELECT count(*) FROM archive_jobs WHERE provider_id = $1 AND status = 'failed'),
		(SELECT count(*) FROM restores WHERE provider_id = $1 AND status = 'queued'),
		(SELECT count(*) FROM restores WHERE provider_id = $1 AND status = 'in_progress'),
		(SELECT count(*) FROM restores WHERE provider_id = $1 AND status IN ('queued','in_progress') AND due_at < now()),
		(SELECT count(*) FROM tapes WHERE provider_id = $1),
		(SELECT count(*) FROM payments WHERE provider_id = $1 AND status = 'needs_review')`, pid).
		Scan(&ajq, &ajc, &ajf, &rjq, &rji, &rjo, &tapes, &review); err != nil {
		return err
	}
	out["archive_jobs"] = map[string]int64{"queued": ajq, "claimed": ajc, "failed": ajf}
	out["restore_jobs"] = map[string]int64{"queued": rjq, "in_progress": rji, "overdue": rjo}
	out["tapes"] = tapes
	out["payments_needing_review"] = review
	writeJSON(w, http.StatusOK, out)
	return nil
}

// ProviderCopy is a vault copy as its provider sees it: no vault name, no owner.
type ProviderCopy struct {
	ID           string     `json:"id"`
	VaultID      string     `json:"vault_id"`
	Status       string     `json:"status"`
	QuotaBytes   int64      `json:"quota_bytes"`
	ArchiveBytes *int64     `json:"archive_bytes"`
	TotalCents   int64      `json:"total_cents"`
	CreatedAt    time.Time  `json:"created_at"`
	OpenedAt     *time.Time `json:"opened_at"`
	SealedAt     *time.Time `json:"sealed_at"`
	ArchivedAt   *time.Time `json:"archived_at"`
	LostAt       *time.Time `json:"lost_at"`
	Orphaned     bool       `json:"orphaned"` // the customer deleted their account
	Tapes        []TapeCopy `json:"tapes"`
}

// GET /provider/copies?status= : the copies this provider hosts (for verification).
func (s *Server) providerCopies(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	pid := currentProviderID(r)
	args := []any{pid}
	cond := "c.status <> 'cancelled'"
	if st := r.URL.Query().Get("status"); st != "" {
		args = append(args, st)
		cond = "c.status = $2"
	}
	rows, err := s.db.Query(r.Context(), `SELECT c.id::text, c.vault_id::text, c.status, v.quota_bytes, v.archive_bytes, c.total_cents, c.created_at,
		c.opened_at, v.sealed_at, c.archived_at, c.lost_at, v.status = 'deleted' AND u.deleted_at IS NOT NULL
		FROM vault_copies c JOIN vaults v ON v.id = c.vault_id JOIN users u ON u.id = v.user_id
		WHERE c.provider_id = $1 AND `+cond+` AND `+p.where("c.created_at", "c.id", true, &args)+p.orderLimit("c.created_at", "c.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*ProviderCopy, error) {
		var c ProviderCopy
		err := row.Scan(&c.ID, &c.VaultID, &c.Status, &c.QuotaBytes, &c.ArchiveBytes, &c.TotalCents, &c.CreatedAt, &c.OpenedAt, &c.SealedAt,
			&c.ArchivedAt, &c.LostAt, &c.Orphaned)
		return &c, err
	})
	if err != nil {
		return err
	}
	for _, c := range items {
		if c.Tapes, err = listTapeCopies(r.Context(), s.db, pid, "tc.copy_id = $2", c.ID); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *ProviderCopy) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

// ---- public provider list -------------------------------------------------------------------

func (s *Server) listedProviders(ctx context.Context, q querier, where string, args ...any) ([]*Provider, error) {
	rows, err := q.Query(ctx, `SELECT `+providerCols+` FROM providers p WHERE p.deleted_at IS NULL AND `+where, args...)
	if err != nil {
		return nil, err
	}
	var out []*Provider
	for rows.Next() {
		p, err := s.scanProvider(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, s.fillHistory(ctx, q, out...)
}

// GET /providers?sort=name|country|price|staging_rate|archive_rate&order=asc|desc&country=RO
// Public: approved providers only, all at once (no cursor).
func (s *Server) listPublicProviders(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	args := []any{}
	cond := "p.status = 'approved'"
	if c := strings.ToUpper(strings.TrimSpace(q.Get("country"))); c != "" {
		if !countryRe.MatchString(c) {
			return errBadRequest("invalid_filter", "country must be an ISO 3166-1 alpha-2 code")
		}
		args = append(args, c)
		cond += " AND p.country = $1"
	}
	ps, err := s.listedProviders(r.Context(), s.db, cond+" ORDER BY p.public_name LIMIT 200", args...)
	if err != nil {
		return err
	}
	key := func(p *Provider) (int64, string) {
		st, ar := int64(0), int64(0)
		if p.Pricing.StagingRateCentsPerTBDay != nil {
			st = *p.Pricing.StagingRateCentsPerTBDay
		}
		if p.Pricing.ArchiveRateCentsPerTB != nil {
			ar = *p.Pricing.ArchiveRateCentsPerTB
		}
		switch q.Get("sort") {
		case "price": // 1 TB kept 30 days in staging, then archived
			return ar + 30*st, p.PublicName
		case "staging_rate":
			return st, p.PublicName
		case "archive_rate":
			return ar, p.PublicName
		case "country":
			return 0, p.Country + "\x00" + strings.ToLower(p.PublicName)
		}
		return 0, strings.ToLower(p.PublicName)
	}
	switch q.Get("sort") {
	case "", "name", "price", "staging_rate", "archive_rate", "country":
	default:
		return errBadRequest("invalid_sort", "sort must be name, country, price, staging_rate or archive_rate")
	}
	desc := q.Get("order") == "desc"
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if desc {
			a, b = b, a
		}
		ai, as := key(a)
		bi, bs := key(b)
		return ai < bi || (ai == bi && as < bs)
	})
	out := make([]ProviderPublic, len(ps))
	for i, p := range ps {
		out[i] = p.Public(s.providerMethods(p))
	}
	writeJSON(w, http.StatusOK, listResp{Items: out})
	return nil
}

// GET /providers/{id}: any provider that was ever approved (customers keep seeing the provider of
// their copies when it is delisted or suspended; `listed` says whether it takes new vaults).
func (s *Server) getPublicProvider(w http.ResponseWriter, r *http.Request) error {
	id, err := pathUUID(r, "id")
	if err != nil {
		return errNotFound("provider")
	}
	ps, err := s.listedProviders(r.Context(), s.db, "p.id = $1 AND p.first_approved_at IS NOT NULL", id)
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		return errNotFound("provider")
	}
	writeJSON(w, http.StatusOK, ps[0].Public(s.providerMethods(ps[0])))
	return nil
}

// GET /platform
func (s *Server) getPlatform(w http.ResponseWriter, r *http.Request) error {
	p, err := s.loadPlatform(r.Context(), s.db)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"size_tiers_gb": p.SizeTiersGB, "period_days": p.PeriodDays,
		"max_providers_per_vault": p.MaxProvidersPerVault, "bitcoin_enabled": s.cfg.BitcoinEnabled(), "network": s.cfg.BTCNetwork,
		"currency": "EUR", "min_charge_cents": pricing.MinChargeCents, "bitcoin_confirmations": s.cfg.BTCConfirmations,
		"bitcoin_quote_minutes": int(s.cfg.BTCQuoteTTL.Minutes())})
	return nil
}

func (s *Server) loadPlatform(ctx context.Context, q querier) (pricing.Platform, error) {
	var p pricing.Platform
	err := q.QueryRow(ctx, `SELECT size_tiers_gb, period_days, max_providers_per_vault FROM platform_settings WHERE id = 1`).
		Scan(&p.SizeTiersGB, &p.PeriodDays, &p.MaxProvidersPerVault)
	return p, err
}

// auditP records a write with the provider it concerns. Never put secrets, codes, tokens or URLs
// with credentials in details.
func (s *Server) auditP(ctx context.Context, tx pgx.Tx, r *http.Request, providerID, action, targetType, targetID string, details map[string]any) error {
	u := currentUser(r)
	if details == nil {
		details = map[string]any{}
	}
	if tid := currentMCPTokenID(r); tid != "" { // the action came through the operator MCP endpoint
		details["via"] = "mcp"
		details["mcp_token_id"] = tid
	}
	b, _ := json.Marshal(details)
	var pid any
	if providerID != "" {
		pid = providerID
	}
	_, err := tx.Exec(ctx, `INSERT INTO audit_log (id, actor_id, actor_email, provider_id, action, target_type, target_id, details, ip) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		uuid.New(), u.ID, u.Email, pid, action, targetType, targetID, b, s.clientIP(r))
	return err
}

func (s *Server) audit(ctx context.Context, tx pgx.Tx, r *http.Request, action, targetType, targetID string, details map[string]any) error {
	return s.auditP(ctx, tx, r, "", action, targetType, targetID, details)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
