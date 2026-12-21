package app

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/secrets"
	"github.com/ZeroBunker/backend/internal/state"
)

// BitcoinQuote is the customer-facing view of the current Bitcoin quote of a payment.
type BitcoinQuote struct {
	Address               string    `json:"address"`
	AmountSats            int64     `json:"amount_sats"`
	Rate                  int64     `json:"rate"` // euro cents per 1 BTC used for the quote
	ExpiresAt             time.Time `json:"expires_at"`
	Txid                  *string   `json:"txid"`
	Confirmations         int       `json:"confirmations"`
	ReceivedSats          int64     `json:"received_sats"`
	RequiredConfirmations int       `json:"required_confirmations"`
	Network               string    `json:"network"`
	URI                   string    `json:"uri"` // BIP21 bitcoin:<address>?amount=<btc>
	Status                string    `json:"status"`

	id string
}

type Payment struct {
	ID               string        `json:"id"`
	ProviderID       string        `json:"provider_id"`
	Purpose          string        `json:"purpose"`
	VaultID          *string       `json:"vault_id"`
	VaultCopyID      *string       `json:"vault_copy_id"`
	RestoreID        *string       `json:"restore_id"`
	ExtensionID      *string       `json:"extension_id"`
	AmountCents      int64         `json:"amount_cents"`
	Currency         string        `json:"currency"`
	Method           *string       `json:"method"`
	Status           string        `json:"status"`
	CheckoutURL      *string       `json:"checkout_url"`
	Bitcoin          *BitcoinQuote `json:"bitcoin"`
	MethodsAvailable []string      `json:"methods_available"`
	ReviewReason     *string       `json:"review_reason"` // needs_review: underpaid | late | superseded_quote
	ExpiresAt        time.Time     `json:"expires_at"`
	CreatedAt        time.Time     `json:"created_at"`
	PaidAt           *time.Time    `json:"paid_at"`

	userID      string
	userEmail   string
	cardGateway *string
	cardRef     *string
	extendDays  *int
	reviewedAt  *time.Time
	reviewNote  *string
	provStatus  string
}

// ProviderPayment is the provider's view: no customer identity.
type ProviderPayment struct {
	*Payment
	ReviewedAt *time.Time `json:"reviewed_at"`
	ReviewNote *string    `json:"review_note"`
}

// AdminPayment is the platform admin's read-only view.
type AdminPayment struct {
	*Payment
	UserID      string     `json:"user_id"`
	UserEmail   string     `json:"user_email"`
	CardGateway *string    `json:"card_gateway"`
	CardRef     *string    `json:"card_ref"`
	ReviewedAt  *time.Time `json:"reviewed_at"`
}

const paymentSelect = `SELECT p.id::text, p.provider_id::text, p.purpose, p.vault_id::text, p.vault_copy_id::text, p.restore_id::text,
  p.extension_id::text, p.amount_cents, p.currency, p.method, p.status, p.checkout_url, p.expires_at, p.created_at, p.paid_at,
  p.user_id::text, u.email, p.card_gateway, p.card_ref, p.extend_days, p.review_reason, p.reviewed_at, p.review_note,
  pr.status, pr.stripe_check_ok IS TRUE AND pr.stripe_key_enc IS NOT NULL, pr.btc_value_enc IS NOT NULL
FROM payments p JOIN users u ON u.id = p.user_id JOIN providers pr ON pr.id = p.provider_id `

func (s *Server) scanPayment(row pgx.Row) (*Payment, error) {
	var p Payment
	var card, btc bool
	err := row.Scan(&p.ID, &p.ProviderID, &p.Purpose, &p.VaultID, &p.VaultCopyID, &p.RestoreID, &p.ExtensionID, &p.AmountCents,
		&p.Currency, &p.Method, &p.Status, &p.CheckoutURL, &p.ExpiresAt, &p.CreatedAt, &p.PaidAt, &p.userID, &p.userEmail,
		&p.cardGateway, &p.cardRef, &p.extendDays, &p.ReviewReason, &p.reviewedAt, &p.reviewNote, &p.provStatus, &card, &btc)
	if err != nil {
		return nil, err
	}
	p.MethodsAvailable = s.methodsFor(p.provStatus, card, btc)
	return &p, nil
}

func (s *Server) scanPayments(ctx context.Context, q querier, rows pgx.Rows) ([]*Payment, error) {
	var out []*Payment
	for rows.Next() {
		p, err := s.scanPayment(rows)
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
	for _, p := range out {
		if err := s.fillQuote(ctx, q, p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Server) getPaymentRow(ctx context.Context, q querier, where string, args ...any) (*Payment, error) {
	p, err := s.scanPayment(q.QueryRow(ctx, paymentSelect+`WHERE `+where, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("payment")
	}
	if err != nil {
		return nil, err
	}
	return p, s.fillQuote(ctx, q, p)
}

// fillQuote attaches the latest Bitcoin quote of a bitcoin payment.
func (s *Server) fillQuote(ctx context.Context, q querier, p *Payment) error {
	if p.Method == nil || *p.Method != "bitcoin" {
		return nil
	}
	var b BitcoinQuote
	err := q.QueryRow(ctx, `SELECT id::text, address, amount_sats, rate_cents_per_btc, expires_at, txid, confirmations, received_sats, network, status
		FROM bitcoin_quotes WHERE payment_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1`, p.ID).
		Scan(&b.id, &b.Address, &b.AmountSats, &b.Rate, &b.ExpiresAt, &b.Txid, &b.Confirmations, &b.ReceivedSats, &b.Network, &b.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	b.RequiredConfirmations = s.cfg.BTCConfirmations
	b.URI = fmt.Sprintf("bitcoin:%s?amount=%d.%08d", b.Address, b.AmountSats/pricing.SatsPerBTC, b.AmountSats%pricing.SatsPerBTC)
	p.Bitcoin = &b
	return nil
}

type paymentSpec struct {
	providerID  string
	purpose     string
	vaultID     *uuid.UUID
	copyID      *uuid.UUID
	restoreID   *uuid.UUID
	extensionID *uuid.UUID
	amount      int64
	currency    string
	extendDays  *int
}

// providerDescription is the line-item text sent to the payment gateway. It is generic by
// purpose plus our internal identifiers: customer-chosen data (the vault name) never leaves us.
func providerDescription(purpose string, paymentID uuid.UUID, vaultID *uuid.UUID) string {
	what := "payment"
	switch purpose {
	case "vault":
		what = "archive vault copy"
	case "staging_extend":
		what = "staging extension"
	case "restore":
		what = "restore"
	}
	d := "ZeroBunker — " + what + " (payment " + paymentID.String()
	if vaultID != nil {
		d += ", vault " + vaultID.String()
	}
	return d + ")"
}

// createPayment inserts a pending payment to one provider, without a method yet: the customer
// picks card or Bitcoin with POST /payments/{id}/method.
func (s *Server) createPayment(ctx context.Context, tx pgx.Tx, u *User, sp paymentSpec) (string, error) {
	if sp.amount < pricing.MinChargeCents {
		sp.amount = pricing.MinChargeCents
	}
	id := uuid.New()
	_, err := tx.Exec(ctx, `INSERT INTO payments (id, user_id, provider_id, vault_id, vault_copy_id, restore_id, extension_id, purpose,
		amount_cents, currency, status, expires_at, extend_days) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending',$11,$12)`,
		id, u.ID, sp.providerID, sp.vaultID, sp.copyID, sp.restoreID, sp.extensionID, sp.purpose, sp.amount, sp.currency,
		s.now().Add(s.cfg.PaymentTTL), sp.extendDays)
	return id.String(), err
}

func (s *Server) listPayments(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentUser(r).ID}
	rows, err := s.db.Query(r.Context(), paymentSelect+`WHERE p.user_id = $1 AND `+p.where("p.created_at", "p.id", true, &args)+
		p.orderLimit("p.created_at", "p.id", true), args...)
	if err != nil {
		return err
	}
	items, err := s.scanPayments(r.Context(), s.db, rows)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *Payment) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) ownPayment(ctx context.Context, q querier, r *http.Request) (*Payment, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("payment")
	}
	return s.getPaymentRow(ctx, q, `p.id = $1 AND p.user_id = $2`, id, currentUser(r).ID)
}

// GET /payments/{id}. While the customer's app polls, card payments are confirmed by retrieving
// the checkout session with the provider's key, and Bitcoin payments by looking at the chain
// (both throttled per payment to PAYMENT_POLL_INTERVAL).
func (s *Server) getPayment(w http.ResponseWriter, r *http.Request) error {
	p, err := s.ownPayment(r.Context(), s.db, r)
	if err != nil {
		return err
	}
	if s.refreshPayment(r.Context(), p) {
		if p, err = s.ownPayment(r.Context(), s.db, r); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// refreshPayment polls the gateway/chain for an open payment (throttled). Reports whether it ran.
func (s *Server) refreshPayment(ctx context.Context, p *Payment) bool {
	if p.Method == nil {
		return false
	}
	switch {
	case *p.Method == "card" && p.Status == state.PaymentPending:
	case *p.Method == "bitcoin" && (p.Status == state.PaymentPending || p.Status == state.PaymentConfirming || p.Status == state.PaymentExpired):
	default:
		return false
	}
	tag, err := s.db.Exec(ctx, `UPDATE payments SET last_polled_at = now() WHERE id = $1
		AND (last_polled_at IS NULL OR last_polled_at < now() - make_interval(secs => $2))`, p.ID, s.cfg.PaymentPollInterval.Seconds())
	if err != nil || tag.RowsAffected() == 0 {
		return false
	}
	if *p.Method == "card" {
		s.pollCard(ctx, p.ID)
	} else {
		if err := s.watchPayment(ctx, p.ID); err != nil {
			s.log.Warn("bitcoin watch failed", "payment_id", p.ID, "err", err)
		}
	}
	return true
}

// pollCard retrieves the payment's checkout session with the provider's key and confirms it
// through the same idempotent path as everything else. Errors are logged, never surfaced.
func (s *Server) pollCard(ctx context.Context, paymentID string) {
	var ref, gw *string
	var pid, status string
	if err := s.db.QueryRow(ctx, `SELECT card_ref, card_gateway, provider_id::text, status FROM payments WHERE id = $1`, paymentID).
		Scan(&ref, &gw, &pid, &status); err != nil || ref == nil || gw == nil || *gw != s.card.Name() {
		return
	}
	key, err := s.providerSecret(ctx, s.db, pid, "stripe_key_enc", aadStripe(pid))
	if err != nil {
		s.log.Warn("card poll: provider key unavailable", "payment_id", paymentID, "provider_id", pid)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := s.card.Retrieve(cctx, key, *ref)
	if err != nil {
		s.log.Warn("card poll failed", "payment_id", paymentID, "err", err)
		return
	}
	if st.Paid {
		if st.PaymentRef != "" && st.PaymentRef != paymentID {
			s.log.Error("checkout session does not belong to this payment; not applying", "payment_id", paymentID)
			return
		}
		if err := s.ConfirmPayment(ctx, paymentID, st.AmountTotal, st.Currency); err != nil {
			s.log.Error("confirm card payment", "payment_id", paymentID, "err", err)
		}
		return
	}
	if st.Expired && status == state.PaymentPending {
		_ = s.inTx(ctx, func(tx pgx.Tx) error {
			_, err := s.markUnpaidTx(ctx, tx, paymentID, state.PaymentExpired)
			return err
		})
	}
}

// POST /payments/{id}/method {method:"card"|"bitcoin"}: opens a card checkout with the provider's
// Stripe key, or creates a Bitcoin quote to the provider's wallet. Also how a failed or expired
// payment is retried, and how the customer switches method before paying.
func (s *Server) choosePaymentMethod(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Method string `json:"method"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Method != "card" && in.Method != "bitcoin" {
		return errValidation("method must be card or bitcoin")
	}
	cur, err := s.ownPayment(r.Context(), s.db, r)
	if err != nil {
		return err
	}
	// A card checkout may have been paid in the meantime: look before replacing it.
	if cur.Method != nil && *cur.Method == "card" && cur.Status == state.PaymentPending {
		s.pollCard(r.Context(), cur.ID)
	}
	var oldCard struct {
		ref *string
		pid string
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `SELECT 1 FROM payments WHERE id = $1 FOR UPDATE`, cur.ID); err != nil {
			return err
		}
		p, err := s.getPaymentRow(r.Context(), tx, `p.id = $1`, cur.ID)
		if err != nil {
			return err
		}
		switch p.Status {
		case state.PaymentPaid:
			return errConflict("invalid_state", "payment is already paid")
		case state.PaymentConfirming, state.PaymentNeedsReview:
			return errConflict("payment_in_progress", "a Bitcoin transaction was already seen for this payment")
		}
		if !state.ProviderTakesPayments(p.provStatus) {
			return errConflict("provider_suspended", "this provider cannot take payments at the moment")
		}
		if !contains(p.MethodsAvailable, in.Method) {
			return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "this provider does not accept "+in.Method)
		}
		if err := s.paymentTargetOpen(r.Context(), tx, p); err != nil {
			return err
		}
		// Retire what was open before: card checkout (closed after commit), Bitcoin quotes
		// (superseded, still watched for late payments).
		if p.Method != nil && *p.Method == "card" && p.cardRef != nil {
			oldCard.ref, oldCard.pid = p.cardRef, p.ProviderID
		}
		if _, err := tx.Exec(r.Context(), `UPDATE bitcoin_quotes SET status = 'superseded' WHERE payment_id = $1 AND status = 'open'`, p.ID); err != nil {
			return err
		}
		if in.Method == "card" {
			return s.openCardCheckout(r.Context(), tx, p)
		}
		return s.openBitcoinQuote(r.Context(), tx, p)
	})
	if err != nil {
		return err
	}
	if oldCard.ref != nil {
		s.expireCheckout(r.Context(), oldCard.pid, *oldCard.ref)
	}
	p, err := s.ownPayment(r.Context(), s.db, r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// paymentTargetOpen: the thing the payment pays for can still be paid for.
func (s *Server) paymentTargetOpen(ctx context.Context, tx pgx.Tx, p *Payment) error {
	var ok bool
	var err error
	switch p.Purpose {
	case "vault":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vault_copies c JOIN vaults v ON v.id = c.vault_id
			WHERE c.id = $1 AND c.payment_id = $2 AND c.status = 'pending_payment' AND v.status = 'pending_payment')`, p.VaultCopyID, p.ID).Scan(&ok)
	case "staging_extend":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM extensions WHERE id = $1 AND status = 'pending')`, p.ExtensionID).Scan(&ok)
	case "restore":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM restores WHERE id = $1 AND status = 'pending_payment')`, p.RestoreID).Scan(&ok)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errConflict("invalid_state", "what this payment was for can no longer be paid (it was cancelled or expired)")
	}
	return nil
}

func (s *Server) openCardCheckout(ctx context.Context, tx pgx.Tx, p *Payment) error {
	key, err := s.providerSecret(ctx, tx, p.ProviderID, "stripe_key_enc", aadStripe(p.ProviderID))
	if err != nil {
		return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "this provider does not accept card payments")
	}
	pid := uuid.MustParse(p.ID)
	var vid *uuid.UUID
	vref, cref := "", ""
	if p.VaultID != nil {
		v := uuid.MustParse(*p.VaultID)
		vid, vref = &v, v.String()
	}
	if p.VaultCopyID != nil {
		cref = *p.VaultCopyID
	}
	exp := s.now().Add(s.cfg.PaymentTTL)
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ref, url, err := s.card.CreateCheckout(cctx, key, payments.Checkout{PaymentID: p.ID, Purpose: p.Purpose, VaultID: vref, CopyID: cref,
		AmountCents: p.AmountCents, Currency: p.Currency, Description: providerDescription(p.Purpose, pid, vid), ExpiresAt: exp})
	if err != nil {
		s.log.Error("create checkout failed", "gateway", s.card.Name(), "provider_id", p.ProviderID, "err", err)
		return apiErr(http.StatusBadGateway, "payment_provider_error", "could not create the card checkout, try again")
	}
	_, err = tx.Exec(ctx, `UPDATE payments SET method = 'card', status = 'pending', card_gateway = $2, card_ref = $3, checkout_url = $4,
		expires_at = $5, last_polled_at = NULL, updated_at = now() WHERE id = $1`, p.ID, s.card.Name(), ref, url, exp)
	return err
}

// expireCheckout closes a card checkout at the gateway (best effort, after commit).
func (s *Server) expireCheckout(ctx context.Context, providerID, ref string) {
	if s.card.Name() == "mock" {
		return
	}
	key, err := s.providerSecret(ctx, s.db, providerID, "stripe_key_enc", aadStripe(providerID))
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.card.Expire(cctx, key, ref); err != nil {
		s.log.Warn("expire checkout at gateway failed (it may already be complete)", "provider_id", providerID, "err", err)
	}
}

// ---- confirmation ------------------------------------------------------------------------

// afterCommit collects side effects (emails, storage deletes) that must run only after commit.
type afterCommit []func()

func (a afterCommit) run() {
	for _, f := range a {
		f()
	}
}

// markPaidTx marks a payment paid and applies its effects, inside tx. It is idempotent: a payment
// already paid is a no-op, so repeated polls, a late Bitcoin transaction after a provider accept,
// or double clicks cannot credit twice. expectAmount/currency (if non-zero) must match.
func (s *Server) markPaidTx(ctx context.Context, tx pgx.Tx, paymentID string, expectAmount int64, expectCurrency string) (afterCommit, error) {
	var status, purpose, currency string
	var amount int64
	var vaultID, copyID, restoreID, extensionID *string
	err := tx.QueryRow(ctx, `SELECT status, purpose, amount_cents, currency, vault_id::text, vault_copy_id::text, restore_id::text, extension_id::text
		FROM payments WHERE id = $1 FOR UPDATE`, paymentID).Scan(&status, &purpose, &amount, &currency, &vaultID, &copyID, &restoreID, &extensionID)
	if errors.Is(err, pgx.ErrNoRows) {
		s.log.Warn("payment confirmation for unknown payment", "payment_id", paymentID)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if status == state.PaymentPaid || !state.CanMarkPaid(status) {
		return nil, nil
	}
	if expectAmount != 0 && (expectAmount != amount || (expectCurrency != "" && !equalFoldASCII(expectCurrency, currency))) {
		s.log.Error("payment amount mismatch; not applying", "payment_id", paymentID, "expected", amount, "got", expectAmount)
		return nil, nil
	}
	now := s.now()
	if _, err := tx.Exec(ctx, `UPDATE payments SET status = 'paid', paid_at = $2, updated_at = now() WHERE id = $1`, paymentID, now); err != nil {
		return nil, err
	}
	var after afterCommit
	applied := false
	switch purpose {
	case "vault":
		var cst, vst string
		err := tx.QueryRow(ctx, `SELECT c.status, v.status FROM vault_copies c JOIN vaults v ON v.id = c.vault_id
			WHERE c.id = $1 AND c.payment_id = $2 FOR UPDATE OF c, v`, copyID, paymentID).Scan(&cst, &vst)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil && cst == state.CopyPendingPayment && vst == state.VaultPendingPayment {
			applied = true
			if err := s.openVaultIfPaid(ctx, tx, *vaultID); err != nil {
				return nil, err
			}
		}
	case "staging_extend":
		ok, err := s.applyExtensionIfPaid(ctx, tx, extensionID)
		if err != nil {
			return nil, err
		}
		applied = ok
	case "restore":
		var speed string
		err := tx.QueryRow(ctx, `SELECT speed FROM restores WHERE id = $1 AND status = 'pending_payment' FOR UPDATE`, restoreID).Scan(&speed)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}
		hours, _ := pricing.RestoreDueHours(speed)
		if _, err := tx.Exec(ctx, `UPDATE restores SET status = 'queued', paid_at = $2, due_at = $3, updated_at = now() WHERE id = $1`,
			restoreID, now, now.Add(time.Duration(hours)*time.Hour)); err != nil {
			return nil, err
		}
		applied = true
	}
	if !applied {
		// Money reached the provider but the target moved on (vault deleted, copy dropped, restore
		// expired). Refunds are the provider's matter; it sees the payment in its list.
		s.log.Error("payment confirmed but its effect could not be applied; provider should refund", "payment_id", paymentID, "purpose", purpose)
	}
	// Notify the platform admins and the provider (outbox row in this transaction, sent after commit).
	if s.enqueuePaymentNotifications(ctx, tx, paymentID, applied) {
		after = append(after, func() { s.kickPaymentNotifications(paymentID) })
	}
	return after, nil
}

// openVaultIfPaid opens a pending vault when every copy that is not cancelled is paid.
func (s *Server) openVaultIfPaid(ctx context.Context, tx pgx.Tx, vaultID string) error {
	var unpaid, copies int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE p.status IS DISTINCT FROM 'paid'), count(*)
		FROM vault_copies c LEFT JOIN payments p ON p.id = c.payment_id WHERE c.vault_id = $1 AND c.status <> 'cancelled'`, vaultID).
		Scan(&unpaid, &copies); err != nil {
		return err
	}
	if unpaid > 0 || copies == 0 {
		return nil
	}
	now := s.now()
	tag, err := tx.Exec(ctx, `UPDATE vaults SET status = 'open', staging_expires_at = $2::timestamptz + make_interval(days => period_days), updated_at = now()
		WHERE id = $1 AND status = 'pending_payment'`, vaultID, now)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE vault_copies SET status = 'open', opened_at = $2, updated_at = now() WHERE vault_id = $1 AND status = 'pending_payment'`, vaultID, now)
	return err
}

// applyExtensionIfPaid applies a staging extension once every one of its payments is paid.
func (s *Server) applyExtensionIfPaid(ctx context.Context, tx pgx.Tx, extensionID *string) (bool, error) {
	if extensionID == nil {
		return false, nil
	}
	var vaultID string
	var days int
	err := tx.QueryRow(ctx, `SELECT vault_id::text, days FROM extensions WHERE id = $1 AND status = 'pending' FOR UPDATE`, *extensionID).Scan(&vaultID, &days)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var unpaid int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM payments WHERE extension_id = $1 AND status <> 'paid'`, *extensionID).Scan(&unpaid); err != nil {
		return false, err
	}
	if unpaid > 0 {
		return true, nil // this payment counted; the extension applies with the last one
	}
	now := s.now()
	var status string
	var exp, expiredAt, purgedAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT status, staging_expires_at, expired_at, purged_at FROM vaults WHERE id = $1 FOR UPDATE`, vaultID).
		Scan(&status, &exp, &expiredAt, &purgedAt); err != nil {
		return false, err
	}
	if !(status == state.VaultOpen || state.InGrace(status, expiredAt, purgedAt, now)) {
		_, err := tx.Exec(ctx, `UPDATE extensions SET status = 'cancelled' WHERE id = $1`, *extensionID)
		return false, err
	}
	newExp := state.NewStagingExpiry(exp, now, days)
	if _, err := tx.Exec(ctx, `UPDATE vaults SET status = 'open', staging_expires_at = $2, expired_at = NULL,
		warned_48h_at = NULL, warned_24h_at = NULL, updated_at = now() WHERE id = $1`, vaultID, newExp); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE extensions SET status = 'applied', applied_at = now() WHERE id = $1`, *extensionID)
	return true, err
}

// markUnpaidTx expires or fails an unpaid payment and reverts what it was holding. from lists the
// statuses it may leave (pending by default; needs_review for a provider reject).
func (s *Server) markUnpaidTx(ctx context.Context, tx pgx.Tx, paymentID, newStatus string, from ...string) (bool, error) {
	if len(from) == 0 {
		from = []string{state.PaymentPending}
	}
	var purpose string
	var restoreID *string
	err := tx.QueryRow(ctx, `UPDATE payments SET status = $2, updated_at = now() WHERE id = $1 AND status = ANY($3)
		RETURNING purpose, restore_id::text`, paymentID, newStatus, from).Scan(&purpose, &restoreID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE bitcoin_quotes SET status = 'expired' WHERE payment_id = $1 AND status = 'open'`, paymentID); err != nil {
		return false, err
	}
	// Vault copy and extension payments can be retried (POST /payments/{id}/method); an abandoned
	// pending vault is deleted by the background job. An unpaid restore expires.
	if purpose == "restore" {
		_, err = tx.Exec(ctx, `UPDATE restores SET status = 'expired', updated_at = now() WHERE id = $1 AND status = 'pending_payment'`, restoreID)
	}
	return true, err
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 32
		}
		if 'A' <= y && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}

// ConfirmPayment marks a payment paid in its own transaction.
func (s *Server) ConfirmPayment(ctx context.Context, paymentID string, expectAmount int64, expectCurrency string) error {
	var after afterCommit
	err := s.inTx(ctx, func(tx pgx.Tx) (err error) {
		after, err = s.markPaidTx(ctx, tx, paymentID, expectAmount, expectCurrency)
		return err
	})
	if err == nil {
		after.run()
	}
	return err
}

// ---- mock card checkout pages (dev only) -----------------------------------------------------

var mockPayTmpl = template.Must(template.New("pay").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>ZeroBunker — mock card payment</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#222}
.card{border:1px solid #ccc;border-radius:12px;padding:1.5rem}button{font-size:1rem;padding:.6rem 1.2rem;margin-right:.5rem;border-radius:8px;border:1px solid #888;cursor:pointer}
.pay{background:#1b5e20;color:#fff;border-color:#1b5e20}.muted{color:#666;font-size:.9rem}</style></head>
<body><div class="card"><h1>Mock card payment</h1>
<p class="muted">Development only — no money moves. In production this is the provider's own Stripe Checkout.</p>
<p><b>Provider:</b> {{.Provider}}<br><b>Purpose:</b> {{.Purpose}}<br><b>Amount:</b> {{.Amount}} {{.Currency}}<br><b>Status:</b> {{.Status}}</p>
{{if eq .Status "pending"}}
<form method="post"><button class="pay" name="action" value="pay">Pay</button><button name="action" value="fail">Fail</button></form>
{{else}}<p>This payment is <b>{{.Status}}</b>. You can return to the app.</p>{{end}}
</div></body></html>`))

func (s *Server) mockPayment(r *http.Request) (*Payment, string, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, "", err
	}
	p, err := s.getPaymentRow(r.Context(), s.db, `p.id = $1 AND p.card_gateway = 'mock' AND p.method = 'card'`, id)
	if err != nil {
		return nil, "", err
	}
	var name string
	_ = s.db.QueryRow(r.Context(), `SELECT public_name FROM providers WHERE id = $1`, p.ProviderID).Scan(&name)
	return p, name, nil
}

func (s *Server) renderMockPage(w http.ResponseWriter, p *Payment, provider string) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	return mockPayTmpl.Execute(w, map[string]any{
		"Purpose": p.Purpose, "Amount": fmt.Sprintf("%d.%02d", p.AmountCents/100, p.AmountCents%100),
		"Currency": p.Currency, "Status": p.Status, "Provider": provider,
	})
}

func (s *Server) mockPayPage(w http.ResponseWriter, r *http.Request) error {
	p, name, err := s.mockPayment(r)
	if err != nil {
		return err
	}
	return s.renderMockPage(w, p, name)
}

func (s *Server) mockPaySubmit(w http.ResponseWriter, r *http.Request) error {
	p, _, err := s.mockPayment(r)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	action := r.FormValue("action")
	if action == "" {
		action = r.URL.Query().Get("action")
	}
	switch action {
	case "pay", "":
		if err := s.ConfirmPayment(r.Context(), p.ID, p.AmountCents, p.Currency); err != nil {
			return err
		}
	case "fail":
		if err := s.inTx(r.Context(), func(tx pgx.Tx) error {
			_, err := s.markUnpaidTx(r.Context(), tx, p.ID, state.PaymentFailed)
			return err
		}); err != nil {
			return err
		}
	default:
		return errBadRequest("invalid_action", "action must be pay or fail")
	}
	p, name, err := s.mockPayment(r)
	if err != nil {
		return err
	}
	return s.renderMockPage(w, p, name)
}

// paymentReturnPage is where Stripe Checkout redirects; the app is polling meanwhile.
func (s *Server) paymentReturnPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	msg := "Plata a fost înregistrată. Te poți întoarce în aplicație. / Payment received. You can return to the app."
	if r.URL.Query().Get("result") == "cancel" {
		msg = "Plata a fost anulată. Te poți întoarce în aplicație. / Payment cancelled. You can return to the app."
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>ZeroBunker</title></head>
<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto">%s</body></html>`, template.HTMLEscapeString(msg))
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var _ = secrets.Secret("")
