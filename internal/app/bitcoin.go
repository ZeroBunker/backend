package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ZeroBunker/backend/internal/btc"
	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/state"
)

// openBitcoinQuote creates a quote for p: the address (next xpub index, or the provider's single
// address), the amount in satoshi rounded UP from the euro price at the current rate, and the
// expiry. Runs inside the caller's transaction (payment row locked).
func (s *Server) openBitcoinQuote(ctx context.Context, tx pgx.Tx, p *Payment) error {
	if s.rate == nil || s.chain == nil {
		return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "Bitcoin payments are not enabled on this server")
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	rate, err := s.rate.EURCentsPerBTC(rctx)
	cancel()
	if err != nil {
		s.log.Error("btc rate unavailable", "source", s.rate.Name(), "err", err)
		return apiErr(http.StatusBadGateway, "rate_unavailable", "the Bitcoin rate is unavailable, try again or pay by card")
	}
	sats, err := pricing.SatsForCents(p.AmountCents, rate)
	if err != nil {
		return err
	}
	if err := s.lockProvider(ctx, tx, p.ProviderID); err != nil {
		return err
	}
	var kind, network *string
	var next int
	if err := tx.QueryRow(ctx, `SELECT btc_kind, btc_network, btc_next_index FROM providers WHERE id = $1`, p.ProviderID).Scan(&kind, &network, &next); err != nil {
		return err
	}
	if kind == nil || network == nil || *network != s.cfg.BTCNetwork {
		return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "this provider does not accept Bitcoin")
	}
	value, err := s.providerSecret(ctx, tx, p.ProviderID, "btc_value_enc", aadBitcoin(p.ProviderID))
	if err != nil {
		return err
	}
	net := btc.Network(*network)
	var address string
	var index *int
	if *kind == "xpub" {
		k, err := btc.ParseExtendedKey(value.Reveal(), net)
		if err != nil {
			return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "the provider's Bitcoin key is not usable")
		}
		// Skip addresses another provider already quoted (e.g. configured as its single
		// address): a transaction on them could not be attributed to one provider.
		for skipped := 0; ; skipped++ {
			if address, err = k.ReceiveAddress(uint32(next)); err != nil {
				return err
			}
			other, err := addressQuotedByOtherProvider(ctx, tx, address, p.ProviderID)
			if err != nil {
				return err
			}
			if !other {
				break
			}
			s.log.Error("bitcoin: derived address already quoted by another provider; skipped", "provider_id", p.ProviderID, "index", next)
			if skipped >= 20 {
				return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "the provider's Bitcoin key is not usable")
			}
			next++
		}
		i := next
		index = &i
		if _, err := tx.Exec(ctx, `UPDATE providers SET btc_next_index = $2 WHERE id = $1`, p.ProviderID, next+1); err != nil {
			return err
		}
	} else {
		address = value.Reveal()
		// The address must not be in use by another provider (configuration refuses duplicates;
		// this also covers rows configured before that check, and xpub-derived addresses).
		other, err := addressQuotedByOtherProvider(ctx, tx, address, p.ProviderID)
		if err != nil {
			return err
		}
		if other {
			s.log.Error("bitcoin: single address already quoted by another provider; refusing quote", "provider_id", p.ProviderID)
			return apiErr(http.StatusUnprocessableEntity, "method_unavailable", "this provider's Bitcoin address cannot be used; pay by card")
		}
		// Single-address mode: one open Bitcoin payment per provider at a time, otherwise two
		// customers' transactions could not be told apart.
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bitcoin_quotes WHERE provider_id = $1 AND address = $2 AND payment_id <> $3
			AND (status = 'seen' OR (status = 'open' AND expires_at > now())))`, p.ProviderID, address, p.ID).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return errConflict("bitcoin_address_busy", "this provider takes one Bitcoin payment at a time; try again later or pay by card")
		}
	}
	// Baseline: whatever is already on the address now was not sent for this quote and is never
	// credited to it. Without a baseline the quote is not opened.
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	existing, err := s.chain.AddressTxs(cctx, address)
	cancel()
	if err != nil {
		s.log.Error("btc chain unavailable for quote baseline", "source", s.chain.Name(), "err", err)
		return apiErr(http.StatusBadGateway, "chain_unavailable", "the Bitcoin network is unavailable, try again or pay by card")
	}
	baseline := make([]string, 0, len(existing))
	for _, t := range existing {
		baseline = append(baseline, t.Txid)
	}
	exp := s.now().Add(s.cfg.BTCQuoteTTL)
	if _, err := tx.Exec(ctx, `INSERT INTO bitcoin_quotes (id, payment_id, provider_id, address, derivation_index, network, amount_sats,
		rate_cents_per_btc, expires_at, status, baseline_txids) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'open',$10)`,
		uuid.New(), p.ID, p.ProviderID, address, index, *network, sats, rate, exp, baseline); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE payments SET method = 'bitcoin', status = 'pending', checkout_url = NULL, expires_at = $2,
		last_polled_at = NULL, updated_at = now() WHERE id = $1`, p.ID, exp)
	return err
}

type watchedQuote struct {
	id, paymentID, providerID, address, status string
	amount                                     int64
	expiresAt                                  time.Time
}

// watchPayment looks at the chain for every watched quote of one payment.
func (s *Server) watchPayment(ctx context.Context, paymentID string) error {
	return s.watchQuotes(ctx, `q.payment_id = $1`, paymentID)
}

// watchQuotes checks the addresses of the selected quotes (open, seen, and expired or superseded
// ones within BTC_LATE_WATCH, so late payments are noticed and go to needs_review).
func (s *Server) watchQuotes(ctx context.Context, where string, args ...any) error {
	if s.chain == nil {
		return nil
	}
	args = append(args, s.now().Add(-s.cfg.BTCLateWatch))
	rows, err := s.db.Query(ctx, `SELECT DISTINCT q.address, q.provider_id::text FROM bitcoin_quotes q
		WHERE `+where+` AND q.status IN ('open','seen','expired','superseded') AND q.expires_at > $`+strconv.Itoa(len(args))+` LIMIT 500`, args...)
	if err != nil {
		return err
	}
	type addr struct{ address, provider string }
	addrs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (addr, error) {
		var a addr
		err := r.Scan(&a.address, &a.provider)
		return a, err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range addrs {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		txs, err := s.chain.AddressTxs(cctx, a.address)
		cancel()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.applyChainTxs(ctx, a.provider, a.address, txs); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// applyChainTxs records the transactions seen on an address and re-evaluates the affected quotes.
func (s *Server) applyChainTxs(ctx context.Context, providerID, address string, txs []payments.Tx) error {
	if len(txs) == 0 {
		return s.expireIdleQuotes(ctx, providerID, address)
	}
	var after afterCommit
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		affected := map[string]bool{}
		for _, t := range txs {
			var quoteID string
			// Only this provider's quotes: a transaction recorded for another provider's quote is
			// never touched (or taken over) by this provider's watcher.
			err := tx.QueryRow(ctx, `UPDATE bitcoin_txs t SET confirmations = $3 FROM bitcoin_quotes q
				WHERE t.address = $1 AND t.txid = $2 AND q.id = t.quote_id AND q.provider_id = $4 RETURNING t.quote_id::text`,
				address, t.Txid, t.Confirmations, providerID).Scan(&quoteID)
			if errors.Is(err, pgx.ErrNoRows) {
				// An address another provider was also quoted on (configured before addresses were
				// unique) cannot tell whose customer paid: nothing is credited automatically.
				other, err := addressQuotedByOtherProvider(ctx, tx, address, providerID)
				if err != nil {
					return err
				}
				if other {
					s.log.Error("bitcoin: address quoted by more than one provider; transaction not credited", "provider_id", providerID, "txid", t.Txid)
					continue
				}
				// A new transaction belongs to the most recent quote on this address that was opened
				// before it appeared: a txid in a quote's baseline was already on the address then.
				if err := tx.QueryRow(ctx, `SELECT id::text FROM bitcoin_quotes WHERE address = $1 AND provider_id = $2
					AND NOT ($3 = ANY(COALESCE(baseline_txids, '{}'))) ORDER BY created_at DESC, id DESC LIMIT 1`,
					address, providerID, t.Txid).Scan(&quoteID); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						continue
					}
					return err
				}
				tag, err := tx.Exec(ctx, `INSERT INTO bitcoin_txs (address, txid, quote_id, value_sats, confirmations, first_seen_at)
					VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (address, txid) DO NOTHING`, address, t.Txid, quoteID, t.ValueSats, t.Confirmations, s.now())
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					s.log.Error("bitcoin: transaction already attributed to another provider's quote; not credited", "provider_id", providerID, "txid", t.Txid)
					continue
				}
			} else if err != nil {
				return err
			}
			affected[quoteID] = true
		}
		for qid := range affected {
			a, err := s.evaluateQuote(ctx, tx, qid)
			if err != nil {
				return err
			}
			after = append(after, a...)
		}
		return nil
	})
	if err == nil {
		after.run()
	}
	return err
}

// addressQuotedByOtherProvider reports whether another provider has ever been quoted address
// (compared in canonical form; legacy rows may hold an all-uppercase bech32 address).
func addressQuotedByOtherProvider(ctx context.Context, q querier, address, providerID string) (bool, error) {
	c := btc.CanonicalAddress(address)
	forms := []string{c}
	if strings.HasPrefix(c, "bc1") || strings.HasPrefix(c, "tb1") {
		forms = append(forms, strings.ToUpper(c))
	}
	var other bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bitcoin_quotes WHERE address = ANY($1) AND provider_id <> $2)`, forms, providerID).Scan(&other)
	return other, err
}

// expireIdleQuotes marks open quotes past their expiry with nothing received as expired.
func (s *Server) expireIdleQuotes(ctx context.Context, providerID, address string) error {
	_, err := s.db.Exec(ctx, `UPDATE bitcoin_quotes SET status = 'expired' WHERE provider_id = $1 AND address = $2 AND status = 'open'
		AND expires_at < $3 AND received_sats = 0`, providerID, address, s.now())
	return err
}

// evaluateQuote applies what was received on a quote to its payment. Never auto-confirms a short,
// late or superseded payment: those go to needs_review for the provider.
func (s *Server) evaluateQuote(ctx context.Context, tx pgx.Tx, quoteID string) (afterCommit, error) {
	var q watchedQuote
	var paymentStatus string
	if err := tx.QueryRow(ctx, `SELECT q.id::text, q.payment_id::text, q.provider_id::text, q.address, q.status, q.amount_sats, q.expires_at, p.status
		FROM bitcoin_quotes q JOIN payments p ON p.id = q.payment_id WHERE q.id = $1 FOR UPDATE OF q, p`, quoteID).
		Scan(&q.id, &q.paymentID, &q.providerID, &q.address, &q.status, &q.amount, &q.expiresAt, &paymentStatus); err != nil {
		return nil, err
	}
	var received int64
	var minConf int
	var firstSeen *time.Time
	var txid *string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(value_sats),0)::bigint, COALESCE(min(confirmations),0), min(first_seen_at),
		(SELECT txid FROM bitcoin_txs WHERE quote_id = $1 ORDER BY first_seen_at, txid LIMIT 1)
		FROM bitcoin_txs WHERE quote_id = $1`, quoteID).Scan(&received, &minConf, &firstSeen, &txid); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE bitcoin_quotes SET received_sats = $2, confirmations = $3, first_seen_at = $4, txid = $5 WHERE id = $1`,
		quoteID, received, minConf, firstSeen, txid); err != nil {
		return nil, err
	}
	if received == 0 {
		return nil, nil
	}
	setQuote := func(st string) error {
		_, err := tx.Exec(ctx, `UPDATE bitcoin_quotes SET status = $2 WHERE id = $1`, quoteID, st)
		return err
	}
	switch paymentStatus {
	case state.PaymentPaid:
		if q.status != "confirmed" && q.status != "reviewed" {
			// Funds on a quote of a payment that is already paid (e.g. paid by card, or a second
			// transfer): the provider has to refund it. Recorded once.
			s.log.Error("bitcoin received for a payment that is already paid; provider should refund", "payment_id", q.paymentID, "quote_id", q.id)
			if _, err := tx.Exec(ctx, `INSERT INTO audit_log (id, provider_id, action, target_type, target_id, details)
				VALUES ($1,$2,'payment.bitcoin_duplicate','payment',$3,$4)`, uuid.New(), q.providerID, q.paymentID,
				map[string]any{"quote_id": q.id, "received_sats": received}); err != nil {
				return nil, err
			}
			return nil, setQuote("reviewed")
		}
		return nil, nil
	case state.PaymentNeedsReview, state.PaymentFailed:
		return nil, nil // the provider decides; nothing automatic
	}
	reason := ""
	switch {
	case q.status == "superseded":
		reason = "superseded_quote"
	case firstSeen != nil && firstSeen.After(q.expiresAt):
		reason = "late"
	case received < q.amount:
		reason = "underpaid"
	}
	if reason != "" {
		if !state.CanPayment(paymentStatus, state.PaymentNeedsReview) {
			return nil, nil
		}
		if _, err := tx.Exec(ctx, `UPDATE payments SET status = 'needs_review', review_reason = $2, updated_at = now() WHERE id = $1`, q.paymentID, reason); err != nil {
			return nil, err
		}
		s.log.Info("bitcoin payment needs review", "payment_id", q.paymentID, "reason", reason)
		return nil, setQuote("seen")
	}
	if minConf >= s.cfg.BTCConfirmations {
		if err := setQuote("confirmed"); err != nil {
			return nil, err
		}
		return s.markPaidTx(ctx, tx, q.paymentID, 0, "")
	}
	if paymentStatus == state.PaymentPending {
		if _, err := tx.Exec(ctx, `UPDATE payments SET status = 'confirming', updated_at = now() WHERE id = $1`, q.paymentID); err != nil {
			return nil, err
		}
	}
	return nil, setQuote("seen")
}

// ---- mock chain (dev only) -------------------------------------------------------------------

// mockChain reads transactions from the mock_chain_txs table, filled from the dev page.
type mockChain struct{ db *pgxpool.Pool }

// NewMockChain is the ESPLORA_URL=mock chain.
func NewMockChain() payments.Chain { return &mockChain{} }

func (*mockChain) Name() string { return "mock" }

func (m *mockChain) AddressTxs(ctx context.Context, address string) ([]payments.Tx, error) {
	rows, err := m.db.Query(ctx, `SELECT txid, value_sats, confirmations FROM mock_chain_txs WHERE address = $1 ORDER BY created_at`, address)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (payments.Tx, error) {
		var t payments.Tx
		err := r.Scan(&t.Txid, &t.ValueSats, &t.Confirmations)
		return t, err
	})
}

var mockBTCTmpl = template.Must(template.New("btc").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>ZeroBunker — mock Bitcoin chain</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#222}
.card{border:1px solid #ccc;border-radius:12px;padding:1.5rem}button{font-size:1rem;padding:.5rem 1rem;margin:.2rem;border-radius:8px;border:1px solid #888;cursor:pointer}
code{word-break:break-all}.muted{color:#666;font-size:.9rem}input{width:10rem}</style></head>
<body><div class="card"><h1>Mock Bitcoin chain</h1>
<p class="muted">Development only — no coins move. Simulates the Esplora watcher's view of the quote address.</p>
<p><b>Payment:</b> {{.Status}}<br><b>Address:</b> <code>{{.Address}}</code><br><b>Quote:</b> {{.Sats}} sat (expires {{.Expires}})<br>
<b>Received:</b> {{.Received}} sat, {{.Conf}} confirmation(s), {{.Need}} needed</p>
<form method="post">
<button name="action" value="seen">Seen in mempool (full amount)</button>
<button name="action" value="underpaid">Seen, underpaid (half)</button><br>
<button name="action" value="confirm_one">+1 confirmation</button>
<button name="action" value="confirm">Confirm ({{.Need}})</button><br>
<label>Custom amount (sat): <input name="sats" inputmode="numeric"></label> <button name="action" value="custom">Seen (custom)</button>
</form></div></body></html>`))

func (s *Server) mockQuote(r *http.Request) (*Payment, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, err
	}
	p, err := s.getPaymentRow(r.Context(), s.db, `p.id = $1 AND p.method = 'bitcoin'`, id)
	if err != nil {
		return nil, err
	}
	if p.Bitcoin == nil {
		return nil, errNotFound("quote")
	}
	return p, nil
}

func (s *Server) mockBTCPage(w http.ResponseWriter, r *http.Request) error {
	p, err := s.mockQuote(r)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	b := p.Bitcoin
	return mockBTCTmpl.Execute(w, map[string]any{"Status": p.Status, "Address": b.Address, "Sats": b.AmountSats,
		"Expires": b.ExpiresAt.Format(time.RFC3339), "Received": b.ReceivedSats, "Conf": b.Confirmations, "Need": s.cfg.BTCConfirmations})
}

// mockBTCSubmit: action=seen|underpaid|custom(sats)|confirm_one|confirm; then the watcher runs at once.
// confirm gives every transaction on the address the required confirmations.
func (s *Server) mockBTCSubmit(w http.ResponseWriter, r *http.Request) error {
	p, err := s.mockQuote(r)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	b := p.Bitcoin
	newTx := func(sats int64) error {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		_, err := s.db.Exec(r.Context(), `INSERT INTO mock_chain_txs (address, txid, value_sats) VALUES ($1,$2,$3)`, b.Address, hex.EncodeToString(raw), sats)
		return err
	}
	switch r.FormValue("action") {
	case "seen":
		err = newTx(b.AmountSats)
	case "underpaid":
		err = newTx(b.AmountSats / 2)
	case "custom":
		n, perr := strconv.ParseInt(r.FormValue("sats"), 10, 64)
		if perr != nil || n <= 0 {
			return errValidation("sats must be a positive integer")
		}
		err = newTx(n)
	case "confirm_one":
		_, err = s.db.Exec(r.Context(), `UPDATE mock_chain_txs SET confirmations = confirmations + 1 WHERE address = $1`, b.Address)
	case "confirm":
		_, err = s.db.Exec(r.Context(), `UPDATE mock_chain_txs SET confirmations = GREATEST(confirmations, $2) WHERE address = $1`, b.Address, s.cfg.BTCConfirmations)
	default:
		return errBadRequest("invalid_action", "action must be seen, underpaid, custom, confirm_one or confirm")
	}
	if err != nil {
		return err
	}
	if err := s.watchPayment(r.Context(), p.ID); err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	return s.mockBTCPage(w, r)
}
