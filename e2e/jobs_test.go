//go:build integration

package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/app"
	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/secrets"
)

// fakeStripe stands in for Stripe: it records the key and checkout, and returns whatever session
// state the test sets. Confirmation is by retrieval (no provider webhooks).
type fakeStripe struct {
	mu       sync.Mutex
	keys     map[string]string // ref -> key used
	checkout map[string]payments.Checkout
	state    map[string]payments.SessionState
	expired  map[string]bool
}

func (*fakeStripe) Name() string                                   { return "stripe" }
func (*fakeStripe) CheckKey(context.Context, secrets.Secret) error { return nil }
func (f *fakeStripe) CreateCheckout(_ context.Context, k secrets.Secret, c payments.Checkout) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ref := "cs_test_" + c.PaymentID
	f.keys[ref], f.checkout[ref] = k.Reveal(), c
	return ref, "https://checkout.stripe.test/" + ref, nil
}
func (f *fakeStripe) Retrieve(_ context.Context, k secrets.Secret, ref string) (payments.SessionState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys[ref] != k.Reveal() {
		return payments.SessionState{}, nil
	}
	return f.state[ref], nil
}
func (f *fakeStripe) Expire(_ context.Context, _ secrets.Secret, ref string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expired[ref] = true
	return nil
}
func (f *fakeStripe) set(ref string, s payments.SessionState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state[ref] = s
}

// TestCardPollingConfirmation: card payments use the provider's own key and are confirmed by
// retrieving the session when the app polls and from the background job; amount mismatches are
// never applied; nothing customer-chosen is sent to Stripe.
func TestCardPollingConfirmation(t *testing.T) {
	fs := &fakeStripe{keys: map[string]string{}, checkout: map[string]payments.Checkout{}, state: map[string]payments.SessionState{}, expired: map[string]bool{}}
	e := setup(t, func(d *app.Deps) { d.Card = fs })
	adm := e.admin()
	p1, p2 := twoProviders(e, adm)
	cust, _ := e.register("card", nil)
	tok := cust.AccessToken
	v, pays := e.createVault(tok, 1000, 30, p1.ID, p2.ID)
	var c1, c2 payment
	e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "card"}), "card 1").json(t, &c1)
	e.must(200, e.do("POST", "/v1/payments/"+pays[1].ID+"/method", tok, map[string]string{"method": "card"}), "card 2").json(t, &c2)
	ref1, ref2 := "cs_test_"+c1.ID, "cs_test_"+c2.ID
	if fs.keys[ref1] == fs.keys[ref2] || !strings.HasPrefix(fs.keys[ref1], "rk_test_e2e_") {
		t.Fatal("checkouts must be created with each provider's own key")
	}
	for _, ref := range []string{ref1, ref2} {
		c := fs.checkout[ref]
		if strings.Contains(c.Description, v.Name) || !strings.Contains(c.Description, c.PaymentID) || c.CopyID == "" {
			t.Fatalf("checkout description/metadata: %+v", c)
		}
	}
	// Not paid yet.
	if p := e.getPayment(tok, c1.ID); p.Status != "pending" {
		t.Fatalf("unpaid: %s", p.Status)
	}
	// Paid with the wrong amount: never applied.
	fs.set(ref1, payments.SessionState{Paid: true, AmountTotal: c1.AmountCents - 1, Currency: "eur", PaymentRef: c1.ID})
	if p := e.getPayment(tok, c1.ID); p.Status != "pending" {
		t.Fatalf("amount mismatch applied: %s", p.Status)
	}
	// Paid: confirmed on the customer's poll.
	fs.set(ref1, payments.SessionState{Paid: true, AmountTotal: c1.AmountCents, Currency: "eur", PaymentRef: c1.ID})
	if p := e.getPayment(tok, c1.ID); p.Status != "paid" {
		t.Fatalf("poll did not confirm: %s", p.Status)
	}
	// The second one by the background job.
	fs.set(ref2, payments.SessionState{Paid: true, AmountTotal: c2.AmountCents, Currency: "eur", PaymentRef: c2.ID})
	for i := 0; i < 10 && e.getVault(tok, v.ID).Status != "open"; i++ {
		_, _ = e.pool.Exec(context.Background(), `UPDATE payments SET last_polled_at = NULL WHERE id = $1`, c2.ID)
		runJobs(t, e)
		time.Sleep(100 * time.Millisecond)
	}
	if got := e.getVault(tok, v.ID); got.Status != "open" {
		t.Fatalf("vault after job confirmation: %s", got.Status)
	}
	// Switching method closes the open checkout at the gateway.
	v2, pays2 := e.createVault(tok, 1, 7, p1.ID)
	_ = v2
	var c3 payment
	e.must(200, e.do("POST", "/v1/payments/"+pays2[0].ID+"/method", tok, map[string]string{"method": "card"}), "card 3").json(t, &c3)
	e.must(200, e.do("POST", "/v1/payments/"+pays2[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "switch to bitcoin")
	if !fs.expired["cs_test_"+c3.ID] {
		t.Fatal("card checkout not expired when switching method")
	}
}

// TestBackgroundJobs: unpaid payments expire, abandoned pending vaults are deleted, staging
// expires; auth tokens are purged.
func TestBackgroundJobs(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	p1, _ := twoProviders(e, adm)
	cust, _ := e.register("jobs", nil)
	tok := cust.AccessToken
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A pending payment past its expiry expires; the vault can still be paid by retrying.
	v, pays := e.createVault(tok, 1, 7, p1.ID)
	exec(`UPDATE payments SET expires_at = now() - interval '1 minute' WHERE id = $1`, pays[0].ID)
	runJobs(t, e)
	if p := e.getPayment(tok, pays[0].ID); p.Status != "expired" {
		t.Fatalf("expired payment: %s", p.Status)
	}
	e.payCard(tok, pays[0].ID)
	if got := e.getVault(tok, v.ID); got.Status != "open" {
		t.Fatalf("retried vault: %s", got.Status)
	}
	// An expired Bitcoin quote: re-quoted on the same payment id with a new address.
	v2, pays2 := e.createVault(tok, 1, 7, p1.ID)
	var q1, q2 payment
	e.must(200, e.do("POST", "/v1/payments/"+pays2[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "quote").json(t, &q1)
	exec(`UPDATE payments SET expires_at = now() - interval '1 minute' WHERE id = $1`, q1.ID)
	exec(`UPDATE bitcoin_quotes SET expires_at = now() - interval '1 minute' WHERE payment_id = $1`, q1.ID)
	runJobs(t, e)
	if p := e.getPayment(tok, q1.ID); p.Status != "expired" {
		t.Fatalf("expired quote payment: %s", p.Status)
	}
	e.must(200, e.do("POST", "/v1/payments/"+q1.ID+"/method", tok, map[string]string{"method": "bitcoin"}), "re-quote").json(t, &q2)
	if q2.Status != "pending" || q2.Bitcoin.Address == q1.Bitcoin.Address {
		t.Fatalf("re-quote: %+v", q2.Bitcoin)
	}
	// A late payment to the first (expired) quote never auto-confirms.
	_, _ = e.pool.Exec(ctx, `INSERT INTO mock_chain_txs (address, txid, value_sats, confirmations) VALUES ($1, $2, $3, 6)`, q1.Bitcoin.Address, hexs(64), q1.Bitcoin.AmountSats)
	runJobs(t, e)
	if p := e.getPayment(tok, q1.ID); p.Status != "needs_review" || p.ReviewReason == nil {
		t.Fatalf("late payment to an old quote: %+v", p)
	}
	if e.getVault(tok, v2.ID).Status != "pending_payment" {
		t.Fatal("late payment opened the vault")
	}
	// Abandoned: a pending vault older than a day is deleted.
	v3, _ := e.createVault(tok, 1, 7, p1.ID)
	exec(`UPDATE vaults SET created_at = now() - interval '25 hours' WHERE id = $1`, v3.ID)
	runJobs(t, e)
	e.must(404, e.do("GET", "/v1/vaults/"+v3.ID, tok, nil), "abandoned vault")
	// Staging expiry.
	exec(`UPDATE vaults SET staging_expires_at = now() - interval '1 minute' WHERE id = $1`, v.ID)
	runJobs(t, e)
	if got := e.getVault(tok, v.ID); got.Status != "expired" {
		t.Fatalf("staging expiry: %s", got.Status)
	}
	// Auth tokens: a dead refresh-token family is purged after a day.
	old := time.Now().Add(-48 * time.Hour)
	th := randBytes(32)
	exec(`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at, revoked_at) VALUES (gen_random_uuid(), $1, gen_random_uuid(), $2, now() + interval '20 days', $3)`,
		cust.User.ID, th, old)
	runJobs(t, e)
	var n int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE token_hash = $1`, th).Scan(&n)
	if n != 0 {
		t.Fatal("dead refresh token not purged")
	}
	// Refresh rotation still works and reuse kills the family.
	var rt tokens
	e.must(200, e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": cust.RefreshToken}), "refresh").json(t, &rt)
	e.must(401, e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": cust.RefreshToken}), "reuse")
	e.must(401, e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": rt.RefreshToken}), "family revoked")
}

// TestJobsSurviveStalledProviderStorage: a provider endpoint that sends response headers and then
// stalls costs one bounded call per jobs run. The run finishes, the provider is skipped for the
// rest of it, and the other providers' work and the later jobs are done.
func TestJobsSurviveStalledProviderStorage(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.srv.SetJobCallTimeout(time.Second)
	var hits atomic.Int32
	release := make(chan struct{})
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Length", "100000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(stall.Close)
	t.Cleanup(func() { close(release) }) // runs before stall.Close
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	adm := e.admin()
	healthy, stalled := twoProviders(e, adm)
	cust, _ := e.register("stall", nil)
	hv, _ := e.createVault(cust.AccessToken, 1, 7, healthy.ID)
	sv1, _ := e.createVault(cust.AccessToken, 1, 7, stalled.ID)
	sv2, _ := e.createVault(cust.AccessToken, 1, 7, stalled.ID)
	ids := []string{hv.ID, sv1.ID, sv2.ID}
	// Deleted vaults whose inline purge did not happen: purge_leftovers retries them.
	exec(`UPDATE vaults SET status = 'deleted', deleted_at = now() WHERE id = ANY($1)`, ids)
	exec(`UPDATE providers SET storage_endpoint = $2, storage_version = storage_version + 1 WHERE id = $1`, stalled.ID, stall.URL)
	t.Cleanup(func() { // leave nothing unpurgeable behind for later runs
		_, _ = e.pool.Exec(ctx, `UPDATE vaults SET purged_at = COALESCE(purged_at, now()) WHERE id = ANY($1)`, ids)
		_, _ = e.pool.Exec(ctx, `UPDATE providers SET storage_endpoint = $2, storage_version = storage_version + 1 WHERE id = $1`, stalled.ID, minioEndpoint)
	})
	// Work of a later job (purge_auth_tokens) in the same run.
	th := randBytes(32)
	exec(`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at) VALUES (gen_random_uuid(), $1, gen_random_uuid(), $2, now() - interval '3 days')`,
		cust.User.ID, th)

	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- e.srv.RunJobsOnce(ctx) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(45 * time.Second):
		t.Fatal("jobs run still blocked on a stalled provider endpoint after 45s")
	}
	t.Logf("jobs run took %s; err: %v", time.Since(start).Round(time.Millisecond), err)
	if err == nil || !strings.Contains(err.Error(), "purge_leftovers") {
		t.Fatalf("the stalled purge should be reported by purge_leftovers, got %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("stalled endpoint called %d times in one run, want 1 (then skipped for the run)", n)
	}
	purged := func(id string) bool {
		var at *time.Time
		if err := e.pool.QueryRow(ctx, `SELECT purged_at FROM vaults WHERE id = $1`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at != nil
	}
	if !purged(hv.ID) {
		t.Fatal("the healthy provider's deleted vault was not purged")
	}
	if purged(sv1.ID) || purged(sv2.ID) {
		t.Fatal("a vault on the stalled provider was marked purged")
	}
	var n int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE token_hash = $1`, th).Scan(&n)
	if n != 0 {
		t.Fatal("a later job (purge_auth_tokens) did not run")
	}
}
