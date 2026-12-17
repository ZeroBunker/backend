//go:build integration

package e2e

import (
	"context"
	"net/url"
	"testing"

	"github.com/ZeroBunker/backend/internal/btc"
	"github.com/ZeroBunker/backend/internal/secrets"
)

// TestBitcoinQuoteIgnoresAddressHistory: funds already on a provider's address when a quote is
// opened (a previously used wallet: xpub index 0, or a reused single address) are never credited
// to the quote; a payment sent after the quote still is.
func TestBitcoinQuoteIgnoresAddressHistory(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	xpub := randomXpub(t)
	k, err := btc.ParseExtendedKey(xpub, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	addr0, err := k.ReceiveAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	single := randomAddress(t)
	spec := providerSpec{country: "CZ", bucket: bucket1, staging: 50, archive: 2500, restore: map[string]int64{"d7": 1000}, downloadDays: 7}
	sx, ss := spec, spec
	sx.name, sx.bitcoin = "E2E BTC history xpub", map[string]string{"xpub": xpub}
	ss.name, ss.bitcoin = "E2E BTC history single", map[string]string{"address": single}

	for _, c := range []struct {
		name    string
		spec    providerSpec
		address string
	}{{"xpub", sx, addr0}, {"single address", ss, single}} {
		t.Run(c.name, func(t *testing.T) {
			p := e.makeProvider(adm, c.spec)
			// An old, deeply confirmed 1 BTC on the address, long before any quote.
			if _, err := e.pool.Exec(ctx, `INSERT INTO mock_chain_txs (address, txid, value_sats, confirmations, created_at)
				VALUES ($1, $2, 100000000, 500, now() - interval '400 days')`, c.address, hexs(64)); err != nil {
				t.Fatal(err)
			}
			cust, _ := e.register("btchist", nil)
			tok := cust.AccessToken
			v, pays := e.createVault(tok, 1, 7, p.ID)
			var q payment
			e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "bitcoin").json(t, &q)
			if q.Bitcoin == nil || q.Bitcoin.Address != c.address {
				t.Fatalf("quote address %+v, want %s", q.Bitcoin, c.address)
			}
			// The customer has sent nothing: polling (which runs the watcher) credits nothing.
			got := e.getPayment(tok, q.ID)
			if got.Status != "pending" || got.Bitcoin.ReceivedSats != 0 {
				t.Fatalf("address history credited to the new quote: status=%s received=%d", got.Status, got.Bitcoin.ReceivedSats)
			}
			if vs := e.getVault(tok, v.ID).Status; vs != "pending_payment" {
				t.Fatalf("vault opened without a payment: %s", vs)
			}
			// The customer's own payment, sent after the quote, is credited (and only it).
			e.btcAction(q.ID, url.Values{"action": {"seen"}})
			e.btcAction(q.ID, url.Values{"action": {"confirm"}})
			got = e.getPayment(tok, q.ID)
			if got.Status != "paid" || got.Bitcoin.ReceivedSats != q.Bitcoin.AmountSats {
				t.Fatalf("payment after the quote: status=%s received=%d want %d", got.Status, got.Bitcoin.ReceivedSats, q.Bitcoin.AmountSats)
			}
		})
	}
}

// TestBitcoinAddressUniqueAcrossProviders: a provider cannot configure an address or extended key
// another provider already uses.
func TestBitcoinAddressUniqueAcrossProviders(t *testing.T) {
	e := setup(t)
	adm := e.admin()
	addr, xpub := randomAddress(t), randomXpub(t)
	spec := providerSpec{country: "CZ", bucket: bucket1, staging: 50, archive: 2500, restore: map[string]int64{"d7": 1000}, downloadDays: 7}
	sa, sx, sb := spec, spec, spec
	sa.name, sa.bitcoin = "E2E BTC unique single", map[string]string{"address": addr}
	sx.name, sx.bitcoin = "E2E BTC unique xpub", map[string]string{"xpub": xpub}
	sb.name, sb.card = "E2E BTC unique other", true
	a := e.makeProvider(adm, sa)
	x := e.makeProvider(adm, sx)
	b := e.makeProvider(adm, sb)
	put := func(tok string, body map[string]string) resp {
		return e.do("PUT", "/v1/provider/payments/bitcoin", tok, body)
	}

	e.mustErr(409, "bitcoin_in_use", put(b.Token, map[string]string{"address": addr}), "another provider's address")
	e.mustErr(409, "bitcoin_in_use", put(b.Token, map[string]string{"xpub": xpub}), "another provider's key")
	e.mustErr(409, "bitcoin_in_use", put(x.Token, map[string]string{"address": addr}), "an xpub provider taking another's address")
	e.must(200, put(a.Token, map[string]string{"address": addr}), "own address again")
	e.must(200, put(x.Token, map[string]string{"xpub": xpub}), "own key again")
	e.must(200, put(b.Token, map[string]string{"address": randomAddress(t)}), "an unused address")
}

// TestBitcoinSharedAddressNotCreditedAcrossProviders: two providers configured with the same
// address before addresses were unique. The second cannot open quotes on it, and a transaction on
// it is never credited to another provider's quote.
func TestBitcoinSharedAddressNotCreditedAcrossProviders(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	shared := randomAddress(t)
	spec := providerSpec{country: "CZ", bucket: bucket1, staging: 50, archive: 2500, restore: map[string]int64{"d7": 1000}, downloadDays: 7}
	sa, sb := spec, spec
	sa.name, sa.bitcoin = "E2E BTC shared A", map[string]string{"address": shared}
	sb.name, sb.bitcoin = "E2E BTC shared B", map[string]string{"address": randomAddress(t)}
	a := e.makeProvider(adm, sa)
	b := e.makeProvider(adm, sb)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// B's row holds A's address (as a duplicate configured before the uniqueness check would).
	enc, err := e.deps.Box.Seal(secrets.Secret(shared), "provider/"+b.ID+"/bitcoin")
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE providers SET btc_value_enc = $2 WHERE id = $1`, b.ID, enc)

	victim, _ := e.register("victim", nil)
	attacker, _ := e.register("attacker", nil)
	_, vp := e.createVault(victim.AccessToken, 1, 7, a.ID)
	_, ap := e.createVault(attacker.AccessToken, 1, 7, b.ID)
	var qv payment
	e.must(200, e.do("POST", "/v1/payments/"+vp[0].ID+"/method", victim.AccessToken, map[string]string{"method": "bitcoin"}), "victim quote").json(t, &qv)
	if qv.Bitcoin.Address != shared {
		t.Fatalf("victim quote address %s", qv.Bitcoin.Address)
	}
	e.mustErr(422, "method_unavailable", e.do("POST", "/v1/payments/"+ap[0].ID+"/method", attacker.AccessToken, map[string]string{"method": "bitcoin"}),
		"quote on an address another provider was quoted on")

	// A quote B opened on the shared address before that check existed, newer than A's.
	exec(`UPDATE payments SET method = 'bitcoin' WHERE id = $1`, ap[0].ID)
	exec(`INSERT INTO bitcoin_quotes (id, payment_id, provider_id, address, network, amount_sats, rate_cents_per_btc, expires_at, status)
		VALUES (gen_random_uuid(), $1, $2, $3, 'testnet', $4, $5, now() + interval '30 minutes', 'open')`,
		ap[0].ID, b.ID, shared, qv.Bitcoin.AmountSats, qv.Bitcoin.Rate)
	// The victim pays its quote exactly; the attacker's side polls first.
	exec(`INSERT INTO mock_chain_txs (address, txid, value_sats, confirmations) VALUES ($1, $2, $3, 6)`, shared, hexs(64), qv.Bitcoin.AmountSats)
	gotA := e.getPayment(attacker.AccessToken, ap[0].ID)
	e.getPayment(victim.AccessToken, qv.ID)
	runJobs(t, e)

	if gotA.Status == "paid" || e.getPayment(attacker.AccessToken, ap[0].ID).Status == "paid" {
		t.Fatal("the victim's transaction paid the other provider's quote")
	}
	var toB int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM bitcoin_txs t JOIN bitcoin_quotes q ON q.id = t.quote_id
		WHERE t.address = $1 AND q.provider_id = $2`, shared, b.ID).Scan(&toB); err != nil {
		t.Fatal(err)
	}
	if toB != 0 {
		t.Fatalf("transaction on the shared address attributed to the other provider's quote (%d rows)", toB)
	}
}
