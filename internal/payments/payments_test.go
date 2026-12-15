package payments

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ZeroBunker/backend/internal/secrets"
)

func TestDecimalToCents(t *testing.T) {
	for in, want := range map[string]int64{"90000": 9_000_000, "90123.456": 9_012_345, "1.5": 150, "0.01": 1} {
		if got, err := DecimalToCents(in); err != nil || got != want {
			t.Errorf("%s -> %d %v want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "-1", "1e5", "abc", "0", "0.001"} {
		if _, err := DecimalToCents(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestHTTPRateAndEsplora(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rate":
			w.Write([]byte(`{"bitcoin":{"eur":91234.5678}}`))
		case "/address/tb1qaddr/txs":
			w.Write([]byte(`[
			 {"txid":"a","vout":[{"scriptpubkey_address":"tb1qaddr","value":1000},{"scriptpubkey_address":"other","value":5}],"status":{"confirmed":false}},
			 {"txid":"b","vout":[{"scriptpubkey_address":"tb1qaddr","value":700},{"scriptpubkey_address":"tb1qaddr","value":300}],"status":{"confirmed":true,"block_height":100}},
			 {"txid":"c","vout":[{"scriptpubkey_address":"other","value":5}],"status":{"confirmed":true,"block_height":99}}]`))
		case "/blocks/tip/height":
			w.Write([]byte(`101`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	r := HTTPRate{URL: ts.URL + "/rate", Path: "bitcoin.eur", Client: ts.Client()}
	if c, err := r.EURCentsPerBTC(context.Background()); err != nil || c != 9_123_456 {
		t.Fatalf("rate %d %v", c, err)
	}
	e := Esplora{BaseURL: ts.URL, Client: ts.Client()}
	txs, err := e.AddressTxs(context.Background(), "tb1qaddr")
	if err != nil || len(txs) != 2 || txs[0] != (Tx{"a", 1000, 0}) || txs[1] != (Tx{"b", 1000, 2}) {
		t.Fatalf("txs %+v %v", txs, err)
	}
}

func TestStripeKeyFormat(t *testing.T) {
	if !ValidStripeKeyFormat(secrets.Secret("rk_test_51ABCDEFGHIJKLMNOP")) || ValidStripeKeyFormat(secrets.Secret("sk_live_51ABCDEFGHIJKLMNOP")) ||
		ValidStripeKeyFormat(secrets.Secret("rk_test_short")) {
		t.Fatal("restricted key format")
	}
}
