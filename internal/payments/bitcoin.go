package payments

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RateSource gives the BTC price in euro cents per 1 BTC (integer, no floats anywhere downstream).
type RateSource interface {
	Name() string
	EURCentsPerBTC(ctx context.Context) (int64, error)
}

// Tx is a transaction paying an address: only the outputs to that address are summed.
type Tx struct {
	Txid          string
	ValueSats     int64 // sum of the outputs to the watched address
	Confirmations int   // 0 = in mempool
}

// Chain watches addresses (Esplora-compatible API, or the dev mock).
type Chain interface {
	Name() string
	AddressTxs(ctx context.Context, address string) ([]Tx, error)
}

// MockRate is the dev rate source: a fixed rate.
type MockRate struct{ CentsPerBTC int64 }

func (MockRate) Name() string { return "mock" }
func (m MockRate) EURCentsPerBTC(context.Context) (int64, error) {
	if m.CentsPerBTC <= 0 {
		return 0, errors.New("mock rate not set")
	}
	return m.CentsPerBTC, nil
}

// HTTPRate fetches a JSON document and reads a decimal EUR price at a dotted path, e.g. CoinGecko:
// URL https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=eur, path "bitcoin.eur".
type HTTPRate struct {
	URL    string
	Path   string
	Client *http.Client
}

func (h HTTPRate) Name() string { return "http" }

func (h HTTPRate) EURCentsPerBTC(ctx context.Context) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := h.Client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("btc rate: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("btc rate: HTTP %d", res.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 1<<20))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return 0, fmt.Errorf("btc rate: %w", err)
	}
	for _, k := range strings.Split(h.Path, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return 0, errors.New("btc rate: path not found")
		}
		doc = m[k]
	}
	var raw string
	switch v := doc.(type) {
	case json.Number:
		raw = v.String()
	case string:
		raw = v
	default:
		return 0, errors.New("btc rate: value is not a number")
	}
	return DecimalToCents(raw)
}

// DecimalToCents parses a decimal euro amount ("90123.456", "9.01e4" not accepted) into cents,
// truncating below one cent.
func DecimalToCents(s string) (int64, error) {
	s = strings.TrimSpace(s)
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" || strings.ContainsAny(whole, "+-eE") || strings.ContainsAny(frac, "+-eE") {
		return 0, fmt.Errorf("invalid decimal %q", s)
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || w < 0 || w > 1_000_000_000_000 {
		return 0, fmt.Errorf("invalid decimal %q", s)
	}
	frac = (frac + "00")[:2]
	f, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid decimal %q", s)
	}
	c := w*100 + f
	if c <= 0 {
		return 0, errors.New("rate must be positive")
	}
	return c, nil
}

// Esplora reads address transactions from an Esplora-compatible API (blockstream.info/api,
// mempool.space/api, or a self-hosted electrs).
type Esplora struct {
	BaseURL string
	Client  *http.Client
}

func (Esplora) Name() string { return "esplora" }

func (e Esplora) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(e.BaseURL, "/")+path, nil)
	if err != nil {
		return err
	}
	res, err := e.Client.Do(req)
	if err != nil {
		return fmt.Errorf("esplora: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("esplora: HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(v)
}

type esploraTx struct {
	Txid string `json:"txid"`
	Vout []struct {
		Address string `json:"scriptpubkey_address"`
		Value   int64  `json:"value"`
	} `json:"vout"`
	Status struct {
		Confirmed   bool  `json:"confirmed"`
		BlockHeight int64 `json:"block_height"`
	} `json:"status"`
}

// AddressTxs returns the mempool transactions and the most recent confirmed ones (Esplora returns
// up to 50 mempool + 25 confirmed), with confirmations computed from the tip height.
func (e Esplora) AddressTxs(ctx context.Context, address string) ([]Tx, error) {
	var txs []esploraTx
	if err := e.get(ctx, "/address/"+url.PathEscape(address)+"/txs", &txs); err != nil {
		return nil, err
	}
	var tip int64
	if err := e.get(ctx, "/blocks/tip/height", &tip); err != nil {
		return nil, err
	}
	out := []Tx{}
	for _, t := range txs {
		var v int64
		for _, o := range t.Vout {
			if o.Address == address {
				v += o.Value
			}
		}
		if v == 0 {
			continue // spends from the address
		}
		c := 0
		if t.Status.Confirmed && t.Status.BlockHeight > 0 && tip >= t.Status.BlockHeight {
			c = int(tip - t.Status.BlockHeight + 1)
		}
		out = append(out, Tx{Txid: t.Txid, ValueSats: v, Confirmations: c})
	}
	return out, nil
}

// NewHTTPClient is the client for rate and chain sources (operator-configured URLs).
func NewHTTPClient() *http.Client { return &http.Client{Timeout: 15 * time.Second} }
