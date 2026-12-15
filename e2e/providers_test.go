//go:build integration

package e2e

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestProviderOnboarding: register as provider -> profile, pricing, storage (check), payment
// methods -> submit -> admin rejects / approves; status effects; secrets never leave the server.
func TestProviderOnboarding(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	tk, email := e.register("onb", map[string]any{"account_type": "provider"})
	tok := tk.AccessToken
	if tk.User.Provider == nil || tk.User.Provider.Status != "draft" {
		t.Fatalf("provider registration: %+v", tk.User)
	}
	pid := tk.User.Provider.ID
	var p struct {
		Status  string
		Missing []string `json:"missing_for_submit"`
	}
	e.must(200, e.do("GET", "/v1/provider", tok, nil), "own provider").json(t, &p)
	if p.Status != "draft" || len(p.Missing) != 4 {
		t.Fatalf("fresh draft: %+v", p)
	}
	e.mustErr(422, "provider_incomplete", e.do("POST", "/v1/provider/submit", tok, nil), "submit empty")
	e.mustErr(422, "validation_failed", e.do("PUT", "/v1/provider", tok, map[string]any{"country": "Romania"}), "bad country")
	e.mustErr(422, "validation_failed", e.do("PUT", "/v1/provider", tok, map[string]any{"pricing": map[string]any{
		"staging_rate_cents_per_tb_day": 50, "archive_rate_cents_per_tb": 2500, "restore_rates_cents_per_tb": map[string]any{}}}), "no restore tier")
	e.must(200, e.do("PUT", "/v1/provider", tok, map[string]any{"public_name": "E2E Onboard", "country": "ro", "languages": []string{"ro", "en"},
		"contact_email": email, "contact_phone": "+40 21 000 0000", "description": "test",
		"pricing": map[string]any{"staging_rate_cents_per_tb_day": 60, "archive_rate_cents_per_tb": 2000,
			"restore_rates_cents_per_tb": map[string]any{"d7": 900}, "restore_download_days": 5}}), "profile")

	// Storage: wrong credentials fail the check and store nothing; good ones pass.
	e.mustErr(422, "storage_check_failed", e.do("PUT", "/v1/provider/storage", tok, map[string]any{"endpoint": minioEndpoint, "bucket": bucket1,
		"access_key": "minioadmin", "secret_key": "wrong-secret-key", "force_path_style": true}), "bad storage keys")
	e.mustErr(422, "invalid_endpoint", e.do("PUT", "/v1/provider/storage", tok, map[string]any{"endpoint": "ftp://x", "bucket": bucket1,
		"access_key": "a", "secret_key": "b"}), "bad endpoint")
	e.must(200, e.do("PUT", "/v1/provider/storage", tok, map[string]any{"endpoint": minioEndpoint, "region": "us-east-1", "bucket": bucket1,
		"access_key": "minioadmin", "secret_key": "minioadmin", "force_path_style": true}), "storage")
	// Re-check with the stored settings.
	e.must(200, e.do("POST", "/v1/provider/storage/check", tok, nil), "storage re-check")

	// Payment methods.
	e.mustErr(422, "invalid_stripe_key", e.do("PUT", "/v1/provider/payments/stripe", tok, map[string]any{"restricted_key": "sk_live_notrestricted1234"}), "secret key refused")
	e.mustErr(422, "stripe_check_failed", e.do("PUT", "/v1/provider/payments/stripe", tok, map[string]any{"restricted_key": "rk_test_invalid_key_0000"}), "key check fails")
	stripeKey := "rk_test_e2eSECRETSTRIPE" + hexs(8)
	e.must(200, e.do("PUT", "/v1/provider/payments/stripe", tok, map[string]any{"restricted_key": stripeKey}), "stripe key")
	e.mustErr(422, "wrong_network", e.do("PUT", "/v1/provider/payments/bitcoin", tok, map[string]any{
		"xpub": "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"}), "mainnet key on testnet")
	e.mustErr(422, "invalid_bitcoin_key", e.do("PUT", "/v1/provider/payments/bitcoin", tok, map[string]any{"xpub": "xpubGARBAGE"}), "garbage key")
	e.mustErr(422, "wrong_network", e.do("PUT", "/v1/provider/payments/bitcoin", tok, map[string]any{"address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}), "mainnet address")
	xpub := randomXpub(t)
	var full map[string]any
	r := e.must(200, e.do("PUT", "/v1/provider/payments/bitcoin", tok, map[string]any{"xpub": xpub}), "bitcoin xpub")
	r.json(t, &full)
	for _, leak := range []string{"minioadmin", stripeKey, xpub, "SECRETSTRIPE"} {
		if strings.Contains(string(r.body), leak) {
			t.Fatalf("provider view leaks a secret (%q)", leak)
		}
	}
	if !strings.Contains(string(r.body), `"key_hint":"…`) || !strings.Contains(string(r.body), `"access_key_hint":"…dmin"`) {
		t.Fatalf("hints missing: %s", r.body)
	}
	// Ciphertexts at rest, never the plaintext.
	var acc, stripeEnc, btcEnc []byte
	if err := e.pool.QueryRow(ctx, `SELECT storage_secret_key_enc, stripe_key_enc, btc_value_enc FROM providers WHERE id = $1`, pid).Scan(&acc, &stripeEnc, &btcEnc); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(acc, []byte("minioadmin")) || bytes.Contains(stripeEnc, []byte("SECRETSTRIPE")) || bytes.Contains(btcEnc, []byte(xpub[:20])) {
		t.Fatal("secret stored in plaintext")
	}
	var auditLeak int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE provider_id = $1 AND (details::text LIKE '%minioadmin%' OR details::text LIKE '%SECRETSTRIPE%' OR details::text LIKE $2)`,
		pid, "%"+xpub[:20]+"%").Scan(&auditLeak)
	if auditLeak != 0 {
		t.Fatal("secret in the audit log")
	}

	e.must(200, e.do("POST", "/v1/provider/submit", tok, nil), "submit")
	e.mustErr(409, "invalid_state", e.do("POST", "/v1/provider/submit", tok, nil), "submit twice")
	// Not public while pending; a customer cannot buy from it.
	if strings.Contains(string(e.do("GET", "/v1/providers", "", nil).body), pid) {
		t.Fatal("pending provider listed")
	}
	e.must(404, e.do("GET", "/v1/providers/"+pid, "", nil), "pending provider by id")
	cust, _ := e.register("onbc", nil)
	e.mustErr(422, "provider_unavailable", e.do("POST", "/v1/vaults", cust.AccessToken, map[string]any{"name": "x", "quota_gb": 1, "period_days": 7,
		"key_mode": "age", "recipient": randomRecipient(), "provider_ids": []string{pid}}), "vault at pending provider")

	// Only platform admins review.
	e.must(403, e.do("POST", "/admin/v1/providers/"+pid+"/approve", tok, nil), "provider approves itself")
	e.must(403, e.do("POST", "/admin/v1/providers/"+pid+"/approve", cust.AccessToken, nil), "customer approves")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers/"+pid+"/reject", adm, map[string]any{}), "reject without note")
	e.must(200, e.do("POST", "/admin/v1/providers/"+pid+"/reject", adm, map[string]any{"note": "add a phone"}), "reject")
	e.must(200, e.do("GET", "/v1/provider", tok, nil), "rejected").json(t, &full)
	if full["status"] != "rejected" || full["review_note"] != "add a phone" {
		t.Fatalf("rejected view: %v", full["status"])
	}
	if _, ok := findMail(t, email, "status"); !ok {
		t.Fatal("no provider status email")
	}
	e.must(200, e.do("POST", "/v1/provider/submit", tok, nil), "resubmit after rejection")
	e.must(200, e.do("POST", "/admin/v1/providers/"+pid+"/approve", adm, nil), "approve")

	// Admin views: full check results, never secrets.
	ab := e.must(200, e.do("GET", "/admin/v1/providers/"+pid, adm, nil), "admin provider")
	al := e.must(200, e.do("GET", "/admin/v1/providers?status=approved", adm, nil), "admin providers")
	for _, b := range [][]byte{ab.body, al.body} {
		for _, leak := range []string{"minioadmin", stripeKey, xpub} {
			if strings.Contains(string(b), leak) {
				t.Fatalf("admin view leaks a secret (%q)", leak)
			}
		}
	}
	if !strings.Contains(string(ab.body), email) || !strings.Contains(string(ab.body), `"last_check":{"ok":true`) {
		t.Fatalf("admin view lacks owner/check results: %s", ab.body)
	}

	// Public now; never storage, secrets, owner or notes.
	pb := e.must(200, e.do("GET", "/v1/providers/"+pid, "", nil), "public provider")
	for _, leak := range []string{"storage", "bucket", "owner", "review_note", "add a phone", "hint", "minioadmin"} {
		if strings.Contains(string(pb.body), leak) {
			t.Fatalf("public view leaks %q: %s", leak, pb.body)
		}
	}
	if !strings.Contains(string(pb.body), `"payment_methods":["card","bitcoin"]`) || !strings.Contains(string(pb.body), `"listed":true`) {
		t.Fatalf("public view: %s", pb.body)
	}

	// Suspended: not listed, no new vaults, no payments; existing pending payment refused.
	_, pays := e.createVault(cust.AccessToken, 1, 7, pid)
	e.must(200, e.do("POST", "/admin/v1/providers/"+pid+"/suspend", adm, map[string]any{"note": "investigation"}), "suspend")
	if strings.Contains(string(e.do("GET", "/v1/providers", "", nil).body), pid) {
		t.Fatal("suspended provider listed")
	}
	e.mustErr(409, "provider_suspended", e.do("POST", "/v1/payments/"+pays[0].ID+"/method", cust.AccessToken, map[string]string{"method": "card"}), "pay suspended")
	e.mustErr(422, "provider_unavailable", e.do("POST", "/v1/vaults", cust.AccessToken, map[string]any{"name": "x", "quota_gb": 1, "period_days": 7,
		"key_mode": "age", "recipient": randomRecipient(), "provider_ids": []string{pid}}), "vault at suspended provider")
	e.must(200, e.do("POST", "/admin/v1/providers/"+pid+"/reinstate", adm, nil), "reinstate")
	e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", cust.AccessToken, map[string]string{"method": "card"}), "pay after reinstate")

	// Renaming a listed provider sends it back to review.
	e.must(200, e.do("PUT", "/v1/provider", tok, map[string]any{"public_name": "E2E Onboard Renamed"}), "rename")
	e.must(200, e.do("GET", "/v1/provider", tok, nil), "after rename").json(t, &full)
	if full["status"] != "pending" {
		t.Fatalf("rename kept status %v", full["status"])
	}
	// Price change alone does not.
	e.must(200, e.do("POST", "/admin/v1/providers/"+pid+"/approve", adm, nil), "re-approve")
	e.must(200, e.do("PUT", "/v1/provider", tok, map[string]any{"pricing": map[string]any{"staging_rate_cents_per_tb_day": 70, "archive_rate_cents_per_tb": 2000,
		"restore_rates_cents_per_tb": map[string]any{"d7": 900}}}), "price change")
	e.must(200, e.do("GET", "/v1/provider", tok, nil), "after price").json(t, &full)
	if full["status"] != "approved" {
		t.Fatalf("price change changed status to %v", full["status"])
	}
	// The last payment method cannot be removed from a listed provider.
	e.must(200, e.do("DELETE", "/v1/provider/payments/stripe", tok, nil), "remove stripe")
	e.mustErr(409, "last_payment_method", e.do("DELETE", "/v1/provider/payments/bitcoin", tok, nil), "remove last method")

	// Non-providers and admins have no provider API; providers have no admin API.
	e.mustErr(404, "not_found", e.do("GET", "/v1/provider", cust.AccessToken, nil), "customer provider API")
	e.mustErr(404, "not_found", e.do("GET", "/v1/provider/archive-jobs", adm, nil), "admin operating provider jobs")
	e.must(403, e.do("GET", "/admin/v1/stats", tok, nil), "provider on admin API")
	e.mustErr(409, "provider_exists", e.do("POST", "/v1/provider", tok, nil), "second provider")
	e.must(403, e.do("POST", "/v1/provider", adm, nil), "admin as provider")
	// A customer can become a provider later.
	var np struct{ ID, Status string }
	e.must(201, e.do("POST", "/v1/provider", cust.AccessToken, nil), "customer becomes provider").json(t, &np)
	if np.Status != "draft" {
		t.Fatalf("new provider: %+v", np)
	}

	// Platform settings: admin only, validated, public read.
	e.must(403, e.do("PUT", "/admin/v1/platform", tok, map[string]any{}), "provider sets platform")
	e.mustErr(422, "validation_failed", e.do("PUT", "/admin/v1/platform", adm, map[string]any{"size_tiers_gb": []int{250}, "period_days": []int{7}, "max_providers_per_vault": 4}), "max 4")
	e.must(200, e.do("PUT", "/admin/v1/platform", adm, map[string]any{"size_tiers_gb": []int{250, 500, 1000, 2000, 5000}, "period_days": []int{7, 14, 30}, "max_providers_per_vault": 3}), "platform")
	var st map[string]any
	e.must(200, e.do("GET", "/admin/v1/stats", adm, nil), "stats").json(t, &st)
	if _, ok := st["providers_by_status"]; !ok {
		t.Fatalf("stats: %v", st)
	}
}
