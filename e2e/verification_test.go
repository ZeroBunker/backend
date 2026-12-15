//go:build integration

package e2e

import (
	"context"
	"strings"
	"testing"
)

// openSealedVault creates a customer vault at the given providers, pays every copy by card,
// uploads a data object and a manifest and seals it. Returns the vault (with copies).
func (e *env) openSealedVault(tok string, seal bool, providers ...string) vault {
	e.t.Helper()
	v, pays := e.createVault(tok, 1, 7, providers...)
	for _, p := range pays {
		e.payCard(tok, p.ID)
	}
	e.uploadObject(tok, v.ID, "data", randBytes(2048))
	e.uploadObject(tok, v.ID, "manifest", randBytes(300))
	if seal {
		e.must(200, e.do("POST", "/v1/vaults/"+v.ID+"/seal", tok, nil), "seal")
	}
	return e.getVault(tok, v.ID)
}

func (e *env) archiveCopy(p provider, vaultID string) {
	e.t.Helper()
	var jl struct {
		Items []struct {
			ID      string
			VaultID string `json:"vault_id"`
		}
	}
	e.must(200, e.do("GET", "/v1/provider/archive-jobs?status=queued", p.Token, nil), "jobs").json(e.t, &jl)
	for _, j := range jl.Items {
		if j.VaultID != vaultID {
			continue
		}
		var tape struct{ ID string }
		e.must(201, e.do("POST", "/v1/provider/tapes", p.Token, map[string]any{"label": "T" + strings.ToUpper(hexs(6)), "generation": "LTO-9", "capacity_bytes": 18e12}), "tape").json(e.t, &tape)
		e.must(200, e.do("POST", "/v1/provider/archive-jobs/"+j.ID+"/claim", p.Token, nil), "claim")
		e.must(200, e.do("POST", "/v1/provider/archive-jobs/"+j.ID+"/complete", p.Token, map[string]any{"tapes": []map[string]any{{"tape_id": tape.ID}}, "verified": true}), "complete")
		return
	}
	e.t.Fatalf("no archive job for vault %s at provider %s", vaultID, p.ID)
}

func copyAt(v vault, providerID string) vaultCopy {
	for _, c := range v.Copies {
		if c.Provider.ID == providerID {
			return c
		}
	}
	return vaultCopy{}
}

// TestMonthlyVerification: a lost copy creates a public incident the provider cannot edit and
// emails the customer; an overdue verification delists the provider until it verifies.
func TestMonthlyVerification(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	p1, p2 := twoProviders(e, adm)
	cust, custEmail := e.register("ver", nil)
	tok := cust.AccessToken
	v := e.openSealedVault(tok, true, p1.ID, p2.ID)
	e.archiveCopy(p1, v.ID)
	lostCopy := copyAt(v, p2.ID).ID

	// The provider lists the copies it hosts.
	cl := e.must(200, e.do("GET", "/v1/provider/copies", p2.Token, nil), "copies")
	if !strings.Contains(string(cl.body), lostCopy) || strings.Contains(string(cl.body), copyAt(v, p1.ID).ID) {
		t.Fatalf("p2 copies list: %s", cl.body)
	}
	e.mustErr(422, "validation_failed", e.do("POST", "/v1/provider/verification", p2.Token, map[string]any{}), "empty verification")
	e.mustErr(404, "not_found", e.do("POST", "/v1/provider/verification", p1.Token, map[string]any{"lost": []map[string]any{
		{"vault_copy_id": lostCopy, "summary": "x", "report": "y"}}}), "declare another provider's copy lost")
	e.must(200, e.do("POST", "/v1/provider/verification", p2.Token, map[string]any{"lost": []map[string]any{
		{"vault_copy_id": lostCopy, "summary": "Tape T1 unreadable", "report": "https://example.com/report-1"}}}), "declare lost")

	v = e.getVault(tok, v.ID)
	if copyAt(v, p2.ID).Status != "lost" || v.Status != "archived" {
		t.Fatalf("after loss: vault %s, copy %s", v.Status, copyAt(v, p2.ID).Status)
	}
	if _, ok := findMail(t, custEmail, "was lost"); !ok {
		t.Fatal("customer not emailed about the lost copy")
	}
	var pub struct {
		History struct {
			VerificationsDone int64 `json:"verifications_done"`
			Incidents         []struct {
				ID, Summary         string
				Report              string  `json:"report_url_or_text"`
				VaultCopiesAffected int     `json:"vault_copies_affected"`
				AdminNote           *string `json:"admin_note"`
			}
		}
	}
	e.must(200, e.do("GET", "/v1/providers/"+p2.ID, "", nil), "public p2").json(t, &pub)
	if pub.History.VerificationsDone != 1 || len(pub.History.Incidents) != 1 || pub.History.Incidents[0].VaultCopiesAffected != 1 ||
		pub.History.Incidents[0].Report != "https://example.com/report-1" {
		t.Fatalf("history: %+v", pub.History)
	}
	iid := pub.History.Incidents[0].ID
	// The provider has no way to edit or delete it; a profile update leaves it untouched.
	e.must(200, e.do("PUT", "/v1/provider", p2.Token, map[string]any{"description": "changed"}), "profile")
	e.must(404, e.do("DELETE", "/v1/provider/incidents/"+iid, p2.Token, nil), "no incident delete route")
	e.must(403, e.do("POST", "/admin/v1/providers/"+p2.ID+"/incidents/"+iid+"/annotate", p2.Token, map[string]any{"note": "fine"}), "provider annotates")
	e.must(200, e.do("POST", "/admin/v1/providers/"+p2.ID+"/incidents/"+iid+"/annotate", adm, map[string]any{"note": "Confirmed by the platform"}), "annotate")
	e.must(200, e.do("GET", "/v1/providers/"+p2.ID, "", nil), "public p2").json(t, &pub)
	if pub.History.Incidents[0].AdminNote == nil || pub.History.Incidents[0].Summary != "Tape T1 unreadable" {
		t.Fatalf("annotated incident: %+v", pub.History.Incidents[0])
	}
	// The lost copy cannot be restored from.
	var lk struct {
		Copies []struct{ ID string }
	}
	var code struct{ Code string }
	e.must(200, e.do("POST", "/v1/vaults/"+v.ID+"/archive-code/reveal", tok, nil), "reveal").json(t, &code)
	e.must(200, e.do("POST", "/v1/restores/lookup", tok, map[string]string{"code": code.Code}), "lookup").json(t, &lk)
	if len(lk.Copies) != 1 {
		t.Fatalf("restorable copies after loss: %+v", lk.Copies)
	}

	// Reminder 7 days before, delisting when overdue, back to approved on verification.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE providers SET last_verified_at = now() - interval '1 month' + interval '3 days', reminded_7d_at = NULL, reminded_1d_at = NULL WHERE id = $1`, p1.ID)
	runJobs(t, e)
	if _, ok := findMail(t, p1.Email, "monthly verification"); !ok {
		t.Fatal("no verification reminder")
	}
	exec(`UPDATE providers SET last_verified_at = now() - interval '40 days' WHERE id = $1`, p1.ID)
	runJobs(t, e)
	var st struct {
		Status       string
		Verification struct{ Overdue bool }
	}
	e.must(200, e.do("GET", "/v1/provider", p1.Token, nil), "p1").json(t, &st)
	if st.Status != "delisted" || !st.Verification.Overdue {
		t.Fatalf("overdue provider: %+v", st)
	}
	if _, ok := findMail(t, p1.Email, "delisted"); !ok {
		t.Fatal("no delisting email")
	}
	if strings.Contains(string(e.do("GET", "/v1/providers", "", nil).body), p1.ID) {
		t.Fatal("delisted provider still listed")
	}
	e.mustErr(422, "provider_unavailable", e.do("POST", "/v1/vaults", tok, map[string]any{"name": "x", "quota_gb": 1, "period_days": 7,
		"key_mode": "age", "recipient": randomRecipient(), "provider_ids": []string{p1.ID}}), "vault at delisted provider")
	e.must(200, e.do("POST", "/v1/provider/verification", p1.Token, map[string]any{"all_available": true}), "verify")
	e.must(200, e.do("GET", "/v1/provider", p1.Token, nil), "p1").json(t, &st)
	if st.Status != "approved" || st.Verification.Overdue {
		t.Fatalf("verified provider: %+v", st)
	}
}
