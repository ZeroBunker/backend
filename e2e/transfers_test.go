//go:build integration

package e2e

import (
	"context"
	"testing"
)

type transferItem struct {
	ID           string
	VaultName    string `json:"vault_name"`
	ArchiveBytes *int64 `json:"archive_bytes"`
	FromEmail    string `json:"from_email"`
	Status       string
}

func (e *env) listTransfers(tok, direction string) []transferItem {
	e.t.Helper()
	var out struct{ Items []transferItem }
	e.must(200, e.do("GET", "/v1/transfers?direction="+direction, tok, nil), "list "+direction+" transfers").json(e.t, &out)
	return out.Items
}

func findTransfer(items []transferItem, id string) (transferItem, bool) {
	for _, it := range items {
		if it.ID == id {
			return it, true
		}
	}
	return transferItem{}, false
}

// TestTransferNeedsVerifiedRecipient: an account that has not verified the recipient address can
// neither list nor decline (nor accept) a transfer sent to it; once verified it can.
func TestTransferNeedsVerifiedRecipient(t *testing.T) {
	e := setup(t)
	adm := e.admin()
	p := e.makeProvider(adm, providerSpec{name: "E2E Xfer verify", country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	sender, _ := e.register("xfer-sender", nil)
	v := e.openSealedVault(sender.AccessToken, true, p.ID)

	// The recipient address has no account yet when the transfer is created.
	to := randomEmail("xfer-to")
	var tr struct{ ID string }
	e.must(201, e.do("POST", "/v1/vaults/"+v.ID+"/transfers", sender.AccessToken, map[string]string{"email": to}), "create transfer").json(t, &tr)

	var rc tokens
	e.must(201, e.do("POST", "/v1/auth/register", "", map[string]any{"email": to, "password": "correct horse 1", "name": "E2E recipient", "locale": "en"}),
		"register recipient").json(t, &rc)
	if rc.User.EmailVerified {
		t.Fatal("setup: recipient unexpectedly verified")
	}
	for _, dir := range []string{"incoming", ""} {
		e.mustErr(403, "email_not_verified", e.do("GET", "/v1/transfers?direction="+dir, rc.AccessToken, nil), "unverified incoming list")
	}
	e.mustErr(403, "email_not_verified", e.do("POST", "/v1/transfers/"+tr.ID+"/decline", rc.AccessToken, nil), "unverified decline")
	e.mustErr(403, "email_not_verified", e.do("POST", "/v1/transfers/"+tr.ID+"/accept", rc.AccessToken, nil), "unverified accept")
	if it, ok := findTransfer(e.listTransfers(sender.AccessToken, "outgoing"), tr.ID); !ok || it.Status != "pending" {
		t.Fatalf("transfer after the unverified attempts: %+v", it)
	}
	e.must(200, e.do("GET", "/v1/transfers?direction=outgoing", rc.AccessToken, nil), "unverified outgoing list (own transfers)")

	// Verified, the same account sees and answers it.
	e.must(204, e.do("POST", "/v1/auth/verify-email", rc.AccessToken, map[string]string{"token": mailCode(t, to, "verification")}), "verify")
	if _, ok := findTransfer(e.listTransfers(rc.AccessToken, "incoming"), tr.ID); !ok {
		t.Fatal("verified recipient does not see the transfer")
	}
	var dec transferItem
	e.must(200, e.do("POST", "/v1/transfers/"+tr.ID+"/decline", rc.AccessToken, nil), "verified decline").json(t, &dec)
	if dec.Status != "declined" {
		t.Fatalf("decline: %+v", dec)
	}
}

// TestTransferHistoryKeepsTransferredVaultName: after a transfer is accepted, the former owner's
// history (transfers and restores) never shows what the new owner writes to the vault.
func TestTransferHistoryKeepsTransferredVaultName(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	p := e.makeProvider(adm, providerSpec{name: "E2E Xfer history", country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	a, _ := e.register("xfer-a", nil)
	b, bEmail := e.register("xfer-b", nil)
	v := e.openSealedVault(a.AccessToken, true, p.ID)
	origName := v.Name
	// A restore the former owner ordered (and cancelled) before the transfer.
	var restoreID string
	if err := e.pool.QueryRow(ctx, `INSERT INTO restores (id, vault_id, copy_id, provider_id, user_id, status, speed, price_cents, bytes,
		download_days, cancelled_at, purged_at) VALUES (gen_random_uuid(), $1, $2, $3, $4, 'cancelled', 'd7', 100, 2048, 7, now(), now())
		RETURNING id::text`, v.ID, v.Copies[0].ID, p.ID, a.User.ID).Scan(&restoreID); err != nil {
		t.Fatal(err)
	}

	var tr struct{ ID string }
	e.must(201, e.do("POST", "/v1/vaults/"+v.ID+"/transfers", a.AccessToken, map[string]string{"email": bEmail}), "create transfer").json(t, &tr)
	if it, _ := findTransfer(e.listTransfers(b.AccessToken, "incoming"), tr.ID); it.VaultName != origName {
		t.Fatalf("pending transfer shows %q, want %q", it.VaultName, origName)
	}
	e.must(200, e.do("POST", "/v1/transfers/"+tr.ID+"/accept", b.AccessToken, nil), "accept transfer")
	e.mustErr(404, "not_found", e.do("GET", "/v1/vaults/"+v.ID, a.AccessToken, nil), "former owner reads vault")

	const renamed = "b-private-name"
	e.must(200, e.do("PATCH", "/v1/vaults/"+v.ID, b.AccessToken, map[string]string{"name": renamed}), "new owner renames")

	for _, c := range []struct {
		who   string
		items []transferItem
	}{
		{"former owner (outgoing)", e.listTransfers(a.AccessToken, "outgoing")},
		{"new owner (incoming)", e.listTransfers(b.AccessToken, "incoming")},
	} {
		who := c.who
		it, ok := findTransfer(c.items, tr.ID)
		if !ok {
			t.Fatalf("%s: accepted transfer missing", who)
		}
		if it.Status != "accepted" || it.VaultName != origName {
			t.Fatalf("%s: transfer shows vault_name %q (status %s), want the name at transfer time %q", who, it.VaultName, it.Status, origName)
		}
	}

	var rs struct {
		ID        string
		VaultName string `json:"vault_name"`
	}
	e.must(200, e.do("GET", "/v1/restores/"+restoreID, a.AccessToken, nil), "former owner's restore").json(t, &rs)
	if rs.VaultName == renamed {
		t.Fatalf("former owner's restore shows the new owner's vault name %q", rs.VaultName)
	}
	var rl struct {
		Items []struct {
			ID        string
			VaultName string `json:"vault_name"`
		}
	}
	e.must(200, e.do("GET", "/v1/restores", a.AccessToken, nil), "former owner's restores").json(t, &rl)
	for _, it := range rl.Items {
		if it.ID == restoreID && it.VaultName == renamed {
			t.Fatalf("former owner's restore list shows the new owner's vault name %q", it.VaultName)
		}
	}
}
