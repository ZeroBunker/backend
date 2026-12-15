//go:build integration

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/storage"
)

// TestAccountDeletionTwoProviders: a customer with copies at two providers deletes the account:
// each provider's staging is purged with that provider's credentials, tape copies are orphaned.
// A provider owner with hosted copies cannot delete the account (provider_has_copies).
func TestAccountDeletionTwoProviders(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	p1, p2 := twoProviders(e, adm)
	cust, email := e.register("del", nil)
	tok := cust.AccessToken
	open := e.openSealedVault(tok, false, p1.ID, p2.ID)
	arch := e.openSealedVault(tok, true, p1.ID, p2.ID)
	e.archiveCopy(p1, arch.ID)
	_, pend := e.createVault(tok, 1, 7, p1.ID, p2.ID)
	var objs struct{ Items []object }
	e.must(200, e.do("GET", "/v1/vaults/"+open.ID+"/objects", tok, nil), "objects").json(t, &objs)

	var pv struct {
		Deletable         bool
		ProviderHasCopies bool `json:"provider_has_copies"`
		Vaults            int
		PendingPayments   int `json:"pending_payments"`
	}
	e.must(200, e.do("GET", "/v1/me/deletion-preview", tok, nil), "preview").json(t, &pv)
	if !pv.Deletable || pv.Vaults != 3 || pv.PendingPayments != 2 {
		t.Fatalf("preview: %+v", pv)
	}
	e.mustErr(422, "invalid_credentials", e.do("POST", "/v1/me/delete", tok, map[string]string{"password": "wrong password"}), "wrong password")
	e.must(204, e.do("POST", "/v1/me/delete", tok, map[string]string{"password": "correct horse 1"}), "delete")
	e.mustErr(401, "invalid_token", e.do("GET", "/v1/me", tok, nil), "token after delete")
	if _, ok := findMail(t, email, "was deleted"); !ok {
		t.Fatal("no deletion email")
	}
	// Staging purged in both providers' buckets.
	for _, pid := range []string{p1.ID, p2.ID} {
		st, err := e.srv.ProviderStorage(ctx, pid)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range objs.Items {
			if _, err := st.Head(ctx, storage.ObjectKey(open.ID, o.ID)); err != storage.ErrNotFound {
				t.Fatalf("object %s still at provider %s: %v", o.ID, pid, err)
			}
		}
	}
	var purged, orphaned, cancelled int
	_ = e.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM vault_copies WHERE vault_id = ANY($1::uuid[]) AND purged_at IS NOT NULL),
		(SELECT count(*) FROM tape_copies WHERE vault_id = $2 AND orphaned_at IS NOT NULL),
		(SELECT count(*) FROM archive_jobs WHERE vault_id = $2 AND status = 'cancelled' AND cancel_reason = 'account_deleted')`,
		[]string{open.ID, arch.ID}, arch.ID).Scan(&purged, &orphaned, &cancelled)
	if purged != 4 || orphaned != 1 || cancelled != 1 {
		t.Fatalf("purged copies %d (want 4), orphaned tape copies %d (want 1), cancelled jobs %d (want 1)", purged, orphaned, cancelled)
	}
	var ps string
	_ = e.pool.QueryRow(ctx, `SELECT status FROM payments WHERE id = $1`, pend[0].ID).Scan(&ps)
	if ps != "expired" {
		t.Fatalf("pending payment after deletion: %s", ps)
	}
	// The orphaned copy shows to its provider without the customer.
	cl := e.must(200, e.do("GET", "/v1/provider/copies", p1.Token, nil), "copies")
	if strings.Contains(string(cl.body), email) || !strings.Contains(string(cl.body), `"orphaned":true`) {
		t.Fatalf("provider copy list after deletion: %s", cl.body)
	}

	// A provider owner hosting copies cannot delete the account.
	cust2, _ := e.register("del2", nil)
	e.openSealedVault(cust2.AccessToken, false, p2.ID)
	e.must(200, e.do("GET", "/v1/me/deletion-preview", p2.Token, nil), "provider preview").json(t, &pv)
	if pv.Deletable || !pv.ProviderHasCopies {
		t.Fatalf("provider preview: %+v", pv)
	}
	e.mustErr(409, "provider_has_copies", e.do("POST", "/v1/me/delete", p2.Token, map[string]string{"password": "correct horse 1"}), "provider with copies")
	// One without hosted copies can; its provider is retired and its secrets wiped.
	fresh, _ := e.register("del3", map[string]any{"account_type": "provider"})
	e.must(204, e.do("POST", "/v1/me/delete", fresh.AccessToken, map[string]string{"password": "correct horse 1"}), "provider without copies")
	var deletedAt *time.Time
	var enc []byte
	_ = e.pool.QueryRow(ctx, `SELECT deleted_at, storage_secret_key_enc FROM providers WHERE id = $1`, fresh.User.Provider.ID).Scan(&deletedAt, &enc)
	if deletedAt == nil || enc != nil {
		t.Fatal("retired provider not wiped")
	}
}
