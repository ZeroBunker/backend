//go:build integration

package e2e

import (
	"bytes"
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/storage"
)

func twoProviders(e *env, adm string) (provider, provider) {
	p1 := e.makeProvider(adm, providerSpec{name: "E2E Krakiun", country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true, bitcoin: map[string]string{"xpub": randomXpub(e.t)}})
	p2 := e.makeProvider(adm, providerSpec{name: "E2E Nordlicht", country: "DE", bucket: bucket2, staging: 40, archive: 3000,
		restore: map[string]int64{"h24": 4000, "d30": 800}, downloadDays: 14, card: true, bitcoin: map[string]string{"xpub": randomXpub(e.t)}})
	return p1, p2
}

// TestTwoProviderVault: a vault with copies at two providers, paid by card and by Bitcoin, uploaded
// once per copy, sealed into two archive jobs (each visible only to its provider), archived by both
// and restored from the second provider's copy, byte-identical.
func TestTwoProviderVault(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adm := e.admin()
	p1, p2 := twoProviders(e, adm)
	cust, custEmail := e.register("cust", nil)
	tok := cust.AccessToken

	// Platform limits and the public list.
	var plat struct {
		MaxProviders   int    `json:"max_providers_per_vault"`
		BitcoinEnabled bool   `json:"bitcoin_enabled"`
		Network        string `json:"network"`
	}
	e.must(200, e.do("GET", "/v1/platform", "", nil), "platform").json(t, &plat)
	if plat.MaxProviders < 2 || !plat.BitcoinEnabled || plat.Network != "testnet" {
		t.Fatalf("platform: %+v", plat)
	}
	pub := e.must(200, e.do("GET", "/v1/providers?sort=price", "", nil), "public providers")
	for _, id := range []string{p1.ID, p2.ID} {
		if !strings.Contains(string(pub.body), id) {
			t.Fatalf("approved provider %s not listed", id)
		}
	}
	for _, leak := range []string{"minioadmin", "rk_test", bucket1, "upub", "storage", "owner", "review_note"} {
		if strings.Contains(string(pub.body), leak) {
			t.Fatalf("public provider list leaks %q", leak)
		}
	}

	// 1 TB for 30 days at two providers: one payment per provider at its prices.
	v, pays := e.createVault(tok, 1000, 30, p1.ID, p2.ID)
	if v.Status != "pending_payment" || len(v.Copies) != 2 || len(pays) != 2 {
		t.Fatalf("create: %+v %+v", v, pays)
	}
	byProv := map[string]payment{}
	for _, p := range pays {
		byProv[p.ProviderID] = p
	}
	if byProv[p1.ID].AmountCents != 30*50+2500 || byProv[p2.ID].AmountCents != 30*40+3000 || byProv[p1.ID].Purpose != "vault" {
		t.Fatalf("per-provider prices: %+v", pays)
	}
	if v.Copies[0].Price.TotalCents+v.Copies[1].Price.TotalCents != 4000+4200 {
		t.Fatalf("copy price snapshots: %+v", v.Copies)
	}
	e.mustErr(409, "vault_not_open", e.do("POST", "/v1/vaults/"+v.ID+"/objects", tok, map[string]any{"kind": "data", "size": 10}), "upload before payment")

	// Copy 1 by card: the vault stays pending until every copy is paid.
	e.payCard(tok, byProv[p1.ID].ID)
	if got := e.getVault(tok, v.ID); got.Status != "pending_payment" {
		t.Fatalf("vault opened with one of two copies paid: %s", got.Status)
	}
	// Copy 2 by Bitcoin: quote rounded up, seen -> confirming -> confirmed -> paid.
	var q payment
	e.must(200, e.do("POST", "/v1/payments/"+byProv[p2.ID].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "choose bitcoin").json(t, &q)
	if q.Bitcoin == nil || q.Bitcoin.Rate != 9_000_000 || q.Bitcoin.AmountSats != ceilDiv(4200*100_000_000, 9_000_000) || !strings.HasPrefix(q.Bitcoin.Address, "2") {
		t.Fatalf("bitcoin quote: %+v", q.Bitcoin)
	}
	e.btcAction(q.ID, url.Values{"action": {"seen"}})
	if p := e.getPayment(tok, q.ID); p.Status != "confirming" {
		t.Fatalf("after seen: %s", p.Status)
	}
	if got := e.getVault(tok, v.ID); got.Status != "pending_payment" {
		t.Fatal("vault opened on an unconfirmed payment")
	}
	e.btcAction(q.ID, url.Values{"action": {"confirm"}})
	if p := e.getPayment(tok, q.ID); p.Status != "paid" || p.Bitcoin.Confirmations < 2 {
		t.Fatalf("after confirmations: %+v", p)
	}
	v = e.getVault(tok, v.ID)
	if v.Status != "open" || v.StagingExpiresAt == nil || v.Copies[0].Status != "open" || v.Copies[1].Status != "open" {
		t.Fatalf("vault after both payments: %+v", v)
	}
	// Confirming again changes nothing (idempotent).
	e.btcAction(q.ID, url.Values{"action": {"confirm_one"}})

	// Upload: one ciphertext, two destinations.
	big := randBytes(16<<20 + 12345)
	small := randBytes(4096)
	manifest := randBytes(777)
	bigID := e.uploadObject(tok, v.ID, "data", big)
	smallID := e.uploadObject(tok, v.ID, "data", small)
	_ = e.uploadObject(tok, v.ID, "manifest", randBytes(100)) // superseded
	manID := e.uploadObject(tok, v.ID, "manifest", manifest)
	originals := map[string][]byte{bigID: big, smallID: small, manID: manifest}
	var objs struct{ Items []object }
	e.must(200, e.do("GET", "/v1/vaults/"+v.ID+"/objects", tok, nil), "list objects").json(t, &objs)
	if len(objs.Items) != 3 || len(objs.Items[0].Copies) != 2 || objs.Items[0].Copies[1].Status != "complete" {
		t.Fatalf("objects: %+v", objs.Items)
	}
	var mf struct {
		ObjectID string `json:"object_id"`
		URL      string
	}
	e.must(200, e.do("GET", "/v1/vaults/"+v.ID+"/manifest", tok, nil), "manifest").json(t, &mf)
	if mf.ObjectID != manID || !bytes.Equal(download(t, mf.URL), manifest) {
		t.Fatal("manifest download mismatch")
	}
	// The same bytes are in both providers' buckets.
	for _, pid := range []string{p1.ID, p2.ID} {
		st, err := e.srv.ProviderStorage(ctx, pid)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := st.Head(ctx, storage.ObjectKey(v.ID, bigID)); err != nil || n != int64(len(big)) {
			t.Fatalf("object at provider %s: %d %v", pid, n, err)
		}
	}
	// Other users see nothing.
	bob, _ := e.register("bob", nil)
	e.must(404, e.do("GET", "/v1/vaults/"+v.ID, bob.AccessToken, nil), "foreign vault")
	e.must(404, e.do("GET", "/v1/payments/"+q.ID, bob.AccessToken, nil), "foreign payment")

	// Seal: free, immediate, one archive job per copy, each in its provider's queue.
	var sealed vault
	e.must(200, e.do("POST", "/v1/vaults/"+v.ID+"/seal", tok, nil), "seal").json(t, &sealed)
	wantBytes := int64(len(big) + len(small) + len(manifest))
	if sealed.Status != "sealed" || sealed.ArchiveBytes == nil || *sealed.ArchiveBytes != wantBytes {
		t.Fatalf("seal: %+v", sealed)
	}
	var rc struct{ Code string }
	e.must(200, e.do("POST", "/v1/vaults/"+v.ID+"/archive-code/reveal", tok, nil), "reveal").json(t, &rc)
	if !regexp.MustCompile(`^ZB-[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$`).MatchString(rc.Code) {
		t.Fatalf("bad code %q", rc.Code)
	}
	e.must(204, e.do("POST", "/v1/vaults/"+v.ID+"/archive-code/ack", tok, nil), "ack")

	type job struct {
		ID, Status string
		VaultID    string `json:"vault_id"`
		CopyID     string `json:"copy_id"`
	}
	jobOf := func(p provider) job {
		var jl struct{ Items []job }
		e.must(200, e.do("GET", "/v1/provider/archive-jobs?status=queued", p.Token, nil), "list jobs").json(t, &jl)
		var mine []job
		for _, j := range jl.Items {
			if j.VaultID == v.ID {
				mine = append(mine, j)
			}
		}
		if len(mine) != 1 {
			t.Fatalf("provider sees %d jobs of the vault, want exactly its own: %+v", len(mine), jl.Items)
		}
		return mine[0]
	}
	j1, j2 := jobOf(p1), jobOf(p2)
	if j1.CopyID == j2.CopyID {
		t.Fatal("both providers got the same copy")
	}
	// Provider scoping: another provider's job is not found, whatever the verb.
	e.must(404, e.do("GET", "/v1/provider/archive-jobs/"+j2.ID, p1.Token, nil), "foreign job")
	e.must(404, e.do("POST", "/v1/provider/archive-jobs/"+j2.ID+"/claim", p1.Token, nil), "claim foreign job")
	jobBody := e.must(200, e.do("GET", "/v1/provider/archive-jobs/"+j1.ID, p1.Token, nil), "own job")
	if strings.Contains(string(jobBody.body), custEmail) || strings.Contains(string(jobBody.body), v.Name) {
		t.Fatal("archive job leaks the customer's email or vault name")
	}

	archive := func(p provider, j job) string {
		var tape struct{ ID string }
		label := "E2E" + strings.ToUpper(hexs(4))
		e.must(201, e.do("POST", "/v1/provider/tapes", p.Token, map[string]any{"label": label, "generation": "LTO-9", "capacity_bytes": 18e12, "location": "Rack A"}), "tape").json(t, &tape)
		e.mustErr(409, "label_taken", e.do("POST", "/v1/provider/tapes", p.Token, map[string]any{"label": label, "generation": "LTO-9", "capacity_bytes": 18e12}), "dup label")
		e.must(200, e.do("POST", "/v1/provider/archive-jobs/"+j.ID+"/claim", p.Token, nil), "claim")
		var dl struct {
			Items []struct{ ID, URL, Sha256 string }
		}
		e.must(200, e.do("GET", "/v1/provider/archive-jobs/"+j.ID+"/objects", p.Token, nil), "job objects").json(t, &dl)
		if len(dl.Items) != 3 {
			t.Fatalf("job objects: %d", len(dl.Items))
		}
		for _, it := range dl.Items {
			if !bytes.Equal(download(t, it.URL), originals[it.ID]) || it.Sha256 != sum(originals[it.ID]) {
				t.Fatalf("job object %s mismatch", it.ID)
			}
		}
		// A tape of another provider is unknown here.
		e.must(200, e.do("POST", "/v1/provider/archive-jobs/"+j.ID+"/complete", p.Token, map[string]any{
			"tapes": []map[string]any{{"tape_id": tape.ID, "position": "file 1", "notes": "e2e"}}, "verified": true}), "complete job")
		return label
	}
	// A foreign tape is refused.
	var t2 struct{ ID string }
	e.must(201, e.do("POST", "/v1/provider/tapes", p2.Token, map[string]any{"label": "E2EX" + strings.ToUpper(hexs(3)), "generation": "LTO-8", "capacity_bytes": 12e12}), "p2 tape").json(t, &t2)
	e.must(404, e.do("GET", "/v1/provider/tapes/"+t2.ID, p1.Token, nil), "foreign tape")
	e.must(200, e.do("POST", "/v1/provider/archive-jobs/"+j1.ID+"/claim", p1.Token, nil), "claim j1")
	e.mustErr(422, "unknown_tape", e.do("POST", "/v1/provider/archive-jobs/"+j1.ID+"/complete", p1.Token, map[string]any{
		"tapes": []map[string]any{{"tape_id": t2.ID}}}), "complete with foreign tape")

	label1 := archive(p1, j1)
	if got := e.getVault(tok, v.ID); got.Status != "sealed" {
		t.Fatalf("vault archived with one of two copies on tape: %s", got.Status)
	}
	label2 := archive(p2, j2)
	v = e.getVault(tok, v.ID)
	if v.Status != "archived" || v.Copies[0].Status != "archived" || len(v.Copies[1].Tapes) != 1 {
		t.Fatalf("vault after both archives: %+v", v)
	}
	// The admin vault detail shows the tape copies of its done archive jobs, like the provider's job list.
	var ad struct {
		ArchiveJobs []struct {
			ID, Status string
			Tapes      []struct {
				TapeLabel string `json:"tape_label"`
				Position  string
			}
		} `json:"archive_jobs"`
	}
	adBody := e.must(200, e.do("GET", "/admin/v1/vaults/"+v.ID, adm, nil), "admin vault detail")
	adBody.json(t, &ad)
	wantLabels := map[string]string{j1.ID: label1, j2.ID: label2}
	if len(ad.ArchiveJobs) != 2 {
		t.Fatalf("admin vault detail: %d archive jobs, want 2", len(ad.ArchiveJobs))
	}
	for _, aj := range ad.ArchiveJobs {
		if aj.Status != "done" || len(aj.Tapes) != 1 || aj.Tapes[0].TapeLabel != wantLabels[aj.ID] || aj.Tapes[0].Position != "file 1" {
			t.Fatalf("admin archive job %s: status %s tapes %+v, want the tape %s", aj.ID, aj.Status, aj.Tapes, wantLabels[aj.ID])
		}
	}
	for _, leak := range []string{"secret", "access_key", "stripe"} {
		if strings.Contains(strings.ToLower(string(adBody.body)), leak) {
			t.Fatalf("admin vault detail mentions %q", leak)
		}
	}
	if _, ok := findMail(t, custEmail, "is on tape"); !ok {
		t.Fatal("no archived email")
	}
	// Staging data left both buckets; the manifest stays.
	for _, pid := range []string{p1.ID, p2.ID} {
		st, _ := e.srv.ProviderStorage(ctx, pid)
		if _, err := st.Head(ctx, storage.ObjectKey(v.ID, bigID)); err != storage.ErrNotFound {
			t.Fatalf("data object still in provider %s bucket: %v", pid, err)
		}
		if _, err := st.Head(ctx, storage.ObjectKey(v.ID, manID)); err != nil {
			t.Fatalf("manifest gone from provider %s: %v", pid, err)
		}
	}

	// Restore from the second provider's copy.
	var lk struct {
		Vault  struct{ ID string }
		Copies []struct {
			ID, CopyID string
			Provider   struct{ ID string }
			Available  bool
			Prices     map[string]int64 `json:"restore_prices_cents"`
		}
	}
	e.must(200, e.do("POST", "/v1/restores/lookup", tok, map[string]string{"code": strings.ToLower(rc.Code)}), "lookup").json(t, &lk)
	if lk.Vault.ID != v.ID || len(lk.Copies) != 2 {
		t.Fatalf("lookup: %+v", lk)
	}
	copy2 := ""
	for _, c := range lk.Copies {
		if c.Provider.ID == p2.ID {
			copy2 = c.ID
			if _, ok := c.Prices["h24"]; !ok || c.Prices["d7"] != 0 {
				t.Fatalf("p2 restore tiers: %+v", c.Prices)
			}
		}
	}
	e.mustErr(422, "restore_speed_unavailable", e.do("POST", "/v1/restores", tok, map[string]any{"vault_id": v.ID, "code": rc.Code, "copy_id": copy2, "speed": "d7"}), "tier not offered by p2")
	e.mustErr(403, "invalid_code", e.do("POST", "/v1/restores", tok, map[string]any{"vault_id": v.ID, "code": "ZB-0000-0000-0000-0000", "copy_id": copy2, "speed": "h24"}), "wrong code")
	var cr struct {
		Restore struct {
			ID, Status  string
			VaultCopyID string `json:"vault_copy_id"`
			Provider    struct{ ID string }
		}
		Payment payment
	}
	e.must(201, e.do("POST", "/v1/restores", tok, map[string]any{"vault_id": v.ID, "code": rc.Code, "copy_id": copy2, "speed": "h24"}), "create restore").json(t, &cr)
	if cr.Payment.ProviderID != p2.ID || cr.Restore.VaultCopyID != copy2 || cr.Payment.AmountCents != 50 || cr.Restore.Provider.ID != p2.ID {
		t.Fatalf("restore: %+v", cr)
	}
	e.payCard(tok, cr.Payment.ID)
	rid := cr.Restore.ID
	e.must(404, e.do("GET", "/v1/provider/restore-jobs/"+rid, p1.Token, nil), "restore job of another provider")
	e.must(404, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/claim", p1.Token, nil), "claim foreign restore")
	e.must(200, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/claim", p2.Token, nil), "claim restore")
	for _, oid := range []string{bigID, smallID} {
		data := originals[oid]
		var up struct {
			PartSize  int64 `json:"part_size"`
			PartCount int   `json:"part_count"`
		}
		e.must(200, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/objects/"+oid+"/upload", p2.Token, nil), "restore upload").json(t, &up)
		nums := []int{}
		for i := 1; i <= up.PartCount; i++ {
			nums = append(nums, i)
		}
		var pu struct{ URLs []partURL }
		e.must(200, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/objects/"+oid+"/parts", p2.Token, map[string]any{"part_numbers": nums}), "restore parts").json(t, &pu)
		parts := putParts(t, pu.URLs, data, up.PartSize)
		e.must(200, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/objects/"+oid+"/complete", p2.Token, map[string]any{"parts": parts, "sha256": sum(data)}), "restore complete")
	}
	e.must(200, e.do("POST", "/v1/provider/restore-jobs/"+rid+"/ready", p2.Token, nil), "ready")
	var ro struct {
		Items []struct{ ID, URL string }
	}
	e.must(200, e.do("GET", "/v1/restores/"+rid+"/objects", tok, nil), "restore objects").json(t, &ro)
	if len(ro.Items) != 3 {
		t.Fatalf("restore objects: %d", len(ro.Items))
	}
	for _, it := range ro.Items {
		if !strings.Contains(it.URL, bucket2) {
			t.Fatalf("restore served from the wrong bucket: %s", it.URL)
		}
		if !bytes.Equal(download(t, it.URL), originals[it.ID]) {
			t.Fatalf("restored object %s is not byte-identical", it.ID)
		}
	}
	var rs struct {
		Status            string
		DownloadExpiresAt time.Time `json:"download_expires_at"`
	}
	e.must(200, e.do("GET", "/v1/restores/"+rid, tok, nil), "restore").json(t, &rs)
	if rs.Status != "ready" || rs.DownloadExpiresAt.Sub(time.Now()) < 13*24*time.Hour {
		t.Fatalf("restore ready, 14 download days at p2: %+v", rs)
	}

	// Stats and payments are per provider.
	var st struct {
		HostedBytes   int64 `json:"hosted_bytes"`
		IncomeByMonth []struct {
			AmountCents int64 `json:"amount_cents"`
		} `json:"income_by_month"`
	}
	e.must(200, e.do("GET", "/v1/provider/stats", p2.Token, nil), "stats").json(t, &st)
	if st.HostedBytes != wantBytes || len(st.IncomeByMonth) != 1 || st.IncomeByMonth[0].AmountCents != 4200+50 {
		t.Fatalf("p2 stats: %+v", st)
	}
	pl := e.must(200, e.do("GET", "/v1/provider/payments", p1.Token, nil), "p1 payments")
	if strings.Contains(string(pl.body), cr.Payment.ID) || strings.Contains(string(pl.body), q.ID) || strings.Contains(string(pl.body), custEmail) {
		t.Fatal("provider 1 sees provider 2's payments or the customer's email")
	}
	e.must(404, e.do("GET", "/v1/provider/payments/"+q.ID, p1.Token, nil), "foreign payment")
	e.must(404, e.do("POST", "/v1/provider/payments/"+q.ID+"/accept", p1.Token, nil), "accept foreign payment")
}

func hexs(n int) string {
	const h = "0123456789abcdef"
	b := randBytes(n)
	out := make([]byte, n)
	for i := range b {
		out[i] = h[int(b[i])%16]
	}
	return string(out)
}

// TestBitcoinNeedsReview: an underpaid Bitcoin payment never auto-confirms; its provider accepts
// it (audited) and a later confirmation does not credit twice. Single-address mode takes one open
// payment at a time.
func TestBitcoinNeedsReview(t *testing.T) {
	e := setup(t)
	adm := e.admin()
	p := e.makeProvider(adm, providerSpec{name: "E2E BTC", country: "CZ", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, bitcoin: map[string]string{"xpub": randomXpub(t)}})
	other := e.makeProvider(adm, providerSpec{name: "E2E Other", country: "AT", bucket: bucket2, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	cust, custEmail := e.register("btc", nil)
	tok := cust.AccessToken
	v, pays := e.createVault(tok, 1, 7, p.ID)
	if !equalSet(pays[0].MethodsAvailable, "bitcoin") {
		t.Fatalf("methods: %v", pays[0].MethodsAvailable)
	}
	e.mustErr(422, "method_unavailable", e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "card"}), "card not offered")
	var q payment
	e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "bitcoin").json(t, &q)
	if q.AmountCents != 50 || q.Bitcoin.AmountSats != ceilDiv(50*100_000_000, 9_000_000) {
		t.Fatalf("minimum charge quote: %+v", q)
	}
	e.btcAction(q.ID, url.Values{"action": {"underpaid"}})
	e.btcAction(q.ID, url.Values{"action": {"confirm"}})
	got := e.getPayment(tok, q.ID)
	if got.Status != "needs_review" || got.Bitcoin.ReceivedSats != q.Bitcoin.AmountSats/2 {
		t.Fatalf("underpaid: %+v", got)
	}
	if e.getVault(tok, v.ID).Status != "pending_payment" {
		t.Fatal("underpaid payment opened the vault")
	}
	e.mustErr(409, "payment_in_progress", e.do("POST", "/v1/payments/"+q.ID+"/method", tok, map[string]string{"method": "bitcoin"}), "re-quote during review")
	// Only its own provider can decide.
	e.must(404, e.do("POST", "/v1/provider/payments/"+q.ID+"/accept", other.Token, nil), "other provider accept")
	var list struct {
		Items []struct {
			ID           string
			ReviewReason *string `json:"review_reason"`
		}
	}
	lb := e.must(200, e.do("GET", "/v1/provider/payments?status=needs_review", p.Token, nil), "review list")
	lb.json(t, &list)
	if len(list.Items) != 1 || list.Items[0].ID != q.ID || list.Items[0].ReviewReason == nil || *list.Items[0].ReviewReason != "underpaid" {
		t.Fatalf("review list: %s", lb.body)
	}
	if strings.Contains(string(lb.body), custEmail) {
		t.Fatal("provider payment list leaks the customer email")
	}
	e.must(200, e.do("POST", "/v1/provider/payments/"+q.ID+"/accept", p.Token, nil), "accept")
	e.mustErr(409, "invalid_state", e.do("POST", "/v1/provider/payments/"+q.ID+"/accept", p.Token, nil), "accept twice")
	if got := e.getPayment(tok, q.ID); got.Status != "paid" {
		t.Fatalf("after accept: %s", got.Status)
	}
	if e.getVault(tok, v.ID).Status != "open" {
		t.Fatal("vault not open after accept")
	}
	// A late top-up after the accept changes nothing.
	e.btcAction(q.ID, url.Values{"action": {"seen"}})
	e.btcAction(q.ID, url.Values{"action": {"confirm"}})
	if got := e.getPayment(tok, q.ID); got.Status != "paid" {
		t.Fatalf("double credit path changed the payment: %s", got.Status)
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = 'payment.accept' AND target_id = $1`, q.ID).Scan(&n)
	if n != 1 {
		t.Fatalf("accept audited %d times", n)
	}

	// Rejected: needs_review -> failed.
	_, pays2 := e.createVault(tok, 1, 7, p.ID)
	e.must(200, e.do("POST", "/v1/payments/"+pays2[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "bitcoin 2")
	e.btcAction(pays2[0].ID, url.Values{"action": {"underpaid"}})
	e.must(200, e.do("POST", "/v1/provider/payments/"+pays2[0].ID+"/reject", p.Token, map[string]string{"note": "refunded on-chain"}), "reject")
	if got := e.getPayment(tok, pays2[0].ID); got.Status != "failed" {
		t.Fatalf("after reject: %s", got.Status)
	}

	// Single-address mode: one open Bitcoin payment per provider at a time.
	sa := e.makeProvider(adm, providerSpec{name: "E2E Single", country: "PL", bucket: bucket2, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, bitcoin: map[string]string{"address": randomAddress(t)}})
	_, a := e.createVault(tok, 1, 7, sa.ID)
	_, b := e.createVault(tok, 1, 7, sa.ID)
	e.must(200, e.do("POST", "/v1/payments/"+a[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "first single-address quote")
	e.mustErr(409, "bitcoin_address_busy", e.do("POST", "/v1/payments/"+b[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "second quote")
}

func equalSet(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestPendingVaultCopies: retry a failed payment, drop an unpaid copy (the vault opens when the
// rest is paid), never the last copy; extension needs one payment per copy.
func TestPendingVaultCopies(t *testing.T) {
	e := setup(t)
	adm := e.admin()
	p1, p2 := twoProviders(e, adm)
	cust, _ := e.register("pend", nil)
	tok := cust.AccessToken
	v, pays := e.createVault(tok, 1, 7, p1.ID, p2.ID)
	var c2 payment
	e.must(200, e.do("POST", "/v1/payments/"+pays[1].ID+"/method", tok, map[string]string{"method": "card"}), "card 2").json(t, &c2)
	e.postForm(c2.CheckoutURL, url.Values{"action": {"fail"}})
	if p := e.getPayment(tok, c2.ID); p.Status != "failed" {
		t.Fatalf("failed card: %s", p.Status)
	}
	// Retry on the same payment id.
	e.must(200, e.do("POST", "/v1/payments/"+c2.ID+"/method", tok, map[string]string{"method": "card"}), "retry")
	if p := e.getPayment(tok, c2.ID); p.Status != "pending" {
		t.Fatalf("retried: %s", p.Status)
	}
	e.payCard(tok, pays[0].ID)
	e.mustErr(409, "copy_paid", e.do("DELETE", "/v1/vaults/"+v.ID+"/copies/"+*pays[0].VaultCopyID, tok, nil), "drop a paid copy")
	var dropped vault
	e.must(200, e.do("DELETE", "/v1/vaults/"+v.ID+"/copies/"+*pays[1].VaultCopyID, tok, nil), "drop unpaid copy").json(t, &dropped)
	if dropped.Status != "open" {
		t.Fatalf("vault not opened after dropping the unpaid copy: %+v", dropped)
	}
	if p := e.getPayment(tok, c2.ID); p.Status != "expired" {
		t.Fatalf("dropped copy's payment: %s", p.Status)
	}
	// Extension: one payment per open copy.
	var ext struct {
		Extension struct{ ID, Status string }
		Payments  []payment
	}
	e.must(200, e.do("POST", "/v1/vaults/"+v.ID+"/extend", tok, map[string]int{"days": 3}), "extend").json(t, &ext)
	if len(ext.Payments) != 1 || ext.Payments[0].Purpose != "staging_extend" || ext.Extension.Status != "pending" {
		t.Fatalf("extend: %+v", ext)
	}
	before := e.getVault(tok, v.ID).StagingExpiresAt
	e.payCard(tok, ext.Payments[0].ID)
	after := e.getVault(tok, v.ID).StagingExpiresAt
	if after.Sub(*before) != 3*24*time.Hour {
		t.Fatalf("extension: %v -> %v", before, after)
	}

	v2, pays2 := e.createVault(tok, 1, 7, p1.ID)
	e.mustErr(409, "last_copy", e.do("DELETE", "/v1/vaults/"+v2.ID+"/copies/"+*pays2[0].VaultCopyID, tok, nil), "drop last copy")
	e.must(204, e.do("DELETE", "/v1/vaults/"+v2.ID, tok, nil), "delete pending vault")
	// Validation.
	e.mustErr(422, "validation_failed", e.do("POST", "/v1/vaults", tok, map[string]any{"name": "x", "quota_gb": 1, "period_days": 7, "key_mode": "age",
		"recipient": randomRecipient(), "provider_ids": []string{p1.ID, p1.ID}}), "duplicate providers")
	e.mustErr(422, "validation_failed", e.do("POST", "/v1/vaults", tok, map[string]any{"name": "x", "quota_gb": 1, "period_days": 7, "key_mode": "age",
		"recipient": randomRecipient(), "provider_ids": []string{}}), "no provider")
}
