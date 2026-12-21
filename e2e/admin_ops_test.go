//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/app"
)

// TestAdminDeleteProvider: only a provider that never held customer data or money can be deleted;
// its configuration goes, the owner's account and the audit trail stay.
func TestAdminDeleteProvider(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adminEmail, adm := e.newAdmin()

	// A fully onboarded, approved provider (storage, Stripe and Bitcoin secrets) with an empty tape
	// and a monthly verification, but no customers.
	p := e.makeProvider(adm, providerSpec{name: "E2E Delete " + hexs(3), country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true, bitcoin: map[string]string{"xpub": randomXpub(t)}})
	e.must(201, e.do("POST", "/v1/provider/tapes", p.Token, map[string]any{"label": "E2EDEL" + strings.ToUpper(hexs(3)), "generation": "LTO-9", "capacity_bytes": 18e12}), "tape")
	e.must(200, e.do("POST", "/v1/provider/verification", p.Token, map[string]any{"all_available": true}), "verification")
	var prov struct {
		ID         string
		PublicName string `json:"public_name"`
	}
	e.must(200, e.do("GET", "/admin/v1/providers/"+p.ID, adm, nil), "get").json(t, &prov)
	name := prov.PublicName

	// Not an admin -> 403 (the provider owner and a customer alike).
	cust, _ := e.register("delcust", nil)
	e.mustErr(403, "forbidden", e.do("DELETE", "/admin/v1/providers/"+p.ID, cust.AccessToken, map[string]string{"confirm_name": name}), "customer")
	e.mustErr(403, "forbidden", e.do("DELETE", "/admin/v1/providers/"+p.ID, p.Token, map[string]string{"confirm_name": name}), "owner")
	// Confirmation guard.
	e.mustErr(422, "validation_failed", e.do("DELETE", "/admin/v1/providers/"+p.ID, adm, nil), "no confirm_name")
	e.mustErr(422, "confirmation_mismatch", e.do("DELETE", "/admin/v1/providers/"+p.ID, adm, map[string]string{"confirm_name": strings.ToLower(name)}), "wrong confirm_name")
	e.must(200, e.do("GET", "/admin/v1/providers/"+p.ID, adm, nil), "still there after refusals")

	var out struct {
		Deleted          bool
		ProviderID       string `json:"provider_id"`
		OwnerEmail       string `json:"owner_email"`
		OwnerAccountKept bool   `json:"owner_account_kept"`
		TapesDeleted     int    `json:"tapes_deleted"`
		Verifications    int    `json:"verifications_deleted"`
	}
	e.must(200, e.do("DELETE", "/admin/v1/providers/"+p.ID, adm, map[string]string{"confirm_name": name}), "delete").json(t, &out)
	if !out.Deleted || out.ProviderID != p.ID || out.OwnerEmail != p.Email || !out.OwnerAccountKept || out.TapesDeleted != 1 || out.Verifications != 1 {
		t.Fatalf("delete result: %+v", out)
	}
	// Gone from every list and view.
	e.mustErr(404, "not_found", e.do("GET", "/admin/v1/providers/"+p.ID, adm, nil), "admin get after delete")
	if r := e.must(200, e.do("GET", "/admin/v1/providers?q="+p.ID, adm, nil), "admin list"); strings.Contains(string(r.body), p.ID) {
		t.Fatal("deleted provider still in the admin list")
	}
	e.must(404, e.do("GET", "/v1/providers/"+p.ID, "", nil), "public get")
	if r := e.must(200, e.do("GET", "/v1/providers", "", nil), "public list"); strings.Contains(string(r.body), p.ID) {
		t.Fatal("deleted provider still listed publicly")
	}
	e.mustErr(404, "not_found", e.do("DELETE", "/admin/v1/providers/"+p.ID, adm, map[string]string{"confirm_name": name}), "delete twice")
	// The owner's account stays and can sign in, now without a provider.
	var tk tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": p.Email, "password": "correct horse 1"}), "owner login").json(t, &tk)
	if tk.User.Provider != nil || tk.User.Email != p.Email {
		t.Fatalf("owner after delete: %+v", tk.User)
	}
	e.mustErr(404, "not_found", e.do("GET", "/v1/provider", tk.AccessToken, nil), "owner provider view")
	// Audit: the delete is recorded, earlier entries survive with the provider id in their details.
	var audit struct {
		Items []struct {
			Action     string
			TargetID   string  `json:"target_id"`
			ActorEmail *string `json:"actor_email"`
			Details    map[string]any
		}
	}
	e.must(200, e.do("GET", "/admin/v1/audit-log?target_type=provider&target_id="+p.ID, adm, nil), "audit").json(t, &audit)
	actions := map[string]bool{}
	for _, a := range audit.Items {
		actions[a.Action] = true
		if a.Action == "provider.delete" && (a.Details["public_name"] != name || a.Details["owner_email"] != p.Email ||
			a.Details["owner_user_id"] != tk.User.ID || a.ActorEmail == nil || *a.ActorEmail != adminEmail) {
			t.Fatalf("delete audit entry: %+v", a)
		}
	}
	if !actions["provider.delete"] || !actions["provider.approve"] {
		t.Fatalf("audit trail after delete: %+v", audit.Items)
	}
	var kept int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE details->>'provider_id' = $1 AND provider_id IS NULL`, p.ID).Scan(&kept)
	if kept < 2 {
		t.Fatalf("detached audit rows keeping the provider id: %d", kept)
	}

	// A provider with a customer's vault copy and a payment cannot be deleted.
	used := e.makeProvider(adm, providerSpec{name: "E2E InUse " + hexs(3), country: "DE", bucket: bucket2, staging: 40, archive: 3000,
		restore: map[string]int64{"h24": 4000}, downloadDays: 7, card: true})
	_, _ = e.createVault(cust.AccessToken, 1, 7, used.ID)
	var usedProv struct {
		PublicName string `json:"public_name"`
	}
	e.must(200, e.do("GET", "/admin/v1/providers/"+used.ID, adm, nil), "get used").json(t, &usedProv)
	r := e.do("DELETE", "/admin/v1/providers/"+used.ID, adm, map[string]string{"confirm_name": usedProv.PublicName})
	e.mustErr(409, "provider_in_use", r, "delete a provider with a vault copy")
	var er struct{ Error struct{ Message string } }
	r.json(t, &er)
	if !strings.Contains(er.Error.Message, "1 vault copies") || !strings.Contains(er.Error.Message, "1 payments") || !strings.Contains(er.Error.Message, "suspend") {
		t.Fatalf("in-use message: %q", er.Error.Message)
	}
	e.must(200, e.do("GET", "/admin/v1/providers/"+used.ID, adm, nil), "still present")

	// Through MCP: a fresh draft provider (registered as a provider, never submitted).
	draft, _ := e.register("deldraft", map[string]any{"provider": map[string]any{"public_name": "E2E Draft " + hexs(3), "country": "RO"}})
	_, tok, err := app.CreateMCPToken(ctx, e.pool, adminEmail, "e2e delete", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var dp struct {
		PublicName string `json:"public_name"`
	}
	e.mustTool(tok, "get_provider", map[string]any{"provider_id": draft.User.Provider.ID}, &dp)
	if text, isErr := e.mcpTool(tok, "delete_provider", map[string]any{"provider_id": draft.User.Provider.ID, "confirm_name": "nope"}); !isErr || !strings.Contains(text, "confirmation_mismatch") {
		t.Fatalf("MCP wrong name: %v %s", isErr, text)
	}
	if text, isErr := e.mcpTool(tok, "delete_provider", map[string]any{"provider_id": used.ID, "confirm_name": usedProv.PublicName}); !isErr || !strings.Contains(text, "provider_in_use") {
		t.Fatalf("MCP in use: %v %s", isErr, text)
	}
	e.mustTool(tok, "delete_provider", map[string]any{"provider_id": draft.User.Provider.ID, "confirm_name": dp.PublicName}, nil)
	var via string
	_ = e.pool.QueryRow(ctx, `SELECT details->>'via' FROM audit_log WHERE action = 'provider.delete' AND target_id = $1`, draft.User.Provider.ID).Scan(&via)
	if via != "mcp" {
		t.Fatalf("MCP delete audit via=%q", via)
	}
}

// mailsTo returns the text of every mailpit message to addr whose subject contains subj.
func mailsTo(t *testing.T, addr, subj string) []mailMsg {
	t.Helper()
	res, err := http.Get(mailpitURL + "/api/v1/search?limit=200&query=" + url.QueryEscape(`to:"`+addr+`"`))
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Messages []struct{ ID, Subject string }
	}
	_ = json.NewDecoder(res.Body).Decode(&list)
	res.Body.Close()
	var out []mailMsg
	for _, m := range list.Messages {
		if !strings.Contains(m.Subject, subj) {
			continue
		}
		mr, err := http.Get(mailpitURL + "/api/v1/message/" + m.ID)
		if err != nil {
			t.Fatal(err)
		}
		var msg struct{ Text string }
		_ = json.NewDecoder(mr.Body).Decode(&msg)
		mr.Body.Close()
		out = append(out, mailMsg{ID: m.ID, Subject: m.Subject, Text: msg.Text})
	}
	return out
}

// waitMails polls mailpit until n messages match (or the deadline) and returns them.
func waitMails(t *testing.T, addr, subj string, n int) []mailMsg {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		ms := mailsTo(t, addr, subj)
		if len(ms) >= n || time.Now().After(deadline) {
			return ms
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// mailFor picks the message that mentions a payment id.
func mailFor(t *testing.T, ms []mailMsg, paymentID string) mailMsg {
	t.Helper()
	for _, m := range ms {
		if strings.Contains(m.Text, paymentID) {
			return m
		}
	}
	t.Fatalf("no mail about payment %s among %d", paymentID, len(ms))
	return mailMsg{}
}

// TestPaymentNotifications: a paid payment mails every platform admin (plus ADMIN_NOTIFY_EMAILS)
// and the provider, exactly once, through every confirmation path; the provider mail carries no
// customer identity.
func TestPaymentNotifications(t *testing.T) {
	extra := randomEmail("notify-extra")
	e := setup(t, func(d *app.Deps) { d.Config.AdminNotifyEmails = []string{extra} })
	ctx := context.Background()
	adminEmail, adm := e.newAdmin()
	p := e.makeProvider(adm, providerSpec{name: "E2E Notify " + hexs(3), country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true, bitcoin: map[string]string{"xpub": randomXpub(t)}})
	var prov struct {
		PublicName string `json:"public_name"`
	}
	e.must(200, e.do("GET", "/admin/v1/providers/"+p.ID, adm, nil), "provider").json(t, &prov)
	cust, custEmail := e.register("notifycust", nil)
	tok := cust.AccessToken

	// 1) Card, confirmed through the mock gateway (clicked twice, polled, then the job runs twice).
	_, pays := e.createVault(tok, 1, 7, p.ID)
	card := e.payCard(tok, pays[0].ID)
	adminMails := waitMails(t, adminEmail, "New payment", 1)
	provMails := waitMails(t, p.Email, "You received a payment", 1)
	extraMails := waitMails(t, extra, "Plată nouă", 1)
	if len(adminMails) != 1 || len(provMails) != 1 || len(extraMails) != 1 {
		t.Fatalf("first payment mails: admin %d, provider %d, extra %d", len(adminMails), len(provMails), len(extraMails))
	}
	am := adminMails[0]
	for _, want := range []string{card.ID, "0.50 EUR", "card", "new vault copy", prov.PublicName, p.ID, custEmail, "New customer (first payment): yes"} {
		if !strings.Contains(am.Text, want) {
			t.Errorf("admin mail lacks %q:\n%s", want, am.Text)
		}
	}
	if !strings.Contains(am.Subject, "0.50 EUR") {
		t.Errorf("admin subject %q", am.Subject)
	}
	for _, want := range []string{card.ID, "Client nou (prima plată): da", custEmail} {
		if !strings.Contains(extraMails[0].Text, want) {
			t.Errorf("extra (ro) admin mail lacks %q:\n%s", want, extraMails[0].Text)
		}
	}
	pm := provMails[0]
	for _, want := range []string{card.ID, "0.50 EUR", "card", "new vault copy", "archive job"} {
		if !strings.Contains(pm.Text, want) {
			t.Errorf("provider mail lacks %q:\n%s", want, pm.Text)
		}
	}
	if strings.Contains(pm.Text, custEmail) || strings.Contains(pm.Subject, custEmail) || strings.Contains(pm.Text, "notifycust") {
		t.Fatalf("provider mail carries the customer's identity:\n%s", pm.Text)
	}
	// Again: confirmation, polls and jobs send nothing more.
	var c payment
	e.must(200, e.do("GET", "/v1/payments/"+card.ID, tok, nil), "poll").json(t, &c)
	e.postForm(card.CheckoutURL, url.Values{"action": {"pay"}})
	if err := e.srv.ConfirmPayment(ctx, card.ID, card.AmountCents, "EUR"); err != nil {
		t.Fatal(err)
	}
	runJobs(t, e)
	runJobs(t, e)
	time.Sleep(1500 * time.Millisecond)
	if a, pr := len(mailsTo(t, adminEmail, "New payment")), len(mailsTo(t, p.Email, "You received a payment")); a != 1 || pr != 1 {
		t.Fatalf("after re-confirming: admin %d, provider %d mails", a, pr)
	}
	var rows, sent, attempts int
	_ = e.pool.QueryRow(ctx, `SELECT count(*), count(sent_at), COALESCE(max(attempts), 0) FROM payment_notifications WHERE payment_id = $1`, card.ID).
		Scan(&rows, &sent, &attempts)
	if rows != 2 || sent != 2 || attempts != 1 {
		t.Fatalf("outbox: rows %d, sent %d, max attempts %d", rows, sent, attempts)
	}

	// 2) Bitcoin, confirmed on the (mock) chain: a returning customer.
	_, pays = e.createVault(tok, 1, 7, p.ID)
	e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "bitcoin")
	e.btcAction(pays[0].ID, url.Values{"action": {"seen"}})
	e.btcAction(pays[0].ID, url.Values{"action": {"confirm"}})
	if got := e.getPayment(tok, pays[0].ID); got.Status != "paid" {
		t.Fatalf("bitcoin payment: %s", got.Status)
	}
	am = mailFor(t, waitMails(t, adminEmail, "New payment", 2), pays[0].ID)
	if !strings.Contains(am.Text, "Bitcoin") || !strings.Contains(am.Text, "New customer (first payment): no") {
		t.Errorf("bitcoin admin mail:\n%s", am.Text)
	}
	pm = mailFor(t, waitMails(t, p.Email, "You received a payment", 2), pays[0].ID)
	if !strings.Contains(pm.Text, "Bitcoin") || strings.Contains(pm.Text, custEmail) {
		t.Errorf("bitcoin provider mail:\n%s", pm.Text)
	}

	// 3) Bitcoin underpaid -> needs_review -> accepted manually by the provider.
	_, pays = e.createVault(tok, 1, 7, p.ID)
	e.must(200, e.do("POST", "/v1/payments/"+pays[0].ID+"/method", tok, map[string]string{"method": "bitcoin"}), "bitcoin 2")
	e.btcAction(pays[0].ID, url.Values{"action": {"underpaid"}})
	e.btcAction(pays[0].ID, url.Values{"action": {"confirm"}})
	if got := e.getPayment(tok, pays[0].ID); got.Status != "needs_review" {
		t.Fatalf("underpaid: %s", got.Status)
	}
	var n int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM payment_notifications WHERE payment_id = $1`, pays[0].ID).Scan(&n)
	if n != 0 {
		t.Fatal("a payment in review was notified as paid")
	}
	e.must(200, e.do("POST", "/v1/provider/payments/"+pays[0].ID+"/accept", p.Token, map[string]string{"note": "topped up"}), "accept")
	pm = mailFor(t, waitMails(t, p.Email, "You received a payment", 3), pays[0].ID)
	if !strings.Contains(pm.Text, "Accepted manually") || !strings.Contains(pm.Text, "less than the quote") || strings.Contains(pm.Text, custEmail) {
		t.Errorf("accepted provider mail:\n%s", pm.Text)
	}
	mailFor(t, waitMails(t, adminEmail, "New payment", 3), pays[0].ID)
	runJobs(t, e)
	time.Sleep(time.Second)
	if a, pr := len(mailsTo(t, adminEmail, "New payment")), len(mailsTo(t, p.Email, "You received a payment")); a != 3 || pr != 3 {
		t.Fatalf("after three payments: admin %d, provider %d mails", a, pr)
	}
}

// NOTIFY_PAYMENTS=false: nothing is queued or sent.
func TestPaymentNotificationsDisabled(t *testing.T) {
	e := setup(t, func(d *app.Deps) {
		c := *d.Config
		c.NotifyPayments = false
		d.Config = &c
	})
	adminEmail, adm := e.newAdmin()
	p := e.makeProvider(adm, providerSpec{name: "E2E Quiet " + hexs(3), country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	cust, _ := e.register("quietcust", nil)
	_, pays := e.createVault(cust.AccessToken, 1, 7, p.ID)
	e.payCard(cust.AccessToken, pays[0].ID)
	runJobs(t, e)
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM payment_notifications WHERE payment_id = $1`, pays[0].ID).Scan(&n)
	time.Sleep(time.Second)
	if n != 0 || len(mailsTo(t, adminEmail, "New payment")) != 0 || len(mailsTo(t, p.Email, "You received a payment")) != 0 {
		t.Fatalf("notifications sent while disabled: rows %d", n)
	}
}
