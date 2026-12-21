//go:build integration

package e2e

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/app"
)

type adminProv struct {
	ID               string
	Status           string
	PublicName       string   `json:"public_name"`
	Country          string   `json:"country"`
	Languages        []string `json:"languages"`
	Description      string   `json:"description"`
	ContactEmail     string   `json:"contact_email"`
	ContactPhone     string   `json:"contact_phone"`
	OwnerUserID      string   `json:"owner_user_id"`
	OwnerEmail       string   `json:"owner_email"`
	MissingForSubmit []string `json:"missing_for_submit"`
	Pricing          struct {
		Staging *int64 `json:"staging_rate_cents_per_tb_day"`
		Archive *int64 `json:"archive_rate_cents_per_tb"`
		Restore struct {
			D7 *int64 `json:"d7"`
		} `json:"restore_rates_cents_per_tb"`
	}
	Storage struct {
		Configured bool
		Endpoint   *string
	}
	Owner struct {
		ID, Email     string
		EmailVerified bool `json:"email_verified"`
	}
	Usage struct {
		Vaults      int64 `json:"vaults"`
		VaultCopies int64 `json:"vault_copies"`
		Payments    int64 `json:"payments"`
	}
	DeleteBlockers []string `json:"delete_blockers"`
	Activity       []struct {
		Action  string
		Details map[string]any
	}
	OwnerCreated  bool `json:"owner_created"`
	SetupMailSent bool `json:"setup_mail_sent"`
}

func profileBody(ownerEmail, name string) map[string]any {
	return map[string]any{"owner_email": ownerEmail, "owner_locale": "ro", "public_name": name, "country": "ro",
		"languages": []string{"ro", "en"}, "description": "Admin-created tape provider", "contact_phone": "+40 712 345 678",
		"pricing": map[string]any{"staging_rate_cents_per_tb_day": 45, "archive_rate_cents_per_tb": 2200,
			"restore_rates_cents_per_tb": map[string]any{"d7": 900}, "restore_download_days": 7}}
}

// TestAdminCreateAndEditProvider: platform admins add providers directly (creating the owner
// account if needed) and edit their public profile with the provider's own validation rules;
// credentials stay provider-owned.
func TestAdminCreateAndEditProvider(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	adminEmail, adm := e.newAdmin()
	cust, custEmail := e.register("apcust", nil)

	// Only platform admins.
	e.mustErr(403, "forbidden", e.do("POST", "/admin/v1/providers", cust.AccessToken, profileBody(randomEmail("x"), "Nope")), "customer create")
	e.mustErr(401, "unauthorized", e.do("POST", "/admin/v1/providers", "", profileBody(randomEmail("x"), "Nope")), "anonymous create")

	// Validation: the same rules as PUT /v1/provider; credentials and unknown fields refused.
	newEmail := randomEmail("adminprov")
	bad := func(mut func(map[string]any)) map[string]any {
		b := profileBody(newEmail, "E2E Admin Prov "+hexs(3))
		mut(b)
		return b
	}
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) { delete(b, "owner_email") })), "no owner_email")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) { b["owner_email"] = "not-an-email" })), "bad owner_email")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) { b["country"] = "Romania" })), "bad country")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) { b["public_name"] = "X" })), "short name")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) {
		b["pricing"] = map[string]any{"staging_rate_cents_per_tb_day": 45}
	})), "incomplete pricing")
	e.mustErr(422, "field_not_editable", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) {
		b["storage"] = map[string]any{"endpoint": "http://localhost:9000", "access_key": "a", "secret_key": "b"}
	})), "storage credentials")
	e.mustErr(422, "validation_failed", e.do("POST", "/admin/v1/providers", adm, bad(func(b map[string]any) { b["bogus"] = 1 })), "unknown field")
	var n int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = $1`, newEmail).Scan(&n)
	if n != 0 {
		t.Fatal("a refused create left a user behind")
	}

	// A new e-mail: the owner account is created (unverified, no usable password) and mailed a code.
	name := "E2E Admin Prov " + hexs(3)
	var p adminProv
	e.must(201, e.do("POST", "/admin/v1/providers", adm, profileBody(newEmail, name)), "create").json(t, &p)
	if p.Status != "draft" || p.PublicName != name || p.Country != "RO" || !slices.Equal(p.Languages, []string{"ro", "en"}) ||
		p.ContactEmail != newEmail || p.ContactPhone != "+40 712 345 678" || p.Pricing.Staging == nil || *p.Pricing.Staging != 45 ||
		!p.OwnerCreated || !p.SetupMailSent || p.OwnerEmail != newEmail || p.Owner.Email != newEmail || p.Owner.EmailVerified ||
		!slices.Equal(p.MissingForSubmit, []string{"storage", "payments"}) || p.Storage.Configured || len(p.DeleteBlockers) != 0 {
		t.Fatalf("created: %+v", p)
	}
	if len(p.Activity) != 1 || p.Activity[0].Action != "provider.create_by_admin" || p.Activity[0].Details["owner_created"] != true {
		t.Fatalf("activity: %+v", p.Activity)
	}
	// The unusable password does not work; the mailed code sets one (and verifies the e-mail).
	e.mustErr(401, "invalid_credentials", e.do("POST", "/v1/auth/login", "", map[string]string{"email": newEmail, "password": ""}), "empty password")
	code := mailCode(t, newEmail, "furnizor ZeroBunker a fost creat")
	m, _ := findMail(t, newEmail, "furnizor ZeroBunker a fost creat")
	if !strings.Contains(m.Text, "Am uitat parola") || !strings.Contains(m.Text, name) {
		t.Fatalf("set-up mail: %s", m.Text)
	}
	e.must(204, e.do("POST", "/v1/auth/password/reset", "", map[string]string{"email": newEmail, "token": code, "password": "owner password 1"}), "set password")
	var ownerTk tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": newEmail, "password": "owner password 1"}), "owner login").json(t, &ownerTk)
	if ownerTk.User.Provider == nil || ownerTk.User.Provider.ID != p.ID || !ownerTk.User.EmailVerified || ownerTk.User.Role != "user" {
		t.Fatalf("owner: %+v", ownerTk.User)
	}
	// The owner sees the provider as its own and continues onboarding in the app.
	var own adminProv
	e.must(200, e.do("GET", "/v1/provider", ownerTk.AccessToken, nil), "owner provider").json(t, &own)
	if own.ID != p.ID || own.PublicName != name {
		t.Fatalf("owner view: %+v", own)
	}

	// Duplicate (the account owns a provider) -> 409; admins cannot own one.
	e.mustErr(409, "provider_exists", e.do("POST", "/admin/v1/providers", adm, profileBody(newEmail, "Other Name")), "duplicate")
	e.mustErr(409, "owner_is_admin", e.do("POST", "/admin/v1/providers", adm, profileBody(adminEmail, "Admin Owned")), "admin owner")

	// An existing account without a provider: attached to it, no account created, a notice mailed.
	var p2 adminProv
	e.must(201, e.do("POST", "/admin/v1/providers", adm, map[string]any{"owner_email": strings.ToUpper(custEmail)}), "existing user").json(t, &p2)
	if p2.OwnerCreated || p2.OwnerUserID != cust.User.ID || p2.Status != "draft" || p2.PublicName != "" || p2.ContactEmail != custEmail ||
		!slices.Contains(p2.MissingForSubmit, "profile") {
		t.Fatalf("existing owner: %+v", p2)
	}
	if _, ok := findMail(t, custEmail, "a provider was added to your account"); !ok {
		t.Fatal("no notice mailed to the existing owner")
	}

	// Audit of the create.
	var audit struct {
		Items []struct {
			Action     string
			ActorEmail *string `json:"actor_email"`
			Details    map[string]any
		}
	}
	e.must(200, e.do("GET", "/admin/v1/audit-log?action=provider.create_by_admin&target_id="+p.ID, adm, nil), "audit").json(t, &audit)
	if len(audit.Items) != 1 || audit.Items[0].ActorEmail == nil || *audit.Items[0].ActorEmail != adminEmail ||
		audit.Items[0].Details["owner_email"] != newEmail || audit.Items[0].Details["owner_created"] != true {
		t.Fatalf("create audit: %+v", audit.Items)
	}

	// ---- edit ----
	path := "/admin/v1/providers/" + p.ID
	e.mustErr(403, "forbidden", e.do("PATCH", path, ownerTk.AccessToken, map[string]any{"description": "x"}), "owner via admin API")
	e.mustErr(404, "not_found", e.do("PATCH", "/admin/v1/providers/00000000-0000-0000-0000-000000000000", adm, map[string]any{"description": "x"}), "unknown id")
	e.mustErr(422, "validation_failed", e.do("PATCH", path, adm, map[string]any{}), "empty patch")
	e.mustErr(422, "validation_failed", e.do("PATCH", path, adm, map[string]any{"country": "Romania"}), "bad country")
	e.mustErr(422, "validation_failed", e.do("PATCH", path, adm, map[string]any{"contact_phone": "call me"}), "bad phone")
	e.mustErr(422, "validation_failed", e.do("PATCH", path, adm, map[string]any{"description": strings.Repeat("x", 501)}), "long description")
	e.mustErr(422, "validation_failed", e.do("PATCH", path, adm, map[string]any{"pricing": map[string]any{"staging_rate_cents_per_tb_day": 1}}), "partial pricing")
	for _, f := range []string{"storage", "payments", "stripe", "bitcoin", "secret_key", "xpub", "status"} {
		e.mustErr(422, "field_not_editable", e.do("PATCH", path, adm, map[string]any{f: map[string]any{"x": "y"}}), "secret "+f)
	}
	// Partial: only the fields sent change.
	var up adminProv
	e.must(200, e.do("PATCH", path, adm, map[string]any{"description": "Edited by ops", "languages": []string{"ro"}}), "patch").json(t, &up)
	if up.Description != "Edited by ops" || !slices.Equal(up.Languages, []string{"ro"}) || up.PublicName != name || up.ContactPhone != "+40 712 345 678" ||
		up.Pricing.Archive == nil || *up.Pricing.Archive != 2200 || up.Status != "draft" {
		t.Fatalf("after patch: %+v", up)
	}
	var endpoint *string
	_ = e.pool.QueryRow(ctx, `SELECT storage_endpoint FROM providers WHERE id = $1`, p.ID).Scan(&endpoint)
	if endpoint != nil {
		t.Fatal("storage settings changed through the admin API")
	}
	e.must(200, e.do("GET", "/admin/v1/audit-log?action=provider.update_by_admin&target_id="+p.ID, adm, nil), "update audit").json(t, &audit)
	if len(audit.Items) != 1 {
		t.Fatalf("update audit: %+v", audit.Items)
	}
	d := audit.Items[0].Details
	old, _ := d["old"].(map[string]any)
	nw, _ := d["new"].(map[string]any)
	if ch, _ := d["changed"].([]any); len(ch) != 2 || old["description"] != "Admin-created tape provider" || nw["description"] != "Edited by ops" {
		t.Fatalf("update audit details: %+v", d)
	}
	// Re-sending the same values changes nothing and is not audited again.
	e.must(200, e.do("PATCH", path, adm, map[string]any{"description": "Edited by ops"}), "no-op patch")
	e.must(200, e.do("GET", "/admin/v1/audit-log?action=provider.update_by_admin&target_id="+p.ID, adm, nil), "update audit 2").json(t, &audit)
	if len(audit.Items) != 1 {
		t.Fatalf("no-op patch audited: %+v", audit.Items)
	}
	if _, ok := findMail(t, newEmail, "a fost modificat"); !ok {
		t.Fatal("owner not told about the admin edit")
	}

	// An approved provider renamed by an admin stays approved (the admin is the reviewer); prices
	// change for new vaults.
	ap := e.makeProvider(adm, providerSpec{name: "E2E Edit Approved " + hexs(3), country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	newName := "E2E Renamed " + hexs(3)
	e.must(200, e.do("PATCH", "/admin/v1/providers/"+ap.ID, adm, map[string]any{"public_name": newName, "country": "de",
		"pricing": map[string]any{"staging_rate_cents_per_tb_day": 60, "archive_rate_cents_per_tb": 2600, "restore_rates_cents_per_tb": map[string]any{"d7": 1100}}}),
		"rename approved").json(t, &up)
	if up.Status != "approved" || up.PublicName != newName || up.Country != "DE" || *up.Pricing.Staging != 60 || *up.Pricing.Restore.D7 != 1100 {
		t.Fatalf("approved after admin rename: %+v", up)
	}
	if up.Activity[0].Action != "provider.update_by_admin" {
		t.Fatalf("activity after edit: %+v", up.Activity)
	}
	// Outside draft a contact must remain.
	e.mustErr(422, "validation_failed", e.do("PATCH", "/admin/v1/providers/"+ap.ID, adm, map[string]any{"contact_email": "", "contact_phone": ""}), "no contact")

	// MCP: create_provider / update_provider go through the same handlers.
	_, tok, err := app.CreateMCPToken(ctx, e.pool, adminEmail, "e2e providers", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mcpEmail := randomEmail("mcpprov")
	var mp adminProv
	e.mustTool(tok, "create_provider", map[string]any{"owner_email": mcpEmail, "owner_locale": "en", "public_name": "E2E MCP Created " + hexs(3),
		"country": "NL", "languages": []string{"nl", "en"}, "staging_rate_cents_per_tb_day": 30, "archive_rate_cents_per_tb": 2000,
		"restore_rate_d7_cents_per_tb": 800}, &mp)
	if mp.Status != "draft" || !mp.OwnerCreated || mp.Country != "NL" || mp.Pricing.Restore.D7 == nil || *mp.Pricing.Restore.D7 != 800 {
		t.Fatalf("MCP create: %+v", mp)
	}
	if _, ok := findMail(t, mcpEmail, "provider account was created"); !ok {
		t.Fatal("no English set-up mail")
	}
	e.mustTool(tok, "update_provider", map[string]any{"provider_id": mp.ID, "contact_phone": "+31 20 123 4567"}, &mp)
	if mp.ContactPhone != "+31 20 123 4567" || mp.ContactEmail != mcpEmail {
		t.Fatalf("MCP update: %+v", mp)
	}
	if text, isErr := e.mcpTool(tok, "create_provider", map[string]any{"owner_email": mcpEmail}); !isErr || !strings.Contains(text, "provider_exists") {
		t.Fatalf("MCP duplicate: %v %s", isErr, text)
	}
	var via string
	_ = e.pool.QueryRow(ctx, `SELECT details->>'via' FROM audit_log WHERE action = 'provider.update_by_admin' AND target_id = $1`, mp.ID).Scan(&via)
	if via != "mcp" {
		t.Fatalf("MCP update audit via=%q", via)
	}
}
