//go:build integration

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/app"
)

// mcpPost sends one raw JSON-RPC message to POST /admin/mcp.
func (e *env) mcpPost(auth string, msg any, hdr ...string) (int, http.Header, []byte) {
	e.t.Helper()
	b, _ := json.Marshal(msg)
	req, _ := http.NewRequest("POST", e.base+"/admin/mcp", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, body
}

type mcpRPC struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int
		Message string
	} `json:"error"`
}

func (e *env) mcpRPC(tok, method string, params any) json.RawMessage {
	e.t.Helper()
	st, _, body := e.mcpPost(tok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	var r mcpRPC
	if st != 200 || json.Unmarshal(body, &r) != nil || r.Error != nil {
		e.t.Fatalf("%s: HTTP %d %s", method, st, body)
	}
	return r.Result
}

// mcpTool calls a tool and returns its text payload and isError.
func (e *env) mcpTool(tok, name string, args map[string]any) (string, bool) {
	e.t.Helper()
	var res struct {
		Content []struct{ Type, Text string }
		IsError bool `json:"isError"`
	}
	raw := e.mcpRPC(tok, "tools/call", map[string]any{"name": name, "arguments": args})
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Content) != 1 {
		e.t.Fatalf("tool %s: bad result %s", name, raw)
	}
	return res.Content[0].Text, res.IsError
}

func (e *env) mustTool(tok, name string, args map[string]any, v any) string {
	e.t.Helper()
	text, isErr := e.mcpTool(tok, name, args)
	if isErr {
		e.t.Fatalf("tool %s failed: %s", name, text)
	}
	if v != nil {
		if err := json.Unmarshal([]byte(text), v); err != nil {
			e.t.Fatalf("tool %s: decode %s: %v", name, text, err)
		}
	}
	return text
}

// newAdmin creates a platform admin and returns its email and access token (JWT).
func (e *env) newAdmin() (string, string) {
	e.t.Helper()
	email := randomEmail("mcpadmin")
	id, err := app.CreateAdmin(context.Background(), e.pool, email, "admin password 1", "E2E MCP Admin")
	if err != nil {
		e.t.Fatal(err)
	}
	e.trackAdmin(id)
	var tk tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "admin password 1"}), "admin login").json(e.t, &tk)
	return email, tk.AccessToken
}

func TestAdminMCP(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	email, jwt := e.newAdmin()

	// Tokens are created through the same function the CLI uses, for platform admins only.
	_, custEmail := e.register("mcpcust", nil)
	if _, _, err := app.CreateMCPToken(ctx, e.pool, custEmail, "nope", 0); err == nil {
		t.Fatal("MCP token created for a customer")
	}
	tokID, tok, err := app.CreateMCPToken(ctx, e.pool, email, "e2e laptop", 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "zbmcp_") {
		t.Fatalf("token format %q", tok)
	}
	var stored int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM admin_mcp_tokens WHERE token_hash = $1 OR token_hash LIKE '%zbmcp_%'`, tok).Scan(&stored)
	if stored != 0 {
		t.Fatal("the token secret is stored in clear")
	}
	if toks, err := app.ListMCPTokens(ctx, e.pool); err != nil || len(toks) == 0 {
		t.Fatalf("list tokens: %v", err)
	}

	// Handshake.
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(e.mcpRPC(tok, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e", "version": "1"}}), &init)
	if init.ProtocolVersion != "2025-06-18" {
		t.Fatalf("protocol version %q", init.ProtocolVersion)
	}
	if st, _, body := e.mcpPost(tok, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); st != 202 || len(body) != 0 {
		t.Fatalf("initialized notification: %d %s", st, body)
	}
	var list struct{ Tools []struct{ Name string } }
	_ = json.Unmarshal(e.mcpRPC(tok, "tools/list", map[string]any{}), &list)
	if len(list.Tools) != 20 {
		t.Fatalf("tools/list: %d tools", len(list.Tools))
	}

	// Read tools return the same data as the REST admin API.
	var stats struct {
		Users struct{ Total int64 }
	}
	e.mustTool(tok, "get_stats", nil, &stats)
	if stats.Users.Total < 2 {
		t.Fatalf("stats: %+v", stats)
	}
	var users struct {
		Items []struct{ ID, Email, Role string }
	}
	e.mustTool(tok, "list_users", map[string]any{"q": email, "limit": 5}, &users)
	if len(users.Items) != 1 || users.Items[0].Email != email || users.Items[0].Role != "admin" {
		t.Fatalf("list_users: %+v", users)
	}
	adminID := users.Items[0].ID
	e.mustTool(tok, "get_platform", nil, nil)

	// The handler validation is the API's: disabling yourself is refused (409), unknown ids 404.
	if text, isErr := e.mcpTool(tok, "update_user", map[string]any{"user_id": adminID, "disabled": true}); !isErr || !strings.Contains(text, "cannot_disable_self") || !strings.Contains(text, "409") {
		t.Fatalf("disable self: %v %s", isErr, text)
	}
	if text, isErr := e.mcpTool(tok, "get_provider", map[string]any{"provider_id": "00000000-0000-0000-0000-000000000000"}); !isErr || !strings.Contains(text, "404") {
		t.Fatalf("unknown provider: %v %s", isErr, text)
	}

	// Write tools: suspend then reinstate a provider, audited as MCP actions.
	p := e.makeProvider(jwt, providerSpec{name: "E2E MCP Tape", country: "RO", bucket: bucket1, staging: 50, archive: 2500,
		restore: map[string]int64{"d7": 1000}, downloadDays: 7, card: true})
	if text, isErr := e.mcpTool(tok, "suspend_provider", map[string]any{"provider_id": p.ID}); !isErr || !strings.Contains(text, "note") {
		t.Fatalf("suspend without note: %v %s", isErr, text)
	}
	var prov struct{ ID, Status string }
	e.mustTool(tok, "suspend_provider", map[string]any{"provider_id": p.ID, "note": "MCP e2e investigation"}, &prov)
	if prov.Status != "suspended" {
		t.Fatalf("after suspend: %+v", prov)
	}
	if text, isErr := e.mcpTool(tok, "suspend_provider", map[string]any{"provider_id": p.ID, "note": "again"}); !isErr || !strings.Contains(text, "invalid_state") {
		t.Fatalf("double suspend: %v %s", isErr, text)
	}
	e.mustTool(tok, "reinstate_provider", map[string]any{"provider_id": p.ID}, &prov)
	if prov.Status != "approved" {
		t.Fatalf("after reinstate: %+v", prov)
	}
	var audit struct {
		Items []struct {
			ActorID    *string `json:"actor_id"`
			ActorEmail *string `json:"actor_email"`
			Action     string
			TargetID   string `json:"target_id"`
			Details    map[string]any
		}
	}
	e.mustTool(tok, "list_audit_log", map[string]any{"target_type": "provider", "target_id": p.ID}, &audit)
	seen := map[string]bool{}
	for _, a := range audit.Items {
		if a.Action != "provider.suspend" && a.Action != "provider.reinstate" { // onboarding and approval via REST: not marked
			if a.Details["via"] != nil {
				t.Fatalf("REST action marked: %+v", a)
			}
			continue
		}
		if a.Details["via"] != "mcp" || a.Details["mcp_token_id"] != tokID || a.ActorID == nil || *a.ActorID != adminID || a.ActorEmail == nil || *a.ActorEmail != email {
			t.Fatalf("audit entry not attributed to the MCP token: %+v", a)
		}
		seen[a.Action] = true
	}
	if !seen["provider.suspend"] || !seen["provider.reinstate"] {
		t.Fatalf("audit entries missing: %+v", audit.Items)
	}
	// The same entries over the REST API.
	r := e.must(200, e.do("GET", "/admin/v1/audit-log?action=provider.suspend&target_id="+p.ID, jwt, nil), "rest audit log")
	if !bytes.Contains(r.body, []byte(`"via":"mcp"`)) {
		t.Fatalf("REST audit log: %s", r.body)
	}
	var lastUsed *time.Time
	_ = e.pool.QueryRow(ctx, `SELECT last_used_at FROM admin_mcp_tokens WHERE id = $1`, tokID).Scan(&lastUsed)
	if lastUsed == nil {
		t.Fatal("last_used_at not set")
	}

	// Token scoping: MCP tokens only on /admin/mcp, JWTs never there.
	e.must(401, e.do("GET", "/admin/v1/stats", tok, nil), "MCP token on the REST admin API")
	e.must(401, e.do("GET", "/v1/me", tok, nil), "MCP token on the user API")
	if st, h, _ := e.mcpPost(jwt, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("JWT on MCP endpoint: %d", st)
	}
	if st, _, _ := e.mcpPost("", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 {
		t.Fatalf("no token: %d", st)
	}
	if st, _, _ := e.mcpPost(tok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, "Origin", "https://evil.example"); st != 403 {
		t.Fatalf("foreign Origin: %d", st)
	}

	// Expired token -> 401.
	expID, expTok, err := app.CreateMCPToken(ctx, e.pool, email, "short", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.mcpRPC(expTok, "ping", nil)
	if _, err := e.pool.Exec(ctx, `UPDATE admin_mcp_tokens SET expires_at = now() - interval '1 minute' WHERE id = $1`, expID); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.mcpPost(expTok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 {
		t.Fatalf("expired token: %d", st)
	}

	// Revoked token -> 401 (audited).
	if err := app.RevokeMCPToken(ctx, e.pool, tokID); err != nil {
		t.Fatal(err)
	}
	if st, h, _ := e.mcpPost(tok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("revoked token: %d", st)
	}
	var revokes int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'mcp_token.revoke' AND target_id = $1`, tokID).Scan(&revokes)
	if revokes != 1 {
		t.Fatalf("revocation audit entries: %d", revokes)
	}

	// Owner no longer an admin, or disabled -> 403.
	email2, _ := e.newAdmin()
	_, tok2, err := app.CreateMCPToken(ctx, e.pool, email2, "demoted", 0)
	if err != nil {
		t.Fatal(err)
	}
	e.mcpRPC(tok2, "ping", nil)
	if _, err := e.pool.Exec(ctx, `UPDATE users SET role = 'user' WHERE email = $1`, email2); err != nil {
		t.Fatal(err)
	}
	if st, _, body := e.mcpPost(tok2, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 403 {
		t.Fatalf("demoted owner: %d %s", st, body)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE users SET role = 'admin', disabled_at = now() WHERE email = $1`, email2); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.mcpPost(tok2, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 403 {
		t.Fatalf("disabled owner: %d", st)
	}
	if _, _, err := app.CreateMCPToken(ctx, e.pool, email2, "disabled", 0); err == nil {
		t.Fatal("MCP token created for a disabled admin")
	}
}
