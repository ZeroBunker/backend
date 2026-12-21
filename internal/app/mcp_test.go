package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZeroBunker/backend/internal/config"
)

func newMCPTestServer(t *testing.T, mutate ...func(*config.Config)) *Server {
	t.Helper()
	cfg := &config.Config{JWTSecret: []byte("test-secret-test-secret-test-secret!"), AdminMCPEnabled: true,
		CORSAllowedOrigins: []string{"http://localhost:1420"}}
	for _, m := range mutate {
		m(cfg)
	}
	return New(Deps{Config: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
}

// rpc sends one JSON-RPC body to mcpServe as an authenticated caller with the given role (no DB).
func rpc(t *testing.T, s *Server, role, body string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", mcpPath, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	u := &User{ID: "00000000-0000-0000-0000-000000000001", Email: "ops@example.test", Role: role}
	ctx := context.WithValue(req.Context(), userKey, u)
	ctx = context.WithValue(ctx, mcpTokenKey, "00000000-0000-0000-0000-0000000000aa")
	rec := httptest.NewRecorder()
	s.mcpServe(rec, req.WithContext(ctx))
	return rec
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func decodeRPC(t *testing.T, rec *httptest.ResponseRecorder) rpcResp {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type %q", ct)
	}
	var r rpcResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if r.JSONRPC != "2.0" {
		t.Fatalf("jsonrpc %q", r.JSONRPC)
	}
	return r
}

type toolCallResult struct {
	Content []struct{ Type, Text string }
	IsError bool `json:"isError"`
}

func callTool(t *testing.T, s *Server, role, name string, args any) toolCallResult {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	r := decodeRPC(t, rpc(t, s, role, string(b)))
	if r.Error != nil {
		t.Fatalf("tools/call %s: rpc error %+v", name, r.Error)
	}
	var out toolCallResult
	if err := json.Unmarshal(r.Result, &out); err != nil || len(out.Content) != 1 || out.Content[0].Type != "text" {
		t.Fatalf("bad tool result %s", r.Result)
	}
	return out
}

func TestMCPInitialize(t *testing.T) {
	s := newMCPTestServer(t)
	for _, c := range []struct{ asked, want string }{{"2025-03-26", "2025-03-26"}, {"2024-11-05", "2024-11-05"}, {"1999-01-01", mcpProtocolVersions[0]}} {
		rec := rpc(t, s, "admin", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+c.asked+`","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
		r := decodeRPC(t, rec)
		if rec.Code != 200 || r.Error != nil || string(r.ID) != "1" {
			t.Fatalf("initialize: %d %s", rec.Code, rec.Body)
		}
		var res struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools *struct{} `json:"tools"`
			}
			ServerInfo struct{ Name string } `json:"serverInfo"`
		}
		_ = json.Unmarshal(r.Result, &res)
		if res.ProtocolVersion != c.want || res.Capabilities.Tools == nil || res.ServerInfo.Name == "" {
			t.Fatalf("initialize(%s) = %s", c.asked, r.Result)
		}
	}
	r := decodeRPC(t, rpc(t, s, "admin", `{"jsonrpc":"2.0","id":"p","method":"ping"}`))
	if r.Error != nil || string(r.Result) != "{}" || string(r.ID) != `"p"` {
		t.Fatalf("ping: %+v %s", r.Error, r.Result)
	}
}

func TestMCPToolsList(t *testing.T) {
	s := newMCPTestServer(t)
	r := decodeRPC(t, rpc(t, s, "admin", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if r.Error != nil {
		t.Fatal(r.Error)
	}
	var res struct {
		Tools []struct {
			Name        string
			Description string
			InputSchema struct {
				Type                 string
				Properties           map[string]map[string]any
				Required             []string
				AdditionalProperties *bool `json:"additionalProperties"`
			} `json:"inputSchema"`
			Annotations struct {
				ReadOnly    *bool `json:"readOnlyHint"`
				Destructive *bool `json:"destructiveHint"`
				Idempotent  *bool `json:"idempotentHint"`
			}
		}
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatal(err)
	}
	want := []string{"get_stats", "list_users", "get_user", "update_user", "list_vaults", "get_vault", "list_payments", "get_platform",
		"update_platform", "list_providers", "get_provider", "create_provider", "update_provider", "delete_provider", "approve_provider", "reject_provider", "suspend_provider",
		"reinstate_provider", "annotate_incident", "list_audit_log"}
	var got []string
	for _, tl := range res.Tools {
		got = append(got, tl.Name)
		if tl.Description == "" || tl.InputSchema.Type != "object" || tl.InputSchema.AdditionalProperties == nil || *tl.InputSchema.AdditionalProperties ||
			tl.Annotations.ReadOnly == nil || tl.Annotations.Destructive == nil || tl.Annotations.Idempotent == nil {
			t.Errorf("tool %s: incomplete descriptor", tl.Name)
		}
		for _, req := range tl.InputSchema.Required {
			if _, ok := tl.InputSchema.Properties[req]; !ok {
				t.Errorf("tool %s: required %s not in properties", tl.Name, req)
			}
		}
		isGet := strings.HasPrefix(tl.Name, "get_") || strings.HasPrefix(tl.Name, "list_")
		if *tl.Annotations.ReadOnly != isGet {
			t.Errorf("tool %s: readOnlyHint %v", tl.Name, *tl.Annotations.ReadOnly)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("tools = %v, want %v", got, want)
	}
	for _, n := range []string{"suspend_provider", "reject_provider", "update_user", "delete_provider", "update_provider"} {
		if !findMCPTool(n).destructive {
			t.Errorf("%s must be destructive", n)
		}
	}
	// Every tool maps to a route of the admin API (or GET /v1/platform), with its method.
	routes := map[string]bool{}
	for _, tl := range mcpTools {
		routes[tl.method+" "+tl.path] = true
	}
	for _, rt := range []string{"GET /admin/v1/stats", "GET /admin/v1/users", "GET /admin/v1/users/{id}", "PATCH /admin/v1/users/{id}",
		"GET /admin/v1/vaults", "GET /admin/v1/vaults/{id}", "GET /admin/v1/payments", "PUT /admin/v1/platform", "GET /admin/v1/providers",
		"GET /admin/v1/providers/{id}", "POST /admin/v1/providers", "PATCH /admin/v1/providers/{id}", "DELETE /admin/v1/providers/{id}", "POST /admin/v1/providers/{id}/approve", "POST /admin/v1/providers/{id}/reject",
		"POST /admin/v1/providers/{id}/suspend", "POST /admin/v1/providers/{id}/reinstate",
		"POST /admin/v1/providers/{id}/incidents/{iid}/annotate", "GET /admin/v1/audit-log", "GET /v1/platform"} {
		if !routes[rt] {
			t.Errorf("no tool for %s", rt)
		}
	}
}

func TestMCPProtocolErrors(t *testing.T) {
	s := newMCPTestServer(t)
	cases := []struct {
		name, body string
		code       int
	}{
		{"unknown method", `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`, rpcMethodNotFound},
		{"parse error", `{"jsonrpc":"2.0","id":`, rpcParseError},
		{"empty body", ``, rpcParseError},
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, rpcInvalidRequest},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, rpcInvalidRequest},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, rpcInvalidRequest},
		{"unknown tool", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"drop_database","arguments":{}}}`, rpcInvalidParams},
		{"call without params", `{"jsonrpc":"2.0","id":5,"method":"tools/call"}`, rpcInvalidParams},
	}
	for _, c := range cases {
		rec := rpc(t, s, "admin", c.body)
		r := decodeRPC(t, rec)
		if rec.Code != 200 || r.Error == nil || r.Error.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	// Notifications (no id) and client responses: 202, no body.
	for _, b := range []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","id":9,"result":{}}`} {
		rec := rpc(t, s, "admin", b)
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Errorf("notification %s: %d %q", b, rec.Code, rec.Body)
		}
	}
	// Body limit.
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", mcpMaxBody) + `"}}`
	if rec := rpc(t, s, "admin", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", rec.Code)
	}
	// Unsupported protocol version header.
	if rec := rpc(t, s, "admin", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "MCP-Protocol-Version", "1999-01-01"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad protocol version header: %d", rec.Code)
	}
	if rec := rpc(t, s, "admin", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "MCP-Protocol-Version", "2025-06-18"); rec.Code != 200 {
		t.Errorf("good protocol version header: %d", rec.Code)
	}
}

func TestMCPToolArgumentValidation(t *testing.T) {
	s := newMCPTestServer(t)
	for _, c := range []struct {
		tool string
		args any
		want string
	}{
		{"get_user", map[string]any{}, "missing required argument: user_id"},
		{"get_user", map[string]any{"user_id": "nope"}, "user_id must be a uuid"},
		{"get_user", map[string]any{"user_id": "00000000-0000-0000-0000-000000000001", "x": 1}, "unknown argument: x"},
		{"list_users", map[string]any{"limit": 1.5}, "limit must be an integer"},
		{"list_users", "str", "arguments must be a JSON object"},
		{"list_vaults", map[string]any{"status": "bogus"}, "status must be one of"},
		{"update_user", map[string]any{"user_id": "00000000-0000-0000-0000-000000000001", "disabled": "yes"}, "disabled must be a boolean"},
		{"update_platform", map[string]any{"size_tiers_gb": []any{1, "a"}, "period_days": []int{7}, "max_providers_per_vault": 1}, "size_tiers_gb must be an array of integers"},
		{"suspend_provider", map[string]any{"provider_id": "00000000-0000-0000-0000-000000000001"}, "missing required argument: note"},
		{"create_provider", map[string]any{"public_name": "X"}, "missing required argument: owner_email"},
		{"create_provider", map[string]any{"owner_email": "a@b.c", "languages": []any{"ro", 1}}, "languages must be an array of strings"},
		{"update_provider", map[string]any{"provider_id": "00000000-0000-0000-0000-000000000001", "storage": map[string]any{}}, "unknown argument: storage"},
	} {
		res := callTool(t, s, "admin", c.tool, c.args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, c.want) {
			t.Errorf("%s %v: %+v", c.tool, c.args, res)
		}
	}
}

// The admin role check of /admin/v1 (requireAdmin) is the one the tools go through.
func TestMCPToolRequiresAdminRole(t *testing.T) {
	s := newMCPTestServer(t)
	res := callTool(t, s, "user", "get_stats", nil)
	if !res.IsError || !strings.Contains(res.Content[0].Text, `"http_status": 403`) || !strings.Contains(res.Content[0].Text, "admin role required") {
		t.Fatalf("non-admin caller: %+v", res)
	}
}

func TestMCPBuildRequest(t *testing.T) {
	pid, iid := "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	path, q, body, err := findMCPTool("annotate_incident").buildRequest(json.RawMessage(`{"provider_id":"` + pid + `","incident_id":"` + iid + `","note":"checked"}`))
	if err != nil || path != "/admin/v1/providers/"+pid+"/incidents/"+iid+"/annotate" || len(q) != 0 || string(body) != `{"note":"checked"}` {
		t.Fatalf("annotate: %q %v %s %v", path, q, body, err)
	}
	path, q, body, err = findMCPTool("list_payments").buildRequest(json.RawMessage(`{"status":"paid","provider_id":"` + pid + `","limit":10,"cursor":"abc"}`))
	if err != nil || path != "/admin/v1/payments" || q.Get("status") != "paid" || q.Get("provider_id") != pid || q.Get("limit") != "10" || q.Get("cursor") != "abc" || body != nil {
		t.Fatalf("list_payments: %q %v %s %v", path, q, body, err)
	}
	_, _, body, err = findMCPTool("approve_provider").buildRequest(json.RawMessage(`{"provider_id":"` + pid + `"}`))
	if err != nil || body != nil {
		t.Fatalf("approve without note must send no body: %s %v", body, err)
	}
	path, _, body, err = findMCPTool("update_provider").buildRequest(json.RawMessage(`{"provider_id":"` + pid + `","public_name":"N","languages":["ro","en"],` +
		`"staging_rate_cents_per_tb_day":50,"archive_rate_cents_per_tb":2500,"restore_rate_d7_cents_per_tb":1000,"restore_download_days":7}`))
	if err != nil || path != "/admin/v1/providers/"+pid || string(body) != `{"languages":["ro","en"],"pricing":{"archive_rate_cents_per_tb":2500,`+
		`"restore_download_days":7,"restore_rates_cents_per_tb":{"d7":1000},"staging_rate_cents_per_tb_day":50},"public_name":"N"}` {
		t.Fatalf("update_provider: %q %s %v", path, body, err)
	}
	_, _, body, err = findMCPTool("update_platform").buildRequest(json.RawMessage(`{"size_tiers_gb":[250,500],"period_days":[7,30],"max_providers_per_vault":3}`))
	var p map[string]any
	if err != nil || json.Unmarshal(body, &p) != nil || len(p) != 3 {
		t.Fatalf("update_platform: %s %v", body, err)
	}
}

// HTTP-level guards that run before any database access.
func TestMCPEndpointGuards(t *testing.T) {
	s := newMCPTestServer(t)
	h := s.Router()
	do := func(method, auth string, hdr ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, mcpPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("POST", "Bearer zbmcp_x", "Origin", "https://evil.example"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "origin_not_allowed") {
		t.Errorf("foreign Origin: %d %s", rec.Code, rec.Body)
	}
	// Even an origin allowed for CORS on the REST API is refused here, and no CORS headers are sent.
	if rec := do("POST", "Bearer zbmcp_x", "Origin", "http://localhost:1420"); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("CORS origin: %d %v", rec.Code, rec.Header())
	}
	if rec := do("OPTIONS", "", "Origin", "http://localhost:1420", "Access-Control-Request-Method", "POST"); rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight on MCP endpoint got CORS headers: %d %v", rec.Code, rec.Header())
	}
	rec := do("POST", "")
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("no token: %d %v", rec.Code, rec.Header())
	}
	// A JWT (or anything that is not an MCP token) is refused without a database lookup.
	jwt, _ := s.jwt.Issue("00000000-0000-0000-0000-000000000001", "admin", time.Now())
	if rec := do("POST", "Bearer "+jwt); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("JWT on MCP endpoint: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "Bearer zbmcp_x"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
	// Allowed origin passes the Origin check (then fails auth: no token).
	s2 := newMCPTestServer(t, func(c *config.Config) { c.AdminMCPAllowedOrigins = []string{"https://ops.example"} })
	req := httptest.NewRequest("POST", mcpPath, strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://ops.example")
	rec = httptest.NewRecorder()
	s2.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("allowed origin: %d %s", rec.Code, rec.Body)
	}
	// Disabled: the endpoint does not exist.
	s3 := newMCPTestServer(t, func(c *config.Config) { c.AdminMCPEnabled = false })
	rec = httptest.NewRecorder()
	s3.Router().ServeHTTP(rec, httptest.NewRequest("POST", mcpPath, strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound {
		t.Errorf("disabled: %d", rec.Code)
	}
}

func TestMCPFailedAuthRateLimit(t *testing.T) {
	s := newMCPTestServer(t)
	h := s.Router()
	var last int
	for i := 0; i < 40; i++ {
		req := httptest.NewRequest("POST", mcpPath, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer not-an-mcp-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("after 40 failed attempts: %d", last)
	}
}

func TestParseMCPTokenTTL(t *testing.T) {
	for in, ok := range map[string]bool{"": true, "90d": true, "720h": true, "30m": true, "0d": false, "-1h": false, "x": false, "d": false} {
		if _, err := ParseMCPTokenTTL(in); (err == nil) != ok {
			t.Errorf("ParseMCPTokenTTL(%q) err=%v", in, err)
		}
	}
	tok, err := newMCPTokenSecret()
	if err != nil || !strings.HasPrefix(tok, mcpTokenPrefix) || len(tok) != len(mcpTokenPrefix)+43 || len(hashMCPToken(tok)) != 64 {
		t.Fatalf("token %q", tok)
	}
}
