package app

// Operator MCP endpoint: a stateless MCP (Model Context Protocol) server over Streamable HTTP at
// POST /admin/mcp, so a platform admin can drive the admin API from an MCP client (Claude Code,
// Claude Desktop). It grants no new powers: every tool is executed by dispatching an in-process
// request to the very same admin handlers (validation, admin role check, audit log) that serve
// /admin/v1. Authentication is by admin MCP token only (zerobunkerd mcp-token create); audit
// entries written through it carry details.via = "mcp" and details.mcp_token_id.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

const (
	mcpPath    = "/admin/mcp"
	mcpMaxBody = 1 << 20
	mcpRealm   = `Bearer realm="zerobunker-admin-mcp"`
)

// Supported MCP protocol revisions, newest first.
var mcpProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// JSON-RPC 2.0 error codes.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

func currentMCPTokenID(r *http.Request) string {
	id, _ := r.Context().Value(mcpTokenKey).(string)
	return id
}

// ---- HTTP entry point: enablement, Origin, rate limits, token auth ------------------------

func mcpHTTPError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// mcpEndpoint serves POST /admin/mcp.
func (s *Server) mcpEndpoint(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AdminMCPEnabled {
		mcpHTTPError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	// Browsers send Origin on cross-origin POSTs: refuse them (DNS rebinding, use from a web
	// page) unless explicitly allowed. MCP clients such as Claude Code send none.
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(s.cfg.AdminMCPAllowedOrigins, o) {
		mcpHTTPError(w, http.StatusForbidden, "origin_not_allowed", "requests with this Origin are not allowed")
		return
	}
	ipKey := "mcp-ip:" + s.clientIP(r)
	if !s.mcpFailIP.Peek(ipKey) {
		mcpHTTPError(w, http.StatusTooManyRequests, "rate_limited", "too many failed authentication attempts, try later")
		return
	}
	fail := func(tokenID string, ae *APIError) {
		s.mcpFailIP.Allow(ipKey)
		if tokenID != "" {
			s.mcpFailToken.Allow("mcp-tok:" + tokenID)
		}
		if ae.Status == http.StatusUnauthorized {
			v := mcpRealm
			if ae.Code == "invalid_token" {
				v += `, error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", v)
		}
		mcpHTTPError(w, ae.Status, ae.Code, ae.Message)
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	tok = strings.TrimSpace(tok)
	if !ok || tok == "" {
		fail("", apiErr(http.StatusUnauthorized, "unauthorized", "missing bearer token (an admin MCP token is required)"))
		return
	}
	tokenID, res, err := s.lookupMCPToken(r.Context(), tok)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden) {
			fail(tokenID, ae)
			return
		}
		s.writeError(w, r, err)
		return
	}
	if !s.mcpFailToken.Peek("mcp-tok:" + tokenID) {
		mcpHTTPError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts for this token, try later")
		return
	}
	if ok, _ := s.mcpTokenLimiter.Allow("mcp-req:" + tokenID); !ok {
		mcpHTTPError(w, http.StatusTooManyRequests, "rate_limited", "too many requests for this token, try later")
		return
	}
	ctx := context.WithValue(r.Context(), userKey, res.user)
	ctx = context.WithValue(ctx, mcpTokenKey, res.tokenID)
	s.mcpServe(w, r.WithContext(ctx))
}

// ---- JSON-RPC ----------------------------------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeRPC(w http.ResponseWriter, status int, id json.RawMessage, result any, rerr *rpcError) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if rerr != nil {
		out["error"] = rerr
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

// mcpServe handles one authenticated JSON-RPC message (the caller is in the request context).
func (s *Server) mcpServe(w http.ResponseWriter, r *http.Request) {
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(mcpProtocolVersions, v) {
		mcpHTTPError(w, http.StatusBadRequest, "unsupported_protocol_version", "unsupported MCP-Protocol-Version "+strconv.Quote(v))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeRPC(w, http.StatusRequestEntityTooLarge, nil, nil, &rpcError{rpcInvalidRequest, "request body too large"})
			return
		}
		writeRPC(w, http.StatusBadRequest, nil, nil, &rpcError{rpcParseError, "could not read body"})
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		writeRPC(w, http.StatusOK, nil, nil, &rpcError{rpcInvalidRequest, "batch requests are not supported"})
		return
	}
	var msg rpcRequest
	if len(body) == 0 || json.Unmarshal(body, &msg) != nil {
		writeRPC(w, http.StatusOK, nil, nil, &rpcError{rpcParseError, "parse error: invalid JSON"})
		return
	}
	if msg.JSONRPC != "2.0" {
		writeRPC(w, http.StatusOK, validID(msg.ID), nil, &rpcError{rpcInvalidRequest, `jsonrpc must be "2.0"`})
		return
	}
	if msg.Method == "" {
		if msg.Result != nil || msg.Error != nil { // a response from the client: nothing to do
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPC(w, http.StatusOK, validID(msg.ID), nil, &rpcError{rpcInvalidRequest, "method is required"})
		return
	}
	if msg.ID == nil { // notification (notifications/initialized, notifications/cancelled, ...)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if validID(msg.ID) == nil {
		writeRPC(w, http.StatusOK, nil, nil, &rpcError{rpcInvalidRequest, "id must be a string or a number"})
		return
	}
	result, rerr := s.mcpDispatch(r, msg.Method, msg.Params)
	writeRPC(w, http.StatusOK, msg.ID, result, rerr)
}

// validID returns id when it is a JSON string or number, else nil.
func validID(id json.RawMessage) json.RawMessage {
	var v any
	if len(id) == 0 || json.Unmarshal(id, &v) != nil {
		return nil
	}
	switch v.(type) {
	case string, float64:
		return id
	}
	return nil
}

func (s *Server) mcpDispatch(r *http.Request, method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(params) > 0 && json.Unmarshal(params, &p) != nil {
			return nil, &rpcError{rpcInvalidParams, "invalid initialize params"}
		}
		v := mcpProtocolVersions[0]
		if slices.Contains(mcpProtocolVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "zerobunker-admin", "title": "ZeroBunker platform admin", "version": "1.0.0"},
			"instructions": "Operator tools for the ZeroBunker platform admin API. Every tool maps to one /admin/v1 endpoint with the same " +
				"validation and permissions; write tools are recorded in the audit log (via=mcp). List tools return {items, next_cursor}: " +
				"pass next_cursor as cursor to get the next page. Amounts are euro cents, sizes bytes, timestamps RFC 3339 UTC.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		tools := make([]map[string]any, len(mcpTools))
		for i, t := range mcpTools {
			tools[i] = t.descriptor()
		}
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if len(params) == 0 || json.Unmarshal(params, &p) != nil || p.Name == "" {
			return nil, &rpcError{rpcInvalidParams, "tools/call needs {name, arguments}"}
		}
		t := findMCPTool(p.Name)
		if t == nil {
			return nil, &rpcError{rpcInvalidParams, "unknown tool: " + p.Name}
		}
		return s.mcpCall(r, t, p.Arguments), nil
	}
	return nil, &rpcError{rpcMethodNotFound, "method not found: " + method}
}

// ---- tools -------------------------------------------------------------------------------

type mcpParam struct {
	name     string
	typ      string // string | integer | boolean | integers (array of integers) | strings (array of strings)
	in       string // path | query | body
	key      string // path placeholder / query / body key (default: name); a dotted body key nests (pricing.archive_rate_cents_per_tb)
	desc     string
	required bool
	enum     []string
	uuid     bool
}

type mcpTool struct {
	name, title, desc string
	method, path      string // path holds {placeholders} filled from path params
	params            []mcpParam
	readOnly          bool
	destructive       bool
	idempotent        bool
}

var (
	pCursor = mcpParam{name: "cursor", typ: "string", in: "query", desc: "Opaque pagination cursor: the next_cursor of the previous page."}
	pLimit  = mcpParam{name: "limit", typ: "integer", in: "query", desc: "Page size, 1-200 (default 50; larger values are capped at 200)."}

	vaultStatuses    = []string{"pending_payment", "open", "sealed", "archived", "expired", "deleted"}
	providerStatuses = []string{"draft", "pending", "approved", "rejected", "suspended", "delisted"}
)

// providerProfileParams are the profile fields of PUT /v1/provider, for create_provider and update_provider.
var providerProfileParams = []mcpParam{
	{name: "public_name", typ: "string", in: "body", desc: "Public name, 2-100 characters."},
	{name: "country", typ: "string", in: "body", desc: "ISO 3166-1 alpha-2 country code, e.g. RO."},
	{name: "languages", typ: "strings", in: "body", desc: "Languages spoken, BCP-47 tags (ro, en, de-AT), at most 10."},
	{name: "description", typ: "string", in: "body", desc: "Public description, at most 500 characters."},
	{name: "contact_email", typ: "string", in: "body", desc: "Public contact e-mail (empty string clears it; create defaults to owner_email). Outside draft one of contact_email/contact_phone must stay set."},
	{name: "contact_phone", typ: "string", in: "body", desc: "Public contact phone: 6-40 digits, spaces, (), - and an optional leading + (empty string clears it)."},
	{name: "staging_rate_cents_per_tb_day", typ: "integer", in: "body", key: "pricing.staging_rate_cents_per_tb_day", desc: "Price: staging (temporary space), euro cents per TB per day, 1-10000000. Required with any price."},
	{name: "archive_rate_cents_per_tb", typ: "integer", in: "body", key: "pricing.archive_rate_cents_per_tb", desc: "Price: archiving to tape, euro cents per TB, 1-10000000. Required with any price."},
	{name: "restore_rate_h24_cents_per_tb", typ: "integer", in: "body", key: "pricing.restore_rates_cents_per_tb.h24", desc: "Price: restore within 24 hours, euro cents per TB (omit to disable this speed)."},
	{name: "restore_rate_d7_cents_per_tb", typ: "integer", in: "body", key: "pricing.restore_rates_cents_per_tb.d7", desc: "Price: restore within 7 days, euro cents per TB (omit to disable this speed)."},
	{name: "restore_rate_d30_cents_per_tb", typ: "integer", in: "body", key: "pricing.restore_rates_cents_per_tb.d30", desc: "Price: restore within 30 days, euro cents per TB (omit to disable this speed)."},
	{name: "restore_download_days", typ: "integer", in: "body", key: "pricing.restore_download_days", desc: "Days a restore stays downloadable, 1-90 (default: the current value)."},
}

func idParam(name, what string) mcpParam {
	return mcpParam{name: name, typ: "string", in: "path", key: "id", desc: what + " id (uuid).", required: true, uuid: true}
}

func noteParam(required bool, desc string) mcpParam {
	return mcpParam{name: "note", typ: "string", in: "body", desc: desc + " 1-2000 characters.", required: required}
}

var mcpTools = []mcpTool{
	{name: "get_stats", title: "Platform stats", method: "GET", path: "/admin/v1/stats", readOnly: true, idempotent: true,
		desc: "Platform-wide numbers (GET /admin/v1/stats): users (total/verified/disabled/deleted), providers/vaults/copies by status, " +
			"vaults by number of copies, staging and archived bytes, paid payment sums (euro cents, total and last 30 days), incidents, " +
			"archive/restore job queues, tapes, payments needing review."},
	{name: "list_users", title: "List users", method: "GET", path: "/admin/v1/users", readOnly: true, idempotent: true,
		desc:   "List user accounts, newest first (GET /admin/v1/users). Returns {items, next_cursor}.",
		params: []mcpParam{{name: "q", typ: "string", in: "query", desc: "Case-insensitive substring of email or name."}, pCursor, pLimit}},
	{name: "get_user", title: "Get user", method: "GET", path: "/admin/v1/users/{id}", readOnly: true, idempotent: true,
		desc:   "One user account with role, provider link, disabled flag and vault count (GET /admin/v1/users/{id}).",
		params: []mcpParam{idParam("user_id", "User")}},
	{name: "update_user", title: "Disable or enable a user", method: "PATCH", path: "/admin/v1/users/{id}", destructive: true, idempotent: true,
		desc: "Disable or re-enable a user account (PATCH /admin/v1/users/{id}). Disabling signs the user out everywhere (revokes refresh tokens). " +
			"You cannot disable yourself or change a self-deleted account. Audited as user.update.",
		params: []mcpParam{idParam("user_id", "User"), {name: "disabled", typ: "boolean", in: "body", required: true, desc: "true to disable the account, false to enable it."}}},
	{name: "list_vaults", title: "List vaults", method: "GET", path: "/admin/v1/vaults", readOnly: true, idempotent: true,
		desc: "List vaults with their copies, newest first (GET /admin/v1/vaults). Returns {items, next_cursor}.",
		params: []mcpParam{{name: "status", typ: "string", in: "query", enum: vaultStatuses, desc: "Vault status."},
			{name: "provider_id", typ: "string", in: "query", uuid: true, desc: "Only vaults with a copy at this provider (uuid)."},
			{name: "q", typ: "string", in: "query", desc: "Case-insensitive substring of vault name, owner email or vault id."}, pCursor, pLimit}},
	{name: "get_vault", title: "Get vault", method: "GET", path: "/admin/v1/vaults/{id}", readOnly: true, idempotent: true,
		desc:   "One vault with its copies, archive jobs (with tape copies) and restores (GET /admin/v1/vaults/{id}).",
		params: []mcpParam{idParam("vault_id", "Vault")}},
	{name: "list_payments", title: "List payments", method: "GET", path: "/admin/v1/payments", readOnly: true, idempotent: true,
		desc: "List payments, newest first (GET /admin/v1/payments, read-only: admins cannot move money). Returns {items, next_cursor}.",
		params: []mcpParam{
			{name: "status", typ: "string", in: "query", enum: []string{"pending", "confirming", "paid", "failed", "expired", "needs_review"}, desc: "Payment status."},
			{name: "purpose", typ: "string", in: "query", enum: []string{"vault", "staging_extend", "restore"}, desc: "Payment purpose."},
			{name: "method", typ: "string", in: "query", enum: []string{"card", "bitcoin"}, desc: "Payment method."},
			{name: "user_id", typ: "string", in: "query", uuid: true, desc: "Paying user (uuid)."},
			{name: "vault_id", typ: "string", in: "query", uuid: true, desc: "Vault (uuid)."},
			{name: "provider_id", typ: "string", in: "query", uuid: true, desc: "Provider paid (uuid)."},
			pCursor, pLimit}},
	{name: "get_platform", title: "Get platform settings", method: "GET", path: "/v1/platform", readOnly: true, idempotent: true,
		desc: "Current platform settings (public GET /v1/platform): size tiers (GB), period options (days), max providers per vault."},
	{name: "update_platform", title: "Update platform settings", method: "PUT", path: "/admin/v1/platform", destructive: true, idempotent: true,
		desc: "Replace the platform settings (PUT /admin/v1/platform). All three fields are required; read get_platform first. " +
			"Audited as platform.update with the old and new values.",
		params: []mcpParam{
			{name: "size_tiers_gb", typ: "integers", in: "body", required: true, desc: "Vault size tiers in GB, 1-20 entries, each 1-1000000."},
			{name: "period_days", typ: "integers", in: "body", required: true, desc: "Staging period options in days, 1-20 entries, each 1-365."},
			{name: "max_providers_per_vault", typ: "integer", in: "body", required: true, desc: "Maximum copies (providers) per vault, 1-3."}}},
	{name: "list_providers", title: "List providers", method: "GET", path: "/admin/v1/providers", readOnly: true, idempotent: true,
		desc: "List storage providers with owner email, check results and history, newest first (GET /admin/v1/providers). Never includes secrets. Returns {items, next_cursor}.",
		params: []mcpParam{{name: "status", typ: "string", in: "query", enum: providerStatuses, desc: "Provider status."},
			{name: "q", typ: "string", in: "query", desc: "Case-insensitive substring of public name, owner email or provider id."}, pCursor, pLimit}},
	{name: "get_provider", title: "Get provider", method: "GET", path: "/admin/v1/providers/{id}", readOnly: true, idempotent: true,
		desc:   "Full admin view of one provider: profile, pricing, check results and hints, incidents, history (GET /admin/v1/providers/{id}). Never secrets.",
		params: []mcpParam{idParam("provider_id", "Provider")}},
	{name: "create_provider", title: "Create provider", method: "POST", path: "/admin/v1/providers",
		desc: "Create a storage provider directly (POST /admin/v1/providers), in status draft, owned by the account with owner_email. " +
			"If no account has that e-mail one is created (role user, no usable password, e-mail not verified) and mailed a password " +
			"set-up code (valid 7 days) with the next steps; an existing account is told by mail. 409 provider_exists if the account " +
			"already owns a provider, 409 owner_is_admin / account_disabled / account_deleted. Profile fields follow exactly the rules " +
			"of the provider's own PUT /v1/provider (422 validation_failed). Storage and payment credentials cannot be set: the provider " +
			"enters them in the app, then submits for review. Returns the provider (get_provider shape) plus owner_created. " +
			"Audited as provider.create_by_admin.",
		params: append([]mcpParam{
			{name: "owner_email", typ: "string", in: "body", required: true, desc: "E-mail of the owner account (created if missing)."},
			{name: "owner_name", typ: "string", in: "body", desc: "Name for a new owner account, 1-100 characters (default: the public name)."},
			{name: "owner_locale", typ: "string", in: "body", enum: []string{"ro", "en"}, desc: "Language of a new owner account and of its e-mail (default ro)."},
		}, providerProfileParams...)},
	{name: "update_provider", title: "Edit provider profile", method: "PATCH", path: "/admin/v1/providers/{id}", destructive: true, idempotent: true,
		desc: "Edit a provider's public profile and prices (PATCH /admin/v1/providers/{id}); only the fields given change, with exactly " +
			"the rules of the provider's own PUT /v1/provider (422 validation_failed). Pricing is replaced as a whole: when changing any " +
			"price pass staging and archive rates and every restore rate to keep (an omitted restore rate disables that speed). New prices " +
			"apply to new vaults only. An admin rename does not send the provider back to review. Credentials and status cannot be set here. " +
			"Emails the owner; audited as provider.update_by_admin with old and new values. Returns the provider.",
		params: append([]mcpParam{idParam("provider_id", "Provider")}, providerProfileParams...)},
	{name: "delete_provider", title: "Delete provider", method: "DELETE", path: "/admin/v1/providers/{id}", destructive: true,
		desc: "Permanently delete a provider that never held customer data or money (DELETE /admin/v1/providers/{id}), e.g. a test or abandoned sign-up. " +
			"Refused with 409 provider_in_use (with counts) if it has any vault copies, payments, Bitcoin quotes, archive jobs, restores, " +
			"tape copies or incidents: suspend it instead. Deletes its configuration (profile, sealed credentials, storage/payment settings, " +
			"verification records, empty tapes); the owner's user account is kept as a normal account. Cannot be undone. Audited as provider.delete.",
		params: []mcpParam{idParam("provider_id", "Provider"),
			{name: "confirm_name", typ: "string", in: "body", required: true,
				desc: "The provider's exact public name (from get_provider), or its id if it has no name. A mismatch is refused (422 confirmation_mismatch)."}}},
	{name: "approve_provider", title: "Approve provider", method: "POST", path: "/admin/v1/providers/{id}/approve",
		desc: "Approve a pending provider (POST /admin/v1/providers/{id}/approve): it becomes listed for customers. Fails if the provider is " +
			"not pending or is incomplete. Emails the owner; audited as provider.approve.",
		params: []mcpParam{idParam("provider_id", "Provider"), noteParam(false, "Optional review note shown to the provider.")}},
	{name: "reject_provider", title: "Reject provider", method: "POST", path: "/admin/v1/providers/{id}/reject", destructive: true,
		desc:   "Reject a pending provider (POST /admin/v1/providers/{id}/reject). Emails the owner the note; audited as provider.reject.",
		params: []mcpParam{idParam("provider_id", "Provider"), noteParam(true, "Reason shown to the provider (what to fix).")}},
	{name: "suspend_provider", title: "Suspend provider", method: "POST", path: "/admin/v1/providers/{id}/suspend", destructive: true,
		desc: "Suspend an approved or delisted provider (POST /admin/v1/providers/{id}/suspend): it is hidden from customers and gets no new vaults. " +
			"Emails the owner; audited as provider.suspend.",
		params: []mcpParam{idParam("provider_id", "Provider"), noteParam(true, "Reason shown to the provider.")}},
	{name: "reinstate_provider", title: "Reinstate provider", method: "POST", path: "/admin/v1/providers/{id}/reinstate",
		desc:   "Reinstate a suspended provider to approved (POST /admin/v1/providers/{id}/reinstate). Emails the owner; audited as provider.reinstate.",
		params: []mcpParam{idParam("provider_id", "Provider"), noteParam(false, "Optional note shown to the provider.")}},
	{name: "annotate_incident", title: "Annotate provider incident", method: "POST", path: "/admin/v1/providers/{id}/incidents/{iid}/annotate", idempotent: true,
		desc: "Set the admin note on a provider incident (POST /admin/v1/providers/{id}/incidents/{iid}/annotate); replaces any earlier note, " +
			"the incident itself never changes. Returns the provider. Audited as incident.annotate.",
		params: []mcpParam{idParam("provider_id", "Provider"),
			{name: "incident_id", typ: "string", in: "path", key: "iid", required: true, uuid: true, desc: "Incident id (uuid), from get_provider."},
			noteParam(true, "Admin note.")}},
	{name: "list_audit_log", title: "List audit log", method: "GET", path: "/admin/v1/audit-log", readOnly: true, idempotent: true,
		desc: "Audit log entries, newest first (GET /admin/v1/audit-log). Entries made through MCP have details.via = \"mcp\". Returns {items, next_cursor}.",
		params: []mcpParam{{name: "action", typ: "string", in: "query", desc: "Exact action, e.g. provider.suspend, user.update, platform.update."},
			{name: "target_type", typ: "string", in: "query", desc: "Exact target type, e.g. provider, user, platform, incident."},
			{name: "target_id", typ: "string", in: "query", desc: "Exact target id."}, pCursor, pLimit}},
}

func findMCPTool(name string) *mcpTool {
	for i := range mcpTools {
		if mcpTools[i].name == name {
			return &mcpTools[i]
		}
	}
	return nil
}

func (t *mcpTool) descriptor() map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range t.params {
		var sch map[string]any
		switch p.typ {
		case "integers":
			sch = map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}
		case "strings":
			sch = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		default:
			sch = map[string]any{"type": p.typ}
		}
		if p.name == "limit" {
			sch["minimum"], sch["maximum"] = 1, 200
		}
		if p.uuid {
			sch["format"] = "uuid"
		}
		if len(p.enum) > 0 {
			sch["enum"] = p.enum
		}
		if p.name == "note" {
			sch["maxLength"] = 2000
			if p.required {
				sch["minLength"] = 1
			}
		}
		sch["description"] = p.desc
		props[p.name] = sch
		if p.required {
			required = append(required, p.name)
		}
	}
	return map[string]any{
		"name":        t.name,
		"title":       t.title,
		"description": t.desc,
		"inputSchema": map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false},
		"annotations": map[string]any{
			"title":           t.title,
			"readOnlyHint":    t.readOnly,
			"destructiveHint": t.destructive,
			"idempotentHint":  t.idempotent,
			"openWorldHint":   false,
		},
	}
}

// ---- tool execution ----------------------------------------------------------------------

func toolResult(isError bool, v any) map[string]any {
	var text string
	switch x := v.(type) {
	case []byte:
		var buf bytes.Buffer
		if json.Indent(&buf, bytes.TrimSpace(x), "", "  ") == nil {
			text = buf.String()
		} else {
			text = string(x)
		}
	default:
		b, _ := json.MarshalIndent(v, "", "  ")
		text = string(b)
	}
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

func toolArgError(msg string) map[string]any {
	return toolResult(true, map[string]any{"error": map[string]string{"code": "invalid_arguments", "message": msg}})
}

// buildRequest validates the arguments against the tool's schema and returns the path, query and
// JSON body of the equivalent admin API request.
func (t *mcpTool) buildRequest(raw json.RawMessage) (string, url.Values, []byte, error) {
	args := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&args); err != nil {
			return "", nil, nil, errors.New("arguments must be a JSON object")
		}
	}
	known := map[string]bool{}
	for _, p := range t.params {
		known[p.name] = true
	}
	for k := range args {
		if !known[k] {
			return "", nil, nil, errors.New("unknown argument: " + k)
		}
	}
	path := t.path
	query := url.Values{}
	var body map[string]any
	for _, p := range t.params {
		v, ok := args[p.name]
		if !ok || v == nil {
			if p.required {
				return "", nil, nil, errors.New("missing required argument: " + p.name)
			}
			continue
		}
		var str string
		var val any
		switch p.typ {
		case "string":
			s, ok := v.(string)
			if !ok {
				return "", nil, nil, errors.New(p.name + " must be a string")
			}
			if p.uuid && !isUUID(s) {
				return "", nil, nil, errors.New(p.name + " must be a uuid")
			}
			if len(p.enum) > 0 && !slices.Contains(p.enum, s) {
				return "", nil, nil, errors.New(p.name + " must be one of " + strings.Join(p.enum, ", "))
			}
			str, val = s, s
		case "integer":
			n, err := jsonInt(v)
			if err != nil {
				return "", nil, nil, errors.New(p.name + " must be an integer")
			}
			str, val = strconv.FormatInt(n, 10), n
		case "boolean":
			b, ok := v.(bool)
			if !ok {
				return "", nil, nil, errors.New(p.name + " must be a boolean")
			}
			str, val = strconv.FormatBool(b), b
		case "integers":
			arr, ok := v.([]any)
			if !ok {
				return "", nil, nil, errors.New(p.name + " must be an array of integers")
			}
			ns := make([]int64, len(arr))
			for i, x := range arr {
				n, err := jsonInt(x)
				if err != nil {
					return "", nil, nil, errors.New(p.name + " must be an array of integers")
				}
				ns[i] = n
			}
			val = ns
		case "strings":
			arr, ok := v.([]any)
			if !ok {
				return "", nil, nil, errors.New(p.name + " must be an array of strings")
			}
			ss := make([]string, len(arr))
			for i, x := range arr {
				if ss[i], ok = x.(string); !ok {
					return "", nil, nil, errors.New(p.name + " must be an array of strings")
				}
			}
			val = ss
		}
		key := p.key
		if key == "" {
			key = p.name
		}
		switch p.in {
		case "path":
			path = strings.Replace(path, "{"+key+"}", url.PathEscape(str), 1)
		case "query":
			query.Set(key, str)
		case "body":
			if body == nil {
				body = map[string]any{}
			}
			m := body
			parts := strings.Split(key, ".")
			for _, part := range parts[:len(parts)-1] {
				sub, ok := m[part].(map[string]any)
				if !ok {
					sub = map[string]any{}
					m[part] = sub
				}
				m = sub
			}
			m[parts[len(parts)-1]] = val
		}
	}
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	return path, query, b, nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

func jsonInt(v any) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	if i, err := n.Int64(); err == nil {
		return i, nil
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
		return 0, errors.New("not an integer")
	}
	return int64(f), nil
}

// mcpCall runs a tool by serving the equivalent admin API request in-process through the same
// handlers (and the same requireAdmin check) as /admin/v1. The caller (user + MCP token id) is
// carried in the context, so audit entries are attributed to the operator and marked via=mcp.
func (s *Server) mcpCall(r *http.Request, t *mcpTool, args json.RawMessage) map[string]any {
	path, query, body, err := t.buildRequest(args)
	if err != nil {
		return toolArgError(err.Error())
	}
	u := path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	// Drop the outer router's route context so the admin router routes this request afresh.
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, nil)
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, t.method, u, rd)
	if err != nil {
		return toolArgError("invalid arguments")
	}
	req.RemoteAddr = r.RemoteAddr // audit ip, same rules as the REST API
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.mcpAdminRouter().ServeHTTP(rec, req)
	if rec.Code >= 400 {
		var e struct {
			Error json.RawMessage `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		return toolResult(true, map[string]any{"http_status": rec.Code, "error": e.Error})
	}
	if rec.Body.Len() == 0 {
		return toolResult(false, map[string]any{"http_status": rec.Code})
	}
	return toolResult(false, rec.Body.Bytes())
}

// mcpAdminRouter is the admin API as seen by MCP tools: the same handlers and requireAdmin check
// as /admin/v1, behind MCP token authentication instead of the JWT authn middleware.
func (s *Server) mcpAdminRouter() http.Handler {
	s.mcpRouterOnce.Do(func() {
		r := chi.NewRouter()
		r.Route("/admin/v1", func(r chi.Router) {
			r.Use(s.requireAdmin)
			s.adminRoutes(r)
		})
		r.Get("/v1/platform", s.h(s.getPlatform))
		s.mcpRouter = r
	})
	return s.mcpRouter
}
