package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Admin MCP tokens authenticate the operator's MCP client on POST /admin/mcp and nowhere else.
// Format: "zbmcp_" + base64url(32 random bytes). Only sha256(token) in hex is stored.

const mcpTokenPrefix = "zbmcp_"

// MCPToken describes a token without its secret (zerobunkerd mcp-token list).
type MCPToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	UserEmail  string     `json:"user_email"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

func hashMCPToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func newMCPTokenSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return mcpTokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseMCPTokenTTL parses "90d", "12h", "30m" (Go durations plus a d suffix). "" = no expiry.
func ParseMCPTokenTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, fmt.Errorf("invalid expiry %q", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid expiry %q (use e.g. 90d or 720h)", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("expiry must be positive, got %q", s)
	}
	return d, nil
}

// cliAudit records an action taken with the zerobunkerd CLI on the server: there is no signed-in
// actor (actor_id/actor_email stay NULL), the ip column reads "cli" and details.via = "cli".
func cliAudit(ctx context.Context, tx pgx.Tx, action, targetType, targetID string, details map[string]any) error {
	details["via"] = "cli"
	b, _ := json.Marshal(details)
	_, err := tx.Exec(ctx, `INSERT INTO audit_log (id, action, target_type, target_id, details, ip) VALUES ($1,$2,$3,$4,$5,'cli')`,
		uuid.New(), action, targetType, targetID, b)
	return err
}

// CreateMCPToken issues an admin MCP token for the platform admin with this email (zerobunkerd
// mcp-token create). ttl 0 = no expiry. The returned token is the only copy of the secret.
func CreateMCPToken(ctx context.Context, pool *pgxpool.Pool, email, name string, ttl time.Duration) (id, token string, err error) {
	e, err := normalizeEmail(email)
	if err != nil {
		return "", "", errors.New("invalid email")
	}
	n, err := validName(name)
	if err != nil {
		return "", "", errors.New("name must be 1-100 characters")
	}
	if ttl < 0 {
		return "", "", errors.New("expiry must be positive")
	}
	u, err := getUser(ctx, pool, "u.email = $1", e)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("no user with email %s", e)
	}
	if err != nil {
		return "", "", err
	}
	if u.Role != "admin" || u.deleted() {
		return "", "", errors.New("the user is not a platform admin: MCP tokens are for platform admins only")
	}
	if u.disabled {
		return "", "", errors.New("the user is disabled")
	}
	token, err = newMCPTokenSecret()
	if err != nil {
		return "", "", err
	}
	tid := uuid.New()
	var expires *time.Time
	if ttl > 0 {
		t := time.Now().UTC().Add(ttl)
		expires = &t
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO admin_mcp_tokens (id, user_id, name, token_hash, expires_at) VALUES ($1,$2,$3,$4,$5)`,
			tid, u.ID, n, hashMCPToken(token), expires); err != nil {
			return err
		}
		return cliAudit(ctx, tx, "mcp_token.create", "mcp_token", tid.String(),
			map[string]any{"name": n, "user_id": u.ID, "user_email": u.Email, "expires_at": expires})
	})
	if err != nil {
		return "", "", err
	}
	return tid.String(), token, nil
}

// ListMCPTokens lists every admin MCP token (never the secrets), newest first.
func ListMCPTokens(ctx context.Context, pool *pgxpool.Pool) ([]MCPToken, error) {
	rows, err := pool.Query(ctx, `SELECT t.id::text, t.user_id::text, u.email, t.name, t.created_at, t.last_used_at, t.expires_at, t.revoked_at
		FROM admin_mcp_tokens t JOIN users u ON u.id = t.user_id ORDER BY t.created_at DESC, t.id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (MCPToken, error) {
		var t MCPToken
		err := row.Scan(&t.ID, &t.UserID, &t.UserEmail, &t.Name, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt, &t.RevokedAt)
		return t, err
	})
}

// RevokeMCPToken revokes a token by id (idempotent: an already revoked token stays revoked).
func RevokeMCPToken(ctx context.Context, pool *pgxpool.Pool, id string) error {
	tid, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return errors.New("token id must be a uuid (see mcp-token list)")
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var userID, email string
		var already bool
		err := tx.QueryRow(ctx, `SELECT t.user_id::text, u.email, t.revoked_at IS NOT NULL FROM admin_mcp_tokens t JOIN users u ON u.id = t.user_id
			WHERE t.id = $1 FOR UPDATE OF t`, tid).Scan(&userID, &email, &already)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("no MCP token with id %s", tid)
		}
		if err != nil || already {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE admin_mcp_tokens SET revoked_at = now() WHERE id = $1`, tid); err != nil {
			return err
		}
		return cliAudit(ctx, tx, "mcp_token.revoke", "mcp_token", tid.String(), map[string]any{"user_id": userID, "user_email": email})
	})
}

// mcpAuthResult is the outcome of authenticating an MCP bearer token.
type mcpAuthResult struct {
	tokenID string
	user    *User
}

var (
	errMCPInvalidToken = apiErr(401, "invalid_token", "invalid, revoked or expired MCP token")
	errMCPForbidden    = errForbidden("forbidden", "the token's owner is not an enabled platform admin")
)

// lookupMCPToken resolves a presented token. It returns errMCPInvalidToken for an unknown,
// revoked or expired token (with the token id when it exists, for rate limiting) and
// errMCPForbidden when the owner is no longer an enabled platform admin.
func (s *Server) lookupMCPToken(ctx context.Context, tok string) (string, *mcpAuthResult, error) {
	if !strings.HasPrefix(tok, mcpTokenPrefix) || len(tok) > 200 {
		return "", nil, errMCPInvalidToken
	}
	want := hashMCPToken(tok)
	var id, userID, stored string
	var expires, revoked *time.Time
	err := s.db.QueryRow(ctx, `SELECT id::text, user_id::text, token_hash, expires_at, revoked_at FROM admin_mcp_tokens WHERE token_hash = $1`, want).
		Scan(&id, &userID, &stored, &expires, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, errMCPInvalidToken
	}
	if err != nil {
		return "", nil, err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(want)) != 1 {
		return "", nil, errMCPInvalidToken
	}
	if revoked != nil || (expires != nil && !s.now().Before(*expires)) {
		return id, nil, errMCPInvalidToken
	}
	u, err := getUser(ctx, s.db, "u.id = $1", userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, nil, errMCPForbidden
	}
	if err != nil {
		return id, nil, err
	}
	if u.Role != "admin" || u.disabled || u.deleted() {
		return id, nil, errMCPForbidden
	}
	// Cheap, throttled usage stamp: at most one write per token per minute.
	if _, err := s.db.Exec(ctx, `UPDATE admin_mcp_tokens SET last_used_at = now()
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id); err != nil {
		s.log.Warn("mcp token last_used_at", "err", err)
	}
	return id, &mcpAuthResult{tokenID: id, user: u}, nil
}
