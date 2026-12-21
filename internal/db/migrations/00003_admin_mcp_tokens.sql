-- Admin MCP tokens: long-lived bearer tokens for the operator's MCP endpoint (POST /admin/mcp).
-- Only the SHA-256 (hex) of the secret is stored; the secret is shown once by
-- `zerobunkerd mcp-token create`. Every request re-checks that the owner is still an enabled admin.

-- +goose Up
CREATE TABLE admin_mcp_tokens (
    id            uuid PRIMARY KEY,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          text NOT NULL,
    token_hash    text NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    expires_at    timestamptz,
    revoked_at    timestamptz
);
CREATE INDEX admin_mcp_tokens_user_idx ON admin_mcp_tokens(user_id);

-- +goose Down
DROP TABLE admin_mcp_tokens;
