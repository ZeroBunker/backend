//go:build integration

package e2e

import (
	"context"
	"testing"

	"github.com/ZeroBunker/backend/internal/app"
)

// TestPasswordChangeEndsAllSessions: after POST /v1/me/password every refresh token issued before
// the change (this device's and any other's) is revoked; only the new password signs in.
func TestPasswordChangeEndsAllSessions(t *testing.T) {
	e := setup(t)
	u, email := e.register("chpw", nil) // session 1
	var other tokens                    // session 2 (another device)
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "correct horse 1"}), "login").json(t, &other)

	e.must(204, e.do("POST", "/v1/me/password", u.AccessToken,
		map[string]string{"current_password": "correct horse 1", "new_password": "brand new pass 2"}), "change password")

	for _, rt := range []string{u.RefreshToken, other.RefreshToken} {
		e.mustErr(401, "invalid_token", e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": rt}), "refresh token from before the change")
	}
	e.mustErr(401, "invalid_credentials", e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "correct horse 1"}), "old password")
	var fresh tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "brand new pass 2"}), "new password").json(t, &fresh)
	e.must(200, e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": fresh.RefreshToken}), "session after the change")
}

// TestAdminPasswordResetEndsAllSessions: a platform admin can reset a forgotten password with the
// emailed code; every refresh token issued before the reset is revoked, the code is single use and
// only the new password signs in (still as admin).
func TestAdminPasswordResetEndsAllSessions(t *testing.T) {
	e := setup(t)
	email := randomEmail("admreset")
	if _, err := app.CreateAdmin(context.Background(), e.pool, email, "admin password 1", "E2E Reset Admin"); err != nil {
		t.Fatal(err)
	}
	var s1, s2 tokens // two devices
	for _, s := range []*tokens{&s1, &s2} {
		e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "admin password 1"}), "admin login").json(t, s)
	}

	e.must(204, e.do("POST", "/v1/auth/password/forgot", "", map[string]string{"email": email}), "forgot")
	code := mailCode(t, email, "password reset")
	e.mustErr(422, "validation_failed", e.do("POST", "/v1/auth/password/reset", "", map[string]string{"email": email, "token": code, "password": "short"}), "weak password")
	e.must(204, e.do("POST", "/v1/auth/password/reset", "", map[string]string{"email": email, "token": code, "password": "new admin pass 2"}), "reset")
	if r := e.do("POST", "/v1/auth/password/reset", "", map[string]string{"email": email, "token": code, "password": "another pass 3"}); r.status == 204 {
		t.Fatal("reset code accepted twice")
	}

	for _, rt := range []string{s1.RefreshToken, s2.RefreshToken} {
		e.mustErr(401, "invalid_token", e.do("POST", "/v1/auth/refresh", "", map[string]string{"refresh_token": rt}), "refresh token from before the reset")
	}
	e.mustErr(401, "invalid_credentials", e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "admin password 1"}), "old password")
	var fresh tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "new admin pass 2"}), "new password").json(t, &fresh)
	if fresh.User.Role != "admin" {
		t.Fatalf("role after reset: %q", fresh.User.Role)
	}
	e.must(200, e.do("GET", "/admin/v1/stats", fresh.AccessToken, nil), "admin API after reset")
}
