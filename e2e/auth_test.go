//go:build integration

package e2e

import "testing"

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
