package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/auth"
	"github.com/ZeroBunker/backend/internal/mailer"
)

const (
	verifyCodeTTL   = 24 * time.Hour
	resetCodeTTL    = time.Hour
	maxCodeAttempts = 5
)

type tokenResp struct {
	User         *User  `json:"user"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func normalizeEmail(e string) (string, error) {
	e = strings.ToLower(strings.TrimSpace(e))
	if len(e) > 254 || e == "" {
		return "", errValidation("invalid email")
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || !strings.Contains(e, "@") {
		return "", errValidation("invalid email")
	}
	return e, nil
}

func validLocale(l string) bool { return l == "ro" || l == "en" }

func validName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || len([]rune(n)) > 100 {
		return "", errValidation("name must be 1-100 characters")
	}
	return n, nil
}

func (s *Server) newSession(ctx context.Context, tx pgx.Tx, u *User, family uuid.UUID) (*tokenResp, error) {
	now := s.now()
	access, err := s.jwt.Issue(u.ID, u.Role, now)
	if err != nil {
		return nil, err
	}
	tok, hash, err := auth.NewOpaqueToken()
	if err != nil {
		return nil, err
	}
	if family == uuid.Nil {
		family = uuid.New()
	}
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		uuid.New(), u.ID, family, hash, now.Add(s.cfg.RefreshTokenTTL)); err != nil {
		return nil, err
	}
	return &tokenResp{User: u, AccessToken: access, RefreshToken: tok, ExpiresIn: int64(s.cfg.AccessTokenTTL.Seconds())}, nil
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email, Password, Name, Locale string
		AccountType                   string `json:"account_type"` // customer (default) | provider
		Provider                      *struct {
			PublicName string `json:"public_name"`
			Country    string `json:"country"`
		} `json:"provider"` // optional: also creates the draft provider with these fields
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if ok, _ := s.registerLimiter.Allow("reg:" + s.clientIP(r)); !ok {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many registrations, try later")
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return err
	}
	name, err := validName(in.Name)
	if err != nil {
		return err
	}
	if in.Locale == "" {
		in.Locale = "ro"
	}
	if !validLocale(in.Locale) {
		return errValidation("locale must be ro or en")
	}
	if in.AccountType == "" {
		in.AccountType = "customer"
		if in.Provider != nil {
			in.AccountType = "provider"
		}
	}
	var provName, provCountry string
	if in.Provider != nil {
		provName = strings.TrimSpace(in.Provider.PublicName)
		provCountry = strings.ToUpper(strings.TrimSpace(in.Provider.Country))
		if l := len([]rune(provName)); provName != "" && (l < 2 || l > 100) {
			return errValidation("provider.public_name must be 2-100 characters")
		}
		if provCountry != "" && !countryRe.MatchString(provCountry) {
			return errValidation("provider.country must be an ISO 3166-1 alpha-2 code")
		}
	}
	if in.AccountType != "customer" && in.AccountType != "provider" {
		return errValidation("account_type must be customer or provider")
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return errValidation(err.Error())
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	var resp *tokenResp
	var code, userID string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		id := uuid.New()
		if _, err := tx.Exec(r.Context(), `INSERT INTO users (id, email, name, locale, password_hash) VALUES ($1,$2,$3,$4,$5)`,
			id, email, name, in.Locale, hash); err != nil {
			if isUniqueViolation(err, "") {
				return errConflict("email_taken", "an account with this email already exists")
			}
			return err
		}
		if in.AccountType == "provider" {
			pid, err := insertProvider(r.Context(), tx, id.String())
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE providers SET public_name = $2, country = $3, contact_email = $4 WHERE id = $1`,
				pid, provName, provCountry, email); err != nil {
				return err
			}
		}
		u, err := getUser(r.Context(), tx, "u.id = $1", id)
		if err != nil {
			return err
		}
		userID = u.ID
		if code, err = s.newEmailCode(r.Context(), tx, u.ID, "verify", verifyCodeTTL); err != nil {
			return err
		}
		resp, err = s.newSession(r.Context(), tx, u, uuid.Nil)
		return err
	})
	if err != nil {
		return err
	}
	s.sendMail(userID, mailer.VerifyEmail(email, in.Locale, code))
	writeJSON(w, http.StatusCreated, resp)
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Email, Password string }
	if err := decode(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	okIP, _ := s.loginIPLimiter.Allow("login-ip:" + s.clientIP(r))
	if ok, _ := s.loginLimiter.Allow("login:" + s.clientIP(r) + ":" + email); !ok || !okIP {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many login attempts, try later")
	}
	u, err := getUser(r.Context(), s.db, "u.email = $1", email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			auth.DummyVerify(in.Password)
			return apiErr(http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		}
		return err
	}
	if u.deleted() || !auth.VerifyPassword(in.Password, u.passwordHash) {
		return apiErr(http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
	}
	if u.disabled {
		return errForbidden("account_disabled", "account is disabled")
	}
	var resp *tokenResp
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		resp, err = s.newSession(r.Context(), tx, u, uuid.Nil)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	invalid := apiErr(http.StatusUnauthorized, "invalid_token", "invalid or expired refresh token")
	if in.RefreshToken == "" {
		return invalid
	}
	var resp *tokenResp
	reuse := false
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		var id, family uuid.UUID
		var userID string
		var expires time.Time
		var revoked *time.Time
		err := tx.QueryRow(r.Context(), `SELECT id, family_id, user_id::text, expires_at, revoked_at FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
			auth.HashToken(in.RefreshToken)).Scan(&id, &family, &userID, &expires, &revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid
		}
		if err != nil {
			return err
		}
		if revoked != nil {
			reuse = true // a rotated token was replayed: kill the whole family
			return nil
		}
		if s.now().After(expires) {
			return invalid
		}
		u, err := getUser(r.Context(), tx, "u.id = $1", userID)
		if err != nil {
			return err
		}
		if u.deleted() {
			return invalid
		}
		if u.disabled {
			return errForbidden("account_disabled", "account is disabled")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		resp, err = s.newSession(r.Context(), tx, u, family)
		return err
	})
	if err != nil {
		return err
	}
	if reuse {
		_, _ = s.db.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE family_id =
			(SELECT family_id FROM refresh_tokens WHERE token_hash = $1) AND revoked_at IS NULL`, auth.HashToken(in.RefreshToken))
		s.log.Warn("refresh token reuse detected; session family revoked")
		return invalid
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.RefreshToken != "" {
		if _, err := s.db.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL`,
			auth.HashToken(in.RefreshToken)); err != nil {
			return err
		}
	}
	return noContent(w)
}

// newEmailCode invalidates previous unused codes of that purpose and stores a new hashed code.
func (s *Server) newEmailCode(ctx context.Context, tx pgx.Tx, userID, purpose string, ttl time.Duration) (string, error) {
	code, err := auth.NewSixDigitCode()
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE email_codes SET used_at = now() WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL`, userID, purpose); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO email_codes (id, user_id, purpose, code_hash, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		uuid.New(), userID, purpose, auth.HashEmailCode(userID, purpose, code), s.now().Add(ttl))
	return code, err
}

var errInvalidCode = apiErr(http.StatusUnprocessableEntity, "invalid_code", "invalid or expired code")

// checkEmailCode validates a code; wrong guesses count against the code (max 5).
// It returns (false, nil) for a wrong/expired code: the caller must COMMIT (so the attempt
// counter persists) and then answer errInvalidCode.
func (s *Server) checkEmailCode(ctx context.Context, tx pgx.Tx, userID, purpose, code string) (bool, error) {
	var id uuid.UUID
	var hash []byte
	var attempts int
	var expires time.Time
	err := tx.QueryRow(ctx, `SELECT id, code_hash, attempts, expires_at FROM email_codes
		WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL ORDER BY created_at DESC LIMIT 1 FOR UPDATE`, userID, purpose).
		Scan(&id, &hash, &attempts, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if attempts >= maxCodeAttempts || s.now().After(expires) {
		return false, nil
	}
	if subtle.ConstantTimeCompare(hash, auth.HashEmailCode(userID, purpose, strings.TrimSpace(code))) != 1 {
		_, err := tx.Exec(ctx, `UPDATE email_codes SET attempts = attempts + 1 WHERE id = $1`, id)
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE email_codes SET used_at = now() WHERE id = $1`, id)
	return err == nil, err
}

func (s *Server) verifyEmail(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	var in struct{ Token string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if u.EmailVerified {
		return noContent(w)
	}
	ok := false
	err := s.inTx(r.Context(), func(tx pgx.Tx) (err error) {
		if ok, err = s.checkEmailCode(r.Context(), tx, u.ID, "verify", in.Token); err != nil || !ok {
			return err
		}
		_, err = tx.Exec(r.Context(), `UPDATE users SET email_verified_at = now(), updated_at = now() WHERE id = $1`, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	if !ok {
		return errInvalidCode
	}
	return noContent(w)
}

func (s *Server) resendVerification(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	if u.EmailVerified {
		return noContent(w)
	}
	if ok, _ := s.emailLimiter.Allow("verify:" + u.ID); !ok {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many requests, try later")
	}
	var code string
	err := s.inTx(r.Context(), func(tx pgx.Tx) (err error) {
		code, err = s.newEmailCode(r.Context(), tx, u.ID, "verify", verifyCodeTTL)
		return err
	})
	if err != nil {
		return err
	}
	s.sendMail(u.ID, mailer.VerifyEmail(u.Email, u.Locale, code))
	return noContent(w)
}

func (s *Server) forgotPassword(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Email string }
	if err := decode(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	okIP, _ := s.registerLimiter.Allow("forgot-ip:" + s.clientIP(r))
	okEmail, _ := s.emailLimiter.Allow("forgot:" + email)
	if !okIP || !okEmail || email == "" {
		return noContent(w) // always 204, never reveal anything
	}
	u, err := getUser(r.Context(), s.db, "u.email = $1", email)
	if err != nil || u.disabled || u.deleted() {
		return noContent(w)
	}
	var code string
	if err := s.inTx(r.Context(), func(tx pgx.Tx) (err error) {
		code, err = s.newEmailCode(r.Context(), tx, u.ID, "reset", resetCodeTTL)
		return err
	}); err != nil {
		s.log.Error("forgot password", "err", err)
		return noContent(w)
	}
	s.sendMail(u.ID, mailer.PasswordReset(u.Email, u.Locale, code))
	return noContent(w)
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Email, Token, Password string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return errValidation(err.Error())
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if ok, _ := s.loginLimiter.Allow("reset:" + s.clientIP(r) + ":" + email); !ok {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many attempts, try later")
	}
	u, err := getUser(r.Context(), s.db, "u.email = $1", email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errInvalidCode
		}
		return err
	}
	if u.deleted() {
		return errInvalidCode
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	ok := false
	err = s.inTx(r.Context(), func(tx pgx.Tx) (err error) {
		if ok, err = s.checkEmailCode(r.Context(), tx, u.ID, "reset", in.Token); err != nil || !ok {
			return err
		}
		// Receiving the code proves control of the mailbox, so the email counts as verified.
		if _, err := tx.Exec(r.Context(), `UPDATE users SET password_hash = $2, email_verified_at = COALESCE(email_verified_at, now()), updated_at = now() WHERE id = $1`, u.ID, hash); err != nil {
			return err
		}
		_, err = tx.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	if !ok {
		return errInvalidCode
	}
	return noContent(w)
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, currentUser(r))
	return nil
}

func (s *Server) patchMe(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	var in struct {
		Name   *string `json:"name"`
		Locale *string `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	name, locale := u.Name, u.Locale
	if in.Name != nil {
		n, err := validName(*in.Name)
		if err != nil {
			return err
		}
		name = n
	}
	if in.Locale != nil {
		if !validLocale(*in.Locale) {
			return errValidation("locale must be ro or en")
		}
		locale = *in.Locale
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE users SET name = $2, locale = $3, updated_at = now() WHERE id = $1`, u.ID, name, locale); err != nil {
		return err
	}
	nu, err := getUser(r.Context(), s.db, "u.id = $1", u.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, nu)
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if ok, _ := s.loginLimiter.Allow("chpw:" + u.ID); !ok {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many attempts, try later")
	}
	if !auth.VerifyPassword(in.CurrentPassword, u.passwordHash) {
		return apiErr(http.StatusUnprocessableEntity, "invalid_credentials", "current password is wrong")
	}
	if err := auth.ValidatePassword(in.NewPassword); err != nil {
		return errValidation(err.Error())
	}
	hash, err := auth.HashPassword(in.NewPassword)
	if err != nil {
		return err
	}
	// Like a reset, a change ends every session (this one included): a refresh token taken
	// before the change must not outlive it. Clients sign in again with the new password.
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, u.ID, hash); err != nil {
			return err
		}
		_, err := tx.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	return noContent(w)
}

// sendMail delivers asynchronously; failures are logged by mail kind and user id only
// (never the recipient address, subject or body).
func (s *Server) sendMail(userID string, m mailer.Message) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.mail.Send(ctx, m); err != nil {
			s.log.Error("send mail failed", "kind", m.Kind, "user_id", userID, "err", err)
		}
	}()
}

func (s *Server) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
