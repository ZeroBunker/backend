package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/auth"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/state"
)

// Platform admins review providers. They see check results and hints, never secrets (the
// provider view carries none), cannot move money and cannot operate a provider's jobs.

func (s *Server) adminProviderView(p *Provider, ownerEmail string) AdminProvider {
	return AdminProvider{Provider: p, OwnerEmail: ownerEmail, DeletedAt: p.deletedAt}
}

// GET /admin/v1/providers?status=&q=
func (s *Server) adminListProviders(w http.ResponseWriter, r *http.Request) error {
	pg, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{}
	conds := []string{"TRUE"}
	if st := r.URL.Query().Get("status"); st != "" {
		args = append(args, st)
		conds = append(conds, "p.status = $"+itoa(len(args)))
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		args = append(args, "%"+likeEscape(strings.ToLower(q))+"%")
		n := itoa(len(args))
		conds = append(conds, "(lower(p.public_name) LIKE $"+n+" OR lower(u.email) LIKE $"+n+" OR p.id::text LIKE $"+n+")")
	}
	rows, err := s.db.Query(r.Context(), `SELECT `+providerCols+`, u.email FROM providers p JOIN users u ON u.id = p.owner_user_id WHERE `+
		strings.Join(conds, " AND ")+` AND `+pg.where("p.created_at", "p.id", true, &args)+pg.orderLimit("p.created_at", "p.id", true), args...)
	if err != nil {
		return err
	}
	var items []AdminProvider
	var ps []*Provider
	for rows.Next() {
		var email string
		p, err := s.scanProvider(rows, &email)
		if err != nil {
			rows.Close()
			return err
		}
		ps = append(ps, p)
		items = append(items, s.adminProviderView(p, email))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := s.fillHistory(r.Context(), s.db, ps...); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, pg, func(x AdminProvider) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) adminProvider(r *http.Request, q querier) (*AdminProvider, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("provider")
	}
	return s.adminProviderByID(r.Context(), q, id.String())
}

// AdminProviderOwner is the account that owns a provider (platform admins only).
type AdminProviderOwner struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	Name          string    `json:"name"`
	Locale        string    `json:"locale"`
	EmailVerified bool      `json:"email_verified"`
	Disabled      bool      `json:"disabled"`
	Deleted       bool      `json:"deleted"`
	CreatedAt     time.Time `json:"created_at"`
}

// AdminProviderUsage counts what ties a provider to customers and money (never amounts per customer).
type AdminProviderUsage struct {
	providerUsage
	Vaults         int64            `json:"vaults"`
	CopiesByStatus map[string]int64 `json:"copies_by_status"`
	PaymentsPaid   int64            `json:"payments_paid"`
	PaidCents      int64            `json:"paid_cents"`
	Tapes          int64            `json:"tapes"`
}

// AdminProviderDetail is GET /admin/v1/providers/{id}: the admin view plus the owner, usage counts,
// what blocks a hard delete and the provider's own audit trail (status changes, profile and
// settings updates; details never hold secrets).
type AdminProviderDetail struct {
	AdminProvider
	Owner          AdminProviderOwner `json:"owner"`
	Usage          AdminProviderUsage `json:"usage"`
	DeleteBlockers []string           `json:"delete_blockers"`
	Activity       []AuditEntry       `json:"activity"`
}

const providerActivityLimit = 100

func (s *Server) adminProviderDetail(ctx context.Context, q querier, ap *AdminProvider) (*AdminProviderDetail, error) {
	d := &AdminProviderDetail{AdminProvider: *ap, DeleteBlockers: []string{}, Activity: []AuditEntry{}}
	o := &d.Owner
	var verified *time.Time
	var disabled, deleted *time.Time
	if err := q.QueryRow(ctx, `SELECT id::text, email, name, locale, email_verified_at, disabled_at, deleted_at, created_at FROM users WHERE id = $1`,
		ap.OwnerUserID).Scan(&o.ID, &o.Email, &o.Name, &o.Locale, &verified, &disabled, &deleted, &o.CreatedAt); err != nil {
		return nil, err
	}
	o.EmailVerified, o.Disabled, o.Deleted = verified != nil, disabled != nil, deleted != nil
	u, err := loadProviderUsage(ctx, q, ap.ID)
	if err != nil {
		return nil, err
	}
	d.Usage.providerUsage = u
	if b := u.blockers(); b != nil {
		d.DeleteBlockers = b
	}
	if err := q.QueryRow(ctx, `SELECT
		(SELECT count(DISTINCT vault_id) FROM vault_copies WHERE provider_id = $1),
		(SELECT count(*) FROM payments WHERE provider_id = $1 AND status = 'paid'),
		COALESCE((SELECT sum(amount_cents) FROM payments WHERE provider_id = $1 AND status = 'paid'), 0)::bigint,
		(SELECT count(*) FROM tapes WHERE provider_id = $1)`, ap.ID).
		Scan(&d.Usage.Vaults, &d.Usage.PaymentsPaid, &d.Usage.PaidCents, &d.Usage.Tapes); err != nil {
		return nil, err
	}
	d.Usage.CopiesByStatus = map[string]int64{}
	rows, err := q.Query(ctx, `SELECT status, count(*) FROM vault_copies WHERE provider_id = $1 GROUP BY status`, ap.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		d.Usage.CopiesByStatus[st] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `SELECT a.id::text, a.actor_id::text, a.actor_email, a.action, a.target_type, a.target_id, a.details, a.ip, a.created_at
		FROM audit_log a WHERE a.provider_id = $1 AND a.action LIKE 'provider.%' ORDER BY a.created_at DESC, a.id DESC LIMIT `+itoa(providerActivityLimit), ap.ID)
	if err != nil {
		return nil, err
	}
	act, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		err := row.Scan(&e.ID, &e.ActorID, &e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID, &e.Details, &e.IP, &e.CreatedAt)
		return e, err
	})
	if err != nil {
		return nil, err
	}
	if act != nil {
		d.Activity = act
	}
	return d, nil
}

func (s *Server) adminGetProvider(w http.ResponseWriter, r *http.Request) error {
	p, err := s.adminProvider(r, s.db)
	if err != nil {
		return err
	}
	d, err := s.adminProviderDetail(r.Context(), s.db, p)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

// ---- admin create / edit ------------------------------------------------------------------

// providerProfileFields are the fields of PUT /v1/provider: the only ones an admin may set.
var providerProfileFields = []string{"public_name", "country", "languages", "description", "contact_email", "contact_phone", "pricing"}

// providerSecretFields name provider-owned credentials and settings: the admin API refuses them
// explicitly (they are set by the provider, in the app; admins only see check results and hints).
var providerSecretFields = []string{"storage", "payments", "stripe", "bitcoin", "endpoint", "bucket", "region", "access_key", "secret_key",
	"force_path_style", "restricted_key", "stripe_key", "xpub", "address", "btc", "status", "review_note"}

// decodeAdminProviderBody decodes a create/edit body into in, refusing any field that is not one of
// the profile fields (plus extra). Credentials get a clear 422 field_not_editable.
func decodeAdminProviderBody(r *http.Request, in any, extra ...string) (map[string]json.RawMessage, error) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		return nil, err
	}
	fields := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, errBadRequest("invalid_json", "the body must be a JSON object")
		}
	}
	for k := range fields {
		switch {
		case slices.Contains(providerProfileFields, k) || slices.Contains(extra, k):
		case slices.Contains(providerSecretFields, k):
			return nil, apiErr(http.StatusUnprocessableEntity, "field_not_editable",
				k+" cannot be set by a platform admin: storage and payment settings and credentials are set by the provider in the app, "+
					"and the status changes only through approve/reject/suspend/reinstate")
		default:
			return nil, errValidation("unknown field: " + k)
		}
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, in); err != nil {
			return nil, errBadRequest("invalid_json", "invalid JSON body: "+err.Error())
		}
	}
	return fields, nil
}

// adminProviderCreated is the answer of POST /admin/v1/providers.
type adminProviderCreated struct {
	*AdminProviderDetail
	OwnerCreated  bool `json:"owner_created"`
	SetupMailSent bool `json:"setup_mail_sent"`
}

// welcomeCodeTTL: how long the password set-up code mailed to an owner account created by an admin
// stays valid (a normal reset code lasts an hour; "Forgot password" issues a fresh one at any time).
const welcomeCodeTTL = 7 * 24 * time.Hour

// POST /admin/v1/providers {owner_email, owner_name?, owner_locale?, ...profile fields of PUT /v1/provider}.
// Creates a draft provider owned by the account with that e-mail. Without such an account it
// creates one (role user, random unusable password, e-mail not verified) and mails it a password
// set-up code (the reset-code mechanism) with the next steps; an existing account is told by mail
// that the provider was added. 409 provider_exists if the account already owns a provider.
func (s *Server) adminCreateProvider(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		providerInput
		OwnerEmail  string  `json:"owner_email"`
		OwnerName   *string `json:"owner_name"`
		OwnerLocale *string `json:"owner_locale"`
	}
	if _, err := decodeAdminProviderBody(r, &in, "owner_email", "owner_name", "owner_locale"); err != nil {
		return err
	}
	email, err := normalizeEmail(in.OwnerEmail)
	if err != nil {
		return errValidation("owner_email is required and must be a valid e-mail address")
	}
	locale := "ro"
	if in.OwnerLocale != nil {
		locale = *in.OwnerLocale
	}
	if !validLocale(locale) {
		return errValidation("owner_locale must be ro or en")
	}
	if in.ContactEmail == nil {
		in.ContactEmail = &email // like registration: the owner's address is the default public contact
	}
	var pid, ownerID, code, ownerLocale, ownerEmail string
	created := false
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		u, err := getUser(r.Context(), tx, "u.email = $1", email)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			name := ""
			if in.OwnerName != nil {
				name = *in.OwnerName
			} else if in.PublicName != nil && strings.TrimSpace(*in.PublicName) != "" {
				name = *in.PublicName
			} else {
				name, _, _ = strings.Cut(email, "@")
			}
			if name, err = validName(name); err != nil {
				return errValidation("owner_name must be 1-100 characters")
			}
			unusable, _, err := auth.NewOpaqueToken() // nobody knows it: the owner sets a password with the mailed code
			if err != nil {
				return err
			}
			hash, err := auth.HashPassword(unusable)
			if err != nil {
				return err
			}
			id := uuid.New()
			if _, err := tx.Exec(r.Context(), `INSERT INTO users (id, email, name, locale, password_hash) VALUES ($1,$2,$3,$4,$5)`,
				id, email, name, locale, hash); err != nil {
				if isUniqueViolation(err, "") {
					return errConflict("email_taken", "an account with this email was created meanwhile, retry")
				}
				return err
			}
			ownerID, ownerLocale, created = id.String(), locale, true
			if code, err = s.newEmailCode(r.Context(), tx, ownerID, "reset", welcomeCodeTTL); err != nil {
				return err
			}
		case err != nil:
			return err
		case u.deleted():
			return errConflict("account_deleted", "the account with this e-mail was deleted by its owner")
		case u.Role == "admin":
			return errConflict("owner_is_admin", "platform admin accounts cannot own a provider")
		case u.disabled:
			return errConflict("account_disabled", "the account with this e-mail is disabled; enable it first")
		case u.Provider != nil:
			return errConflict("provider_exists", "this account already owns a provider")
		default:
			ownerID, ownerLocale = u.ID, u.Locale
		}
		ownerEmail = email
		if pid, err = insertProvider(r.Context(), tx, ownerID); err != nil {
			return err
		}
		p, err := s.loadProvider(r.Context(), tx, `p.id = $1`, pid)
		if err != nil {
			return err
		}
		next, changed, err := applyProviderInput(p, in.providerInput)
		if err != nil {
			return err
		}
		if err := saveProviderProfile(r.Context(), tx, &next, p.Status); err != nil {
			return err
		}
		values := map[string]any{}
		for _, f := range changed {
			values[f] = providerFieldValue(&next, f)
		}
		return s.auditP(r.Context(), tx, r, pid, "provider.create_by_admin", "provider", pid, map[string]any{
			"owner_user_id": ownerID, "owner_email": email, "owner_created": created, "status": p.Status, "fields": changed, "values": values})
	})
	if err != nil {
		return err
	}
	ap, err := s.adminProviderByID(r.Context(), s.db, pid)
	if err != nil {
		return err
	}
	s.sendMail(ownerID, mailer.ProviderAccountCreated(ownerEmail, ownerLocale, ap.PublicName, code, int(welcomeCodeTTL/(24*time.Hour))))
	d, err := s.adminProviderDetail(r.Context(), s.db, ap)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, adminProviderCreated{AdminProviderDetail: d, OwnerCreated: created, SetupMailSent: true})
	return nil
}

// PATCH /admin/v1/providers/{id}: partial edit of the public profile and prices with exactly the
// rules of PUT /v1/provider. Credentials and settings stay provider-owned (422 field_not_editable).
// Unlike the provider's own edit, a rename or country change by an admin does not send a listed
// provider back to review: the admin is the reviewer. Prices apply to new vaults only (existing
// copies keep their price snapshot). Audited as provider.update_by_admin with old and new values;
// the owner is told by mail.
func (s *Server) adminUpdateProvider(w http.ResponseWriter, r *http.Request) error {
	var in providerInput
	fields, err := decodeAdminProviderBody(r, &in)
	if err != nil {
		return err
	}
	if len(fields) == 0 {
		return errValidation("nothing to change: send at least one of " + strings.Join(providerProfileFields, ", "))
	}
	var changed []string
	var ownerID, name string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		id, err := pathUUID(r, "id")
		if err != nil {
			return errNotFound("provider")
		}
		if err := s.lockProvider(r.Context(), tx, id.String()); err != nil {
			return err
		}
		ap, err := s.adminProvider(r, tx)
		if err != nil {
			return err
		}
		if ap.deletedAt != nil {
			return errConflict("invalid_state", "provider is deleted")
		}
		next, ch, err := applyProviderInput(ap.Provider, in)
		if err != nil {
			return err
		}
		if changed = ch; len(changed) == 0 {
			return nil
		}
		if err := saveProviderProfile(r.Context(), tx, &next, ap.Status); err != nil {
			return err
		}
		oldV, newV := map[string]any{}, map[string]any{}
		for _, f := range changed {
			oldV[f], newV[f] = providerFieldValue(ap.Provider, f), providerFieldValue(&next, f)
		}
		ownerID, name = ap.OwnerUserID, next.PublicName
		return s.auditP(r.Context(), tx, r, ap.ID, "provider.update_by_admin", "provider", ap.ID,
			map[string]any{"changed": changed, "old": oldV, "new": newV})
	})
	if err != nil {
		return err
	}
	if len(changed) > 0 {
		if u, err := getUser(r.Context(), s.db, "u.id = $1", ownerID); err == nil && !u.deleted() {
			s.sendMail(u.ID, mailer.ProviderEditedByAdmin(u.Email, u.Locale, name, changed))
		}
	}
	return s.adminGetProvider(w, r)
}

func (s *Server) adminProviderByID(ctx context.Context, q querier, id string) (*AdminProvider, error) {
	var email string
	p, err := s.scanProvider(q.QueryRow(ctx, `SELECT `+providerCols+`, u.email FROM providers p JOIN users u ON u.id = p.owner_user_id WHERE p.id = $1`, id), &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("provider")
	}
	if err != nil {
		return nil, err
	}
	if err := s.fillHistory(ctx, q, p); err != nil {
		return nil, err
	}
	v := s.adminProviderView(p, email)
	return &v, nil
}

// adminTransition moves a provider between statuses (validated by the state machine) and emails
// the owner.
func (s *Server) adminTransition(w http.ResponseWriter, r *http.Request, to string, from []string, needNote bool, action string) error {
	var note *string
	var err error
	if needNote || r.ContentLength > 0 {
		if note, err = noteInput(r, needNote); err != nil {
			return err
		}
	}
	var ownerID, name string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		p, err := s.adminProvider(r, tx)
		if err != nil {
			return err
		}
		if err := s.lockProvider(r.Context(), tx, p.ID); err != nil {
			return err
		}
		if p.deletedAt != nil || !contains(from, p.Status) || !state.CanProvider(p.Status, to) {
			return errConflict("invalid_state", "provider is "+p.Status)
		}
		if to == state.ProviderApproved && len(p.MissingForSubmit) > 0 {
			return apiErr(http.StatusUnprocessableEntity, "provider_incomplete", "the provider is missing: "+strings.Join(p.MissingForSubmit, ", "))
		}
		if _, err := tx.Exec(r.Context(), `UPDATE providers SET status = $2, review_note = CASE WHEN $3::text IS NOT NULL THEN $3 ELSE review_note END,
			approved_at = CASE WHEN $2 = 'approved' THEN now() ELSE approved_at END,
			first_approved_at = CASE WHEN $2 = 'approved' THEN COALESCE(first_approved_at, now()) ELSE first_approved_at END,
			updated_at = now() WHERE id = $1`, p.ID, to, note); err != nil {
			return err
		}
		ownerID, name = p.OwnerUserID, p.PublicName
		return s.auditP(r.Context(), tx, r, p.ID, action, "provider", p.ID, map[string]any{"from": p.Status, "to": to, "note": note})
	})
	if err != nil {
		return err
	}
	if u, err := getUser(r.Context(), s.db, "u.id = $1", ownerID); err == nil && !u.deleted() {
		s.sendMail(u.ID, mailer.ProviderStatus(u.Email, u.Locale, name, to, deref(note)))
	}
	return s.adminGetProvider(w, r)
}

func (s *Server) adminApproveProvider(w http.ResponseWriter, r *http.Request) error {
	return s.adminTransition(w, r, state.ProviderApproved, []string{state.ProviderPending}, false, "provider.approve")
}
func (s *Server) adminRejectProvider(w http.ResponseWriter, r *http.Request) error {
	return s.adminTransition(w, r, state.ProviderRejected, []string{state.ProviderPending}, true, "provider.reject")
}
func (s *Server) adminSuspendProvider(w http.ResponseWriter, r *http.Request) error {
	return s.adminTransition(w, r, state.ProviderSuspended, []string{state.ProviderApproved, state.ProviderDelisted}, true, "provider.suspend")
}
func (s *Server) adminReinstateProvider(w http.ResponseWriter, r *http.Request) error {
	return s.adminTransition(w, r, state.ProviderApproved, []string{state.ProviderSuspended}, false, "provider.reinstate")
}

// POST /admin/v1/providers/{id}/incidents/{iid}/annotate {note}: the incident itself never changes.
func (s *Server) adminAnnotateIncident(w http.ResponseWriter, r *http.Request) error {
	note, err := noteInput(r, true)
	if err != nil {
		return err
	}
	pid, err := pathUUID(r, "id")
	if err != nil {
		return errNotFound("provider")
	}
	iid, err := pathUUID(r, "iid")
	if err != nil {
		return errNotFound("incident")
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE provider_incidents SET admin_note = $3, annotated_at = now(), annotated_by = $4
			WHERE id = $1 AND provider_id = $2`, iid, pid, *note, currentUser(r).ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("incident")
		}
		return s.auditP(r.Context(), tx, r, pid.String(), "incident.annotate", "incident", iid.String(), nil)
	})
	if err != nil {
		return err
	}
	return s.adminGetProvider(w, r)
}

// providerUsage counts everything that ties a provider to customer data or money. Any non-zero
// count blocks a hard delete (the provider must be suspended instead).
type providerUsage struct {
	VaultCopies   int64 `json:"vault_copies"`
	Payments      int64 `json:"payments"`
	BitcoinQuotes int64 `json:"bitcoin_quotes"`
	ArchiveJobs   int64 `json:"archive_jobs"`
	Restores      int64 `json:"restores"`
	TapeCopies    int64 `json:"tape_copies"`
	Incidents     int64 `json:"incidents"`
}

func (u providerUsage) blockers() []string {
	var out []string
	for _, x := range []struct {
		n    int64
		what string
	}{{u.VaultCopies, "vault copies"}, {u.Payments, "payments"}, {u.BitcoinQuotes, "bitcoin quotes"}, {u.ArchiveJobs, "archive jobs"},
		{u.Restores, "restores"}, {u.TapeCopies, "tape copies (tapes with data)"}, {u.Incidents, "data-loss incidents"}} {
		if x.n > 0 {
			out = append(out, itoa(int(x.n))+" "+x.what)
		}
	}
	return out
}

func loadProviderUsage(ctx context.Context, q querier, pid string) (providerUsage, error) {
	var u providerUsage
	err := q.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM vault_copies WHERE provider_id = $1),
		(SELECT count(*) FROM payments WHERE provider_id = $1),
		(SELECT count(*) FROM bitcoin_quotes WHERE provider_id = $1),
		(SELECT count(*) FROM archive_jobs WHERE provider_id = $1),
		(SELECT count(*) FROM restores WHERE provider_id = $1),
		(SELECT count(*) FROM tape_copies WHERE provider_id = $1),
		(SELECT count(*) FROM provider_incidents WHERE provider_id = $1)`, pid).
		Scan(&u.VaultCopies, &u.Payments, &u.BitcoinQuotes, &u.ArchiveJobs, &u.Restores, &u.TapeCopies, &u.Incidents)
	return u, err
}

// DELETE /admin/v1/providers/{id} {confirm_name}: hard-deletes a provider that never held customer
// data or money (test and abandoned sign-ups). Anything that ties it to customers or payments
// blocks it (409 provider_in_use: suspend instead). Its own configuration goes with it (profile,
// sealed secrets, storage and payment settings, verification records, empty tapes); the owner's
// user account stays, as a plain account without a provider. Audit history is kept: rows that
// pointed at the provider keep its id in details.provider_id.
func (s *Server) adminDeleteProvider(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ConfirmName *string `json:"confirm_name"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.ConfirmName == nil {
		return errValidation("confirm_name is required: the provider's exact public name (its id if it has no name)")
	}
	var out map[string]any
	var pid string
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		p, err := s.adminProvider(r, tx)
		if err != nil {
			return err
		}
		if err := s.lockProvider(r.Context(), tx, p.ID); err != nil {
			return err
		}
		want := p.PublicName
		if strings.TrimSpace(want) == "" {
			want = p.ID
		}
		if *in.ConfirmName != want {
			return apiErr(http.StatusUnprocessableEntity, "confirmation_mismatch",
				"confirm_name must be the provider's exact public name (its id if it has no name)")
		}
		u, err := loadProviderUsage(r.Context(), tx, p.ID)
		if err != nil {
			return err
		}
		if b := u.blockers(); len(b) > 0 {
			return errConflict("provider_in_use", "the provider cannot be deleted because it has "+strings.Join(b, ", ")+
				". Only a provider that never held customer data or money can be deleted; suspend it instead.")
		}
		// Audit history stays: detach the rows from the provider but keep its id in their details.
		if _, err := tx.Exec(r.Context(), `UPDATE audit_log SET details = details || jsonb_build_object('provider_id', provider_id::text),
			provider_id = NULL WHERE provider_id = $1`, p.ID); err != nil {
			return err
		}
		var tapes, verifications int64
		tag, err := tx.Exec(r.Context(), `DELETE FROM tapes t WHERE t.provider_id = $1
			AND NOT EXISTS (SELECT 1 FROM tape_copies tc WHERE tc.tape_id = t.id)`, p.ID)
		if err != nil {
			return err
		}
		tapes = tag.RowsAffected()
		if tag, err = tx.Exec(r.Context(), `DELETE FROM provider_verifications WHERE provider_id = $1`, p.ID); err != nil {
			return err
		}
		verifications = tag.RowsAffected()
		if _, err := tx.Exec(r.Context(), `DELETE FROM providers WHERE id = $1`, p.ID); err != nil {
			return err
		}
		pid = p.ID
		details := map[string]any{"provider_id": p.ID, "public_name": p.PublicName, "status": p.Status,
			"owner_user_id": p.OwnerUserID, "owner_email": p.OwnerEmail, "tapes_deleted": tapes, "verifications_deleted": verifications}
		// provider_id stays NULL on this row: the provider no longer exists (the id is in details and target_id).
		if err := s.audit(r.Context(), tx, r, "provider.delete", "provider", p.ID, details); err != nil {
			return err
		}
		out = map[string]any{"deleted": true, "provider_id": p.ID, "public_name": p.PublicName, "status": p.Status,
			"owner_user_id": p.OwnerUserID, "owner_email": p.OwnerEmail, "owner_account_kept": true,
			"tapes_deleted": tapes, "verifications_deleted": verifications,
			"note": "The provider and its configuration (profile, sealed credentials, storage and payment settings, verification records, " +
				"empty tapes) were deleted. The owner's user account was kept: it is now a normal account without a provider."}
		return nil
	})
	if err != nil {
		return err
	}
	s.stores.invalidate(pid)
	writeJSON(w, http.StatusOK, out)
	return nil
}
