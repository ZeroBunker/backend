package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/pricing"
)

var _ = json.RawMessage{}

// ---- stats -------------------------------------------------------------------------------

func countBy(ctx context.Context, q querier, sql string, keys ...string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, k := range keys {
		out[k] = 0
	}
	rows, err := q.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// GET /admin/v1/stats: platform-wide numbers. Payment sums are money that went to providers.
func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := map[string]any{}
	var users, usersVerified, usersDisabled, usersDeleted int64
	if err := s.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE deleted_at IS NULL),
		count(email_verified_at) FILTER (WHERE deleted_at IS NULL), count(disabled_at) FILTER (WHERE deleted_at IS NULL),
		count(deleted_at) FROM users`).Scan(&users, &usersVerified, &usersDisabled, &usersDeleted); err != nil {
		return err
	}
	out["users"] = map[string]int64{"total": users, "verified": usersVerified, "disabled": usersDisabled, "deleted": usersDeleted}
	var err error
	if out["providers_by_status"], err = countBy(ctx, s.db, `SELECT status, count(*) FROM providers WHERE deleted_at IS NULL GROUP BY status`,
		"draft", "pending", "approved", "rejected", "suspended", "delisted"); err != nil {
		return err
	}
	if out["vaults_by_status"], err = countBy(ctx, s.db, `SELECT status, count(*) FROM vaults GROUP BY status`,
		"pending_payment", "open", "sealed", "archived", "expired", "deleted"); err != nil {
		return err
	}
	if out["copies_by_status"], err = countBy(ctx, s.db, `SELECT status, count(*) FROM vault_copies GROUP BY status`,
		"pending_payment", "open", "sealed", "archived", "lost", "cancelled"); err != nil {
		return err
	}
	if out["vaults_by_copies"], err = countBy(ctx, s.db, `SELECT n::text, count(*) FROM (SELECT count(*) AS n FROM vault_copies c JOIN vaults v ON v.id = c.vault_id
		WHERE c.status <> 'cancelled' AND v.status NOT IN ('deleted','pending_payment') GROUP BY c.vault_id) x GROUP BY n`, "1", "2", "3"); err != nil {
		return err
	}
	var stagingUsed, archived, orphaned, paidTotal, paid30, incidents int64
	if err := s.db.QueryRow(ctx, `SELECT
		COALESCE((SELECT sum(oc.size) FROM object_copies oc WHERE oc.status = 'complete' AND oc.purged_at IS NULL), 0)::bigint,
		COALESCE((SELECT sum(v.archive_bytes) FROM vault_copies c JOIN vaults v ON v.id = c.vault_id WHERE c.status = 'archived'), 0)::bigint,
		COALESCE((SELECT sum(v.archive_bytes) FROM tape_copies c JOIN vaults v ON v.id = c.vault_id WHERE c.orphaned_at IS NOT NULL), 0)::bigint,
		COALESCE((SELECT sum(amount_cents) FROM payments WHERE status = 'paid'), 0)::bigint,
		COALESCE((SELECT sum(amount_cents) FROM payments WHERE status = 'paid' AND paid_at > now() - interval '30 days'), 0)::bigint,
		(SELECT count(*) FROM provider_incidents)`).Scan(&stagingUsed, &archived, &orphaned, &paidTotal, &paid30, &incidents); err != nil {
		return err
	}
	out["staging_used_bytes"] = stagingUsed
	out["archived_bytes"] = archived
	out["orphaned_tape_bytes"] = orphaned
	out["payments_paid_cents_total"] = paidTotal
	out["payments_paid_cents_30d"] = paid30
	out["incidents"] = incidents
	var ajQueued, ajClaimed, ajFailed, rjQueued, rjInProgress, rjOverdue, tapes, review int64
	if err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM archive_jobs WHERE status = 'queued'),
		(SELECT count(*) FROM archive_jobs WHERE status = 'claimed'),
		(SELECT count(*) FROM archive_jobs WHERE status = 'failed'),
		(SELECT count(*) FROM restores WHERE status = 'queued'),
		(SELECT count(*) FROM restores WHERE status = 'in_progress'),
		(SELECT count(*) FROM restores WHERE status IN ('queued','in_progress') AND due_at < now()),
		(SELECT count(*) FROM tapes),
		(SELECT count(*) FROM payments WHERE status = 'needs_review')`).Scan(&ajQueued, &ajClaimed, &ajFailed, &rjQueued, &rjInProgress, &rjOverdue, &tapes, &review); err != nil {
		return err
	}
	out["archive_jobs"] = map[string]int64{"queued": ajQueued, "claimed": ajClaimed, "failed": ajFailed}
	out["restore_jobs"] = map[string]int64{"queued": rjQueued, "in_progress": rjInProgress, "overdue": rjOverdue}
	out["tapes"] = tapes
	out["payments_needing_review"] = review
	writeJSON(w, http.StatusOK, out)
	return nil
}

// ---- users -------------------------------------------------------------------------------

type AdminUser struct {
	User
	Disabled   bool  `json:"disabled"`
	VaultCount int64 `json:"vault_count"`
	// Set when the customer deleted their account: email/name are then anonymised placeholders.
	DeletedAt *time.Time `json:"deleted_at"`
}

const adminUserSelect = `SELECT ` + userCols + `, (SELECT count(*) FROM vaults v WHERE v.user_id = u.id AND v.status <> 'deleted')` + userFrom

func scanAdminUser(row pgx.Row) (*AdminUser, error) {
	var a AdminUser
	u := &a.User
	var pid, pst *string
	if err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Locale, &u.Role, &u.EmailVerified, &u.CreatedAt, &u.disabled, &u.passwordHash, &u.deletedAt,
		&pid, &pst, &a.VaultCount); err != nil {
		return nil, err
	}
	if pid != nil {
		u.Provider = &UserProvider{ID: *pid, Status: *pst}
	}
	a.Disabled = u.disabled
	a.DeletedAt = u.deletedAt
	return &a, nil
}

func (s *Server) adminListUsers(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{}
	cond := "TRUE"
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		args = append(args, "%"+likeEscape(strings.ToLower(q))+"%")
		cond = `(lower(u.email) LIKE $1 OR lower(u.name) LIKE $1)`
	}
	rows, err := s.db.Query(r.Context(), adminUserSelect+`WHERE `+cond+` AND `+p.where("u.created_at", "u.id", true, &args)+
		p.orderLimit("u.created_at", "u.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*AdminUser, error) { return scanAdminUser(row) })
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *AdminUser) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) adminUser(ctx context.Context, q querier, r *http.Request) (*AdminUser, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("user")
	}
	u, err := scanAdminUser(q.QueryRow(ctx, adminUserSelect+`WHERE u.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("user")
	}
	return u, err
}

func (s *Server) adminGetUser(w http.ResponseWriter, r *http.Request) error {
	u, err := s.adminUser(r.Context(), s.db, r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) adminPatchUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Disabled *bool `json:"disabled"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Disabled == nil {
		return errValidation("disabled is required")
	}
	var out *AdminUser
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		u, err := s.adminUser(r.Context(), tx, r)
		if err != nil {
			return err
		}
		if u.ID == currentUser(r).ID && *in.Disabled {
			return errConflict("cannot_disable_self", "you cannot disable your own account")
		}
		if u.DeletedAt != nil {
			return errConflict("account_deleted", "the account was deleted by its owner")
		}
		if *in.Disabled {
			if _, err := tx.Exec(r.Context(), `UPDATE users SET disabled_at = COALESCE(disabled_at, now()), updated_at = now() WHERE id = $1`, u.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, u.ID); err != nil {
				return err
			}
		} else if _, err := tx.Exec(r.Context(), `UPDATE users SET disabled_at = NULL, updated_at = now() WHERE id = $1`, u.ID); err != nil {
			return err
		}
		if err := s.audit(r.Context(), tx, r, "user.update", "user", u.ID, map[string]any{"disabled": *in.Disabled}); err != nil {
			return err
		}
		out, err = s.adminUser(r.Context(), tx, r)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ---- vaults and payments -----------------------------------------------------------------

func (s *Server) adminListVaults(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{}
	conds := []string{"TRUE"}
	if st := r.URL.Query().Get("status"); st != "" {
		args = append(args, st)
		conds = append(conds, "v.status = $"+itoa(len(args)))
	}
	if pid := r.URL.Query().Get("provider_id"); pid != "" {
		if _, err := uuid.Parse(pid); err != nil {
			return errBadRequest("invalid_filter", "provider_id must be a uuid")
		}
		args = append(args, pid)
		conds = append(conds, "EXISTS (SELECT 1 FROM vault_copies c WHERE c.vault_id = v.id AND c.provider_id = $"+itoa(len(args))+")")
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		args = append(args, "%"+likeEscape(strings.ToLower(q))+"%")
		n := len(args)
		conds = append(conds, "(lower(v.name) LIKE $"+itoa(n)+" OR lower(u.email) LIKE $"+itoa(n)+" OR v.id::text LIKE $"+itoa(n)+")")
	}
	sql := vaultSelect + `WHERE ` + strings.Join(conds, " AND ") + ` AND ` + p.where("v.created_at", "v.id", true, &args) + p.orderLimit("v.created_at", "v.id", true)
	rows, err := s.db.Query(r.Context(), sql, args...)
	if err != nil {
		return err
	}
	items, err := scanVaults(rows)
	if err != nil {
		return err
	}
	vs := make([]*Vault, len(items))
	for i, v := range items {
		vs[i] = &v.Vault
	}
	if err := s.loadCopies(r.Context(), s.db, vs...); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *AdminVault) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }

// GET /admin/v1/vaults/{id} -> {vault: admin_vault (with copies), archive_jobs:[...], restores:[...]}
func (s *Server) adminGetVault(w http.ResponseWriter, r *http.Request) error {
	id, err := pathUUID(r, "id")
	if err != nil {
		return errNotFound("vault")
	}
	v, err := scanVault(s.db.QueryRow(r.Context(), vaultSelect+`WHERE v.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound("vault")
	}
	if err != nil {
		return err
	}
	if err := s.loadCopies(r.Context(), s.db, &v.Vault); err != nil {
		return err
	}
	rows, err := s.db.Query(r.Context(), jobSelect+`WHERE j.vault_id = $1 ORDER BY j.created_at`, v.ID)
	if err != nil {
		return err
	}
	jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*ArchiveJob, error) { return scanJob(row) })
	if err != nil {
		return err
	}
	if jobs == nil {
		jobs = []*ArchiveJob{}
	}
	// Same archive_job shape the provider sees: the tape copies the job produced (labels, positions,
	// verification). Tape copies carry no secrets; scoped to the job's own provider.
	for _, j := range jobs {
		if j.Tapes, err = listTapeCopies(r.Context(), s.db, j.providerID, "tc.archive_job_id = $2", j.ID); err != nil {
			return err
		}
	}
	rows, err = s.db.Query(r.Context(), restoreSelect+`WHERE r.vault_id = $1 ORDER BY r.created_at DESC`, v.ID)
	if err != nil {
		return err
	}
	restores, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Restore, error) { return scanRestore(row) })
	if err != nil {
		return err
	}
	if restores == nil {
		restores = []*Restore{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"vault": v, "archive_jobs": jobs, "restores": restores})
	return nil
}

// GET /admin/v1/payments (read-only): filters status, purpose, method, user_id, vault_id, provider_id.
func (s *Server) adminListPayments(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{}
	conds := []string{"TRUE"}
	for _, f := range []string{"status", "purpose", "method", "user_id", "vault_id", "provider_id"} {
		if v := r.URL.Query().Get(f); v != "" {
			if strings.HasSuffix(f, "_id") {
				if _, err := uuid.Parse(v); err != nil {
					return errBadRequest("invalid_filter", f+" must be a uuid")
				}
			}
			args = append(args, v)
			conds = append(conds, "p."+f+"::text = $"+itoa(len(args)))
		}
	}
	rows, err := s.db.Query(r.Context(), paymentSelect+`WHERE `+strings.Join(conds, " AND ")+` AND `+p.where("p.created_at", "p.id", true, &args)+
		p.orderLimit("p.created_at", "p.id", true), args...)
	if err != nil {
		return err
	}
	items, err := s.scanPayments(r.Context(), s.db, rows)
	if err != nil {
		return err
	}
	out := make([]AdminPayment, len(items))
	for i, x := range items {
		out[i] = AdminPayment{Payment: x, UserID: x.userID, UserEmail: x.userEmail, CardGateway: x.cardGateway, CardRef: x.cardRef,
			ReviewedAt: x.reviewedAt}
	}
	writeJSON(w, http.StatusOK, paginate(out, p, func(x AdminPayment) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

// PUT /admin/v1/platform {size_tiers_gb, period_days, max_providers_per_vault}
func (s *Server) adminPutPlatform(w http.ResponseWriter, r *http.Request) error {
	var in pricing.Platform
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.Validate(); err != nil {
		return errValidation(err.Error())
	}
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		old, err := s.loadPlatform(r.Context(), tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE platform_settings SET size_tiers_gb = $1, period_days = $2, max_providers_per_vault = $3,
			updated_at = now(), updated_by = $4 WHERE id = 1`, in.SizeTiersGB, in.PeriodDays, in.MaxProvidersPerVault, currentUser(r).ID); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, r, "platform.update", "platform", "1", map[string]any{"old": old, "new": in})
	})
	if err != nil {
		return err
	}
	return s.getPlatform(w, r)
}

// ---- audit log ---------------------------------------------------------------------------

type AuditEntry struct {
	ID         string          `json:"id"`
	ActorID    *string         `json:"actor_id"`
	ActorEmail *string         `json:"actor_email"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Details    json.RawMessage `json:"details"`
	IP         string          `json:"ip"`
	CreatedAt  time.Time       `json:"created_at"`
}

func (s *Server) adminAuditLog(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{}
	conds := []string{"TRUE"}
	for _, f := range []string{"action", "target_type", "target_id"} {
		if v := r.URL.Query().Get(f); v != "" {
			args = append(args, v)
			conds = append(conds, "a."+f+" = $"+itoa(len(args)))
		}
	}
	rows, err := s.db.Query(r.Context(), `SELECT a.id::text, a.actor_id::text, a.actor_email, a.action, a.target_type, a.target_id, a.details, a.ip, a.created_at
		FROM audit_log a WHERE `+strings.Join(conds, " AND ")+` AND `+p.where("a.created_at", "a.id", true, &args)+p.orderLimit("a.created_at", "a.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		err := row.Scan(&e.ID, &e.ActorID, &e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID, &e.Details, &e.IP, &e.CreatedAt)
		return e, err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x AuditEntry) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}
