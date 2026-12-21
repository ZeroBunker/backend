package app

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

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
	var email string
	p, err := s.scanProvider(q.QueryRow(r.Context(), `SELECT `+providerCols+`, u.email FROM providers p JOIN users u ON u.id = p.owner_user_id WHERE p.id = $1`, id), &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("provider")
	}
	if err != nil {
		return nil, err
	}
	if err := s.fillHistory(r.Context(), q, p); err != nil {
		return nil, err
	}
	v := s.adminProviderView(p, email)
	return &v, nil
}

func (s *Server) adminGetProvider(w http.ResponseWriter, r *http.Request) error {
	p, err := s.adminProvider(r, s.db)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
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
