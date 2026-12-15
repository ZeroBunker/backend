package app

import (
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
