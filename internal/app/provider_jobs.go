package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/state"
	"github.com/ZeroBunker/backend/internal/storage"
)

// Everything here belongs to the caller's provider: every query filters by currentProviderID(r).
// A row of another provider is "not found".

// ---- tapes -------------------------------------------------------------------------------

type Tape struct {
	ID                string     `json:"id"`
	Label             string     `json:"label"`
	Generation        string     `json:"generation"`
	CapacityBytes     int64      `json:"capacity_bytes"`
	UsedBytes         int64      `json:"used_bytes"`
	CopyCount         int64      `json:"copy_count"`
	OrphanedBytes     int64      `json:"orphaned_bytes"`
	OrphanedCopyCount int64      `json:"orphaned_copy_count"`
	Location          string     `json:"location"`
	Notes             string     `json:"notes"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	Copies            []TapeCopy `json:"copies,omitempty"`
}

const tapeSelect = `SELECT t.id::text, t.label, t.generation, t.capacity_bytes,
  COALESCE((SELECT sum(v.archive_bytes) FROM tape_copies c JOIN vaults v ON v.id = c.vault_id WHERE c.tape_id = t.id), 0)::bigint,
  (SELECT count(*) FROM tape_copies c WHERE c.tape_id = t.id),
  COALESCE((SELECT sum(v.archive_bytes) FROM tape_copies c JOIN vaults v ON v.id = c.vault_id WHERE c.tape_id = t.id AND c.orphaned_at IS NOT NULL), 0)::bigint,
  (SELECT count(*) FROM tape_copies c WHERE c.tape_id = t.id AND c.orphaned_at IS NOT NULL),
  t.location, t.notes, t.created_at, t.updated_at FROM tapes t `

func scanTape(row pgx.Row) (*Tape, error) {
	var t Tape
	err := row.Scan(&t.ID, &t.Label, &t.Generation, &t.CapacityBytes, &t.UsedBytes, &t.CopyCount, &t.OrphanedBytes, &t.OrphanedCopyCount,
		&t.Location, &t.Notes, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// TapeCopy is one vault copy written on one tape.
type TapeCopy struct {
	ID           string     `json:"id"`
	TapeID       string     `json:"tape_id"`
	TapeLabel    string     `json:"tape_label"`
	TapeLocation string     `json:"tape_location"`
	VaultID      string     `json:"vault_id"`
	CopyID       string     `json:"copy_id"`
	ArchiveBytes *int64     `json:"archive_bytes"`
	Position     string     `json:"position"`
	Notes        string     `json:"notes"`
	VerifiedAt   time.Time  `json:"verified_at"`
	CreatedAt    time.Time  `json:"created_at"`
	OrphanedAt   *time.Time `json:"orphaned_at"` // the vault's owner deleted the account: dead data
}

// listTapeCopies: where uses $2 for its argument; $1 is the provider id.
func listTapeCopies(ctx context.Context, q querier, providerID, where string, arg any) ([]TapeCopy, error) {
	rows, err := q.Query(ctx, `SELECT tc.id::text, tc.tape_id::text, t.label, t.location, tc.vault_id::text, tc.copy_id::text, v.archive_bytes,
		tc.position, tc.notes, tc.verified_at, tc.created_at, tc.orphaned_at
		FROM tape_copies tc JOIN tapes t ON t.id = tc.tape_id JOIN vaults v ON v.id = tc.vault_id
		WHERE tc.provider_id = $1 AND `+where+` ORDER BY tc.created_at, tc.id`, providerID, arg)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (TapeCopy, error) {
		var c TapeCopy
		err := r.Scan(&c.ID, &c.TapeID, &c.TapeLabel, &c.TapeLocation, &c.VaultID, &c.CopyID, &c.ArchiveBytes, &c.Position, &c.Notes,
			&c.VerifiedAt, &c.CreatedAt, &c.OrphanedAt)
		return c, err
	})
	if out == nil {
		out = []TapeCopy{}
	}
	return out, err
}

func (s *Server) provListTapes(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentProviderID(r)}
	cond := "t.provider_id = $1"
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		args = append(args, "%"+likeEscape(strings.ToLower(q))+"%")
		cond += " AND (lower(t.label) LIKE $2 OR lower(t.location) LIKE $2)"
	}
	rows, err := s.db.Query(r.Context(), tapeSelect+`WHERE `+cond+` AND `+p.where("t.created_at", "t.id", true, &args)+p.orderLimit("t.created_at", "t.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Tape, error) { return scanTape(row) })
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *Tape) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

type tapeInput struct {
	Label         *string `json:"label"`
	Generation    *string `json:"generation"`
	CapacityBytes *int64  `json:"capacity_bytes"`
	Location      *string `json:"location"`
	Notes         *string `json:"notes"`
}

func (t *tapeInput) validate(create bool) error {
	if t.Label != nil {
		b := strings.ToUpper(strings.TrimSpace(*t.Label))
		if b == "" || len(b) > 32 {
			return errValidation("label must be 1-32 characters")
		}
		t.Label = &b
	} else if create {
		return errValidation("label is required")
	}
	if t.Generation != nil {
		g := strings.TrimSpace(*t.Generation)
		if g == "" || len(g) > 32 {
			return errValidation("generation must be 1-32 characters (e.g. LTO-9)")
		}
		t.Generation = &g
	} else if create {
		return errValidation("generation is required")
	}
	if t.CapacityBytes != nil {
		if *t.CapacityBytes <= 0 {
			return errValidation("capacity_bytes must be positive")
		}
	} else if create {
		return errValidation("capacity_bytes is required")
	}
	if t.Location != nil && len(*t.Location) > 200 || t.Notes != nil && len(*t.Notes) > 2000 {
		return errValidation("location max 200 chars, notes max 2000 chars")
	}
	return nil
}

func strOr(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}

func (s *Server) provCreateTape(w http.ResponseWriter, r *http.Request) error {
	var in tapeInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(true); err != nil {
		return err
	}
	pid := currentProviderID(r)
	id := uuid.New()
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `INSERT INTO tapes (id, provider_id, label, generation, capacity_bytes, location, notes) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, pid, *in.Label, *in.Generation, *in.CapacityBytes, strOr(in.Location, ""), strOr(in.Notes, ""))
		if isUniqueViolation(err, "") {
			return errConflict("label_taken", "you already have a tape with this label")
		}
		if err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, pid, "tape.create", "tape", id.String(), map[string]any{"label": *in.Label})
	})
	if err != nil {
		return err
	}
	t, err := scanTape(s.db.QueryRow(r.Context(), tapeSelect+`WHERE t.id = $1`, id))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, t)
	return nil
}

func (s *Server) loadTape(ctx context.Context, q querier, r *http.Request) (*Tape, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("tape")
	}
	pid := currentProviderID(r)
	t, err := scanTape(q.QueryRow(ctx, tapeSelect+`WHERE t.id = $1 AND t.provider_id = $2`, id, pid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("tape")
	}
	if err != nil {
		return nil, err
	}
	t.Copies, err = listTapeCopies(ctx, q, pid, "tc.tape_id = $2", t.ID)
	return t, err
}

func (s *Server) provGetTape(w http.ResponseWriter, r *http.Request) error {
	t, err := s.loadTape(r.Context(), s.db, r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, t)
	return nil
}

func (s *Server) provPatchTape(w http.ResponseWriter, r *http.Request) error {
	var in tapeInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(false); err != nil {
		return err
	}
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		t, err := s.loadTape(r.Context(), tx, r)
		if err != nil {
			return err
		}
		capBytes := t.CapacityBytes
		if in.CapacityBytes != nil {
			capBytes = *in.CapacityBytes
		}
		_, err = tx.Exec(r.Context(), `UPDATE tapes SET label = $2, generation = $3, capacity_bytes = $4, location = $5, notes = $6, updated_at = now()
			WHERE id = $1 AND provider_id = $7`, t.ID, strOr(in.Label, t.Label), strOr(in.Generation, t.Generation), capBytes,
			strOr(in.Location, t.Location), strOr(in.Notes, t.Notes), currentProviderID(r))
		if isUniqueViolation(err, "") {
			return errConflict("label_taken", "you already have a tape with this label")
		}
		if err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, currentProviderID(r), "tape.update", "tape", t.ID, map[string]any{"changes": in})
	})
	if err != nil {
		return err
	}
	return s.provGetTape(w, r)
}

// ---- archive jobs ------------------------------------------------------------------------

// ArchiveJob: one vault copy to write to tape. No vault name, no customer identity.
type ArchiveJob struct {
	ID            string     `json:"id"`
	VaultID       string     `json:"vault_id"`
	CopyID        string     `json:"copy_id"`
	CopyStatus    string     `json:"copy_status"`
	Status        string     `json:"status"`
	ArchiveBytes  *int64     `json:"archive_bytes"`
	ObjectCount   int64      `json:"object_count"`
	SealedAt      *time.Time `json:"sealed_at"`
	ClaimedBy     *string    `json:"claimed_by"`
	ClaimedAt     *time.Time `json:"claimed_at"`
	CompletedAt   *time.Time `json:"completed_at"`
	FailureReason *string    `json:"failure_reason"`
	CancelReason  *string    `json:"cancel_reason"`
	CancelledAt   *time.Time `json:"cancelled_at"`
	CreatedAt     time.Time  `json:"created_at"`
	Tapes         []TapeCopy `json:"tapes"`

	providerID string
	ownerID    string
}

const jobSelect = `SELECT j.id::text, j.vault_id::text, j.copy_id::text, c.status, j.status, v.archive_bytes,
  (SELECT count(*) FROM objects o WHERE o.vault_id = v.id AND o.status = 'complete'), v.sealed_at,
  j.claimed_by::text, j.claimed_at, j.completed_at, j.failure_reason, j.cancel_reason, j.cancelled_at, j.created_at,
  j.provider_id::text, v.user_id::text
FROM archive_jobs j JOIN vaults v ON v.id = j.vault_id JOIN vault_copies c ON c.id = j.copy_id `

func scanJob(row pgx.Row) (*ArchiveJob, error) {
	var j ArchiveJob
	err := row.Scan(&j.ID, &j.VaultID, &j.CopyID, &j.CopyStatus, &j.Status, &j.ArchiveBytes, &j.ObjectCount, &j.SealedAt, &j.ClaimedBy,
		&j.ClaimedAt, &j.CompletedAt, &j.FailureReason, &j.CancelReason, &j.CancelledAt, &j.CreatedAt, &j.providerID, &j.ownerID)
	if err != nil {
		return nil, err
	}
	j.Tapes = []TapeCopy{}
	return &j, nil
}

func (s *Server) provListArchiveJobs(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	pid := currentProviderID(r)
	args := []any{pid}
	cond := "j.provider_id = $1"
	if st := r.URL.Query().Get("status"); st != "" {
		args = append(args, st)
		cond += " AND j.status = $2"
	}
	// Oldest first: it is a work queue.
	rows, err := s.db.Query(r.Context(), jobSelect+`WHERE `+cond+` AND `+p.where("j.created_at", "j.id", false, &args)+p.orderLimit("j.created_at", "j.id", false), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*ArchiveJob, error) { return scanJob(row) })
	if err != nil {
		return err
	}
	for _, j := range items {
		if j.Tapes, err = listTapeCopies(r.Context(), s.db, pid, "tc.archive_job_id = $2", j.ID); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *ArchiveJob) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) loadJob(ctx context.Context, q querier, r *http.Request, lock bool) (*ArchiveJob, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("archive job")
	}
	pid := currentProviderID(r)
	if lock {
		var d int
		if err := q.QueryRow(ctx, `SELECT 1 FROM archive_jobs WHERE id = $1 AND provider_id = $2 FOR UPDATE`, id, pid).Scan(&d); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, errNotFound("archive job")
			}
			return nil, err
		}
	}
	j, err := scanJob(q.QueryRow(ctx, jobSelect+`WHERE j.id = $1 AND j.provider_id = $2`, id, pid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("archive job")
	}
	if err != nil {
		return nil, err
	}
	j.Tapes, err = listTapeCopies(ctx, q, pid, "tc.archive_job_id = $2", j.ID)
	return j, err
}

func (s *Server) provGetArchiveJob(w http.ResponseWriter, r *http.Request) error {
	j, err := s.loadJob(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, j)
	return nil
}

func (s *Server) provClaimArchiveJob(w http.ResponseWriter, r *http.Request) error {
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadJob(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if j.Status == state.JobClaimed && j.ClaimedBy != nil && *j.ClaimedBy == currentUser(r).ID {
			return nil // idempotent
		}
		if !state.CanJob(j.Status, state.JobClaimed) || j.Status == state.JobClaimed {
			return errConflict("invalid_state", "job is "+j.Status)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE archive_jobs SET status = 'claimed', claimed_by = $2, claimed_at = now(), failure_reason = NULL, updated_at = now() WHERE id = $1`,
			j.ID, currentUser(r).ID); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, j.providerID, "archive_job.claim", "archive_job", j.ID, map[string]any{"vault_id": j.VaultID, "copy_id": j.CopyID})
	})
	if err != nil {
		return err
	}
	return s.provGetArchiveJob(w, r)
}

// GET /provider/archive-jobs/{id}/objects: data objects + manifest of this copy, presigned GET URLs
// on the provider's own bucket.
func (s *Server) provArchiveJobObjects(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	j, err := s.loadJob(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	if j.Status != state.JobClaimed {
		return errConflict("job_not_claimed", "claim the job before downloading its objects")
	}
	st, err := s.ProviderStorage(r.Context(), j.providerID)
	if err != nil {
		return err
	}
	args := []any{j.CopyID}
	rows, err := s.db.Query(r.Context(), `SELECT o.id::text, o.kind, o.size, o.sha256, oc.s3_key, o.created_at FROM object_copies oc JOIN objects o ON o.id = oc.object_id
		WHERE oc.copy_id = $1 AND oc.status = 'complete' AND oc.purged_at IS NULL AND o.status = 'complete' AND `+
		p.where("o.created_at", "o.id", false, &args)+p.orderLimit("o.created_at", "o.id", false), args...)
	if err != nil {
		return err
	}
	type row struct {
		DownloadObject
		key string
		t   time.Time
	}
	items, err := pgx.CollectRows(rows, func(rr pgx.CollectableRow) (row, error) {
		var x row
		var sha *string
		err := rr.Scan(&x.ID, &x.Kind, &x.Size, &sha, &x.key, &x.t)
		x.Sha256 = deref(sha)
		return x, err
	})
	if err != nil {
		return err
	}
	resp := paginate(items, p, func(x row) (time.Time, string) { return x.t, x.ID })
	exp := s.now().Add(s.cfg.PresignTTL)
	out := []DownloadObject{}
	for _, x := range resp.Items.([]row) {
		u, err := st.PresignGet(r.Context(), x.key, s.cfg.PresignTTL)
		if err != nil {
			return err
		}
		x.URL, x.ExpiresAt = u, exp
		out = append(out, x.DownloadObject)
	}
	resp.Items = out
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// POST /provider/archive-jobs/{id}/complete {tapes:[{tape_id,position,notes}], verified?}
func (s *Server) provCompleteArchiveJob(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Tapes []struct {
			TapeID   string `json:"tape_id"`
			Position string `json:"position"`
			Notes    string `json:"notes"`
		} `json:"tapes"`
		Verified *bool `json:"verified"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Verified != nil && !*in.Verified {
		return errValidation("verify the tape copy before completing (verified must not be false)")
	}
	if len(in.Tapes) == 0 || len(in.Tapes) > 10 {
		return errValidation("tapes must contain 1-10 entries")
	}
	var copyID, vaultID, ownerID string
	vaultArchived := false
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadJob(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if j.Status != state.JobClaimed {
			return errConflict("job_not_claimed", "job must be claimed")
		}
		var cst string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM vault_copies WHERE id = $1 FOR UPDATE`, j.CopyID).Scan(&cst); err != nil {
			return err
		}
		if !state.CanCopy(cst, state.CopyArchived) {
			return errConflict("invalid_state", "copy is "+cst)
		}
		seen := map[string]bool{}
		labels := []string{}
		for _, t := range in.Tapes {
			if _, err := uuid.Parse(t.TapeID); err != nil || seen[t.TapeID] {
				return apiErr(http.StatusUnprocessableEntity, "unknown_tape", "unknown or repeated tape_id")
			}
			seen[t.TapeID] = true
			if len(t.Position) > 200 || len(t.Notes) > 2000 {
				return errValidation("position max 200 chars, notes max 2000 chars")
			}
			var label string
			err := tx.QueryRow(r.Context(), `SELECT label FROM tapes WHERE id = $1 AND provider_id = $2`, t.TapeID, j.providerID).Scan(&label)
			if errors.Is(err, pgx.ErrNoRows) {
				return apiErr(http.StatusUnprocessableEntity, "unknown_tape", "unknown tape "+t.TapeID)
			}
			if err != nil {
				return err
			}
			labels = append(labels, label)
		}
		for _, t := range in.Tapes {
			if _, err := tx.Exec(r.Context(), `INSERT INTO tape_copies (id, vault_id, copy_id, provider_id, tape_id, archive_job_id, position, notes)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, uuid.New(), j.VaultID, j.CopyID, j.providerID, t.TapeID, j.ID, strings.TrimSpace(t.Position), t.Notes); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE archive_jobs SET status = 'done', completed_at = now(), updated_at = now() WHERE id = $1`, j.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE vault_copies SET status = 'archived', archived_at = now(), updated_at = now() WHERE id = $1`, j.CopyID); err != nil {
			return err
		}
		if err := s.refreshVaultArchived(r.Context(), tx, j.VaultID); err != nil {
			return err
		}
		var vst string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM vaults WHERE id = $1`, j.VaultID).Scan(&vst); err != nil {
			return err
		}
		vaultArchived = vst == state.VaultArchived
		copyID, vaultID, ownerID = j.CopyID, j.VaultID, j.ownerID
		return s.auditP(r.Context(), tx, r, j.providerID, "archive_job.complete", "archive_job", j.ID, map[string]any{"vault_id": j.VaultID, "copy_id": j.CopyID, "tapes": labels})
	})
	if err != nil {
		return err
	}
	// This copy's staging data objects leave the provider's bucket now; the manifest stays.
	if err := s.purgeCopyStaging(r.Context(), copyID, false); err != nil {
		s.log.Error("purge archived copy staging (will retry)", "copy_id", copyID, "err", err)
	}
	if vaultArchived {
		if owner, err := getUser(r.Context(), s.db, "u.id = $1", ownerID); err == nil && !owner.deleted() {
			var name string
			_ = s.db.QueryRow(r.Context(), `SELECT name FROM vaults WHERE id = $1`, vaultID).Scan(&name)
			s.sendMail(owner.ID, mailer.VaultArchived(owner.Email, owner.Locale, name))
		}
	}
	return s.provGetArchiveJob(w, r)
}

func reasonInput(r *http.Request) (string, error) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		return "", err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 2000 {
		return "", errValidation("reason must be 1-2000 characters")
	}
	return in.Reason, nil
}

func (s *Server) provFailArchiveJob(w http.ResponseWriter, r *http.Request) error {
	reason, err := reasonInput(r)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadJob(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if j.Status != state.JobClaimed {
			return errConflict("job_not_claimed", "job must be claimed")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE archive_jobs SET status = 'failed', failure_reason = $2, updated_at = now() WHERE id = $1`, j.ID, reason); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, j.providerID, "archive_job.fail", "archive_job", j.ID, map[string]any{"vault_id": j.VaultID, "reason": reason})
	})
	if err != nil {
		return err
	}
	return s.provGetArchiveJob(w, r)
}

// ---- restore jobs ------------------------------------------------------------------------

// RestoreJob is the provider's view of a restore from one of its copies. No vault name, no customer.
type RestoreJob struct {
	ID                string             `json:"id"`
	VaultID           string             `json:"vault_id"`
	CopyID            string             `json:"copy_id"`
	CopyStatus        string             `json:"copy_status"`
	Status            string             `json:"status"`
	Speed             string             `json:"speed"`
	PriceCents        int64              `json:"price_cents"`
	Bytes             int64              `json:"bytes"`
	PaidAt            *time.Time         `json:"paid_at"`
	DueAt             *time.Time         `json:"due_at"`
	ReadyAt           *time.Time         `json:"ready_at"`
	DownloadExpiresAt *time.Time         `json:"download_expires_at"`
	ClaimedBy         *string            `json:"claimed_by"`
	ClaimedAt         *time.Time         `json:"claimed_at"`
	FailureReason     *string            `json:"failure_reason"`
	CancelReason      *string            `json:"cancel_reason"`
	CancelledAt       *time.Time         `json:"cancelled_at"`
	CreatedAt         time.Time          `json:"created_at"`
	Tapes             []TapeCopy         `json:"tapes,omitempty"`
	Objects           []RestoreJobObject `json:"objects,omitempty"`

	r *Restore
}

type RestoreJobObject struct {
	ID     string  `json:"id"`
	Kind   string  `json:"kind"`
	Size   int64   `json:"size"`
	Sha256 *string `json:"sha256"`
	Status string  `json:"status"` // pending | uploading | complete
}

func restoreJobView(r *Restore) *RestoreJob {
	return &RestoreJob{ID: r.ID, VaultID: r.VaultID, CopyID: r.CopyID, CopyStatus: r.copyStatus, Status: r.Status, Speed: r.Speed,
		PriceCents: r.PriceCents, Bytes: r.Bytes, PaidAt: r.PaidAt, DueAt: r.DueAt, ReadyAt: r.ReadyAt, DownloadExpiresAt: r.DownloadExpiresAt,
		ClaimedBy: r.claimedBy, ClaimedAt: r.claimedAt, FailureReason: r.FailureReason, CancelReason: r.cancelReason,
		CancelledAt: r.cancelledAt, CreatedAt: r.CreatedAt, r: r}
}

func (s *Server) provListRestoreJobs(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentProviderID(r)}
	cond := "r.provider_id = $1 AND r.status <> 'pending_payment'" // unpaid restores are not work yet
	if st := r.URL.Query().Get("status"); st != "" {
		args = append(args, st)
		cond = "r.provider_id = $1 AND r.status = $2"
	}
	rows, err := s.db.Query(r.Context(), restoreSelect+`WHERE `+cond+` AND `+p.where("r.created_at", "r.id", false, &args)+p.orderLimit("r.created_at", "r.id", false), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*RestoreJob, error) {
		rs, err := scanRestore(row)
		if err != nil {
			return nil, err
		}
		return restoreJobView(rs), nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *RestoreJob) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) loadRestoreJob(ctx context.Context, q querier, r *http.Request, lock, details bool) (*RestoreJob, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("restore job")
	}
	pid := currentProviderID(r)
	if lock {
		var d int
		if err := q.QueryRow(ctx, `SELECT 1 FROM restores WHERE id = $1 AND provider_id = $2 FOR UPDATE`, id, pid).Scan(&d); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, errNotFound("restore job")
			}
			return nil, err
		}
	}
	rs, err := scanRestore(q.QueryRow(ctx, restoreSelect+`WHERE r.id = $1 AND r.provider_id = $2 AND r.status <> 'pending_payment'`, id, pid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("restore job")
	}
	if err != nil {
		return nil, err
	}
	j := restoreJobView(rs)
	if !details {
		return j, nil
	}
	if j.Tapes, err = listTapeCopies(ctx, q, pid, "tc.copy_id = $2", j.CopyID); err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT o.id::text, o.kind, o.size, o.sha256, COALESCE(ro.status, 'pending')
		FROM objects o LEFT JOIN restore_objects ro ON ro.object_id = o.id AND ro.restore_id = $1
		WHERE o.vault_id = $2 AND o.kind = 'data' AND o.status = 'complete' ORDER BY o.created_at, o.id`, j.ID, j.VaultID)
	if err != nil {
		return nil, err
	}
	j.Objects, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RestoreJobObject, error) {
		var o RestoreJobObject
		err := row.Scan(&o.ID, &o.Kind, &o.Size, &o.Sha256, &o.Status)
		return o, err
	})
	if j.Objects == nil {
		j.Objects = []RestoreJobObject{}
	}
	return j, err
}

func (s *Server) provGetRestoreJob(w http.ResponseWriter, r *http.Request) error {
	j, err := s.loadRestoreJob(r.Context(), s.db, r, false, true)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, j)
	return nil
}

func (s *Server) provClaimRestoreJob(w http.ResponseWriter, r *http.Request) error {
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadRestoreJob(r.Context(), tx, r, true, false)
		if err != nil {
			return err
		}
		if j.Status == state.RestoreInProgress && j.ClaimedBy != nil && *j.ClaimedBy == currentUser(r).ID {
			return nil
		}
		if j.Status != state.RestoreQueued {
			return errConflict("invalid_state", "restore is "+j.Status)
		}
		if j.CopyStatus != state.CopyArchived {
			return errConflict("vault_not_archived", "this copy is not on tape yet; complete its archive job first")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE restores SET status = 'in_progress', claimed_by = $2, claimed_at = now(), updated_at = now() WHERE id = $1`,
			j.ID, currentUser(r).ID); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, currentProviderID(r), "restore_job.claim", "restore", j.ID, map[string]any{"vault_id": j.VaultID, "copy_id": j.CopyID})
	})
	if err != nil {
		return err
	}
	return s.provGetRestoreJob(w, r)
}

func (s *Server) restoreDataObject(ctx context.Context, q querier, r *http.Request, j *RestoreJob) (*Object, error) {
	oid, err := pathUUID(r, "oid")
	if err != nil {
		return nil, errNotFound("object")
	}
	o, err := scanObject(q.QueryRow(ctx, objectSelect+`WHERE o.id = $1 AND o.vault_id = $2 AND o.kind = 'data' AND o.status = 'complete'`, oid, j.VaultID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("object")
	}
	return o, err
}

type restoreObj struct {
	status    string
	key       string
	uploadID  *string
	partCount int
}

func (s *Server) provRestoreUploadInit(w http.ResponseWriter, r *http.Request) error {
	st, err := s.ProviderStorage(r.Context(), currentProviderID(r))
	if err != nil {
		return err
	}
	var partSize int64
	var partCount int
	var newUpload, key string
	var stale *restoreObj
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadRestoreJob(r.Context(), tx, r, true, false)
		if err != nil {
			return err
		}
		if j.Status != state.RestoreInProgress {
			return errConflict("invalid_state", "restore must be in_progress (claim it first)")
		}
		o, err := s.restoreDataObject(r.Context(), tx, r, j)
		if err != nil {
			return err
		}
		var ro restoreObj
		err = tx.QueryRow(r.Context(), `SELECT status, s3_key, upload_id, part_count FROM restore_objects WHERE restore_id = $1 AND object_id = $2`, j.ID, o.ID).
			Scan(&ro.status, &ro.key, &ro.uploadID, &ro.partCount)
		if err == nil {
			if ro.status == "complete" {
				return errConflict("already_complete", "object already restored and verified")
			}
			stale = &ro
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		partSize, partCount = partLayout(o.Size, s.cfg.MinPartSize)
		key = storage.RestoreKey(j.ID, o.ID)
		if newUpload, err = st.CreateMultipart(r.Context(), key); err != nil {
			return fmt.Errorf("create multipart: %w", err)
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO restore_objects (restore_id, object_id, status, s3_key, upload_id, part_size, part_count)
			VALUES ($1,$2,'uploading',$3,$4,$5,$6)
			ON CONFLICT (restore_id, object_id) DO UPDATE SET status = 'uploading', upload_id = EXCLUDED.upload_id,
			  part_size = EXCLUDED.part_size, part_count = EXCLUDED.part_count, created_at = now(), completed_at = NULL`,
			j.ID, o.ID, key, newUpload, partSize, partCount)
		return err
	})
	if err != nil {
		if newUpload != "" {
			_ = st.AbortMultipart(context.Background(), key, newUpload)
		}
		return err
	}
	if stale != nil && stale.uploadID != nil {
		_ = st.AbortMultipart(r.Context(), stale.key, *stale.uploadID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"part_size": partSize, "part_count": partCount})
	return nil
}

func (s *Server) loadRestoreUpload(ctx context.Context, q querier, r *http.Request, lock bool) (*RestoreJob, *Object, *restoreObj, error) {
	j, err := s.loadRestoreJob(ctx, q, r, lock, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if j.Status != state.RestoreInProgress {
		return nil, nil, nil, errConflict("invalid_state", "restore must be in_progress")
	}
	o, err := s.restoreDataObject(ctx, q, r, j)
	if err != nil {
		return nil, nil, nil, err
	}
	var ro restoreObj
	err = q.QueryRow(ctx, `SELECT status, s3_key, upload_id, part_count FROM restore_objects WHERE restore_id = $1 AND object_id = $2`, j.ID, o.ID).
		Scan(&ro.status, &ro.key, &ro.uploadID, &ro.partCount)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (ro.status != "uploading" || ro.uploadID == nil)) {
		return nil, nil, nil, errConflict("object_not_uploading", "start the upload first")
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return j, o, &ro, nil
}

func (s *Server) provRestoreParts(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		PartNumbers []int `json:"part_numbers"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	_, _, ro, err := s.loadRestoreUpload(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	st, err := s.ProviderStorage(r.Context(), currentProviderID(r))
	if err != nil {
		return err
	}
	urls, err := s.presignParts(r.Context(), st, ro.key, *ro.uploadID, ro.partCount, in.PartNumbers)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"urls": urls})
	return nil
}

func (s *Server) provRestoreComplete(w http.ResponseWriter, r *http.Request) error {
	var in partsReq
	if err := decode(r, &in); err != nil {
		return err
	}
	st, err := s.ProviderStorage(r.Context(), currentProviderID(r))
	if err != nil {
		return err
	}
	var result map[string]any
	var failure *APIError
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, o, ro, err := s.loadRestoreUpload(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if err := in.validate(ro.partCount); err != nil {
			return err
		}
		reject := func(e *APIError) error {
			failure = e
			_, err := tx.Exec(r.Context(), `DELETE FROM restore_objects WHERE restore_id = $1 AND object_id = $2`, j.ID, o.ID)
			return err
		}
		if o.Sha256 == nil || in.Sha256 != *o.Sha256 {
			_ = st.AbortMultipart(r.Context(), ro.key, *ro.uploadID)
			return reject(apiErr(http.StatusUnprocessableEntity, "sha256_mismatch", "sha256 does not match the archived object"))
		}
		if err := st.CompleteMultipart(r.Context(), ro.key, *ro.uploadID, in.Parts); err != nil {
			s.log.Warn("restore complete multipart failed", "restore_id", j.ID, "object_id", o.ID, "err", err)
			return apiErr(http.StatusUnprocessableEntity, "upload_incomplete", "S3 rejected the part list (missing part or wrong etag)")
		}
		size, err := st.Head(r.Context(), ro.key)
		if err != nil {
			return err
		}
		if size != o.Size {
			_ = st.Delete(r.Context(), ro.key)
			return reject(apiErr(http.StatusUnprocessableEntity, "size_mismatch", fmt.Sprintf("restored size %d differs from archived size %d", size, o.Size)))
		}
		serverVerified := false
		if size <= s.cfg.RestoreHashMaxBytes {
			got, err := hashObject(r.Context(), st, ro.key)
			if err != nil {
				return err
			}
			if got != *o.Sha256 {
				_ = st.Delete(r.Context(), ro.key)
				return reject(apiErr(http.StatusUnprocessableEntity, "sha256_mismatch", "the uploaded bytes do not hash to the archived sha256"))
			}
			serverVerified = true
		}
		if _, err := tx.Exec(r.Context(), `UPDATE restore_objects SET status = 'complete', upload_id = NULL, completed_at = now() WHERE restore_id = $1 AND object_id = $2`,
			j.ID, o.ID); err != nil {
			return err
		}
		result = map[string]any{"id": o.ID, "kind": o.Kind, "size": size, "sha256": *o.Sha256, "status": "complete", "server_verified": serverVerified}
		return s.auditP(r.Context(), tx, r, currentProviderID(r), "restore_job.object_complete", "restore", j.ID, map[string]any{"object_id": o.ID, "server_verified": serverVerified})
	})
	if err != nil {
		return err
	}
	if failure != nil {
		return failure
	}
	writeJSON(w, http.StatusOK, result)
	return nil
}

func hashObject(ctx context.Context, st storage.Storage, key string) (string, error) {
	rc, err := st.Get(ctx, key)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) provRestoreReady(w http.ResponseWriter, r *http.Request) error {
	var ownerID, vaultName string
	var until time.Time
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadRestoreJob(r.Context(), tx, r, true, true)
		if err != nil {
			return err
		}
		if j.Status != state.RestoreInProgress {
			return errConflict("invalid_state", "restore must be in_progress")
		}
		missing := 0
		for _, o := range j.Objects {
			if o.Status != "complete" {
				missing++
			}
		}
		if missing > 0 {
			return errConflict("objects_missing", fmt.Sprintf("%d objects are not restored and verified yet", missing))
		}
		until = s.now().Add(time.Duration(j.r.downloadDays) * 24 * time.Hour)
		if _, err := tx.Exec(r.Context(), `UPDATE restores SET status = 'ready', ready_at = now(), download_expires_at = $2, updated_at = now() WHERE id = $1`, j.ID, until); err != nil {
			return err
		}
		ownerID, vaultName = j.r.userID, j.r.VaultName
		return s.auditP(r.Context(), tx, r, currentProviderID(r), "restore_job.ready", "restore", j.ID, map[string]any{"vault_id": j.VaultID})
	})
	if err != nil {
		return err
	}
	if u, err := getUser(r.Context(), s.db, "u.id = $1", ownerID); err == nil && !u.deleted() {
		s.sendMail(u.ID, mailer.RestoreReady(u.Email, u.Locale, vaultName, until))
	}
	return s.provGetRestoreJob(w, r)
}

func (s *Server) provRestoreFail(w http.ResponseWriter, r *http.Request) error {
	reason, err := reasonInput(r)
	if err != nil {
		return err
	}
	var restoreID, ownerID, vaultName string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		j, err := s.loadRestoreJob(r.Context(), tx, r, true, false)
		if err != nil {
			return err
		}
		if j.Status != state.RestoreQueued && j.Status != state.RestoreInProgress {
			return errConflict("invalid_state", "restore is "+j.Status)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE restores SET status = 'failed', failure_reason = $2, updated_at = now() WHERE id = $1`, j.ID, reason); err != nil {
			return err
		}
		restoreID, ownerID, vaultName = j.ID, j.r.userID, j.r.VaultName
		return s.auditP(r.Context(), tx, r, currentProviderID(r), "restore_job.fail", "restore", j.ID, map[string]any{"vault_id": j.VaultID, "reason": reason})
	})
	if err != nil {
		return err
	}
	if err := s.purgeRestore(r.Context(), restoreID); err != nil {
		s.log.Error("purge failed restore (will retry)", "restore_id", restoreID, "err", err)
	}
	if u, err := getUser(r.Context(), s.db, "u.id = $1", ownerID); err == nil && !u.deleted() {
		s.sendMail(u.ID, mailer.RestoreFailed(u.Email, u.Locale, vaultName))
	}
	return s.provGetRestoreJob(w, r)
}

// purgeRestore deletes a restore's downloads from the restoring provider's bucket.
func (s *Server) purgeRestore(ctx context.Context, restoreID string) error {
	var pid string
	if err := s.db.QueryRow(ctx, `SELECT provider_id::text FROM restores WHERE id = $1`, restoreID).Scan(&pid); err != nil {
		return err
	}
	st, err := s.ProviderStorage(ctx, pid)
	if err != nil {
		return err
	}
	if err := st.DeletePrefix(ctx, storage.RestorePrefix(restoreID)); err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE restores SET purged_at = now() WHERE id = $1`, restoreID)
	return err
}
