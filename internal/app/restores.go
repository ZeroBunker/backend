package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/archivecode"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/state"
)

// codeRateLimit applies to every request that carries an archive code.
func (s *Server) codeRateLimit(r *http.Request) error {
	okU, waitU := s.codeAttempts.Allow("code-user:" + currentUser(r).ID)
	okIP, waitIP := s.codeAttemptsIP.Allow("code-ip:" + s.clientIP(r))
	if !okU || !okIP {
		wait := waitU
		if waitIP > wait {
			wait = waitIP
		}
		return apiErr(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("too many archive code attempts, retry in %d s", int(wait.Seconds())+1))
	}
	return nil
}

// matchCode compares the code against every sealed/archived vault of the user in constant
// time per vault (no early exit), and returns the matching vault id or "".
func (s *Server) matchCode(ctx context.Context, q querier, userID, code string) (string, error) {
	rows, err := q.Query(ctx, `SELECT id::text, archive_code_hash FROM vaults WHERE user_id = $1 AND status IN ('sealed','archived') AND archive_code_hash IS NOT NULL`, userID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	match := ""
	for rows.Next() {
		var id string
		var hash []byte
		if err := rows.Scan(&id, &hash); err != nil {
			return "", err
		}
		if archivecode.Matches(code, hash) {
			match = id
		}
	}
	return match, rows.Err()
}

// restoreOption is a copy the customer can restore from, with its provider's (snapshotted) tiers.
type restoreOption struct {
	ID                     string           `json:"id"` // = copy_id
	CopyID                 string           `json:"copy_id"`
	LastVerifiedAt         *time.Time       `json:"last_verified_at"` // the provider's last monthly verification
	Provider               ProviderBrief    `json:"provider"`
	Status                 string           `json:"status"`
	Available              bool             `json:"available"`
	UnavailableReason      *string          `json:"unavailable_reason"` // copy_not_sealed | provider_suspended
	RestoreRatesCentsPerTB pricing.Restore  `json:"restore_rates_cents_per_tb"`
	RestorePricesCents     map[string]int64 `json:"restore_prices_cents"`
	RestoreDownloadDays    int              `json:"restore_download_days"`
}

func restoreOptions(v *Vault) []restoreOption {
	out := []restoreOption{}
	var bytes int64
	if v.ArchiveBytes != nil {
		bytes = *v.ArchiveBytes
	}
	for _, c := range v.Copies {
		if c.Status != state.CopySealed && c.Status != state.CopyArchived {
			continue
		}
		o := restoreOption{ID: c.ID, CopyID: c.ID, LastVerifiedAt: c.provVerifiedAt, Provider: c.Provider, Status: c.Status, Available: true,
			RestoreRatesCentsPerTB: c.Rates.RestoreRatesCentsPerTB, RestorePricesCents: map[string]int64{}, RestoreDownloadDays: c.Rates.RestoreDownloadDays}
		for _, sp := range c.Rates.RestoreRatesCentsPerTB.Enabled() {
			if p, err := c.Rates.RestorePrice(bytes, sp); err == nil {
				o.RestorePricesCents[sp] = p
			}
		}
		if !state.ProviderTakesPayments(c.provStatus) {
			reason := "provider_suspended"
			o.Available, o.UnavailableReason = false, &reason
		}
		out = append(out, o)
	}
	return out
}

// POST /restores/lookup {code} -> {vault:{id,name,archive_bytes,sealed_at}, copies:[restore option]}
func (s *Server) restoreLookup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.codeRateLimit(r); err != nil {
		return err
	}
	u := currentUser(r)
	id, err := s.matchCode(r.Context(), s.db, u.ID, in.Code)
	if err != nil {
		return err
	}
	if id == "" {
		return apiErr(http.StatusNotFound, "code_not_found", "no vault of yours matches this code")
	}
	v, err := s.vaultForUser(r.Context(), s.db, id, u.ID, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"vault": map[string]any{
		"id": v.ID, "name": v.Name, "archive_bytes": v.ArchiveBytes, "sealed_at": v.SealedAt, "status": v.Status,
	}, "copies": restoreOptions(&v.Vault)})
	return nil
}

// POST /restores {vault_id, code, copy_id, speed} -> 201 {restore, payment}; paid to that copy's provider.
func (s *Server) createRestore(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		VaultID string `json:"vault_id"`
		Code    string `json:"code"`
		CopyID  string `json:"copy_id"`
		Speed   string `json:"speed"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !pricing.ValidSpeed(in.Speed) {
		return errValidation("speed must be h24, d7 or d30")
	}
	vid, err := uuid.Parse(in.VaultID)
	if err != nil {
		return errNotFound("vault")
	}
	if _, err := uuid.Parse(in.CopyID); err != nil {
		return errNotFound("copy")
	}
	if err := s.codeRateLimit(r); err != nil {
		return err
	}
	u := currentUser(r)
	restoreID := uuid.New()
	var payID string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.vaultForUser(r.Context(), tx, vid.String(), u.ID, true)
		if err != nil {
			return err
		}
		if !state.SealedOrArchived(v.Status) || v.codeHash == nil {
			return errConflict("invalid_state", "vault must be sealed or archived")
		}
		if !archivecode.Matches(in.Code, v.codeHash) {
			return apiErr(http.StatusForbidden, "invalid_code", "archive code does not match this vault")
		}
		var opt *restoreOption
		var cp *VaultCopy
		for _, o := range restoreOptions(&v.Vault) {
			if o.CopyID == in.CopyID {
				o := o
				opt = &o
			}
		}
		for i := range v.Copies {
			if v.Copies[i].ID == in.CopyID {
				cp = &v.Copies[i]
			}
		}
		if opt == nil || cp == nil {
			return errConflict("copy_unavailable", "this copy cannot be restored from (not sealed, lost or cancelled)")
		}
		if !opt.Available {
			return errConflict("provider_suspended", "the provider of this copy cannot take payments at the moment")
		}
		if v.ActiveRestoreID != nil {
			return errConflict("restore_active", "this vault already has an active restore")
		}
		bytes := int64(0)
		if v.ArchiveBytes != nil {
			bytes = *v.ArchiveBytes
		}
		price, err := cp.Rates.RestorePrice(bytes, in.Speed)
		if errors.Is(err, pricing.ErrSpeedUnavailable) {
			return apiErr(http.StatusUnprocessableEntity, "restore_speed_unavailable",
				"restore speed "+in.Speed+" is not offered by this provider; available: "+strings.Join(cp.Rates.RestoreRatesCentsPerTB.Enabled(), ", "))
		} else if err != nil {
			return errValidation("price out of range")
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO restores (id, vault_id, copy_id, provider_id, user_id, status, speed, price_cents, bytes, download_days)
			VALUES ($1,$2,$3,$4,$5,'pending_payment',$6,$7,$8,$9)`,
			restoreID, v.ID, cp.ID, cp.providerID, u.ID, in.Speed, price, bytes, cp.Rates.RestoreDownloadDays); err != nil {
			if isUniqueViolation(err, "restores_one_active_per_vault") {
				return errConflict("restore_active", "this vault already has an active restore")
			}
			return err
		}
		cid := uuid.MustParse(cp.ID)
		payID, err = s.createPayment(r.Context(), tx, u, paymentSpec{providerID: cp.providerID, purpose: "restore", vaultID: &vid, copyID: &cid,
			restoreID: &restoreID, amount: price, currency: cp.Rates.Currency})
		return err
	})
	if err != nil {
		return err
	}
	rs, err := scanRestore(s.db.QueryRow(r.Context(), restoreSelect+`WHERE r.id = $1`, restoreID))
	if err != nil {
		return err
	}
	pay, err := s.getPaymentRow(r.Context(), s.db, `p.id = $1`, payID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"restore": rs, "payment": pay})
	return nil
}

func (s *Server) listRestores(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentUser(r).ID}
	rows, err := s.db.Query(r.Context(), restoreSelect+`WHERE r.user_id = $1 AND `+p.where("r.created_at", "r.id", true, &args)+
		p.orderLimit("r.created_at", "r.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Restore, error) {
		rs, err := scanRestore(row)
		if err != nil {
			return nil, err
		}
		return rs.hideTransferredVault(), nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *Restore) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) ownedRestore(r *http.Request) (*Restore, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("restore")
	}
	j, err := scanRestore(s.db.QueryRow(r.Context(), restoreSelect+`WHERE r.id = $1 AND r.user_id = $2`, id, currentUser(r).ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("restore")
	}
	if err != nil {
		return nil, err
	}
	return j.hideTransferredVault(), nil
}

func (s *Server) getRestore(w http.ResponseWriter, r *http.Request) error {
	j, err := s.ownedRestore(r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, j)
	return nil
}

// GET /restores/{id}/objects: restored data objects (from the restoring provider's bucket) plus the
// manifest (from the same copy), presigned GET URLs, oldest first.
func (s *Server) restoreObjects(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	j, err := s.ownedRestore(r)
	if err != nil {
		return err
	}
	if j.Status != state.RestoreReady || (j.DownloadExpiresAt != nil && s.now().After(*j.DownloadExpiresAt)) {
		return errConflict("restore_not_ready", "restore is not ready for download")
	}
	st, err := s.ProviderStorage(r.Context(), j.providerID)
	if err != nil {
		return err
	}
	args := []any{j.ID, j.CopyID}
	rows, err := s.db.Query(r.Context(), `SELECT * FROM (
		SELECT o.id::text AS id, o.kind, o.size, o.sha256, ro.s3_key, o.created_at
		  FROM restore_objects ro JOIN objects o ON o.id = ro.object_id
		 WHERE ro.restore_id = $1 AND ro.status = 'complete'
		UNION ALL
		SELECT o.id::text, o.kind, o.size, o.sha256, oc.s3_key, o.created_at
		  FROM object_copies oc JOIN objects o ON o.id = oc.object_id
		 WHERE oc.copy_id = $2 AND o.kind = 'manifest' AND o.status = 'complete' AND oc.purged_at IS NULL
	) x WHERE `+p.where("x.created_at", "x.id::uuid", false, &args)+p.orderLimit("x.created_at", "x.id::uuid", false), args...)
	if err != nil {
		return err
	}
	type row struct {
		DownloadObject
		key string
		t   time.Time
	}
	exp := s.now().Add(s.cfg.PresignTTL)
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
	trimmed := resp.Items.([]row)
	out := make([]DownloadObject, len(trimmed))
	for i, x := range trimmed {
		u, err := st.PresignGet(r.Context(), x.key, s.cfg.PresignTTL)
		if err != nil {
			return err
		}
		x.URL, x.ExpiresAt = u, exp
		out[i] = x.DownloadObject
	}
	resp.Items = out
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// ---- transfers ---------------------------------------------------------------------------

const transferTTL = 14 * 24 * time.Hour

func (s *Server) createTransfer(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email string `json:"email"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return err
	}
	u := currentUser(r)
	if email == u.Email {
		return errValidation("you cannot transfer a vault to yourself")
	}
	id := uuid.New()
	var vaultName string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.ownedVault(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if !state.SealedOrArchived(v.Status) {
			return errConflict("invalid_state", "only sealed or archived vaults can be transferred")
		}
		if err := blockingRestore(r.Context(), tx, v.ID); err != nil {
			return err
		}
		vaultName = v.Name
		_, err = tx.Exec(r.Context(), `INSERT INTO transfers (id, vault_id, from_user_id, to_email, status, expires_at, vault_name, archive_bytes)
			VALUES ($1,$2,$3,$4,'pending',$5,$6,$7)`, id, v.ID, u.ID, email, s.now().Add(transferTTL), v.Name, v.ArchiveBytes)
		if isUniqueViolation(err, "transfers_one_pending_per_vault") {
			return errConflict("transfer_pending", "the vault already has a pending transfer")
		}
		return err
	})
	if err != nil {
		return err
	}
	if to, err := getUser(r.Context(), s.db, "u.email = $1", email); err == nil && !to.deleted() {
		s.sendMail(to.ID, mailerTransferInvite(to, u.Email, vaultName))
	}
	t, err := scanTransfer(s.db.QueryRow(r.Context(), transferSelect+`WHERE t.id = $1`, id))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, t)
	return nil
}

func (s *Server) listTransfers(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	u := currentUser(r)
	var cond string
	args := []any{}
	switch r.URL.Query().Get("direction") {
	case "incoming", "":
		// A transfer is addressed to an email: only an account that proved it owns that address
		// may see it.
		if !u.EmailVerified {
			return errForbidden("email_not_verified", "verify your email to see transfers sent to you")
		}
		args = append(args, u.Email)
		cond = `t.to_email = $1`
	case "outgoing":
		args = append(args, u.ID)
		cond = `t.from_user_id = $1`
	default:
		return errBadRequest("invalid_direction", "direction must be incoming or outgoing")
	}
	rows, err := s.db.Query(r.Context(), transferSelect+`WHERE `+cond+` AND `+p.where("t.created_at", "t.id", true, &args)+
		p.orderLimit("t.created_at", "t.id", true), args...)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Transfer, error) { return scanTransfer(row) })
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(items, p, func(x *Transfer) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

// loadTransferForUpdate locks the transfer row.
func (s *Server) loadTransferForUpdate(ctx context.Context, tx pgx.Tx, r *http.Request) (*Transfer, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("transfer")
	}
	var dummy int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM transfers WHERE id = $1 FOR UPDATE`, id).Scan(&dummy); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNotFound("transfer")
		}
		return nil, err
	}
	return scanTransfer(tx.QueryRow(ctx, transferSelect+`WHERE t.id = $1`, id))
}

func (s *Server) respondTransfer(w http.ResponseWriter, r *http.Request, action string) error {
	u := currentUser(r)
	var id string
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		t, err := s.loadTransferForUpdate(r.Context(), tx, r)
		if err != nil {
			return err
		}
		id = t.ID
		isRecipient := t.ToEmail == u.Email
		isSender := t.fromUserID == u.ID
		if (action == "cancel" && !isSender) || (action != "cancel" && !isRecipient) {
			return errNotFound("transfer")
		}
		// Every recipient action (accept and decline) needs the recipient address proven.
		if action != "cancel" && !u.EmailVerified {
			return errForbidden("email_not_verified", "verify your email before responding to a transfer")
		}
		if t.Status != state.TransferPending {
			return errConflict("invalid_state", "transfer is not pending")
		}
		if s.now().After(t.ExpiresAt) {
			_, _ = tx.Exec(r.Context(), `UPDATE transfers SET status = 'expired' WHERE id = $1`, t.ID)
			return nil
		}
		switch action {
		case "cancel":
			_, err = tx.Exec(r.Context(), `UPDATE transfers SET status = 'cancelled', responded_at = now() WHERE id = $1`, t.ID)
			return err
		case "decline":
			_, err = tx.Exec(r.Context(), `UPDATE transfers SET status = 'declined', responded_at = now(), to_user_id = $2 WHERE id = $1`, t.ID, u.ID)
			return err
		}
		// accept
		v, err := s.vaultForUser(r.Context(), tx, t.VaultID, t.fromUserID, true)
		if err != nil {
			return errConflict("invalid_state", "the vault is no longer owned by the sender")
		}
		if !state.SealedOrArchived(v.Status) {
			return errConflict("invalid_state", "vault must be sealed or archived")
		}
		if err := blockingRestore(r.Context(), tx, v.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE vaults SET user_id = $2, updated_at = now() WHERE id = $1`, v.ID, u.ID); err != nil {
			return err
		}
		// Snapshot the vault as it is handed over: history shows this, never what the new owner
		// writes later.
		_, err = tx.Exec(r.Context(), `UPDATE transfers SET status = 'accepted', responded_at = now(), to_user_id = $2, vault_name = $3,
			archive_bytes = $4 WHERE id = $1`, t.ID, u.ID, v.Name, v.ArchiveBytes)
		return err
	})
	if err != nil {
		return err
	}
	t, err := scanTransfer(s.db.QueryRow(r.Context(), transferSelect+`WHERE t.id = $1`, id))
	if err != nil {
		return err
	}
	if t.Status == state.TransferExpired {
		return apiErr(http.StatusGone, "transfer_expired", "the transfer invitation expired")
	}
	if action == "cancel" {
		return noContent(w)
	}
	writeJSON(w, http.StatusOK, t)
	return nil
}

func (s *Server) acceptTransfer(w http.ResponseWriter, r *http.Request) error {
	return s.respondTransfer(w, r, "accept")
}
func (s *Server) declineTransfer(w http.ResponseWriter, r *http.Request) error {
	return s.respondTransfer(w, r, "decline")
}
func (s *Server) cancelTransfer(w http.ResponseWriter, r *http.Request) error {
	return s.respondTransfer(w, r, "cancel")
}

// blockingRestore: a restore that is unpaid or being processed blocks a transfer. A `ready`
// restore does not (its downloads stay with the user who paid for it until they expire).
func blockingRestore(ctx context.Context, q querier, vaultID string) error {
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM restores WHERE vault_id = $1 AND status IN ('pending_payment','queued','in_progress')`, vaultID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errConflict("restore_active", "the vault has a restore in progress")
	}
	return nil
}

func mailerTransferInvite(to *User, fromEmail, vaultName string) mailer.Message {
	return mailer.TransferInvite(to.Email, to.Locale, fromEmail, vaultName)
}
