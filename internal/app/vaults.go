package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/archivecode"
	"github.com/ZeroBunker/backend/internal/pricing"
	"github.com/ZeroBunker/backend/internal/state"
	"github.com/ZeroBunker/backend/internal/storage"
)

const (
	maxObjectSize  = int64(5) << 40 // 5 TiB, the S3 object limit
	maxParts       = 10_000
	maxPartsPerReq = 1000
)

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// partLayout picks part_size >= MinPartSize (MiB aligned) so that part_count <= 10 000.
func partLayout(size, minPart int64) (int64, int) {
	ps := minPart
	if need := (size + maxParts - 1) / maxParts; need > ps {
		const mib = 1 << 20
		ps = (need + mib - 1) / mib * mib
	}
	pc := int((size + ps - 1) / ps)
	if pc < 1 {
		pc = 1
	}
	return ps, pc
}

// ownedVault loads a vault owned by the current user (deleted vaults are invisible).
// With lock=true the row is locked FOR UPDATE (q must be a tx).
func (s *Server) ownedVault(ctx context.Context, q querier, r *http.Request, lock bool) (*AdminVault, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("vault")
	}
	return s.vaultForUser(ctx, q, id.String(), currentUser(r).ID, lock)
}

func (s *Server) vaultForUser(ctx context.Context, q querier, vaultID, userID string, lock bool) (*AdminVault, error) {
	if lock {
		var dummy int
		err := q.QueryRow(ctx, `SELECT 1 FROM vaults WHERE id = $1 AND user_id = $2 AND status <> 'deleted' FOR UPDATE`, vaultID, userID).Scan(&dummy)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNotFound("vault")
		} else if err != nil {
			return nil, err
		}
	}
	v, err := scanVault(q.QueryRow(ctx, vaultSelect+`WHERE v.id = $1 AND v.user_id = $2 AND v.status <> 'deleted'`, vaultID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("vault")
	}
	if err != nil {
		return nil, err
	}
	return v, s.loadCopies(ctx, q, &v.Vault)
}

func (s *Server) requireVerified(r *http.Request) error {
	if !currentUser(r).EmailVerified {
		return errForbidden("email_not_verified", "verify your email first")
	}
	return nil
}

var ageRecipientRe = regexp.MustCompile(`^age1[02-9ac-hj-np-z]{58}$`)

// POST /vaults {name, quota_gb, period_days, key_mode, recipient, wrapped_identity?, provider_ids:[1..max]}
// -> 201 {vault, payments:[payment]}: one copy and one payment per chosen provider, each
// max(50, staging + archive) at that provider's prices (snapshotted on the copy).
func (s *Server) createVault(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	if err := s.requireVerified(r); err != nil {
		return err
	}
	var in struct {
		Name            string   `json:"name"`
		QuotaGB         int64    `json:"quota_gb"`
		PeriodDays      int      `json:"period_days"`
		KeyMode         string   `json:"key_mode"`
		Recipient       string   `json:"recipient"`
		WrappedIdentity *string  `json:"wrapped_identity"`
		ProviderIDs     []string `json:"provider_ids"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	name, err := validName(in.Name)
	if err != nil {
		return err
	}
	if in.QuotaGB < 1 || in.QuotaGB > 1_000_000 {
		return errValidation("quota_gb must be between 1 and 1000000")
	}
	if in.PeriodDays < 1 || in.PeriodDays > 365 {
		return errValidation("period_days must be between 1 and 365")
	}
	in.Recipient = strings.TrimSpace(in.Recipient)
	if !ageRecipientRe.MatchString(in.Recipient) {
		return errValidation("recipient must be an age X25519 public key (age1...)")
	}
	switch in.KeyMode {
	case "passphrase":
		if in.WrappedIdentity == nil || *in.WrappedIdentity == "" || len(*in.WrappedIdentity) > 64<<10 {
			return errValidation("wrapped_identity is required for key_mode=passphrase (max 64 KiB)")
		}
	case "age":
		if in.WrappedIdentity != nil && *in.WrappedIdentity != "" {
			return errValidation("wrapped_identity must be null for key_mode=age")
		}
		in.WrappedIdentity = nil
	default:
		return errValidation("key_mode must be passphrase or age")
	}
	plat, err := s.loadPlatform(r.Context(), s.db)
	if err != nil {
		return err
	}
	if len(in.ProviderIDs) < 1 || len(in.ProviderIDs) > plat.MaxProvidersPerVault {
		return errValidation(fmt.Sprintf("provider_ids must contain 1-%d providers", plat.MaxProvidersPerVault))
	}
	seen := map[string]bool{}
	for _, id := range in.ProviderIDs {
		if _, err := uuid.Parse(id); err != nil || seen[id] {
			return errValidation("provider_ids must be distinct provider ids")
		}
		seen[id] = true
	}
	quota := in.QuotaGB * pricing.BytesPerGB
	vaultID := uuid.New()
	var paymentIDs []string
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO vaults (id, user_id, name, status, key_mode, recipient, wrapped_identity, quota_bytes, period_days)
			VALUES ($1,$2,$3,'pending_payment',$4,$5,$6,$7,$8)`, vaultID, u.ID, name, in.KeyMode, in.Recipient, in.WrappedIdentity, quota, in.PeriodDays); err != nil {
			return err
		}
		for _, pid := range in.ProviderIDs {
			// Lock the provider so a concurrent price change cannot slip between quote and snapshot.
			var d int
			if err := tx.QueryRow(r.Context(), `SELECT 1 FROM providers WHERE id = $1 FOR SHARE`, pid).Scan(&d); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			p, err := s.loadProvider(r.Context(), tx, `p.id = $1 AND p.deleted_at IS NULL`, pid)
			if err != nil || p.Status != state.ProviderApproved {
				return apiErr(http.StatusUnprocessableEntity, "provider_unavailable", "provider "+pid+" is not available for new vaults")
			}
			rates, ok := p.Pricing.Rates()
			if !ok || len(s.providerMethods(p)) == 0 {
				return apiErr(http.StatusUnprocessableEntity, "provider_unavailable", "provider "+pid+" is not available for new vaults")
			}
			price, err := rates.Vault(quota, in.PeriodDays)
			if err != nil {
				return errValidation("price out of range")
			}
			copyID := uuid.New()
			if _, err := tx.Exec(r.Context(), `INSERT INTO vault_copies (id, vault_id, provider_id, status, staging_cents, archive_cents, total_cents, rates)
				VALUES ($1,$2,$3,'pending_payment',$4,$5,$6,$7)`, copyID, vaultID, pid, price.StagingCents, price.ArchiveCents, price.TotalCents, rates); err != nil {
				return err
			}
			payID, err := s.createPayment(r.Context(), tx, u, paymentSpec{providerID: pid, purpose: "vault", vaultID: &vaultID, copyID: &copyID,
				amount: price.TotalCents, currency: rates.Currency})
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE vault_copies SET payment_id = $2 WHERE id = $1`, copyID, payID); err != nil {
				return err
			}
			paymentIDs = append(paymentIDs, payID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	v, err := s.vaultForUser(r.Context(), s.db, vaultID.String(), u.ID, false)
	if err != nil {
		return err
	}
	pays := []*Payment{}
	for _, id := range paymentIDs {
		p, err := s.getPaymentRow(r.Context(), s.db, `p.id = $1`, id)
		if err != nil {
			return err
		}
		pays = append(pays, p)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"vault": v.Vault, "payments": pays})
	return nil
}

func (s *Server) listVaults(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentUser(r).ID}
	q := vaultSelect + `WHERE v.user_id = $1 AND v.status <> 'deleted' AND ` + p.where("v.created_at", "v.id", true, &args) + p.orderLimit("v.created_at", "v.id", true)
	rows, err := s.db.Query(r.Context(), q, args...)
	if err != nil {
		return err
	}
	vs, err := scanVaults(rows)
	if err != nil {
		return err
	}
	out := make([]*Vault, len(vs))
	for i, v := range vs {
		out[i] = &v.Vault
	}
	if err := s.loadCopies(r.Context(), s.db, out...); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(out, p, func(v *Vault) (time.Time, string) { return v.CreatedAt, v.ID }))
	return nil
}

func (s *Server) getVault(w http.ResponseWriter, r *http.Request) error {
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, v.Vault)
	return nil
}

func (s *Server) patchVault(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	name, err := validName(in.Name)
	if err != nil {
		return err
	}
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE vaults SET name = $2, updated_at = now() WHERE id = $1`, v.ID, name); err != nil {
		return err
	}
	return s.getVault(w, r)
}

type openCheckout struct{ providerID, ref string }

// expirePendingPayments expires every pending payment of a vault (or of anything matching where)
// and returns the card checkouts to close after commit.
func expirePendingPayments(ctx context.Context, tx pgx.Tx, where string, arg any) ([]openCheckout, error) {
	rows, err := tx.Query(ctx, `UPDATE payments SET status = 'expired', updated_at = now() WHERE status = 'pending' AND `+where+`
		RETURNING provider_id::text, card_ref, id::text`, arg)
	if err != nil {
		return nil, err
	}
	var out []openCheckout
	var ids []string
	for rows.Next() {
		var c openCheckout
		var ref *string
		var id string
		if err := rows.Scan(&c.providerID, &ref, &id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
		if ref != nil {
			c.ref = *ref
			out = append(out, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE bitcoin_quotes SET status = 'expired' WHERE payment_id = ANY($1::uuid[]) AND status = 'open'`, ids)
	return out, err
}

// DELETE /vaults/{id}: pending_payment|open|expired; purges every copy's staging; no refund
// (a paid copy is the provider's matter).
func (s *Server) deleteVault(w http.ResponseWriter, r *http.Request) error {
	var vaultID string
	var checkouts []openCheckout
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.ownedVault(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if !state.Deletable(v.Status) {
			return errConflict("invalid_state", "only pending_payment, open or expired vaults can be deleted")
		}
		vaultID = v.ID
		if _, err := tx.Exec(r.Context(), `UPDATE vaults SET status = 'deleted', deleted_at = now(), updated_at = now() WHERE id = $1`, v.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE extensions SET status = 'cancelled' WHERE vault_id = $1 AND status = 'pending'`, v.ID); err != nil {
			return err
		}
		for _, c := range v.Copies {
			if c.PaymentStatus != nil && *c.PaymentStatus == state.PaymentPaid {
				s.log.Info("vault deleted with a paid copy; refunds are the provider's matter", "vault_id", v.ID, "copy_id", c.ID, "provider_id", c.providerID)
			}
		}
		checkouts, err = expirePendingPayments(r.Context(), tx, "vault_id = $1", v.ID)
		return err
	})
	if err != nil {
		return err
	}
	for _, c := range checkouts {
		s.expireCheckout(r.Context(), c.providerID, c.ref)
	}
	if err := s.purgeVaultStaging(r.Context(), vaultID); err != nil {
		s.log.Error("purge deleted vault (will retry in background)", "vault_id", vaultID, "err", err)
	}
	return noContent(w)
}

// DELETE /vaults/{id}/copies/{copy_id}: drop an unpaid copy of a pending vault, if another copy
// remains. If every remaining copy is paid, the vault opens.
func (s *Server) dropCopy(w http.ResponseWriter, r *http.Request) error {
	cid, err := pathUUID(r, "copy_id")
	if err != nil {
		return errNotFound("copy")
	}
	var checkouts []openCheckout
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.ownedVault(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		var target *VaultCopy
		remaining := 0
		for i := range v.Copies {
			c := &v.Copies[i]
			if c.ID == cid.String() {
				target = c
			} else if c.Status != state.CopyCancelled {
				remaining++
			}
		}
		if target == nil {
			return errNotFound("copy")
		}
		if v.Status != state.VaultPendingPayment || target.Status != state.CopyPendingPayment {
			return errConflict("invalid_state", "only unpaid copies of a vault waiting for payment can be dropped")
		}
		if target.PaymentStatus != nil {
			switch *target.PaymentStatus {
			case state.PaymentPaid:
				return errConflict("copy_paid", "this copy is already paid and cannot be dropped")
			case state.PaymentConfirming, state.PaymentNeedsReview:
				return errConflict("payment_in_progress", "a payment for this copy is being confirmed")
			}
		}
		if remaining == 0 {
			return errConflict("last_copy", "a vault needs at least one copy; delete the vault instead")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE vault_copies SET status = 'cancelled', cancelled_at = now(), updated_at = now() WHERE id = $1`, target.ID); err != nil {
			return err
		}
		if checkouts, err = expirePendingPayments(r.Context(), tx, "vault_copy_id = $1", target.ID); err != nil {
			return err
		}
		return s.openVaultIfPaid(r.Context(), tx, v.ID)
	})
	if err != nil {
		return err
	}
	for _, c := range checkouts {
		s.expireCheckout(r.Context(), c.providerID, c.ref)
	}
	return s.getVault(w, r)
}

// purgeCopyStaging deletes one copy's staging objects from its provider's bucket. all=false keeps
// the manifest (after archival); all=true also removes the vault prefix and open uploads.
func (s *Server) purgeCopyStaging(ctx context.Context, copyID string, all bool) error {
	q := `oc.copy_id = $1 AND oc.purged_at IS NULL`
	if !all {
		q += ` AND o.kind = 'data'`
	}
	ocs, err := listObjCopies(ctx, s.db, q, copyID)
	if err != nil {
		return err
	}
	var vaultID, pid string
	if err := s.db.QueryRow(ctx, `SELECT vault_id::text, provider_id::text FROM vault_copies WHERE id = $1`, copyID).Scan(&vaultID, &pid); err != nil {
		return err
	}
	if len(ocs) == 0 && !all {
		return nil
	}
	st, err := s.ProviderStorage(ctx, pid)
	if err != nil {
		return err
	}
	for _, o := range ocs {
		if o.status == "uploading" && o.uploadID != nil {
			if err := st.AbortMultipart(ctx, o.key, *o.uploadID); err != nil {
				return err
			}
		} else if err := st.Delete(ctx, o.key); err != nil {
			return err
		}
		if _, err := s.db.Exec(ctx, `UPDATE object_copies SET purged_at = now(), upload_id = NULL WHERE object_id = $1 AND copy_id = $2`, o.objectID, o.copyID); err != nil {
			return err
		}
	}
	if all {
		if err := st.DeletePrefix(ctx, storage.VaultPrefix(vaultID)); err != nil {
			return err
		}
		_, err = s.db.Exec(ctx, `UPDATE vault_copies SET purged_at = COALESCE(purged_at, now()) WHERE id = $1`, copyID)
	}
	return err
}

// purgeVaultStaging deletes everything a vault has in every copy's bucket (deleted/expired vaults).
func (s *Server) purgeVaultStaging(ctx context.Context, vaultID string) error {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM vault_copies WHERE vault_id = $1 AND purged_at IS NULL`, vaultID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.purgeCopyStaging(ctx, id, true); err != nil {
			errs = append(errs, fmt.Errorf("copy %s: %w", id, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	_, err = s.db.Exec(ctx, `UPDATE vaults SET purged_at = COALESCE(purged_at, now()) WHERE id = $1`, vaultID)
	return err
}

// POST /vaults/{id}/extend {days} -> {extension, payments:[payment]}: one payment per copy at each
// copy's (snapshotted) staging rate; the new expiry applies when all are paid.
func (s *Server) extendVault(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Days int `json:"days"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Days < 1 || in.Days > 365 {
		return errValidation("days must be between 1 and 365")
	}
	u := currentUser(r)
	extID := uuid.New()
	var paymentIDs []string
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.ownedVault(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if !state.Extendable(v.Status, v.ExpiredAt, v.purgedAt, s.now()) {
			return errConflict("invalid_state", "only open vaults or expired vaults still in the 48 h grace period can be extended")
		}
		if v.PendingExtension != nil {
			return errConflict("extension_pending", "an extension of this vault is waiting for payment")
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO extensions (id, vault_id, days, status) VALUES ($1,$2,$3,'pending')`, extID, v.ID, in.Days); err != nil {
			return err
		}
		vid := uuid.MustParse(v.ID)
		for _, c := range v.Copies {
			if c.Status != state.CopyOpen {
				continue
			}
			if !state.ProviderTakesPayments(c.provStatus) {
				return errConflict("provider_suspended", "provider "+c.Provider.PublicName+" cannot take payments at the moment")
			}
			amount, err := c.Rates.Staging(v.QuotaBytes, in.Days)
			if err != nil {
				return errValidation("price out of range")
			}
			cid := uuid.MustParse(c.ID)
			id, err := s.createPayment(r.Context(), tx, u, paymentSpec{providerID: c.providerID, purpose: "staging_extend", vaultID: &vid, copyID: &cid,
				extensionID: &extID, amount: amount, currency: c.Rates.Currency, extendDays: &in.Days})
			if err != nil {
				return err
			}
			paymentIDs = append(paymentIDs, id)
		}
		if len(paymentIDs) == 0 {
			return errConflict("invalid_state", "the vault has no open copy")
		}
		return nil
	})
	if err != nil {
		return err
	}
	pays := []*Payment{}
	for _, id := range paymentIDs {
		p, err := s.getPaymentRow(r.Context(), s.db, `p.id = $1`, id)
		if err != nil {
			return err
		}
		pays = append(pays, p)
	}
	var e Extension
	if err := s.db.QueryRow(r.Context(), `SELECT id::text, days, status, created_at, applied_at FROM extensions WHERE id = $1`, extID).
		Scan(&e.ID, &e.Days, &e.Status, &e.CreatedAt, &e.AppliedAt); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"extension": e, "payments": pays})
	return nil
}

// ---- objects: one ciphertext, N destinations -------------------------------------------------

func (s *Server) writableVault(ctx context.Context, tx pgx.Tx, r *http.Request) (*AdminVault, error) {
	v, err := s.ownedVault(ctx, tx, r, true)
	if err != nil {
		return nil, err
	}
	if !state.VaultWritable(v.Status, v.StagingExpiresAt, s.now()) {
		return nil, errConflict("vault_not_open", "vault is not open for uploads")
	}
	return v, nil
}

func openCopies(v *Vault) []VaultCopy {
	out := []VaultCopy{}
	for _, c := range v.Copies {
		if c.Status == state.CopyOpen {
			out = append(out, c)
		}
	}
	return out
}

type copyRef struct {
	CopyID string `json:"copy_id"`
}

// POST /vaults/{id}/objects {kind,size} -> {object_id, part_size, part_count, copies:[{copy_id}]}
func (s *Server) createObject(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Kind string `json:"kind"`
		Size int64  `json:"size"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Kind != "data" && in.Kind != "manifest" {
		return errValidation("kind must be data or manifest")
	}
	if in.Size < 1 || in.Size > maxObjectSize {
		return errValidation("size must be between 1 byte and 5 TiB")
	}
	partSize, partCount := partLayout(in.Size, s.cfg.MinPartSize)
	objID := uuid.New()
	type started struct {
		st       storage.Storage
		key, up  string
		copyID   string
		provider string
	}
	var ups []started
	refs := []copyRef{}
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.writableVault(r.Context(), tx, r)
		if err != nil {
			return err
		}
		var reserved int64
		if err := tx.QueryRow(r.Context(), `SELECT COALESCE(sum(CASE WHEN status = 'complete' THEN size ELSE declared_size END), 0)::bigint
			FROM objects WHERE vault_id = $1`, v.ID).Scan(&reserved); err != nil {
			return err
		}
		if reserved+in.Size > v.QuotaBytes {
			return apiErr(http.StatusUnprocessableEntity, "quota_exceeded",
				fmt.Sprintf("quota exceeded: %d bytes used or reserved, %d requested, quota %d", reserved, in.Size, v.QuotaBytes))
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO objects (id, vault_id, kind, status, declared_size, part_size, part_count)
			VALUES ($1,$2,$3,'uploading',$4,$5,$6)`, objID, v.ID, in.Kind, in.Size, partSize, partCount); err != nil {
			return err
		}
		key := storage.ObjectKey(v.ID, objID.String())
		for _, c := range openCopies(&v.Vault) {
			st, err := s.ProviderStorage(r.Context(), c.providerID)
			if err != nil {
				return err
			}
			up, err := st.CreateMultipart(r.Context(), key)
			if err != nil {
				s.log.Error("create multipart at provider failed", "provider_id", c.providerID, "err", err)
				return apiErr(http.StatusBadGateway, "storage_unavailable", "the staging storage of provider "+c.Provider.PublicName+" is not reachable, try again")
			}
			ups = append(ups, started{st: st, key: key, up: up, copyID: c.ID, provider: c.providerID})
			if _, err := tx.Exec(r.Context(), `INSERT INTO object_copies (object_id, copy_id, status, s3_key, upload_id) VALUES ($1,$2,'uploading',$3,$4)`,
				objID, c.ID, key, up); err != nil {
				return err
			}
			refs = append(refs, copyRef{CopyID: c.ID})
		}
		return nil
	})
	if err != nil {
		for _, u := range ups {
			_ = u.st.AbortMultipart(context.Background(), u.key, u.up)
		}
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"object_id": objID.String(), "part_size": partSize, "part_count": partCount, "copies": refs})
	return nil
}

func (s *Server) vaultObject(ctx context.Context, q querier, vaultID string, r *http.Request, lock bool) (*Object, error) {
	oid, err := pathUUID(r, "oid")
	if err != nil {
		return nil, errNotFound("object")
	}
	sql := objectSelect + `WHERE o.id = $1 AND o.vault_id = $2`
	if lock {
		sql += ` FOR UPDATE`
	}
	o, err := scanObject(q.QueryRow(ctx, sql, oid, vaultID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("object")
	}
	return o, err
}

type partURL struct {
	PartNumber int       `json:"part_number"`
	URL        string    `json:"url"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (s *Server) presignParts(ctx context.Context, st storage.Storage, key, uploadID string, partCount int, numbers []int) ([]partURL, error) {
	if len(numbers) == 0 || len(numbers) > maxPartsPerReq {
		return nil, errValidation(fmt.Sprintf("part_numbers must contain 1-%d entries", maxPartsPerReq))
	}
	exp := s.now().Add(s.cfg.PresignTTL)
	out := make([]partURL, 0, len(numbers))
	for _, n := range numbers {
		if n < 1 || n > partCount {
			return nil, errValidation(fmt.Sprintf("part number %d out of range 1-%d", n, partCount))
		}
		u, err := st.PresignUploadPart(ctx, key, uploadID, int32(n), s.cfg.PresignTTL)
		if err != nil {
			return nil, err
		}
		out = append(out, partURL{PartNumber: n, URL: u, ExpiresAt: exp})
	}
	return out, nil
}

// POST /vaults/{id}/objects/{oid}/parts {part_numbers, copy_ids?} -> {copies:[{copy_id, urls}]}
// Only copies still uploading this object are included (completed ones are skipped).
func (s *Server) objectParts(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		PartNumbers []int    `json:"part_numbers"`
		CopyIDs     []string `json:"copy_ids"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	if !state.VaultWritable(v.Status, v.StagingExpiresAt, s.now()) {
		return errConflict("vault_not_open", "vault is not open for uploads")
	}
	o, err := s.vaultObject(r.Context(), s.db, v.ID, r, false)
	if err != nil {
		return err
	}
	if o.Status != "uploading" {
		return errConflict("object_not_uploading", "object is not being uploaded")
	}
	ocs, err := listObjCopies(r.Context(), s.db, `oc.object_id = $1 AND oc.status = 'uploading' AND c.status = 'open' ORDER BY c.created_at, c.id`, o.ID)
	if err != nil {
		return err
	}
	type copyURLs struct {
		CopyID string    `json:"copy_id"`
		URLs   []partURL `json:"urls"`
	}
	out := []copyURLs{}
	for _, oc := range ocs {
		if len(in.CopyIDs) > 0 && !contains(in.CopyIDs, oc.copyID) {
			continue
		}
		st, err := s.ProviderStorage(r.Context(), oc.providerID)
		if err != nil {
			return err
		}
		urls, err := s.presignParts(r.Context(), st, oc.key, deref(oc.uploadID), o.partCount, in.PartNumbers)
		if err != nil {
			return err
		}
		out = append(out, copyURLs{CopyID: oc.copyID, URLs: urls})
	}
	writeJSON(w, http.StatusOK, map[string]any{"copies": out})
	return nil
}

// partsReq is the part list of one multipart upload (restore jobs use it with sha256).
type partsReq struct {
	Parts  []storage.Part `json:"parts"`
	Sha256 string         `json:"sha256"`
}

func validateParts(parts []storage.Part, partCount int) error {
	if len(parts) == 0 || len(parts) > partCount {
		return errValidation(fmt.Sprintf("parts must contain 1-%d entries", partCount))
	}
	seen := map[int32]bool{}
	for _, p := range parts {
		if p.PartNumber < 1 || int(p.PartNumber) > partCount || seen[p.PartNumber] || p.ETag == "" {
			return errValidation("parts must have unique part_number in range and a non-empty etag")
		}
		seen[p.PartNumber] = true
	}
	return nil
}

func normSha(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !sha256Re.MatchString(s) {
		return "", errValidation("sha256 must be 64 hex characters")
	}
	return s, nil
}

func (c *partsReq) validate(partCount int) error {
	sha, err := normSha(c.Sha256)
	if err != nil {
		return err
	}
	c.Sha256 = sha
	return validateParts(c.Parts, partCount)
}

// POST /vaults/{id}/objects/{oid}/complete {sha256, copies:[{copy_id, parts:[{part_number,etag}]}]}
// Completes the listed copies; the object is `complete` once every open copy has it, all with the
// same size. Resumable: copies can be completed in separate calls.
func (s *Server) completeObject(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Sha256 string `json:"sha256"`
		Copies []struct {
			CopyID string         `json:"copy_id"`
			Parts  []storage.Part `json:"parts"`
		} `json:"copies"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	sha, err := normSha(in.Sha256)
	if err != nil {
		return err
	}
	if len(in.Copies) == 0 {
		return errValidation("copies must list at least one copy with its parts")
	}
	var out *Object
	var supersede []*objCopy
	var failure *APIError
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.writableVault(r.Context(), tx, r)
		if err != nil {
			return err
		}
		o, err := s.vaultObject(r.Context(), tx, v.ID, r, true)
		if err != nil {
			return err
		}
		if o.Status != "uploading" {
			return errConflict("object_not_uploading", "object is not being uploaded")
		}
		if o.Sha256 != nil && *o.Sha256 != sha {
			return apiErr(http.StatusUnprocessableEntity, "sha256_mismatch", "sha256 differs from the one sent for the other copies")
		}
		ocs, err := listObjCopies(r.Context(), tx, `oc.object_id = $1 AND c.status = 'open'`, o.ID)
		if err != nil {
			return err
		}
		byCopy := map[string]*objCopy{}
		var size *int64
		for _, oc := range ocs {
			byCopy[oc.copyID] = oc
			if oc.status == "complete" {
				size = oc.size
			}
		}
		for _, c := range in.Copies {
			oc := byCopy[c.CopyID]
			if oc == nil {
				return errNotFound("copy")
			}
			if oc.status == "complete" {
				continue // already done (idempotent retry)
			}
			if err := validateParts(c.Parts, o.partCount); err != nil {
				return err
			}
			st, err := s.ProviderStorage(r.Context(), oc.providerID)
			if err != nil {
				return err
			}
			if err := st.CompleteMultipart(r.Context(), oc.key, deref(oc.uploadID), c.Parts); err != nil {
				s.log.Warn("complete multipart failed", "object_id", o.ID, "copy_id", oc.copyID, "err", err)
				return apiErr(http.StatusUnprocessableEntity, "upload_incomplete", "S3 rejected the part list of copy "+oc.copyID+" (missing part or wrong etag)")
			}
			got, err := st.Head(r.Context(), oc.key)
			if err != nil {
				return fmt.Errorf("head after complete: %w", err)
			}
			if got > o.declaredSize {
				// More than reserved: drop the whole object (every copy) to protect the quota.
				s.dropObjectEverywhere(r.Context(), ocs, oc.copyID)
				if _, err := tx.Exec(r.Context(), `DELETE FROM objects WHERE id = $1`, o.ID); err != nil {
					return err
				}
				failure = apiErr(http.StatusUnprocessableEntity, "size_exceeds_declared", "uploaded object is larger than the declared size; it was deleted")
				return nil
			}
			if size != nil && got != *size {
				// The copies differ: drop the object everywhere; the client uploads the file again.
				s.dropObjectEverywhere(r.Context(), ocs, oc.copyID)
				if _, err := tx.Exec(r.Context(), `DELETE FROM objects WHERE id = $1`, o.ID); err != nil {
					return err
				}
				failure = apiErr(http.StatusUnprocessableEntity, "copy_size_mismatch",
					fmt.Sprintf("copy %s has %d bytes, another copy %d; the object was deleted, upload the file again", oc.copyID, got, *size))
				return nil
			}
			size = &got
			oc.status = "complete"
			if _, err := tx.Exec(r.Context(), `UPDATE object_copies SET status = 'complete', size = $3, upload_id = NULL, completed_at = now()
				WHERE object_id = $1 AND copy_id = $2`, o.ID, oc.copyID, got); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE objects SET sha256 = $2 WHERE id = $1`, o.ID, sha); err != nil {
			return err
		}
		done := true
		for _, oc := range ocs {
			if oc.status != "complete" {
				done = false
			}
		}
		if done && size != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE objects SET status = 'complete', size = $2, completed_at = now() WHERE id = $1`, o.ID, *size); err != nil {
				return err
			}
			if o.Kind == "manifest" {
				// A new manifest supersedes the older ones, in every copy.
				if supersede, err = listObjCopies(r.Context(), tx, `o.vault_id = $1 AND o.kind = 'manifest' AND o.status = 'complete' AND o.id <> $2`, v.ID, o.ID); err != nil {
					return err
				}
				if _, err := tx.Exec(r.Context(), `DELETE FROM objects WHERE vault_id = $1 AND kind = 'manifest' AND status = 'complete' AND id <> $2`, v.ID, o.ID); err != nil {
					return err
				}
			}
		}
		out, err = scanObject(tx.QueryRow(r.Context(), objectSelect+`WHERE o.id = $1`, o.ID))
		if err != nil {
			return err
		}
		return fillObjectCopies(r.Context(), tx, []*Object{out})
	})
	if err != nil {
		return err
	}
	if failure != nil {
		return failure
	}
	for _, x := range supersede {
		if st, err := s.ProviderStorage(r.Context(), x.providerID); err == nil {
			if err := st.Delete(r.Context(), x.key); err != nil {
				s.log.Warn("delete superseded manifest", "err", err)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// dropObjectEverywhere deletes (or aborts) an object in every copy's bucket. justCompleted is the
// copy whose multipart upload was completed in this request (its status field is still uploading).
func (s *Server) dropObjectEverywhere(ctx context.Context, ocs []*objCopy, justCompleted string) {
	for _, x := range ocs {
		xs, err := s.ProviderStorage(ctx, x.providerID)
		if err != nil {
			continue
		}
		if x.status == "uploading" && x.uploadID != nil && x.copyID != justCompleted {
			_ = xs.AbortMultipart(ctx, x.key, *x.uploadID)
		} else {
			_ = xs.Delete(ctx, x.key)
		}
	}
}

func (s *Server) deleteObject(w http.ResponseWriter, r *http.Request) error {
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.writableVault(r.Context(), tx, r)
		if err != nil {
			return err
		}
		o, err := s.vaultObject(r.Context(), tx, v.ID, r, true)
		if err != nil {
			return err
		}
		ocs, err := listObjCopies(r.Context(), tx, `oc.object_id = $1`, o.ID)
		if err != nil {
			return err
		}
		for _, oc := range ocs {
			st, err := s.ProviderStorage(r.Context(), oc.providerID)
			if err != nil {
				return err
			}
			if oc.status == "uploading" && oc.uploadID != nil {
				err = st.AbortMultipart(r.Context(), oc.key, *oc.uploadID)
			} else {
				err = st.Delete(r.Context(), oc.key)
			}
			if err != nil {
				return err
			}
		}
		_, err = tx.Exec(r.Context(), `DELETE FROM objects WHERE id = $1`, o.ID)
		return err
	})
	if err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) listObjects(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	args := []any{v.ID}
	rows, err := s.db.Query(r.Context(), objectSelect+`WHERE o.vault_id = $1 AND `+p.where("o.created_at", "o.id", false, &args)+
		p.orderLimit("o.created_at", "o.id", false), args...)
	if err != nil {
		return err
	}
	objs, err := scanObjects(rows)
	if err != nil {
		return err
	}
	if err := fillObjectCopies(r.Context(), s.db, objs); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, paginate(objs, p, func(o *Object) (time.Time, string) { return o.CreatedAt, o.ID }))
	return nil
}

// manifestCopy finds the latest complete manifest in a copy's bucket (preferring copyID if given).
func (s *Server) manifestCopy(ctx context.Context, q querier, vaultID, preferCopy string) (*objCopy, error) {
	ocs, err := listObjCopies(ctx, q, `o.vault_id = $1 AND o.kind = 'manifest' AND o.status = 'complete' AND oc.status = 'complete'
		AND oc.purged_at IS NULL AND c.status NOT IN ('lost','cancelled') ORDER BY (oc.copy_id::text = $2) DESC, o.completed_at DESC LIMIT 1`, vaultID, preferCopy)
	if err != nil || len(ocs) == 0 {
		return nil, err
	}
	return ocs[0], nil
}

func (s *Server) getManifest(w http.ResponseWriter, r *http.Request) error {
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	m, err := s.manifestCopy(r.Context(), s.db, v.ID, "")
	if err != nil {
		return err
	}
	if m == nil {
		return apiErr(http.StatusNotFound, "no_manifest", "no completed manifest")
	}
	st, err := s.ProviderStorage(r.Context(), m.providerID)
	if err != nil {
		return err
	}
	u, err := st.PresignGet(r.Context(), m.key, s.cfg.PresignTTL)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"object_id": m.objectID, "copy_id": m.copyID, "url": u, "expires_at": s.now().Add(s.cfg.PresignTTL)})
	return nil
}

// ---- seal and archive code ---------------------------------------------------------------

// POST /vaults/{id}/seal: free and immediate; one archive code, one archive job per open copy.
func (s *Server) sealVault(w http.ResponseWriter, r *http.Request) error {
	var aborted []*objCopy
	requestStart := s.now()
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		v, err := s.ownedVault(r.Context(), tx, r, true)
		if err != nil {
			return err
		}
		if state.SealedOrArchived(v.Status) {
			return nil // idempotent: a repeated seal returns the sealed vault
		}
		if !state.VaultWritable(v.Status, v.StagingExpiresAt, s.now()) {
			return errConflict("vault_not_open", "only open vaults can be sealed")
		}
		// Abort uploads that started before this request.
		if aborted, err = listObjCopies(r.Context(), tx, `o.vault_id = $1 AND o.status = 'uploading' AND o.created_at < $2 AND oc.status = 'uploading'`, v.ID, requestStart); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM objects WHERE vault_id = $1 AND status = 'uploading' AND created_at < $2`, v.ID, requestStart); err != nil {
			return err
		}
		var uploading int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM objects WHERE vault_id = $1 AND status = 'uploading'`, v.ID).Scan(&uploading); err != nil {
			return err
		}
		if uploading > 0 {
			return errConflict("uploads_in_progress", "uploads are in progress")
		}
		if m, err := s.manifestCopy(r.Context(), tx, v.ID, ""); err != nil {
			return err
		} else if m == nil {
			return errConflict("manifest_required", "upload a manifest before sealing")
		}
		total, err := s.reconcileSizes(r.Context(), tx, v.ID)
		if err != nil {
			return err
		}
		code, err := archivecode.Generate()
		if err != nil {
			return err
		}
		enc, err := archivecode.Seal(s.cfg.CodeKey, code, []byte(v.ID))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE vaults SET status = 'sealed', archive_bytes = $2, sealed_at = $3, archive_code_hash = $4,
			archive_code_hint = $5, archive_code_enc = $6, archive_code_acknowledged_at = NULL, updated_at = now() WHERE id = $1 AND status = 'open'`,
			v.ID, total, s.now(), archivecode.Hash(code), archivecode.Hint(code), enc); err != nil {
			return err
		}
		for _, c := range openCopies(&v.Vault) {
			if _, err := tx.Exec(r.Context(), `UPDATE vault_copies SET status = 'sealed', updated_at = now() WHERE id = $1`, c.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO archive_jobs (id, vault_id, copy_id, provider_id, status) VALUES ($1,$2,$3,$4,'queued')
				ON CONFLICT (copy_id) DO NOTHING`, uuid.New(), v.ID, c.ID, c.providerID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE extensions SET status = 'cancelled' WHERE vault_id = $1 AND status = 'pending'`, v.ID); err != nil {
			return err
		}
		return nil
	})
	for _, o := range aborted {
		if o.uploadID != nil {
			if st, serr := s.ProviderStorage(context.Background(), o.providerID); serr == nil {
				_ = st.AbortMultipart(context.Background(), o.key, *o.uploadID)
			}
		}
	}
	if err != nil {
		return err
	}
	return s.getVault(w, r)
}

// reconcileSizes HEADs every completed object in every open copy's bucket (16 in parallel): a
// missing object -> 409 object_missing; a copy whose size differs -> 409 copy_size_mismatch.
// Returns the total bytes.
func (s *Server) reconcileSizes(ctx context.Context, tx pgx.Tx, vaultID string) (int64, error) {
	ocs, err := listObjCopies(ctx, tx, `o.vault_id = $1 AND o.status = 'complete' AND c.status = 'open'`, vaultID)
	if err != nil {
		return 0, err
	}
	type res struct {
		size int64
		err  error
	}
	results := make([]res, len(ocs))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, oc := range ocs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, oc *objCopy) {
			defer wg.Done()
			defer func() { <-sem }()
			st, err := s.ProviderStorage(ctx, oc.providerID)
			if err != nil {
				results[i] = res{0, err}
				return
			}
			sz, err := st.Head(ctx, oc.key)
			results[i] = res{sz, err}
		}(i, oc)
	}
	wg.Wait()
	sizes := map[string]int64{}
	for i, oc := range ocs {
		if errors.Is(results[i].err, storage.ErrNotFound) {
			return 0, errConflict("object_missing", fmt.Sprintf("object %s is missing from the staging storage of copy %s", oc.objectID, oc.copyID))
		}
		if results[i].err != nil {
			return 0, results[i].err
		}
		if prev, ok := sizes[oc.objectID]; ok && prev != results[i].size {
			return 0, errConflict("copy_size_mismatch", fmt.Sprintf("object %s differs between copies", oc.objectID))
		}
		sizes[oc.objectID] = results[i].size
	}
	var total int64
	for id, sz := range sizes {
		if _, err := tx.Exec(ctx, `UPDATE objects SET size = $2 WHERE id = $1 AND size <> $2`, id, sz); err != nil {
			return 0, err
		}
		total += sz
	}
	return total, nil
}

func humanBytes(b int64) string {
	switch {
	case b >= pricing.BytesPerTB:
		return fmt.Sprintf("%.2f TB", float64(b)/float64(pricing.BytesPerTB))
	case b >= pricing.BytesPerGB:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(pricing.BytesPerGB))
	default:
		return fmt.Sprintf("%.2f MB", float64(b)/1e6)
	}
}

func (s *Server) revealCode(w http.ResponseWriter, r *http.Request) error {
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	if !state.SealedOrArchived(v.Status) {
		return errConflict("invalid_state", "vault is not sealed")
	}
	if v.ArchiveCodeAcknowledged || v.codeEnc == nil {
		return apiErr(http.StatusGone, "code_acknowledged", "the archive code was acknowledged and erased from the server")
	}
	code, err := archivecode.Open(s.cfg.CodeKey, v.codeEnc, []byte(v.ID))
	if err != nil {
		return fmt.Errorf("decrypt archive code: %w", err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"code": code})
	return nil
}

func (s *Server) ackCode(w http.ResponseWriter, r *http.Request) error {
	v, err := s.ownedVault(r.Context(), s.db, r, false)
	if err != nil {
		return err
	}
	if !state.SealedOrArchived(v.Status) || v.codeHash == nil {
		return errConflict("invalid_state", "vault has no archive code yet")
	}
	if _, err := s.db.Exec(r.Context(), `UPDATE vaults SET archive_code_acknowledged_at = COALESCE(archive_code_acknowledged_at, now()),
		archive_code_enc = NULL, updated_at = now() WHERE id = $1`, v.ID); err != nil {
		return err
	}
	return noContent(w)
}
