package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/auth"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/state"
)

// Customer self-deletion of the account (docs/ARCHITECTURE.md "Account deletion").
//
// The user row is anonymised, not deleted: payments reference it and must stay for accounting.
// Everything that could locate or unlock the customer's data (vault names, recipients, wrapped
// identities, archive-code hashes, manifests) is destroyed, so data already written to tape
// becomes permanently unrecoverable even though the tape segment physically remains until the
// tape is recycled. Tape copies are therefore kept but marked orphaned for the operator.

// anonymisedEmail is the placeholder that replaces a deleted account's email: unique (the user
// id) and non-routable (.invalid is reserved by RFC 2606), so the original address is free again.
func anonymisedEmail(userID string) string { return "deleted+" + userID + "@deleted.invalid" }

// DeletionPreview tells the client what deleting the account will do, so it can state it
// concretely before the customer confirms.
type DeletionPreview struct {
	Deletable bool `json:"deletable"` // false for platform admins and owners of a provider hosting copies
	// The account owns a provider that still hosts vault copies (open, sealed or archived): it
	// cannot be deleted until a platform admin winds the provider down.
	ProviderHasCopies bool `json:"provider_has_copies"`
	// Why the account cannot be deleted: null | "admin_account" | "provider_has_copies".
	Reason *string `json:"reason"`
	// Vaults not yet deleted, by what deleting them means.
	Vaults         int64 `json:"vaults"`
	ArchivedVaults int64 `json:"archived_vaults"` // on tape: become permanently unrecoverable
	SealedVaults   int64 `json:"sealed_vaults"`   // sealed, archive fee paid, not on tape yet
	StagingVaults  int64 `json:"staging_vaults"`  // open or expired: staging paid, data deleted
	UnpaidVaults   int64 `json:"unpaid_vaults"`   // pending_payment
	// Restores (of the customer's vaults or paid by the customer) that will be cancelled.
	RestoresInProgress int64 `json:"restores_in_progress"` // paid, queued or in progress: no refund
	RestoresReady      int64 `json:"restores_ready"`       // downloads that will be deleted
	PendingPayments    int64 `json:"pending_payments"`     // will be expired
	TransfersOutgoing  int64 `json:"transfers_outgoing"`   // pending invitations sent
	TransfersIncoming  int64 `json:"transfers_incoming"`   // pending invitations received
}

// restoresOfUser matches the restores tied to the account: on its vaults or paid by it.
const restoresOfUser = `(r.user_id = $1 OR r.vault_id IN (SELECT id FROM vaults WHERE user_id = $1))`

func deletionPreview(ctx context.Context, q querier, u *User) (*DeletionPreview, error) {
	p := &DeletionPreview{}
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vault_copies c JOIN providers pr ON pr.id = c.provider_id
		WHERE pr.owner_user_id = $1 AND c.status IN ('open','sealed','archived'))`, u.ID).Scan(&p.ProviderHasCopies); err != nil {
		return nil, err
	}
	p.Deletable = u.Role != "admin" && !p.ProviderHasCopies
	if u.Role == "admin" {
		r := "admin_account"
		p.Reason = &r
	} else if p.ProviderHasCopies {
		r := "provider_has_copies"
		p.Reason = &r
	}
	if err := q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status <> 'deleted'),
		count(*) FILTER (WHERE status = 'archived'), count(*) FILTER (WHERE status = 'sealed'),
		count(*) FILTER (WHERE status IN ('open','expired')), count(*) FILTER (WHERE status = 'pending_payment')
		FROM vaults WHERE user_id = $1`, u.ID).
		Scan(&p.Vaults, &p.ArchivedVaults, &p.SealedVaults, &p.StagingVaults, &p.UnpaidVaults); err != nil {
		return nil, err
	}
	if err := q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE r.status IN ('queued','in_progress')),
		count(*) FILTER (WHERE r.status = 'ready') FROM restores r WHERE `+restoresOfUser, u.ID).
		Scan(&p.RestoresInProgress, &p.RestoresReady); err != nil {
		return nil, err
	}
	if err := q.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM payments WHERE user_id = $1 AND status = 'pending'),
		(SELECT count(*) FROM transfers WHERE from_user_id = $1 AND status = 'pending'),
		(SELECT count(*) FROM transfers WHERE (to_email = $2 OR to_user_id = $1) AND status = 'pending')`, u.ID, u.Email).
		Scan(&p.PendingPayments, &p.TransfersOutgoing, &p.TransfersIncoming); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Server) getDeletionPreview(w http.ResponseWriter, r *http.Request) error {
	p, err := deletionPreview(r.Context(), s.db, currentUser(r))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// deleteMe: POST /me/delete {password} -> 204.
func (s *Server) deleteMe(w http.ResponseWriter, r *http.Request) error {
	u := currentUser(r)
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	// Rate limited like login: a stolen access token must not allow guessing the password.
	okIP, _ := s.loginIPLimiter.Allow("delete-ip:" + s.clientIP(r))
	if ok, _ := s.loginLimiter.Allow("delete:" + u.ID); !ok || !okIP {
		return apiErr(http.StatusTooManyRequests, "rate_limited", "too many attempts, try later")
	}
	if u.Role == "admin" {
		return errForbidden("admin_not_deletable", "platform admin accounts cannot be deleted from the app")
	}
	if !auth.VerifyPassword(in.Password, u.passwordHash) {
		return apiErr(http.StatusUnprocessableEntity, "invalid_credentials", "the password is wrong")
	}
	if pv, err := deletionPreview(r.Context(), s.db, u); err != nil {
		return err
	} else if pv.ProviderHasCopies {
		return errConflict("provider_has_copies", "your provider still hosts vault copies; a platform admin must wind it down first")
	}

	placeholder := anonymisedEmail(u.ID)
	var email, locale string
	var vaultIDs, restoreIDs []string
	var checkouts []openCheckout
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		// Lock the user row: concurrent deletions serialise, and the email read here is current.
		var deletedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT email, locale, deleted_at FROM users WHERE id = $1 FOR UPDATE`, u.ID).Scan(&email, &locale, &deletedAt); err != nil {
			return err
		}
		if deletedAt != nil {
			return apiErr(http.StatusUnauthorized, "invalid_token", "the account was deleted")
		}
		cu := *u
		cu.Email = email
		preview, err := deletionPreview(ctx, tx, &cu)
		if err != nil {
			return err
		}
		if preview.ProviderHasCopies { // re-checked under the lock
			return errConflict("provider_has_copies", "your provider still hosts vault copies; a platform admin must wind it down first")
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE user_id = $1 FOR UPDATE`, u.ID); err != nil {
			return err
		}
		// An owned provider without hosted copies is retired: secrets wiped, hidden everywhere.
		if _, err := tx.Exec(ctx, `UPDATE providers SET deleted_at = now(), status = CASE WHEN status IN ('approved','delisted','pending') THEN 'suspended' ELSE status END,
			review_note = 'account deleted', storage_access_key_enc = NULL, storage_secret_key_enc = NULL, stripe_key_enc = NULL, btc_value_enc = NULL,
			storage_version = storage_version + 1, updated_at = now() WHERE owner_user_id = $1 AND deleted_at IS NULL`, u.ID); err != nil {
			return err
		}

		// Restores: every unfinished one is cancelled (paid ones are not refunded automatically).
		rows, err := tx.Query(ctx, `UPDATE restores r SET status = 'cancelled', cancel_reason = $2, cancelled_at = now(), updated_at = now()
			WHERE r.status IN ('pending_payment','queued','in_progress','ready') AND `+restoresOfUser+` RETURNING r.id::text`,
			u.ID, state.CancelReasonAccountDeleted)
		if err != nil {
			return err
		}
		if restoreIDs, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		// Their open multipart uploads are aborted by the prefix purge after commit.
		if _, err := tx.Exec(ctx, `DELETE FROM restore_objects WHERE restore_id = ANY($1::uuid[]) AND status = 'uploading'`, restoreIDs); err != nil {
			return err
		}

		// Archive work that was not done yet will never be: the operator sees why.
		tag, err := tx.Exec(ctx, `UPDATE archive_jobs SET status = 'cancelled', cancel_reason = $2, cancelled_at = now(), updated_at = now()
			WHERE status IN ('queued','claimed','failed') AND vault_id IN (SELECT id FROM vaults WHERE user_id = $1)`,
			u.ID, state.CancelReasonAccountDeleted)
		if err != nil {
			return err
		}
		jobsCancelled := tag.RowsAffected()

		// Tape copies stay recorded (tape, position) but are marked as dead data.
		tag, err = tx.Exec(ctx, `UPDATE tape_copies SET orphaned_at = now()
			WHERE orphaned_at IS NULL AND vault_id IN (SELECT id FROM vaults WHERE user_id = $1)`, u.ID)
		if err != nil {
			return err
		}
		copiesOrphaned := tag.RowsAffected()

		// Transfers: pending invitations in both directions are cancelled, and the original
		// address is forgotten in the history of invitations sent to it.
		if _, err := tx.Exec(ctx, `UPDATE transfers SET status = 'cancelled', responded_at = now() WHERE status = 'pending'
			AND (from_user_id = $1 OR to_user_id = $1 OR to_email = $2 OR vault_id IN (SELECT id FROM vaults WHERE user_id = $1))`, u.ID, email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE transfers SET to_email = $3 WHERE to_email = $2 OR to_user_id = $1`, u.ID, email, placeholder); err != nil {
			return err
		}

		// Payments are kept for accounting; pending ones are expired (their checkouts closed after commit).
		if checkouts, err = expirePendingPayments(ctx, tx, "user_id = $1", u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE extensions SET status = 'cancelled' WHERE status = 'pending' AND vault_id IN (SELECT id FROM vaults WHERE user_id = $1)`, u.ID); err != nil {
			return err
		}

		// Vaults, in every state: deleted, and stripped of everything customer-chosen or able to
		// locate/unlock the data. archive_bytes, copies and prices stay for tape and accounting.
		rows, err = tx.Query(ctx, `UPDATE vaults SET status = 'deleted', deleted_at = COALESCE(deleted_at, now()), name = '', recipient = '',
			wrapped_identity = NULL, archive_code_hash = NULL, archive_code_hint = NULL, archive_code_enc = NULL, updated_at = now()
			WHERE user_id = $1 RETURNING id::text`, u.ID)
		if err != nil {
			return err
		}
		if vaultIDs, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}

		// Sessions and email codes.
		if _, err := tx.Exec(ctx, `DELETE FROM refresh_tokens WHERE user_id = $1`, u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM email_codes WHERE user_id = $1`, u.ID); err != nil {
			return err
		}

		// The account itself: anonymised, unable to sign in (no password hash, unknown email).
		if _, err := tx.Exec(ctx, `UPDATE users SET email = $2, name = '', password_hash = '', email_verified_at = NULL,
			deleted_at = now(), updated_at = now() WHERE id = $1`, u.ID, placeholder); err != nil {
			return err
		}

		// Audit: actor is the user itself; no address and no IP (the account is being forgotten).
		details, _ := json.Marshal(map[string]any{
			"vaults": preview.Vaults, "archived_vaults": preview.ArchivedVaults, "sealed_vaults": preview.SealedVaults,
			"vaults_deleted": len(vaultIDs), "tape_copies_orphaned": copiesOrphaned, "archive_jobs_cancelled": jobsCancelled,
			"restores_cancelled": len(restoreIDs), "restores_in_progress": preview.RestoresInProgress,
			"payments_expired": len(checkouts), "transfers_outgoing": preview.TransfersOutgoing, "transfers_incoming": preview.TransfersIncoming,
		})
		_, err = tx.Exec(ctx, `INSERT INTO audit_log (id, actor_id, actor_email, action, target_type, target_id, details, ip)
			VALUES ($1,$2,$3,'account.self_delete','user',$4,$5,'')`, uuid.New(), u.ID, placeholder, u.ID, details)
		return err
	})
	if err != nil {
		return err
	}

	// The confirmation is the last message to the original address; after this the address is
	// only in this goroutine's memory. sendMail logs by kind and user id only.
	s.sendMail(u.ID, mailer.AccountDeleted(email, locale))
	s.log.Info("account self-deleted", "user_id", u.ID, "vaults", len(vaultIDs), "restores_cancelled", len(restoreIDs))

	// Best-effort cleanup outside the transaction; failures are retried by jobPurgeLeftovers.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	for _, c := range checkouts {
		s.expireCheckout(ctx, c.providerID, c.ref)
	}
	s.purgeDeletedAccount(ctx, vaultIDs, restoreIDs)
	return noContent(w)
}

// purgeDeletedAccount deletes the storage of a deleted account: restore downloads (and their
// open multipart uploads) and every vault's staging objects, manifests and open uploads.
func (s *Server) purgeDeletedAccount(ctx context.Context, vaultIDs, restoreIDs []string) {
	for _, id := range restoreIDs {
		if err := s.purgeRestore(ctx, id); err != nil {
			s.log.Error("purge cancelled restore (will retry in background)", "restore_id", id, "err", err)
		}
	}
	for _, id := range vaultIDs {
		var purged bool
		if err := s.db.QueryRow(ctx, `SELECT purged_at IS NOT NULL FROM vaults WHERE id = $1`, id).Scan(&purged); err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				s.log.Error("purge deleted vault: load", "vault_id", id, "err", err)
			}
			continue
		}
		if purged {
			continue // deleted (and purged) earlier
		}
		if err := s.purgeVaultStaging(ctx, id); err != nil {
			s.log.Error("purge deleted vault (will retry in background)", "vault_id", id, "err", err)
		}
	}
}
