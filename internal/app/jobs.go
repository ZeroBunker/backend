package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/state"
	"github.com/ZeroBunker/backend/internal/storage"
)

const (
	jobsLockKey    = 0x4b5641554c54 // "KVAULT"
	staleUploadAge = 48 * time.Hour
	// authRetention: expired/used email codes and expired/revoked refresh tokens are deleted
	// this long after they stopped being usable.
	authRetention    = 24 * time.Hour
	expiryWarnFirst  = 48 * time.Hour
	expiryWarnSecond = 24 * time.Hour
	// VaultPendingTTL: a vault not fully paid after this long is abandoned (deleted).
	VaultPendingTTL = 24 * time.Hour
	// jobTimeout bounds one job of a run; jobStorageCallTimeout bounds each provider storage
	// call a job makes. Provider endpoints are not ours: one that stalls must not hold the run
	// (and the cluster-wide jobs lock) or starve the other providers' work.
	jobTimeout            = 10 * time.Minute
	jobStorageCallTimeout = 2 * time.Minute
)

// RunJobs runs the background loop until ctx is cancelled. Only one zerobunkerd instance runs a
// tick at a time (Postgres advisory lock).
func (s *Server) RunJobs(ctx context.Context) {
	t := time.NewTicker(s.cfg.JobsInterval)
	defer t.Stop()
	for {
		_ = s.RunJobsOnce(ctx) // errors are logged per job
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunJobsOnce runs every job once and returns the joined job errors (also logged).
func (s *Server) RunJobsOnce(ctx context.Context) error {
	conn, err := s.db.Acquire(ctx)
	if err != nil {
		s.log.Error("jobs: acquire conn", "err", err)
		return err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, int64(jobsLockKey)).Scan(&got); err != nil || !got {
		return err // another instance is running the jobs
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, int64(jobsLockKey)) //nolint:errcheck

	g := &jobStorageGuard{timeout: s.jobCallTimeout, stalled: map[string]bool{}}
	var errs []error
	for _, j := range []struct {
		name string
		fn   func(context.Context) error
	}{
		{"poll_card_payments", s.jobPollCardPayments},
		{"watch_bitcoin", s.jobWatchBitcoin},
		{"expire_payments", s.jobExpirePayments},
		{"payment_notifications", s.jobPaymentNotifications},
		{"abandoned_vaults", s.jobAbandonedVaults},
		{"provider_verification", s.jobProviderVerification},
		{"staging_warnings", s.jobStagingWarnings},
		{"expire_vaults", s.jobExpireVaults},
		{"purge_expired_vaults", s.jobPurgeExpiredVaults},
		{"purge_leftovers", s.jobPurgeLeftovers},
		{"abort_stale_uploads", s.jobAbortStaleUploads},
		{"expire_restores", s.jobExpireRestoreDownloads},
		{"expire_transfers", s.jobExpireTransfers},
		{"purge_auth_tokens", s.jobPurgeAuthTokens},
	} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		jctx, cancel := context.WithTimeout(context.WithValue(ctx, jobStorageGuardKey{}, g), jobTimeout)
		err := j.fn(jctx)
		cancel()
		if err != nil {
			s.log.Error("job failed", "job", j.name, "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", j.name, err))
		}
	}
	return errors.Join(errs...)
}

// jobStorageGuard is shared by the jobs of one run. Every provider storage call they make gets
// its own deadline, and a provider whose call ran into that deadline is skipped for the rest of
// the run (its work is retried on the next run), so a stalled endpoint costs one timeout per run.
type jobStorageGuard struct {
	timeout time.Duration
	mu      sync.Mutex
	stalled map[string]bool
}

type jobStorageGuardKey struct{}

var errProviderSkipped = errors.New("provider storage skipped for this jobs run after a timeout")

func (g *jobStorageGuard) skip(pid string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stalled[pid]
}

func (g *jobStorageGuard) stall(pid string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stalled[pid] = true
}

// boundedStore is a provider's storage as seen by the jobs: each network call is bounded by the
// guard. Presigning is local (no network) and passes through.
type boundedStore struct {
	storage.Storage
	pid string
	g   *jobStorageGuard
}

func (b boundedStore) call(ctx context.Context, fn func(context.Context) error) error {
	if b.g.skip(b.pid) {
		return fmt.Errorf("provider %s: %w", b.pid, errProviderSkipped)
	}
	cctx, cancel := context.WithTimeout(ctx, b.g.timeout)
	defer cancel()
	err := fn(cctx)
	if err != nil && ctx.Err() == nil && errors.Is(cctx.Err(), context.DeadlineExceeded) {
		b.g.stall(b.pid)
		return fmt.Errorf("provider %s storage call timed out after %s: %w", b.pid, b.g.timeout, err)
	}
	return err
}

func (b boundedStore) CreateMultipart(ctx context.Context, key string) (id string, err error) {
	err = b.call(ctx, func(c context.Context) (e error) { id, e = b.Storage.CreateMultipart(c, key); return })
	return
}

func (b boundedStore) CompleteMultipart(ctx context.Context, key, uploadID string, parts []storage.Part) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.CompleteMultipart(c, key, uploadID, parts) })
}

func (b boundedStore) AbortMultipart(ctx context.Context, key, uploadID string) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.AbortMultipart(c, key, uploadID) })
}

func (b boundedStore) Head(ctx context.Context, key string) (size int64, err error) {
	err = b.call(ctx, func(c context.Context) (e error) { size, e = b.Storage.Head(c, key); return })
	return
}

// Get keeps its deadline until the body is closed.
func (b boundedStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if b.g.skip(b.pid) {
		return nil, fmt.Errorf("provider %s: %w", b.pid, errProviderSkipped)
	}
	cctx, cancel := context.WithTimeout(ctx, b.g.timeout)
	rc, err := b.Storage.Get(cctx, key)
	if err != nil {
		cancel()
		return nil, err
	}
	return cancelOnClose{rc, cancel}, nil
}

func (b boundedStore) Delete(ctx context.Context, key string) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.Delete(c, key) })
}

func (b boundedStore) DeletePrefix(ctx context.Context, prefix string) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.DeletePrefix(c, prefix) })
}

func (b boundedStore) Ping(ctx context.Context) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.Ping(c) })
}

func (b boundedStore) Put(ctx context.Context, key string, body []byte) error {
	return b.call(ctx, func(c context.Context) error { return b.Storage.Put(c, key, body) })
}

func (b boundedStore) UploadPart(ctx context.Context, key, uploadID string, partNumber int32, body []byte) (etag string, err error) {
	err = b.call(ctx, func(c context.Context) (e error) {
		etag, e = b.Storage.UploadPart(c, key, uploadID, partNumber, body)
		return
	})
	return
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// Card payments are confirmed by retrieving the checkout session with the provider's key (no
// webhooks from providers): pending ones, and recently expired ones (a completion that raced the
// local expiry is still honoured).
func (s *Server) jobPollCardPayments(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `UPDATE payments SET last_polled_at = now() WHERE id IN (
		SELECT id FROM payments WHERE card_ref IS NOT NULL AND card_gateway = $1
		  AND (status = 'pending' OR (status = 'expired' AND updated_at > now() - interval '2 hours'))
		  AND (last_polled_at IS NULL OR last_polled_at < now() - interval '1 minute') LIMIT 200) RETURNING id::text`, s.card.Name())
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		s.pollCard(ctx, id)
	}
	return nil
}

// Watch every Bitcoin quote address (open and seen quotes, expired ones within BTC_LATE_WATCH).
func (s *Server) jobWatchBitcoin(ctx context.Context) error {
	return s.watchQuotes(ctx, `TRUE`)
}

// Expire unpaid payments past expires_at (card: after one last look at the checkout; Bitcoin: after
// one last look at the chain) and revert what they held.
func (s *Server) jobExpirePayments(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT id::text, method, card_ref, provider_id::text FROM payments WHERE status = 'pending' AND expires_at < $1 LIMIT 500`, s.now())
	if err != nil {
		return err
	}
	type pr struct {
		id, provider string
		method, ref  *string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pr, error) {
		var x pr
		err := r.Scan(&x.id, &x.method, &x.ref, &x.provider)
		return x, err
	})
	if err != nil {
		return err
	}
	for _, p := range list {
		if p.method != nil && *p.method == "card" {
			s.pollCard(ctx, p.id)
		} else if p.method != nil && *p.method == "bitcoin" {
			if err := s.watchPayment(ctx, p.id); err != nil {
				s.log.Warn("bitcoin watch before expiry failed; not expiring yet", "payment_id", p.id, "err", err)
				continue
			}
		}
		var expired bool
		if err := s.inTx(ctx, func(tx pgx.Tx) (err error) {
			expired, err = s.markUnpaidTx(ctx, tx, p.id, state.PaymentExpired)
			return err
		}); err != nil {
			return err
		}
		if expired && p.ref != nil {
			s.expireCheckout(ctx, p.provider, *p.ref)
		}
	}
	return nil
}

// A vault still waiting for payment after VaultPendingTTL, with no payment being confirmed, is
// abandoned: deleted, its pending payments expired. Paid copies are the provider's matter (logged).
func (s *Server) jobAbandonedVaults(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT v.id::text FROM vaults v WHERE v.status = 'pending_payment' AND v.created_at < $1
		AND NOT EXISTS (SELECT 1 FROM payments p WHERE p.vault_id = v.id AND p.status IN ('confirming','needs_review')) LIMIT 100`,
		s.now().Add(-VaultPendingTTL))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		var checkouts []openCheckout
		err := s.inTx(ctx, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE vaults SET status = 'deleted', deleted_at = now(), updated_at = now() WHERE id = $1 AND status = 'pending_payment'`, id)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			var paid int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM payments WHERE vault_id = $1 AND status = 'paid'`, id).Scan(&paid); err != nil {
				return err
			}
			if paid > 0 {
				s.log.Info("abandoned vault had paid copies; refunds are the providers' matter", "vault_id", id, "paid_copies", paid)
			}
			checkouts, err = expirePendingPayments(ctx, tx, "vault_id = $1", id)
			return err
		})
		if err != nil {
			return err
		}
		for _, c := range checkouts {
			s.expireCheckout(ctx, c.providerID, c.ref)
		}
		if err := s.purgeVaultStaging(ctx, id); err != nil {
			s.log.Warn("purge abandoned vault (will retry)", "vault_id", id, "err", err)
		}
	}
	return nil
}

// Monthly verification: reminders 7 days and 1 day before it is due; an overdue approved provider
// is delisted (and emailed) until it verifies.
func (s *Server) jobProviderVerification(ctx context.Context) error {
	ps, err := s.listedProviders(ctx, s.db, `p.status IN ('approved','delisted') AND p.first_approved_at IS NOT NULL`)
	if err != nil {
		return err
	}
	now := s.now()
	for _, p := range ps {
		due := p.Verification.NextDueAt
		if due == nil {
			continue
		}
		u, uerr := getUser(ctx, s.db, "u.id = $1", p.OwnerUserID)
		mail := func(m func(to, locale string) mailMsg) {
			if uerr == nil && !u.deleted() {
				s.sendMail(u.ID, m(u.Email, u.Locale))
			}
		}
		switch {
		case p.Status == state.ProviderApproved && now.After(*due):
			tag, err := s.db.Exec(ctx, `UPDATE providers SET status = 'delisted', delisted_at = now(), updated_at = now() WHERE id = $1 AND status = 'approved'`, p.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				s.log.Info("provider delisted: monthly verification overdue", "provider_id", p.ID)
				mail(func(to, l string) mailMsg { return mailer.ProviderDelisted(to, l, p.PublicName) })
			}
		case p.Status == state.ProviderApproved && p.reminded1d == nil && !now.Before(due.Add(-24*time.Hour)):
			if tag, err := s.db.Exec(ctx, `UPDATE providers SET reminded_1d_at = now(), reminded_7d_at = COALESCE(reminded_7d_at, now()) WHERE id = $1 AND reminded_1d_at IS NULL`, p.ID); err != nil {
				return err
			} else if tag.RowsAffected() > 0 {
				mail(func(to, l string) mailMsg { return mailer.VerificationReminder(to, l, p.PublicName, *due, 1) })
			}
		case p.Status == state.ProviderApproved && p.reminded7d == nil && !now.Before(due.Add(-7*24*time.Hour)):
			if tag, err := s.db.Exec(ctx, `UPDATE providers SET reminded_7d_at = now() WHERE id = $1 AND reminded_7d_at IS NULL`, p.ID); err != nil {
				return err
			} else if tag.RowsAffected() > 0 {
				mail(func(to, l string) mailMsg { return mailer.VerificationReminder(to, l, p.PublicName, *due, 7) })
			}
		}
	}
	return nil
}

type mailMsg = mailer.Message

// Warn by email 48 h and 24 h before staging expiry.
func (s *Server) jobStagingWarnings(ctx context.Context) error {
	for _, w := range []struct {
		within time.Duration
		set    string // SET clause; the 24 h warning also marks the 48 h one as done
		col    string
		hours  int
	}{
		{expiryWarnSecond, "warned_24h_at = now(), warned_48h_at = COALESCE(v.warned_48h_at, now())", "warned_24h_at", 24},
		{expiryWarnFirst, "warned_48h_at = now()", "warned_48h_at", 48},
	} {
		rows, err := s.db.Query(ctx, `UPDATE vaults v SET `+w.set+`
			FROM users u WHERE u.id = v.user_id AND v.status = 'open' AND v.`+w.col+` IS NULL
			  AND v.staging_expires_at > now() AND v.staging_expires_at <= now() + make_interval(secs => $1)
			RETURNING u.id, u.email, u.locale, v.name, v.staging_expires_at`, w.within.Seconds())
		if err != nil {
			return err
		}
		type m struct {
			userID, email, locale, name string
			exp                         time.Time
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m, error) {
			var x m
			err := r.Scan(&x.userID, &x.email, &x.locale, &x.name, &x.exp)
			return x, err
		})
		if err != nil {
			return err
		}
		for _, x := range list {
			s.sendMail(x.userID, mailer.StagingExpiryWarning(x.email, x.locale, x.name, x.exp, w.hours))
		}
	}
	return nil
}

// Mark open vaults whose staging lapsed as expired.
func (s *Server) jobExpireVaults(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `UPDATE vaults v SET status = 'expired', expired_at = now(), updated_at = now()
		FROM users u WHERE u.id = v.user_id AND v.status = 'open' AND v.staging_expires_at <= now()
		RETURNING u.id, u.email, u.locale, v.name`)
	if err != nil {
		return err
	}
	type m struct{ userID, email, locale, name string }
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m, error) {
		var x m
		err := r.Scan(&x.userID, &x.email, &x.locale, &x.name)
		return x, err
	})
	if err != nil {
		return err
	}
	for _, x := range list {
		s.sendMail(x.userID, mailer.VaultExpired(x.email, x.locale, x.name))
	}
	return nil
}

// Purge staging of vaults expired more than 48 h ago (every copy's bucket).
func (s *Server) jobPurgeExpiredVaults(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM vaults WHERE status = 'expired' AND purged_at IS NULL AND expired_at <= $1 LIMIT 100`,
		s.now().Add(-state.GracePeriod))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.purgeVaultStaging(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("vault %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// Retry purges that failed inline: deleted vaults (also those of deleted accounts), archived and
// lost copies' data objects, failed/expired/cancelled restores.
func (s *Server) jobPurgeLeftovers(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM vaults WHERE status = 'deleted' AND purged_at IS NULL LIMIT 100`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.purgeVaultStaging(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	rows, err = s.db.Query(ctx, `SELECT DISTINCT c.id::text FROM vault_copies c JOIN object_copies oc ON oc.copy_id = c.id JOIN objects o ON o.id = oc.object_id
		WHERE c.status IN ('archived','lost') AND o.kind = 'data' AND oc.purged_at IS NULL LIMIT 100`)
	if err != nil {
		return err
	}
	if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.purgeCopyStaging(ctx, id, false); err != nil {
			errs = append(errs, err)
		}
	}
	rows, err = s.db.Query(ctx, `SELECT id::text FROM restores WHERE purged_at IS NULL
		AND ((status IN ('failed','expired') AND paid_at IS NOT NULL) OR status = 'cancelled') LIMIT 100`)
	if err != nil {
		return err
	}
	if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.purgeRestore(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Abort multipart uploads that have been open for more than 48 h (in every copy's bucket).
func (s *Server) jobAbortStaleUploads(ctx context.Context) error {
	cutoff := s.now().Add(-staleUploadAge)
	ocs, err := listObjCopies(ctx, s.db, `o.status = 'uploading' AND o.created_at < $1 LIMIT 500`, cutoff)
	if err != nil {
		return err
	}
	// One provider failing does not stop the others: an object whose upload could not be aborted
	// in some copy's bucket is kept and retried on the next run.
	var errs []error
	objs, failed := map[string]bool{}, map[string]bool{}
	for _, oc := range ocs {
		if oc.uploadID != nil && oc.status == "uploading" {
			st, err := s.ProviderStorage(ctx, oc.providerID)
			if err == nil {
				err = st.AbortMultipart(ctx, oc.key, *oc.uploadID)
			}
			if err != nil {
				errs = append(errs, err)
				failed[oc.objectID] = true
				continue
			}
		} else if oc.status == "complete" {
			if st, err := s.ProviderStorage(ctx, oc.providerID); err == nil {
				_ = st.Delete(ctx, oc.key)
			}
		}
		objs[oc.objectID] = true
	}
	for id := range objs {
		if failed[id] {
			continue
		}
		if _, err := s.db.Exec(ctx, `DELETE FROM objects WHERE id = $1 AND status = 'uploading'`, id); err != nil {
			return err
		}
	}
	rows, err := s.db.Query(ctx, `SELECT ro.restore_id::text, ro.object_id::text, ro.s3_key, ro.upload_id, r.provider_id::text
		FROM restore_objects ro JOIN restores r ON r.id = ro.restore_id WHERE ro.status = 'uploading' AND ro.created_at < $1 LIMIT 500`, cutoff)
	if err != nil {
		return err
	}
	type ro struct {
		rid, oid, key, pid string
		upload             *string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ro, error) {
		var x ro
		err := r.Scan(&x.rid, &x.oid, &x.key, &x.upload, &x.pid)
		return x, err
	})
	if err != nil {
		return err
	}
	for _, x := range list {
		if x.upload != nil {
			st, err := s.ProviderStorage(ctx, x.pid)
			if err == nil {
				err = st.AbortMultipart(ctx, x.key, *x.upload)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if _, err := s.db.Exec(ctx, `DELETE FROM restore_objects WHERE restore_id = $1 AND object_id = $2 AND status = 'uploading'`, x.rid, x.oid); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

// Expire restore downloads past download_expires_at and delete the restored copies.
func (s *Server) jobExpireRestoreDownloads(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `UPDATE restores SET status = 'expired', updated_at = now()
		WHERE status = 'ready' AND download_expires_at <= now() RETURNING id::text`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.purgeRestore(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) jobExpireTransfers(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `UPDATE transfers SET status = 'expired' WHERE status = 'pending' AND expires_at <= now()`)
	return err
}

// Delete email codes and refresh tokens that can no longer be used, authRetention after that.
// A revoked refresh token is kept while its session family is still alive (some token of the
// family is neither revoked nor expired), so replaying it still revokes the family; once the
// family is dead, or the token itself expired, it goes.
func (s *Server) jobPurgeAuthTokens(ctx context.Context) error {
	cutoff := s.now().Add(-authRetention)
	if _, err := s.db.Exec(ctx, `DELETE FROM email_codes WHERE expires_at < $1 OR used_at < $1`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM refresh_tokens WHERE expires_at < $1`, cutoff); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `DELETE FROM refresh_tokens t WHERE t.revoked_at < $1 AND NOT EXISTS (
		SELECT 1 FROM refresh_tokens a WHERE a.family_id = t.family_id AND a.revoked_at IS NULL AND a.expires_at > $2)`, cutoff, s.now())
	return err
}
