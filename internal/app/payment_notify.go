package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/mailer"
)

// Payment notifications. When a payment becomes paid (every path goes through markPaidTx: card
// checkout polling, the mock pay page, Bitcoin confirmations, a provider accepting a payment in
// review), the same transaction adds one outbox row per audience to payment_notifications:
// "admin" (every enabled platform admin plus ADMIN_NOTIFY_EMAILS) and "provider" (the provider's
// owner). After commit a goroutine sends them, and the background job retries whatever is left.
//
// Exactly once per payment and audience: the outbox row is created only by the transition to paid
// (paid is terminal, and markPaidTx is a no-op on an already paid payment), is claimed with a lease
// by an atomic UPDATE (so the post-commit goroutine and the jobs of any instance never send it
// concurrently) and is marked sent afterwards. A crash between the SMTP/SES accept and marking
// the row sent can repeat that one mail after the lease (at-least-once at that single point).
// Mail errors never touch the payment: they are logged (kind, payment id, redacted error; never
// addresses) and retried.

const (
	notifyLease       = 15 * time.Minute // a claimed row is retried after this (also the retry backoff)
	notifyMaxAttempts = 8
	notifyBatch       = 100
)

// SetAdminNotifyFilter restricts which platform admins receive payment notifications (tests: a
// shared e2e database holds the admins of every earlier run). nil = every enabled admin.
func (s *Server) SetAdminNotifyFilter(f func(userID string) bool) { s.adminNotifyFilter = f }

// enqueuePaymentNotifications adds the outbox rows for a payment that just became paid, inside
// the payment's transaction. It runs in a savepoint: a failure is logged and never undoes or
// blocks the payment itself.
func (s *Server) enqueuePaymentNotifications(ctx context.Context, tx pgx.Tx, paymentID string, applied bool) bool {
	if !s.cfg.NotifyPayments {
		return false
	}
	sp, err := tx.Begin(ctx)
	if err == nil {
		if _, err = sp.Exec(ctx, `INSERT INTO payment_notifications (payment_id, audience, effect_applied)
			VALUES ($1, 'admin', $2), ($1, 'provider', $2) ON CONFLICT DO NOTHING`, paymentID, applied); err != nil {
			_ = sp.Rollback(ctx)
		} else {
			err = sp.Commit(ctx)
		}
	}
	if err != nil {
		s.log.Error("payment notifications: enqueue failed (payment unaffected)", "payment_id", paymentID, "err", err)
		return false
	}
	return true
}

// kickPaymentNotifications sends a payment's notifications right after commit, in the background.
func (s *Server) kickPaymentNotifications(paymentID string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := s.deliverPaymentNotifications(ctx, paymentID); err != nil {
			s.log.Warn("payment notifications: delivery deferred to the jobs", "payment_id", paymentID, "err", err)
		}
	}()
}

// jobPaymentNotifications sends (or retries) every pending notification.
func (s *Server) jobPaymentNotifications(ctx context.Context) error {
	if !s.cfg.NotifyPayments {
		return nil
	}
	return s.deliverPaymentNotifications(ctx, "")
}

// deliverPaymentNotifications sends the due outbox rows of one payment ("" = all payments).
func (s *Server) deliverPaymentNotifications(ctx context.Context, paymentID string) error {
	var pid any
	if paymentID != "" {
		pid = paymentID
	}
	rows, err := s.db.Query(ctx, `SELECT payment_id::text, audience FROM payment_notifications
		WHERE sent_at IS NULL AND gave_up_at IS NULL AND (claimed_until IS NULL OR claimed_until < now())
		AND ($1::uuid IS NULL OR payment_id = $1::uuid) ORDER BY created_at LIMIT $2`, pid, notifyBatch)
	if err != nil {
		return err
	}
	type key struct{ payment, audience string }
	var due []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.payment, &k.audience); err != nil {
			rows.Close()
			return err
		}
		due = append(due, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, k := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.deliverPaymentNotification(ctx, k.payment, k.audience); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type notifyRecipient struct {
	userID, email, locale string
}

// deliverPaymentNotification claims one outbox row, sends its mails and records the outcome.
func (s *Server) deliverPaymentNotification(ctx context.Context, paymentID, audience string) error {
	var attempts int
	var applied bool
	err := s.db.QueryRow(ctx, `UPDATE payment_notifications SET attempts = attempts + 1, claimed_until = now() + make_interval(secs => $3)
		WHERE payment_id = $1 AND audience = $2 AND sent_at IS NULL AND gave_up_at IS NULL AND (claimed_until IS NULL OR claimed_until < now())
		RETURNING attempts, effect_applied`, paymentID, audience, notifyLease.Seconds()).Scan(&attempts, &applied)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // sent, or being sent by someone else
	}
	if err != nil {
		return err
	}
	msgs, err := s.paymentNotificationMessages(ctx, paymentID, audience, applied)
	if err != nil {
		return err // the lease expires and the job retries
	}
	sent, failed := 0, 0
	for _, m := range msgs {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.mail.Send(sctx, m.msg)
		cancel()
		if err != nil {
			failed++
			s.log.Error("send mail failed", "kind", m.msg.Kind, "payment_id", paymentID, "user_id", m.userID, "err", err)
			continue
		}
		sent++
	}
	switch {
	case sent > 0 || len(msgs) == 0:
		// Sent (a partial admin failure is logged above and not retried: a retry would repeat the
		// mail to the admins who already got it).
		if len(msgs) == 0 {
			s.log.Info("payment notification: no recipient", "payment_id", paymentID, "audience", audience)
		}
		_, err = s.db.Exec(ctx, `UPDATE payment_notifications SET sent_at = now(), claimed_until = NULL WHERE payment_id = $1 AND audience = $2`,
			paymentID, audience)
	case attempts >= notifyMaxAttempts:
		s.log.Error("payment notification: giving up", "payment_id", paymentID, "audience", audience, "attempts", attempts, "failed", failed)
		_, err = s.db.Exec(ctx, `UPDATE payment_notifications SET gave_up_at = now(), claimed_until = NULL WHERE payment_id = $1 AND audience = $2`,
			paymentID, audience)
	default:
		// Every recipient failed: keep the lease, the job retries after it.
	}
	return err
}

type notifyMessage struct {
	userID string
	msg    mailer.Message
}

// paymentNotificationMessages builds the mails of one audience from the payment as it is now.
func (s *Server) paymentNotificationMessages(ctx context.Context, paymentID, audience string, applied bool) ([]notifyMessage, error) {
	var info mailer.PaymentInfo
	var method, vaultID, restoreID, speed, reviewReason *string
	var reviewed, firstPaid, ownerDeleted bool
	var customerEmail, ownerID, ownerEmail, ownerLocale, contactEmail string
	err := s.db.QueryRow(ctx, `SELECT p.id::text, p.purpose, p.method, p.amount_cents, p.currency, p.vault_id::text, p.restore_id::text,
		p.reviewed_at IS NOT NULL, p.review_reason, pr.id::text, pr.public_name, pr.contact_email,
		ow.id::text, ow.email, ow.locale, ow.deleted_at IS NOT NULL, cu.email,
		NOT EXISTS (SELECT 1 FROM payments o WHERE o.user_id = p.user_id AND o.status = 'paid' AND o.id <> p.id
			AND (o.paid_at < p.paid_at OR (o.paid_at = p.paid_at AND o.id < p.id))),
		r.speed, r.due_at
		FROM payments p JOIN providers pr ON pr.id = p.provider_id JOIN users ow ON ow.id = pr.owner_user_id
		JOIN users cu ON cu.id = p.user_id LEFT JOIN restores r ON r.id = p.restore_id
		WHERE p.id = $1 AND p.status = 'paid'`, paymentID).
		Scan(&info.PaymentID, &info.Purpose, &method, &info.AmountCents, &info.Currency, &vaultID, &restoreID,
			&reviewed, &reviewReason, &info.ProviderID, &info.ProviderName, &contactEmail,
			&ownerID, &ownerEmail, &ownerLocale, &ownerDeleted, &customerEmail, &firstPaid, &speed, &info.RestoreDueAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // not paid (cannot happen: paid is terminal)
	}
	if err != nil {
		return nil, err
	}
	info.Method, info.VaultID, info.RestoreID, info.RestoreSpeed, info.ReviewReason = deref(method), deref(vaultID), deref(restoreID), deref(speed), deref(reviewReason)
	info.AcceptedAfterReview = reviewed
	info.EffectApplied = applied
	if !applied {
		info.RestoreDueAt = nil
	}
	var out []notifyMessage
	switch audience {
	case "provider":
		// Customer identity is never part of PaymentInfo: the provider mail shows what the
		// provider API shows.
		switch {
		case !ownerDeleted:
			out = append(out, notifyMessage{ownerID, mailer.PaymentProvider(ownerEmail, ownerLocale, info)})
		case contactEmail != "":
			out = append(out, notifyMessage{"", mailer.PaymentProvider(contactEmail, "ro", info)})
		}
	case "admin":
		rows, err := s.db.Query(ctx, `SELECT id::text, email, locale FROM users WHERE role = 'admin' AND disabled_at IS NULL AND deleted_at IS NULL
			ORDER BY created_at, id`)
		if err != nil {
			return nil, err
		}
		var rcpts []notifyRecipient
		seen := map[string]bool{}
		for rows.Next() {
			var r notifyRecipient
			if err := rows.Scan(&r.userID, &r.email, &r.locale); err != nil {
				rows.Close()
				return nil, err
			}
			if s.adminNotifyFilter != nil && !s.adminNotifyFilter(r.userID) {
				continue
			}
			seen[strings.ToLower(r.email)] = true
			rcpts = append(rcpts, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, e := range s.cfg.AdminNotifyEmails {
			if !seen[strings.ToLower(e)] {
				seen[strings.ToLower(e)] = true
				rcpts = append(rcpts, notifyRecipient{email: e, locale: "ro"})
			}
		}
		for _, r := range rcpts {
			out = append(out, notifyMessage{r.userID, mailer.PaymentAdmin(r.email, r.locale, info, customerEmail, firstPaid)})
		}
	}
	return out, nil
}
