-- Payment notifications outbox. When a payment becomes paid, the same transaction inserts one row
-- per audience (platform admins, the provider); the mail is sent after commit and by the
-- background job, which retry until it goes out. Rows are claimed with a lease (claimed_until)
-- so concurrent senders (the post-commit goroutine, the jobs loop of any instance) never send the
-- same row twice at the same time, and sent_at makes the send happen once per row. Additive and
-- safe on existing data: payments paid before this migration get no row, so nothing old is sent.

-- +goose Up
CREATE TABLE payment_notifications (
    payment_id      uuid NOT NULL REFERENCES payments(id),
    audience        text NOT NULL CHECK (audience IN ('admin','provider')),
    -- Whether the payment's effect applied when it was confirmed (false: the provider should refund).
    effect_applied  boolean NOT NULL DEFAULT true,
    attempts        int NOT NULL DEFAULT 0,
    claimed_until   timestamptz,
    sent_at         timestamptz,
    gave_up_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (payment_id, audience)
);
CREATE INDEX payment_notifications_due_idx ON payment_notifications(created_at)
    WHERE sent_at IS NULL AND gave_up_at IS NULL;

-- +goose Down
DROP TABLE payment_notifications;
