-- Bitcoin quote baselines and transfer snapshots. Additive and safe on existing data: new
-- nullable columns, one plain index, and a backfill that only copies values the sender could
-- already see.

-- +goose Up

-- The txids already on a quote's address when the quote was opened. They are never credited to
-- that quote. NULL = the quote was opened before this column existed (no baseline was taken).
ALTER TABLE bitcoin_quotes ADD COLUMN baseline_txids text[];
-- Quotes are looked up by address (watcher attribution, cross-provider address check).
CREATE INDEX bitcoin_quotes_address_idx ON bitcoin_quotes(address);

-- The vault as it was transferred (name and archive size), shown in transfer history once the
-- transfer is no longer pending, so the former owner never reads what the new owner writes.
ALTER TABLE transfers ADD COLUMN vault_name text, ADD COLUMN archive_bytes bigint;
-- Existing rows: the snapshot is taken only while the sender still owns the vault (pending,
-- declined, cancelled, expired transfers). Accepted transfers keep NULL (shown as an empty name):
-- the vault's current name may already be the new owner's.
UPDATE transfers t SET vault_name = v.name, archive_bytes = v.archive_bytes
FROM vaults v WHERE v.id = t.vault_id AND t.status <> 'accepted' AND v.user_id = t.from_user_id;

-- +goose Down
ALTER TABLE transfers DROP COLUMN vault_name, DROP COLUMN archive_bytes;
DROP INDEX bitcoin_quotes_address_idx;
ALTER TABLE bitcoin_quotes DROP COLUMN baseline_txids;
