package app

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/pricing"
)

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ---- users -------------------------------------------------------------------------------

// UserProvider tells the app that the account owns a provider (provider mode in the desktop app).
type UserProvider struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type User struct {
	ID            string        `json:"id"`
	Email         string        `json:"email"`
	Name          string        `json:"name"`
	Locale        string        `json:"locale"`
	Role          string        `json:"role"`
	EmailVerified bool          `json:"email_verified"`
	Provider      *UserProvider `json:"provider"`
	CreatedAt     time.Time     `json:"created_at"`

	disabled     bool
	passwordHash string
	deletedAt    *time.Time // self-deleted: the row is anonymised and can never sign in again
}

func (u *User) deleted() bool { return u.deletedAt != nil }

const userCols = `u.id::text, u.email, u.name, u.locale, u.role, u.email_verified_at IS NOT NULL, u.created_at, u.disabled_at IS NOT NULL,
  u.password_hash, u.deleted_at, up.id::text, up.status`

const userFrom = ` FROM users u LEFT JOIN providers up ON up.owner_user_id = u.id AND up.deleted_at IS NULL `

func scanUser(row pgx.Row) (*User, error) {
	var u User
	var pid, pst *string
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Locale, &u.Role, &u.EmailVerified, &u.CreatedAt, &u.disabled, &u.passwordHash, &u.deletedAt, &pid, &pst)
	if err != nil {
		return nil, err
	}
	if pid != nil {
		u.Provider = &UserProvider{ID: *pid, Status: *pst}
	}
	return &u, nil
}

func getUser(ctx context.Context, q querier, where string, arg any) (*User, error) {
	return scanUser(q.QueryRow(ctx, `SELECT `+userCols+userFrom+`WHERE `+where, arg))
}

// ---- vaults ------------------------------------------------------------------------------

type Vault struct {
	ID                      string      `json:"id"`
	Name                    string      `json:"name"`
	Status                  string      `json:"status"`
	KeyMode                 string      `json:"key_mode"`
	Recipient               string      `json:"recipient"`
	WrappedIdentity         *string     `json:"wrapped_identity"`
	QuotaBytes              int64       `json:"quota_bytes"`
	UsedBytes               int64       `json:"used_bytes"`
	ObjectCount             int64       `json:"object_count"`
	PeriodDays              int         `json:"period_days"`
	StagingExpiresAt        *time.Time  `json:"staging_expires_at"`
	ExpiredAt               *time.Time  `json:"expired_at"`
	PurgeAt                 *time.Time  `json:"purge_at"`
	TotalPriceCents         int64       `json:"total_price_cents"` // sum of the copies' prices
	ArchiveBytes            *int64      `json:"archive_bytes"`
	SealedAt                *time.Time  `json:"sealed_at"`
	ArchivedAt              *time.Time  `json:"archived_at"`
	ArchiveCodeHint         *string     `json:"archive_code_hint"`
	ArchiveCodeAcknowledged bool        `json:"archive_code_acknowledged"`
	ActiveRestoreID         *string     `json:"active_restore_id"`
	PendingExtension        *Extension  `json:"pending_extension"`
	Copies                  []VaultCopy `json:"copies"`
	CreatedAt               time.Time   `json:"created_at"`

	userID   string
	purgedAt *time.Time
	codeHash []byte
	codeEnc  []byte
}

type Extension struct {
	ID        string     `json:"id"`
	Days      int        `json:"days"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	AppliedAt *time.Time `json:"applied_at"`
}

// ProviderBrief identifies a provider wherever a customer sees one.
type ProviderBrief struct {
	ID         string `json:"id"`
	PublicName string `json:"public_name"`
	Country    string `json:"country"`
}

type CopyTape struct {
	Label      string    `json:"label"`
	VerifiedAt time.Time `json:"verified_at"`
}

type VaultCopy struct {
	ID              string             `json:"id"`
	Provider        ProviderBrief      `json:"provider"`
	Status          string             `json:"status"`
	Price           pricing.VaultPrice `json:"price"`
	Rates           pricing.Rates      `json:"rates"`
	PaymentID       *string            `json:"payment_id"`
	PaymentStatus   *string            `json:"payment_status"`
	PaymentMethods  []string           `json:"payment_methods"` // methods the provider accepts now
	UploadedBytes   int64              `json:"uploaded_bytes"`
	UploadedObjects int64              `json:"uploaded_objects"`
	OpenedAt        *time.Time         `json:"opened_at"`
	ArchivedAt      *time.Time         `json:"archived_at"`
	LostAt          *time.Time         `json:"lost_at"`
	Tapes           []CopyTape         `json:"tapes"`

	vaultID        string
	providerID     string
	purgedAt       *time.Time
	provStatus     string
	provVerifiedAt *time.Time
}

// AdminVault adds owner info and internal timestamps.
type AdminVault struct {
	Vault
	OwnerID        string     `json:"owner_id"`
	OwnerEmail     string     `json:"owner_email"`
	PurgedAt       *time.Time `json:"purged_at"`
	DeletedAt      *time.Time `json:"deleted_at"`
	OwnerDeletedAt *time.Time `json:"owner_deleted_at"` // the owner deleted their account
}

const vaultSelect = `SELECT v.id::text, v.name, v.status, v.key_mode, v.recipient, v.wrapped_identity, v.quota_bytes,
  COALESCE((SELECT sum(o.size) FROM objects o WHERE o.vault_id = v.id AND o.status = 'complete'), 0)::bigint,
  (SELECT count(*) FROM objects o WHERE o.vault_id = v.id AND o.status = 'complete'),
  v.period_days, v.staging_expires_at, v.expired_at,
  COALESCE((SELECT sum(c.total_cents) FROM vault_copies c WHERE c.vault_id = v.id AND c.status <> 'cancelled'), 0)::bigint,
  v.archive_bytes, v.sealed_at, v.archived_at,
  v.archive_code_hint, v.archive_code_acknowledged_at IS NOT NULL,
  (SELECT r.id::text FROM restores r WHERE r.vault_id = v.id AND r.status IN ('pending_payment','queued','in_progress','ready') LIMIT 1),
  v.created_at, v.user_id::text, v.purged_at, v.archive_code_hash, v.archive_code_enc, u.email, v.deleted_at, u.deleted_at
FROM vaults v JOIN users u ON u.id = v.user_id `

func scanVault(row pgx.Row) (*AdminVault, error) {
	var a AdminVault
	v := &a.Vault
	err := row.Scan(&v.ID, &v.Name, &v.Status, &v.KeyMode, &v.Recipient, &v.WrappedIdentity, &v.QuotaBytes,
		&v.UsedBytes, &v.ObjectCount, &v.PeriodDays, &v.StagingExpiresAt, &v.ExpiredAt, &v.TotalPriceCents, &v.ArchiveBytes,
		&v.SealedAt, &v.ArchivedAt, &v.ArchiveCodeHint, &v.ArchiveCodeAcknowledged, &v.ActiveRestoreID,
		&v.CreatedAt, &v.userID, &v.purgedAt, &v.codeHash, &v.codeEnc, &a.OwnerEmail, &a.DeletedAt, &a.OwnerDeletedAt)
	if err != nil {
		return nil, err
	}
	if v.Status == "expired" && v.ExpiredAt != nil && v.purgedAt == nil {
		t := v.ExpiredAt.Add(48 * time.Hour)
		v.PurgeAt = &t
	}
	a.OwnerID = v.userID
	a.PurgedAt = v.purgedAt
	v.Copies = []VaultCopy{}
	return &a, nil
}

func scanVaults(rows pgx.Rows) ([]*AdminVault, error) {
	defer rows.Close()
	var out []*AdminVault
	for rows.Next() {
		v, err := scanVault(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

const copySelect = `SELECT c.id::text, c.vault_id::text, c.provider_id::text, p.public_name, p.country, p.status, c.status,
  c.staging_cents, c.archive_cents, c.total_cents, c.rates, c.payment_id::text, pay.status,
  COALESCE((SELECT sum(oc.size) FROM object_copies oc JOIN objects o ON o.id = oc.object_id WHERE oc.copy_id = c.id AND oc.status = 'complete'), 0)::bigint,
  (SELECT count(*) FROM object_copies oc WHERE oc.copy_id = c.id AND oc.status = 'complete'),
  c.opened_at, c.archived_at, c.lost_at, c.purged_at,
  p.stripe_check_ok IS TRUE AND p.stripe_key_enc IS NOT NULL, p.btc_value_enc IS NOT NULL, p.last_verified_at
FROM vault_copies c JOIN providers p ON p.id = c.provider_id LEFT JOIN payments pay ON pay.id = c.payment_id `

func (s *Server) scanCopy(row pgx.Row) (*VaultCopy, error) {
	var c VaultCopy
	var rates []byte
	var card, btc bool
	err := row.Scan(&c.ID, &c.vaultID, &c.providerID, &c.Provider.PublicName, &c.Provider.Country, &c.provStatus, &c.Status,
		&c.Price.StagingCents, &c.Price.ArchiveCents, &c.Price.TotalCents, &rates, &c.PaymentID, &c.PaymentStatus,
		&c.UploadedBytes, &c.UploadedObjects, &c.OpenedAt, &c.ArchivedAt, &c.LostAt, &c.purgedAt, &card, &btc, &c.provVerifiedAt)
	if err != nil {
		return nil, err
	}
	c.Provider.ID = c.providerID
	if err := json.Unmarshal(rates, &c.Rates); err != nil {
		return nil, err
	}
	c.PaymentMethods = s.methodsFor(c.provStatus, card, btc)
	c.Tapes = []CopyTape{}
	return &c, nil
}

// loadCopies fills the copies of the given vaults (customer view, ordered by creation).
func (s *Server) loadCopies(ctx context.Context, q querier, vaults ...*Vault) error {
	if len(vaults) == 0 {
		return nil
	}
	ids := make([]string, len(vaults))
	byID := map[string]*Vault{}
	for i, v := range vaults {
		ids[i] = v.ID
		byID[v.ID] = v
		v.Copies = []VaultCopy{}
	}
	rows, err := q.Query(ctx, copySelect+`WHERE c.vault_id = ANY($1::uuid[]) ORDER BY c.created_at, c.id`, ids)
	if err != nil {
		return err
	}
	var copies []*VaultCopy
	for rows.Next() {
		c, err := s.scanCopy(rows)
		if err != nil {
			rows.Close()
			return err
		}
		copies = append(copies, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	copyIDs := make([]string, len(copies))
	byCopy := map[string]*VaultCopy{}
	for i, c := range copies {
		copyIDs[i] = c.ID
		byCopy[c.ID] = c
	}
	trows, err := q.Query(ctx, `SELECT tc.copy_id::text, t.label, tc.verified_at FROM tape_copies tc JOIN tapes t ON t.id = tc.tape_id
		WHERE tc.copy_id = ANY($1::uuid[]) ORDER BY tc.created_at, tc.id`, copyIDs)
	if err != nil {
		return err
	}
	for trows.Next() {
		var cid string
		var t CopyTape
		if err := trows.Scan(&cid, &t.Label, &t.VerifiedAt); err != nil {
			trows.Close()
			return err
		}
		byCopy[cid].Tapes = append(byCopy[cid].Tapes, t)
	}
	trows.Close()
	for _, c := range copies {
		byID[c.vaultID].Copies = append(byID[c.vaultID].Copies, *c)
	}
	// Pending extension.
	erows, err := q.Query(ctx, `SELECT vault_id::text, id::text, days, status, created_at, applied_at FROM extensions
		WHERE vault_id = ANY($1::uuid[]) AND status = 'pending'`, ids)
	if err != nil {
		return err
	}
	defer erows.Close()
	for erows.Next() {
		var vid string
		var e Extension
		if err := erows.Scan(&vid, &e.ID, &e.Days, &e.Status, &e.CreatedAt, &e.AppliedAt); err != nil {
			return err
		}
		byID[vid].PendingExtension = &e
	}
	return erows.Err()
}

// ---- objects -----------------------------------------------------------------------------

type ObjectCopyStatus struct {
	CopyID string `json:"copy_id"`
	Status string `json:"status"` // uploading | complete
}

type Object struct {
	ID        string             `json:"id"`
	Kind      string             `json:"kind"`
	Size      int64              `json:"size"`
	Sha256    *string            `json:"sha256"`
	Status    string             `json:"status"`
	Copies    []ObjectCopyStatus `json:"copies"`
	CreatedAt time.Time          `json:"created_at"`

	vaultID      string
	declaredSize int64
	partSize     int64
	partCount    int
}

const objectSelect = `SELECT o.id::text, o.kind, COALESCE(o.size, o.declared_size), o.sha256, o.status, o.created_at,
  o.vault_id::text, o.declared_size, o.part_size, o.part_count FROM objects o `

func scanObject(row pgx.Row) (*Object, error) {
	var o Object
	err := row.Scan(&o.ID, &o.Kind, &o.Size, &o.Sha256, &o.Status, &o.CreatedAt, &o.vaultID, &o.declaredSize, &o.partSize, &o.partCount)
	if err != nil {
		return nil, err
	}
	o.Copies = []ObjectCopyStatus{}
	return &o, nil
}

func scanObjects(rows pgx.Rows) ([]*Object, error) {
	defer rows.Close()
	var out []*Object
	for rows.Next() {
		o, err := scanObject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// objCopy is one object's ciphertext in one copy's bucket.
type objCopy struct {
	objectID   string
	copyID     string
	providerID string
	status     string
	key        string
	uploadID   *string
	size       *int64
	purgedAt   *time.Time
	kind       string
}

const objCopySelect = `SELECT oc.object_id::text, oc.copy_id::text, c.provider_id::text, oc.status, oc.s3_key, oc.upload_id, oc.size, oc.purged_at, o.kind
FROM object_copies oc JOIN vault_copies c ON c.id = oc.copy_id JOIN objects o ON o.id = oc.object_id `

func listObjCopies(ctx context.Context, q querier, where string, args ...any) ([]*objCopy, error) {
	rows, err := q.Query(ctx, objCopySelect+"WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*objCopy, error) {
		var x objCopy
		err := r.Scan(&x.objectID, &x.copyID, &x.providerID, &x.status, &x.key, &x.uploadID, &x.size, &x.purgedAt, &x.kind)
		return &x, err
	})
}

// fillObjectCopies sets o.Copies for the given objects.
func fillObjectCopies(ctx context.Context, q querier, objs []*Object) error {
	if len(objs) == 0 {
		return nil
	}
	ids := make([]string, len(objs))
	by := map[string]*Object{}
	for i, o := range objs {
		ids[i] = o.ID
		by[o.ID] = o
	}
	ocs, err := listObjCopies(ctx, q, "oc.object_id = ANY($1::uuid[]) ORDER BY c.created_at, c.id", ids)
	if err != nil {
		return err
	}
	for _, x := range ocs {
		by[x.objectID].Copies = append(by[x.objectID].Copies, ObjectCopyStatus{CopyID: x.copyID, Status: x.status})
	}
	return nil
}

// DownloadObject is an object with a presigned GET URL.
type DownloadObject struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Size      int64     `json:"size"`
	Sha256    string    `json:"sha256"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ---- restores ----------------------------------------------------------------------------

type Restore struct {
	ID                string        `json:"id"`
	VaultID           string        `json:"vault_id"`
	VaultName         string        `json:"vault_name"`
	CopyID            string        `json:"copy_id"`
	VaultCopyID       string        `json:"vault_copy_id"` // = copy_id
	Provider          ProviderBrief `json:"provider"`
	Status            string        `json:"status"`
	Speed             string        `json:"speed"`
	PriceCents        int64         `json:"price_cents"`
	Bytes             int64         `json:"bytes"`
	PaymentID         *string       `json:"payment_id"`
	PaidAt            *time.Time    `json:"paid_at"`
	DueAt             *time.Time    `json:"due_at"`
	ReadyAt           *time.Time    `json:"ready_at"`
	DownloadExpiresAt *time.Time    `json:"download_expires_at"`
	FailureReason     *string       `json:"failure_reason"`
	CreatedAt         time.Time     `json:"created_at"`

	userID       string
	ownerID      string
	providerID   string
	vaultStatus  string
	copyStatus   string
	claimedBy    *string
	claimedAt    *time.Time
	cancelReason *string
	cancelledAt  *time.Time
	downloadDays int
}

const restoreSelect = `SELECT r.id::text, r.vault_id::text, v.name, r.copy_id::text, r.provider_id::text, p.public_name, p.country,
  r.status, r.speed, r.price_cents, r.bytes,
  (SELECT pay.id::text FROM payments pay WHERE pay.restore_id = r.id ORDER BY pay.created_at DESC LIMIT 1),
  r.paid_at, r.due_at, r.ready_at, r.download_expires_at, r.failure_reason, r.created_at,
  r.user_id::text, v.user_id::text, v.status, c.status, r.claimed_by::text, r.claimed_at, r.cancel_reason, r.cancelled_at, r.download_days
FROM restores r JOIN vaults v ON v.id = r.vault_id JOIN vault_copies c ON c.id = r.copy_id JOIN providers p ON p.id = r.provider_id `

func scanRestore(row pgx.Row) (*Restore, error) {
	var r Restore
	err := row.Scan(&r.ID, &r.VaultID, &r.VaultName, &r.CopyID, &r.providerID, &r.Provider.PublicName, &r.Provider.Country,
		&r.Status, &r.Speed, &r.PriceCents, &r.Bytes, &r.PaymentID, &r.PaidAt, &r.DueAt, &r.ReadyAt, &r.DownloadExpiresAt,
		&r.FailureReason, &r.CreatedAt, &r.userID, &r.ownerID, &r.vaultStatus, &r.copyStatus, &r.claimedBy, &r.claimedAt,
		&r.cancelReason, &r.cancelledAt, &r.downloadDays)
	if err != nil {
		return nil, err
	}
	r.Provider.ID = r.providerID
	r.VaultCopyID = r.CopyID
	return &r, nil
}

// hideTransferredVault: a restore stays visible to the user who ordered it, but once the vault
// belongs to someone else (transferred) its current name is the new owner's and is not shown.
func (r *Restore) hideTransferredVault() *Restore {
	if r.ownerID != r.userID {
		r.VaultName = ""
	}
	return r
}

// ---- transfers ---------------------------------------------------------------------------

type Transfer struct {
	ID           string    `json:"id"`
	VaultID      string    `json:"vault_id"`
	VaultName    string    `json:"vault_name"`
	ArchiveBytes *int64    `json:"archive_bytes"`
	FromEmail    string    `json:"from_email"`
	ToEmail      string    `json:"to_email"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`

	fromUserID string
}

// transferSelect: while a transfer is pending the vault is still the sender's and is shown live;
// afterwards only the snapshot taken when it was created or accepted (never the new owner's data).
const transferSelect = `SELECT t.id::text, t.vault_id::text,
  CASE WHEN t.status = 'pending' THEN v.name ELSE COALESCE(t.vault_name, '') END,
  CASE WHEN t.status = 'pending' THEN v.archive_bytes ELSE t.archive_bytes END, fu.email, t.to_email, t.status, t.created_at,
  t.expires_at, t.from_user_id::text
FROM transfers t JOIN vaults v ON v.id = t.vault_id JOIN users fu ON fu.id = t.from_user_id `

func scanTransfer(row pgx.Row) (*Transfer, error) {
	var t Transfer
	err := row.Scan(&t.ID, &t.VaultID, &t.VaultName, &t.ArchiveBytes, &t.FromEmail, &t.ToEmail, &t.Status, &t.CreatedAt,
		&t.ExpiresAt, &t.fromUserID)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
