// Package state encodes the vault, restore, archive-job and transfer lifecycles
// (docs/ARCHITECTURE.md "Lifecycles") as pure functions so they can be unit tested.
// Handlers always also guard transitions in SQL (UPDATE ... WHERE status = ...).
package state

import "time"

// Vault statuses.
const (
	VaultPendingPayment = "pending_payment"
	VaultOpen           = "open"
	VaultSealed         = "sealed"
	VaultArchived       = "archived"
	VaultExpired        = "expired"
	VaultDeleted        = "deleted"
)

// GracePeriod after staging expiry before staging data is purged.
const GracePeriod = 48 * time.Hour

var vaultTransitions = map[string][]string{
	VaultPendingPayment: {VaultOpen, VaultDeleted},
	VaultOpen:           {VaultSealed, VaultExpired, VaultDeleted}, // seal is free and immediate
	VaultSealed:         {VaultArchived},
	VaultExpired:        {VaultOpen, VaultDeleted},
}

// CanVault reports whether a vault may move from -> to.
func CanVault(from, to string) bool { return contains(vaultTransitions[from], to) }

// Restore statuses.
const (
	RestorePendingPayment = "pending_payment"
	RestoreQueued         = "queued"
	RestoreInProgress     = "in_progress"
	RestoreReady          = "ready"
	RestoreExpired        = "expired"
	RestoreFailed         = "failed"
	RestoreCancelled      = "cancelled" // terminal: the owner's account was deleted (cancel_reason)
)

var restoreTransitions = map[string][]string{
	RestorePendingPayment: {RestoreQueued, RestoreExpired, RestoreCancelled},
	RestoreQueued:         {RestoreInProgress, RestoreFailed, RestoreCancelled},
	RestoreInProgress:     {RestoreReady, RestoreFailed, RestoreCancelled},
	RestoreReady:          {RestoreExpired, RestoreCancelled},
}

func CanRestore(from, to string) bool { return contains(restoreTransitions[from], to) }

// ActiveRestoreStatuses block new restores and transfers.
var ActiveRestoreStatuses = []string{RestorePendingPayment, RestoreQueued, RestoreInProgress, RestoreReady}

func RestoreActive(status string) bool { return contains(ActiveRestoreStatuses, status) }

// Archive job statuses.
const (
	JobQueued    = "queued"
	JobClaimed   = "claimed"
	JobDone      = "done"
	JobFailed    = "failed"
	JobCancelled = "cancelled" // terminal: the vault's account was deleted (cancel_reason)
)

var jobTransitions = map[string][]string{
	JobQueued:  {JobClaimed, JobCancelled},
	JobClaimed: {JobDone, JobFailed, JobClaimed, JobCancelled},
	JobFailed:  {JobClaimed, JobCancelled}, // a failed job may be retried
}

func CanJob(from, to string) bool { return contains(jobTransitions[from], to) }

// Transfer statuses.
const (
	TransferPending   = "pending"
	TransferAccepted  = "accepted"
	TransferDeclined  = "declined"
	TransferCancelled = "cancelled"
	TransferExpired   = "expired"
)

func CanTransfer(from, to string) bool {
	return from == TransferPending && contains([]string{TransferAccepted, TransferDeclined, TransferCancelled, TransferExpired}, to)
}

// Payment statuses. `confirming`: a Bitcoin transaction was seen and waits for confirmations.
// `needs_review`: a Bitcoin payment that was short or late; it never auto-confirms, the provider
// accepts (-> paid) or rejects (-> failed) it.
const (
	PaymentPending     = "pending"
	PaymentConfirming  = "confirming"
	PaymentPaid        = "paid"
	PaymentFailed      = "failed"
	PaymentExpired     = "expired"
	PaymentNeedsReview = "needs_review"
)

var paymentTransitions = map[string][]string{
	PaymentPending:     {PaymentConfirming, PaymentPaid, PaymentFailed, PaymentExpired, PaymentNeedsReview},
	PaymentConfirming:  {PaymentPaid, PaymentNeedsReview},
	PaymentNeedsReview: {PaymentPaid, PaymentFailed},
	// A late confirmation (card checkout completed after we expired it locally, or a Bitcoin
	// transaction arriving after expiry -> needs_review) is still honoured.
	PaymentExpired: {PaymentPaid, PaymentNeedsReview, PaymentPending},
	PaymentFailed:  {PaymentPaid, PaymentPending},
}

// CanPayment reports whether a payment may move from -> to. paid is terminal.
func CanPayment(from, to string) bool { return contains(paymentTransitions[from], to) }

// CanMarkPaid: card confirmations may land on pending, expired or failed payments (money was
// taken); a Bitcoin confirmation in `confirming`; a provider accept in `needs_review`.
func CanMarkPaid(from string) bool { return CanPayment(from, PaymentPaid) }

// CanRetryPayment: the customer may (re)choose a method on these statuses (POST /payments/{id}/method).
func CanRetryPayment(status string) bool {
	return status == PaymentPending || status == PaymentFailed || status == PaymentExpired
}

// Vault copy statuses (one copy per chosen provider).
const (
	CopyPendingPayment = "pending_payment"
	CopyOpen           = "open"
	CopySealed         = "sealed"
	CopyArchived       = "archived"
	CopyLost           = "lost"
	CopyCancelled      = "cancelled"
)

var copyTransitions = map[string][]string{
	CopyPendingPayment: {CopyOpen, CopyCancelled},
	CopyOpen:           {CopySealed, CopyCancelled},
	CopySealed:         {CopyArchived, CopyLost, CopyCancelled},
	CopyArchived:       {CopyLost},
}

func CanCopy(from, to string) bool { return contains(copyTransitions[from], to) }

// CopyHosted: the provider holds (or is about to write) this copy; counts for provider_has_copies.
func CopyHosted(status string) bool {
	return status == CopyOpen || status == CopySealed || status == CopyArchived
}

// AllCopiesArchived: a vault is archived when every copy that is neither lost nor cancelled is
// archived, and at least one copy is archived.
func AllCopiesArchived(copyStatuses []string) bool {
	archived := 0
	for _, st := range copyStatuses {
		switch st {
		case CopyLost, CopyCancelled:
		case CopyArchived:
			archived++
		default:
			return false
		}
	}
	return archived > 0
}

// Provider statuses.
const (
	ProviderDraft     = "draft"
	ProviderPending   = "pending"
	ProviderApproved  = "approved"
	ProviderRejected  = "rejected"
	ProviderSuspended = "suspended"
	ProviderDelisted  = "delisted"
)

var providerTransitions = map[string][]string{
	ProviderDraft:     {ProviderPending},
	ProviderPending:   {ProviderApproved, ProviderRejected},
	ProviderRejected:  {ProviderPending}, // the provider fixes what was wrong and submits again
	ProviderApproved:  {ProviderSuspended, ProviderDelisted, ProviderPending},
	ProviderSuspended: {ProviderApproved},
	ProviderDelisted:  {ProviderApproved, ProviderSuspended, ProviderPending},
}

func CanProvider(from, to string) bool { return contains(providerTransitions[from], to) }

// ProviderListed: shown to customers and can receive new vaults.
func ProviderListed(status string) bool { return status == ProviderApproved }

// ProviderTakesPayments: everything except suspended (existing copies, jobs and restores go on).
func ProviderTakesPayments(status string) bool { return status != ProviderSuspended }

// ProviderEditable: the provider may submit (again) from these statuses.
func ProviderSubmittable(status string) bool {
	return status == ProviderDraft || status == ProviderRejected
}

// VaultWritable: uploads and object changes are only allowed while open and before expiry.
func VaultWritable(status string, stagingExpiresAt *time.Time, now time.Time) bool {
	return status == VaultOpen && stagingExpiresAt != nil && now.Before(*stagingExpiresAt)
}

// InGrace reports whether an expired vault can still be extended (not yet purged).
func InGrace(status string, expiredAt, purgedAt *time.Time, now time.Time) bool {
	return status == VaultExpired && purgedAt == nil && expiredAt != nil && now.Before(expiredAt.Add(GracePeriod))
}

// Extendable: POST /vaults/{id}/extend allowed.
func Extendable(status string, expiredAt, purgedAt *time.Time, now time.Time) bool {
	return status == VaultOpen || InGrace(status, expiredAt, purgedAt, now)
}

// Deletable by the owner (no refund).
func Deletable(status string) bool {
	return status == VaultPendingPayment || status == VaultOpen || status == VaultExpired
}

// CancelReasonAccountDeleted is the cancel_reason of archive jobs and restores cancelled
// because the owner deleted their account.
const CancelReasonAccountDeleted = "account_deleted"

// Restorable / transferable statuses.
func SealedOrArchived(status string) bool { return status == VaultSealed || status == VaultArchived }

// NewStagingExpiry computes the expiry after an extension paid at paidAt.
func NewStagingExpiry(current *time.Time, paidAt time.Time, days int) time.Time {
	base := paidAt
	if current != nil && current.After(paidAt) {
		base = *current
	}
	return base.Add(time.Duration(days) * 24 * time.Hour)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
