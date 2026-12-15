package state

import (
	"testing"
	"time"
)

func TestVaultTransitions(t *testing.T) {
	ok := [][2]string{
		{VaultPendingPayment, VaultOpen}, {VaultOpen, VaultSealed},
		{VaultSealed, VaultArchived}, {VaultOpen, VaultExpired}, {VaultExpired, VaultOpen},
		{VaultOpen, VaultDeleted}, {VaultExpired, VaultDeleted}, {VaultPendingPayment, VaultDeleted},
	}
	for _, c := range ok {
		if !CanVault(c[0], c[1]) {
			t.Errorf("%s -> %s should be allowed", c[0], c[1])
		}
	}
	bad := [][2]string{
		{VaultArchived, VaultOpen}, {VaultSealed, VaultOpen}, {VaultSealed, VaultDeleted},
		{VaultArchived, VaultDeleted}, {VaultDeleted, VaultOpen}, {VaultPendingPayment, VaultSealed},
		{VaultOpen, VaultArchived}, {VaultExpired, VaultSealed}, {VaultPendingPayment, VaultArchived},
	}
	for _, c := range bad {
		if CanVault(c[0], c[1]) {
			t.Errorf("%s -> %s should be rejected", c[0], c[1])
		}
	}
}

func TestRestoreAndJobTransitions(t *testing.T) {
	if !CanRestore(RestorePendingPayment, RestoreQueued) || !CanRestore(RestoreQueued, RestoreInProgress) ||
		!CanRestore(RestoreInProgress, RestoreReady) || !CanRestore(RestoreReady, RestoreExpired) {
		t.Error("happy path restore transitions")
	}
	if CanRestore(RestoreQueued, RestoreReady) || CanRestore(RestoreReady, RestoreQueued) || CanRestore(RestoreFailed, RestoreQueued) {
		t.Error("invalid restore transitions allowed")
	}
	for _, s := range []string{RestorePendingPayment, RestoreQueued, RestoreInProgress, RestoreReady} {
		if !RestoreActive(s) {
			t.Errorf("%s should be active", s)
		}
	}
	if RestoreActive(RestoreExpired) || RestoreActive(RestoreFailed) {
		t.Error("terminal restore states are not active")
	}
	if !CanJob(JobQueued, JobClaimed) || !CanJob(JobClaimed, JobDone) || !CanJob(JobFailed, JobClaimed) || CanJob(JobDone, JobClaimed) || CanJob(JobQueued, JobDone) {
		t.Error("job transitions")
	}
	// Account deletion cancels every unfinished job; cancelled is terminal and done is never undone.
	for _, s := range []string{JobQueued, JobClaimed, JobFailed} {
		if !CanJob(s, JobCancelled) {
			t.Errorf("job %s must be cancellable", s)
		}
	}
	if CanJob(JobDone, JobCancelled) || CanJob(JobCancelled, JobClaimed) {
		t.Error("done jobs stay done; cancelled jobs cannot be claimed")
	}
	for _, s := range ActiveRestoreStatuses {
		if !CanRestore(s, RestoreCancelled) {
			t.Errorf("restore %s must be cancellable", s)
		}
	}
	if RestoreActive(RestoreCancelled) || CanRestore(RestoreCancelled, RestoreQueued) || CanRestore(RestoreFailed, RestoreCancelled) {
		t.Error("cancelled restores are terminal")
	}
	if !CanTransfer(TransferPending, TransferAccepted) || CanTransfer(TransferAccepted, TransferCancelled) {
		t.Error("transfer transitions")
	}
	if !CanMarkPaid(PaymentPending) || !CanMarkPaid(PaymentExpired) || CanMarkPaid(PaymentPaid) {
		t.Error("payment transitions")
	}
}

func TestTimeRules(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	if !VaultWritable(VaultOpen, &future, now) || VaultWritable(VaultOpen, &past, now) || VaultWritable(VaultSealed, &future, now) || VaultWritable(VaultOpen, nil, now) {
		t.Error("writable")
	}
	exp := now.Add(-47 * time.Hour)
	if !InGrace(VaultExpired, &exp, nil, now) || !Extendable(VaultExpired, &exp, nil, now) {
		t.Error("should be in grace")
	}
	old := now.Add(-49 * time.Hour)
	if InGrace(VaultExpired, &old, nil, now) {
		t.Error("grace over")
	}
	if InGrace(VaultExpired, &exp, &now, now) {
		t.Error("purged vault is not in grace")
	}
	if !Extendable(VaultOpen, nil, nil, now) || Extendable(VaultSealed, nil, nil, now) {
		t.Error("extendable")
	}
	cur := now.Add(48 * time.Hour)
	if got := NewStagingExpiry(&cur, now, 7); !got.Equal(cur.Add(7 * 24 * time.Hour)) {
		t.Errorf("extend from current: %v", got)
	}
	if got := NewStagingExpiry(&past, now, 7); !got.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Errorf("extend from paid_at: %v", got)
	}
	if !Deletable(VaultOpen) || Deletable(VaultSealed) || Deletable(VaultArchived) {
		t.Error("deletable")
	}
}

func TestPaymentMachine(t *testing.T) {
	ok := [][2]string{
		{PaymentPending, PaymentConfirming}, {PaymentConfirming, PaymentPaid}, {PaymentPending, PaymentNeedsReview},
		{PaymentConfirming, PaymentNeedsReview}, {PaymentNeedsReview, PaymentPaid}, {PaymentNeedsReview, PaymentFailed},
		{PaymentExpired, PaymentNeedsReview}, {PaymentExpired, PaymentPaid}, {PaymentFailed, PaymentPending},
	}
	for _, c := range ok {
		if !CanPayment(c[0], c[1]) {
			t.Errorf("%s -> %s should be allowed", c[0], c[1])
		}
	}
	bad := [][2]string{
		{PaymentPaid, PaymentPaid}, {PaymentPaid, PaymentFailed}, {PaymentPaid, PaymentNeedsReview}, {PaymentPaid, PaymentPending},
		{PaymentConfirming, PaymentExpired}, {PaymentConfirming, PaymentFailed}, {PaymentNeedsReview, PaymentPending},
		{PaymentNeedsReview, PaymentExpired},
	}
	for _, c := range bad {
		if CanPayment(c[0], c[1]) {
			t.Errorf("%s -> %s should be refused", c[0], c[1])
		}
	}
	if CanRetryPayment(PaymentConfirming) || CanRetryPayment(PaymentNeedsReview) || CanRetryPayment(PaymentPaid) || !CanRetryPayment(PaymentExpired) {
		t.Error("retry rules")
	}
}

func TestCopyAndProviderMachines(t *testing.T) {
	if !CanCopy(CopyPendingPayment, CopyOpen) || !CanCopy(CopyOpen, CopySealed) || !CanCopy(CopySealed, CopyArchived) ||
		!CanCopy(CopyArchived, CopyLost) || !CanCopy(CopyPendingPayment, CopyCancelled) {
		t.Error("copy happy path")
	}
	if CanCopy(CopyLost, CopyArchived) || CanCopy(CopyArchived, CopyOpen) || CanCopy(CopyCancelled, CopyOpen) || CanCopy(CopyPendingPayment, CopyLost) {
		t.Error("copy invalid transitions")
	}
	cases := []struct {
		in   []string
		want bool
	}{
		{[]string{CopyArchived, CopyArchived}, true},
		{[]string{CopyArchived, CopySealed}, false},
		{[]string{CopyArchived, CopyLost}, true},
		{[]string{CopyArchived, CopyCancelled}, true},
		{[]string{CopyLost, CopyCancelled}, false},
		{[]string{}, false},
	}
	for _, c := range cases {
		if AllCopiesArchived(c.in) != c.want {
			t.Errorf("AllCopiesArchived(%v) != %v", c.in, c.want)
		}
	}
	if !CanProvider(ProviderDraft, ProviderPending) || !CanProvider(ProviderPending, ProviderApproved) ||
		!CanProvider(ProviderApproved, ProviderSuspended) || !CanProvider(ProviderSuspended, ProviderApproved) ||
		!CanProvider(ProviderApproved, ProviderDelisted) || !CanProvider(ProviderDelisted, ProviderApproved) {
		t.Error("provider happy path")
	}
	if CanProvider(ProviderDraft, ProviderApproved) || CanProvider(ProviderSuspended, ProviderDelisted) || CanProvider(ProviderRejected, ProviderApproved) {
		t.Error("provider invalid transitions")
	}
	if ProviderListed(ProviderDelisted) || !ProviderListed(ProviderApproved) || ProviderTakesPayments(ProviderSuspended) || !ProviderTakesPayments(ProviderDelisted) {
		t.Error("provider predicates")
	}
}
