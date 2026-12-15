package app

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// The description sent to the payment provider is generic by purpose plus internal ids;
// it never carries customer-chosen text such as the vault name.
func TestProviderDescription(t *testing.T) {
	pid := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	vid := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	cases := map[string]string{
		"vault":          "ZeroBunker — archive vault copy (payment " + pid.String() + ", vault " + vid.String() + ")",
		"staging_extend": "ZeroBunker — staging extension (payment " + pid.String() + ", vault " + vid.String() + ")",
		"restore":        "ZeroBunker — restore (payment " + pid.String() + ", vault " + vid.String() + ")",
	}
	for purpose, want := range cases {
		if got := providerDescription(purpose, pid, &vid); got != want {
			t.Errorf("providerDescription(%s) = %q, want %q", purpose, got, want)
		}
	}
	if got := providerDescription("restore", pid, nil); strings.Contains(got, "vault 0") || !strings.HasSuffix(got, "(payment "+pid.String()+")") {
		t.Errorf("without vault id: %q", got)
	}
}
