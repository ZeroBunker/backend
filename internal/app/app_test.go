package app

import (
	"testing"

	"github.com/ZeroBunker/backend/internal/storage"
)

func TestPartLayout(t *testing.T) {
	const mib = int64(1 << 20)
	min := 16 * mib
	cases := []struct {
		size      int64
		wantSize  int64
		wantCount int
	}{
		{1, min, 1},
		{min, min, 1},
		{min + 1, min, 2},
		{10_000 * min, min, 10_000},
		{10_000*min + 1, 17 * mib, 9412}, // grows to keep <= 10 000 parts, MiB aligned
		{maxObjectSize, 525 * mib, 9987},
	}
	for _, c := range cases {
		ps, pc := partLayout(c.size, min)
		if ps != c.wantSize || pc != c.wantCount {
			t.Errorf("partLayout(%d) = %d,%d want %d,%d", c.size, ps, pc, c.wantSize, c.wantCount)
		}
		if pc > maxParts || ps < min || ps%mib != 0 || int64(pc)*ps < c.size {
			t.Errorf("partLayout(%d) violates invariants: %d x %d", c.size, pc, ps)
		}
	}
}

func TestCompleteReqValidate(t *testing.T) {
	ok := partsReq{Sha256: "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"} // upper case is normalized
	if err := ok.validate(2); err == nil {
		t.Error("empty parts must fail")
	}
	ok.Parts = []storage.Part{{PartNumber: 1, ETag: `"e1"`}}
	if err := ok.validate(2); err != nil {
		t.Errorf("valid request rejected: %v", err)
	}
	dup := ok
	dup.Parts = append(dup.Parts, dup.Parts[0])
	if err := dup.validate(2); err == nil {
		t.Error("duplicate part must fail")
	}
	bad := ok
	bad.Sha256 = "xyz"
	if err := bad.validate(2); err == nil {
		t.Error("bad sha must fail")
	}
}
