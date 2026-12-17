package app

import (
	"testing"

	"github.com/ZeroBunker/backend/internal/btc"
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

func TestBitcoinIdentity(t *testing.T) {
	id := func(kind, v string, net btc.Network) string {
		t.Helper()
		s, ok := bitcoinIdentity(kind, v, net)
		if !ok {
			t.Fatalf("bitcoinIdentity(%s, %s) not ok", kind, v)
		}
		return s
	}
	// bech32 is case-insensitive: the same address either way.
	if id("address", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", btc.Testnet) != id("address", "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX", btc.Testnet) {
		t.Error("upper- and lower-case bech32 forms of one address differ")
	}
	// base58 is case-sensitive: never folded.
	if id("address", "2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK", btc.Testnet) != "address:2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK" {
		t.Error("base58 address changed")
	}
	// The same account key is the same whatever its serialisation; another key differs.
	const zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
	const xpubSameKey = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
	if id("xpub", zpub, btc.Mainnet) != id("xpub", xpubSameKey, btc.Mainnet) {
		t.Error("one key as zpub and as xpub has two identities")
	}
	if id("xpub", zpub, btc.Mainnet) == id("xpub", "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ", btc.Mainnet) {
		t.Error("two keys share an identity")
	}
	if _, ok := bitcoinIdentity("xpub", "not a key", btc.Mainnet); ok {
		t.Error("an invalid key has an identity")
	}
}
