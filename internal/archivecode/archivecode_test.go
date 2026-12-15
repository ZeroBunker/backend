package archivecode

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

var codeRe = regexp.MustCompile(`^ZB-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)

func TestGenerateFormatAndUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		c, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if !codeRe.MatchString(c) {
			t.Fatalf("bad format %q", c)
		}
		if seen[c] {
			t.Fatalf("duplicate code %q", c)
		}
		seen[c] = true
		n, err := Normalize(c)
		if err != nil || n != c {
			t.Fatalf("canonical code must normalize to itself: %q -> %q %v", c, n, err)
		}
	}
}

func TestEncodeAllBits(t *testing.T) {
	var zero, ones [10]byte
	for i := range ones {
		ones[i] = 0xff
	}
	if got := format(encode(zero)); got != "ZB-0000-0000-0000-0000" {
		t.Errorf("zero -> %s", got)
	}
	if got := format(encode(ones)); got != "ZB-ZZZZ-ZZZZ-ZZZZ-ZZZZ" {
		t.Errorf("ones -> %s", got)
	}
}

func TestNormalize(t *testing.T) {
	want := "ZB-01AB-CDEF-GH1J-KM0N"
	for _, in := range []string{
		"ZB-01AB-CDEF-GH1J-KM0N",
		"zb-01ab-cdef-gh1j-km0n",
		"01AB CDEF GH1J KM0N",
		"zb01abcdefghljkmon", // L->1, O->0 aliases
		"  ZB-01AB-CDEF-GHIJ-KMON ",
	} {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "ZB-1234", "ZB-01AB-CDEF-GH1J-KM0U", "ZB-01AB-CDEF-GH1J-KM0N-0000"} {
		if _, err := Normalize(in); err == nil {
			t.Errorf("Normalize(%q) should fail", in)
		}
	}
}

func TestMatchesAndHint(t *testing.T) {
	c, _ := Generate()
	h := Hash(c)
	if !Matches(c, h) || !Matches(strings.ToLower(strings.ReplaceAll(c, "-", "")), h) {
		t.Fatal("expected match")
	}
	other, _ := Generate()
	if Matches(other, h) || Matches("garbage", h) || Matches("", h) {
		t.Fatal("unexpected match")
	}
	if Hint(c) != c[:7] || !strings.HasPrefix(Hint(c), "ZB-") || len(Hint(c)) != 7 {
		t.Fatalf("hint %q", Hint(c))
	}
}

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	aad := []byte("vault-1")
	c, _ := Generate()
	blob, err := Seal(key, c, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte(c)) {
		t.Fatal("plaintext visible in ciphertext")
	}
	got, err := Open(key, blob, aad)
	if err != nil || got != c {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := Open(key, blob, []byte("vault-2")); err == nil {
		t.Fatal("aad mismatch must fail")
	}
	blob[len(blob)-1] ^= 1
	if _, err := Open(key, blob, aad); err == nil {
		t.Fatal("tampering must fail")
	}
}
