package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const plain = "rk_live_SUPERSECRETvalue1234"

func TestSecretRedaction(t *testing.T) {
	s := Secret(plain)
	checks := map[string]string{
		"%v": fmt.Sprintf("%v", s), "%s": fmt.Sprintf("%s", s), "%q": fmt.Sprintf("%q", s),
		"%+v": fmt.Sprintf("%+v", s), "%#v": fmt.Sprintf("%#v", s), "%x": fmt.Sprintf("%x", s),
		"struct %+v": fmt.Sprintf("%+v", struct{ K Secret }{s}),
		"error":      fmt.Errorf("wrap: %v", s).Error(),
	}
	for name, got := range checks {
		if strings.Contains(got, "SUPERSECRET") {
			t.Errorf("%s leaks the secret: %q", name, got)
		}
	}
	b, _ := json.Marshal(map[string]any{"k": s, "nested": struct {
		K Secret `json:"k"`
	}{s}})
	if strings.Contains(string(b), "SUPERSECRET") {
		t.Errorf("json leaks: %s", b)
	}
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	l.Info("x", "key", s, "group", slog.GroupValue(slog.Any("k", s)))
	tl := slog.New(slog.NewTextHandler(&buf, nil))
	tl.Info("x", "key", s)
	if strings.Contains(buf.String(), "SUPERSECRET") {
		t.Errorf("slog leaks: %s", buf.String())
	}
	if s.Reveal() != plain || s.Hint4() != "…1234" {
		t.Error("reveal/hint")
	}
	if Hint(Secret("abc"), 4) != "…" {
		t.Error("short secrets must not be hinted")
	}
	var in struct {
		K Secret `json:"k"`
	}
	if err := json.Unmarshal([]byte(`{"k":"  `+plain+` "}`), &in); err != nil || in.K.Reveal() != plain {
		t.Errorf("unmarshal: %v %q", err, in.K.Reveal())
	}
}

func TestBoxRoundTripAndRotation(t *testing.T) {
	k1 := strings.Repeat("11", 32)
	k2 := strings.Repeat("22", 32)
	b1, err := NewBox("k1", k1, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := b1.Seal(Secret(plain), "provider/a/stripe")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("SUPERSECRET")) {
		t.Fatal("ciphertext contains plaintext")
	}
	if id, _ := KeyID(ct); id != "k1" {
		t.Fatalf("key id %q", id)
	}
	got, err := b1.Open(ct, "provider/a/stripe")
	if err != nil || got.Reveal() != plain {
		t.Fatalf("open: %v", err)
	}
	if _, err := b1.Open(ct, "provider/b/stripe"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong aad must fail: %v", err)
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 1
	if _, err := b1.Open(tampered, "provider/a/stripe"); !errors.Is(err, ErrCorrupt) {
		t.Fatal("tampering must fail")
	}
	// Rotation: k2 seals, k1 still opens old ciphertexts.
	b2, err := NewBox("k2", k2, map[string]string{"k1": k1})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b2.Open(ct, "provider/a/stripe"); err != nil || got.Reveal() != plain {
		t.Fatalf("rotated open: %v", err)
	}
	ct2, _ := b2.Seal(Secret(plain), "x")
	if id, _ := KeyID(ct2); id != "k2" {
		t.Fatal("new ciphertexts must use the current key")
	}
	if _, err := b1.Open(ct2, "x"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := NewBox("k1", "abcd", nil); err == nil {
		t.Fatal("short key accepted")
	}
	if m, err := ParseOldKeys("a:" + k1 + ", b:" + k2); err != nil || len(m) != 2 {
		t.Fatalf("parse old keys: %v %v", m, err)
	}
}
