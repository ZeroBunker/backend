package auth

import (
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("correct horse battery", h) || VerifyPassword("wrong", h) || VerifyPassword("x", "garbage") {
		t.Fatal("verify")
	}
}

func TestJWT(t *testing.T) {
	i := Issuer{Secret: []byte("0123456789abcdef0123456789abcdef"), TTL: time.Minute}
	tok, err := i.Issue("u1", "admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := i.Parse(tok)
	if err != nil || c.Subject != "u1" || c.Role != "admin" {
		t.Fatalf("%v %+v", err, c)
	}
	old, _ := i.Issue("u1", "user", time.Now().Add(-time.Hour))
	if _, err := i.Parse(old); err == nil {
		t.Fatal("expired token accepted")
	}
	other := Issuer{Secret: []byte("ffffffffffffffffffffffffffffffff"), TTL: time.Minute}
	if _, err := other.Parse(tok); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

func TestCodes(t *testing.T) {
	c, err := NewSixDigitCode()
	if err != nil || len(c) != 6 {
		t.Fatal(c, err)
	}
	if string(HashEmailCode("a", "verify", c)) == string(HashEmailCode("b", "verify", c)) {
		t.Fatal("code hash must be user bound")
	}
	tok, h, _ := NewOpaqueToken()
	if string(HashToken(tok)) != string(h) || len(tok) < 40 {
		t.Fatal("opaque token")
	}
}
