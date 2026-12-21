package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := New(3, time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("call %d denied", i)
		}
	}
	if ok, wait := l.Allow("a"); ok || wait <= 0 {
		t.Fatal("4th call should be denied")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("other key must be independent")
	}
	now = now.Add(20 * time.Second) // refills one token
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("token should have refilled")
	}
}

func TestPeek(t *testing.T) {
	now := time.Unix(0, 0)
	l := New(2, time.Minute)
	l.now = func() time.Time { return now }
	if !l.Peek("a") {
		t.Fatal("unknown key must be allowed")
	}
	l.Allow("a")
	if !l.Peek("a") || !l.Peek("a") {
		t.Fatal("peek must not consume")
	}
	l.Allow("a")
	if l.Peek("a") {
		t.Fatal("exhausted key must not be allowed")
	}
	now = now.Add(30 * time.Second)
	if !l.Peek("a") {
		t.Fatal("refilled key must be allowed")
	}
}
