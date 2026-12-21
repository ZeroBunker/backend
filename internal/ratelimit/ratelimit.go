// Package ratelimit is a small in-memory token-bucket limiter keyed by string.
// It is per process; run a single API instance or put a shared limiter in front for HA.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type Limiter struct {
	mu      sync.Mutex
	burst   float64
	perSec  float64
	buckets map[string]*bucket
	now     func() time.Time
	lastGC  time.Time
}

// New allows `burst` events immediately and refills `burst` tokens every `window`.
func New(burst int, window time.Duration) *Limiter {
	return &Limiter{burst: float64(burst), perSec: float64(burst) / window.Seconds(), buckets: map[string]*bucket{}, now: time.Now}
}

// Allow consumes one token for key; returns false and the wait time when exhausted.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastGC) > 10*time.Minute {
		l.gc(now)
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.perSec
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.perSec * float64(time.Second))
	return false, wait
}

// Peek reports whether Allow(key) would currently succeed, without consuming a token. Used to
// refuse callers that already exhausted a failure budget (failures are counted with Allow).
func (l *Limiter) Peek(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return true
	}
	tokens := b.tokens + l.now().Sub(b.last).Seconds()*l.perSec
	return tokens >= 1
}

func (l *Limiter) gc(now time.Time) {
	l.lastGC = now
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.perSec >= l.burst {
			delete(l.buckets, k)
		}
	}
}
