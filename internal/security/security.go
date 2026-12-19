// Package security implements the GSMA FS.20 baseline helpers: IMSI and
// MCC-MNC validation and a per-peer token-bucket rate limiter.
package security

import (
	"sync"
	"time"
)

const (
	minIMSILen = 6 // MCC (3) + MNC (2) + at least one MSIN digit
	maxIMSILen = 15

	// maxBuckets bounds limiter state against spoofed source addresses.
	maxBuckets = 65536
	// idleBucketTTL is how long an unused bucket is retained.
	idleBucketTTL = 5 * time.Minute
)

// ValidIMSI reports whether s is 6-15 decimal digits (E.212).
func ValidIMSI(s string) bool {
	if len(s) < minIMSILen || len(s) > maxIMSILen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// PLMNAllowed reports whether imsi starts with one of the MCC-MNC prefixes
// (5 or 6 digits). An empty list allows every PLMN.
func PLMNAllowed(imsi string, plmns []string) bool {
	if len(plmns) == 0 {
		return true
	}
	for _, p := range plmns {
		if len(imsi) >= len(p) && imsi[:len(p)] == p {
			return true
		}
	}
	return false
}

// Limiter is a set of token buckets keyed by peer. It is safe for concurrent
// use.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter creates an empty Limiter.
func NewLimiter() *Limiter { return &Limiter{buckets: make(map[string]*bucket)} }

// Allow consumes one token from key's bucket, refilled at pps tokens per
// second with a burst of pps. pps <= 0 disables limiting. When the bucket
// table is full, unknown keys share the overflow bucket "".
func (l *Limiter) Allow(key string, pps int, now time.Time) bool {
	if pps <= 0 {
		return true
	}
	rate := float64(pps)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= maxBuckets/2 && now.Sub(l.swept) > time.Minute {
		l.sweepLocked(now)
	}
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			key = ""
			b = l.buckets[key]
		}
		if b == nil {
			b = &bucket{tokens: rate, last: now}
			l.buckets[key] = b
		}
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > rate {
		b.tokens = rate
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) sweepLocked(now time.Time) {
	l.swept = now
	for k, b := range l.buckets {
		if now.Sub(b.last) > idleBucketTTL {
			delete(l.buckets, k)
		}
	}
}
