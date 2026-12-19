// Package guard implements GSMA FS.20 baseline checks: IMSI / PLMN
// validation and per-peer token-bucket rate limiting.
package guard

import (
	"sync"
	"time"
)

// Bounds of a well-formed IMSI (E.212): MCC (3) + MNC (2-3) + MSIN, at most
// 15 digits.
const (
	MinIMSILen = 6
	MaxIMSILen = 15
)

// ValidIMSI reports whether s is a well-formed IMSI: 6 to 15 ASCII digits.
func ValidIMSI(s string) bool {
	if len(s) < MinIMSILen || len(s) > MaxIMSILen {
		return false
	}
	return digits(s)
}

// ValidPLMN reports whether s is a 5 or 6 digit MCC+MNC string.
func ValidPLMN(s string) bool { return (len(s) == 5 || len(s) == 6) && digits(s) }

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Limiter is a set of token buckets keyed by peer. A bucket holds up to one
// second of traffic (burst == pps) and refills continuously. It is safe for
// concurrent use.
type Limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter returns an empty Limiter.
func NewLimiter() *Limiter { return &Limiter{m: make(map[string]*bucket)} }

// Allow consumes one token from key's bucket. pps <= 0 disables limiting. The
// rate is read on every call, so a config reload takes effect immediately.
func (l *Limiter) Allow(key string, pps int, now time.Time) bool {
	if pps <= 0 {
		return true
	}
	rate := float64(pps)
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil {
		b = &bucket{tokens: rate, last: now}
		l.m[key] = b
	}
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens += dt.Seconds() * rate
		b.last = now
	}
	if b.tokens > rate {
		b.tokens = rate
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
