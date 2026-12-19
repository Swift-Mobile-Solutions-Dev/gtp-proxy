package guard

import (
	"testing"
	"time"
)

func TestValidIMSI(t *testing.T) {
	for s, want := range map[string]bool{
		"001010123456789":  true,
		"999990000000001":  true,
		"00101":            false, // too short
		"0010101234567890": false, // too long
		"00101012345678a":  false,
		"":                 false,
		"001 10123456":     false,
	} {
		if got := ValidIMSI(s); got != want {
			t.Errorf("ValidIMSI(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidPLMN(t *testing.T) {
	for s, want := range map[string]bool{"00101": true, "001010": true, "0010": false, "0010101": false, "0010x": false} {
		if got := ValidPLMN(s); got != want {
			t.Errorf("ValidPLMN(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1000, 0)
	for i := 0; i < 5; i++ {
		if !l.Allow("a", 5, now) {
			t.Fatalf("burst packet %d denied", i)
		}
	}
	if l.Allow("a", 5, now) {
		t.Fatal("packet beyond burst allowed")
	}
	if !l.Allow("b", 5, now) {
		t.Fatal("buckets must be per key")
	}
	if !l.Allow("a", 5, now.Add(200*time.Millisecond)) { // refills 1 token
		t.Fatal("refill not applied")
	}
	if l.Allow("a", 5, now.Add(200*time.Millisecond)) {
		t.Fatal("only one token should have refilled")
	}
	if !l.Allow("a", 0, now) {
		t.Fatal("pps 0 must disable limiting")
	}
	// A long idle period never exceeds the burst.
	later := now.Add(time.Hour)
	for i := 0; i < 5; i++ {
		l.Allow("a", 5, later)
	}
	if l.Allow("a", 5, later) {
		t.Fatal("burst exceeded after idle")
	}
}
