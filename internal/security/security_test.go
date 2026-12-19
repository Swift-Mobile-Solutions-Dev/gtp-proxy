package security

import (
	"testing"
	"time"
)

func TestValidIMSI(t *testing.T) {
	for imsi, want := range map[string]bool{
		"001010123456789":  true,
		"999990000000001":  true,
		"00101":            false, // too short
		"0010101234567890": false, // too long
		"00101012345678a":  false,
		"":                 false,
	} {
		if got := ValidIMSI(imsi); got != want {
			t.Errorf("ValidIMSI(%q) = %v, want %v", imsi, got, want)
		}
	}
}

func TestPLMNAllowed(t *testing.T) {
	list := []string{"00101", "999990"}
	for imsi, want := range map[string]bool{
		"001010123456789": true,
		"999990000000001": true,
		"999991000000001": false,
		"310260123456789": false,
	} {
		if got := PLMNAllowed(imsi, list); got != want {
			t.Errorf("PLMNAllowed(%q) = %v, want %v", imsi, got, want)
		}
	}
	if !PLMNAllowed("310260123456789", nil) {
		t.Error("empty allowlist must allow everything")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1000, 0)
	for i := 0; i < 5; i++ {
		if !l.Allow("a", 5, now) {
			t.Fatalf("packet %d within burst was limited", i)
		}
	}
	if l.Allow("a", 5, now) {
		t.Fatal("packet over burst was allowed")
	}
	if !l.Allow("b", 5, now) {
		t.Fatal("buckets must be independent per key")
	}
	if !l.Allow("a", 5, now.Add(250*time.Millisecond)) {
		t.Fatal("bucket did not refill")
	}
	if !l.Allow("a", 0, now) {
		t.Fatal("pps 0 must disable limiting")
	}
}
