package config

import (
	"strings"
	"testing"
)

const plmnBase = "mode: simple-1a\nbackends:\n  - name: b1\n    control: \"192.0.2.10:2123\"\n" +
	"routes:\n  - imsi_prefix: \"00101\"\n    backend: b1\nsecurity:\n"

func TestAllowedPLMNs(t *testing.T) {
	c, err := Parse([]byte(plmnBase + "  allowed_plmns: [\"00101\", \"999990\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cc := Compile(c)
	for imsi, want := range map[string]bool{
		"001010123456789": true,  // 5-digit PLMN
		"999990123456789": true,  // 6-digit PLMN
		"999991123456789": false, // other MNC
		"310260123456789": false,
		"0010":            false, // too short to carry a PLMN
	} {
		if got := cc.PLMNAllowed(imsi); got != want {
			t.Errorf("PLMNAllowed(%q) = %v, want %v", imsi, got, want)
		}
	}

	open := Compile(&Config{})
	if !open.PLMNAllowed("310260123456789") {
		t.Error("empty allowlist must admit every IMSI")
	}
}

func TestAllowedPLMNsValidation(t *testing.T) {
	_, err := Parse([]byte(plmnBase + "  allowed_plmns: [\"0010\", \"abcde\"]\n"))
	if err == nil || !strings.Contains(err.Error(), "allowed_plmns[0]") || !strings.Contains(err.Error(), "allowed_plmns[1]") {
		t.Fatalf("want both entries rejected, got %v", err)
	}
}
