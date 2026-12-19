package config

import (
	"strings"
	"testing"
)

func TestGTPCAdvertiseValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		wantErr bool
	}{
		{"empty", "", false},
		{"valid v4", "192.0.2.50", false},
		{"valid v6", "2001:db8::1", false},
		{"hostname", "proxy.example", true},
		{"with port", "192.0.2.50:2123", true},
		{"invalid ip", "192.0.2.999", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := "mode: simple-1b\nlisteners:\n  gtp-c-advertise: \"" + tc.value + "\"\n" +
				"backends:\n  - name: b1\n    control: \"192.0.2.10:2123\"\n" +
				"routes:\n  - imsi_prefix: \"00101\"\n    backend: b1\n"
			_, err := Parse([]byte(y))
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "gtp-c-advertise") {
					t.Fatalf("want gtp-c-advertise error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
