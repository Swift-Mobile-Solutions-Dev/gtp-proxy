package backend

import (
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

var t0 = time.Unix(1_700_000_000, 0)

func pool(spec ...string) (*config.Route, []config.PoolMember) {
	// spec entries: "name:priority:weight"
	var pm []config.PoolMember
	for _, s := range spec {
		p := strings.Split(s, ":")
		var prio, w int
		for _, c := range p[1] {
			prio = prio*10 + int(c-'0')
		}
		for _, c := range p[2] {
			w = w*10 + int(c-'0')
		}
		pm = append(pm, config.PoolMember{Backend: &config.Backend{Name: p[0]}, Priority: prio, Weight: w})
	}
	return &config.Route{IMSIPrefix: "00101"}, pm
}

func names(s Selection) string {
	var out []string
	for _, c := range s.Candidates {
		out = append(out, c.Backend.Name)
	}
	return strings.Join(out, ",")
}

func TestSelectPriorityOrder(t *testing.T) {
	h := NewHealth()
	r, p := pool("a:0:1", "b:1:1", "c:2:1")
	if got := names(h.Select(r, p, t0)); got != "a,b,c" {
		t.Fatalf("got %s", got)
	}
}

func TestSelectWeightedRoundRobin(t *testing.T) {
	h := NewHealth()
	r, p := pool("a:0:3", "b:0:1", "z:1:1")
	first := map[string]int{}
	for i := 0; i < 8; i++ {
		s := h.Select(r, p, t0)
		first[s.Candidates[0].Backend.Name]++
		if last := s.Candidates[len(s.Candidates)-1].Backend.Name; last != "z" {
			t.Fatalf("lower priority must stay last, got %s", names(s))
		}
		if len(s.Candidates) != 3 {
			t.Fatal("failover alternatives missing")
		}
	}
	if first["a"] != 6 || first["b"] != 2 {
		t.Fatalf("weights 3:1 over 8 requests gave %v", first)
	}
}

func TestSelectSkipsDownBackends(t *testing.T) {
	h := NewHealth()
	r, p := pool("a:0:1", "b:1:1")
	h.MarkDown("a", 30*time.Second, t0)
	if got := names(h.Select(r, p, t0.Add(time.Second))); got != "b" {
		t.Fatalf("down backend selected: %s", got)
	}
	if h.Up("a", t0.Add(time.Second)) || !h.Up("a", t0.Add(31*time.Second)) {
		t.Fatal("down mark must expire")
	}
	if got := names(h.Select(r, p, t0.Add(31*time.Second))); got != "a,b" {
		t.Fatalf("expired mark: %s", got)
	}
	h.MarkDown("a", time.Hour, t0)
	h.MarkUp("a")
	if got := names(h.Select(r, p, t0)); got != "a,b" {
		t.Fatalf("MarkUp ignored: %s", got)
	}
	// Everything down: fail open rather than refuse service.
	h.MarkDown("a", time.Hour, t0)
	h.MarkDown("b", time.Hour, t0)
	if got := names(h.Select(r, p, t0)); got != "a,b" {
		t.Fatalf("fail-open: %s", got)
	}
}

func TestOCIShedAndReroute(t *testing.T) {
	h := NewHealth()
	r, p := pool("a:0:1", "b:1:1")
	if !h.ObserveOCI("a", 1, 60, 10*time.Second, t0) {
		t.Fatal("OCI rejected")
	}
	if h.Reduction("a", t0) != 60 || h.Reduction("a", t0.Add(11*time.Second)) != 0 {
		t.Fatal("reduction / expiry")
	}
	h.SetRand(func() float64 { return 0.5 }) // 50 < 60: shed
	s := h.Select(r, p, t0)
	if names(s) != "b" || len(s.Shed) != 1 || s.Shed[0] != "a" || s.AllShed {
		t.Fatalf("shed request must be rerouted: %+v", s)
	}
	h.SetRand(func() float64 { return 0.7 }) // 70 >= 60: admitted
	if got := names(h.Select(r, p, t0)); got != "a,b" {
		t.Fatalf("admitted: %s", got)
	}
	// After the validity period the backend is untouched again.
	h.SetRand(func() float64 { return 0 })
	if got := names(h.Select(r, p, t0.Add(11*time.Second))); got != "a,b" {
		t.Fatalf("expired OCI still shedding: %s", got)
	}
}

func TestOCIAllShed(t *testing.T) {
	h := NewHealth()
	r, p := pool("a:0:1")
	h.ObserveOCI("a", 1, 100, time.Minute, t0)
	h.SetRand(func() float64 { return 0.99 })
	if s := h.Select(r, p, t0); !s.AllShed || len(s.Candidates) != 0 {
		t.Fatalf("100%% reduction must shed everything: %+v", s)
	}
}

func TestOCISequenceNumbers(t *testing.T) {
	h := NewHealth()
	h.ObserveOCI("a", 10, 50, time.Minute, t0)
	if h.ObserveOCI("a", 9, 90, time.Minute, t0) || h.ObserveOCI("a", 10, 90, time.Minute, t0) {
		t.Fatal("stale or repeated sequence number applied")
	}
	if !h.ObserveOCI("a", 11, 20, time.Minute, t0) || h.Reduction("a", t0) != 20 {
		t.Fatal("newer OCI ignored")
	}
	// Wrap-around: 1 is newer than 0xffffffff.
	h.ObserveOCI("w", 0xffffffff, 10, time.Minute, t0)
	if !h.ObserveOCI("w", 1, 30, time.Minute, t0) {
		t.Fatal("serial-number wrap not handled")
	}
	// Zero reduction clears shedding but remembers the sequence number.
	h.ObserveOCI("a", 12, 0, time.Minute, t0)
	if h.Reduction("a", t0) != 0 || h.ObserveOCI("a", 12, 80, time.Minute, t0) {
		t.Fatal("clear")
	}
	// Reductions are capped at 100.
	h.ObserveOCI("c", 1, 250, time.Minute, t0)
	if h.Reduction("c", t0) != 100 {
		t.Fatal("cap")
	}
}

func TestStates(t *testing.T) {
	h := NewHealth()
	h.MarkDown("a", time.Minute, t0)
	h.ObserveOCI("b", 1, 40, time.Minute, t0)
	st := h.States([]string{"a", "b"}, t0)
	if st[0].Up || st[0].OCIActive || !st[1].Up || !st[1].OCIActive || st[1].OCIReduction != 40 {
		t.Fatalf("%+v", st)
	}
}
