package gtpc

import (
	"strconv"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTransactionLimit(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, func(o *Options) {
		o.MaxTransactions = 2
		o.T3 = time.Minute // keep transactions in flight
	})
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	r.pgw.recv()
	r.sgw.send(r.proxy, createReq(2, testIMSI))
	r.pgw.recv()

	// Third request exceeds the cap: dropped silently (no reflection, no forward).
	r.sgw.send(r.proxy, createReq(3, testIMSI))
	if _, ok := r.pgw.recvWithin(150 * time.Millisecond); ok {
		t.Fatal("request over the transaction limit was forwarded")
	}
	if _, ok := r.sgw.recvWithin(50 * time.Millisecond); ok {
		t.Fatal("request over the transaction limit was answered")
	}
	waitFor(t, "drop counter", func() bool { return r.eng.Stats.Dropped.Load() == 1 })
	if got := r.eng.Transactions(); got != 2 {
		t.Fatalf("transactions = %d, want 2", got)
	}
}

func TestTransactionLimitReleasesPendingSession(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, func(o *Options) {
		o.MaxTransactions = 1
		o.T3 = time.Minute
	})
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	r.pgw.recv()
	r.sgw.send(r.proxy, createReq(2, testIMSI))
	waitFor(t, "drop counter", func() bool { return r.eng.Stats.Dropped.Load() == 1 })
	if got := r.eng.Sessions(); got != 1 {
		t.Fatalf("sessions = %d, want 1 (dropped create must release its reservation)", got)
	}
}

func TestDefaultSessionLimit(t *testing.T) {
	for _, tc := range []struct{ configured, want int }{
		{0, DefaultMaxSessions},
		{5, 5},
	} {
		c, err := config.Parse([]byte("mode: simple-1b\nsecurity:\n  max_sessions: " + strconv.Itoa(tc.configured) + "\n" +
			"backends:\n  - name: b1\n    control: \"192.0.2.10:2123\"\n" +
			"routes:\n  - imsi_prefix: \"00101\"\n    backend: b1\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := sessionLimit(config.Compile(c)); got != tc.want {
			t.Errorf("max_sessions %d: limit = %d, want %d", tc.configured, got, tc.want)
		}
	}
}

func TestSessionRemovedWhenDeleteExpires(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, func(o *Options) { o.T3, o.N3 = 40*time.Millisecond, 1 })
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, fwd.Header.SequenceNumber))
	resp := r.sgw.recv()
	top, _ = fteids(t, &message.Generic{IEs: resp.IEs})
	if r.eng.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", r.eng.Sessions())
	}

	// The PGW never answers the Delete; once the transaction expires the
	// session must be released too.
	r.sgw.send(r.proxy, message.NewDeleteSessionRequest(top.TEIDGREKey, 2, ie.NewEPSBearerID(5)))
	waitFor(t, "session removal", func() bool { return r.eng.Sessions() == 0 })
}
