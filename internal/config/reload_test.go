package config

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func cfgWithRoute(prefix, extra string) string {
	return fmt.Sprintf(`
mode: simple-1a
backends:
  - {name: b, control: "192.0.2.10:2123"}
routes:
  - {imsi_prefix: "%s", backend: b}
%s`, prefix, extra)
}

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReloadFileSwapsAndNotifies(t *testing.T) {
	p := writeCfg(t, cfgWithRoute("00101", ""))
	m, err := NewManager(p, quiet)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var gotOld, gotNew *CompiledConfig
	m.Subscribe(func(o, n *CompiledConfig) { calls++; gotOld, gotNew = o, n })
	before := m.Current()

	if err := os.WriteFile(p, []byte(cfgWithRoute("99999", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.ReloadFile(); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || gotOld != before || gotNew != m.Current() {
		t.Fatalf("subscriber not called correctly: calls=%d", calls)
	}
	if _, ok := m.Current().Matcher.Lookup("999990000000001", ""); !ok {
		t.Error("new route not active")
	}
}

func TestInvalidReloadKeepsLastGood(t *testing.T) {
	p := writeCfg(t, cfgWithRoute("00101", ""))
	m, err := NewManager(p, quiet)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	m.Subscribe(func(_, _ *CompiledConfig) { calls++ })
	good := m.Current()

	for _, body := range []string{"mode: [", cfgWithRoute("abc", ""), ""} {
		os.WriteFile(p, []byte(body), 0o600)
		if err := m.ReloadFile(); err == nil {
			t.Errorf("invalid config %q accepted", body)
		}
		if m.Current() != good {
			t.Fatal("active config changed after invalid reload")
		}
	}
	os.Remove(p)
	if err := m.ReloadFile(); err == nil || m.Current() != good {
		t.Error("missing file should be rejected and keep config")
	}
	if calls != 0 {
		t.Errorf("subscriber called %d times for rejected reloads", calls)
	}
}

func TestNewManagerRejectsInvalid(t *testing.T) {
	if _, err := NewManager(writeCfg(t, "mode: nope"), quiet); err == nil {
		t.Fatal("expected error")
	}
}

// remote serves a config and records the auth header / conditional requests.
type remote struct {
	mu      sync.Mutex
	body    string
	etag    string
	auth    string
	status  int
	hits    int
	notMods int
}

func (r *remote) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits++
	r.auth = req.Header.Get("Authorization")
	if r.status != 0 {
		w.WriteHeader(r.status)
		return
	}
	if r.etag != "" && req.Header.Get("If-None-Match") == r.etag {
		r.notMods++
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.etag != "" {
		w.Header().Set("ETag", r.etag)
	}
	io.WriteString(w, r.body)
}

func (r *remote) set(body, etag string) {
	r.mu.Lock()
	r.body, r.etag = body, etag
	r.mu.Unlock()
}

func pullManager(t *testing.T, srvURL string, interval string) (*Manager, string) {
	t.Helper()
	t.Setenv("GTP_TEST_TOKEN", "s3cret")
	local := cfgWithRoute("00101", fmt.Sprintf(
		"reload:\n  url: %q\n  poll_interval: %s\n  bearer_token_env: GTP_TEST_TOKEN\n", srvURL, interval))
	p := writeCfg(t, local)
	m, err := NewManager(p, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return m, local
}

func TestHTTPPullETagHashAndAuth(t *testing.T) {
	rem := &remote{}
	srv := httptest.NewServer(rem)
	defer srv.Close()
	m, _ := pullManager(t, srv.URL, "1h")

	// The remote doc tries to redirect its own pull URL; it must be ignored.
	v1 := cfgWithRoute("99999", "reload:\n  url: \"http://198.51.100.1/evil\"\n")
	rem.set(v1, `"v1"`)
	changed, err := m.PullOnce(context.Background())
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if rem.auth != "Bearer s3cret" {
		t.Errorf("auth header = %q", rem.auth)
	}
	if _, ok := m.Current().Matcher.Lookup("999990000000001", ""); !ok {
		t.Error("remote route not active")
	}
	if m.Current().Config.Reload.URL != srv.URL {
		t.Errorf("pull url overridden by remote: %q", m.Current().Config.Reload.URL)
	}

	// Same ETag -> 304 -> unchanged.
	if changed, err := m.PullOnce(context.Background()); changed || err != nil || rem.notMods != 1 {
		t.Errorf("etag: changed=%v err=%v 304s=%d", changed, err, rem.notMods)
	}
	// New ETag, identical body -> hash detection says unchanged.
	cur := m.Current()
	rem.set(v1, `"v2"`)
	if changed, err := m.PullOnce(context.Background()); changed || err != nil || m.Current() != cur {
		t.Errorf("hash: changed=%v err=%v", changed, err)
	}
	// Changed body applies.
	rem.set(cfgWithRoute("31015", ""), `"v3"`)
	if changed, _ := m.PullOnce(context.Background()); !changed {
		t.Error("changed body not applied")
	}
}

func TestHTTPPullInvalidRollbackAndErrors(t *testing.T) {
	rem := &remote{}
	srv := httptest.NewServer(rem)
	defer srv.Close()
	m, _ := pullManager(t, srv.URL, "1h")
	good := m.Current()

	rem.set(cfgWithRoute("bad", ""), "")
	if _, err := m.PullOnce(context.Background()); err == nil || m.Current() != good {
		t.Fatalf("invalid remote accepted: %v", err)
	}
	rem.mu.Lock()
	rem.status = http.StatusInternalServerError
	rem.mu.Unlock()
	if _, err := m.PullOnce(context.Background()); err == nil || m.Current() != good {
		t.Fatalf("500 accepted: %v", err)
	}
	t.Setenv("GTP_TEST_TOKEN", "")
	if _, err := m.PullOnce(context.Background()); err == nil {
		t.Fatal("empty bearer token env accepted")
	}
}

func TestPullNotConfigured(t *testing.T) {
	m, _ := NewManager(writeCfg(t, cfgWithRoute("00101", "")), quiet)
	if _, err := m.PullOnce(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

// TestConcurrentReadsDuringSIGHUPAndHTTPReload hammers Current() from many
// goroutines while Run() processes SIGHUPs and HTTP polls. Run with -race.
func TestConcurrentReadsDuringSIGHUPAndHTTPReload(t *testing.T) {
	rem := &remote{}
	srv := httptest.NewServer(rem)
	defer srv.Close()
	m, local := pullManager(t, srv.URL, "5ms")
	path := m.path
	rem.set(cfgWithRoute("99999", ""), "")

	var notified atomic.Int64
	m.Subscribe(func(_, _ *CompiledConfig) { notified.Add(1) })

	ctx, cancel := context.WithCancel(context.Background())
	hup := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() { m.Run(ctx, hup); close(done) }()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var reads atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				cc := m.Current()
				if cc == nil || cc.Matcher == nil {
					t.Error("nil snapshot")
					return
				}
				// Every snapshot must be internally consistent.
				if mt, ok := cc.Matcher.Lookup("001010000000001", ""); ok && mt.Backend == nil {
					t.Error("match with nil backend")
					return
				}
				reads.Add(1)
			}
		}()
	}

	for i := 0; i < 20; i++ {
		body := local
		if i%2 == 1 {
			body = strings.Replace(local, "00101", "31015", 1)
		}
		os.WriteFile(path, []byte(body), 0o600)
		hup <- os.Interrupt // any value triggers a reload
		rem.set(cfgWithRoute(fmt.Sprintf("9999%d", i%10), ""), "")
		time.Sleep(3 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	cancel()
	<-done

	if reads.Load() == 0 || notified.Load() == 0 {
		t.Errorf("reads=%d notified=%d", reads.Load(), notified.Load())
	}
}

func TestRunStopsOnContextCancel(t *testing.T) {
	m, _ := NewManager(writeCfg(t, cfgWithRoute("00101", "")), quiet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx, make(chan os.Signal)); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
}
