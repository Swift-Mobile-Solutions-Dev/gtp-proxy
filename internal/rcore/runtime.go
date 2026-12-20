package rcore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	rc "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/httpprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// syncInterval is how often provider snapshots are checked for a new version.
const syncInterval = 100 * time.Millisecond

// ErrReadOnly is returned when the active backend cannot persist changes.
var ErrReadOnly = errors.New("rcore: configuration backend is read-only")

// Options configures Start.
type Options struct {
	Mgr    *config.Manager
	Path   string // bootstrap YAML file (the -config flag)
	Log    *slog.Logger
	Getenv func(string) string // defaults to os.Getenv
}

// Runtime owns the roaming-core config provider and the shared-schema store
// behind the Web GUI.
type Runtime struct {
	o       Options
	backend string
	shared  *rc.Store[*rc.Config] // shared-schema view used by the GUI
	base    atomic.Pointer[config.Config]

	health  func() rc.Health // nil when there is no provider
	sqlProv *sqlprovider.Provider
	httpPrv *httpprovider.Provider[*config.Config]
	closeFn func()
}

// Start selects the configured backend, performs its initial load and keeps
// the Manager in sync with it until ctx is cancelled. Providers never replace
// the last-known-good config with an invalid one (fail closed).
func Start(ctx context.Context, o Options) (*Runtime, error) {
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	cur := o.Mgr.Current()
	r := &Runtime{o: o, backend: cur.Config.RoamingCore.Backend, shared: rc.NewStore[*rc.Config](), closeFn: func() {}}
	r.base.Store(cur.Config)

	if r.backend != config.BackendSQL {
		// yaml/http: the GUI sees a projection of the active native config.
		o.Mgr.Subscribe(func(_, n *config.CompiledConfig) { r.project(n) })
		r.project(cur)
	}
	var err error
	switch r.backend {
	case config.BackendSQL:
		o.Mgr.SetExternalSource(true)
		err = r.startSQL(ctx)
	case config.BackendHTTP:
		o.Mgr.SetExternalSource(true)
		err = r.startHTTP(ctx)
	default:
		err = r.startYAML(ctx)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Close stops the provider and releases its resources.
func (r *Runtime) Close() { r.closeFn() }

// Backend returns the active backend name.
func (r *Runtime) Backend() string { return r.backend }

// Shared returns the shared-schema store behind the GUI.
func (r *Runtime) Shared() *rc.Store[*rc.Config] { return r.shared }

// Health reports provider health; ok is false when no provider is running.
func (r *Runtime) Health() (h rc.Health, ok bool) {
	if r.health == nil {
		return rc.Health{}, false
	}
	return r.health(), true
}

// Writable reports whether the GUI may persist changes (sql backend only: the
// shared schema cannot round-trip a gtp-proxy YAML document, so the yaml and
// http views are read-only).
func (r *Runtime) Writable() bool { return r.sqlProv != nil }

// Reload handles SIGHUP for the sql and http backends (the yaml backend is
// reloaded by the Manager itself): sql re-reads the bootstrap file and
// re-applies the database routes; http polls once.
func (r *Runtime) Reload(ctx context.Context) {
	switch {
	case r.sqlProv != nil:
		base, err := config.LoadFile(r.o.Path)
		if err != nil {
			r.o.Log.Error("bootstrap reload rejected; keeping last known-good config", "path", r.o.Path, "error", err)
			r.o.Mgr.ReportReject("file", err)
			return
		}
		r.base.Store(base)
		if err := r.applySQL(r.shared.Load()); err != nil {
			return
		}
	case r.httpPrv != nil:
		if err := r.httpPrv.Poll(ctx); err != nil {
			r.o.Log.Error("config poll failed; keeping last known-good config", "error", err)
		}
	}
}

// project mirrors the native config into the shared store (read model).
func (r *Runtime) project(cc *config.CompiledConfig) {
	if _, err := r.shared.Update(ToShared(cc.Config), []byte(cc.Hash)); err != nil {
		r.o.Log.Warn("config not representable in the shared schema; GUI view is stale", "error", err)
	}
}

func (r *Runtime) startYAML(ctx context.Context) error {
	st := rc.NewStore[*config.Config]()
	// SIGHUP stays with the Manager; the provider adds fsnotify (including
	// ConfigMap symlink swaps) with debounce.
	p := yamlprovider.New(r.o.Path, st, config.Parse, yamlprovider.WithSIGHUP(false), yamlprovider.WithLogger(r.o.Log))
	if err := p.Start(ctx); err != nil {
		return fmt.Errorf("rcore: yaml provider: %w", err)
	}
	r.health, r.closeFn = p.Health, func() { _ = p.Close() }
	var seen uint64
	if s := st.Load(); s != nil {
		seen = s.Version
		if s.Hash != r.o.Mgr.Current().Hash { // file changed between the two loads
			_ = r.o.Mgr.Apply(s.Value, s.Hash, "file")
		}
	}
	go r.watchNative(ctx, st, "file", seen)
	return nil
}

func (r *Runtime) startHTTP(ctx context.Context) error {
	rem := r.base.Load().Reload
	opts := []httpprovider.Option{httpprovider.WithInterval(rem.PollInterval), httpprovider.WithLogger(r.o.Log)}
	if rem.BearerTokenEnv != "" {
		tok := r.o.Getenv(rem.BearerTokenEnv)
		if tok == "" {
			return fmt.Errorf("rcore: env var %s (bearer token) is empty", rem.BearerTokenEnv)
		}
		opts = append(opts, httpprovider.WithBearerToken(tok))
	}
	st := rc.NewStore[*config.Config]()
	decode := func(body []byte, _ string) (*config.Config, error) {
		return config.ParseRemote(body, r.base.Load())
	}
	p, err := httpprovider.New(rem.URL, st, decode, opts...)
	if err != nil {
		return err
	}
	r.httpPrv = p
	r.health, r.closeFn = p.Health, func() { _ = p.Close() }
	// The bootstrap file is already active, so an unreachable source is not
	// fatal: keep serving it and retry until the first successful pull.
	if err := p.Start(ctx); err != nil {
		r.o.Log.Warn("initial config pull failed; serving bootstrap config until the source is reachable", "error", err)
		go func() {
			t := time.NewTicker(rem.PollInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if p.Start(ctx) == nil {
						return
					}
				}
			}
		}()
	}
	go r.watchNative(ctx, st, "http", 0)
	return nil
}

// watchNative applies each new provider snapshot to the Manager and reports
// rejections the provider discarded before they reached it.
func (r *Runtime) watchNative(ctx context.Context, st *rc.Store[*config.Config], source string, seen uint64) {
	errs := st.Errors()
	t := time.NewTicker(syncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if n := st.Errors(); n != errs {
			errs = n
			r.o.Mgr.ReportReject(source, st.LastError())
		}
		if s := st.Load(); s != nil && s.Version != seen {
			seen = s.Version
			_ = r.o.Mgr.Apply(s.Value, s.Hash, source)
		}
	}
}
