package rcore

import (
	"context"
	"errors"
	"fmt"
	"time"

	rc "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	// Registers the pgx, mysql and sqlite database/sql drivers.
	_ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers"
)

func (r *Runtime) startSQL(ctx context.Context) error {
	cfg := r.base.Load().RoamingCore.SQL
	dsn := r.o.Getenv(cfg.DSNEnv)
	if dsn == "" {
		return fmt.Errorf("rcore: env var %s (SQL DSN) is empty", cfg.DSNEnv)
	}
	p, err := sqlprovider.Open(cfg.Driver, dsn, r.shared,
		sqlprovider.WithInterval(cfg.PollInterval),
		sqlprovider.WithAutoMigrate(cfg.AutoMigrate),
		sqlprovider.WithLogger(r.o.Log))
	if err != nil {
		return err
	}
	r.sqlProv, r.health, r.closeFn = p, p.Health, func() { _ = p.Close() }

	err = p.Start(ctx)
	if errors.Is(err, sqlprovider.ErrNoSnapshot) {
		// Empty database: publish the bootstrap routing tables as revision 1.
		r.o.Log.Info("sql config store is empty; seeding it from the bootstrap file")
		if _, err = p.Publish(ctx, ToSharedSQL(r.base.Load()), "bootstrap"); err == nil {
			err = p.Start(ctx)
		}
	}
	if err != nil {
		return fmt.Errorf("rcore: sql provider: %w", err)
	}
	// An invalid database snapshot must not start the daemon: fail closed.
	if err := r.applySQL(r.shared.Load()); err != nil {
		return fmt.Errorf("rcore: sql config rejected: %w", err)
	}
	go r.watchSQL(ctx, r.shared.Load().Version)
	return nil
}

// applySQL overlays the database snapshot on the bootstrap config and
// installs the result.
func (r *Runtime) applySQL(s *rc.Snapshot[*rc.Config]) error {
	if s == nil {
		return errors.New("rcore: no sql snapshot")
	}
	c, err := Overlay(r.base.Load(), s.Value)
	if err != nil {
		r.o.Log.Error("sql config rejected; keeping last known-good config", "error", err)
		r.o.Mgr.ReportReject("sql", err)
		return err
	}
	return r.o.Mgr.Apply(c, s.Hash, "sql")
}

func (r *Runtime) watchSQL(ctx context.Context, seen uint64) {
	errs := r.shared.Errors()
	t := time.NewTicker(syncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if n := r.shared.Errors(); n != errs {
			errs = n
			r.o.Mgr.ReportReject("sql", r.shared.LastError())
		}
		if s := r.shared.Load(); s != nil && s.Version != seen {
			seen = s.Version
			_ = r.applySQL(s)
		}
	}
}

// Publish validates cfg as a gtp-proxy routing table and persists it as a new
// SQL revision; the watcher then activates it. It is the GUI's Applier.
func (r *Runtime) Publish(ctx context.Context, cfg *rc.Config, author string) error {
	if r.sqlProv == nil {
		return ErrReadOnly
	}
	if _, err := Overlay(r.base.Load(), cfg); err != nil {
		return err
	}
	_, err := r.sqlProv.Publish(ctx, cfg, author)
	return err
}
