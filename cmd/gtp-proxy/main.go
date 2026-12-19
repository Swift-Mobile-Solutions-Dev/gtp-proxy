// Command gtp-proxy is a GTPv2-C / GTPv1-U roaming proxy.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpc"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gtp-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/config.yaml", "path to YAML config file")
	validate := fs.Bool("validate", false, "validate the config file and exit")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "gtp-proxy", version)
		return 0
	}

	log := slog.New(slog.NewJSONHandler(stderr, nil))

	if *validate {
		if _, err := config.LoadFile(*cfgPath); err != nil {
			log.Error("config invalid", "path", *cfgPath, "error", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: OK\n", *cfgPath)
		return 0
	}

	mgr, err := config.NewManager(*cfgPath, log)
	if err != nil {
		log.Error("startup failed", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	cur := mgr.Current().Config
	// The bind address is fixed at startup; reloads change routing, modes and
	// limits only. The engine always runs so a reload that adds a simple-mode
	// route is served without a restart.
	addr, err := net.ResolveUDPAddr("udp", cur.Listeners.GTPC)
	var conn *net.UDPConn
	if err == nil {
		conn, err = net.ListenUDP("udp", addr)
	}
	if err != nil {
		log.Error("gtp-c listen failed", "addr", cur.Listeners.GTPC, "error", err)
		return 1
	}
	eng, err := gtpc.New(conn, gtpc.Options{Config: mgr.Current, Log: log})
	if err != nil {
		log.Error("gtp-c engine failed", "error", err)
		return 1
	}
	go func() {
		if err := eng.Run(ctx); err != nil {
			log.Error("gtp-c engine stopped", "error", err)
		}
	}()

	log.Info("gtp-proxy started", "version", version, "mode", cur.Mode)
	mgr.Run(ctx, hup) // blocks until shutdown; listeners are added in later milestones
	log.Info("shutting down")
	return 0
}
