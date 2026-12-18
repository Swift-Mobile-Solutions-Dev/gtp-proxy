# CLAUDE.md — Repository Engineering Rules

## Overview
`gtp-proxy` is an open-source (Apache 2.0) carrier-grade GTPv2-C & GTPv1-U roaming proxy in Go (`wmnsk/go-gtp`).

## Language & Build Standards
- **Go version:** Go 1.23+.
- **Required checks before opening or updating any PR:**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
- Keep packages clean, idiomatic, and modular (`cmd/`, `internal/`, `pkg/`).
- Keep individual source files concise and focused (target **under ~500 lines** per file; split cohesive helpers when a file grows beyond that).
- Prefer standard library (`log/slog`, `net/netip`, `sync`, `context`) and minimal, well-maintained dependencies (`github.com/wmnsk/go-gtp`, `gopkg.in/yaml.v3`, `github.com/prometheus/client_golang`).

## Concurrency & Performance Hygiene
- All shared state (session tables, peer restart counters, hot-reloaded configs) must be race-free under `go test -race`.
- Use `atomic.Pointer` for lock-free config snapshots on the hot path.
- Avoid per-packet heap allocations in the GTP-U relay hot path (`sync.Pool` for packet buffers).

## Open-Source Hygiene
- This repository is **100% public under Apache 2.0**.
- Never commit private IPs, customer/operator names, credentials, internal URLs, or proprietary schemas. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and test IMSIs (`00101...`, `99999...`) in examples and tests.

## Workflow & Merge Rules
- **NEVER edit `.github/workflows/*`** unless an issue explicitly instructs you to do so.
- Open all pull requests against `main`.
- If a PR is closed, stop immediately — do not reopen or create a duplicate PR.
- Update `docs/PLAN.md` status rows only when asked or when completing a milestone issue.
