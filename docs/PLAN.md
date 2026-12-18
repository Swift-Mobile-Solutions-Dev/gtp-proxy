# gtp-proxy — v0.1 Architecture & Milestone Plan

This document tracks the architecture, scope, and implementation status of **gtp-proxy v0.1**.

## Goals

Build a clean, standalone, carrier-grade open-source **GTPv2-C (3GPP TS 29.274)** and **GTPv1-U (3GPP TS 29.281)** roaming proxy in Go (`wmnsk/go-gtp`) that covers both common S8 home-routed breakout topologies:

1. **Simple Mode** — Route sessions by longest-prefix IMSI and APN while keeping `GTP-U` direct between SGW and PGW:
   - **Mode 1A (Full Passthrough):** Forward `Create Session Request` to the selected PGW without rewriting SGW/PGW F-TEIDs; subsequent C-plane and U-plane flow directly SGW ↔ PGW.
   - **Mode 1B (C-Plane Anchored, U-Plane Direct):** Proxy `GTPv2-C` (rewrite C-TEIDs) so the peer talks to one S8-C IP, while leaving U-plane F-TEIDs untouched so `GTP-U` flows directly SGW ↔ PGW.
2. **Full Mode** — Full back-to-back `GTPv2-C` + `GTPv1-U` proxy:
   - Rewrites both C-plane and U-plane F-TEIDs across the full bearer lifecycle and relays `GTPv1-U` (:2152) in userspace so a single external IP can multiplex multiple backend PGWs.
   - Designed with a clean dataplane interface so v0.2 can add optional eBPF/XDP offload without changing control-plane logic.

## Technical Stack & Standards

- **Language:** Go 1.23+
- **GTP Protocol Library:** `github.com/wmnsk/go-gtp`
- **Standards:** 3GPP TS 29.274 (GTPv2-C), 3GPP TS 29.281 (GTPv1-U), 3GPP TS 23.401 (S8 HR), GSMA FS.20 (GTP Security baseline)
- **Telemetry:** `log/slog` (JSON), Prometheus `/metrics`, `/healthz` / `/readyz`

## v0.1 Milestone Status

| # | Workstream | Issue | Status | Notes |
|---|------------|-------|--------|-------|
| 1 | Scaffold, CLI, YAML Config & Hot-Reload (SIGHUP + HTTP pull) | [#1](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/1) | Merged ([#7](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/pull/7)) | Merged 18 Dec 2026 |
| 2 | GTPv2-C Simple Mode (Mode 1B & Mode 1A) | [#2](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/2) | In Review | `internal/gtpc` engine: IMSI/APN breakout, direct GTP-U, txn table |
| 3 | GTPv2-C Full Mode (TEID Rewrite & Sharded Session Table) | [#3](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/3) | Queued | Full C-plane lifecycle |
| 4 | GTPv1-U Userspace Relay (Full Mode Data Plane) | [#4](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/4) | Queued | :2152 pooled relay + benchmarks |
| 5 | Carrier Hardening (Echo/Recovery, FS.20 Baseline & Metrics) | [#5](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/5) | Queued | Peer health + security controls |
| 6 | Packaging (Docker, systemd, Helm) & E2E Interop CI Harness | [#6](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/6) | Queued | Multi-PGW simulated S8 tests |

## v0.2 Backlog (Post-v0.1)

- eBPF/XDP GTP-U fast-path offload for 10G+ throughput.
- GTPv1-C (3GPP TS 29.060 Gn/Gp) legacy 2G/3G support.
- Dynamic peer discovery / DNS NAPTR/SRV resolution for S8 PGW selection.
