# Sponsored-Roaming Breakout Suite — Architecture & Roadmap

This document tracks the architecture, scope, and implementation status of **gtp-proxy** and the broader **Open-Source Sponsored-Roaming Breakout Suite**.

## Vision: Modular Sponsored-Roaming Breakout Kit

MNOs and MVNOs sponsoring outbound or inbound roaming rarely need only a GTP proxy — a complete sponsored-roaming breakout spans data (**S8 GTP**), LTE/4G signaling (**S6a/S6d Diameter**), and 2G/3G signaling & SMS (**SS7 SIGTRAN MAP**), backed by safe configuration management and carrier-grade observability.

This suite is designed as **modular, standalone Go components** so an operator can deploy a single daemon (for example, just `gtp-proxy`) or the full breakout kit while sharing one unified configuration schema, web GUI, pluggable config backend, and monitoring layer:

| Phase | Target | Component / Scope | Status |
|-------|--------|-------------------|--------|
| **Phase 1** | **v0.1** | **GTP Proxy (`S8`)** — Simple (1A/1B) + Full modes, YAML/HTTP hot-reload, Echo/Recovery, FS.20 baseline, Prometheus, packaging & E2E interop | **In Progress** (1/6 merged, #2 open) |
| **Phase 2** | **v0.2** | **Config GUI, Pluggable SQL DB Backends & Monitoring Pack** (+ optional eBPF/XDP GTP-U offload) | Planned |
| **Phase 3** | **v0.3** | **DRA (`S6a`/`S6d` Diameter Routing Agent)** — IMSI-range routing preserving sponsor `Origin-Realm`/`Origin-Host` | Planned |
| **Phase 4** | **v0.4** | **STP / SS7 SIGTRAN MAP Router** — `M3UA`/`SCCP`/`TCAP`/`MAP` IMSI & Global Title routing for 2G/3G roaming and MAP SMS | Planned |

---

## Phase 1 (v0.1 — In Progress): GTP Proxy (`S8`)

### Goals

Build a clean, standalone, carrier-grade open-source **GTPv2-C (3GPP TS 29.274)** and **GTPv1-U (3GPP TS 29.281)** roaming proxy in Go (`wmnsk/go-gtp`) that covers both common S8 home-routed breakout topologies:

1. **Simple Mode** — Route sessions by longest-prefix IMSI and APN while keeping `GTP-U` direct between SGW and PGW:
   - **Mode 1A (Full Passthrough):** Forward `Create Session Request` to the selected PGW without rewriting SGW/PGW F-TEIDs; subsequent C-plane and U-plane flow directly SGW ↔ PGW.
   - **Mode 1B (C-Plane Anchored, U-Plane Direct):** Proxy `GTPv2-C` (rewrite C-TEIDs) so the peer talks to one S8-C IP, while leaving U-plane F-TEIDs untouched so `GTP-U` flows directly SGW ↔ PGW.
2. **Full Mode** — Full back-to-back `GTPv2-C` + `GTPv1-U` proxy:
   - Rewrites both C-plane and U-plane F-TEIDs across the full bearer lifecycle and relays `GTPv1-U` (:2152) in userspace so a single external IP can multiplex multiple backend PGWs.
   - Designed with a clean dataplane interface so v0.2 can add optional eBPF/XDP offload without changing control-plane logic.

### Technical Stack & Standards

- **Language:** Go 1.23+
- **GTP Protocol Library:** `github.com/wmnsk/go-gtp`
- **Standards:** 3GPP TS 29.274 (GTPv2-C), 3GPP TS 29.281 (GTPv1-U), 3GPP TS 23.401 (S8 HR), GSMA FS.20 (GTP Security baseline)
- **Telemetry:** `log/slog` (JSON, PII-masked), Prometheus `/metrics`, `/healthz` / `/readyz`

### v0.1 Milestone Status

| # | Workstream | Issue | Status | Notes |
|---|------------|-------|--------|-------|
| 1 | Scaffold, CLI, YAML Config & Hot-Reload (SIGHUP + HTTP pull) | [#1](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/1) | Merged ([#7](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/pull/7)) | Merged 18 Dec 2026 |
| 2 | GTPv2-C Simple Mode (Mode 1B & Mode 1A) | [#2](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/2) | In Progress ([#8](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/pull/8)) | Open PR — IMSI/APN breakout, direct GTP-U |
| 3 | GTPv2-C Full Mode (TEID Rewrite & Sharded Session Table) | [#3](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/3) | Queued | Full C-plane lifecycle |
| 4 | GTPv1-U Userspace Relay (Full Mode Data Plane) | [#4](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/4) | Queued | :2152 pooled relay + benchmarks |
| 5 | Carrier Hardening (Echo/Recovery, FS.20 Baseline & Metrics) | [#5](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/5) | Queued | Peer health + security controls |
| 6 | Packaging (Docker, systemd, Helm) & E2E Interop CI Harness | [#6](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/issues/6) | Queued | Multi-PGW simulated S8 tests |

---

## Phase 2 (v0.2): Configuration GUI, Pluggable DB Config Backends & Monitoring Pack

Shared control-plane and observability layer usable by `gtp-proxy` first, then reused without modification by the DRA and STP components:

- **Pluggable Configuration Backends:**
  - **YAML file** (default, zero external dependencies, `SIGHUP` / fsnotify reload).
  - **Optional SQL Database Backend** (PostgreSQL, MySQL, and SQLite) with versioned schema migrations, atomic config snapshots, and live polling / change-notification reload for operators integrating directly with BSS/OSS or core subscriber databases.
  - **Generic HTTP Pull Provider** (ETag / versioned JSON polling with fail-safe last-known-good fallback).
- **Configuration Web GUI:**
  - Lightweight, embeddable admin web UI (served from a single binary or standalone container, optional RBAC/OIDC auth).
  - Manage peers, IMSI-prefix / APN / Global Title routing tables, Simple vs. Full mode toggles, and GSMA FS.20 / peer allowlists.
  - Built-in **dry-run route lookup simulator** (test an IMSI/APN/GT against staged rules before applying), change audit log, config diff preview, and safe atomic hot-reload.
- **Monitoring & Observability Pack:**
  - Ready-to-deploy Prometheus scrape configs and Alertmanager alerting rules (peer down, Echo RTT spike, restart-counter change, session-table saturation, FS.20 drop/rate-limit spikes).
  - Prebuilt Grafana dashboards covering active sessions, throughput, per-peer Echo/RTT, restart counters, routing hit/miss breakdown, and FS.20 telemetry.
  - Live peer health overview in the GUI and structured, IMSI-masked JSON logs.
- **GTP Data-Plane & Protocol Enhancements (v0.2):**
  - Optional **eBPF/XDP GTP-U fast-path offload** for 10G+ throughput behind the existing dataplane interface.
  - Optional **GTPv1-C** (3GPP TS 29.060 Gn/Gp) legacy 2G/3G support and DNS NAPTR/SRV peer discovery.

---

## Phase 3 (v0.3): DRA (`S6a`/`S6d` Diameter Routing Agent)

Standalone Go binary sharing the suite's config/DB/GUI/monitoring layer:

- **Protocol & Transport:** RFC 6733 Diameter base protocol + 3GPP TS 29.272 `S6a`/`S6d` over **SCTP (multi-homed)** and **TCP** (with optional TLS).
- **IMSI-Range Routing:** Longest-prefix IMSI routing for `AIR` (318), `ULR` (316), `PUR` (321), `NOR` (323), plus reverse routing for HSS-initiated `CLR` (317), `IDR` (319), `DSR` (320), and `RSR` (322).
- **Sponsor Identity Preservation:** Preserves sponsor `Origin-Realm` / `Origin-Host` toward the IPX while rewriting Hop-by-Hop IDs (preserving End-to-End IDs), appending `Route-Record` AVPs, enforcing fail-closed peer allowlists, and returning `DIAMETER_UNABLE_TO_DELIVER` (3002) when backend HSS paths are down.
- **Automated Testing:** Full unit test suite + containerized Diameter peer ↔ DRA ↔ multi-HSS E2E interop suite in CI.

---

## Phase 4 (v0.4): STP / SS7 SIGTRAN MAP Router (`M3UA`/`SCCP`/`TCAP`/`MAP`)

Standalone Go binary sharing the suite's config/DB/GUI/monitoring layer:

- **Protocol Stack:** SIGTRAN `SCTP` / `M3UA` (RFC 4666) → `SCCP` (ITU-T Q.713, GTT) → `TCAP` → `MAP` (3GPP TS 29.002).
- **Routing & Translation:** IMSI and E.164 / E.214 Global Title Translation (GTT) and routing for 2G/3G roaming (`UpdateLocation`, `SendAuthenticationInfo`, `CancelLocation`, `InsertSubscriberData`) and MAP SMS (`SRI-SM`, `MT-FSM`, `MO-FSM`).
- **Carrier Controls:** Point-code / ASP state tracking, fail-closed peer/GT allowlists, GSMA FS.11/FS.19 signaling screening hooks, and Prometheus link/GTT metrics.
- **Automated Testing:** Full unit test suite + containerized SIGTRAN/MAP simulator ↔ STP ↔ multi-HLR/SMSC E2E interop suite in CI.

---

## Testing & Quality Bar (All Components)

No component or release ships without passing the full automated quality bar in CI:

- **Unit Tests with Race Detector:** `go test -race ./...` across codec, routing, session/transaction state, config reload, and security/allowlist packages.
- **Fuzz & Malformed-Packet Testing:** Go native fuzz targets (`go test -fuzz`) and negative test vectors for truncated, out-of-order, unknown-IE/AVP, and hostile packets.
- **Automated Containerized Protocol Interop Suites:** Multi-peer E2E harnesses running in CI (simulated SGW ↔ GTP Proxy ↔ 2 PGWs; Diameter MME/IPX ↔ DRA ↔ 2 HSSs; SIGTRAN VLR/MSC ↔ STP ↔ 2 HLRs/SMSCs) covering happy path, failover, peer restart, config hot-reload, and security drops.
- **Benchmarks & Leak Checks:** Allocation/throughput benchmarks on packet fast paths and goroutine/memory leak checks under session churn.
