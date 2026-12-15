# kgate v1.12.0 — IPv6 dual-stack groundwork (ADR-0002 wave) + DNS resilience

This release lands the ratified ADR-0002 architecture wave — a dual-stack
config schema, a supervisor route engine and a sing-box tun config generator —
in a **dormant** posture: the new config surface parses and validates today,
while the traffic semantics (tun data-path, route engine, KILLSWITCH, v6
axes) activate in phases M1→M3. Without the new options the stack behaves
byte-for-byte as in v1.11.x. The user-visible pieces that work right now are
the DNS-resilience wave (declarative upstreams, per-upstream health monitor
and self-healing remediation — born from the field incident of 15.12 where
ndnproxy's parallel race left the LAN without working DNS) and the
`dns.aaaa` AAAA filter, which fixes LAN clients hanging on
IPv6-preferring resolvers when the router has no global IPv6 route.

## Highlights

- **dns.aaaa AAAA filter (live, opt-in)** — a local DNS forwarder on the
  daemon (UDP+TCP, default listen `:5399`): AAAA-only queries get an empty
  NOERROR, everything else is relayed to the router resolver, so static
  `ip host` zone, cache and upstreams keep working. Two interception
  contours (PREROUTING position-1 plus OUTPUT for router-local processes),
  anti-loop via a pinned upstream source port, fail-open on bind errors,
  per-tick self-restoration and a stop-path shell guard. Enable with
  `dns.aaaa: deny` (or `auto`, which sleeps as deny until the v6 probe
  ships); `""`/`allow` keeps the legacy DNAT forwarding. `status` reports
  the live mode.
- **Declarative DNS upstreams + health monitor + self-healing (live,
  kgate-015)** — every declared upstream is probed independently (ndnproxy
  is a parallel race; its arms do not back each other up), and a
  per-upstream state machine drives idempotent remediation across two ndm
  verb families: `ip name-server` (UDP arm) and dns-proxy tls/https
  upstream (TCP arm). Iron invariants from the field incident 15.12 lesson
  (removing the last upstream killed the whole LAN): replace-before-remove
  confirmed via ndmc, the post-state is always a superset of the non-empty
  healthy set, all-upstreams-unhealthy touches nothing (CRITICAL log,
  fail-current wins over fail-empty), and syntax-class verb rejections fail
  loud instead of silent-skipping. Config: `dns.upstreams` + `dns.health`
  (probe interval 60s, timeout 750ms, degraded 1500ms defaults).
- **Dual-stack config schema (kgate-007)** — `policies.ipv6.mode:
  block|tunnel` with segment→global inheritance, the five-axis segment
  object (policy / ipv6 / protocols / split / ru), per-device overrides,
  `tun.segments` and `tun.kill_switch: strict|backup` (fail-closed default).
  Structural conflicts are rejected at load time.
- **Supervisor route engine (kgate-008)** — v4+v6 routing rules per family
  per segment (priorities 7850/7900/8000, tables 5401–5404), dynamic LAN
  subnets, idempotent rules with a sweep of stale entries, and a manual
  `kgate routes rollback`. Dormant until activation.
- **sing-box tun config-gen + kill-switch chains (kgate-009, kgate-014)** —
  tun-mode config generation with route rules from the five-axis matrix,
  iptables/ip6tables `KILLSWITCH4/6` chains with fail-fast v6 REJECT, and a
  WAN-egress kill REJECT with ndm-fwmark discovery so per-device NO-VPN
  devices stay exempt. Dormant until activation.
- **doctor platform block + new status fields (kgate-010)** — read-only IPv6
  platform diagnostics in `kgate doctor` (ip6tables userland/kernel support,
  Entware `ip` check); the mTLS status payload gains trailing fields `tun`,
  `kill_switch` and `aaaa` — appended at the end of the JSON, so existing
  clients stay compatible.

## Fixed

- The daemon's orphan-process kill on the pidfile-failure path no longer
  swallows kill-delivery errors: the reap is confirmed via the exitCh seam
  before the killed status is claimed, and the reap test assertions are
  deterministic in pod-cgroup environments (where the standard reap path
  silently failed, the environment detector now reports an honest SIGKILL
  delivery failure instead of silence).
- The supervisor's `iptablesOK` check matched the header line of
  `iptables -L` output instead of a chain rule, so a dead SBREDIRECT chain
  looked alive and rules were re-installed on every tick (131 restorations
  per session observed in the field). Parser fixed to read actual rules.
- Five ADR-0002 documentation amendments from the docs cascade (sentinel
  casing, dns.aaaa enum, v6 axis placement, doctor TC-0 scope, symbol
  citations).

## Verified

Full test suite across all 9 packages green, `go test -race` clean;
gofmt and go vet pass; arm64 and mipsle release builds verified on their
pinned toolchains; architecture review closed after two clean fix waves.

## Security

- Toolchain pin go1.27.4 → go1.27.5 closes all six called standard-library
  vulnerabilities (net/http + http2, mime/multipart, encoding/json).
- `golang.org/x/crypto` bumped v0.41.0 → v0.48.0 — the maximum version whose
  go-directive fits this release (v0.49+ requires go1.25, which field-proven
  freezes on the 4.9-ndm-5 kernel; v0.56+ requires go1.26). The nine remaining
  called x/crypto findings are tracked in an accepted-findings manifest
  (justification: mipsle field-pin constraint; revisit 2026-03-15) — the
  security gate fails only on non-manifest findings.
- The mipsle toolchain pin moved go1.23.4 → go1.24.13 (FIELD-TEST REQUIRED on
  KN-1810 / 4.9-ndm-5: field verification required before the mipsle artifact
  is used in production).

## Compatibility

Dormant by default: without a `tun` config section and with the legacy
`dns` settings the runtime behavior is identical to v1.11.x. The AAAA filter
activates only under `dns.aaaa: deny|auto`; env overrides
`KGATE_DNS_AAAA` and `KGATE_DAEMON_DNSFILTER_LISTEN` are available. Rollback:
install the previous release package, or build from source
(`git checkout v1.11.0 && make build && ./kgate deploy`).
