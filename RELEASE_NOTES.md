# kgate v1.13.1 — M1 field fixes (DNS path hardening + cascade waves)

This release makes the official package match what the Ultra M1 deploy
already runs: the router has been living on 1.13.0 + local arm64 fixes —
this train documents and normalizes that state. The headline: the
«3-second DNS» family is cured — the AAAA filter's empty NOERROR now
echoes the question section, so real clients stop discarding the answer
and retransmitting 3×1s (tcpdump-verified: 3.00s → 0.06–0.36s). Tun
activation is unblocked (Bridge0 → br0 resolver fallback), and the dns
verb surface is now accepted by ndm without the unsupported `on` clause.

## Fixed — M1 field blockers (Ultra live-deploy)

- **dns.aaaa: the empty NOERROR echoes the question section** — real
  clients discarded QDCOUNT=0 responses and retransmitted 3×1s; field
  tcpdump proof; the «3s DNS» family is cured (3.00s → 0.06–0.36s).
- **Subnet resolver Bridge0 → br0 fallback** — tun activation was
  blocked on the Keenetic bridge convention; ndm subnets now resolve via
  the kernel br-mapping fallback.
- **dns-proxy tls/https verb: the `on` clause is dropped** — the global
  tls upstream does not support it; parse error[7405602] field-verified
  on 16.12.
- **sing-box dns tls block: `certificate_public_key_pin` dropped** — the
  strict 1.14.4 decoder rejects it (field-verified on M1); protection is
  carried by CA-chain validation, the SPKI pin lives in the ndm shoulder
  and probes.
- **DoT/DoH probe chain-validation / spki gate** — probes without an
  `spki` pin validate the TLS chain: a self-signed/spoofed (MITM)
  certificate no longer passes — the shoulder honestly degrades instead
  of reporting «healthy» through someone else's certificate. Unpinned
  shoulders stay probe-only: no ndm verbs touch the running config; the
  management path is to declare a pin.

## Fixed — cascade-2 fix waves (w1/w2/w4)

- **deploy: declarative `dns.upstreams` bind-stage** — the 1.12.0
  declaration now actually lands in the running config: a structural twin
  of dns.hosts (live-config diff by canonical IDs, only missing bind
  verbs, one save, deterministic ordering; syntax-class error[7405602]
  fails loud through the failures counter). Runs in the ndm stage after
  DNSHosts and before the daemon starts — the declarative base exists
  ahead of the first autonomous remediation round.
- **deploy: proxy0 presence-gate before standby verify**; cleanup verbs
  upgraded, fail-loud gateway and feed gates; `test-scripts` joined the
  verify chain.
- **daemon: spki-gate remediation** (dot/doh shoulders without a pin are
  probe-only and never removed), **ndn probe degraded status** (two
  consecutive failures report `ndnproxy dead` with a WARN log),
  portless dns-proxy tls parses to the RFC 7858 default 853,
  rebuildDNSBlock merge semantics (only servers+final are replaced, other
  dns keys survive).
- **dnsprobe: full chain validation without a pin, DoH redirects
  forbidden.**
- **model: `dns.health.probe_interval` below 5s is rejected** (probe
  rounds wear out ndmc/pty and race remediation against itself).
- **daemon: the poison-flag race is eliminated** — alive is split into a
  pure aliveRead (status path) and a mutating ensure wrapper (wave-4 P3);
  removals-by-managed surface, poisoned log-once and a WARN marker
  (wave-2 micro-fixes).
- **docs: honest DNS-upstreams documentation, the status.dns dictionary,
  drift-reconciliation caveat in dns.md.**

## Verified

All 10 packages green and test-scripts ALL PASS on the bumped toolchain
(the 47aec63 gate run); the M1 deploy on Ultra validated the fixes in the
field: «3s DNS» cured (0.06–0.36s response times), tun activation
unblocked, the regenerated dns verbs accepted by ndm.

This is build-level verification on the pinned toolchains plus the Ultra
(aarch64) field evidence: the mipsle pin go1.24.13 remains
**FIELD-TEST REQUIRED** on KN-1810 (kernel 4.9-ndm-5) — until the KN-1810
field run, mipsle artifacts stay out of production (see Compatibility).

## Compatibility

Patch-level: no new config surface, no breaking changes. Two stricter
validations of already-declared surfaces: `dns.health.probe_interval`
floors at 5s (loud rejection at load time) and DoT/DoH probes without an
spki pin validate the TLS chain (honest degradation at runtime). The
mipsle toolchain pin stays go1.24.13, **FIELD-TEST REQUIRED** on KN-1810
(kernel 4.9-ndm-5): until the KN-1810 field run, mipsle artifacts are not
to be used in production; if go1.24 freezes, the fallback is a documented
known-limitation (LAN-only posture), decision at M1. QUIC-based protocols
(hysteria2/tuic) remain unsupported on 32-bit mips — keep
`subscription.drop_protocols: ["hysteria2","tuic"]`. Rollback as usual:
`git checkout v1.13.0 && make build && ./kgate deploy`, or install the
previous release package.
