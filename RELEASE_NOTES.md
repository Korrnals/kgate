# kgate v1.15.0 — hy2 entry auto-failover, tun MTU + kernel buffers

The daemon learns to switch hy2 entries on its own: declare an ordered
`tun.entry_failover` list and the daemon probes the current entry through
the clash API — three consecutive probe failures (~90 s) confirm the entry
is degraded, rewrite the `server` token in the live sing-box config
atomically, and restart the engine. The field that motivated it: the
primary entry flapped over UDP for two days straight while a manual switch
to the backup worked every time. The tun data-path gets its 1G-tariff prep
wave (integrated tun-tuning line): a `tun.mtu` config field (default 1500 —
byte-for-byte compatibility) and persistent kernel network buffers sized
for QUIC/hy2 windows on the 76 ms RTT path.

## Added

### hy2 entry auto-failover (daemon)

- **`tun.entry_failover`** — an ordered list of hy2 entries (order =
  priority); empty/absent field means the feature is off (byte-for-byte
  compatibility — fillDefaults never writes it). Validation: an
  IP/hostname token charset barrier (no shell metacharacters, no
  host:port forms, no duplicates).
- **Probe and threshold** — the current entry is probed via the clash API
  (hy2-out delay, 5 s query / 6 s client timeout); three consecutive
  failures (~90 s) confirm degradation.
- **Switch** — a token-level rewrite of `server` in the live config.json
  (charset-gated, atomic .new+rename, byte-preserving) plus an engine
  restart, gated by a 60 s cooldown. Stick-to-working: only the current
  entry is probed, there is no auto-return to the first entry (deliberate
  — an entry with a failure tail is not picked up silently).
- **Gates** — empty list = zero activity; a single entry is inert with a
  WARN; a dead engine belongs to the supervisor zone; intent=down and the
  deploy window reset the failure counter; pin coverage after a switch is
  WARN-only (the new entry gets pinned on the next tick).

### Tun tuning: MTU and kernel buffers

- **`tun.mtu`** — MTU of the utkg tun interface; 0/unset = default 1500
  (today's behavior byte-for-byte), range 68..65535 (68 — the minimum
  IP-MTU per RFC 791). Edited through configgen: a hand edit of the live
  config.json is reverted by the daemon regenerator within seconds (the
  MTU 9000 experiment on Ultra arm64 — 1G tariff prep: fewer packets,
  less per-packet overhead).
- **Persistent kernel network buffers** — rmem_max/wmem_max = 16 MB,
  tcp_rmem/tcp_wmem max = 16 MB: QUIC/hy2 window sizing for the 76 ms RTT
  path (gigabit BDP ≈ 9.5 MB, 16 MB = ×1.7 margin; the values match the
  owner's manual field edits). Entware ships no sysctl binary (verified in
  the field) — printf-style verbs write /proc/sys directly; discipline:
  idempotent read-before-write every tick, never lower a value that is
  already at or above the target (manual owner edits and other services
  are not rolled back), fail-loud KGATE_FAIL verbs (log-once, retried on
  the next tick).

## Fixed

- **Failover probe base via clashEndpoints()** (review P1) — the probe
  address is built from the declared clash endpoints, not a hardcoded
  path.
- **Infra-failure vs entry-death classification** (review P2) — an
  unreachable clash API (infrastructure failure of the probe itself) no
  longer counts as entry death: the failover is not tripped by the
  probe's own problems.

## Verified

The integrated line carried its review wave: the entry-failover P1/P2
findings are fixed (probe base, infra-failure classification) and the
tun-tuning line was merged merge-ready before this release. The
`internal/daemon` and `internal/model` suites pass on the release commit.
The release conveyor runs the repo verify chain (go build + shell tests,
including the ipk control/cred-gate asserts) and the sanitized build path
(payload-release before-hook); the sanitized ipk is post-checked for the
HY2_PASSWORD placeholder and the release artifacts are fingerprint-scanned
clean of real credentials before publication.

## Support matrix and supply-chain posture

- **aarch64-3.10** (Entware): Netcraze Ultra / Keenetic arm64 — the
  published ipk and the client/daemon tarballs.
- **mipsel-3.4** (Entware): legacy KN-1810 / MT7621 — the build and its
  sanitize gate run, but the artifacts are NOT published: the go1.24
  runtime on the 4.9-ndm-5 kernel remains FIELD-TEST REQUIRED at KN-1810
  (M1 gate), same posture as v1.14.0.
- Sanitized by construction: built without KGATE_INTERNAL_IPK (the
  cred-gate embeds the examples/etc templates with HY2_PASSWORD
  placeholders; a post-build assert and a fingerprint scan over the
  artifacts confirm zero real credentials).

## Compatibility

MINOR, additive: without `tun.entry_failover` the failover is inert
(byte-for-byte behavior); a single entry is inert with a WARN. `tun.mtu`
defaults to 1500 — exactly today's behavior; out-of-range values are
rejected at parse. The kernel buffer wave only raises values (never
lowers): settings already ≥ 16 MB are left untouched, manual owner edits
survive. Rollback as usual: `git checkout v1.14.0 && make build &&
./kgate deploy`, or install the previous release package.
