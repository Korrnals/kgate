# kgate v1.14.0 — policy drift-diff, netlink route-engine, M1 field hygiene

Per-device policy bindings become first-class: `kgate deploy` now performs
a three-way reconciliation (declaration ↔ baseline ↔ live ndm bindings) and
resolves every drifted row explicitly — keep a manual web-UI edit as-is,
revert to the declaration, or adopt the live state into kgate.yaml. The
route-engine moves off busybox `ip` onto Go netlink (kgate-017) after
busybox table semantics proved dead in the field, and the M1 deploy gets
its hygiene wave: INPUT accept for the tun data-path, a hashlimit
capability gate, daemon log rotation with a quiet relay log sampler,
netlink diagnostics tools (routedump, ruleadd), and a cred-gated one-shot
ipk packaging path for the private feed — the public release train stays
sanitized by construction.

## Added

### Policy drift-diff at deploy

- **Three-way drift model** — declaration (kgate.yaml) ↔ baseline (what
  kgate wrote at the last successful deploy) ↔ live ndm bindings; a pure
  classifier labels every row; baseline and deploy-result are persisted
  as JSON for post-deploy analysis.
- **Drift-aware Policies stage** — `kgate deploy` shows a diff table with
  the BASELINE column and per-row resolution: **keep** (manual edit
  stays), **revert** (back to the declaration), **adopt** (admit the live
  state into kgate.yaml). Bulk flags `--keep-user` /
  `--enforce-declaration` / `--adopt-user` resolve all rows at once;
  outside a terminal (script/cron) the default is keep-user; `--yes`
  silences prompts, and an explicit bulk flag outranks `--yes`. Manual
  edits made in the web UI are not a malfunction — they are owner
  decisions to keep, revert or adopt.
- **Review-wave hardening**: keep survives the baseline sweep, revert
  failures are loud, device MAC keys canonicalize to lowercase at
  baseline parse (hand-written mixed-case keys no longer leave an
  un-swept duplicate), segment names enforce the ndm token charset, verb
  reason truncation is rune-safe (UTF-8), tty detection goes through
  x/term.

### Route-engine on netlink (kgate-017)

- **Route verbs migrate to vishvananda/netlink** — busybox `ip` table
  semantics are dead in the field (M1: empty `ip rule` / `ip route` on
  the 4.9-ndm-5 kernel); route verbs now go through netlink directly.
- **Explicit zero-dst on default/unreachable verbs** — netlink rejects
  Dst-less routes (M1 field fix).
- **routedump and ruleadd** — netlink field diagnostics commands.

### Data-path and field hygiene (M1)

- **INPUT accept for the tun data-path** — the system-stack local
  listener requires it; the M1 root cause is fixed.
- **hashlimit capability gate** — Entware iptables without xt_hashlimit
  failed the DoS batch KGATE_FAIL every tick; without the module the
  connlimit match carries the DoS guard.
- **Daemon log rotation** — `daemon.log_max_mb` (default 50 MB; over the
  threshold the log is truncated to its last 10 MB; a negative value
  disables rotation) plus a 1/100 relay log sampler: per-connection
  relay lines grew kgate.log to 466 MB in a month.

### Packaging

- **One-shot ipk for the private feed** — a cred-embedded build (live
  configs + mTLS certificates) is assembled by hand behind an explicit
  build gate; without the gate the build embeds sanitized templates with
  a WARN and a post-build placeholder assert — the public release train
  never carries real credentials (the v1.3.1 lesson).

## Fixed

- **netlink scan bounds** — an out-of-bounds scan in the netlink read
  path could panic the mipsle build (security cascade wave).
- **`daemon.log_max_mb` clamps at ≥ 12** — a threshold below the 10 MB
  keep-tail would truncate every tick (flash wear); clamped to 12.
- **destroy tty gate via term.IsTerminal** — ModeCharDevice treated
  /dev/null as a terminal too, so a cron-run destroy asked for
  confirmation; `--yes` help names the bulk-flag precedence.

## Verified

The final security cascade (Security / Architecture / QA + Docs legs)
landed on main (5211c0a) with its verdicts applied: the mipsle panic
bound fixed, the ipk cred-gate covered by G0 tests with WARN sanitize
semantics, the log threshold clamp, and the operations.md drift-diff
docs. The release conveyor runs the repo verify chain (go build +
shell tests, including the ipk control/cred-gate asserts) and the
goreleaser build gate (`make verify` + sanitized `payload-release` +
ipk before-hooks) on the release tag; the sanitized ipk is post-checked
for the placeholder marker and the release artifacts are grepped clean
of real credentials before publication.

## Compatibility

MINOR, additive: the drift flags on `kgate deploy` are all optional —
without them a terminal gets per-row prompts and a non-tty run keeps
user edits (scripts keep working unchanged); `--yes` alone silences
prompts. Log rotation is on by default (`daemon.log_max_mb: 50`); set
`-1` to disable, values below 12 clamp to 12 (steady-state truncation
every tick would wear the flash). The route-engine transport change
affects the supervisor's route verbs only; the advertised ndm surface is
unchanged. Rollback as usual: `git checkout v1.13.1 && make build &&
./kgate deploy`, or install the previous release package.
