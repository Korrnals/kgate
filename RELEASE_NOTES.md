# kgate v1.13.0 — mipsel legacy as a first-class platform (kgate-016)

This release promotes the mipsel line (KN-1810 and the MT7621 generation)
from "bare binary, advance manually" to a full platform path: a native
pinned sing-box engine, an Entware-correct package, its own opkg feed
channel, and the KN-1810 field lessons baked into the shared stack so a
fresh deploy never hits them again. The aarch64 path is unchanged — the
package control file is byte-identical to the pre-change output.

## Highlights

- **Native sing-box-mipsle (live)** — the pinned official
  `sing-box-1.14.4-linux-mipsle-softfloat` release is downloaded with
  sha256 cross-checked against the GitHub API digest and a real download
  (`sha256sum -c` is a fail-closed gate). Overrides: a field-proven engine
  in `build/sing-box-mipsle.local` takes priority; `SB_SRC=<dir>` is an
  explicit offline source-build fallback (no QUIC) — the checksum pin is
  never bypassed. The old "no prebuilt mipsle binaries exist" belief was
  corrected on 2026-12-15.
- **Parameterized ipk build** — `build-ipk.sh` takes the opkg architecture
  as an argument: the default `aarch64-3.10` output is byte-identical to
  the previous releases, the mipsel legacy token is `mipsel-3.4` (verified
  against the bin.entware.net Packages index). A new final step reads the
  control file BACK from the built .ipk and asserts
  Package/Architecture/Version/Depends/postinst-x — a malformed package
  can no longer leave the build.
- **opkg feed index fix + mipsel feed channel** — the old `ar p` readback
  silently produced EMPTY Package/Version fields in the feed index for
  tar.gz ipks (opkg would refuse them: "file format not recognized"); the
  index builder now reads tar-first with an ar fallback and fails loud on
  an unreadable control. The mipsel channel is served next to the aarch64
  feed (`https://korrnals.github.io/kgate/feed-mipsel/`).
- **KN-1810 field lessons encoded (live, 2026-12-05 install)** — route
  pins go through the default-route gateway (the on-link form blackholed
  the pinned node behind NAT'd uplinks), Proxy0 is raised BEFORE policy
  permits are applied (policies built while Proxy0 was down left VPN
  devices blackholed), a standby default route `0.0.0.0/0 Proxy0`
  (priority 1200) with an inverted final assert, the dead external DNS pin
  dropped (ТСПУ cuts external UDP:53), and `route.auto_detect_interface=false`
  in the sing-box template (the ndm network monitor cannot resolve the
  default interface — vless dials died with EHOSTUNREACH; system routing
  works).
- **Legacy install pointers** — `install.sh` explains the mipsel path on
  legacy architectures instead of a bare unsupported-arch die; the
  mipsel-legacy section lives in docs/admin/alternatives-install.md with
  the ipk/feeder/deployer routes and the differences vs aarch64.

## Security

The toolchain/dependency bump (stdlib go1.27.5, x/crypto v0.48.0 within
the mipsle field-pin constraint) and the accepted-findings manifest
(revisit 2027-03-15) shipped in v1.12.0 — see the v1.12.0 release notes;
nothing is duplicated here.

## Verified

All 10 packages green and `make test-scripts` ALL PASS on the bumped
toolchain (go1.27.5); the aarch64 ipk control is byte-identical to the
pre-change output; the mipsel-3.4 control differs only in Architecture;
S99kgate/ndm-commands.sh inside the package match examples/; the
kgate-015 dns-upstreams block is asserted intact in ndm-commands.sh,
the sing-box template and deploy.go. The release-runner pod canary for
the AppArmor fix: 3/3 PASS (kill_rc=0, reap ≤1ms).

This is build-level verification on the pinned toolchains only, not a
field verification: the mipsle pin go1.24.13 is **FIELD-TEST REQUIRED**
on KN-1810 (kernel 4.9-ndm-5) — until the M1 field run, mipsle
artifacts stay out of production (see Compatibility above;
docs/admin/requirements.md, docs/admin/alternatives-install.md).

## Compatibility

Dormant-free release: no new config surface, no behavioral change on
aarch64. The mipsle toolchain pin moved go1.23.4 → go1.24.13 and is
**FIELD-TEST REQUIRED** on KN-1810 (kernel 4.9-ndm-5): go1.24 in the field
is untested — until the M1 field run, mipsle artifacts are not to be used
in production; if go1.24 freezes, the fallback is a documented
known-limitation (LAN-only posture), decision at M1. QUIC-based protocols
(hysteria2/tuic) remain unsupported on 32-bit mips — keep
`subscription.drop_protocols: ["hysteria2","tuic"]`. Rollback as usual:
`git checkout v1.12.0 && make build && ./kgate deploy`, or install the
previous release package.
