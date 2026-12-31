//go:build kgate_real_payload_mipsel

package deploy

import _ "embed"

// PayloadMipsel is the mipsel deploy payload (kgate mipsle + sing-box mipsle
// + configs) built by `make payload-mipsel` (local/etc — real credentials,
// operator machine only) or `make payload-mipsel-release` (examples/etc —
// sanitized placeholders for the release pipeline, L6/v1.19.8 closing the
// H6 "Known gaps" embed line). Tar members keep the arm64 slot names
// (kgate-arm64/sing-box carry mipsle ELFs — the INC-1712-hygiene contract
// payload_arch.go pins: architecture is read from the ELF, never from the
// member name; do not rename).
//
// Without the tag this var is nil (deploy_stub_mipsel.go) and the deploy/
// reinstall paths refuse a mipsel target honestly (H6 bridge behavior:
// opkg ipk channel / `make build-mipsel`) — building WITH the tag but
// without the tgz on disk is an honest go:embed compile error: run
// `make payload-mipsel` (or payload-mipsel-release) first. The tgz is
// gitignored forever (v1.3.1 incident class).
//
//go:embed payload-mipsel.tgz
var PayloadMipsel []byte
