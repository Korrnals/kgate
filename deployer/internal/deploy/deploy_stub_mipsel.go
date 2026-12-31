//go:build !kgate_real_payload_mipsel

package deploy

// PayloadMipsel — nil in builds without -tags kgate_real_payload_mipsel:
// this binary carries no mipsel branch. A mipsel router target is then
// refused honestly on the H6 bridge path (payload_arch.go: opkg ipk channel
// advice / `make build-mipsel`), never served the arm64 stack (KN-1810,
// INC-1712 class). The tagged counterpart embeds payload-mipsel.tgz
// (deploy_real_mipsel.go).

// PayloadMipsel — mipsel embed slot (nil = branch absent).
var PayloadMipsel []byte
