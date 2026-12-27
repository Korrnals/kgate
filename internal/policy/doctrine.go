package policy

// Owner doctrine of deploy-time device policy resolution (26.12, memory card
// 9092bdce): every device follows EXPLICIT > SEGMENT > DEFAULT.
//
//   - an explicit VPN/NO-VPN device declaration stays senior to the segment
//     (the owner's explicit choice is respected);
//   - the "none" sentinel is an UNBIND act (`no ip hotspot host <mac> policy`),
//     not a "keep off VPN" declaration: the unbound host then follows ndm
//     native inheritance — its segment's policy, else the default route table.
//     Pinned by the K7 field act of 25.12: set-none on core-51/Yandex-TV/iPhone
//     put all three on the Home=VPN segment policy;
//   - no segment policy (or the host in no segment) → the default table ("" =
//     no binding; policy-v2 makes that ISP).
//
// Resolvers across the surfaces (daemon exit pre-pass/configgen, deploy, the
// client status screens) MUST go through this function: a raw declared "none"
// consulted as if it were a binding SHADOWS the segment — the U4 field
// evidence k8-G 26.12 (exitDevicePolicy returned "none", the ru-exit pre-pass
// refused the granule with `политика "none"` while ndm itself kept the host on
// the segment VPN). Pure function — the leaf package owns the ndm verb/policy
// vocabulary, every consumer already imports it.

import "strings"

// PolicySource names which leg of the doctrine produced the effective policy
// (loud status/policy reports attribute the resolution instead of guessing).
type PolicySource string

const (
	// SourceExplicit — the device declaration carries an explicit policy
	// (VPN/NO-VPN or another non-empty token); senior to everything.
	SourceExplicit PolicySource = "explicit"
	// SourceSegment — the declaration is none/absent; the host inherits the
	// declared policy of its segment.
	SourceSegment PolicySource = "segment"
	// SourceDefault — no explicit policy and no segment policy: the default
	// route table (effective "" = no binding).
	SourceDefault PolicySource = "default"
)

// ResolveDevicePolicy resolves the effective policy of one device per the
// owner doctrine: explicit > segment > default.
//
//	devDeclared    — RAW declared device policy ("" inherit | VPN | NO-VPN |
//	                 "none" sentinel); never normalized here, the sentinel is
//	                 resolved, not stripped;
//	segmentDeclared — declared policy of the segment the host lives in
//	                 ("" = the segment carries none).
//
// Returns the effective policy in the snapshot space (VPN | NO-VPN | "" =
// default table) and the leg it came from.
func ResolveDevicePolicy(devDeclared, segmentDeclared string) (string, PolicySource) {
	dev := trimPolicyToken(devDeclared)
	seg := trimPolicyToken(segmentDeclared)
	if dev != "" && dev != PolicyNone {
		// explicit declaration stays senior (an unknown non-empty token out of
		// a hand-built struct is still explicit — downstream gates refuse it
		// loudly instead of guessing)
		return dev, SourceExplicit
	}
	if seg != "" {
		return seg, SourceSegment
	}
	return "", SourceDefault
}

// trimPolicyToken — defensive whitespace trim for hand-built declaration
// structs (the yaml parse and Validate() already reject padded values).
func trimPolicyToken(v string) string {
	return strings.TrimSpace(v)
}
