package client

// policy_shadow.go — loud status/policy report of the owner-doctrine shadowing
// state (memory card 9092bdce, wave-C leg C3/U4, field evidence k8-G 26.12):
// a device DECLARED with the explicit "none" sentinel whose live segment
// carries a policy.
//
// "none" is the UNBIND sentinel (`no ip hotspot host <mac> policy`): per the
// owner doctrine (explicit > segment > default) the device then INHERITS its
// segment's policy — the K7 field act of 25.12 used set-none exactly to put
// core-51/Yandex-TV/iPhone back onto the Home=VPN segment. An owner writing
// "none" while meaning "keep this device off VPN" must see, loudly, that the
// segment policy now governs the device; the explicit keep-off-VPN
// declaration is NO-VPN (which stays senior and is NOT reported here).
//
// Read-only diagnostics on the policy screens: a WARN block on STDERR of
// `kgate policy list` / `kgate policy devices` — stdout stays machine
// readable, rc unchanged (the same discipline as writePanelDriftWarn).

import (
	"fmt"
	"io"
	"os"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// shadowRow — one declared-"none" device whose live segment carries a policy.
type shadowRow struct {
	Hostname      string // host-table display name ("" → "-" in the render)
	MAC           string // lower-normalized, as the host table renders it
	Segment       string // live segment of the host
	SegmentPolicy string // live policy that segment carries
}

// declaredNoneShadowRows — pure join: devices with the RAW declared policy
// "none" whose host-table segment carries a non-empty live policy. Devices
// offline / missing from the host table produce no row here (the daemon exit
// pre-pass and the deploy drift table already refuse and report those loudly).
// Explicit VPN/NO-VPN declarations never match: they are senior by doctrine
// and need no shadowing report.
func declaredNoneShadowRows(devs []model.DevicePolicy, hosts []policyHostView, segs []policySegmentView) []shadowRow {
	segPol := make(map[string]string, len(segs))
	for _, s := range segs {
		segPol[strings.TrimSpace(s.Name)] = strings.TrimSpace(s.Policy)
	}
	hostByMAC := make(map[string]policyHostView, len(hosts))
	for _, h := range hosts {
		if mac := strings.ToLower(strings.TrimSpace(h.MAC)); mac != "" {
			hostByMAC[mac] = h
		}
	}
	rows := make([]shadowRow, 0, len(devs))
	for _, d := range devs {
		if strings.TrimSpace(d.Policy) != policy.PolicyNone {
			continue
		}
		h, ok := hostByMAC[strings.ToLower(strings.TrimSpace(d.MAC))]
		if !ok {
			continue
		}
		sp := segPol[strings.TrimSpace(h.Segment)]
		if sp == "" {
			continue // unbound segment: the device follows the default table — no shadowing
		}
		rows = append(rows, shadowRow{
			Hostname:      h.Hostname,
			MAC:           strings.ToLower(strings.TrimSpace(d.MAC)),
			Segment:       h.Segment,
			SegmentPolicy: sp,
		})
	}
	return rows
}

// writeShadowWarn — the WARN block. Deterministic (rows arrive in declaration
// order); empty rows print NOTHING (a clean landscape is silent — pinned by
// tests). STDOUT stays machine-readable: callers pass os.Stderr.
func writeShadowWarn(w io.Writer, rows []shadowRow) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(w, "[WARN] явный none в декларации наследует политику сегмента (доктрина: явное > сегмент > дефолт; none = снятие привязки, не «исключить из VPN») — устройств: %d:\n", len(rows))
	for _, r := range rows {
		name := r.Hostname
		if strings.TrimSpace(name) == "" {
			name = "-"
		}
		fmt.Fprintf(w, "    • %s (%s) — сегмент %s несёт политику %s: устройство следует ей; явное исключение из VPN декларируется policy: NO-VPN\n",
			name, r.MAC, r.Segment, r.SegmentPolicy)
	}
}

// policyShadowWarn — fetch-free wrapper for the policy screens: pure rows from
// the laptop declaration + the live tables already fetched by the caller.
func policyShadowWarn(devs []model.DevicePolicy, rep policyListReply) {
	writeShadowWarn(os.Stderr, declaredNoneShadowRows(devs, rep.Hosts, rep.Segments))
}
