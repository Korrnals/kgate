package client

// policy_shadow_test.go — leg C3/U4 (task:wave-c-v1195): the loud status
// report of the doctrine shadowing state — a device DECLARED "none" whose
// live segment carries a policy (memory card 9092bdce, field evidence k8-G
// 26.12: core-51/Yandex-TV declared none by the 25.12 set-none adopt must be
// REPORTED as segment-inheriting, not silently treated as off-VPN).
// Pure functions only: stdout stays machine-readable, the WARN is a stderr
// block, rc unchanged (writePanelDriftWarn discipline).

import (
	"bytes"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// shadowFixture — k8-G-shaped landscape: Home on VPN; two devices declared
// none (the 25.12 adopt), one explicit VPN (senior, silent), one offline
// declared-none host absent from the table.
func shadowFixture() ([]model.DevicePolicy, []policyHostView, []policySegmentView) {
	devs := []model.DevicePolicy{
		{MAC: "aa:bb:cc:00:00:01", Policy: policy.PolicyNone},
		{MAC: "aa:bb:cc:00:00:02", Policy: policy.PolicyNone},
		{MAC: "aa:bb:cc:00:00:03", Policy: policy.PolicyVPN},
		{MAC: "aa:bb:cc:00:00:04", Policy: policy.PolicyNone}, // offline
	}
	hosts := []policyHostView{
		{Hostname: "core-test", MAC: "aa:bb:cc:00:00:01", Segment: "Home", Policy: ""},
		{Hostname: "tv-test", MAC: "aa:bb:cc:00:00:02", Segment: "Home", Policy: "NO-VPN"},
		{Hostname: "laptop-test", MAC: "aa:bb:cc:00:00:03", Segment: "Home", Policy: "VPN"},
	}
	segs := []policySegmentView{{Name: "Home", Policy: policy.PolicyVPN}}
	return devs, hosts, segs
}

// Table: only declared-none devices on a BOUND segment are reported.
func TestDeclaredNoneShadowRows_Table(t *testing.T) {
	devs, hosts, segs := shadowFixture()
	rows := declaredNoneShadowRows(devs, hosts, segs)
	if len(rows) != 2 {
		t.Fatalf("ожидались 2 строки затенения (none × bound segment), получили %d: %+v", len(rows), rows)
	}
	if rows[0].Hostname != "core-test" || rows[0].Segment != "Home" || rows[0].SegmentPolicy != policy.PolicyVPN {
		t.Fatalf("первая строка неверна: %+v", rows[0])
	}
	if rows[1].MAC != "aa:bb:cc:00:00:02" {
		t.Fatalf("вторая строка неверна: %+v", rows[1])
	}
}

// Boundary cases: unbound segment (default-table leg — no shadowing), segment
// unknown to the table, explicit VPN/NO-VPN and empty declarations — all
// silent.
func TestDeclaredNoneShadowRows_Boundaries(t *testing.T) {
	segs := []policySegmentView{
		{Name: "Home", Policy: policy.PolicyVPN},
		{Name: "Guest", Policy: ""},
	}
	hosts := []policyHostView{
		{Hostname: "a", MAC: "aa:bb:cc:00:00:01", Segment: "Guest", Policy: ""},   // unbound segment
		{Hostname: "b", MAC: "aa:bb:cc:00:00:02", Segment: "Nowhere", Policy: ""}, // unknown segment
		{Hostname: "c", MAC: "aa:bb:cc:00:00:03", Segment: "Home", Policy: ""},    // unbound host on bound segment
	}
	cases := []struct {
		name string
		dev  model.DevicePolicy
		want int
	}{
		{"none on unbound segment is silent", model.DevicePolicy{MAC: "aa:bb:cc:00:00:01", Policy: policy.PolicyNone}, 0},
		{"none in unknown segment is silent", model.DevicePolicy{MAC: "aa:bb:cc:00:00:02", Policy: policy.PolicyNone}, 0},
		{"empty declaration is plain inherit — silent", model.DevicePolicy{MAC: "aa:bb:cc:00:00:03", Policy: ""}, 0},
		{"explicit VPN never reported", model.DevicePolicy{MAC: "aa:bb:cc:00:00:03", Policy: policy.PolicyVPN}, 0},
		{"explicit NO-VPN stays senior and silent", model.DevicePolicy{MAC: "aa:bb:cc:00:00:03", Policy: policy.PolicyNoVPN}, 0},
		{"offline declared-none device is silent here", model.DevicePolicy{MAC: "aa:bb:cc:00:00:09", Policy: policy.PolicyNone}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := declaredNoneShadowRows([]model.DevicePolicy{tc.dev}, hosts, segs)
			if len(rows) != tc.want {
				t.Fatalf("rows = %d, want %d: %+v", len(rows), tc.want, rows)
			}
		})
	}
}

// Render: the WARN block names the doctrine, the device, the segment and the
// keep-off-VPN escape; a clean landscape prints NOTHING (pinned).
func TestWriteShadowWarn_Render(t *testing.T) {
	devs, hosts, segs := shadowFixture()
	rows := declaredNoneShadowRows(devs, hosts, segs)
	var buf bytes.Buffer
	writeShadowWarn(&buf, rows)
	out := buf.String()
	if !strings.Contains(out, "[WARN] явный none в декларации наследует политику сегмента") {
		t.Fatalf("нет доктринального заголовка WARN: %q", out)
	}
	if !strings.Contains(out, "явное > сегмент > дефолт") {
		t.Fatalf("WARN не называет доктрину: %q", out)
	}
	for _, want := range []string{"core-test", "aa:bb:cc:00:00:01", "Home", "VPN", "policy: NO-VPN"} {
		if !strings.Contains(out, want) {
			t.Fatalf("WARN не содержит %q: %q", want, out)
		}
	}
	if strings.Contains(out, "laptop-test") {
		t.Fatalf("явный VPN-девайс попал в WARN затенения: %q", out)
	}
	if strings.Count(out, "\n    • ") != 2 {
		t.Fatalf("ожидались ровно 2 строки устройств: %q", out)
	}

	buf.Reset()
	writeShadowWarn(&buf, nil)
	if buf.Len() != 0 {
		t.Fatalf("чистый ландшафт обязан молчать: %q", buf.String())
	}
}
