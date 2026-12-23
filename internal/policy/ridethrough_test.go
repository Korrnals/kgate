package policy

import (
	"strings"
	"testing"
)

// Хост-тесты окна ride-through: чистая модель (выбор VPN-bound устройств +
// стейт-конверт) без ndm/сети — host-независимость (шов-правило 433ae78c).

func TestVPNBoundHosts_HostBindingsOnly(t *testing.T) {
	tbl := Table{Hosts: []Host{
		{Hostname: "laptop", MAC: "aa:bb:cc:dd:ee:01", Policy: PolicyVPN},
		{Hostname: "tv", MAC: "aa:bb:cc:dd:ee:02", Policy: PolicyNoVPN},
		{Hostname: "phone", MAC: "aa:bb:cc:dd:ee:03", Policy: ""}, // unbound = direct
		{Hostname: "ghost", MAC: "", Policy: PolicyVPN},           // без MAC — не верб
		{Hostname: "junk", MAC: "not-a-mac", Policy: PolicyVPN},   // мусор рендера — не верб
	}}
	hosts := VPNBoundHosts(tbl)
	if len(hosts) != 1 {
		t.Fatalf("VPNBoundHosts: got %d hosts, want 1 (%v)", len(hosts), hosts)
	}
	if hosts[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("VPNBoundHosts: отобран %s, want aa:bb:cc:dd:ee:01", hosts[0].MAC)
	}
}

func TestRideThroughState_Roundtrip(t *testing.T) {
	st := RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": PolicyVPN},
		OpenedAt: "2026-12-23T00:00:00Z",
	}
	b, err := MarshalRideThroughState(st)
	if err != nil {
		t.Fatalf("MarshalRideThroughState: %v", err)
	}
	got, err := ParseRideThroughState(b)
	if err != nil {
		t.Fatalf("ParseRideThroughState: %v", err)
	}
	if got.Captured["aa:bb:cc:dd:ee:01"] != PolicyVPN || got.OpenedAt != st.OpenedAt {
		t.Fatalf("roundtrip: %+v", got)
	}
}

func TestRideThroughState_Rejects(t *testing.T) {
	if _, err := MarshalRideThroughState(RideThroughState{Captured: map[string]string{}}); err == nil {
		t.Fatal("пустой стейт обязан не сериализоваться (окно без устройств не открывается)")
	}
	for name, in := range map[string]string{
		"мусор":           "not json",
		"пустой captured": `{"captured":{}}`,
		"чужой MAC":       `{"captured":{"evil;rm":"VPN"}}`,
	} {
		if _, err := ParseRideThroughState([]byte(in)); err == nil {
			t.Fatalf("%s: ParseRideThroughState обязан отказать", name)
		} else if !strings.Contains(err.Error(), "ride-through") {
			t.Fatalf("%s: ошибка без поверхности ride-through: %v", name, err)
		}
	}
}
