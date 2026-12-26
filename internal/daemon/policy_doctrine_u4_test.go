package daemon

// policy_doctrine_u4_test.go — нога C3/U4 волны C (task:wave-c-v1195,
// план-ID C3): доктрина владельца 26.12 (карточка 9092bdce) «явное > сегмент >
// дефолт» на резолвере политик exit-устройств.
//
// Улика k8-G 26.12: core-51 и Yandex-TV Station с явным "none" в декларации
// (adopt set-none 25.12) получали отказ ru-exit-гранулы `политика "none"` —
// exitDevicePolicy возвращал RAW декларацию, затеняя сегментную политику
// (ndm при этом держал host на сегментном VPN). Фикс: резолв через
// policy.ResolveDevicePolicy; явный none = наследование сегмента.
// Граница ноги: полевые декларации НЕ переписываются (сдвиг поля — при
// следующем деплое/пересборке по новой логике).

import (
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// Таблица резолва exitDevicePolicy: явное > сегмент > дефолт.
func TestExitDevicePolicy_DoctrineTable(t *testing.T) {
	noneMAC := "aa:bb:cc:dd:ee:02"
	build := func(dev, seg string) model.Policies {
		p := model.Policies{}
		if dev != "-" {
			p.Devices = []model.DevicePolicy{{MAC: noneMAC, Policy: dev}}
		}
		if seg != "-" {
			p.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: seg}}
		}
		return p
	}
	cases := []struct {
		name string
		dev  string // "-" = устройства в декларации нет
		seg  string // "-" = сегмента с политикой нет
		want string
	}{
		{"explicit none inherits VPN segment (k8-G fix)", policy.PolicyNone, policy.PolicyVPN, policy.PolicyVPN},
		{"explicit none inherits NO-VPN segment", policy.PolicyNone, policy.PolicyNoVPN, policy.PolicyNoVPN},
		{"explicit none without segment policy = default", policy.PolicyNone, "-", ""},
		{"empty declaration inherits VPN segment", "", policy.PolicyVPN, policy.PolicyVPN},
		{"empty declaration without segment = default", "", "-", ""},
		{"explicit NO-VPN stays senior over VPN segment", policy.PolicyNoVPN, policy.PolicyVPN, policy.PolicyNoVPN},
		{"explicit VPN stays senior", policy.PolicyVPN, policy.PolicyNoVPN, policy.PolicyVPN},
		{"no device entry inherits segment (regression)", "-", policy.PolicyVPN, policy.PolicyVPN},
		{"no device entry, no segment policy = default", "-", "-", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitDevicePolicy(build(tc.dev, tc.seg), noneMAC, "Home"); got != tc.want {
				t.Fatalf("exitDevicePolicy(dev=%q seg=%q) = %q, want %q", tc.dev, tc.seg, got, tc.want)
			}
		})
	}
}

// ГЛАВНЫЙ КЕЙС НОГИ (улика k8-G): устройство с явным none в декларации и
// сегментом в VPN-политике получает ru-exit-гранулу БЕЗ отказа `политика
// "none"` — наследование сегмента по доктрине.
func TestResolveExitDevices_NoneInheritsSegmentVPN(t *testing.T) {
	cfg := exitTestConfig(t, "phone")
	cfg.Policies.Devices = []model.DevicePolicy{
		{MAC: "aa:bb:cc:dd:ee:02", Policy: policy.PolicyNone}, // adopt set-none 25.12
	}
	tbl := policy.ParseHotspot(hotspotRender)
	hosts, macs, warns := resolveExitDeviceHosts(cfg, tbl)
	if len(hosts) != 1 || hosts[0].Name != "phone" {
		t.Fatalf("none-устройство обязано наследовать сегментный VPN и получить гранулу: hosts=%+v warns=%v", hosts, warns)
	}
	if !macs["aa:bb:cc:dd:ee:02"] {
		t.Fatal("MAC none-устройства не попал в множество резолва")
	}
	for _, w := range warns {
		if strings.Contains(w, `"none"`) {
			t.Fatalf("явный none больше не затеняет сегмент — отказ с `политика \"none\"` недопустим: %s", w)
		}
	}
}

// РЕГРЕСС ДОКТРИНЫ: явная NO-VPN декларация устройства остаётся СТАРШЕ
// сегмента — гранула по-прежнему отказывается громко (явный выбор владельца).
func TestResolveExitDevices_ExplicitNoVPNStillRefused(t *testing.T) {
	cfg := exitTestConfig(t, "phone")
	cfg.Policies.Devices = []model.DevicePolicy{
		{MAC: "aa:bb:cc:dd:ee:02", Policy: policy.PolicyNoVPN},
	}
	tbl := policy.ParseHotspot(hotspotRender)
	hosts, _, warns := resolveExitDeviceHosts(cfg, tbl)
	if len(hosts) != 0 {
		t.Fatalf("явное NO-VPN старше сегмента — гранула отказывается: hosts=%+v", hosts)
	}
	found := false
	for _, w := range warns {
		if strings.Contains(w, "NO-VPN") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет громкой строки отказа с политикой устройства: %v", warns)
	}
}
