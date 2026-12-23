package policy

import (
	"strings"
	"testing"
)

// Хост-тесты окна ride-through: чистая модель (захват ЖИВОЙ эффективной
// VPN-принадлежности по классам + стейт-конверт + вербы окна/возврата) без
// ndm/сети — host-независимость (шов-правило 433ae78c). Урок поля 23.12:
// live-биндинг ≠ декларация — сегментно-наследованное устройство (iPhone)
// обязано попасть в окно.

func TestCaptureRideThrough_LiveClasses(t *testing.T) {
	hosts := []Host{
		// association-рендер: эффективный policy: заполнен
		{Hostname: "iphone", MAC: "aa:bb:cc:dd:ee:03", Policy: PolicyVPN, Segment: "Home"},
		// design-рендер: policy пуст, наследование выводится из сегмента
		{Hostname: "tv", MAC: "aa:bb:cc:dd:ee:02", Policy: "", Segment: "Home"},
		// явный NO-VPN перекрывает рендер (приоритет ndm) — не захват
		{Hostname: "builder", MAC: "aa:bb:cc:dd:ee:04", Policy: PolicyNoVPN, Segment: "Home"},
		// NO-VPN сегмент, без биндинга — не захват
		{Hostname: "smart", MAC: "aa:bb:cc:dd:ee:05", Policy: PolicyNoVPN, Segment: "Bridge2"},
		{Hostname: "plug", MAC: "aa:bb:cc:dd:ee:06", Policy: "", Segment: "Bridge2"},
		// без сегмента и без эффективной политики — не захват
		{Hostname: "wired", MAC: "aa:bb:cc:dd:ee:07", Policy: "", Segment: ""},
		// мусор рендера — не верб
		{Hostname: "ghost", MAC: "", Policy: PolicyVPN},
		{Hostname: "junk", MAC: "not-a-mac", Policy: PolicyVPN},
	}
	bindings := map[string]string{
		"aa:bb:cc:dd:ee:01": PolicyVPN,   // явный VPN-биндинг, OFFLINE (нет в hosts)
		"aa:bb:cc:dd:ee:04": PolicyNoVPN, // явный NO-VPN
	}
	segBinds := map[string]string{"Home": PolicyVPN, "Bridge2": PolicyNoVPN}

	got := CaptureRideThrough(hosts, bindings, segBinds)
	want := map[string]string{
		"aa:bb:cc:dd:ee:01": PolicyVPN,  // явный класс (offline покрыт)
		"aa:bb:cc:dd:ee:02": PolicyNone, // сегментное наследование (design-рендер)
		"aa:bb:cc:dd:ee:03": PolicyNone, // эффективный VPN (association-рендер)
	}
	if len(got) != len(want) {
		t.Fatalf("захват = %v, want %v", got, want)
	}
	for mac, class := range want {
		if got[mac] != class {
			t.Fatalf("захват %s = %q, want %q (полный: %v)", mac, got[mac], class, got)
		}
	}
}

// association-рендер с эффективным VPN и БЕЗ сегментного биндинга: живой
// биндинг ≠ декларация — рендер несёт эффективность сам (полевая форма
// 23.12: policy: VPN у iPhone).
func TestCaptureRideThrough_EffectiveWithoutSegment(t *testing.T) {
	got := CaptureRideThrough(
		[]Host{{Hostname: "phone", MAC: "aa:bb:cc:dd:ee:03", Policy: PolicyVPN, Segment: "Home"}},
		map[string]string{}, map[string]string{})
	if got["aa:bb:cc:dd:ee:03"] != PolicyNone {
		t.Fatalf("эффективный VPN association-рендера не захвачен: %v", got)
	}
}

// спящие зарегистрированные (active=false) захватываются: устройство может
// проснуться в окне.
func TestCaptureRideThrough_InactiveCaptured(t *testing.T) {
	got := CaptureRideThrough(
		[]Host{{MAC: "aa:bb:cc:dd:ee:09", Policy: PolicyVPN, Active: false}},
		map[string]string{}, map[string]string{})
	if got["aa:bb:cc:dd:ee:09"] != PolicyNone {
		t.Fatalf("спящий эффективный VPN не захвачен: %v", got)
	}
}

func TestRideThroughCmds(t *testing.T) {
	open, err := RideThroughOpenCmd("aa:bb:cc:dd:ee:01")
	if err != nil || open != "ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN" {
		t.Fatalf("временный верб окна = %q, %v", open, err)
	}
	restore, err := RideThroughRestoreCmd("aa:bb:cc:dd:ee:01", PolicyVPN)
	if err != nil || restore != "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN" {
		t.Fatalf("возврат явного класса = %q, %v", restore, err)
	}
	restore, err = RideThroughRestoreCmd("aa:bb:cc:dd:ee:01", PolicyNone)
	if err != nil || restore != "no ip hotspot host aa:bb:cc:dd:ee:01 policy" {
		t.Fatalf("возврат наследованного класса = %q, %v", restore, err)
	}
	if _, err := RideThroughOpenCmd("evil;rm"); err == nil {
		t.Fatal("мусорный MAC обязан не пройти ndm-барьер")
	}
	if _, err := RideThroughRestoreCmd("aa:bb:cc:dd:ee:01", "evil policy"); err == nil {
		t.Fatal("мусорная политика возврата обязана не пройти ndm-барьер")
	}
}

func TestRideThroughState_Roundtrip(t *testing.T) {
	st := RideThroughState{
		Captured: map[string]string{
			"aa:bb:cc:dd:ee:01": PolicyVPN,
			"aa:bb:cc:dd:ee:03": PolicyNone, // класс v1.18.10: наследование
		},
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
	if got.Captured["aa:bb:cc:dd:ee:01"] != PolicyVPN || got.Captured["aa:bb:cc:dd:ee:03"] != PolicyNone || got.OpenedAt != st.OpenedAt {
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
		"чужая политика":  `{"captured":{"aa:bb:cc:dd:ee:01":"VPN; rm -rf /"}}`,
	} {
		if _, err := ParseRideThroughState([]byte(in)); err == nil {
			t.Fatalf("%s: ParseRideThroughState обязан отказать", name)
		} else if !strings.Contains(err.Error(), "ride-through") {
			t.Fatalf("%s: ошибка без поверхности ride-through: %v", name, err)
		}
	}
}
