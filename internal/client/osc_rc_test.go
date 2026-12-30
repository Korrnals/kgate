package client

// rc-маппинг osc-полей ответа (К3, OSC-4): зелёный = 0, словарный не-зелёный
// = 1, поле отсутствует (старый демон) = 0 — прежняя семантика.

import "testing"

func TestOscExitCode_GreenIsZero(t *testing.T) {
	if rc := oscExitCode([]byte(`{"policy":"NO-VPN","osc":"green","osc_report":"✓ PV: bindings — не сломано (OSC-2)"}`)); rc != 0 {
		t.Fatalf("green rc = %d, want 0", rc)
	}
}

func TestOscExitCode_NonGreenIsOne(t *testing.T) {
	for _, osc := range []string{"rolled_back", "rollback_failed"} {
		b := []byte(`{"osc":"` + osc + `","osc_report":"=== OSC: ROLLED BACK ==="}`)
		if rc := oscExitCode(b); rc != 1 {
			t.Fatalf("%s rc = %d, want 1 (OSC-4)", osc, rc)
		}
	}
}

func TestOscExitCode_NoFieldOldDaemonZero(t *testing.T) {
	if rc := oscExitCode([]byte(`{"policy":"VPN","ndmc":"ok"}`)); rc != 0 {
		t.Fatalf("ответ без osc-поля: rc = %d, want 0 (легаси-ветка сохранена)", rc)
	}
	// мусор (не-JSON) больше НЕ легаси-ветка: rc=1 громко (аудит контрактов
	// 1.19.6 P3 — старый пин «мусор → 0» снят карточкой a9903148, см.
	// TestOscExitCode_GarbageLoudOne)
}
