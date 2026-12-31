package deploy

// osc_u4_lines_v1192_test.go — К5-hardening п.8 (security F4): U4-авто-
// реставрация деплоя печатает ПОСТРОЧНЫЙ список возвращённых ключей в stdout
// (счётчик для разбора инцидента недостаточен) + строку семантики для
// владельца: панельный снос отличим от инцидентного не будет — реставрируем
// декларацию; несогласен — kgate policy set device <mac> none.

import (
	"strings"
	"testing"

	"kgate/internal/policy"
)

// TestOscInterStageBindings_U4PerKeyLines — U4-реставрация несёт построчные
// строки «U4: <mac> → <класс>» и строку семантики для владельца; none-класс
// (вернувшийся наследованием, без хост-верба) в списке restored НЕ числится.
func TestOscInterStageBindings_U4PerKeyLines(t *testing.T) {
	rt := &oscTestRouter{}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{
		"aa:bb:cc:dd:ee:01": policy.PolicyVPN,
		"aa:bb:cc:dd:ee:03": policy.PolicyNone,
	}
	// живое после NDM: биндингов нет (снос обоих классов)
	rt.pre = oscPreOutput(depRTCfgClear, "", true, false)

	out := captureStdout(t, r.OscInterStageBindings)
	// H7 (v1.19.8, п.4) ре-пин: длинная WARN-строка семантики перенесена
	// (факт/действие через «\n      → »); склейка продолжений обязана
	// побайтно воспроизводить ядро — усиление против прежней сверки одной
	// физической строкой.
	stitched := strings.ReplaceAll(out, "\n      → ", "")
	for _, want := range []string{
		"osc: U4: aa:bb:cc:dd:ee:01 → VPN — восстановлен из HS-захвата",
		"панельный снос отличим от инцидентного не будет — реставрируем декларацию; несогласен — kgate policy set device <mac> none",
	} {
		if !strings.Contains(stitched, want) {
			t.Fatalf("stdout обязан нести %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "osc: U4: aa:bb:cc:dd:ee:03") {
		t.Fatalf("none-класс без хост-верба не числится восстановленным вербом:\n%s", out)
	}
	if !strings.Contains(out, "сохранены (1)") {
		t.Fatalf("итоговая строка обязана нести счётчик восстановленных:\n%s", out)
	}
}
