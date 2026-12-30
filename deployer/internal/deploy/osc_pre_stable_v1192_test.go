package deploy

// osc_pre_stable_v1192_test.go — К5-hardening (поле деплоя №1.7): pre-HS
// обязан ждать ПОЛНОТЫ host-таблицы перед снятием HS. Поле: после серии
// рестартов pre-HS снял «биндингов 2» из 6 — bindings-ось отказала
// обоснованно, но деплой обязан был ОТКАЗАТЬСЯ до мутаций. Готовность =
// два последовательных чистых чтения с одинаковым числом ключей; не дождались
// = отказ pre-flight («демон ещё поднимается, повтори позже»), ноль изменений.

import (
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

// oscPreIncomplete / oscPreComplete — неполный (1 ключ) и полный (3 ключа:
// ee:01 VPN явный, ee:02 NO-VPN явный, ee:03 none по наследованию) образцы
// pre-снапшота. Модель поля «2 из 6», уменьшенная до фикстур пакета.
var (
	oscPreIncomplete = oscPreOutput(`!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
!`, `
          interface: Bridge0
             description: "Home"
                  active: yes

                hostname: "laptop"
                     mac: aa:bb:cc:dd:ee:01
                      ip: 192.168.1.10
                  policy:
                   active: yes
`, true, false)
	oscPreComplete = oscPreOutput(depRTCfg, depRTHotspot, true, false)
)

// oscPreSeqRespond — транспорт, отвечающий на pre-скрипт последовательностью
// образцов (по одному на чтение; по исчерпании — по кругу: дребезг
// «неполная↔полная» = модель незавершённого rebuild'а таблицы).
func oscPreSeqRespond(pre []string, reads *int) func(string) (string, error) {
	return func(script string) (string, error) {
		if !strings.Contains(script, oscPreMarker) {
			return "KGATE_CA=absent", nil
		}
		i := *reads
		*reads++
		return pre[i%len(pre)], nil
	}
}

// oscPreStableSeams — сжатые сеансы ожидания: clock тикает 1с на вызов
// (окно 90s живёт), sleep — счётчик.
func oscPreStableSeams(t *testing.T) *[]time.Duration {
	t.Helper()
	oldWin, oldPause := oscPreStabilizeWindow, oscPreStabilizePause
	oscPreStabilizeWindow, oscPreStabilizePause = 90*time.Second, time.Second
	tick := 0
	oscPreClock = func() time.Time { tick++; return time.Unix(0, 0).Add(time.Duration(tick) * time.Second) }
	var sleeps []time.Duration
	oscPreStabilizeSleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	t.Cleanup(func() {
		oscPreStabilizeWindow, oscPreStabilizePause = oldWin, oldPause
		oscPreClock = func() time.Time { return time.Now() }
		oscPreStabilizeSleep = time.Sleep
	})
	return &sleeps
}

// TestOscPreSnapshot_StabilizesOnSecondRead — неполная таблица на первом
// чтении, полная на втором → HS снимается ПОЛНЫМ захватом (+ артефакт с
// полным набором), между чтениями была пауза ожидания.
func TestOscPreSnapshot_StabilizesOnSecondRead(t *testing.T) {
	sleeps := oscPreStableSeams(t)
	reads := 0
	// последовательность: неполная → полная → полная (равные подряд = готово;
	// дальше по кругу не важно — стабилизация вернула образец раньше)
	tr := &fakeTransport{respond: oscPreSeqRespond([]string{oscPreIncomplete, oscPreComplete, oscPreComplete}, &reads)}
	r := ndmTestRunner(t, tr)

	if err := r.OscPreSnapshot(oscDetourConfig(), false); err != nil {
		t.Fatalf("OscPreSnapshot: %v", err)
	}
	if !r.osc.taken {
		t.Fatal("osc.taken обязан быть взведён (таблица стабилизировалась)")
	}
	if reads < 2 {
		t.Fatalf("чтений %d — стабилизация обязана потребовать ≥2 чтений", reads)
	}
	// полный захват фикстур depRTCfg/depRTHotspot = 2 ключа (ee:01 явный VPN,
	// ee:03 none по наследованию; ee:02 NO-VPN в захват ride-through не входит)
	if len(r.osc.bindings) != 2 ||
		r.osc.bindings["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN ||
		r.osc.bindings["aa:bb:cc:dd:ee:03"] != policy.PolicyNone {
		t.Fatalf("HS-захват = %+v, хочу полный (ee:01=VPN, ee:03=none)", r.osc.bindings)
	}
	if len(*sleeps) == 0 {
		t.Fatal("ожидания стабилизации не было — чтения прошли без паузы (поле №1.7: неполный HS прошёл бы)")
	}
	if n := len(tr.uploads); n != 1 {
		t.Fatalf("uploads = %d, хочу 1 (артефакт osc-state)", n)
	}
	snap, err := osc.ParseSnapshot(tr.uploads[0])
	if err != nil {
		t.Fatalf("артефакт не разбирается схемой К1: %v", err)
	}
	if len(snap.Bindings) != 2 {
		t.Fatalf("артефакт несёт %d биндингов, хочу 2 (полный захват)", len(snap.Bindings))
	}
}

// TestOscPreSnapshot_UnstableTable_RefusesBeforeMutations — таблица не
// стабилизируется за окно (дребезг 1↔2 ключей: модель «демон ещё
// поднимается» после серии рестартов, поле №1.7) → отказ pre-flight ДО
// мутаций: ошибка с «демон ещё поднимается», ноль uploads, osc.taken не
// взведён. ГРАНИЦА МЕХАНИЗМА (документирована в шапке oscPreStableRead):
// два РАВНЫХ чтения с неполным числом ключей = легитимный стабильный HS —
// клиентского оракула полноты нет; дребезг/дозревание ловятся, стойко
// стабильный неполный рендер — нет (нужен daemon-side маркер генерации).
func TestOscPreSnapshot_UnstableTable_RefusesBeforeMutations(t *testing.T) {
	oscPreStableSeams(t)
	reads := 0
	tr := &fakeTransport{respond: oscPreSeqRespond([]string{oscPreIncomplete, oscPreComplete}, &reads)}
	r := ndmTestRunner(t, tr)

	err := r.OscPreSnapshot(oscDetourConfig(), false)
	if err == nil || !strings.Contains(err.Error(), "ОТМЕНЁН ДО мутаций") {
		t.Fatalf("нестабильная таблица обязана отказать ДО мутаций: %v", err)
	}
	if !strings.Contains(err.Error(), "не стабилизировалась") || !strings.Contains(err.Error(), "демон ещё поднимается") {
		t.Fatalf("отказ обязан называть причину и совет («повтори позже»): %v", err)
	}
	if len(tr.uploads) != 0 {
		t.Fatalf("ноль uploads при отказе (артефакт osc-state не должен уезжать): %v", tr.scripts)
	}
	if r.osc.taken {
		t.Fatal("osc.taken не взводится при pre-flight отказе")
	}
	if reads < 2 {
		t.Fatalf("чтений %d — окно стабилизации не тянулось (хочу ≥2 попыток)", reads)
	}
}
