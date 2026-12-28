package deploy

// deploy_standby_race_test — E3-B (волна E, поле 28.12 Netcraze, reinstall
// 13:17 + deploy 12:52): verify standby 0/0 via Proxy0 читал ndm сразу после
// коммита ndm-commands.sh; при маршруте в ctrl: pending (ещё материализуется)
// фиксировался «MISSING» → rc=1 при полностью здоровом финале. Фикс —
// retry-окно (лестница 1/2/4/8 с потолком 8, семья API-first waitDaemonBoot,
// коммит 1e2d35b волны C: «повтор через Ns») с ЧЕСТНЫМ финальным вердиктом:
// за окном нет — красный как раньше (окно задерживает вердикт, не отменяет).

import (
	"strings"
	"testing"
	"time"
)

// zeroStandbyLadder — шов окна: секунды прод-лестницы → нули (вердикт и
// число чтений сохраняются, тест не спит). Возвращает restore.
func zeroStandbyLadder(t *testing.T, n int) func() {
	t.Helper()
	saved := standbyRetryLadder
	ladder := make([]time.Duration, n)
	standbyRetryLadder = ladder
	return func() { standbyRetryLadder = saved }
}

// countStandbyReads — сколько раз verify-скрипт дошёл до транспорта.
func countStandbyReads(tr *fakeTransport) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	n := 0
	for _, s := range tr.scripts {
		if strings.Contains(s, `0.0.0.0/0.*Proxy0`) {
			n++
		}
	}
	return n
}

// standbyNDMRunner — транспорт с живым Proxy0 и настраиваемым респондером
// show ip route (первые fails чтений — MISSING полевой формы, далее — стол).
func standbyNDMRunner(t *testing.T, tr *fakeTransport) *Runner {
	t.Helper()
	r := ndmTestRunner(t, tr)
	r.color = false
	return r
}

// pending→materialized: MISSING на первых чтениях, маршрут появляется в
// окне — деплой ЗЕЛЁНЫЙ (прежде именно этот кейс давал ложный rc=1),
// лестница видна в консоли строками «повтор через».
func TestNDMStandby_PendingThenMaterialized(t *testing.T) {
	restore := zeroStandbyLadder(t, 4)
	defer restore()
	reads := 0
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "Interface: Proxy0\n State: up\n", nil
		}
		if strings.Contains(script, `0.0.0.0/0.*Proxy0`) {
			reads++
			if reads <= 2 {
				return "0/0 via Proxy0 MISSING — таблица политики VPN без дефолта\n", errTestSSH{}
			}
			return "standby default via Proxy0 present (активный дефолт = ISP по приоритетам)", nil
		}
		return "", nil
	}}
	r := standbyNDMRunner(t, tr)
	var out string
	out = captureStdout(t, func() { r.NDM() })
	if r.Failures() != 0 {
		t.Fatalf("transient pending в окне не имеет права красить деплой: failures=%d\n%s", r.Failures(), out)
	}
	if countStandbyReads(tr) != 3 {
		t.Fatalf("материализация на 3-м чтении, а чтений %d (лестница не соблюдается?)", countStandbyReads(tr))
	}
	if !strings.Contains(out, "повтор через") || !strings.Contains(out, "маршрут материализовался в окне") {
		t.Fatalf("консоль не показывает окно материализации (прецедент «повтор через Ns»):\n%s", out)
	}
}

// вечный pending: MISSING на все чтения окна — финальный вердикт КРАСНЫЙ
// ровно одним failures++ (как до окна: честный FAIL не заглушён), стадия
// продолжает, консоль называет окно числом чтений/суммарной паузы.
func TestNDMStandby_EternalPendingStaysRed(t *testing.T) {
	restore := zeroStandbyLadder(t, 3)
	defer restore()
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "Interface: Proxy0\n State: up\n", nil
		}
		if strings.Contains(script, `0.0.0.0/0.*Proxy0`) {
			return "0/0 via Proxy0 MISSING — таблица политики VPN без дефолта\n", errTestSSH{}
		}
		return "", nil
	}}
	r := standbyNDMRunner(t, tr)
	var out string
	out = captureStdout(t, func() { r.NDM() })
	if r.Failures() != 1 {
		t.Fatalf("вечный pending обязан дать ровно один честный FAIL (failures=%d):\n%s", r.Failures(), out)
	}
	if want := len(standbyRetryLadder) + 1; countStandbyReads(tr) != want {
		t.Fatalf("окно исчерпывается ровно %d чтениями, прочитано %d", want, countStandbyReads(tr))
	}
	if !strings.Contains(out, "за окно материализации") || !strings.Contains(out, "таблица политики VPN без дефолта") {
		t.Fatalf("финальная красная строка окна не найдена:\n%s", out)
	}
}

// Маршрут сразу в таблице — окно НЕ вводится: одно чтение, ноль пауз,
// ноль лишних WARN-строк (быстрый путь не деградирует из-за фичи).
func TestNDMStandby_PresentFirstReadNoRetry(t *testing.T) {
	restore := zeroStandbyLadder(t, 3)
	defer restore()
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "Interface: Proxy0\n State: up\n", nil
		}
		if strings.Contains(script, `0.0.0.0/0.*Proxy0`) {
			return "standby default via Proxy0 present (активный дефолт = ISP по приоритетам)", nil
		}
		return "", nil
	}}
	r := standbyNDMRunner(t, tr)
	var out string
	out = captureStdout(t, func() { r.NDM() })
	if r.Failures() != 0 {
		t.Fatalf("живой маршрут красит verify: %d\n%s", r.Failures(), out)
	}
	if countStandbyReads(tr) != 1 {
		t.Fatalf("штатный случай обязан читать один раз, прочитано %d", countStandbyReads(tr))
	}
	if strings.Contains(out, "повтор через") {
		t.Fatalf("повторы на зелёном первом чтении:\n%s", out)
	}
}

// Ошибка транспорта БЕЗ MISSING-маркера — не гонка материализации: окно не
// вводится, честный FAIL как прежде (failures ровно +1, одно чтение).
func TestNDMStandby_TransportErrorNoWindow(t *testing.T) {
	restore := zeroStandbyLadder(t, 3)
	defer restore()
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "Interface: Proxy0\n State: up\n", nil
		}
		if strings.Contains(script, `0.0.0.0/0.*Proxy0`) {
			return "", errTestSSH{}
		}
		return "", nil
	}}
	r := standbyNDMRunner(t, tr)
	captureStdout(t, func() { r.NDM() })
	if r.Failures() != 1 {
		t.Fatalf("честная rc-ошибка без MISSING обязана дать ровно один FAIL, failures=%d", r.Failures())
	}
	if countStandbyReads(tr) != 1 {
		t.Fatalf("окно введено на транспортную ошибку (%d чтений) — не гонку не перекручиваем", countStandbyReads(tr))
	}
}

// Бит-в-бит пин тела verify-скрипта (дооконная форма) и прод-лестницы:
// изменение текста/ступеней требует осознанной правки пина, а не молча.
func TestStandbyVerify_FixedShapes(t *testing.T) {
	if !strings.Contains(standbyVerifyScript, `grep -c "0.0.0.0/0.*Proxy0"`) {
		t.Fatal("потеряна pin-подстрока сверки маршрута (deploy_ndm_test)")
	}
	if !strings.Contains(standbyVerifyScript, standbyMissingVerdict) {
		t.Fatal("MISSING-вердикт не в скрипте — окно нечем отличать от транспорта")
	}
	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second}
	if len(standbyRetryLadder) != len(want) {
		t.Fatalf("лестница изменена (%d ступеней) — обнови пин осознанно", len(standbyRetryLadder))
	}
	for i, d := range want {
		if standbyRetryLadder[i] != d {
			t.Fatalf("ступень %d = %v, хочу %v", i, standbyRetryLadder[i], d)
		}
	}
	if tot := standbyWindowTotal(); tot < 30*time.Second || tot > 45*time.Second {
		t.Fatalf("окно %v вне согласованного диапазона 30–45с", tot)
	}
}
