package daemon

// loudroll_test — приёмка G5-1/G5-3 (волна G, нога D; поле v1.19.6:
// exit_devices-семья 1479 строк / ~400 КБ за окно дрейфа + «supervisor:
// <nil>» в verify при живых тиках). Контракты:
//
//   - повтор одного состояния ≥loudRollWindow тиков → первая полная строка
//     + одна свёртка «повторено ×M» на окно (≤1 loud-строки на окно);
//   - честная смена состояния (новая строка/причина) → звучит сразу;
//   - повторный эпизод (после закрытия/ре-арма) → снова звучит полным
//     текстом;
//   - supervisor-вердикт nil-safe: пустой ensure-отчёт + живой штамп тика →
//     «ok:»-строка, never «<nil>»; stale-тики → громко.

import (
	"strconv"
	"strings"
	"testing"
)

// capLog — приёмник строк (отдельно от logcap: счёт по точному вхождению).
type rollLog struct{ lines []string }

func (l *rollLog) add(s string) { l.lines = append(l.lines, s) }

func (l *rollLog) count(sub string) int {
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func (l *rollLog) reset() { l.lines = nil }

func TestLoudRoll_FirstFullThenWindow(t *testing.T) {
	d := &Daemon{}
	lg := &rollLog{}
	const key, msg = "tick:hosttbl", "tun: host-таблица недоступна: ndmc таймаут — конфиг не трогаю"
	d.ksWarnRoll(lg.add, key, msg)
	if lg.count(msg) != 1 {
		t.Fatalf("первое появление: %d строк, want 1 полная: %v", lg.count(msg), lg.lines)
	}
	// повторы внутри окна — тишина
	for i := 0; i < loudRollWindow-1; i++ {
		d.ksWarnRoll(lg.add, key, msg)
	}
	if len(lg.lines) != 1 {
		t.Fatalf("окно глотает не молча: %v", lg.lines)
	}
	// последний повтор окна — свёртка
	d.ksWarnRoll(lg.add, key, msg)
	if lg.count("повторено ×"+strconv.Itoa(loudRollWindow)) != 1 {
		t.Fatalf("нет свёртки ×M на окне: %v", lg.lines)
	}
	if lg.count(msg) != 2 {
		t.Fatalf("loud-строк за окно+свёртку = %d, want 2 (полная + свёртка): %v", lg.count(msg), lg.lines)
	}
	// после свёртки счётчик обнулён — снова окно тишины
	lg.reset()
	for i := 0; i < loudRollWindow-1; i++ {
		d.ksWarnRoll(lg.add, key, msg)
	}
	if len(lg.lines) != 0 {
		t.Fatalf("второе окно не тихо: %v", lg.lines)
	}
}

func TestLoudRoll_StateChangeSoundsInstantly(t *testing.T) {
	d := &Daemon{}
	lg := &rollLog{}
	d.ksWarnRoll(lg.add, "tick:resolve", "tun: сегмент Home — причина A — конфиг не трогаю")
	d.ksWarnRoll(lg.add, "tick:resolve", "tun: сегмент Home — причина B — конфиг не трогаю")
	if len(lg.lines) != 2 {
		t.Fatalf("смена текста под тем же ключом обязана звучать сразу: %v", lg.lines)
	}
	if !strings.Contains(lg.lines[1], "причина B") || strings.Contains(lg.lines[1], "повторено") {
		t.Fatalf("смена состояния свернулась вместо полного рендера: %v", lg.lines)
	}
}

func TestLoudRoll_ClearRearmsRepeatEpisode(t *testing.T) {
	d := &Daemon{}
	lg := &rollLog{}
	d.ksWarnRoll(lg.add, "tick:cfgread", "tun: не читаю конфиг X")
	d.ksWarnRoll(lg.add, "tick:cfgread", "tun: не читаю конфиг X") // тихо
	d.ksClearWarn("tick:cfgread")                                  // состояние ушло
	lg.reset()
	d.ksWarnRoll(lg.add, "tick:cfgread", "tun: не читаю конфиг X") // повторный эпизод
	if len(lg.lines) != 1 || strings.Contains(lg.lines[0], "повторено") {
		t.Fatalf("повторный эпизод обязан звучать полным текстом: %v", lg.lines)
	}
	// ksClearWarnPrefix гасит и roll-щеколду (общая namespace-дисциплина)
	d.ksWarnRoll(lg.add, "bridge-x:dead", "строка семейства")
	lg.reset()
	d.ksWarnRoll(lg.add, "bridge-x:dead", "строка семейства")
	if len(lg.lines) != 0 {
		t.Fatalf("после первого звучания тишина, got: %v", lg.lines)
	}
	d.ksClearWarnPrefix("bridge-x")
	d.ksWarnRoll(lg.add, "bridge-x:dead", "строка семейства")
	if len(lg.lines) != 1 {
		t.Fatalf("clearPrefix не пере-армил roll-щеколду: %v", lg.lines)
	}
}

func TestLoudPass_ReconcileAndRollup(t *testing.T) {
	d := &Daemon{}
	lg := &rollLog{}
	a := `tun: exit_devices: устройство "ghost" не резолвится в host-таблицу/IP`
	b := `tun: exit_devices: устройство "phone" — политика "не задана"`
	// проход 1: обе звучат
	d.ksLoudPass(lg.add, []string{a, b})
	if lg.count(a) != 1 || lg.count(b) != 1 {
		t.Fatalf("первый проход обязан звучать полным списком: %v", lg.lines)
	}
	// проходы 2..window+1: тишина; window-й повтор даёт свёртки
	for i := 0; i < loudRollWindow; i++ {
		d.ksLoudPass(lg.add, []string{a, b})
	}
	if lg.count("повторено ×"+strconv.Itoa(loudRollWindow)) != 2 {
		t.Fatalf("каждая живая сигнатура обязана получить свою свёртку: %v", lg.lines)
	}
	// состояние b ушло (устройство починили): тихо, и следующий эпизод a не
	// трогает
	lg.reset()
	d.ksLoudPass(lg.add, []string{a})
	if len(lg.lines) != 0 {
		t.Fatalf("пропажа состояния обязана молчать: %v", lg.lines)
	}
	if _, ok := d.loudRoll.ep[b]; ok {
		t.Fatalf("ушедшая сигнатура не снята (нет ре-арма): %v", d.loudRoll.ep)
	}
	// повторный эпизод b — снова звучит полным текстом
	d.ksLoudPass(lg.add, []string{a, b})
	if lg.count(b) != 1 || strings.Contains(lg.lines[len(lg.lines)-1], "повторено") {
		t.Fatalf("повторный эпизод обязан звучать снова: %v", lg.lines)
	}
	// пустой проход — весь мир чинится молча
	d.ksLoudPass(lg.add, nil)
	if len(d.loudRoll.ep) != 0 {
		t.Fatalf("пустой проход не закрыл эпизоды: %v", d.loudRoll.ep)
	}
}

// G5-1 интеграция (главный шум поля): тик за тиком с одним нерезолвленным
// exit_devices-именем — ≤1 loud-строки на окно + свёртка ×N.
func TestTunTick_ExitDevices_RollPerWindow(t *testing.T) {
	d, logs, _, _ := ruTickScenario(t, true)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"ghost-laptop"}

	logs.lines = nil
	for i := 0; i < loudRollWindow; i++ { // тики 1..N: полная + тишина
		d.tunTick(logs.add)
	}
	if got := logs.count("не резолвится в host-таблицу/IP"); got != 1 {
		t.Fatalf("за %d тиков одного состояния loud-строк = %d, want 1: %v", loudRollWindow, got, logs.lines)
	}
	// тик N+1: окно закрыто свёрткой ×loudRollWindow
	d.tunTick(logs.add)
	if !logs.has("повторено ×" + strconv.Itoa(loudRollWindow)) {
		t.Fatalf("нет свёртки на закрытии окна: %v", logs.lines)
	}
	// смена состояния (имя починилось — резолвится): строка уходит; следующий
	// тик с новой проблемой звучит сразу. Проверяем ре-арм выключением фантома
	// и включением второго ghost:
	before := len(logs.lines)
	d.cfg.Subscription.RUExit.ExitDevices = []string{"ghost-laptop", "ghost-2"}
	d.tunTick(logs.add)
	if !logs.has(`"ghost-2"`) {
		t.Fatalf("новая сигнатура обязана звучать сразу: %v", logs.lines[before:])
	}
}
