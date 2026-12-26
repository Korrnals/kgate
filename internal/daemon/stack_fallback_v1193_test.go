package daemon

// Тесты громкого fallback-вступления и автоповышения (К7-A, лег A-1):
// эпизод 25.12 09:44-12:00 — демон автостартовал в окно без tun и 2ч16м жил
// в fallback молча. Ноги лега: статус-поле stack_since + громкая лог-строка
// на вступление + автоповышение (громко; легаси-дом — снятие KGATE_FB).

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// collectLogger — логгер-собиратель для проверок громкости строк.
func collectLogger() (func(string), *[]string) {
	var lines []string
	return func(s string) { lines = append(lines, s) }, &lines
}

func TestStackModeEnterLogsOncePerTransition(t *testing.T) {
	d := New(&model.Config{})
	logger, lines := collectLogger()

	d.stackModeEnter(true, logger) // вступление в FALLBACK — ГРОМКО
	d.stackModeEnter(true, logger) // тот же режим (тик) — no-op
	if got := len(*lines); got != 1 {
		t.Fatalf("вступление в FALLBACK логируется ровно один раз: %d строк (%v)", got, *lines)
	}
	if !strings.Contains((*lines)[0], "ДЕГРАДАЦИЯ") || !strings.Contains((*lines)[0], "FALLBACK") {
		t.Fatalf("строка вступления обязана быть громкой: %q", (*lines)[0])
	}
	m, ok := d.stackMode.Load().(stackModeMark)
	if !ok || !m.fallback {
		t.Fatalf("маркер fallback обязан быть записан: %+v ok=%v", m, ok)
	}
	if _, err := time.Parse(time.RFC3339, m.since); err != nil {
		t.Fatalf("since обязан быть RFC3339: %q (%v)", m.since, err)
	}

	d.stackModeEnter(false, logger) // возврат proxy0 — строка режима
	d.stackModeEnter(false, logger)
	if got := len(*lines); got != 2 {
		t.Fatalf("переход в proxy0 логируется один раз: %d (%v)", got, *lines)
	}
	if d.stackModeSince() == "" {
		t.Fatalf("stackModeSince обязан нести момент режима proxy0")
	}
}

func TestStackModeLeavePromotesLoudAndWithdrawsKGATEFB(t *testing.T) {
	// легаси-дом (tun-секции нет): fallbackApply ставил KGATE_FB — повышение
	// обязано снять правила
	d := New(&model.Config{}) // Tun.Segments пуст → легаси-дом
	logger, lines := collectLogger()
	var scripts []string
	d.shRunFn = func(script string) string {
		scripts = append(scripts, script)
		return "withdrawn"
	}

	d.stackModeLeave(logger) // не был в fallback — no-op
	if len(scripts) != 0 || len(*lines) != 0 {
		t.Fatalf("повышение без fallback — no-op: %v %v", scripts, *lines)
	}

	d.stackModeEnter(true, logger)
	d.stackModeLeave(logger)
	if len(*lines) == 0 || !strings.Contains((*lines)[len(*lines)-1], "АВТОПОВЫШЕНИЕ") {
		t.Fatalf("повышение обязано быть громкой строкой: %v", *lines)
	}
	if !strings.Contains((*lines)[len(*lines)-1], "был с ") {
		t.Fatalf("строка повышения обязана нести «был с <ts>»: %q", (*lines)[len(*lines)-1])
	}
	if len(scripts) != 1 || !strings.Contains(scripts[0], "KGATE_FB") {
		t.Fatalf("легаси-дом: повышение обязано снять KGATE_FB: %v", scripts)
	}
	if m, ok := d.stackMode.Load().(stackModeMark); !ok || m.fallback {
		t.Fatalf("после повышения маркер обязан быть proxy0: %+v ok=%v", m, ok)
	}

	d.stackModeLeave(logger) // повторный тик в proxy0 — no-op
	if len(scripts) != 1 {
		t.Fatalf("повторное повышение не должно звать iptables: %v", scripts)
	}
}

func TestStackModeLeaveTunHouseLoudOnly(t *testing.T) {
	// туннельный дом: маршрутизацию ведёт route-engine — повышение громкое,
	// iptables KGATE_FB не трогается (fallbackApply его и не ставил)
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"home"}
	d := New(cfg)
	logger, lines := collectLogger()
	var scripts []string
	d.shRunFn = func(script string) string {
		scripts = append(scripts, script)
		return "withdrawn"
	}
	d.stackModeEnter(true, logger)
	d.stackModeLeave(logger)
	if len(*lines) == 0 || !strings.Contains((*lines)[len(*lines)-1], "АВТОПОВЫШЕНИЕ") {
		t.Fatalf("повышение в tun-доме обязано быть громким: %v", *lines)
	}
	if len(scripts) != 0 {
		t.Fatalf("tun-дом: KGATE_FB не ставился, снятие не зовётся: %v", scripts)
	}
}

// stack_since в статусе: пары с полем stack (совместимость — новый ключ в
// конце JSON; деградация видна парой «fallback + stack_since»).
func TestStatusStackSinceField(t *testing.T) {
	d := New(&model.Config{})
	d.stackMode.Store(stackModeMark{fallback: true, since: "2026-12-25T09:44:00Z"})
	if got := d.stackModeSince(); got != "2026-12-25T09:44:00Z" {
		t.Fatalf("stackModeSince: %q", got)
	}
	b, err := json.Marshal(Status{Stack: "fallback", StackSince: "2026-12-25T09:44:00Z", OscBudget: "13m0s"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"stack":"fallback"`) || !strings.Contains(s, `"stack_since":"2026-12-25T09:44:00Z"`) {
		t.Fatalf("JSON статуса обязан нести stack + stack_since: %s", s)
	}
	if !strings.HasSuffix(s, `"stack_since":"2026-12-25T09:44:00Z","osc_budget":"13m0s","relay_guard":""}`) {
		// C4b: relay_guard добавлен в КОНЕЦ структуры (та же дисциплина:
		// новые поля — только в хвост, прежние байты не едут)
		t.Fatalf("новые поля — ТОЛЬКО в конце структуры (совместимость клиентов): %s", s)
	}
	if !strings.Contains(s, `"osc_taken_at"`) {
		t.Fatalf("порядок полей: osc_taken_at обязан предшествовать stack_since: %s", s)
	}
}

// Честный бюджет круга toggle (К7-A, лег A-2в): детерминированная сумма
// двух PV × осей × прод-окно + запас — 780s; поле osc_budget статуса несёт
// ровно её (пин байт-совместимости уже держит значение).
func TestToggleOSCBudget_HonestSum(t *testing.T) {
	want := time.Duration(2*len(toggleOSCAxes))*oscPVWindowProd + 60*time.Second
	if got := toggleOSCBudget(); got != want {
		t.Fatalf("toggleOSCBudget = %v, want %v", got, want)
	}
	if want != 13*time.Minute {
		t.Fatalf("честная сумма (2 PV × 6 осей × 60s + запас 60s) = 13m0s, получила %v", want)
	}
}
