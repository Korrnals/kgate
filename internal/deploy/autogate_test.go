package deploy

// Тесты финального автогейта деплоя (v1.18.9 б2, wishlist №2 68a885ef;
// окно бута демона — v1.18.10 L4): PASS / retry-ветка / FAIL-ветка / громкий
// skip staged / skip-отменённый-живым-API — мок-ssh fakeTransport,
// daemonUp/waitUp/probe — сеам-функции. Host-независимость (шов-правило
// 433ae78c): никакой реальной сети/ssh; нулевые паузы (gateProbePause и
// окно бута gateBootPause/gateBootDeadline — сеамы).

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func gateTestRunner(t *testing.T, respond func(script string) (string, error)) *Runner {
	t.Helper()
	old := gateProbePause
	gateProbePause = 0
	oldPause, oldDeadline := gateBootPause, gateBootDeadline
	gateBootPause, gateBootDeadline = 0, 10*time.Millisecond
	t.Cleanup(func() {
		gateProbePause, gateBootPause, gateBootDeadline = old, oldPause, oldDeadline
	})
	tr := &fakeTransport{respond: respond}
	r := ndmTestRunner(t, tr)
	return r
}

// скриптовые маршрутизаторы: по подстроке команды внутри ssh-скрипта.
func respondStack(up bool, rest func(script string) (string, error)) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "KGATE_STACK") {
			if up {
				return "KGATE_STACK=up\n", nil
			}
			return "KGATE_STACK=down\n", nil
		}
		if rest != nil {
			return rest(script)
		}
		return "", nil
	}
}

func respondProxy0(calls *int, first, then string) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "show interface Proxy0") && !strings.Contains(script, "interface Proxy0 up") {
			*calls++
			if *calls == 1 {
				return first, nil
			}
			return then, nil
		}
		return "", nil
	}
}

func toggleCount(r *Runner) int {
	n := 0
	for _, s := range r.ssh.(*fakeTransport).scripts {
		if strings.Contains(s, "interface Proxy0 up") {
			n++
		}
	}
	return n
}

// сеам-константы проб (все три аргумента PostDeployGate — func() bool).
var (
	seamUp   = func() bool { return true }
	seamDown = func() bool { return false }
)

func TestPostDeployGate_Pass(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: up", "state: up")))
	err := r.PostDeployGate(seamUp, seamUp, seamUp)
	if err != nil {
		t.Fatalf("гейт обязан пройти: %v", err)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy0 пробован %d раз, want 1 (без toggle)", proxyCalls)
	}
	if toggleCount(r) != 0 {
		t.Fatal("автотоггл при зелёном гейте недопустим")
	}
}

func TestPostDeployGate_RetryBranch_OneToggle(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: up")))
	probeCalls := 0
	err := r.PostDeployGate(seamUp, seamUp, func() bool { probeCalls++; return true })
	if err != nil {
		t.Fatalf("retry-ветка обязана пройти: %v", err)
	}
	if got := toggleCount(r); got != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 (один ретрай, без шторма)", got)
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2 (до и после toggle)", proxyCalls)
	}
	if probeCalls != 2 {
		t.Fatalf("egress пробован %d раз, want 2 (по одной зелёной попытки на attempt)", probeCalls)
	}
}

func TestPostDeployGate_FailBranch_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: down")))
	err := r.PostDeployGate(seamUp, seamUp, seamDown)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("FAIL-ветка обязана вернуть *DeployGateFailure: %v", err)
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 и затем громкий FAIL", toggleCount(r))
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2", proxyCalls)
	}
	for _, sub := range []string{"kgate status", "kgate toggle on"} {
		if !strings.Contains(err.Error(), sub) {
			t.Fatalf("FAIL-текст без remedy %q: %v", sub, err)
		}
	}
}

// skip легитимен ТОЛЬКО когда staged/partial ДОКАЗАН: движок не несёт туннель
// И API демона не ожил за всё окно бута (v1.18.10 — прежний skip по первой же
// connection refused в окне рестарта глушил гейт целиком, поле deploy 3 23.12).
func TestPostDeployGate_SkipStaged_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(false, respondProxy0(&proxyCalls, "state: up", "state: up")))
	daemonProbes := 0
	if err := r.PostDeployGate(func() bool { daemonProbes++; return false }, seamUp, seamUp); err != nil {
		t.Fatalf("staged-установка не получает вердикт: %v", err)
	}
	if proxyCalls != 0 {
		t.Fatal("skip-ветка трогает proxy0")
	}
	if toggleCount(r) != 0 {
		t.Fatal("skip-ветка делает toggle")
	}
	if daemonProbes < 2 {
		t.Fatalf("окно бута отпробовано %d раз, want ≥2 (retry до дедлайна, не один отказ)", daemonProbes)
	}
}

// фикс поля 23.12: connection refused в окне подъёма демона ≠ staged. Стек ещё
// не несёт туннель, но API ожил во время окна — гейт обязан вердиктить штатно,
// а не скипать (иначе Proxy0 снова ляжет down без единой пробы).
func TestPostDeployGate_BootWindow_RefusesSkipWhenAPIAlive(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(false, respondProxy0(&proxyCalls, "state: up", "state: up")))
	calls := 0
	// первый отказ (бут не начал отдавать соединения), далее API жив
	alive := func() bool { calls++; return calls >= 2 }
	if err := r.PostDeployGate(alive, seamUp, seamUp); err != nil {
		t.Fatalf("оживший в окне API отменяет skip — гейт штатный: %v", err)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy0 пробован %d раз, want 1 (skip отменён, вердикт штатный)", proxyCalls)
	}
}

func TestPostDeployGate_NilSeams_RefusesBeforeActions(t *testing.T) {
	r := gateTestRunner(t, respondStack(true, nil))
	if err := r.PostDeployGate(nil, seamUp, seamUp); err == nil {
		t.Fatal("nil daemonUp обязан отказать ДО действий")
	}
	if err := r.PostDeployGate(seamUp, nil, seamUp); err == nil {
		t.Fatal("nil waitUp обязан отказать ДО действий")
	}
	if err := r.PostDeployGate(seamUp, seamUp, nil); err == nil {
		t.Fatal("nil probe обязан отказать ДО действий")
	}
	for _, s := range r.ssh.(*fakeTransport).scripts {
		if strings.Contains(s, "interface Proxy0 up") || strings.Contains(s, "show interface Proxy0") ||
			strings.Contains(s, "KGATE_STACK") {
			t.Fatalf("отказ по сеамам выпустил ssh-скрипт: %q", s)
		}
	}
}

func TestParseProxy0GateState(t *testing.T) {
	cases := []struct{ out, want string }{
		{"        state: up\n", "up"},
		{"        state: down\n", "down"},
		{"ndm: unable to find Proxy0\n", "missing"},
		{"unsupported interface type Proxy\n", "missing"},
		{"\x1b[K        state: up", "up"}, // ANSI не слепит парсер
		{"", "unknown"},
		{"мусор транспорта", "unknown"},
	}
	for _, c := range cases {
		if got := parseProxy0GateState(c.out); got != c.want {
			t.Fatalf("parseProxy0GateState(%q) = %s, want %s", c.out, got, c.want)
		}
	}
}

// гейт от единичного флапа: 2 зелёных ПОДРЯД; красная между ними сбрасывает стрик.
func TestGateEgress_StreakDiscipline(t *testing.T) {
	seq := []bool{false, true, false, true} // стрик никогда не доезжает до 2
	i := 0
	r := gateTestRunner(t, respondStack(true, nil))
	if r.gateEgress(func() bool { v := seq[i]; i++; return v }) {
		t.Fatal("чередующиеся пробы не дают 2 зелёных подряд — вердикт false")
	}
	if i != len(seq) {
		t.Fatalf("окно проб исчерпано не полностью: %d/%d", i, len(seq))
	}
	seq2 := []bool{false, true, true} // зелёные подряд со 2-й попытки
	i = 0
	if !r.gateEgress(func() bool { v := seq2[i]; i++; return v }) {
		t.Fatal("2 зелёных подряд обязаны дать true")
	}
}

func TestStackRunnable_TransportFailIsFailClosed(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) { return "", errors.New("ssh broken pipe") }}
	r := ndmTestRunner(t, tr)
	if !r.stackRunnable() {
		t.Fatal("сбой транспорта = fail-closed (гейт не скипается молча)")
	}
}
