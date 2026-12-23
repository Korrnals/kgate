package deploy

// Тесты финального автогейта деплоя (v1.18.9 б2, wishlist №2 68a885ef):
// PASS / retry-ветка / FAIL-ветка / громкий skip staged — мок-ssh fakeTransport,
// egress — сеам-функции. Host-независимость (шов-правило 433ae78c): никакой
// реальной сети/ssh; нулевая пауза проб (gateProbePause — сеам).

import (
	"errors"
	"strings"
	"testing"
)

func gateTestRunner(t *testing.T, respond func(script string) (string, error)) *Runner {
	t.Helper()
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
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

func TestPostDeployGate_Pass(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: up", "state: up")))
	err := r.PostDeployGate(func() bool { return true }, func() bool { return true })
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
	err := r.PostDeployGate(func() bool { return true }, func() bool { probeCalls++; return true })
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
	err := r.PostDeployGate(func() bool { return true }, func() bool { return false })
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

func TestPostDeployGate_SkipStaged_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(false, respondProxy0(&proxyCalls, "state: up", "state: up")))
	if err := r.PostDeployGate(func() bool { return true }, func() bool { return true }); err != nil {
		t.Fatalf("staged-установка не получает вердикт: %v", err)
	}
	if proxyCalls != 0 {
		t.Fatal("skip-ветка трогает proxy0")
	}
	if toggleCount(r) != 0 {
		t.Fatal("skip-ветка делает toggle")
	}
}

func TestPostDeployGate_NilSeams_RefusesBeforeActions(t *testing.T) {
	r := gateTestRunner(t, respondStack(true, nil))
	if err := r.PostDeployGate(nil, func() bool { return true }); err == nil {
		t.Fatal("nil waitUp обязан отказать ДО действий")
	}
	if err := r.PostDeployGate(func() bool { return true }, nil); err == nil {
		t.Fatal("nil probe обязан отказать ДО действий")
	}
	for _, s := range r.ssh.(*fakeTransport).scripts {
		if strings.Contains(s, "interface Proxy0 up") || strings.Contains(s, "show interface Proxy0") {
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
