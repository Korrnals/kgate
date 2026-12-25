package deploy

// Тесты верификации ПОЛНОГО стека после отката (К7-A, лег A-1, P1): класс
// подтверждён 2/2 эпизодами поля — rollback-без-демона 24.12 (7 минут) и
// fallback-вступление 25.12 09:44-12:00: откат отчитался ROLLED BACK, поле
// деградировало (оси vs PRE смерть демона не видели). Ноги лега: (а) демон
// жив (API mTLS), (б) proxy0 up, (в) stack ≠ fallback, (г) dns отвечает;
// bounded retry-start ×2; невыполнимо → громкий ROLLED BACK DEGRADED.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// noStackBootSleep — нулевая пауза ретрай-старта (тесты не ждут бут).
func noStackBootSleep(t *testing.T) {
	t.Helper()
	oldPause, oldSleep := oscStackBootPause, oscStackBootSleep
	oscStackBootPause = 0
	oscStackBootSleep = func(time.Duration) {}
	t.Cleanup(func() { oscStackBootPause, oscStackBootSleep = oldPause, oldSleep })
}

// healthyStack — все четыре ноги лега.
func healthyStack() StackHealth {
	return StackHealth{DaemonAlive: true, Proxy0Up: true, StackMode: "proxy0", DNSOK: true, DNSState: "healthy"}
}

func TestOscRollbackStackVerify_HealthyStack(t *testing.T) {
	noStackBootSleep(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	r.SetStackHealthProbe(func() StackHealth {
		probes++
		return healthyStack()
	})
	steps, degraded := r.oscRollbackStackVerify()
	if len(degraded) != 0 {
		t.Fatalf("живой стек не даёт деградации: %v", degraded)
	}
	if len(steps) != 1 || !steps[0].Confirmed || !strings.Contains(steps[0].Desc, "полного стека") {
		t.Fatalf("живой стек — один подтверждённый шаг: %+v", steps)
	}
	if probes != 1 {
		t.Fatalf("живой стек — ровно одна проба (ретрай не зовётся): %d", probes)
	}
	if ranScriptContaining(tr, "S99kgate start") {
		t.Fatalf("ретрай-старт при живом стеке не зовётся")
	}
}

func TestOscRollbackStackVerify_RetryRecovers(t *testing.T) {
	noStackBootSleep(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	r.SetStackHealthProbe(func() StackHealth {
		probes++
		if probes == 1 {
			return StackHealth{DaemonAlive: false, Detail: "API демона не ответил"} // демон ещё поднимается
		}
		return healthyStack()
	})
	steps, degraded := r.oscRollbackStackVerify()
	if len(degraded) != 0 {
		t.Fatalf("восстановившийся стек не деградация: %v", degraded)
	}
	if !ranScriptContaining(tr, "S99kgate start") {
		t.Fatalf("деградация обязана дать ретрай-старт")
	}
	found := false
	for _, s := range steps {
		if strings.Contains(s.Desc, "ретрай-старт 1/2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("шаг ретрай-старта обязан быть в конверте: %+v", steps)
	}
	if probes != 2 {
		t.Fatalf("восстановление на первом ретрае — две пробы: %d", probes)
	}
}

func TestOscRollbackStackVerify_DegradedAfterRetries(t *testing.T) {
	noStackBootSleep(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.SetStackHealthProbe(func() StackHealth {
		return StackHealth{DaemonAlive: true, Proxy0Up: false, StackMode: "fallback", DNSOK: false, DNSState: "dead(all,since …)"}
	})
	steps, degraded := r.oscRollbackStackVerify()
	if len(degraded) != 1 {
		t.Fatalf("стойкая деградация обязана вернуться причинами: %v", degraded)
	}
	for _, leg := range []string{"proxy0 не поднялся", "stack=fallback", "dns не отвечает"} {
		if !strings.Contains(degraded[0], leg) {
			t.Fatalf("причина деградации обязана назвать ногу %q: %q", leg, degraded[0])
		}
	}
	starts := 0
	for _, s := range tr.scripts {
		if strings.Contains(s, "S99kgate start") {
			starts++
		}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if starts != oscStackRetryStarts {
		t.Fatalf("bounded retry-start ×%d: на диске %d", oscStackRetryStarts, starts)
	}
	if len(steps) < oscStackRetryStarts+2 {
		t.Fatalf("шаги деградации + ретраи + финал обязаны быть в конверте: %+v", steps)
	}
}

func TestOscRollbackStackVerify_NoSeam(t *testing.T) {
	r := ndmTestRunner(t, &fakeTransport{})
	steps, degraded := r.oscRollbackStackVerify()
	if degraded != nil {
		t.Fatalf("сеам не подан — деградации нет (вердикт держат стадии и оси): %v", degraded)
	}
	if len(steps) != 1 || steps[0].Confirmed || !strings.Contains(steps[0].Desc, "сеам пробы стека не подан") {
		t.Fatalf("недоказуемость обязана быть честной нотой: %+v", steps)
	}
}

// Регрессия + стойкая деградация стека → ROLLED BACK DEGRADED (НЕ ROLLED
// BACK): честный вердикт «откат исполнен, стек деградировал», manual обязателен.
func TestOscPostGateVerdict_RolledBackDegraded(t *testing.T) {
	noStackBootSleep(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "config.json.bak"):
			return "restored", nil
		case strings.Contains(script, oscPreMarker):
			return oscPreOutput("interface Proxy0\n state: up", "", true, false), nil
		}
		return "ok\n", nil
	}}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{} // HS пуст, живое пусто — биндинги дома
	r.osc.preAlive = true                // зелёная база egress: красный post = регрессия → откат
	r.SetStackHealthProbe(func() StackHealth {
		return StackHealth{DaemonAlive: false, Detail: "API демона не ответил (диагностический мок)"}
	})
	err := r.OscPostGateVerdict("ось egress: была жива ДО деплоя, гейт туннель не подтвердил", false, osc.VerifyResult{})
	if err == nil {
		t.Fatalf("деградировавший стек обязан дать GateFailure")
	}
	env := r.LastOSC()
	if env == nil || env.Verdict != osc.VerdictRolledBackDegraded {
		t.Fatalf("вердикт обязан быть rolled_back_degraded: %+v", env)
	}
	if !strings.Contains(env.Render(), "ROLLED BACK DEGRADED") {
		t.Fatalf("рендер обязан нести заголовок DEGRADED: %s", env.Render())
	}
	if len(env.Manual) == 0 {
		t.Fatalf("manual обязателен у DEGRADED (§1.3)")
	}
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ошибка обязана быть *DeployGateFailure: %T", err)
	}
}

// Регрессия + ЖИВОЙ стек после отката → обычный ROLLED BACK (DEGRADED не
// появляется) — регресс-тест брифа: rollback при живом стеке не деградирует.
func TestOscPostGateVerdict_HealthyStackStaysRolledBack(t *testing.T) {
	noStackBootSleep(t)
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "config.json.bak"):
			return "restored", nil
		case strings.Contains(script, oscPreMarker):
			return oscPreOutput("interface Proxy0\n state: up", "", true, false), nil
		}
		return "ok\n", nil
	}}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	r.osc.preAlive = true // зелёная база egress: красный post = регрессия → откат
	r.osc.preAxes = osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}}
	r.osc.preAxesKnown = true
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}, Bindings: map[string]string{}}, nil
	})
	r.SetOscEgressProbe(func() bool { return true })
	r.SetStackHealthProbe(func() StackHealth { return healthyStack() })
	err := r.OscPostGateVerdict("ось egress: была жива ДО деплоя, гейт туннель не подтвердил", false, osc.VerifyResult{})
	if err == nil {
		t.Fatalf("красный гейт при зелёной базе обязан дать GateFailure")
	}
	env := r.LastOSC()
	if env == nil || env.Verdict != osc.VerdictRolledBack {
		t.Fatalf("живой стек обязан оставить ROLLED BACK: %+v", env)
	}
}

// Рендер DEGRADED-конверта: заголовок, manual обязателен (пустой = маркер
// нарушения контракта), rc≠0.
func TestRollbackDegradedEnvelopeRender(t *testing.T) {
	env := osc.RollbackDegraded("стек после отката деградировал",
		[]osc.RollStep{{Desc: "config возвращён", Confirmed: true}},
		[]string{"S99kgate start"})
	render := env.Render()
	for _, want := range []string{"=== OSC: ROLLED BACK DEGRADED", "стек после отката деградировал", "S99kgate start"} {
		if !strings.Contains(render, want) {
			t.Fatalf("рендер обязан нести %q: %s", want, render)
		}
	}
	if env.ExitCode() != 1 {
		t.Fatalf("не-зелёный конверт обязан дать rc≠0 (OSC-4)")
	}
	if env.Verdict.String() != "rolled_back_degraded" {
		t.Fatalf("словарь вердикта: %q", env.Verdict.String())
	}
	empty := osc.RollbackDegraded("причина", nil, nil)
	if !strings.Contains(empty.Render(), "контракт OSC-4 нарушен") {
		t.Fatalf("пустой manual у DEGRADED — нарушение контракта, обязано быть громким: %s", empty.Render())
	}
}
