package deploy

// Тесты классификации egress-пробы и бюджет-конверта (К7-A, лег A-2):
// полевой факт Т-1А/Т-2 — socks-проба через :1080 принимала прямой ISP-путь
// за «живой egress» после toggle-off → self-revert ×3; rc=143 — тихая смерть
// клиента на 120s при круге 120-130s (конверт несёт честную длительность).

import (
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

var errFakeAxes = errors.New("connection refused (мок: оси не ожили)")

func TestOscRollbackSelfVerify_EgressDirectIsNotAlive(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	r := ndmTestRunner(t, &fakeTransport{})
	r.osc.taken = true
	r.osc.preAlive = true // on-полутакт: pre был жив — ожидаем ТУННЕЛЬ
	r.osc.preAxes = osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}}
	r.osc.preAxesKnown = true
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}, Bindings: map[string]string{}}, nil
	})
	// ПАМЯТЬ: socks-проба отвечает (bool-сеам сказал бы «жив»), но
	// классификатор различает путь: прямой ISP = туннель не несёт трафик
	r.SetOscEgressProbe(func() bool { return true })
	r.SetOscEgressClassify(func() (EgressPath, string) {
		return EgressDirect, "socks exit = прямая база (ISP IP)"
	})
	steps, worse, manual := r.oscRollbackSelfVerify()
	if !worse {
		t.Fatalf("прямой путь при живой pre-базе обязан быть «хуже pre» (класс Т-1А/Т-2): %+v", steps)
	}
	found := false
	for _, m := range manual {
		if strings.Contains(m, "ПРЯМОГО ISP-пути") {
			found = true
		}
	}
	if !found {
		t.Fatalf("manual обязан назвать прямой путь: %v", manual)
	}
}

func TestOscRollbackSelfVerify_EgressTunnelAlive(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	r := ndmTestRunner(t, &fakeTransport{})
	r.osc.taken = true
	r.osc.preAxes = osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}}
	r.osc.preAxesKnown = true
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}, Bindings: map[string]string{}}, nil
	})
	r.SetOscEgressClassify(func() (EgressPath, string) {
		return EgressTunnel, "socks exit = NL, прямая база = ISP"
	})
	steps, worse, manual := r.oscRollbackSelfVerify()
	if worse {
		t.Fatalf("живой egress через туннель — не «хуже pre»: %v %v", worse, manual)
	}
	if len(steps) == 0 || !strings.Contains(steps[0].Desc, "вернулся в pre") {
		t.Fatalf("живой стек обязан дать честный шаг возврата: %+v", steps)
	}
}

// Off-полутакт (pre не был жив): egress-ось SUSPENDED — классификация не
// даёт голоса ни в какую сторону, честная нота.
func TestOscRollbackSelfVerify_EgressSuspendedOnOffHalfPhase(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	r := ndmTestRunner(t, &fakeTransport{})
	r.osc.taken = true
	r.osc.preAlive = false // off-полутакт: pre не был жив
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true, Detail: "state: up"}, Bindings: map[string]string{}}, nil
	})
	calls := 0
	r.SetOscEgressClassify(func() (EgressPath, string) {
		calls++
		return EgressDead, "canary не ответил"
	})
	steps, worse, _ := r.oscRollbackSelfVerify()
	if worse {
		t.Fatalf("off-полутакт: suspend оси egress не даёт голоса регрессии: %v", steps)
	}
	if calls == 0 {
		t.Fatalf("проба вызывается (нота несёт факт), но голоса не даёт")
	}
	found := false
	for _, s := range steps {
		if strings.Contains(s.Desc, "suspended") {
			found = true
		}
	}
	if !found {
		t.Fatalf("suspend обязан быть честной нотой в шагах: %+v", steps)
	}
}

// Bool-сеам без классификатора — прежнее поведение (регресс-тест обратной
// совместимости старых вызывающих).
func TestOscRollbackSelfVerify_BoolSeamUnchanged(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	r := ndmTestRunner(t, &fakeTransport{})
	r.osc.taken = true
	r.osc.preAlive = true
	r.SetOscAxesFn(func() (osc.Snapshot, error) { return osc.Snapshot{}, errFakeAxes })
	r.SetOscEgressProbe(func() bool { return false })
	steps, worse, _ := r.oscRollbackSelfVerify()
	if !worse {
		t.Fatalf("bool-сеам: мёртвый egress при живой базе = хуже pre: %v", steps)
	}

	r2 := ndmTestRunner(t, &fakeTransport{})
	r2.osc.taken = true
	r2.osc.preAlive = true
	r2.SetOscAxesFn(func() (osc.Snapshot, error) { return osc.Snapshot{}, errFakeAxes })
	r2.SetOscEgressProbe(func() bool { return true })
	_, worse2, _ := r2.oscRollbackSelfVerify()
	if worse2 {
		t.Fatalf("bool-сеам: живой egress — не хуже pre (прежнее поведение)")
	}
}

// Бюджет-конверт: зелёный конверт деплоя несёт ожидаемую длительность + строку
// «вердикт будет в kgate status поле osc» (лег A-2в).
func TestDeployEnvelopeCarriesBudget(t *testing.T) {
	if oscDeployGateBudget != 600*time.Second {
		t.Fatalf("честная сумма окон гейта (комментарий константы): %v", oscDeployGateBudget)
	}
	env := osc.GreenEnvelope(osc.VerifyResult{})
	env.Budget = oscDeployGateBudget
	render := env.Render()
	if !strings.Contains(render, "ожидаемая длительность: до ~10m0s") {
		t.Fatalf("конверт обязан нести ожидаемую длительность: %s", render)
	}
	if !strings.Contains(render, "kgate status поле osc") {
		t.Fatalf("конверт обязан вести в поле osc при обрыве: %s", render)
	}
	// Budget=0 (старые вызывающие) — строка не идёт, формат прежний
	plain := osc.GreenEnvelope(osc.VerifyResult{}).Render()
	if strings.Contains(plain, "ожидаемая длительность") {
		t.Fatalf("конверт без бюджета не меняет формат: %s", plain)
	}
	if OscDeployGateBudget() != oscDeployGateBudget {
		t.Fatalf("экспорт бюджета обязан отдавать ту же величину")
	}
}
