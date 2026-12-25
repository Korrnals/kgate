package osc

// reason_chain_test — К7-C1 (OSC-2 reason-chain): оси OSC теряли подлинную
// причину под load (поле 24.12: [FAIL] с пустой причиной ×3 оси ×3 деплоя,
// ndmc-таймауты load 14–21). EnsureDetail подставляет маркер, но мониторинг
// обязан различать КЛАСС сбоя. Пин: все три поверхности пробы (потерянный
// текст / sentinel ndm / живое наблюдение) дают непустую КЛАССИФИЦИРОВАННУЮ
// причину в конверте (AxisResult.Reason), классы не смешиваются
// (sentinel ≠ таймаут ≠ живая ось).

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestClassifyReason_Table(t *testing.T) {
	cases := []struct {
		name   string
		detail string
		want   ReasonClass
	}{
		// ndmc-overload: sentinel-поверхности ndm_budget (реальные формы gate())
		{"breaker открыт", "ERR(ndm core недоступен: circuit-breaker открыт до 12:00:00 — вызов не выполнялся)", ReasonNDMCOverload},
		{"budget исчерпан", "ERR(ndm budget исчерпан (32 вызова на тик) — вызов не выполнялся; reconcile-пути повторят на следующем тике, интерактивные пробы повтори вручную)", ReasonNDMCOverload},
		{"sentinel-префикс snapshotHealth", "sentinel: ERR(ndm core недоступен: circuit-breaker открыт до 12:00:00 — вызов не выполнялся)", ReasonNDMCOverload},
		// timeout-transport: проба не доехала
		{"пустая деталь (полевой класс 24.12)", "", ReasonTimeoutTransport},
		{"пробельная деталь", "  \n\t ", ReasonTimeoutTransport},
		{"ndmc-таймаут", "ndmc не завершился за 30s (реквизирован по PTY hangup: wait)", ReasonTimeoutTransport},
		{"sh timeout", "ERR(sh timeout 35s): status", ReasonTimeoutTransport},
		{"connection refused", "connection refused (API демона не ответил)", ReasonTimeoutTransport},
		{"маркер EnsureDetail — тот же класс", "причина потеряна поверхностью пробы (контракт OSC-2 нарушен) — вероятен ndmc-таймаут/транспорт-сбой под load", ReasonTimeoutTransport},
		// axis-real: живое наблюдение
		{"dns-in красный по ответу", "dns-in 192.168.1.1: answers=no, tick=ok, state=up", ReasonAxisReal},
		{"ndnproxy canary деградировал", "ndnproxy canary: degraded (p50=240ms, fails=3, tick=ok)", ReasonAxisReal},
	}
	for _, c := range cases {
		if got := ClassifyReason(c.detail); got != c.want {
			t.Errorf("%s: ClassifyReason(%q) = %q, хочу %q", c.name, c.detail, got, c.want)
		}
	}
}

// Регресс C-1: все три поверхности дают непустую классифицированную причину
// в конверте; зелёной оси Reason не навязывается.
func TestRunPV_RedAxesCarryClassifiedReason(t *testing.T) {
	oldWin, oldGap, oldSleep := PVWindow, PVAttemptGap, PVSleep
	PVWindow, PVAttemptGap = 0, 0 // ровно одна попытка на ось (дедлайн сразу)
	PVSleep = func(time.Duration) {}
	t.Cleanup(func() { PVWindow, PVAttemptGap, PVSleep = oldWin, oldGap, oldSleep })

	res := RunPV([]string{AxisNDM, AxisDNSIn, AxisNdnProxy}, PVProbes{
		NDM: func() Axis { return Axis{OK: false} }, // поверхность 1: текст потерян
		DNSIn: func() Axis {
			return Axis{OK: false, Detail: "ERR(ndm core недоступен: circuit-breaker открыт до 12:00:00 — вызов не выполнялся)"}
		}, // поверхность 2: sentinel
		NdnProxy: func() Axis { return Axis{OK: false, Detail: "ndnproxy canary: degraded (p50=240ms, fails=3, tick=ok)"} }, // поверхность 3: живое наблюдение
	}, nil)
	if res.Green {
		t.Fatal("все оси красные — Green невозможен")
	}
	wantClass := map[string]ReasonClass{
		AxisNDM:      ReasonTimeoutTransport,
		AxisDNSIn:    ReasonNDMCOverload,
		AxisNdnProxy: ReasonAxisReal,
	}
	for _, ax := range res.Axes {
		if strings.TrimSpace(ax.Reason) == "" {
			t.Fatalf("ось %s: красная с пустой reason-chain — причина потеряна конвертом (C-1)", ax.Name)
		}
		if !strings.HasPrefix(ax.Reason, string(wantClass[ax.Name])) {
			t.Fatalf("ось %s: reason-chain %q не начинается классом %q", ax.Name, ax.Reason, wantClass[ax.Name])
		}
		if idx := strings.Index(ax.Reason, ": "); idx >= 0 && strings.TrimSpace(ax.Reason[idx+2:]) == "" {
			t.Fatalf("ось %s: после класса причина пуста: %q", ax.Name, ax.Reason)
		}
	}
	// sentinel-поверхность несёт подлинный текст (не маркер потери)
	if ax := res.Axis(AxisDNSIn); !strings.Contains(ax.Reason, "circuit-breaker открыт") {
		t.Fatalf("sentinel-ось обязана нести подлинную причину: %q", ax.Reason)
	}
	// живое наблюдение сохраняется в chain
	if ax := res.Axis(AxisNdnProxy); !strings.Contains(ax.Reason, "p50=240ms") {
		t.Fatalf("axis-real обязана нести подлинный текст пробы: %q", ax.Reason)
	}
	// зелёная ось — Reason пуст (omitempty)
	green := RunPV([]string{AxisEgress}, PVProbes{Egress: func() Axis { return Axis{OK: true} }}, nil)
	if ax := green.Axis(AxisEgress); ax.Reason != "" {
		t.Fatalf("зелёной оси chain не навязывается: %q", ax.Reason)
	}
}

// ReasonChain попадает в JSON-конверт (поле reason) — мониторинг читает
// класс без рендера.
func TestReasonChain_JSONRoundtrip(t *testing.T) {
	ax := AxisResult{Name: AxisNDM, OK: false, Detail: EnsureDetail(false, ""), Reason: ReasonChain("")}
	b, err := json.Marshal(ax)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"reason":"timeout-transport:`) {
		t.Fatalf("конверт обязан нести классифицированный reason: %s", b)
	}
	green, _ := json.Marshal(AxisResult{Name: AxisNDM, OK: true})
	if strings.Contains(string(green), "reason") {
		t.Fatalf("зелёная ось не должна нести reason-поле: %s", green)
	}
}
