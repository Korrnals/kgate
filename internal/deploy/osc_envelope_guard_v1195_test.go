package deploy

// Guard defense-in-depth «оси пустые» (v1.19.5): валидный по схеме, но
// пустой снапшот (нет taken_at, ни одной причины) трактуется как ошибка
// пробы (ретрай-ветка бут-окна), НЕ как вердикт с ложным маркером OSC-2.

import (
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// oscGateAxes: пустой снапшот от сеама (nil-ошибка) — оси ретраятся с
// нейтральной причиной на КАЖДОЙ оси («health-snapshot не получен: …пуст…»;
// re-review A3: «нет данных (API демона не ответил)» для guard-кейса ложь —
// демон ответил), маркер OSC-2 («причина потеряна…») не рендерится.
func TestOscGateAxes_EmptySnapshot_RetriesNotMarker(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	calls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		calls++
		return osc.Snapshot{}, nil // zero-value при nil-ошибке — ловушка «оси пустые»
	})
	ok, res := r.oscGateAxes()
	if ok || res.Green {
		t.Fatalf("пустой снапшот обязан быть красным вердиктом осей: %v %+v", ok, res)
	}
	if calls != gateProbeAttempts {
		t.Fatalf("попыток %d, хочу %d (пустота = err → ретрай-ветка окна)", calls, gateProbeAttempts)
	}
	for _, ax := range res.Axes {
		if strings.Contains(ax.Detail, "причина потеряна поверхностью пробы") {
			t.Fatalf("ложный маркер OSC-2 недопустим (guard обязан дать причину): ось %s — %s", ax.Name, ax.Detail)
		}
	}
	// причина guard'а — на КАЖДОЙ оси (re-review A3: прокидывание причины с
	// нейтральным префиксом; «нет данных (API демона не ответил)» лгало бы —
	// демон ответил пустым телом)
	for _, ax := range res.Axes {
		if !strings.Contains(ax.Detail, "health-snapshot не получен") || !strings.Contains(ax.Detail, "health-snapshot пуст") {
			t.Fatalf("ось %s обязана нести причину guard'а «health-snapshot пуст»: %s", ax.Name, ax.Detail)
		}
	}
}

// captureOscPreAxes: пустой снапшот (nil-ошибка) НЕ становится базой матрицы
// (preAxesKnown=false громко) — та же ловушка на pre-ноге.
func TestCaptureOscPreAxes_EmptySnapshot_UnprovenLoud(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{}, nil
	})
	var out string
	out = captureStdout(t, func() { r.captureOscPreAxes() })
	if r.osc.preAxesKnown {
		t.Fatal("пустой снапшот обязан оставить preAxesKnown=false (fail-closed матрица)")
	}
	if !strings.Contains(out, "pre-оси демона не сняты") || !strings.Contains(out, "health-snapshot пуст") {
		t.Fatalf("обязан быть громкий отказ с причиной guard'а:\n%s", out)
	}
	// для контраста: населённый снапшот становится базой
	r2 := ndmTestRunner(t, &fakeTransport{})
	r2.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, TakenAt: "2026-12-27T10:00:00Z", NDM: osc.Axis{OK: true, Detail: "ok"}}, nil
	})
	r2.captureOscPreAxes()
	if !r2.osc.preAxesKnown {
		t.Fatal("населённый снапшот обязан стать базой матрицы")
	}
}
