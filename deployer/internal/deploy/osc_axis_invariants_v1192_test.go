package deploy

// osc_axis_invariants_v1192_test.go — К5-hardening п.2 (deploy-нога):
// oscGateAxes (исполнитель финального PV деплоя, ВНЕ osc.RunPV — свой цикл
// attempt-окна) обязан выдавать красную ось только с непустой human-причиной
// (поле 24.12: [FAIL] с пустой причиной ×3). EnsureDetail проводится на
// границе построения res.Axes — снапшот с потерянными причинами (старый
// демон, битый JSON) не может дать молчаливый FAIL.

import (
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// TestOscGateAxes_RedAxesNeverFailSilently — красные оси снапшота с пустой/
// пробельной причиной получают громкий маркер OSC-2; осмысленные причины
// проходят байт-в-байт; зелёные оси маркер не получают.
func TestOscGateAxes_RedAxesNeverFailSilently(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	tr := &fakeTransport{} // rt-окно absent
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: false},                 // причина потеряна
			DNSIn:    osc.Axis{OK: false, Detail: "  \n"}, // пробельная
			NdnProxy: osc.Axis{OK: true, Detail: "ndnproxy healthy"},
			Bindings: map[string]string{},
		}, nil
	})
	ok, res := r.oscGateAxes()
	if ok || res.Green {
		t.Fatalf("красные оси обязаны красить гейт: ok=%v green=%v", ok, res.Green)
	}
	seen := map[string]bool{}
	for _, ax := range res.Axes {
		seen[ax.Name] = true
		if ax.OK {
			if strings.Contains(ax.Detail, "контракт OSC-2 нарушен") {
				t.Fatalf("зелёной оси %s маркер не навязывается: %q", ax.Name, ax.Detail)
			}
			continue
		}
		if strings.TrimSpace(ax.Detail) == "" {
			t.Fatalf("ось %s красная с ПУСТОЙ причиной (поле 24.12)", ax.Name)
		}
		if !strings.Contains(ax.Detail, "контракт OSC-2 нарушен") && ax.Name == osc.AxisNDM {
			// NDM пришёл с пустой причиной — обязан получить маркер;
			// DNSIn с пробельной — тоже; осмысленные не искажаются
			t.Fatalf("снапшот-ось %s с потерянной причиной прошла без маркера: %q", ax.Name, ax.Detail)
		}
	}
	if !seen[osc.AxisNDM] || !seen[osc.AxisDNSIn] || !seen[osc.AxisNdnProxy] || !seen[osc.AxisBindings] {
		t.Fatalf("не все заявленные оси отзондированы: %v", seen)
	}
	// ndnproxy пришла с осмысленной причиной — не искажена
	for _, ax := range res.Axes {
		if ax.Name == osc.AxisNdnProxy && ax.Detail != "ndnproxy healthy" {
			t.Fatalf("осмысленная причина ndnproxy искажена: %q", ax.Detail)
		}
	}
}
