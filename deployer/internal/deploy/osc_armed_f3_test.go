package deploy

// osc_armed_f3_test.go — TestDeployAxesPreflight_Breaker_SentinelAxesKeepLoud
// переехал из internal/daemon/armed_preflight_test.go волной F Phase 3
// (ADR-0006): после разнесения модулей root не может импортировать deploy
// (цикл), а DeployGateFailure/sentinel-оси — контракт ОБОИХ берегов. Харнес
// демона — экспортная контрактная поверхность daemon.NewArmedBreakerContract /
// ContractSnapshotHealth (internal/daemon/contract.go). Смысл пина не
// изменился: armed breaker → sentinel-оси ≠ голос регрессии → ГРОМКИЙ keep,
// ноль откатов (каскад PV×БЮДЖЕТ, C-2/C-3-связка).

import (
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/daemon"
	"kgate/internal/model"
	"kgate/internal/osc"
)

func TestDeployAxesPreflight_Breaker_SentinelAxesKeepLoud(t *testing.T) {
	spawns := 0
	d := daemon.NewArmedBreakerContract(&spawns)

	// (а) поверхность осей деплоя при armed breaker: sentinel без спавна
	snap := d.ContractSnapshotHealth("deploy", time.Now())
	if spawns != 0 {
		t.Fatalf("armed breaker обязан резать пробы snapshotHealth без спавна, спавнов = %d", spawns)
	}
	for name, det := range map[string]string{
		osc.AxisNDM:    snap.NDM.Detail,
		osc.AxisProxy0: snap.Proxy0.Detail,
	} {
		if !strings.Contains(det, "circuit-breaker открыт") {
			t.Fatalf("ось %s обязана нести sentinel armed-breaker: %q", name, det)
		}
		if !osc.AxisSentinel(det) {
			t.Fatalf("osc.AxisSentinel не узнал ось %s — деплой классифицировал бы её регрессией (C-3-связка): %q", name, det)
		}
	}
	if snap.BindingsError == "" || !strings.Contains(snap.BindingsError, "circuit-breaker открыт") {
		t.Fatalf("HS-захват при armed breaker обязан нести sentinel: %q", snap.BindingsError)
	}

	// (б) деплой-нога: sentinel-оси = НЕДОКАЗУЕМЫ → громкий keep, ноль отката
	r := New(&model.Config{}, true)
	r.SetOscAxesFn(func() (osc.Snapshot, error) { return snap, nil })
	post := osc.VerifyResult{}
	post.Axes = append(post.Axes,
		osc.AxisResult{Name: osc.AxisNDM, OK: snap.NDM.OK, Detail: snap.NDM.Detail},
		osc.AxisResult{Name: osc.AxisDNSIn, OK: snap.DNSIn.OK, Detail: snap.DNSIn.Detail},
		osc.AxisResult{Name: osc.AxisNdnProxy, OK: snap.NdnProxy.OK, Detail: snap.NdnProxy.Detail},
		// зеркало oscBindingsProbe: BindingsError → красная «HS-захват недоступен»
		osc.AxisResult{Name: osc.AxisBindings, OK: false,
			Detail: "HS-захват демона недоступен (" + snap.BindingsError + ") — сверка не доказуема"},
	)

	err := r.OscPostGateVerdict("оси OSC красные при зелёном туннеле (armed breaker на демоне)", true, post)
	if err == nil {
		t.Fatal("красный гейт обязан уронить деплой (rc≠0) даже на sentinel-осях")
	}
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ожидаюсь *deploy.DeployGateFailure: %T %v", err, gf)
	}
	if !strings.Contains(err.Error(), "откат не выполнялся") {
		t.Fatalf("armed-оси не дают голоса регрессии — откат недопустим: %v", err)
	}
	env := r.LastOSC()
	if env == nil {
		t.Fatal("keep обязан рендерить конверт (D-1): lastOSC = nil")
	}
	if env.Verdict != osc.VerdictKept {
		t.Fatalf("верdict = %v, хочу kept (оси недоказуемы — не регрессия)", env.Verdict)
	}
	out := env.Render()
	for _, want := range []string{
		"НЕДОКАЗУЕМЫ (sentinel ndm — вызов не выполнялся): ndm; bindings", // имена sentinel-осей
		"откат НЕ выполнялся",
		"повтори проверку, когда breaker закроется",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("конверт keep обязан нести %q:\n%s", want, out)
		}
	}
}
