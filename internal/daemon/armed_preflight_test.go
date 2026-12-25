package daemon

// armed_preflight_test — К7-C2: прямые пины armed-preflight ×2. До сих пор
// отказ armed breaker'а на policy set / деплое был покрыт ТОЛЬКО косвенно
// (через show-fail → 500) — пинов нет (QA-аудит 8a52bafe, смягчённый P2-3:
// «прямой armed-breaker пин для policy set/deploy отсутствует, греп пуст»).
// Оба теста — по паттерну TestTogglePreflight_Breaker_ZeroMutations:
// armed breaker → громкий отказ/keep + НОЛЬ мутаций.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/deploy"
	"kgate/internal/model"
	"kgate/internal/osc"
)

// armedBreakerDaemon — демон с ОТКРЫТЫМ окном breaker'а (прод-конструктор
// New(): armed=true; окно на час вперёд — все d.ndm-вызовы короткозамкнуты
// sentinel'ом gate() без спавна).
func armedBreakerDaemon(t *testing.T) (*Daemon, *int) {
	t.Helper()
	d := New(&model.Config{})
	spawns := 0
	d.ndmcFn = func(string) string { spawns++; return "ok" }
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}
	return d, &spawns
}

// TestPolicySetPreflight_Breaker_ZeroMutations — C-2 пин 1: armed breaker →
// policy set ОТКАЗЫВАЕТ громко (sentinel виден в поверхности ошибки), ноль
// ndm-спавнов, ноль вербов, фиксация (baseline/декларация) не пишется.
func TestPolicySetPreflight_Breaker_ZeroMutations(t *testing.T) {
	d, fake := policyTestDaemon(t)
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}

	// фиксация (v1.19.2 D1) пишет baseline/декларацию рядом с SourcePath —
	// снимаем отпечаток ДО: при armed-отказе файлы обязаны остаться нетронуты
	sp := d.cfg.SourcePath
	declBefore, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("SourcePath: %v", err)
	}

	_, setErr := d.policySetDevice("pixel-phone", "NO-VPN")
	if setErr == nil {
		t.Fatal("armed breaker обязан отказать policy set")
	}
	if !strings.Contains(setErr.Error(), "circuit-breaker открыт") {
		t.Fatalf("отказ обязан нести sentinel armed-breaker громко: %v", setErr)
	}
	if len(fake.cmds) != 0 {
		t.Fatalf("ноль ndm-вызовов при armed-отказе: %v", fake.cmds)
	}
	declAfter, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("SourcePath после отказа: %v", err)
	}
	if string(declBefore) != string(declAfter) {
		t.Fatal("декларация не должна переписываться при armed-отказе (ноль мутаций)")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(sp), "policy-baseline.json")); !os.IsNotExist(err) {
		t.Fatalf("baseline не должен писаться при armed-отказе: %v", err)
	}
}

// TestDeployAxesPreflight_Breaker_SentinelAxesKeepLoud — C-2 пин 2: armed
// breaker → health-snapshot деплоя несёт sentinel-оси (deploy видит
// «circuit-breaker открыт», ноль спавнов проб), и деплой-нога на таких осях
// решает ГРОМКИЙ keep (оси «НЕДОКАЗУЕМЫ», откат НЕ выполнялся) — sentinel
// никогда не даёт голоса регрессии (каскад PV×БЮДЖЕТ).
//
// post-оси собираются зеркалом отображения oscGateAxes (snapshot.Axis →
// AxisResult: имя/OK/деталь без преобразований) — сам oscGateAxes не
// вызывается (он ходит в ssh-транспорт rtWindowOpen, вне unit-теста).
func TestDeployAxesPreflight_Breaker_SentinelAxesKeepLoud(t *testing.T) {
	d, spawns := armedBreakerDaemon(t)

	// (а) поверхность осей деплоя при armed breaker: sentinel без спавна
	snap := d.snapshotHealth("deploy", time.Now())
	if *spawns != 0 {
		t.Fatalf("armed breaker обязан резать пробы snapshotHealth без спавна, спавнов = %d", *spawns)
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
	r := deploy.New(&model.Config{}, true)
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
	var gf *deploy.DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ожидаюсь *deploy.DeployGateFailure: %T %v", err, err)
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
