package deploy

// Трёхветочный проб bindings + честная матрица (полевой фикс №3, класс (б)):
// (nil, err="") — нарушенный контракт провода → WARN-unprov (не красная:
// мир мог быть реально 0 привязок), (nil, breaker-err) — красная с текстом,
// ({}, err="") — путь «биндинги = HS (0 устройств)» наконец достижим.

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

func TestOscBindingsProbe_BranchTable(t *testing.T) {
	cases := []struct {
		name       string
		bindings   map[string]string
		bindErr    string
		note       string
		wantOK     bool
		wantWarn   bool
		wantDetail []string
	}{
		{"пустой мир — валидный пустой захват", map[string]string{}, "", "", true, false,
			[]string{"биндинги = HS (0 устройств)"}},
		{"nil-захват при пустом err — warn-unprov с note", nil, "", "pre-HS видел 2/6", true, true,
			[]string{"НЕДОКАЗУЕМА", "живой захват nil при пустой BindingsError", "pre-HS видел 2/6"}},
		{"nil-захват при breaker-err — красная с текстом", nil, "circuit-breaker открыт", "", false, false,
			[]string{"HS-захват демона недоступен", "circuit-breaker открыт"}},
		{"err + противоречивая непустая карта — диагностика A2", map[string]string{"aa:bb:cc:dd:ee:01": "VPN"}, "ndm молчит", "", false, false,
			[]string{"HS-захват демона недоступен", "ndm молчит", "при этом Bindings: 1 ключей — противоречивый снапшот"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			respond := func(script string) (string, error) {
				if strings.Contains(script, "KGATE_OSC_RT") {
					return "KGATE_OSC_RT=absent\n", nil // пустой вывод = ретраи readState 2s+4s
				}
				return "ok\n", nil
			}
			r := gateTestRunner(t, respond)
			r.osc.taken = true
			r.osc.bindings = map[string]string{} // pre-HS: пустой мир (захват здоров)
			snap := osc.Snapshot{
				Schema: osc.SnapshotSchema, TakenAt: "2026-12-27T12:00:00Z",
				Bindings: tc.bindings, BindingsError: tc.bindErr, BindingsNote: tc.note,
			}
			w := r.oscBindingsProbe(snap)
			if w.ok != tc.wantOK || w.warn != tc.wantWarn {
				t.Fatalf("ok/warn = %v/%v, хочу %v/%v (%s)", w.ok, w.warn, tc.wantOK, tc.wantWarn, w.det)
			}
			for _, want := range tc.wantDetail {
				if !strings.Contains(w.det, want) {
					t.Fatalf("деталь без %q: %s", want, w.det)
				}
			}
		})
	}
}

// A3 (re-review): матрица-тест на det от oscBindingsProbe — продюсер↔матчер
// end-to-end. Красная bindings по ошибке захвата — НЕ «снос против pre-HS»
// (снос недоказан), честная формулировка, голос отката СОХРАН; красная по
// сносу — прежняя формулировка.
func TestOscMatrix_BindingsCaptureError_NotLabeledWipe(t *testing.T) {
	respond := func(script string) (string, error) {
		if strings.Contains(script, "KGATE_OSC_RT") {
			return "KGATE_OSC_RT=absent\n", nil
		}
		return "ok\n", nil
	}
	mk := func(bindings map[string]string, bindErr string) []string {
		r := gateTestRunner(t, respond)
		r.osc.taken = true
		r.osc.bindings = map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN} // pre-HS с ключом
		snap := osc.Snapshot{
			Schema: osc.SnapshotSchema, TakenAt: "2026-12-27T12:00:00Z",
			Bindings: bindings, BindingsError: bindErr,
		}
		w := r.oscBindingsProbe(snap) // det от продюсера, не руками
		post := osc.VerifyResult{Axes: []osc.AxisResult{{Name: osc.AxisBindings, OK: w.ok, Detail: w.det}}}
		regress, _, _ := r.oscMatrix("тест", true, post)
		return regress
	}

	// ошибка захвата (противоречивый снапшот: err + карта) → честная формулировка
	regress := mk(map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN}, "ndm молчит")
	if len(regress) != 1 {
		t.Fatalf("красная bindings по ошибке захвата обязана голосовать за откат: %v", regress)
	}
	if strings.Contains(regress[0], "снос против pre-HS") {
		t.Fatalf("снос НЕДОКАЗАН — формулировка «снос против pre-HS» ложь: %s", regress[0])
	}
	if !strings.Contains(regress[0], "снос недоказан") || !strings.Contains(regress[0], "противоречивый снапшот") {
		t.Fatalf("честная формулировка + диагностика A2 обязательны: %s", regress[0])
	}

	// доказанный снос (живой мир потерял ключ pre-HS) → прежняя формулировка
	wipe := mk(map[string]string{}, "")
	if len(wipe) != 1 || !strings.Contains(wipe[0], "снос против pre-HS") {
		t.Fatalf("доказанный снос сохраняет прежнюю формулировку: %v", wipe)
	}
}

// A1 (re-review): маршрут вердикта матрицы для ВТОРОГО продюсера красной
// bindings — ось из err-ветки исчерпанного ретрая («health-snapshot не
// получен: …») обязана дать честную формулировку «снос недоказан» и довести
// голос отката до вердикта (не только текст оси).
func TestOscMatrix_BindingsRetryExhausted_HonestRoute(t *testing.T) {
	respond := func(script string) (string, error) {
		switch {
		case strings.Contains(script, "KGATE_OSC_RT"):
			return "KGATE_OSC_RT=absent\n", nil
		case strings.Contains(script, "config.json.bak"):
			return "NO-BACKUP\n", nil
		}
		return "ok\n", nil
	}
	r := gateTestRunner(t, respond)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	r.SetOscPreAlive(true)
	r.osc.preAxes, r.osc.preAxesKnown = osc.Snapshot{
		NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true},
		NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true},
	}, true
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{}, errors.New("connection refused (бут демона)")
	})

	ok, res := r.oscGateAxes()
	if ok || res.Green {
		t.Fatalf("исчерпанный ретрай обязан дать красные оси: %v %+v", ok, res)
	}
	var bres osc.AxisResult
	for _, ax := range res.Axes {
		if ax.Name == osc.AxisBindings {
			bres = ax
		}
	}
	if !strings.Contains(bres.Detail, oscAxesNotReceivedMark) {
		t.Fatalf("ось bindings обязана нести маркер исчерпанного ретрая: %s", bres.Detail)
	}

	regress, _, _ := r.oscMatrix("тест исчерпанного ретрая", true, res)
	bindLine := ""
	for _, w := range regress {
		if strings.Contains(w, "ось bindings") {
			bindLine = w
		}
	}
	if bindLine == "" || strings.Contains(bindLine, "снос против pre-HS") || !strings.Contains(bindLine, "снос недоказан") {
		t.Fatalf("матрица обязана дать честную формулировку для не-снимавшегося снапшота: %v", regress)
	}

	// голос отката доезжает до вердикта (NO-BACKUP keep = ветка отката достигнута)
	err := r.OscPostGateVerdict("тест исчерпанного ретрая", true, res)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("голос отката обязан доехать до *DeployGateFailure: %v", err)
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRollbackFailed {
		t.Fatalf("конверт ветки отката обязателен: %+v", r.lastOSC)
	}
}
