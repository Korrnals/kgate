package deploy

// Трёхветочный проб bindings + честная матрица (полевой фикс №3, класс (б)):
// (nil, err="") — нарушенный контракт провода → WARN-unprov (не красная:
// мир мог быть реально 0 привязок), (nil, breaker-err) — красная с текстом,
// ({}, err="") — путь «биндинги = HS (0 устройств)» наконец достижим.

import (
	"strings"
	"testing"

	"kgate/internal/osc"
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

// Матрица: красная bindings по ошибке захвата — НЕ «снос против pre-HS»
// (снос недоказан), честная формулировка, голос отката СОХРАН (распределение
// прежнее); красная по сносу — прежняя формулировка.
func TestOscMatrix_BindingsCaptureError_NotLabeledWipe(t *testing.T) {
	mk := func(detail string) []string {
		respond := func(script string) (string, error) {
			if strings.Contains(script, "KGATE_OSC_RT") {
				return "KGATE_OSC_RT=absent\n", nil
			}
			return "ok\n", nil
		}
		r := gateTestRunner(t, respond)
		r.osc.taken = true
		r.SetOscPreAlive(true)
		r.osc.preAxes, r.osc.preAxesKnown = osc.Snapshot{
			NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: true},
		}, true
		post := osc.VerifyResult{Axes: []osc.AxisResult{{Name: osc.AxisBindings, OK: false, Detail: detail}}}
		regress, _, _ := r.oscMatrix("тест", true, post)
		return regress
	}

	regress := mk("HS-захват демона недоступен (ndm молчит) — сверка не доказуема")
	if len(regress) != 1 {
		t.Fatalf("красная bindings по ошибке захвата обязана голосовать за откат: %v", regress)
	}
	if strings.Contains(regress[0], "снос против pre-HS") {
		t.Fatalf("снос НЕДОКАЗАН — формулировка «снос против pre-HS» ложь: %s", regress[0])
	}
	if !strings.Contains(regress[0], "снос недоказан") {
		t.Fatalf("честная формулировка «снос недоказан» обязательна: %s", regress[0])
	}

	wipe := mk("биндинги ≠ HS: снесено/изменено 1 (aa:bb:cc:dd:ee:01 (было VPN, стало —)), появилось 0 ()")
	if len(wipe) != 1 || !strings.Contains(wipe[0], "снос против pre-HS") {
		t.Fatalf("доказанный снос сохраняет прежнюю формулировку: %v", wipe)
	}
}
