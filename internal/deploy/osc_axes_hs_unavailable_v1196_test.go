package deploy

// D1-3 (волна 1.19.6): честные вердикты осей ndm/dns-in/ndnproxy, когда
// health-snapshot недоступен. Err-ветка исчерпанного ретрая oscGateAxes
// метит ВСЕ оси одним reason («health-snapshot не получен: …») — матрица
// обязана классифицировать такие оси по ПРИЧИНЕ ПРОДЮСЕРА (свой класс
// «ось не верифицирована, осевых показаний нет»), а не показаниями,
// которых не было: «было зелёным, стало красным» / «red→red» / «pre
// неизвестен» без единого измерения — ложь (аудит D1-3). Bindings-ось того
// же продюсера честна с 0d257b7 — её формулировка образец, голос отката
// прежний (fail-closed). Маршрут продюсер→ось→матрица→вердикт — одним
// прогоном (QA P3: не попарный пин).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/osc"
)

// Сквозной маршрут (QA P3): мёртвый API → err-ветка исчерпанного ретрая →
// красные оси с маркером продюсера → матрица → вердикт. preAxes ЗЕЛЁНЫЕ и
// известны — тот самый сценарий аудита D1-3, где старая матрица подписывала
// ось «было зелёным, стало красным» при снапшоте, который не снимался.
func TestOscGateAxes_HSUnavailable_HonestAxisVerdicts(t *testing.T) {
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
		return osc.Snapshot{}, errors.New("connection refused (демон умер при деплое)")
	})

	ok, res := r.oscGateAxes() // продюсер: ретрай до исчерпания, err-ветка
	if ok || res.Green {
		t.Fatalf("исчерпанный ретрай обязан дать красные оси: %v %+v", ok, res)
	}
	for _, ax := range res.Axes {
		if !strings.Contains(ax.Detail, oscAxesNotReceivedMark) {
			t.Fatalf("ось %s обязана нести маркер err-ветки продюсера: %s", ax.Name, ax.Detail)
		}
	}

	regress, kept, unprov := r.oscMatrix("тест D1-3", true, res)
	if len(kept) != 0 || len(unprov) != 0 {
		t.Fatalf("HS-unavailable оси не попадают в keep/unprov: kept=%v unprov=%v", kept, unprov)
	}
	if len(regress) != 4 {
		t.Fatalf("все 4 оси голосуют за откат (fail-closed, прежнее распределение pre-зелёной базы): %v", regress)
	}
	// ЧЕСТНОСТЬ ФОРМУЛИРОВОК: ни одна строка не утверждает показаний,
	// которых не было (снапшот не снимался — ни «было зелёным», ни
	// «стало красным», ни «red→red», ни «снос против pre-HS»)
	for _, w := range regress {
		for _, banned := range []string{"было зелёным", "стало красным", "red→red", "pre неизвестен", "снос против pre-HS"} {
			if strings.Contains(w, banned) {
				t.Fatalf("формулировка утверждает несуществующие показания (%q): %s", banned, w)
			}
		}
	}
	for _, name := range []string{osc.AxisNDM, osc.AxisDNSIn, osc.AxisNdnProxy} {
		line := ""
		for _, w := range regress {
			if strings.Contains(w, "ось "+name+":") {
				line = w
			}
		}
		if line == "" {
			t.Fatalf("ось %s обязана голосовать за откат: %v", name, regress)
		}
		if !strings.Contains(line, "HS не получен") || !strings.Contains(line, "не верифицирована") {
			t.Fatalf("ось %s: честная формулировка «HS не получен, ось не верифицирована» обязательна: %s", name, line)
		}
		if !strings.Contains(line, "connection refused") {
			t.Fatalf("ось %s обязана нести причину продюсера: %s", name, line)
		}
	}
	// bindings-ось того же продюсера — прежняя честная формулировка образца (0d257b7)
	bline := ""
	for _, w := range regress {
		if strings.Contains(w, "ось "+osc.AxisBindings+":") {
			bline = w
		}
	}
	if !strings.Contains(bline, "снос недоказан") {
		t.Fatalf("bindings-ось сохраняет формулировку образца: %s", bline)
	}

	// голос отката доезжает до вердикта одним прогоном (QA P3 end-to-end):
	// NO-BACKUP keep = ветка отката достигнута, конверт ROLLBACK FAILED
	err := r.OscPostGateVerdict("тест D1-3", true, res)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("голос отката обязан доехать до *DeployGateFailure: %v", err)
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRollbackFailed {
		t.Fatalf("конверт ветки отката обязателен: %+v", r.lastOSC)
	}
}

// Классификация по причине продюсера НЕ зависит от pre-состояния: при
// зелёном, красном и неизвестном pre оси ndm/dns-in/ndnproxy из err-ветки
// получают одну честную формулировку и один fail-closed голос (до фикса:
// pre зелёный → ложь «было зелёным, стало красным», pre красный → ложь
// «red→red» в kept, pre неизвестен → «pre неизвестен» без слова о том, что
// показаний нет вовсе).
func TestOscMatrix_HSUnavailable_PreStateIndependent(t *testing.T) {
	green, red := true, false
	cases := []struct {
		name  string
		preOK *bool
	}{
		{"pre зелёный", &green},
		{"pre красный", &red},
		{"pre неизвестен", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			respond := func(script string) (string, error) {
				if strings.Contains(script, "KGATE_OSC_RT") {
					return "KGATE_OSC_RT=absent\n", nil
				}
				return "ok\n", nil
			}
			r := gateTestRunner(t, respond)
			r.osc.taken = true
			r.osc.bindings = map[string]string{}
			r.SetOscPreAlive(true)
			if tc.preOK != nil {
				r.osc.preAxesKnown = true
				r.osc.preAxes = osc.Snapshot{
					NDM: osc.Axis{OK: *tc.preOK}, DNSIn: osc.Axis{OK: *tc.preOK},
					NdnProxy: osc.Axis{OK: *tc.preOK}, Proxy0: osc.Axis{OK: *tc.preOK},
				}
			}
			r.SetOscAxesFn(func() (osc.Snapshot, error) {
				return osc.Snapshot{}, errors.New("connection refused")
			})

			_, res := r.oscGateAxes() // детали от продюсера, не руками
			regress, kept, unprov := r.oscMatrix("тест pre-независимости", true, res)
			if len(kept) != 0 || len(unprov) != 0 {
				t.Fatalf("HS-unavailable оси — единый fail-closed класс: kept=%v unprov=%v", kept, unprov)
			}
			if len(regress) != 4 {
				t.Fatalf("3 оси + bindings голосуют за откат при любом pre: %v", regress)
			}
			for _, name := range []string{osc.AxisNDM, osc.AxisDNSIn, osc.AxisNdnProxy} {
				line := ""
				for _, w := range regress {
					if strings.Contains(w, "ось "+name+":") {
						line = w
					}
				}
				if line == "" {
					t.Fatalf("ось %s обязана голосовать: %v", name, regress)
				}
				for _, banned := range []string{"было зелёным", "стало красным", "red→red", "pre неизвестен", "снос против pre-HS"} {
					if strings.Contains(line, banned) {
						t.Fatalf("ложная формулировка без показаний (%q): %s", banned, line)
					}
				}
				if !strings.Contains(line, "HS не получен") || !strings.Contains(line, "не верифицирована") {
					t.Fatalf("честная формулировка обязательна: %s", line)
				}
			}
		})
	}
}
