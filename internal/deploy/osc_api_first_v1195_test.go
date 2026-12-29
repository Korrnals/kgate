package deploy

// osc_api_first_v1195_test — API-first проба живости API демона перед
// открытием OSC-окна осей (полевой дефект №4 27.12, карточка 9c5e13a9:
// после ndm-хирургии свежий бут биндит mTLS :9443 позже осей-бюджета окна —
// оси «health-snapshot недоступен» красные → fail-closed откат рабочего
// деплоя). Контракты: хэппи-путь — проба зелёная → окно осей открывается;
// ступень 2 (settling-бюджет) возвращает пробу к жизни; оба бюджета
// исчерпаны → законный fail-closed (окно НЕ открывается — оси не
// выполнялись, вердикт по матрице было/стало, путь отката прежний).
// Детерминизм: окна/паузы — сеамы (oscAxesBootWait/oscAxesBootPause/
// oscAxesBootSleep, oscSettlePeriod/oscSettleSleep), живых сокетов нет —
// daemonUp/oscAxesFn инжекятся (паттерн oscAxesFn/oscEgressProbeF).

import (
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// oscAPIFirstSeams — нулевые окна API-first пробы (паттерн gateTestRunner:
// прод — значения по умолчанию, тесты — мгновенный дедлайн и no-op сон).
func oscAPIFirstSeams(t *testing.T) {
	t.Helper()
	oldWait, oldPause, oldSleep := oscAxesBootWait, oscAxesBootPause, oscAxesBootSleep
	oscAxesBootWait, oscAxesBootPause = 5*time.Millisecond, 0
	oscAxesBootSleep = func(time.Duration) {}
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		oscAxesBootWait, oscAxesBootPause, oscAxesBootSleep = oldWait, oldPause, oldSleep
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
}

// Хэппи-путь ступени 1: API жив с первой пробы — ровно один запрос, true
// (зелёный путь деплоя не удлиняется).
func TestWaitOscAxesAPI_GreenFirstProbe(t *testing.T) {
	oscAPIFirstSeams(t)
	r := ndmTestRunner(t, &fakeTransport{})
	probes := 0
	ok := r.waitOscAxesAPI(func() bool { probes++; return true })
	if !ok {
		t.Fatal("живой API обязан дать зелёную пробу с первого раза")
	}
	if probes != 1 {
		t.Fatalf("проб = %d, хочу ровно 1 (зелёный путь без задержек)", probes)
	}
}

// Ступень 2 (settling-бюджет): ступень 1 исчерпана мёртвым API, после одной
// settling-паузы проба зеленеет → true (расширение settling даёт пробе
// больший бюджет — вторичная ступень).
func TestWaitOscAxesAPI_SettleStageRecovers(t *testing.T) {
	oscAPIFirstSeams(t)
	settles := 0
	oldSleep := oscSettleSleep
	oscSettleSleep = func(time.Duration) { settles++ }
	t.Cleanup(func() { oscSettleSleep = oldSleep })
	r := ndmTestRunner(t, &fakeTransport{})
	ok := r.waitOscAxesAPI(func() bool { return settles > 0 }) // оживает только после settling
	if !ok {
		t.Fatal("API, оживший в settling-бюджете, обязан дать зелёную пробу (ступень 2)")
	}
	if settles != 1 {
		t.Fatalf("settling-пауз %d, хочу ровно 1 (одна осознанная пауза, не шторм)", settles)
	}
}

// Оба бюджета исчерпаны → false — законный fail-closed: settling исполнен
// ровно один раз (повторных пауз нет), проб больше нет.
func TestWaitOscAxesAPI_BothStagesExhausted(t *testing.T) {
	oscAPIFirstSeams(t)
	settles := 0
	oldSleep := oscSettleSleep
	oscSettleSleep = func(time.Duration) { settles++ }
	t.Cleanup(func() { oscSettleSleep = oldSleep })
	r := ndmTestRunner(t, &fakeTransport{})
	if ok := r.waitOscAxesAPI(func() bool { return false }); ok {
		t.Fatal("мёртвый API в обоих бюджетах обязан дать false (fail-closed)")
	}
	if settles != 1 {
		t.Fatalf("settling-пауз %d, хочу ровно 1 (ступень 2 — одна повторная проба)", settles)
	}
}

// Защитный контракт: сеам не подан (старый вызывающий) — проба пропущена,
// решает окно осей (true), поведение прежнее.
func TestWaitOscAxesAPI_NilSeam_PassThrough(t *testing.T) {
	oscAPIFirstSeams(t)
	r := ndmTestRunner(t, &fakeTransport{})
	if !r.waitOscAxesAPI(nil) {
		t.Fatal("nil-сеам обязан пропустить API-first ступень (прежнее поведение)")
	}
}

// Интеграция PostDeployGate, хэппи-путь: проба зелёная → окно осей ОТКРЫЛОСЬ
// (oscAxesFn вызывался), гейт прошёл, конверт зелёный.
func TestPostDeployGate_OscAxesAPIFirst_GreenOpensWindow(t *testing.T) {
	oscAPIFirstSeams(t)
	proxyCalls := 0
	respond := func(script string) (string, error) {
		// rt-окно осей: ПУСТОЙ вывод гонит readState в реальные ретраи 2s+4s
		// (Entware-квирк пустого ответа, терпимый в пакете) — фейк обязан
		// отвечать маркером, иначе зелёный тест стоит 6s
		if strings.Contains(script, "KGATE_OSC_RT") {
			return "KGATE_OSC_RT=absent\n", nil
		}
		return respondStack(true, respondProxy0(&proxyCalls, "state: up", "state: up"))(script)
	}
	r := gateTestRunner(t, respond)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{},
		}, nil
	})
	probes := 0
	err := r.PostDeployGate(func() bool { probes++; return true }, seamUp, seamUp)
	if err != nil {
		t.Fatalf("гейт с живым API обязан пройти: %v", err)
	}
	if probes != 1 {
		t.Fatalf("API-first проб = %d, хочу ровно 1 (живой API — нулевая задержка)", probes)
	}
	if axesCalls == 0 {
		t.Fatal("после зелёной пробы окно осей обязано открыться (оси выполнялись)")
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictGreen {
		t.Fatalf("зелёный гейт обязан оставить зелёный конверт: %+v", r.lastOSC)
	}
}

// Интеграция PostDeployGate, fail-путь: API демона мёртв в ОБОИХ бюджетах →
// окно осей НЕ открывалось (oscAxesFn ни разу не вызван), вердикт fail-closed
// как раньше (*DeployGateFailure; pre зелёный → регрессия → ветка отката,
// .bak нет → NO-BACKUP keep громко — семантика OscPostGateVerdict не менялась).
func TestPostDeployGate_OscAxesAPIFirst_DeadAPIFailClosed(t *testing.T) {
	oscAPIFirstSeams(t)
	proxyCalls := 0
	respond := func(script string) (string, error) {
		switch {
		case strings.Contains(script, "KGATE_STACK"):
			return "KGATE_STACK=up\n", nil
		case strings.Contains(script, "show interface Proxy0") && !strings.Contains(script, "interface Proxy0 up"):
			proxyCalls++
			return "state: up", nil
		case strings.Contains(script, "config.json.bak"):
			return "NO-BACKUP\n", nil
		}
		return "", nil
	}
	r := gateTestRunner(t, respond)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	// pre-оси зелёные: матрица обязана увидеть регрессию (путь отката)
	r.osc.preAxes = osc.Snapshot{
		NDM:      osc.Axis{OK: true},
		DNSIn:    osc.Axis{OK: true},
		NdnProxy: osc.Axis{OK: true},
		Proxy0:   osc.Axis{OK: true},
	}
	r.osc.preAxesKnown = true
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{}, nil
	})
	err := r.PostDeployGate(func() bool { return false }, seamUp, seamUp) // API мёртв всегда
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("исчерпанная API-first проба обязана дать fail-closed *DeployGateFailure: %v", err)
	}
	if axesCalls != 0 {
		t.Fatalf("оси не обязаны выполняться при мёртвом API (окно не открывается): вызовов %d", axesCalls)
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRollbackFailed {
		t.Fatalf("верб красного гейта обязан доехать до конверта (NO-BACKUP keep): %+v", r.lastOSC)
	}
	if !strings.Contains(err.Error(), "API-first") {
		t.Fatalf("вердикт обязан нести диагностику ступени API-first: %v", err)
	}
}

// ---- F1 (фикс-раунд каскада 1e2d35b): API-first проба перед pre-осями ----

// Pre-снапшот при мёртвом-затем-живом API: ступень 1 исчерпана, ступень 2
// (settling-бюджет) оживляет демона → pre-оси сняты у ЖИВОГО демона
// (preAxesKnown=true — база матрицы было/стало доказана), ровно один снапшот.
func TestOscPreSnapshot_APIFirstPreAxes_DeadThenLive(t *testing.T) {
	oscPreStableSeams(t)
	oscAPIFirstSeams(t)
	settles := 0
	oldSleep := oscSettleSleep
	oscSettleSleep = func(time.Duration) { settles++ }
	t.Cleanup(func() { oscSettleSleep = oldSleep })
	rt := &oscTestRouter{pre: oscPreOutput(depRTCfg, depRTHotspot, true, false)}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Proxy0:   osc.Axis{OK: true},
			Bindings: map[string]string{},
		}, nil
	})
	r.SetOscDaemonUp(func() bool { return settles > 0 }) // оживает только в ступени 2
	if err := r.OscPreSnapshot(oscDetourConfig(), false); err != nil {
		t.Fatalf("OscPreSnapshot: %v", err)
	}
	if !r.osc.preAxesKnown {
		t.Fatal("после зелёной API-first пробы pre-оси обязаны быть сняты (preAxesKnown=true)")
	}
	if axesCalls != 1 {
		t.Fatalf("снапшотов осей %d, хочу ровно 1 (проба — по сеаму daemonUp, не по осям)", axesCalls)
	}
	if settles != 1 {
		t.Fatalf("settling-пауз %d, хочу ровно 1 (ступень 2 вернула пробу к жизни)", settles)
	}
}

// Негатив F1: API мёртв в обоих бюджетах → pre-оси честно не сняты громко
// (preAxesKnown=false — прежняя fail-closed семантика матрицы), при этом
// артефакт osc-state уезжает (деплой продолжается: pre-HS — ssh-снапшот).
func TestOscPreSnapshot_APIFirstPreAxes_DeadAPI_UnprovenLoud(t *testing.T) {
	oscPreStableSeams(t)
	oscAPIFirstSeams(t)
	rt := &oscTestRouter{pre: oscPreOutput(depRTCfg, depRTHotspot, true, false)}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		t.Error("оси не обязаны сниматься при мёртвом API (проба не зелёная)")
		return osc.Snapshot{}, nil
	})
	r.SetOscDaemonUp(func() bool { return false })
	var out string
	var err error
	out = captureStdout(t, func() {
		err = r.OscPreSnapshot(oscDetourConfig(), false)
	})
	if err != nil {
		t.Fatalf("OscPreSnapshot при мёртвом API не отказ (pre-HS от API не зависит): %v", err)
	}
	if r.osc.preAxesKnown {
		t.Fatal("мёртвый API в обоих бюджетах обязан оставить preAxesKnown=false")
	}
	if !strings.Contains(out, "pre-оси не сняты") {
		t.Fatalf("обязана быть громкая строка пропуска pre-осей:\n%s", out)
	}
	if len(tr.uploads) != 1 {
		t.Fatalf("артефакт osc-state обязан уехать (деплой продолжается): uploads=%d", len(tr.uploads))
	}
}

// ---- F2 (фикс-раунд каскада 1e2d35b): retry-ветка + консолидация ----

// Retry-ветка (автотоггл) с мёртвым API: первый раунд умирает на proxy0 down
// (ранний красный — egress-проба не вызывается вовсе, «зелёный после
// автотоггла» в этом пути inherent), второй раунд зелёный по proxy0+egress,
// но API-first проба не дождалась и там → тот же fail-closed: оси не
// выполнялись, окно не открывалось, ветка отката (NO-BACKUP keep громко).
func TestPostDeployGate_OscAxesAPIFirst_RetryBranch_FailClosed(t *testing.T) {
	oscAPIFirstSeams(t)
	proxyCalls := 0
	respond := func(script string) (string, error) {
		switch {
		case strings.Contains(script, "KGATE_STACK"):
			return "KGATE_STACK=up\n", nil
		case strings.Contains(script, "show interface Proxy0") && !strings.Contains(script, "interface Proxy0 up"):
			proxyCalls++
			if proxyCalls == 1 {
				return "state: down", nil
			}
			return "state: up", nil
		case strings.Contains(script, "config.json.bak"):
			return "NO-BACKUP\n", nil
		}
		return "", nil
	}
	r := gateTestRunner(t, respond)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	r.osc.preAxes = osc.Snapshot{
		NDM:      osc.Axis{OK: true},
		DNSIn:    osc.Axis{OK: true},
		NdnProxy: osc.Axis{OK: true},
		Proxy0:   osc.Axis{OK: true},
	}
	r.osc.preAxesKnown = true
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{}, nil
	})
	err := r.PostDeployGate(func() bool { return false }, seamUp, seamUp) // API мёртв всегда
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("retry-ветка с мёртвым API обязана дать fail-closed *DeployGateFailure: %v", err)
	}
	if got := toggleCount(r); got != 1 {
		t.Fatalf("автотогглов %d, хочу ровно 1 (retry-ветка)", got)
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, хочу 2 (down → toggle → up)", proxyCalls)
	}
	if axesCalls != 0 {
		t.Fatalf("оси не обязаны выполняться при мёртвом API (окно не открывается): %d", axesCalls)
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRollbackFailed {
		t.Fatalf("верб fail-closed обязан доехать до конверта: %+v", r.lastOSC)
	}
	if !strings.Contains(err.Error(), "после автотоггла") {
		t.Fatalf("вердикт retry-ветки обязан нести атрибуцию раунда: %v", err)
	}
}

// ---- F7 (фикс-раунд каскада 1e2d35b): честная матрица синтезированных осей ----

// oscMatrix распознаёт «оси не выполнялись»: формулировка «не доказана» (не
// «снос против pre-HS», не «было зелёным, стало красным» — измерений не
// было), голос отката СОХРАН при любом pre — зелёном и КРАСНОМ (red→red
// keep в этом пути недостижим; прежнее распределение rollback; пин
// безопасности-ноги на VerdictRollbackFixed-пути — интеграционный в
// TestPostDeployGate_OscAxesAPIFirst_DeadAPIFailClosed).
func TestOscMatrix_AxesNotExecuted_HonestWordingAndVote(t *testing.T) {
	detail := oscAxesNotExecutedMark + ": API демона не ожил за оба бюджета API-first пробы"
	res := osc.VerifyResult{Green: false}
	for _, name := range []string{osc.AxisNDM, osc.AxisDNSIn, osc.AxisNdnProxy, osc.AxisBindings} {
		res.Axes = append(res.Axes, osc.AxisResult{Name: name, OK: false, Detail: detail})
	}
	mk := func(preOK bool) (regress, kept []string) {
		r := ndmTestRunner(t, &fakeTransport{})
		r.osc.taken = true
		r.osc.preAxesKnown = true
		r.osc.preAxes = osc.Snapshot{
			NDM:      osc.Axis{OK: preOK},
			DNSIn:    osc.Axis{OK: preOK},
			NdnProxy: osc.Axis{OK: preOK},
			Proxy0:   osc.Axis{OK: preOK},
		}
		regress, kept, _ = r.oscMatrix("тест", true, res)
		return regress, kept
	}
	regress, kept := mk(true)
	if len(regress) != 4 || len(kept) != 0 {
		t.Fatalf("pre зелёный: голос отката по всем 4 осям: regress=%v kept=%v", regress, kept)
	}
	for _, w := range regress {
		if strings.Contains(w, "снос против pre-HS") || strings.Contains(w, "было зелёным") {
			t.Fatalf("недоказанная ось не подписывается сносом/регрессией измерений: %s", w)
		}
		if !strings.Contains(w, "не доказана") {
			t.Fatalf("честная формулировка «не доказана» обязана быть: %s", w)
		}
	}
	regressRed, keptRed := mk(false) // pre КРАСНЫЙ: red→red keep недостижим
	if len(regressRed) != 4 || len(keptRed) != 0 {
		t.Fatalf("pre красный: голос отката сохранён (прежнее распределение rollback): regress=%v kept=%v", regressRed, keptRed)
	}
}

// ---- F3 (QA): бэкофф-математика ступени 1 ----

// Последовательность пауз ступени 1: старт = oscAxesBootPause (инжект 1ms —
// прод-значение time.Second не пиннится напрямую, сеам тестовый), удвоение
// 1,2,4,8,16…, кламп на gateBootPollCap достигается в окне (хвостовая пауза =
// cap) — паттерн waitDaemonBoot.
func TestWaitOscAxesAPI_BackoffSequence(t *testing.T) {
	oldWait, oldPause, oldSleep := oscAxesBootWait, oscAxesBootPause, oscAxesBootSleep
	oscAxesBootWait, oscAxesBootPause = 20*time.Millisecond, time.Millisecond
	var pauses []time.Duration
	oscAxesBootSleep = func(d time.Duration) { pauses = append(pauses, d) }
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		oscAxesBootWait, oscAxesBootPause, oscAxesBootSleep = oldWait, oldPause, oldSleep
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	r := ndmTestRunner(t, &fakeTransport{})
	if r.waitOscAxesAPI(func() bool { return false }) {
		t.Fatal("мёртвый API обязан исчерпать окно ступени 1 (false)")
	}
	want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 16 * time.Millisecond}
	if len(pauses) < len(want)+1 {
		t.Fatalf("пауз %d, хочу > %d (окно 20ms при no-op сне накручивает удвоения до cap)", len(pauses), len(want))
	}
	for i, w := range want {
		if pauses[i] != w {
			t.Fatalf("пауза[%d]=%v, хочу %v (удвоение от стартовой)", i, pauses[i], w)
		}
	}
	for _, p := range pauses {
		if p > gateBootPollCap {
			t.Fatalf("пауза %v превысила cap %v", p, gateBootPollCap)
		}
	}
	if pauses[len(pauses)-1] != gateBootPollCap {
		t.Fatalf("хвостовая пауза %v, хочу cap %v (кламп обязан достигаться в окне)", pauses[len(pauses)-1], gateBootPollCap)
	}
}

// ---- F4 (QA): старый путь — osc.taken=true при НЕподанном сеаме осей ----

// Прод-вход (internal/deployer/stages.go — re-пин F2; до F2 — main.go)
// всегда подаёт SetOscAxesFn; ветка защитная, но обязана
// остаться громкой и прежней по семантике: API-first ступени нет (daemonUp
// ни разу не зван — короткое замыкание до пробы), oscGateAxes громко
// пропускает оси, гейт решают proxy0+egress.
func TestPostDeployGate_OscAxesNilSeam_OldPathLoud(t *testing.T) {
	oscAPIFirstSeams(t)
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: up", "state: up")))
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	probes := 0
	var err error
	var out string
	out = captureStdout(t, func() {
		err = r.PostDeployGate(func() bool { probes++; return true }, seamUp, seamUp)
	})
	if err != nil {
		t.Fatalf("nil-сеам осей обязан пройти прежним путём (proxy0+egress): %v", err)
	}
	if probes != 0 {
		t.Fatalf("API-first проб %d, хочу 0 (защитная ветка замыкает до пробы)", probes)
	}
	if !strings.Contains(out, "сеам осей не подан") {
		t.Fatalf("ветка обязана остаться громкой:\n%s", out)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy0 пробован %d раз, хочу 1 (без toggle)", proxyCalls)
	}
}

// ---- аддендум фикс-раунда: пины путей restampDeployEpoch (F5-нога) ----
// Байты deployEpochScript запиннены в healthgate_test.go (wantEpochScript) —
// здесь на константу ТОЛЬКО ссылаемся, не дублируя.

// (1) Вход в окно осей (oscAxesWindowOrVerdict, не-nil сеам): ровно один
// пере-штамп deploy-маркера ДО пробы; окно при этом реально открывается
// (зелёные оси → конверт «✓ PV»).
func TestOscAxesWindowOrVerdict_RestampsEpochAtEntry(t *testing.T) {
	oscAPIFirstSeams(t)
	epochStamps := 0
	respond := func(script string) (string, error) {
		if strings.Contains(script, deployEpochScript) {
			epochStamps++
			return "ok\n", nil
		}
		if strings.Contains(script, "KGATE_OSC_RT") {
			return "KGATE_OSC_RT=absent\n", nil // пустой вывод = ретраи readState 2s+4s
		}
		return "ok\n", nil
	}
	r := ndmTestRunner(t, &fakeTransport{respond: respond})
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{},
		}, nil
	})
	if err := r.oscAxesWindowOrVerdict(func() bool { return true }, ""); err != nil {
		t.Fatalf("зелёный путь хвоста осей обязан пройти: %v", err)
	}
	if epochStamps != 1 {
		t.Fatalf("пере-штампов на входе окна осей %d, хочу ровно 1", epochStamps)
	}
	if axesCalls == 0 || r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictGreen {
		t.Fatalf("окно осей обязано открыться после зелёной пробы: axes=%d lastOSC=%+v", axesCalls, r.lastOSC)
	}
}

// (1б) Вход в OscPostGateVerdict: ровно один пере-штамп; на keep-пути
// (red→red, без хвоста отката) это ЕДИНСТВЕННЫЙ ssh-вызов — счётчик
// транспорта пиннит отсутствие лишних ног.
func TestOscPostGateVerdict_RestampsEpochAtEntry(t *testing.T) {
	epochStamps := 0
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, deployEpochScript) {
			epochStamps++
		}
		return "ok\n", nil
	}}
	r := ndmTestRunner(t, tr)
	r.osc.preAlive = false // красная база + пустой post = red→red keep (OSC-6)
	err := r.OscPostGateVerdict("тест: туннель не подтверждён при красной базе", false, osc.VerifyResult{})
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("вердикт гейта обязан быть *DeployGateFailure: %v", err)
	}
	if epochStamps != 1 {
		t.Fatalf("пере-штампов на входе вердикта %d, хочу ровно 1", epochStamps)
	}
	if len(tr.scripts) != 1 {
		t.Fatalf("ssh-вызовов на keep-пути %d, хочу ровно 1 (пере-штамп без лишних ног)", len(tr.scripts))
	}
}

// (2) Отказ транспорта на пере-штампе: громкий WARN с именем шага, ВЕРДИКТ-
// ВЕС НЕ добавлен (failures не растёт, гейт продолжает решать пробами —
// окно осей открылось, конверт зелёный).
func TestRestampDeployEpoch_TransportWarnNoVerdictWeight(t *testing.T) {
	oscAPIFirstSeams(t)
	respond := func(script string) (string, error) {
		if strings.Contains(script, deployEpochScript) {
			return "", errors.New("транспорт лёг (фейк)")
		}
		if strings.Contains(script, "KGATE_OSC_RT") {
			return "KGATE_OSC_RT=absent\n", nil
		}
		return "ok\n", nil
	}
	r := ndmTestRunner(t, &fakeTransport{respond: respond})
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	axesCalls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		axesCalls++
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{},
		}, nil
	})
	var err error
	var out string
	out = captureStdout(t, func() {
		err = r.oscAxesWindowOrVerdict(func() bool { return true }, "")
	})
	if err != nil {
		t.Fatalf("провал пере-штампа — не вердикт, гейт продолжает пробами: %v", err)
	}
	if !strings.Contains(out, "пере-штамп deploy-маркера не удался") {
		t.Fatalf("обязан быть громкий WARN пере-штампа:\n%s", out)
	}
	if r.failures != 0 {
		t.Fatalf("пере-штамп не добавляет вердикт-вес (failures=%d, хочу 0)", r.failures)
	}
	if axesCalls == 0 || r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictGreen {
		t.Fatalf("после WARN окно осей обязано открыться штатно: axes=%d lastOSC=%+v", axesCalls, r.lastOSC)
	}
}

// (3) dry-skip: r.dry=true → ssh не зовётся ни разу (счётчик транспорта == 0).
func TestRestampDeployEpoch_DrySkipsTransport(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.dry = true
	r.restampDeployEpoch()
	if len(tr.scripts) != 0 {
		t.Fatalf("dry: ssh не зовётся ни разу (вызовов %d): %v", len(tr.scripts), tr.scripts)
	}
}
