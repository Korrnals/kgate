package daemon

// Тесты OSC полного круга toggle (фаза-1, срез К2 + фиксы каскад-ревью
// P1-1 и PV×БЮДЖЕТ; спека §6). oscFakeNDM несёт ПРОД-ФИЗИКУ: верб toggle
// меняет proxy0 на КАЖДОМ вербе (обратный верб отката реально возвращает
// состояние) — прежний фейк «замирал» в запрошенном состоянии (afterVerb
// съедался первым вербом), и инвертированный вердикт отката (P1-1) не
// ловился. Сценарии: green-круг (ровно один «✓ PV», save после PV); ndn-
// регрессия toggle on из down → ROLLED BACK ровно одним обратным вербом
// (честная физика базы: dns-in красный на pre — туннель был опущен);
// отклонённый обратный верб → ROLLBACK FAILED; «on при уже поднятом» +
// ndn-регрессия → обратный верб НЕ опускает туннель, поднятый ДО команды
// (направление из pre-снапшота); red→red keep (OSC-6: ноль обратных вербов);
// sentinel ndm (breaker/budget) → оси недоказуемы, keep без отката
// (PV×БЮДЖЕТ); breaker pre-flight отказ = ноль мутаций. Хаос =
// последовательности ответов ndm-сеанса + сеамов проб (osc.PVProbes через
// d.*, osc.PVSleep/PVWindow).

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

// oscSeamSpeedup — сжатие PV-окна для тестов: 1мс окно, нулевой гэп, sleep —
// no-op (никаких реальных sleep; красная ось выгорает потолком попыток).
func oscSeamSpeedup(t *testing.T) {
	t.Helper()
	oldWin, oldGap, oldSleep := osc.PVWindow, osc.PVAttemptGap, osc.PVSleep
	osc.PVWindow, osc.PVAttemptGap = time.Millisecond, 0
	osc.PVSleep = func(time.Duration) {}
	t.Cleanup(func() { osc.PVWindow, osc.PVAttemptGap, osc.PVSleep = oldWin, oldGap, oldSleep })
}

// oscEgressSeam — сеам пробы egress (clash delay-test): v — вердикт-тело
// (delay>0 = жив) либо ошибка (инфра). База + оба endpoint'а — фиктивный
// адрес; HTTP не исполняется (entryProbeGet подменён).
func oscEgressSeam(d *Daemon, alive bool) {
	d.entryProbeBases = []string{"127.0.0.1:9"}
	if alive {
		d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
			return 200, []byte(`{"delay":20}`), nil
		}
		return
	}
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return 504, []byte(`{"message":"Timeout"}`), nil
	}
}

// oscDNSMonitor — detour-монитор с управляемыми осями: dnsInOK/ndnOK
// переключаются тестом (хаос = последовательность состояний; ndn-плечо —
// через ndnBadSince — источник chainView «degraded»), rounds=1 и
// lastRound/*At = сейчас (stale=ok на реальных часах — фиксированный now
// oscClockMonitor давал бы «stale» на PV-пробах). ЧЕСТНАЯ ФИЗИКА БАЗЫ:
// dnsInOK=false при опущенном туннеле — детур-апстримы через туннель мертвы
// (прежде база была зелёной при down-туннеле — нефизично).
func oscDNSMonitor(t *testing.T, dnsInOK, ndnOK bool) *dnsHealthMonitor {
	t.Helper()
	m, _ := oscClockMonitor(t)
	m.detourMode = true
	m.bridgeHost = "192.0.2.1"
	m.mu.Lock()
	m.nowFn = func() time.Time { return time.Now() }
	m.lastRound = time.Now()
	m.dnsInSeen = true
	m.dnsInOK = dnsInOK
	m.dnsInAt = time.Now()
	if ndnOK {
		m.ndnBadSince = time.Time{}
	} else {
		m.ndnBadSince = time.Now()
	}
	m.mu.Unlock()
	return m
}

// oscNdnSet — хаос ndn-плеча монитора (alive: canary healthy; dead:
// ndnBadSince → chainView «degraded»).
func oscNdnSet(m *dnsHealthMonitor, alive bool) {
	m.mu.Lock()
	if alive {
		m.ndnBadSince = time.Time{}
	} else {
		m.ndnBadSince = time.Now()
	}
	m.mu.Unlock()
}

// oscFakeNDM — динамический ndm-сеанс с прод-физикой: верб `interface
// Proxy0 up|down` МЕНЯЕТ состояние на каждом вызове (отклонённый верб —
// nowBroken — состояние не трогает). onVerb — точка хаоса ПОСЛЕ смены
// состояния (переключить оси монитора, сломать ndm следующим вызовам).
type oscFakeNDM struct {
	inner     *fakeNDM
	proxy0    string // текущее состояние ("state: up|down")
	verbs     []string
	nowBroken bool // всё отвечает ERR-поверхностью (вызовы не выполняются)
	onVerb    func()
}

func (f *oscFakeNDM) run(cmd string) string {
	// верб записывается ДО хаоса: ndm мог ОТКЛОНИТЬ верб (ERR-поверхность) —
	// «попытан» он всё равно был (семантика счётчика «ровно один»)
	if strings.HasPrefix(cmd, "interface Proxy0 ") {
		f.verbs = append(f.verbs, cmd)
		if f.nowBroken {
			return "ERR(ndm core недоступен: test-хаос — вызов не выполнялся)"
		}
		f.proxy0 = "state: " + strings.TrimPrefix(cmd, "interface Proxy0 ")
		if f.onVerb != nil {
			f.onVerb()
		}
		return "interface Proxy0: ok"
	}
	if f.nowBroken {
		return "ERR(ndm core недоступен: test-хаос — вызов не выполнялся)"
	}
	if cmd == "show interface Proxy0" {
		return f.proxy0 + "\n"
	}
	f.inner.cmds = append(f.inner.cmds, cmd)
	if r, ok := f.inner.responses[cmd]; ok {
		return r
	}
	return ""
}

func (f *oscFakeNDM) count(verb string) int {
	n := 0
	for _, v := range f.verbs {
		if v == verb {
			n++
		}
	}
	return n
}

// oscToggleDaemon — демон круга toggle: intentPath в t.TempDir, scripted ndm
// (hotspot/running-config из ridethrough-фикстур), еgress-сеам, PV-окно
// сжато.
func oscToggleDaemon(t *testing.T, f *oscFakeNDM) (*Daemon, string) {
	t.Helper()
	oscSeamSpeedup(t)
	d, _ := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	f.inner.responses = map[string]string{
		policy.ShowHotspotCmd:       rtHotspot,
		policy.ShowRunningConfigCmd: rtRunCfgVPN,
	}
	d.ndmcFn = f.run
	oscEgressSeam(d, true)
	return d, dir
}

// oscToggleOn — POST /api/v1/toggle {"state": state}, разбор JSON-ответа.
func oscToggleOn(t *testing.T, d *Daemon, state string) (int, map[string]string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"`+state+`"}`))
	d.toggleHandler()(rec, req)
	var rep map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil && rec.Code == 200 {
		t.Fatalf("ответ не JSON: %v", err)
	}
	return rec.Code, rep
}

// Green-круг toggle on из down: ровно один «✓ PV», артефакт снят по
// завершении, intent приземлён, save после PV (замена «sleep 1 + save +
// sleep 5»), статус-поле osc=green, обратных вербов нет. База честная:
// dns-in красный на pre (туннель опущен) и оживает с туннелем.
func TestToggleCircle_Green(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, dir := oscToggleDaemon(t, f)
	m := oscDNSMonitor(t, false, true) // dns-in красный на pre (туннель down), ndn жив
	d.dnsH = m
	f.onVerb = func() { // туннель поднялся — детур ожил (кэш монитора подтянулся)
		m.mu.Lock()
		m.dnsInOK = true
		m.dnsInAt = time.Now()
		m.mu.Unlock()
	}

	code, rep := oscToggleOn(t, d, "on")
	if code != 200 {
		t.Fatalf("green круг обязан 200: %d %s", code, rep)
	}
	if rep["osc"] != "green" {
		t.Fatalf("osc = %q, хочу green: %v", rep["osc"], rep["osc_report"])
	}
	if n := strings.Count(rep["osc_report"], "✓ PV"); n != 1 {
		t.Fatalf("«✓ PV» в зелёном отчёте = %d, хочу ровно 1:\n%s", n, rep["osc_report"])
	}
	if strings.Contains(rep["osc_report"], "ROLLED BACK") || strings.Contains(rep["osc_report"], "ROLLBACK FAILED") {
		t.Fatalf("зелёный отчёт не должен нести блоки отката:\n%s", rep["osc_report"])
	}
	if !strings.Contains(rep["proxy0"], "state: up") {
		t.Fatalf("proxy0-поле из PV-чтения: %q", rep["proxy0"])
	}
	// intent приземлён ДО верба, артефакт снят по завершении круга
	b, err := os.ReadFile(filepath.Join(dir, "intent"))
	if err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent = %q, %v; хочу up", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); !os.IsNotExist(err) {
		t.Fatalf("артефакт osc-state обязан быть снят по завершении круга: %v", err)
	}
	// save — ПОСЛЕ PV (подтверждённая стабильность): последний ndm-вызов
	if n := len(f.inner.cmds); n == 0 || f.inner.cmds[n-1] != policy.SaveCmd {
		t.Fatalf("последний ndm-вызов = %q, хочу save после PV: %v", f.inner.cmds[n-1:], f.inner.cmds)
	}
	if osc, _ := d.lastOscStatus(); osc != "green" {
		t.Fatalf("статус-поле osc = %q, хочу green", osc)
	}
	// обратных вербов не было (откат не нужен)
	if f.count("interface Proxy0 down") != 0 {
		t.Fatalf("зелёный круг не должен слать обратный верб: %v", f.verbs)
	}
}

// ndn-регрессия при toggle on ИЗ DOWN (честная физика: dns-in красный на
// pre — туннель опущен, поэтому red→red по dns-in не голосует) → ROLLED
// BACK ровно ОДНИМ обратным вербом + повторный PV против PRE-осей зелёный +
// save только после подтверждённой стабильности (урок 24.12).
func TestToggleCircle_NdnRed_RolledBack_OneReverseVerb(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, dir := oscToggleDaemon(t, f)
	oscEgressSeam(d, false) // egress мёртв на pre (туннель down) — red→red, не голосует
	m := oscDNSMonitor(t, false, true)
	d.dnsH = m
	// хаос: верб toggle on убивает ndnproxy (LAN-DNS canary); ОБРАТНЫЙ верб
	// возвращает — повторный PV обязан сойтись с PRE (откат верифицируется)
	f.onVerb = func() {
		if len(f.verbs) == 1 { // первый (прямой) верб
			oscNdnSet(m, false)
		} else { // обратный верб отката — canary ожил
			oscNdnSet(m, true)
		}
	}

	code, rep := oscToggleOn(t, d, "on")
	if code != 200 {
		t.Fatalf("круг с откатом обязан 200 (вердикт в поле osc): %d %s", code, rep)
	}
	if rep["osc"] != "rolled_back" {
		t.Fatalf("osc = %q, хочу rolled_back:\n%s", rep["osc"], rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "=== OSC: ROLLED BACK ===") {
		t.Fatalf("нет блока ROLLED BACK:\n%s", rep["osc_report"])
	}
	if strings.Contains(rep["osc_report"], "✓ PV") {
		t.Fatalf("не-зелёный не должен нести «✓ PV»:\n%s", rep["osc_report"])
	}
	if got := f.count("interface Proxy0 down"); got != 1 {
		t.Fatalf("обратных вербов = %d, хочу РОВНО 1 (OSC-3): %v", got, f.verbs)
	}
	// мир вернулся в pre: intent снят (до команды файла не было)
	if _, err := os.Stat(filepath.Join(dir, "intent")); !os.IsNotExist(err) {
		t.Fatalf("intent обязан вернуться к pre (файла не было): %v", err)
	}
	// артефакт снят, статус-поле несёт вердикт
	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); !os.IsNotExist(err) {
		t.Fatalf("артефакт обязан быть снят после круга с откатом: %v", err)
	}
	if osc, _ := d.lastOscStatus(); osc != "rolled_back" {
		t.Fatalf("статус-поле osc = %q, хочу rolled_back", osc)
	}
}

// Отклонённый обратный верб (ndm клин после мутации) → ROLLBACK FAILED
// громко: manual несёт ключи HS-захвата, обратный верб попытан РОВНО ОДИН,
// верб-отказ доказывает провал отката на шаге (шаг-уровень).
func TestToggleCircle_ReverseVerbRejected_RollbackFailed(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	oscEgressSeam(d, false)
	m := oscDNSMonitor(t, false, true)
	d.dnsH = m
	f.onVerb = func() { // первый верб: ndn-регрессия + ndm клин сразу после
		if len(f.verbs) == 1 {
			oscNdnSet(m, false)
			f.nowBroken = true
		}
	}

	code, rep := oscToggleOn(t, d, "on")
	var ok bool
	if code == 200 {
		_, ok = rep["osc"]
	}
	if code != 200 || !ok || rep["osc"] != "rollback_failed" {
		t.Fatalf("osc = %q (code %d), хочу rollback_failed:\n%v", rep["osc"], code, rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "=== OSC: ROLLBACK FAILED ===") {
		t.Fatalf("нет блока ROLLBACK FAILED:\n%s", rep["osc_report"])
	}
	for _, mac := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"} {
		if !strings.Contains(rep["osc_report"], mac) {
			t.Fatalf("manual обязан нести ключи из HS-захвата (%s):\n%s", mac, rep["osc_report"])
		}
	}
	if !strings.Contains(rep["osc_report"], "обратный toggle-верб не подтверждён") {
		t.Fatalf("manual обязан назвать отклонённый обратный верб:\n%s", rep["osc_report"])
	}
	if got := f.count("interface Proxy0 down"); got != 1 {
		t.Fatalf("обратных вербов = %d, хочу ровно 1 и без шторма: %v", got, f.verbs)
	}
}

// «toggle on при уже поднятом туннеле» + ndn-регрессия (каскад P1-1,
// полевой кейс): направление обратного верба выводится из pre-снапшота —
// туннель, поднятый ДО команды, откатом НЕ опускается (верб up
// переутверждает pre-направление), PV2 с pre-ожиданиями верифицирует
// успех → ROLLED BACK при туннеле, оставшемся поднятым.
func TestToggleCircle_OnWhenUp_DnsRegression_TunnelStaysUp(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up"} // туннель поднят ДО команды
	d, _ := oscToggleDaemon(t, f)
	m := oscDNSMonitor(t, true, true) // dns-in зелёный на pre (туннель поднят)
	d.dnsH = m
	f.onVerb = func() {
		if len(f.verbs) == 1 {
			oscNdnSet(m, false) // регрессия canary
		} else {
			oscNdnSet(m, true)
		}
	}

	code, rep := oscToggleOn(t, d, "on")
	if code != 200 || rep["osc"] != "rolled_back" {
		t.Fatalf("osc = %q (code %d), хочу rolled_back:\n%s", rep["osc"], code, rep["osc_report"])
	}
	// обратный верб — pre-направление (up), опускания нет: up-вербов два
	// (команда + переутверждение pre при откате), down-вербов ноль
	for _, v := range f.verbs {
		if v == "interface Proxy0 down" {
			t.Fatalf("откат опустил туннель, поднятый ДО команды (P1-1): %v", f.verbs)
		}
	}
	if got := f.count("interface Proxy0 up"); got != 2 {
		t.Fatalf("вербов up = %d, хочу 2 (команда + переутверждение pre): %v", got, f.verbs)
	}
	if f.proxy0 != "state: up" {
		t.Fatalf("туннель обязан остаться поднятым, состояние %q", f.proxy0)
	}
	if !strings.Contains(rep["osc_report"], "ROLLED BACK") {
		t.Fatalf("успешный откат обязан быть ROLLED BACK:\n%s", rep["osc_report"])
	}
}

// red→red keep (OSC-6): ось была красной ДО toggle и осталась красной →
// откат не выполняется, ноль обратных вербов, громкий диагноз в конверте.
func TestToggleCircle_RedPre_IsLoudKeep_NoRollback(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	d.dnsH = oscDNSMonitor(t, false, true) // dns-in красный на pre и после верба

	code, rep := oscToggleOn(t, d, "on")
	if code != 200 {
		t.Fatalf("keep-круг обязан 200 (вердикт в поле osc): %d %s", code, rep)
	}
	if rep["osc"] != "kept" {
		t.Fatalf("red→red keep обязан дать kept (К5-hardening п.5): %q\n%s", rep["osc"], rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "KEPT") {
		t.Fatalf("конверт keep обязан нести KEPT-заголовок:\n%s", rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "OSC-6") {
		t.Fatalf("конверт keep обязан нести диагноз OSC-6:\n%s", rep["osc_report"])
	}
	if f.count("interface Proxy0 down") != 0 {
		t.Fatalf("red→red не должен откатывать (не откатывать причину): %v", f.verbs)
	}
}

// Каскад PV×БЮДЖЕТ: sentinel ndm (breaker открыт посреди круга) → оси
// НЕДОКАЗУЕМЫ (вызов не выполнялся), голосов регрессии нет → громкий keep,
// НОЛЬ обратных вербов (ложный авто-откат работающего мира недопустим).
func TestToggleCircle_NdmSentinel_KeepNoRollback(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	f.onVerb = func() { // посреди круга breaker открылся (бюджет/клин)
		d.ndmBr = ndmBreaker{armed: true, left: 0, openUntil: time.Now().Add(time.Hour), nowFn: time.Now}
	}

	code, rep := oscToggleOn(t, d, "on")
	if code != 200 {
		t.Fatalf("keep-круг обязан 200: %d %s", code, rep)
	}
	if rep["osc"] != "kept" {
		t.Fatalf("keep по недоказуемым осям обязан дать kept: %q\n%s", rep["osc"], rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "НЕДОКАЗУЕМЫ") || !strings.Contains(rep["osc_report"], "sentinel") {
		t.Fatalf("конверт обязан честно назвать недоказуемые оси:\n%s", rep["osc_report"])
	}
	if got := f.count("interface Proxy0 down"); got != 0 {
		t.Fatalf("sentinel-оси не дают голоса регрессии — откат недопустим: %v", f.verbs)
	}
	if len(f.verbs) != 1 {
		t.Fatalf("после мутации не должно быть ни одного верба: %v", f.verbs)
	}
}

// toggle off: egress-инверсия (§1.2 ось 4). Ожидаемо красный (туннель
// опустился) — зелёный круг; туннель НЕ опустился (egress жив при ожидании
// красного) — регрессия: ROLLED BACK обратным вербом (OSC-3, pre-направление
// up — верб возвращает туннель).
func TestToggleCircle_Off_EgressInversion(t *testing.T) {
	{
		f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up"}
		d, _ := oscToggleDaemon(t, f)
		oscEgressSeam(d, false) // туннель опустился — egress мёртв, как ожидалось

		code, rep := oscToggleOn(t, d, "off")
		if code != 200 || rep["osc"] != "green" {
			t.Fatalf("toggle off с ожидаемо-красным egress обязан быть зелёным: %q\n%s", rep["osc"], rep["osc_report"])
		}
		if f.count("interface Proxy0 up") != 0 {
			t.Fatalf("ожидаемо-красный исход не должен откатываться: %v", f.verbs)
		}
	}
	{
		f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up"}
		d, _ := oscToggleDaemon(t, f)
		// ndm сказал down, но egress ЖИВ и оставался жив на pre — опускание
		// не доказано. Честная физика (фикс P1-1): обратный верб возвращает
		// pre-направление (up), и PV2 с pre-ожиданиями (egress жив на pre)
		// верифицирует успех — прежний хаос гасил seam под инвертированное
		// ожидание команды, маскируя замёрзший мир фейка.
		oscEgressSeam(d, true)

		code, rep := oscToggleOn(t, d, "off")
		if code != 200 || rep["osc"] != "rolled_back" {
			t.Fatalf("живой egress при toggle off — регрессия оси, хочу rolled_back: %q\n%s", rep["osc"], rep["osc_report"])
		}
		if got := f.count("interface Proxy0 up"); got != 1 {
			t.Fatalf("обратных вербов = %d, хочу ровно 1: %v", got, f.verbs)
		}
		if !strings.Contains(rep["osc_report"], "egress") {
			t.Fatalf("причина обязана назвать ось egress:\n%s", rep["osc_report"])
		}
	}
}

// osc-1 pre-flight: открытый breaker → «toggle отложен», ноль мутаций:
// intent НЕ записан, ни одного ndm-спавна, артефакта нет, 500.
func TestTogglePreflight_Breaker_ZeroMutations(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up"}
	d, dir := oscToggleDaemon(t, f)
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"off"}`))
	d.toggleHandler()(rec, req)
	if rec.Code != 500 {
		t.Fatalf("pre-flight отказ = 500, получил %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "toggle отложен") {
		t.Fatalf("отказ обязан называться «toggle отложен»: %s", rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "intent")); !os.IsNotExist(err) {
		t.Fatalf("intent обязан остаться незаписанным (ноль мутаций): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); !os.IsNotExist(err) {
		t.Fatalf("артефакт при pre-flight отказе не должен остаться: %v", err)
	}
	if len(f.inner.cmds) != 0 || len(f.verbs) != 0 {
		t.Fatalf("ноль ndm-спавнов при sentinel-отказе: cmds=%v verbs=%v", f.inner.cmds, f.verbs)
	}
}

// К5-hardening п.11 (design F8): MAC из HS-захвата, отсутствующий в живой
// таблице hotspot, вербе не подлежит (ndm отверг бы перевод отсутствующего
// host'а) — skip с громкой строкой; остальные ключи возвращаются как прежде.
// Пин на ожившую known-мапу (прежде строилась впустую).
func TestRebindFromCapture_SkipsMacMissingFromHotspot(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	// живое состояние = открытое окно: ee:01 временно NO-VPN — возврат VPN
	f.inner.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	var logs []string
	rb := d.rebindFromCapture(map[string]string{
		"aa:bb:cc:dd:ee:01": policy.PolicyVPN, // в живой таблице есть — временная NO-VPN возвращается
		"aa:bb:cc:dd:ee:99": policy.PolicyVPN, // исчез из таблицы — вербы нет
	}, func(s string) { logs = append(logs, s) })

	// пропущенный ключ — легитимный исход (вернуть нечем): restore остального
	// подтверждён
	if !rb.confirmed {
		t.Fatalf("restore без провалов обязан быть подтверждён: %+v", rb)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "aa:bb:cc:dd:ee:99 отсутствует в живой таблице hotspot") {
		t.Fatalf("исчезнувший MAC обязан быть пропущен с громкой строкой: %v", logs)
	}
	for _, c := range f.inner.cmds {
		if strings.Contains(c, "ee:99") {
			t.Fatalf("MAC вне живой таблицы не вербуется: %v", f.inner.cmds)
		}
	}
	if strings.Contains(joined, "ee:01 отсутствует") {
		t.Fatalf("присутствующий MAC не должен ловить skip-строку: %v", logs)
	}
	if n := rtVerbCount(f.inner, "aa:bb:cc:dd:ee:01 policy VPN"); n != 1 {
		t.Fatalf("присутствующий MAC обязан вернуться ровно одним вербом: %v", f.inner.cmds)
	}
	if !strings.Contains(rb.desc, "возвращено 1") || !strings.Contains(rb.desc, "пропущено 1") {
		t.Fatalf("desc обязан отчитать restored=1/skipped=1: %s", rb.desc)
	}
}
