package daemon

// Тесты OSC полного круга toggle (фаза-1, срез К2; спека §6): green-круг
// (ровно один «✓ PV», артефакт снят, save после PV), dns-red → ROLLED BACK
// ровно одним обратным вербом + повторный PV зелёный, ndm ERR mid-way →
// ROLLBACK FAILED громко, red→red keep (OSC-6: ноль обратных вербов),
// breaker pre-flight отказ = ноль мутаций. Хаос = последовательности ответов
// ndm-сеанса + сеамов проб (osc.PVProbes через d.*, osc.PVSleep/PVWindow).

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

// oscRedDNSMonitor — detour-монитор с управляемой осью dns-in: dnsInOK
// переключается тестом (зелёная база → красный post), ndn-плечо живо,
// rounds=1 и lastRound/dnsInAt = сейчас (stale=ok на реальных часах —
// фиксированный now oscClockMonitor давал бы «stale» на PV-пробах).
func oscRedDNSMonitor(t *testing.T) *dnsHealthMonitor {
	t.Helper()
	m, _ := oscClockMonitor(t)
	m.detourMode = true
	m.bridgeHost = "192.0.2.1"
	m.mu.Lock()
	m.nowFn = func() time.Time { return time.Now() }
	m.lastRound = time.Now()
	m.dnsInSeen = true
	m.dnsInOK = true
	m.dnsInAt = time.Now()
	m.mu.Unlock()
	return m
}

// oscFakeNDM — динамический ndm-сеанс: proxy0 меняет состояние после верба
// toggle; хуки (onVerb) — точки хаоса (переключить dnsInOK, сломать ndm).
type oscFakeNDM struct {
	inner     *fakeNDM
	proxy0    string // состояние ДО верба
	afterVerb string // состояние ПОСЛЕ верба ("" = не менять)
	verbs     []string
	nowBroken bool // после срабатывания: всё отвечает ERR-поверхностью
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
		if f.onVerb != nil {
			f.onVerb()
		}
		if f.afterVerb != "" {
			f.proxy0 = f.afterVerb
			f.afterVerb = ""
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

// Green-круг: ровно один «✓ PV», артефакт снят по завершении, intent
// приземлён, save после PV (замена «sleep 1 + save + sleep 5»), статус-поле
// osc=green, JSON несёт osc + osc_report (golden-форма CLI-рендера §6).
func TestToggleCircle_Green(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down", afterVerb: "state: up"}
	d, dir := oscToggleDaemon(t, f)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
	d.toggleHandler()(rec, req)
	if rec.Code != 200 {
		t.Fatalf("green круг обязан 200: %d %s", rec.Code, rec.Body.String())
	}
	var rep map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("ответ не JSON: %v", err)
	}
	if rep["osc"] != "green" {
		t.Fatalf("osc = %q, хочу green: %v", rep["osc"], rep)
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
	if d.lastOscStatus() != "green" {
		t.Fatalf("статус-поле osc = %q, хочу green", d.lastOscStatus())
	}
	// обратных вербов не было (откат не нужен)
	if f.count("interface Proxy0 down") != 0 {
		t.Fatalf("зелёный круг не должен слать обратный верб: %v", f.verbs)
	}
}

// dns-red при зелёном pre → ROLLED BACK ровно ОДНИМ обратным вербом +
// повторный PV зелёный + save только после подтверждённой стабильности
// (урок 24.12).
func TestToggleCircle_DnsRed_RolledBack_OneReverseVerb(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down", afterVerb: "state: up"}
	d, dir := oscToggleDaemon(t, f)
	m := oscRedDNSMonitor(t)
	d.dnsH = m
	// хаос: верб toggle on гасит dns-in (цепь не поднялась); ОБРАТНЫЙ верб
	// возвращает (повторный PV обязан позеленеть — откат верифицируется)
	f.onVerb = func() {
		if len(f.verbs) == 1 { // первый (прямой) верб
			m.mu.Lock()
			m.dnsInOK = false
			m.mu.Unlock()
			return
		}
		m.mu.Lock() // обратный верб отката — ось ожила
		m.dnsInOK = true
		m.mu.Unlock()
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
	d.toggleHandler()(rec, req)
	if rec.Code != 200 {
		t.Fatalf("круг с откатом обязан 200 (вердикт в поле osc): %d %s", rec.Code, rec.Body.String())
	}
	var rep map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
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
	// артефакт снят, статус-поле несёт вердикт
	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); !os.IsNotExist(err) {
		t.Fatalf("артефакт обязан быть снят после круга с откатом: %v", err)
	}
	if d.lastOscStatus() != "rolled_back" {
		t.Fatalf("статус-поле osc = %q, хочу rolled_back", d.lastOscStatus())
	}
}

// ndm ERR mid-way (клин посреди круга) → откат сделанного, ROLLBACK FAILED
// громко: manual несёт ключи HS-захвата, обратный верб попытан РОВНО ОДИН.
func TestToggleCircle_NdmErrMidway_RollbackFailed(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down", afterVerb: "state: up"}
	d, _ := oscToggleDaemon(t, f)
	f.onVerb = func() { f.nowBroken = true } // клин сразу после мутации

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
	d.toggleHandler()(rec, req)
	var rep map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || rep["osc"] != "rollback_failed" {
		t.Fatalf("osc = %q (code %d), хочу rollback_failed:\n%s", rep["osc"], rec.Code, rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "=== OSC: ROLLBACK FAILED ===") {
		t.Fatalf("нет блока ROLLBACK FAILED:\n%s", rep["osc_report"])
	}
	for _, mac := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"} {
		if !strings.Contains(rep["osc_report"], mac) {
			t.Fatalf("manual обязан нести ключи из HS-захвата (%s):\n%s", mac, rep["osc_report"])
		}
	}
	if got := f.count("interface Proxy0 down"); got != 1 {
		t.Fatalf("обратных вербов = %d, хочу ровно 1 и без шторма: %v", got, f.verbs)
	}
}

// red→red keep (OSC-6): ось была красной ДО toggle → откат не выполняется,
// ноль обратных вербов, громкий диагноз в конверте, rc-семантика не-зелёного.
func TestToggleCircle_RedPre_IsLoudKeep_NoRollback(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down", afterVerb: "state: up"}
	d, _ := oscToggleDaemon(t, f)
	m := oscRedDNSMonitor(t)
	m.mu.Lock()
	m.dnsInOK = false // красная база: dns-in не отвечал и до toggle
	m.mu.Unlock()
	d.dnsH = m

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
	d.toggleHandler()(rec, req)
	var rep map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep["osc"] != "rollback_failed" {
		t.Fatalf("red→red keep обязан дать не-зелёный вердикт: %q\n%s", rep["osc"], rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "OSC-6") {
		t.Fatalf("конверт keep обязан нести диагноз OSC-6:\n%s", rep["osc_report"])
	}
	if f.count("interface Proxy0 down") != 0 {
		t.Fatalf("red→red не должен откатывать (не откатывать причину): %v", f.verbs)
	}
}

// toggle off: egress-инверсия (§1.2 ось 4). Ожидаемо красный (туннель
// опустился) — зелёный круг; туннель НЕ опустился (egress жив при ожидании
// красного) — регрессия: ROLLED BACK обратным вербом (OSC-3).
func TestToggleCircle_Off_EgressInversion(t *testing.T) {
	{
		f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up", afterVerb: "state: down"}
		d, _ := oscToggleDaemon(t, f)
		oscEgressSeam(d, false) // туннель опустился — egress мёртв, как ожидалось

		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"off"}`))
		d.toggleHandler()(rec, req)
		var rep map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || rep["osc"] != "green" {
			t.Fatalf("toggle off с ожидаемо-красным egress обязан быть зелёным: %q\n%s", rep["osc"], rep["osc_report"])
		}
		if f.count("interface Proxy0 up") != 0 {
			t.Fatalf("ожидаемо-красный исход не должен откатываться: %v", f.verbs)
		}
	}
	{
		f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up", afterVerb: "state: down"}
		d, _ := oscToggleDaemon(t, f)
		oscEgressSeam(d, true) // ndm сказал down, но egress ЖИВ — опускание не доказано
		// обратный верб возвращает туннель (egress ожил) — повторный PV зелёный
		f.onVerb = func() {
			if len(f.verbs) > 1 {
				oscEgressSeam(d, false)
			}
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"off"}`))
		d.toggleHandler()(rec, req)
		var rep map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep["osc"] != "rolled_back" {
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
