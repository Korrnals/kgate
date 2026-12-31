package daemon

// H3+H4 (v1.19.8, срез волной-H по решению архкома): dead-egress рантайм-контур
// + ride-through закрытие по egress-green + ослабление OSC-строгости на новых
// MAC. Инцидент 30.12: «Proxy0 up» административный, egress мёртв — default
// держится на мёртвом туннеле; ride-through по admin-up возвращает устройства
// обратно в мёртвый туннель.
//
// Праймитивы-прецеденты: fake-egress seam — boot_autoup_test.go /
// selfstop_v1196_test.go (d.egressProbeFn); rt-фикстуры/обвязка —
// ridethrough_test.go; OSC круг — osc_toggle_test.go (oscFakeNDM/oscToggleDaemon).
// Хост-независимость (шов-правило 433ae78c): t.TempDir + фейки, сети нет.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// deHarness — H3-юнит: testDaemon + intent/маркер в tmpdir + egress-очередь +
// ПРОД-ФИЗИКА Proxy0 (паттерн oscFakeNDM: верб up|down МЕНЯЕТ состояние —
// ре-drop-ветка читает честный admin-state, а не застывший fixture).
// results — скрипт проб (error=красная, nil=зелёная); очередь короче тиков —
// держит последний элемент (паттерн selfstop-швов).
type deHarness struct {
	d      *Daemon
	fake   *fakeNDM
	nd     *deNDM
	dir    string
	logs   *[]string
	probes *deProbes
}

type deNDM struct {
	fake  *fakeNDM
	state string
}

func (n *deNDM) run(cmd string) string {
	n.fake.cmds = append(n.fake.cmds, cmd)
	if cmd == "interface Proxy0 up" || cmd == "interface Proxy0 down" {
		n.state = "state: " + strings.TrimPrefix(cmd, "interface Proxy0 ")
		return "interface Proxy0: ok"
	}
	if cmd == "show interface Proxy0" {
		return n.state + "\n"
	}
	if r, ok := n.fake.responses[cmd]; ok {
		return r
	}
	return ""
}

type deProbes struct {
	results []error
	calls   int
	addrs   []string
}

func (p *deProbes) fn(addr string) error {
	i := p.calls
	if i >= len(p.results) {
		i = len(p.results) - 1
	}
	p.calls++
	p.addrs = append(p.addrs, addr)
	return p.results[i]
}

func deDaemon(t *testing.T, proxy0 string, results ...error) *deHarness {
	t.Helper()
	d, fake := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	d.cfg.Daemon.RelayListen = "127.0.0.1:9"
	nd := &deNDM{fake: fake, state: proxy0}
	d.ndmcFn = nd.run
	p := &deProbes{results: results}
	d.egressProbeFn = p.fn
	logs := &[]string{}
	return &deHarness{d: d, fake: fake, nd: nd, dir: dir, logs: logs, probes: p}
}

func (h *deHarness) tick() {
	h.d.deadEgressTick(func(s string) { *h.logs = append(*h.logs, s) })
}

// expireGrace — эмуляция тика, пришедшего ПОЗЖЕ grace-окна selfToggleFresh
// (30с): в проде подъём после нашей деградации приходится на тик N+2
// (15s×2), тест сжимает это время явно, а не молча.
func (h *deHarness) expireGrace() {
	h.d.lastSelfToggleMu.Lock()
	h.d.lastSelfToggle = time.Time{}
	h.d.lastSelfToggleMu.Unlock()
}

func (h *deHarness) verbCount(verb string) int {
	n := 0
	for _, c := range h.fake.cmds {
		if c == verb {
			n++
		}
	}
	return n
}

func (h *deHarness) intent(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.dir, "intent"))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (h *deHarness) markerExists() bool {
	_, err := os.Stat(filepath.Join(h.dir, "dead-egress"))
	return err == nil
}

func (h *deHarness) joined() string { return strings.Join(*h.logs, "\n") }

// up+dead×2 → ДЕГРАДАЦИЯ: down-верб ровно один, intent=down, маркер жив;
// привязки/политики/цепи НЕ тронуты — ассерт НА ВЫЗОВАХ (Security-условие:
// bound-устройства остаются fail-closed своими 7900/8000/5402 и цепями).
func TestDeadEgress_TwoRedsDegrade_OnlyMainProxy0(t *testing.T) {
	h := deDaemon(t, "state: up", errors.New("socks: test-dead"), errors.New("socks: test-dead"))
	// окно ride-through живёт + фикстуры привязок — деградация НЕ имеет права
	// их трогать/закрывать.
	mustWriteRideState(t, filepath.Join(h.dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN})
	var shScripts []string
	h.d.shRunFn = func(s string) string { shScripts = append(shScripts, s); return "" }

	h.tick() // красная #1 — только подтверждение, вербов нет
	if h.verbCount("interface Proxy0 down") != 0 || h.intent(t) != "" {
		t.Fatalf("после первой красной пробы вербов/записей быть не должно (гистерезис ≥2 подряд): %v intent=%q", h.fake.cmds, h.intent(t))
	}
	if !strings.Contains(h.joined(), "подтверждаю следующей пробой") {
		t.Fatalf("первая красная обязана громко просить подтверждение:\n%s", h.joined())
	}
	h.tick() // красная #2 — подтверждено: деградация
	if h.verbCount("interface Proxy0 down") != 1 {
		t.Fatalf("down-вербов = %d, хочу ровно 1: %v", h.verbCount("interface Proxy0 down"), h.fake.cmds)
	}
	if h.intent(t) != "down" {
		t.Fatalf("intent = %q, хочу down (запись ДО верба — wave-2 F4)", h.intent(t))
	}
	if !h.markerExists() {
		t.Fatal("маркер dead-egress не записан (crash-safety)")
	}
	if !strings.Contains(h.joined(), "ДЕГРАДАЦИЯ") ||
		!strings.Contains(h.joined(), "main-default на ISP") ||
		!strings.Contains(h.joined(), "привязки/политики/цепи НЕ тронуты") {
		t.Fatalf("loud-строка ДЕГРАДАЦИЯ с ремедиацией не найдена:\n%s", h.joined())
	}
	// ассерт на вызовах: НИ ОДНОГО верба привязок/цепей/сохранения политик.
	for _, c := range h.fake.cmds {
		if strings.Contains(c, "ip hotspot") || strings.Contains(c, "policy") || c == policy.SaveCmd {
			t.Fatalf("деградация тронула привязки/политики: %q (все ndm-вызовы: %v)", c, h.fake.cmds)
		}
	}
	if len(shScripts) != 0 {
		t.Fatalf("деградация дёрнула sh/iptables-цепи: %v", shScripts)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "ridethrough.json")); err != nil {
		t.Fatal("ride-through окно снято деградацией — запрещено (привязки не трогаем)")
	}
}

// Гистерезис против флапа: красная-зелёная-красная — streak обнуляется на
// зелёной, деградации нет (одиночное мерцание egress вербов не даёт).
func TestDeadEgress_GreenResetsStreak(t *testing.T) {
	h := deDaemon(t, "state: up",
		errors.New("dead"), // streak 1
		nil,                // зелёная — сброс
		errors.New("dead"), // streak 1 заново — не бар
	)
	h.tick()
	h.tick()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 0 || h.markerExists() {
		t.Fatalf("мерцание egress дало деградацию (хочу 0 вербов и без маркера): %v:\n%s", h.fake.cmds, h.joined())
	}
}

// dead→green: возврат ПО ЗЕЛЁНОЙ ПРОБЕ (не по admin-up) с штатной дисциплиной
// подъёма: intent=up ДО верба, ровно один toggle up, маркер снят (прецедент
// alreadyUpReraiseNeeded/reraiseStillWanted).
func TestDeadEgress_GreenRaisesBack(t *testing.T) {
	h := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"), nil)
	h.tick()
	h.tick()
	if !h.markerExists() {
		t.Fatal("деградация не зафиксирована (маркер)")
	}
	// grace-гейт собственного down-верба: подъём раньше 30с-окна запрещён
	// (паттерн reraiseStillWanted/selfToggleFresh — наш down не читается как
	// внешний, зелёная проба ждёт выхода из grace)
	(*h.logs) = (*h.logs)[:0]
	h.tick() // зелёная, но в grace-окне — вербов нет
	if h.verbCount("interface Proxy0 up") != 0 {
		t.Fatalf("подъём внутри grace-окна собственного down-верба: %v", h.fake.cmds)
	}
	h.expireGrace()
	h.tick() // зелёная за grace — подъём
	if h.verbCount("interface Proxy0 up") != 1 {
		t.Fatalf("up-вербов = %d, хочу ровно 1: %v", h.verbCount("interface Proxy0 up"), h.fake.cmds)
	}
	if h.intent(t) != "up" {
		t.Fatalf("intent = %q, хочу up", h.intent(t))
	}
	if h.markerExists() {
		t.Fatal("маркер не снят после возврата")
	}
	if !strings.Contains(h.joined(), "возврат — Proxy0 поднят по egress-green") {
		t.Fatalf("loud-строка возврата не найдена:\n%s", h.joined())
	}
	for _, c := range h.fake.cmds {
		if strings.Contains(c, "ip hotspot") || c == policy.SaveCmd {
			t.Fatalf("возврат тронул привязки/политики: %q", c)
		}
	}
}

// Лестница против карусели: циклы деградация→возврат за окно — 2-й цикл
// требует НЕПРЕРЫВНО зелёной дольше hold; 3-й — sticky: авто-подъёма больше
// нет (loud warn-once), возврат решает оператор; передача оператору
// (intent≠down при маркере) снимает маркер и сбрасывает лестницу.
func TestDeadEgress_FlapLadder_StickyNotCarousel(t *testing.T) {
	h := deDaemon(t, "state: up", errors.New("dead"))
	oldHold := deadEgressRaiseHold
	deadEgressRaiseHold = time.Hour // тестативно: hold не проходит сам, только rewinding
	t.Cleanup(func() { deadEgressRaiseHold = oldHold })

	// цикл 1: degrade → green → raise сразу (hold нулевой на первом цикле,
	// за пределами 30с grace собственного верба).
	h.tick()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 1 {
		t.Fatalf("цикл 1: деградации нет: %v", h.fake.cmds)
	}
	h.probes.results = []error{nil}
	h.expireGrace()
	h.tick() // green → raise
	if h.verbCount("interface Proxy0 up") != 1 || h.markerExists() {
		t.Fatalf("цикл 1: возврат не состоялся: %v, marker=%v", h.fake.cmds, h.markerExists())
	}

	// цикл 2 (в окне флапа): degrade → первая green ХОЛДИТСЯ (без подъёма),
	// зелёная должна прожить hold → rewinding greenAt эмулирует выдержку.
	h.probes.results = []error{errors.New("dead")}
	h.expireGrace()
	h.tick()
	h.expireGrace()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 2 {
		t.Fatalf("цикл 2: деградации нет: %v", h.fake.cmds)
	}
	if !strings.Contains(h.joined(), "цикл 2") {
		t.Fatalf("лестница не видна в логе (цикл 2):\n%s", h.joined())
	}
	h.probes.results = []error{nil}
	h.expireGrace()
	h.tick()
	if h.verbCount("interface Proxy0 up") != 1 {
		t.Fatalf("цикл 2: подъём раньше hold (anti-carousel нарушен): %v:\n%s", h.fake.cmds, h.joined())
	}
	if !strings.Contains(h.joined(), "держу зелёную") {
		t.Fatalf("hold-строка не найдена:\n%s", h.joined())
	}
	h.d.deadEgGreenAt = h.d.deadEgGreenAt.Add(-2 * time.Hour) // зелёная выдержана
	h.tick()
	if h.verbCount("interface Proxy0 up") != 2 {
		t.Fatalf("цикл 2: подъём после выдержанного hold не сделан: %v", h.fake.cmds)
	}

	// цикл 3 → sticky: красные → деградация с sticky, зелёная — подъёма НЕТ,
	// loud warn-once ровно один; ещё тик — без карусели строк и вербов.
	h.probes.results = []error{errors.New("dead")}
	h.expireGrace()
	h.tick()
	h.expireGrace()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 3 || !h.d.deadEgSticky {
		t.Fatalf("sticky не включён: downs=%d sticky=%v", h.verbCount("interface Proxy0 down"), h.d.deadEgSticky)
	}
	if !strings.Contains(h.joined(), "sticky") {
		t.Fatalf("sticky не объявлен громко:\n%s", h.joined())
	}
	h.probes.results = []error{nil}
	h.expireGrace()
	h.tick()
	h.tick()
	if h.verbCount("interface Proxy0 up") != 2 {
		t.Fatalf("sticky-режим сделал авто-подъём (запрещено): %v", h.fake.cmds)
	}
	if n := strings.Count(h.joined(), "ГРОМКО: egress снова зелёное"); n != 1 {
		t.Fatalf("sticky-строка = %d, хочу warn-once 1:\n%s", n, h.joined())
	}

	// передача оператору: intent=up при живом маркере — маркер снят, лестница
	// сброшена, подъёма от контура не нужно (рука оператора).
	if err := os.WriteFile(filepath.Join(h.dir, "intent"), []byte("up\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h.expireGrace()
	h.tick()
	if err := os.WriteFile(filepath.Join(h.dir, "intent"), []byte("up\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if h.markerExists() {
		t.Fatal("intent=up (рука оператора) не снял маркер деградации")
	}
	if h.d.deadEgCycles != 0 || h.d.deadEgSticky {
		t.Fatalf("лестница не сброшена при передаче оператору: cycles=%d sticky=%v", h.d.deadEgCycles, h.d.deadEgSticky)
	}
	if !strings.Contains(h.joined(), "передано оператору") {
		t.Fatalf("строка передачи не найдена:\n%s", h.joined())
	}
}

// Ре-raise при живом маркере: Proxy0 снова admin-up (внешняя рука при мёртвом
// движке), egress всё ещё красный — контур опускает ОБРАТНО (инцидентный
// класс «default на мёртвом» не оставляем), тот же цикл без шторма.
func TestDeadEgress_ReDropsExternalReraise(t *testing.T) {
	h := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"))
	h.tick()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 1 {
		t.Fatal("деградация не зафиксирована")
	}
	// оператор поднял Proxy0 из ndm-веба (движок мёртв — adoption молчит),
	// intent остаётся down; проба по-прежнему красная.
	h.nd.state = "state: up"
	h.d.lastSelfToggleMu.Lock()
	h.d.lastSelfToggle = time.Time{} // grace-окно собственного down истекло
	h.d.lastSelfToggleMu.Unlock()
	h.tick()
	if h.verbCount("interface Proxy0 down") != 2 {
		t.Fatalf("внешний re-raise при живом маркере не опущен обратно: %v", h.fake.cmds)
	}
	if !strings.Contains(h.joined(), "поднят повторно при живом маркере") {
		t.Fatalf("re-degrade не объявлена громко:\n%s", h.joined())
	}
}

// Гейты контура: живое deploy-окно — ноль проб и вербов (окно владеет
// машиной); отключённый seam — вердикта нет, мутаций нет (легаси-сборки).
func TestDeadEgress_WindowAndSeamGates(t *testing.T) {
	// deploy-окно
	h := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"))
	if err := os.WriteFile(filepath.Join(h.dir, "deploy.epoch"), []byte(fmt.Sprint(time.Now().Unix())+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h.tick()
	h.tick()
	if h.probes.calls != 0 {
		t.Fatalf("пробы в живом deploy-окне: %d (окно владеет машиной)", h.probes.calls)
	}
	if h.verbCount("interface Proxy0 down") != 0 || h.markerExists() {
		t.Fatalf("деградация в deploy-окне: %v", h.fake.cmds)
	}

	// seam выключен (nil) — контур нем, вербов нет
	d, fake := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	fake.responses["show interface Proxy0"] = "state: up"
	d.deadEgressTick(func(string) {})
	for _, c := range fake.cmds {
		if strings.HasPrefix(c, "interface Proxy0 down") {
			t.Fatalf("down при выключенном seam: %v", fake.cmds)
		}
	}
}

// Proxy0 down/unknown — не H3-класс (adoption/heal/bootAutoup ведут); streak
// не копится, деградации нет. Intent=down — off-клик оператора сильнее.
func TestDeadEgress_NotAdminUpOrOperatorOff_NoAction(t *testing.T) {
	h := deDaemon(t, "state: down", errors.New("dead"), errors.New("dead"))
	h.tick()
	h.tick()
	if h.probes.calls != 0 || h.verbCount("interface Proxy0 up") != 0 {
		t.Fatalf("контур дёргался при Proxy0 down: calls=%d %v", h.probes.calls, h.fake.cmds)
	}

	h2 := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"))
	if err := os.WriteFile(filepath.Join(h2.dir, "intent"), []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h2.tick()
	h2.tick()
	if h2.verbCount("interface Proxy0 down") != 0 || h2.markerExists() {
		t.Fatalf("деградация поверх operator intent=down: %v", h2.fake.cmds)
	}
}

// Бар спецификации ≤60с (общий: детект+ремедиация): 2 тика дефолтного
// супервизора × (тик + проба с потолком fetchExitIP 5s) — константный пин.
func TestDeadEgress_DetectBarWithinSpec(t *testing.T) {
	bar := deadEgressMaxDetectBar(supervisorTickDefault, 5*time.Second)
	if bar > 60*time.Second {
		t.Fatalf("бар деградации %v > 60s (спека H3 v1.19.8)", bar)
	}
	if deadEgressStreakBar < 2 {
		t.Fatalf("порог подтверждения = %d, спека требует ≥2 независимые пробы подряд", deadEgressStreakBar)
	}
	// измеренный поведенческий бар: два тика — ровно два прогона пробы до верба
	h := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"))
	h.tick()
	h.tick()
	if h.probes.calls != deadEgressStreakBar || h.verbCount("interface Proxy0 down") != 1 {
		t.Fatalf("деградация не на баре streak=%d calls=%d", h.d.deadEgStreak, h.probes.calls)
	}
}

// Crash-safety: маркер, переживший рестарт демона, поднимается лениво —
// ветка восстановления работает (после green — штатный подъём), битый маркер =
// fail-safe sticky (авто-подъём вслепую не делается).
func TestDeadEgress_MarkerSurvivesRestart(t *testing.T) {
	h := deDaemon(t, "state: up", errors.New("dead"), errors.New("dead"))
	h.tick()
	h.tick()
	if !h.markerExists() {
		t.Fatal("маркер не записан")
	}
	// «рестарт»: новый демон на том же каталоге, счётчики in-memory пусты.
	// Зелёная проба на первом же тике — маркер поднят, возврат штатным
	// порядком (intent=up до верба).
	d2, _ := testDaemon(t, "203.0.113.10")
	d2.intentPath = filepath.Join(h.dir, "intent")
	d2.cfg.Daemon.RelayListen = "127.0.0.1:9"
	d2.egressProbeFn = func(string) error { return nil }
	var logs []string
	dead := d2.deadEgDegraded
	d2.deadEgressTick(func(s string) { logs = append(logs, s) })
	if dead {
		t.Fatal("in-memory флаг жив до первого тика — быть не должно")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "маркер поднят после рестарта") {
		t.Fatalf("маркер не поднят после рестарта:\n%s", logs)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "возврат — Proxy0 поднят по egress-green") {
		t.Fatalf("после green-пробы возврат не сделан:\n%s", logs)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "dead-egress")); !os.IsNotExist(err) {
		t.Fatal("маркер не снят после возврата")
	}

	// битый маркер — sticky fail-safe (отдельный каталог: intent=down, чтобы
	// ветка «передано оператору» не съедала маркер раньше времени)
	dir3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir3, "dead-egress"), []byte("??? мусор"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir3, "intent"), []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d3, _ := testDaemon(t, "203.0.113.10")
	d3.intentPath = filepath.Join(dir3, "intent")
	d3.cfg.Daemon.RelayListen = "127.0.0.1:9"
	d3.egressProbeFn = func(string) error { return nil }
	logs = logs[:0]
	d3.deadEgressTick(func(s string) { logs = append(logs, s) })
	if !d3.deadEgSticky || !strings.Contains(strings.Join(logs, "\n"), "sticky fail-safe") {
		t.Fatalf("битый маркер не дал sticky fail-safe: sticky=%v\n%s", d3.deadEgSticky, logs)
	}
}

// Интеграция: контур живёт В supervisorTick (под tickMu, после ride-through) —
// два полных тика с красной пробой дают деградацию на штатном пути.
func TestSupervisorTick_RunsDeadEgressContour(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{}
	cfg.ServerIP = "203.0.113.10"
	cfg.DNS.AAAA = "deny"
	cfg.Daemon.DNSFilterListen = "127.0.0.1:0"
	cfg.Daemon.RelayListen = "127.0.0.1:9"
	cfg.Daemon.SingBoxLog = filepath.Join(dir, "s.log")
	cfg.Daemon.SingBoxConfig = filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg.Daemon.SingBoxConfig, []byte(`{"outbounds":[{"type":"hysteria2","tag":"t","server":"203.0.113.10"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	d := New(cfg)
	d.intentPath = filepath.Join(dir, "intent")
	// Полный тик стартует ПРОД dns-фильтр (dnsFilterTick, deny-форма) — он
	// держит фиксированный анти-петлевой upstream 127.0.0.1:5398; без снятия
	// последующие TestFilter*-тесты этого же бинара падают на bind
	// (класс утечки, поймано полной суитой 31.12 — прецедент cleanup
	// gracefulRestore в TestSupervisorTick_StopsMutatingAfterSignal).
	t.Cleanup(func() {
		if f := d.dnsFilterLoad(); f != nil {
			f.stop()
			d.dnsFilterStore(nil)
		}
	})
	var mu sync.Mutex
	var scripts []string
	d.shRunFn = func(script string) string {
		mu.Lock()
		scripts = append(scripts, script)
		mu.Unlock()
		return "dns-rules-applied"
	}
	d.shFn = func(string) string { return "1" }
	var ndmCalls []string
	d.ndmcFn = func(cmd string) string {
		ndmCalls = append(ndmCalls, cmd)
		return "state: up" // read=up; down-верб «принят» (не ERR-поверхность)
	}
	d.resolveFn = func(string) ([]net.IP, error) { return nil, errors.New("offline") }
	d.clashModeFn = func() string { return "unknown" }
	d.egressProbeFn = func(string) error { return errors.New("socks: test-dead") }

	// Паритет с bootAutoup: окно прогрева движка (engineWarmupGrace) — серая
	// зона, контур нем (KN-1810: первые dial'ы после бута краснеютLegально).
	var tickLogs []string
	lg := func(s string) { tickLogs = append(tickLogs, s) }
	d.supervisorTick(lg)
	d.supervisorTick(lg)
	for _, c := range ndmCalls {
		if c == "interface Proxy0 down" {
			t.Fatalf("деградация в окне прогрева движка (запрещено): %v", ndmCalls)
		}
	}

	// Прогрев пройден — два тика дают ДЕГРАДАЦИЮ через полный supervisorTick
	// (контур сериализован под tickMu, stopping-гейт унаследован).
	d.engineWarmFn = func() bool { return false }
	d.supervisorTick(lg)
	d.supervisorTick(lg)

	seen := 0
	for _, c := range ndmCalls {
		if c == "interface Proxy0 down" {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("down-вербов через полный тик = %d, хочу 1: %v", seen, ndmCalls)
	}
	b, err := os.ReadFile(filepath.Join(dir, "intent"))
	if err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent = %q (%v), хочу down", b, err)
	}
}

// ---- H4: ride-through закрытие по egress-green (демонский тик) ----

// Proxy0 up, egress ПОДТВЕРЖДЁННО красный — окно НЕ закрывается: устройства
// остаются на direct (возврат в мёртвый туннель — класс инцидента 30.12),
// loud-строка ожидания log-once на эпизод.
func TestRideThroughTick_HoldsWhileEgressRed(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN, "aa:bb:cc:dd:ee:02": policy.PolicyNone})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	d.cfg.Daemon.RelayListen = "127.0.0.1:9"
	d.egressProbeFn = func(string) error { return errors.New("socks: test-dead") }

	lg := func(s string) { logs = append(logs, s) }
	d.rideThroughTick(lg)
	d.rideThroughTick(lg)
	for _, c := range fake.cmds {
		if strings.Contains(c, "ip hotspot host") || strings.Contains(c, "no ip hotspot host") {
			t.Fatalf("тик вернул привязки в мёртвый туннель: %v", fake.cmds)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatal("файл окна снят при красном egress")
	}
	if n := countLog(logs, "egress-проба красная"); n != 1 {
		t.Fatalf("hold-строка = %d, хочу warn-once 1:\n%s", n, strings.Join(logs, "\n"))
	}
}

// Toggle-on путь (прод-хендлер): Proxy0 поднят (admin-up), egress подтверждённо
// красный — возврат привязок ОТЛОЖЕН зелёной пробе, окно живёт. PV круга при
// этом честный (red→red keep — egress не был жив на pre).
func TestToggleOn_HoldsRideThroughOnDeadEgress(t *testing.T) {
	oscSeamSpeedup(t) // красные оси выгорают потолком попыток, а не 60с окном
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	d.cfg.Daemon.RelayListen = "127.0.0.1:9"
	d.egressProbeFn = func(string) error { return errors.New("socks: test-dead") }
	out := deCaptureStdout(t, func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
		rec := httptest.NewRecorder()
		d.toggleHandler()(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("toggle on: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
	if !strings.Contains(out, "ОТЛОЖЕН зелёной пробе") {
		t.Fatalf("loud-строка отложения возврата не найдена:\n%s", out)
	}
	for _, c := range fake.cmds {
		if strings.Contains(c, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") {
			t.Fatalf("привязки возвращены в мёртвый туннель через toggle-on: %v", fake.cmds)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatal("файл окна снят при красном egress")
	}
}

// Зелёная проба — закрытие штатно; последующий переход Proxy0 down снимает
// warn-once (следующий эпизод hold звенит снова).
func TestRideThroughTick_ClosesOnGreen(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	d.cfg.Daemon.RelayListen = "127.0.0.1:9"
	d.egressProbeFn = func(string) error { return nil }
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("зелёная проба не закрыла окно: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("окно не снято на green")
	}
}

// ---- H4 (OSC): новые MAC не голосуют за откат, снос — как прежде ----

// Два НЕЗНАКОМЫХ устройства появились в живом захвате ПОСЛЕ toggle-верба
// (присоединились/унаследовали Home=VPN) — это изменение среды, НЕ регрессия:
// ось зелёная с loud-деталью, отката нет (зеркало deploy-осци v1.19.6).
// test-change: power-reducing src-verification, причина B — директива спеки
// H4 v1.19.8 (архком); прежде тот же сценарий валил PV-контур в rollback.
func TestToggleCircle_NewMACsOnly_NoRollback(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	m := oscDNSMonitor(t, false, true)
	d.dnsH = m
	f.onVerb = func() {
		// живая running-config после верба: HS-биндинги целы + два новых MAC
		// ВНУТРИ блока ip hotspot (парсер block-scoped).
		f.inner.responses[policy.ShowRunningConfigCmd] = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
 host aa:bb:cc:dd:ee:04 policy VPN
 host aa:bb:cc:dd:ee:05 policy VPN
!`
		f.inner.responses[policy.ShowHotspotCmd] = rtHotspot + `
                hostname: "guest1"
                     mac: aa:bb:cc:dd:ee:04
                      ip: 192.168.1.44
                  policy:
                   active: yes

                hostname: "guest2"
                     mac: aa:bb:cc:dd:ee:05
                      ip: 192.168.1.55
                  policy:
                   active: yes
`
		m.mu.Lock()
		m.dnsInOK = true
		m.dnsInAt = time.Now()
		m.mu.Unlock()
	}
	// oscLog круга = fmt.Println("kgate: …") — loud-строка оси наблюдаема в
	// логе демона (тот же канал, что «osc: PV <ось>: …» для всех осей).
	captured := deCaptureStdout(t, func() {
		code, rep := oscToggleOn(t, d, "on")
		if code != 200 || rep["osc"] != "green" {
			t.Fatalf("новые MAC не должны валить круг: osc=%q code=%d\n%s", rep["osc"], code, rep["osc_report"])
		}
	})
	if n := len(f.verbs); n != 1 { // ровно прямой верб, обратных нет
		t.Fatalf("вербов = %d (%v), хочу 1 (откат запрещён)", n, f.verbs)
	}
	if !strings.Contains(captured, "новых живых ключей") || !strings.Contains(captured, "НЕ регрессия") {
		t.Fatalf("loud-строка новых MAC не в логе круга:\n%s", captured)
	}
}

// Известная регрессия (снос явного биндинга против HS) голосует за откат КАК
// ПРЕЖДЕ — ось не ослаблена (только класс «новых MAC» выведен из голосования).
func TestToggleCircle_WipedStillRolls(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	oscEgressSeam(d, false) // egress red→red на pre — не голосует, регрессию даёт биндинг
	m := oscDNSMonitor(t, false, true)
	d.dnsH = m
	f.onVerb = func() {
		switch len(f.verbs) {
		case 1: // мутация снесла явный биндинг laptop (U4-класс)
			f.inner.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
		case 2: // обратный верб отката + re-bind из HS вернули мир
			f.inner.responses[policy.ShowRunningConfigCmd] = rtRunCfgVPN
		}
	}
	code, rep := oscToggleOn(t, d, "on")
	if code != 200 || rep["osc"] != "rolled_back" {
		t.Fatalf("снос против HS обязан катить откат: osc=%q code=%d\n%s", rep["osc"], code, rep["osc_report"])
	}
	if !strings.Contains(rep["osc_report"], "биндинги ≠ HS: снесено/изменено 1") {
		t.Fatalf("wiped-класс не назван в отчёте:\n%s", rep["osc_report"])
	}
	if n := f.count("interface Proxy0 down"); n != 1 {
		t.Fatalf("обратных вербов = %d, хочу РОВНО 1: %v", n, f.verbs)
	}
}

func countLog(logs []string, sub string) int {
	n := 0
	for _, l := range logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// deCaptureStdout — перехват os.Stdout на время fn (oscLog круга печатает
// fmt.Println("kgate: …"); паттерн os.Pipe из configgen_poison_test.go).
func deCaptureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			sb.Write(buf[:n])
			if rerr != nil {
				break
			}
		}
		done <- sb.String()
	}()
	func() {
		defer func() {
			os.Stdout = old
			w.Close()
		}()
		fn()
	}()
	out := <-done
	r.Close()
	return out
}
