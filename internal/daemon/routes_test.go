package daemon

// Тесты route-engine (kgate-008, kgate-017). Живое состояние эмулирует
// fakeTransport — реализация interface routeTransport над мини-моделью ядра:
// состояние (rules/tables/links/addrs) мутуется только реальными операциями
// плана — идемпотентность, WAN-флап-восстановление и sweep проверяются против
// ИЗМЕНЯЮЩЕГОСЯ состояния, а не мок-возвратов. Engine-логика (diffOps)
// транспорт-агностна: те же тесты гоняются и на sh-, и на netlink-транспорте.

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- log capture ----

type logcap struct {
	mu    sync.Mutex
	lines []string
}

func (l *logcap) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
}

func (l *logcap) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, substr) {
			n++
		}
	}
	return n
}

func (l *logcap) has(substr string) bool { return l.count(substr) > 0 }

// ---- fake transport (мини-модель ядра) ----

type fakeTransport struct {
	mu        sync.Mutex        // ядро общее с loop-горутиной движка — доступ только под замком
	links     map[string]bool   // kernel-имена существующих линков
	addrs     map[string]string // kernel-имя → многострочный `ip addr show dev` вывод
	rules     []liveRule        // каноническая валюта: fam|pref|tail
	tables    map[string]string // tableKey → каноническая сигнатура содержимого
	ops       []routeOp         // исполненные МУТИРУЮЩИЕ операции (успешные)
	failApply bool              // инъекция отказа Apply (состояние не меняется)
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{
		links:  map[string]bool{tunIface: true},
		addrs:  map[string]string{},
		rules:  []liveRule{},
		tables: map[string]string{},
	}
}

func (f *fakeTransport) ReadLive() (liveSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := liveSnapshot{tables: map[string]string{}}
	snap.rules = append(snap.rules, f.rules...)
	for k, v := range f.tables {
		snap.tables[k] = v
	}
	return snap, nil
}

// Apply — исполнение операций над моделью. Повторный add идентичного правила —
// отказ (parity: netlink NLM_F_EXCL → EEXIST, sh-фейк старого пути —
// "RTNETLINK answers: File exists"); del несуществующего — отказ.
func (f *fakeTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failApply {
		return len(ops), true
	}
	fail := false
	for _, op := range ops {
		if err := f.applyOne(op); err != nil {
			fail = true
			logger("routes: fake: отказ операции: " + err.Error())
			continue
		}
		f.ops = append(f.ops, op)
	}
	if fail {
		return len(ops), true
	}
	return len(ops), false
}

func (f *fakeTransport) applyOne(op routeOp) error {
	switch op.kind {
	case opTableReplace:
		f.tables[tableKey(op.table.fam, op.table.table)] = op.table.signature()
		return nil
	case opTableFlush:
		delete(f.tables, tableKey(op.table.fam, op.table.table))
		return nil
	case opRuleAdd:
		id := op.rule.id()
		for _, r := range f.rules {
			if r.id() == id {
				return fmt.Errorf("rule add %s: file exists", id)
			}
		}
		f.rules = append(f.rules, liveRule{fam: op.rule.fam, pref: op.rule.pref, tail: op.rule.tail()})
		return nil
	case opRuleDel:
		id := op.live.id()
		for i, r := range f.rules {
			if r.id() == id {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("rule del %s: no such rule", id)
	}
	return fmt.Errorf("неизвестная операция %d", op.kind)
}

func (f *fakeTransport) TunPresent() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.links[tunIface]
}

// Subnets — парсинг addrs через ЕДИНЫЙ источник readIfaceSubnets (тот же
// парсер, что у sh-транспорта и генератора конфига; мост-fallback BridgeN→brN
// внутри него).
func (f *fakeTransport) Subnets(iface string) (v4, v6 []string, err error) {
	const bin = ipBinDefault
	run := func(script string) string {
		f.mu.Lock()
		defer f.mu.Unlock()
		if name, ok := strings.CutPrefix(script, bin+" addr show dev "); ok {
			if a, ok := f.addrs[name]; ok {
				return a
			}
			return "ERR(exit status 1): " + script
		}
		return "ERR(unexpected script): " + script
	}
	return readIfaceSubnets(run, bin, iface)
}

func (f *fakeTransport) TableNonEmpty(fam routeFamily, table string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tables[tableKey(fam, table)] != ""
}

// table — содержимое таблицы (ключ как в tables: famFlag|table).
func (f *fakeTransport) table(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tables[key]
}

// opCount — сколько мутирующих операций исполнено (под замком: loop-горутина).
func (f *fakeTransport) opCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ops)
}

// hasOpDel — был ли del правила (pref, подстрока хвоста).
func (f *fakeTransport) hasOpDel(pref int, tailSubstr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, op := range f.ops {
		if op.kind == opRuleDel && op.live.pref == pref && strings.Contains(op.live.tail, tailSubstr) {
			return true
		}
	}
	return false
}

// ruleIDs — снапшот текущих правил (fam|pref|tail).
func (f *fakeTransport) ruleIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.rules {
		out = append(out, r.id())
	}
	return out
}

// tablesSnapshot — снапшот таблиц под замком (для дамп-сообщений тестов).
func (f *fakeTransport) tablesSnapshot() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string, len(f.tables))
	for k, v := range f.tables {
		out[k] = v
	}
	return out
}

func (f *fakeTransport) rulePresent(fam routeFamily, pref int, tailSubstr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rules {
		if r.fam == fam && r.pref == pref && strings.Contains(r.tail, tailSubstr) {
			return true
		}
	}
	return false
}

// flapWAN — симуляция WAN-флапа: ядро purge'ит OUR правила и таблицы
// (ndm-правила чужих приоритетов переживают).
func (f *fakeTransport) flapWAN() {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []liveRule
	for _, r := range f.rules {
		if !ourPrefs[r.pref] {
			kept = append(kept, r)
		}
	}
	f.rules = kept
	f.tables = map[string]string{}
}

// ---- engine builder ----

func routeTestConfig(t *testing.T, killSwitch, v6Mode string, segments ...string) *model.Config {
	t.Helper()
	cfg, err := model.Load("") // дефолты (strict/block), env в тестах не задан
	if err != nil {
		t.Fatalf("model.Load: %v", err)
	}
	cfg.Tun.Segments = segments
	cfg.Tun.KillSwitch = killSwitch
	cfg.Policies.IPv6.Mode = v6Mode
	return cfg
}

func testEngine(cfg *model.Config, f *fakeTransport) *routeEngine {
	return &routeEngine{
		cfg:       cfg,
		transport: f,
		// iptables-листинг downgrade-пути: не-роутерная поверхность (без
		// цепочек) — zero-op
		run:     func(string) string { return "ERR(exit status 1): iptables: not found" },
		hotspot: func() ([]routeSegment, error) { return []routeSegment{{Name: "Home", Id: "Bridge0"}}, nil },
		warned:  map[string]bool{},
	}
}

const testAddrs = `2: Bridge0: <UP> mtu 1500
    inet 192.168.1.1/24 brd 192.168.1.255 scope global Bridge0
    inet6 fd72:1234:5678::1/64 scope global
    inet6 2a13:b301:4001:aa10::1/64 scope global
    inet6 fe80::1a2b:3cff:fe4d:5e6f/10 scope link`

// ---- tests ----

// Идемпотентность: apply после apply = 0 операций; ndm-правила чужих
// приоритетов не тронуты; fe80 link-local не попал в операции.
func TestRouteEngineIdempotentApply(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	// ndm-ландшафт: fwmark-правила per-device NO-VPN (100–105) + main.
	f.rules = append(f.rules,
		liveRule{fam: famV4, pref: 100, tail: "from all fwmark 0x7000000 lookup 1004"},
		liveRule{fam: famV4, pref: 32766, tail: "from all lookup main"},
		liveRule{fam: famV6, pref: 32766, tail: "from all lookup main"},
	)
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if f.opCount() == 0 {
		t.Fatal("первый apply не дал ни одной операции")
	}
	// v4-нога
	if !f.rulePresent(famV4, prefLAN, "from 192.168.1.0/24 to 192.168.1.0/24 lookup main") {
		t.Error("нет 7850 from/to main для v4-подсети")
	}
	if !f.rulePresent(famV4, prefTun, "from 192.168.1.0/24 lookup 5401") {
		t.Error("нет 7900 lookup 5401 для v4")
	}
	if !f.rulePresent(famV4, prefBlock, "from 192.168.1.0/24 lookup 5402") {
		t.Error("нет 8000 lookup 5402 (strict) для v4")
	}
	// v6 в режиме block: 7850 + 8000 есть, 7900 (TUN-нога) НЕТ (спящая семантика)
	if !f.rulePresent(famV6, prefLAN, "from fd72:1234:5678::/64 to fd72:1234:5678::/64 lookup main") {
		t.Error("нет v6 7850 для ULA-подсети")
	}
	if !f.rulePresent(famV6, prefBlock, "from 2a13:b301:4001:aa10::/64 lookup 5404") {
		t.Error("нет v6 8000 fail-closed для GUA-подсети")
	}
	if f.rulePresent(famV6, prefTun, "") {
		t.Error("v6 7900 (TUN-нога) стоит при ipv6 mode=block — нарушена спящая семантика")
	}
	// link-local отсеян (в правилах нет; таблицы — не от правил)
	for _, r := range f.ruleIDs() {
		if strings.Contains(r, "fe80:") {
			t.Errorf("link-local fe80:: попал в правила: %s", r)
		}
	}
	// таблицы
	if f.table(tableKey(famV4, tblTunV4)) != tunSignature {
		t.Errorf("таблица 5401: %q, хочу %q", f.table(tableKey(famV4, tblTunV4)), tunSignature)
	}
	if f.table(tableKey(famV4, tblBlockV4)) != blockSignature {
		t.Errorf("таблица 5402: %q, хочу %q", f.table(tableKey(famV4, tblBlockV4)), blockSignature)
	}
	if f.table(tableKey(famV6, tblBlockV6)) != blockSignature {
		t.Errorf("таблица 5404: %q, хочу %q", f.table(tableKey(famV6, tblBlockV6)), blockSignature)
	}
	if f.table(tableKey(famV6, tblTunV6)) != "" {
		t.Error("таблица 5403 стоит при mode=block — v6-нога не должна ставиться")
	}
	// ndm-правила не тронуты
	if !f.rulePresent(famV4, 100, "fwmark 0x7000000 lookup 1004") ||
		!f.rulePresent(famV4, 32766, "from all lookup main") {
		t.Error("чужие приоритеты (ndm/main) изменены")
	}

	// повторный/третий apply = 0 операций
	n := f.opCount()
	e.rebuild(logs.add)
	e.rebuild(logs.add)
	if got := f.opCount() - n; got != 0 {
		t.Fatalf("повторный apply дал %d операций, хочу 0 (идемпотентность)", got)
	}
	if logs.has("отказ") || logs.has("отклонена") {
		t.Errorf("отказы операций в логах: %v", logs.lines)
	}
	if logs.count("применено изменений") != 1 {
		t.Errorf("лог изменений должен быть только на первом apply: %v", logs.lines)
	}
}

// kill_switch strict-vs-backup: 8000-правила смотрят в 5402/5404 vs 16387;
// при смене режима свёрка пере-ткнула правила и вычистила unused-таблицы.
func TestRouteEngineKillSwitchStrictVsBackup(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	cfg := routeTestConfig(t, model.KillSwitchBackup, model.IPv6Block, "Home")
	e := testEngine(cfg, f)

	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefBlock, "from 192.168.1.0/24 lookup 16387") {
		t.Error("backup: нет v4 8000 → ndm-таблица 16387 ISP")
	}
	// v6-нога backup: 16387 ТОЛЬКО при подтверждённой discovery живой v6-маршрут
	// в таблице (каскад P2, коммент M1); таблица пуста → fail-closed 5404.
	if f.rulePresent(famV6, prefBlock, "lookup 16387") {
		t.Error("backup: v6 8000 → 16387 при НЕподтверждённой таблице (должен быть 5404 unreachable)")
	}
	if !f.rulePresent(famV6, prefBlock, "lookup 5404") {
		t.Error("backup: v6 8000 не смотрит в fail-closed 5404 при пустой таблице 16387")
	}
	if !logs.has("16387 не подтверждён") {
		t.Errorf("нет честного лога о неподтверждённой v6-таблице ISP: %v", logs.lines)
	}
	if f.rulePresent(famV4, prefBlock, "lookup 5402") {
		t.Error("backup: v4 8000 смотрит в unreachable-таблицу 5402")
	}
	if f.table(tableKey(famV4, tblBlockV4)) != "" {
		t.Error("backup: unreachable-таблица 5402 установлена (должна быть вычищена)")
	}

	// discovery подтверждает v6-маршрут в 16387 → v6-нога пере-ткнута на ISP
	f.mu.Lock()
	f.tables[tableKey(famV6, tblISPBackup)] = "default dev eth3"
	f.mu.Unlock()
	e.rebuild(logs.add)
	if !f.rulePresent(famV6, prefBlock, "lookup 16387") {
		t.Error("backup: v6 8000 → 16387 при подтверждённой discovery")
	}
	if f.rulePresent(famV6, prefBlock, "lookup 5404") {
		t.Error("backup: v6 8000 остался на 5404 после подтверждения таблицы")
	}
	f.mu.Lock()
	delete(f.tables, tableKey(famV6, tblISPBackup))
	f.mu.Unlock()

	// strict поверх backup: правила пере-ткнуты, backup-таблицы вычищены
	cfg.Tun.KillSwitch = model.KillSwitchStrict
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefBlock, "lookup 5402") || !f.rulePresent(famV6, prefBlock, "lookup 5404") {
		t.Error("strict: 8000 не пере-ткнут на unreachable-таблицы")
	}
	if f.rulePresent(famV4, prefBlock, "lookup 16387") {
		t.Error("strict: осталось 8000 → 16387 (устаревшее правило не снято)")
	}
	if f.table(tableKey(famV4, tblBlockV4)) != blockSignature {
		t.Error("strict: таблица 5402 не установлена")
	}
	n := f.opCount()
	e.rebuild(logs.add)
	if f.opCount() != n {
		t.Errorf("после смены режима повторный apply не идемпотентен: +%d операций", f.opCount()-n)
	}
}

// WAN-флап: ndm/ядро снесло наши правила и таблицы → и netlink-событие, и
// тик восстанавливают ТОЧНО тот же набор (≤5 с контракт kgate-012).
func TestRouteEngineWanFlapRestore(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	var eventCh chan<- struct{}
	e.watchFn = func(c chan<- struct{}) (func(), error) {
		eventCh = c
		return func() {}, nil
	}
	e.Start(logs.add, 50*time.Millisecond)
	defer e.Stop()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if ok() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("не дождались: %s (правила: %v, таблицы: %v)", what, f.ruleIDs(), f.tablesSnapshot())
	}
	snapshot := func() []string { return f.ruleIDs() }

	waitFor("начальный apply", func() bool { return f.rulePresent(famV4, prefTun, "lookup 5401") })
	want := snapshot()

	// (a) снос + netlink-событие (PD-ротация/WAN-флап): пересборка ≤5 с
	f.flapWAN()
	start := time.Now()
	eventCh <- struct{}{}
	waitFor("восстановление по netlink-событию", func() bool { return len(f.ruleIDs()) == len(want) && f.table(tableKey(famV4, tblTunV4)) != "" })
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("пересборка заняла %v > 5 c", d)
	}
	if got := snapshot(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("набор правил после флапа отличается:\nwant %v\ngot  %v", want, got)
	}

	// (b) снос БЕЗ события: тик (drift-backstop) восстанавливает
	f.flapWAN()
	waitFor("восстановление по тику", func() bool { return f.rulePresent(famV4, prefTun, "lookup 5401") })
	if got := snapshot(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("набор правил после тика отличается:\nwant %v\ngot  %v", want, got)
	}
}

// Деградация без tun-интерфейса: правила не ставятся, громкий log-once,
// появление utkg (sing-box поднял tun) → пересборка ставит правила.
func TestRouteEngineDegradedWithoutTun(t *testing.T) {
	f := newFakeTransport()
	f.links = map[string]bool{} // utkg нет
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if f.opCount() != 0 {
		t.Errorf("деградация: исполнены операции %v — правила должны отсутствовать", f.ops)
	}
	if !logs.has("utkg отсутствует") {
		t.Errorf("нет громкого лога деградации: %v", logs.lines)
	}

	// sing-box поднял tun → восстановление; деградация логируется ОДИН раз
	f.mu.Lock()
	f.links[tunIface] = true
	f.mu.Unlock()
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefTun, "lookup 5401") {
		t.Error("после появления utkg правила не поставлены")
	}
	e.rebuild(logs.add)
	if c := logs.count("utkg отсутствует"); c != 1 {
		t.Errorf("лог деградации шумит: %d раз, хочу log-once", c)
	}
}

// Легаси-поведение (tun-секция пуста) = полный zero-op: ни одной операции.
func TestRouteEngineLegacyZeroOp(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block), f)

	e.rebuild(logs.add)
	if f.opCount() != 0 {
		t.Errorf("легаси: мутирующие операции %v при пустой tun-секции", f.ops)
	}
	e.Start(logs.add, time.Hour)
	e.rebuild(logs.add)
	if !logs.has("tun.segments пуст") {
		t.Errorf("нет честного лога легаси-режима: %v", logs.lines)
	}
}

// PD-ротация: префикс GUA сменился → старые v6-правила сняты, новые стоят.
func TestRouteEnginePDRotation(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Tunnel, "Home"), f)

	e.rebuild(logs.add)
	if !f.rulePresent(famV6, prefTun, "from 2a13:b301:4001:aa10::/64 lookup 5403") {
		t.Error("tunnel: нет v6 7900 → 5403 (v6-нога)")
	}
	if f.table(tableKey(famV6, tblTunV6)) != tunSignature {
		t.Errorf("таблица 5403: %q", f.table(tableKey(famV6, tblTunV6)))
	}

	// PD-ротация: префикс делегирования сменился (NEWADDR)
	f.mu.Lock()
	f.addrs["Bridge0"] = strings.Replace(testAddrs, "4001:aa10", "4002:bb20", 1)
	f.mu.Unlock()
	e.rebuild(logs.add)
	if f.rulePresent(famV6, prefTun, "from 2a13:b301:4001:aa10::/64") {
		t.Error("устаревший префикс не снят (PD-ротация)")
	}
	if !f.rulePresent(famV6, prefTun, "from 2a13:b301:4002:bb20::/64 lookup 5403") {
		t.Error("новый префикс не заведён")
	}
	n := f.opCount()
	e.rebuild(logs.add)
	if f.opCount() != n {
		t.Error("после ротации повторный apply не идемпотентен")
	}
}

// Sweep: чужое правило НАШЕГО приоритета снято (del по дословной идентичности),
// чужие приоритеты целы.
func TestRouteEngineForeignRuleSweep(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	f.rules = append(f.rules,
		liveRule{fam: famV4, pref: 7900, tail: "from 10.0.0.0/24 lookup 1004"},     // чужое на нашем pref
		liveRule{fam: famV4, pref: 700, tail: "from all fwmark 0xdead lookup 500"}, // чужой pref — не трогаем
	)
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if f.rulePresent(famV4, 7900, "from 10.0.0.0/24") {
		t.Error("чужое правило на нашем приоритете 7900 не снято")
	}
	if !f.rulePresent(famV4, 700, "fwmark 0xdead lookup 500") {
		t.Error("чужой приоритет 700 тронут — sweep должен ограничиваться 7850/7900/8000")
	}
	if !f.hasOpDel(7900, "from 10.0.0.0/24 lookup 1004") {
		t.Error("del чужого правила не воспроизвёл хвост дословно (нет операции del 7900 from 10.0.0.0/24 lookup 1004)")
	}
}

// Нечитаемое живое состояние: проход ГРОМКО пропущен без ремонтных вербов
// вслепую (состояние не доверяется), повтор на следующем тике.
func TestRouteEngineReadLiveErrorSkipsPass(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	// инъекция отказа на чтении: подменяем transport на отказывающий
	e.transport = &failingReadTransport{inner: f}
	e.rebuild(logs.add)
	if f.opCount() != 0 {
		t.Errorf("при нечитаемом состоянии ушли операции: %v", f.ops)
	}
	if !logs.has("живое состояние не читается") {
		t.Errorf("нет громкого лога пропуска прохода: %v", logs.lines)
	}
	// восстановление: warn снят, apply идёт
	e.transport = f
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefTun, "lookup 5401") {
		t.Error("после восстановления состояния правила не поставлены")
	}
	if c := logs.count("живое состояние не читается"); c != 1 {
		t.Errorf("лог отказа чтения шумит: %d раз, хочу log-once", c)
	}
}

// failingReadTransport — декоратор с инъекцией отказа ReadLive.
type failingReadTransport struct{ inner routeTransport }

func (t *failingReadTransport) ReadLive() (liveSnapshot, error) {
	return liveSnapshot{}, fmt.Errorf("инъекция: netlink socket refused")
}
func (t *failingReadTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	return t.inner.Apply(ops, logger)
}
func (t *failingReadTransport) TunPresent() bool { return t.inner.TunPresent() }
func (t *failingReadTransport) Subnets(iface string) ([]string, []string, error) {
	return t.inner.Subnets(iface)
}
func (t *failingReadTransport) TableNonEmpty(fam routeFamily, table string) bool {
	return t.inner.TableNonEmpty(fam, table)
}

// Деградация ndmc (hotspot недоступен): desired-state не выдумывается,
// состояние не трогается, повтор на следующем тике.
func TestRouteEngineHotspotDown(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)
	e.hotspot = func() ([]routeSegment, error) {
		return nil, fmt.Errorf("ndmc не ответил на %q: ERR(exec): тихо", policy.ShowHotspotCmd)
	}

	e.rebuild(logs.add)
	if f.opCount() != 0 {
		t.Errorf("ndmc недоступен, а операции пошли: %v", f.ops)
	}
	if !logs.has("desired-state недоступен") {
		t.Errorf("нет громкого лога: %v", logs.lines)
	}
}

// Мост-fallback подсетей: ndm-ID Bridge0, подсети только на kernel br0 —
// резолвятся через ndmBridgeKernelName (поле 16.12), правила ставятся.
func TestRouteEngineBridgeFallbackSubnets(t *testing.T) {
	f := newFakeTransport()
	f.addrs["br0"] = testAddrs // kernel-имя; Bridge0 в модели ядра отсутствует
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefTun, "from 192.168.1.0/24 lookup 5401") {
		t.Error("подсети br0 не резолвились через мост-fallback (правила 7900 нет)")
	}
}

// Rollback-хвост: БЕЗ ip-вербов (маршрутная часть — движковая netlink-очистка,
// kgate-017), полный набор хвостовых шагов (kill-цепочки, Proxy0 up, re-bind
// VPN-сегментов, aaaa=deny, intent=up), детерминированный.
func TestRouteEngineRollbackScript(t *testing.T) {
	// читаемый tun-конфиг (генерация обязана иметь живой роутерный путь —
	// волна 2 P2) — общий для happy-path и heredoc-ассертов
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	stubRuleSetDiskFixture(t) // shipped-шаблон несёт роутерные .srs — диск герметичен
	tunCfg, err := buildTunSingBoxConfig(skel, []tunSegmentInput{{
		Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"},
		IPv6: model.IPv6Tunnel, Protocols: "all", Split: "geo", RU: "direct",
	}}, tunMTU)
	if err != nil {
		t.Fatalf("tun-конфиг: %v", err)
	}
	if err := os.WriteFile(cfgPath, tunCfg, 0600); err != nil {
		t.Fatal(err)
	}

	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	cfg.Daemon.SingBoxConfig = cfgPath
	cfg.Policies.Segments = map[string]string{"Home": policy.PolicyVPN, "Guest": policy.PolicyNoVPN}
	cfg.Policies.IPv6.Mode = model.IPv6Block
	e := testEngine(cfg, newFakeTransport())

	s, err := e.rollbackScript()
	if err != nil {
		t.Fatalf("rollbackScript: %v", err)
	}
	// маршрутной части в скрипте БОЛЬШЕ НЕТ (kgate-017: busybox ip поля без
	// table-семантики — очистку ведёт движковая netlink-очистка до скрипта)
	for _, absent := range []string{"rule del pref", "route flush table", " -6 rule", " -6 route"} {
		if strings.Contains(s, absent) {
			t.Errorf("rollback-хвост содержит ip-верб %q — маршрутная часть теперь движковая netlink-очистка (kgate-017)", absent)
		}
	}
	for _, want := range []string{
		// KILLSWITCH-цепочки (каскад P1: переживают смерть демона — явная уборка)
		"-D FORWARD -j KILLSWITCH4",
		"-X KILLSWITCH4",
		"-D FORWARD -j KILLSWITCH6",
		"-X KILLSWITCH6",
		// INPUT-accept tun data-path (поле 16.12): переживает kill -9 —
		// rollback обязан снять оба семейства
		"/opt/sbin/iptables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null",
		"/opt/sbin/ip6tables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null",
		`ndmc -c "interface Proxy0 up"`,
		`ndmc -c "policy Home VPN"`,
		"/opt/etc/kgate/intent",
		"SBREDIRECT",
		"--to-ports 5399", // dns.aaaa=deny: REDIRECT на локальный фильтр
		"rollback-done",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rollback-скрипт без %q", want)
		}
	}
	if strings.Contains(s, "policy Guest") {
		t.Error("rollback re-bind'ит NO-VPN-сегмент — только декларированные VPN")
	}
	if !strings.Contains(s, "echo up > /opt/etc/kgate/intent") {
		t.Error("intent-механика не уважена: скрипт должен объявить intent=up")
	}
	sAgain, err := e.rollbackScript()
	if err != nil {
		t.Fatalf("rollbackScript (повтор): %v", err)
	}
	if s != sAgain {
		t.Error("rollback-скрипт недетерминирован")
	}

	// нечитаемый роутерный путь — ГРОМКИЙ ОТКАЗ генерации (волна 2 P2): не
	// молчаливый echo «шаг пропущен» в скрипте
	badCfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	badCfg.Daemon.SingBoxConfig = filepath.Join(dir, "no-such.json")
	sBad, genErr := testEngine(badCfg, newFakeTransport()).rollbackScript()
	if genErr == nil {
		t.Errorf("rollback: нечитаемый singbox_config обязан отказывать генерацию (волна 2 P2), скрипт: %.200s", sBad)
	}

	// heredoc: скрипт встраивает легаси-форму (redirect-in)
	legacy, err := legacySingBoxConfig(tunCfg)
	if err != nil {
		t.Fatalf("легаси-конфиг: %v", err)
	}
	if !strings.Contains(s, string(legacy)) {
		t.Error("rollback не встроил легаси-конфиг (redirect-in) heredoc'ом")
	}
	for _, want := range []string{
		`"type": "redirect"`,  // redirect-in вернулся
		"KGATE_ROLLBACK_EOF",  // quoted-heredoc
		"check -c",            // check до подмены
		"killall -9 sing-box", // перезапуск движка
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rollback sing-box swap без %q", want)
		}
	}
	if strings.Contains(s, `"type": "tun"`) {
		t.Error("легаси-конфиг rollback содержит tun-инбаунд")
	}
}

// RouteRollback (kgate-017): движковая netlink-очистка снимает правила
// 7850/7900/8000 (v4+v6) и flush'ит 5401-5404; без артефактов — 0 операций
// (идемпотентность); при отказах транспорта — error наверх.
func TestRouteRollbackNetlinkCleanup(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Tunnel, "Home")

	// скаффолд: tun-эпоха оставила полный набор артефактов
	e := testEngine(cfg, f)
	e.rebuild(logs.add)
	if f.opCount() == 0 {
		t.Fatal("скаффолд не поставил артефакты")
	}

	n, err := e.rollbackRoutes(logs.add)
	if err != nil {
		t.Fatalf("rollbackRoutes: %v", err)
	}
	if n == 0 {
		t.Error("rollback снял 0 артефактов")
	}
	if ids := f.ruleIDs(); len(ids) != 0 {
		t.Errorf("после rollback остались правила %v", ids)
	}
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			if f.table(tableKey(fam, tbl)) != "" {
				t.Errorf("таблица %s (%s) не вычищена rollback'ом", tbl, fam.flag())
			}
		}
	}
	// идемпотентность: повтор — 0 операций, без ошибки
	n2, err := e.rollbackRoutes(logs.add)
	if err != nil || n2 != 0 {
		t.Errorf("повторный rollback: n=%d err=%v, хочу 0/nil (идемпотентность)", n2, err)
	}

	// отказ транспорта — error наверх, частичного отката нет
	f2 := newFakeTransport()
	f2.rules = append(f2.rules, liveRule{fam: famV4, pref: prefTun, tail: "from 192.168.1.0/24 lookup 5401"})
	f2.tables[tableKey(famV4, tblTunV4)] = tunSignature
	f2.failApply = true
	e2 := testEngine(cfg, f2)
	if _, err := e2.rollbackRoutes(logs.add); err == nil {
		t.Error("rollback при отказе транспорта обязан ошибаться (нет частичного отката)")
	}
}

// scanNetlinkAddrs: из серии nlmsghdr событие дают только NEWADDR/DELADDR.
func TestScanNetlinkAddrs(t *testing.T) {
	hdr := func(t uint16, extra int) []byte {
		l := 16 + extra
		b := make([]byte, (l+3)&^3)
		binary.LittleEndian.PutUint32(b[0:4], uint32(l))
		binary.LittleEndian.PutUint16(b[4:6], t)
		return b
	}
	buf := append([]byte{},
		hdr(20, 32)..., // RTM_NEWADDR
	)
	buf = append(buf, hdr(24, 16)...) // RTM_NEWROUTE — не ifaddr
	buf = append(buf, hdr(21, 32)...) // RTM_DELADDR
	buf = append(buf, hdr(2, 8)...)   // NLMSG_ERROR — стоп

	ch := make(chan struct{}, 16)
	scanNetlinkAddrs(buf, ch)
	if got := len(ch); got != 2 {
		t.Errorf("событий %d, хочу 2 (NEWADDR+DELADDR)", got)
	}
}

// Выбор транспорта (kgate-017): дефолт (и мусор в env) — netlink; ровно "sh" —
// легаси-транспорт с путём ip из KGATE_DAEMON_IP_BIN (лаба с mock-ip).
func TestRouteEngineTransportSelection(t *testing.T) {
	dummy := func(string) string { return "" }
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block)

	// дефолт — netlink: поле 16.12 — Entware busybox ip не умеет table-семантику
	e := newRouteEngine(cfg, dummy)
	if _, ok := e.transport.(*netlinkTransport); !ok {
		t.Errorf("дефолтный транспорт %T, хочу *netlinkTransport", e.transport)
	}
	if e.run == nil || e.hotspot == nil || e.watchFn == nil {
		t.Error("прод-конструктор не поставил seams")
	}
	// мусор в env — тоже дефолт (транспорт — цельный выбор)
	t.Setenv(envTransport, "bogus")
	if _, ok := newRouteEngine(cfg, dummy).transport.(*netlinkTransport); !ok {
		t.Error(`не-"sh" env должен давать netlink-транспорт`)
	}
	// sh — лаба/легаси
	t.Setenv(envTransport, "sh")
	t.Setenv(envIPBin, "/tmp/fake-lab/ip")
	st, ok := newRouteEngine(cfg, dummy).transport.(*shTransport)
	if !ok {
		t.Fatalf("KGATE_DAEMON_TRANSPORT=sh не дал sh-транспорт")
	}
	if st.ipBin != "/tmp/fake-lab/ip" {
		t.Errorf("shTransport.ipBin %q, хочу из env %s", st.ipBin, envIPBin)
	}
}
