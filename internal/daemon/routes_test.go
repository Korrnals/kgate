package daemon

// Тесты route-engine (kgate-008, ADR-0002 п. 5–6). Ядро ip эмулируется
// мини-моделью fakeIP: правые части вербов парсятся так же, как их строит
// engine, состояние (rules/tables/links/addrs) мутуется только реальными
// мутирующими вербами — идемпотентность, WAN-флап-восстановление и sweep
// проверяются против ИЗМЕНЯЮЩЕГОСЯ состояния, а не мок-возвратов.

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

// ---- fake ip kernel ----

type ruleRow struct {
	fam  routeFamily
	pref int
	tail string
}

type fakeIP struct {
	mu     sync.Mutex // ядро общее с loop-горутиной движка — доступ только под замком
	ipBin  string
	links  map[string]bool
	addrs  map[string]string // iface → многострочный `ip addr show dev` вывод
	rules  []ruleRow
	tables map[string]string // "<famFlag>|<table>" → одна строка содержимого
	verbs  []string          // исполненные МУТИРУЮЩИЕ вербы (без бинаря)
}

func newFakeIP() *fakeIP {
	return &fakeIP{
		ipBin:  "/opt/sbin/ip",
		links:  map[string]bool{tunIface: true},
		addrs:  map[string]string{},
		rules:  []ruleRow{},
		tables: map[string]string{},
	}
}

func (f *fakeIP) run(script string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "while ") {
			continue
		}
		marker := ""
		if i := strings.Index(line, `|| echo "KGATE_FAIL:`); i >= 0 {
			rest := line[i+len(`|| echo "KGATE_FAIL:`):]
			marker = "KGATE_FAIL:" + strings.TrimSuffix(rest, `"`)
			line = strings.TrimSpace(line[:i])
		}
		tokens := strings.Fields(line)
		if len(tokens) == 0 || tokens[0] != f.ipBin {
			continue // /bin/ndmc, echo и прочие — не наша эмуляция
		}
		res, ok := f.exec(tokens[1:])
		if !ok {
			if marker != "" {
				out = append(out, marker) // отказ верба в батч-скрипте: маркер
			} else {
				return "ERR(exit status 1): " + line // одиночный read: ERR-префикс
			}
			continue
		}
		if res != "" {
			out = append(out, res)
		}
	}
	return strings.Join(out, "\n")
}

func (f *fakeIP) exec(tokens []string) (string, bool) {
	fam := famV4
	if tokens[0] == "-6" {
		fam = famV6
		tokens = tokens[1:]
	}
	switch tokens[0] {
	case "link":
		if len(tokens) < 3 || tokens[1] != "show" {
			return "", false
		}
		if !f.links[tokens[2]] {
			return "", false
		}
		return "2: " + tokens[2] + ": <POINTOPOINT,UP> mtu 1280", true
	case "addr":
		if len(tokens) < 4 || tokens[1] != "show" || tokens[2] != "dev" {
			return "", false
		}
		a, ok := f.addrs[tokens[3]]
		return a, ok
	case "rule":
		return f.execRule(fam, tokens[1:])
	case "route":
		return f.execRoute(fam, tokens[1:])
	}
	return "", false
}

func (f *fakeIP) execRule(fam routeFamily, a []string) (string, bool) {
	switch {
	case len(a) == 0: // голый листинг
		var lines []string
		for _, r := range f.rules {
			if r.fam == fam {
				lines = append(lines, fmt.Sprintf("%d:\t%s", r.pref, r.tail))
			}
		}
		return strings.Join(lines, "\n"), true
	case a[0] == "add" && len(a) >= 4 && a[1] == "pref":
		pref := atoi(a[2])
		tail := strings.Join(a[3:], " ")
		for _, r := range f.rules {
			if r.fam == fam && r.pref == pref && r.tail == tail {
				return "RTNETLINK answers: File exists", false
			}
		}
		f.rules = append(f.rules, ruleRow{fam, pref, tail})
		f.verbs = append(f.verbs, "rule add pref "+strconvItoa(pref)+" "+tail)
		return "", true
	case a[0] == "del" && len(a) >= 3 && a[1] == "pref":
		pref := atoi(a[2])
		tail := strings.Join(a[3:], " ")
		for i, r := range f.rules {
			if r.fam == fam && r.pref == pref && (tail == "" || r.tail == tail) {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				f.verbs = append(f.verbs, "rule del pref "+strconvItoa(pref)+" "+r.tail)
				return "", true
			}
		}
		return "RTNETLINK answers: No such file or directory", false
	}
	return "", false
}

func (f *fakeIP) execRoute(fam routeFamily, a []string) (string, bool) {
	key := fam.flag() + "|"
	switch {
	case len(a) >= 3 && a[0] == "show" && a[1] == "table":
		return f.tables[key+a[2]], true
	case len(a) >= 3 && a[0] == "flush" && a[1] == "table":
		// flush РАНЬШЕ replace-кейса (фикс-волна: `|| containsFrom(a, "table")`
		// в replace-кейсе глотал flush — downgrade-тест вскрывал латентный баг)
		delete(f.tables, key+a[2])
		f.verbs = append(f.verbs, "route flush table "+a[2])
		return "", true
	case len(a) >= 4 && a[0] == "replace" && a[1] == "table" || containsFrom(a, "table"):
		tbl, ok := tableArg(a)
		if !ok {
			return "", false
		}
		content := "default dev " + tunIface
		for i, t := range a {
			if t == "dev" && i+1 < len(a) {
				content = "default dev " + a[i+1]
			}
		}
		if len(a) > 1 && a[1] == "unreachable" {
			content = "unreachable default"
		}
		f.tables[key+tbl] = content
		f.verbs = append(f.verbs, "route replace table "+tbl+" ("+content+")")
		return "", true
	case len(a) >= 3 && a[0] == "flush" && a[1] == "table":
		delete(f.tables, key+a[2])
		f.verbs = append(f.verbs, "route flush table "+a[2])
		return "", true
	}
	return "", false
}

func containsFrom(a []string, s string) bool {
	for _, t := range a {
		if t == s {
			return true
		}
	}
	return false
}

func tableArg(a []string) (string, bool) {
	for i, t := range a {
		if t == "table" && i+1 < len(a) {
			return a[i+1], true
		}
	}
	return "", false
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func strconvItoa(n int) string { return fmt.Sprintf("%d", n) }

// table — содержимое таблицы (ключ как в fakeIP.tables: famFlag|table).
func (f *fakeIP) table(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tables[key]
}

// verbCount — сколько мутирующих вербов исполнено (под замком: loop-горутина).
func (f *fakeIP) verbCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.verbs)
}

// ruleIDs — снапшот текущих правил (fam|pref|tail).
func (f *fakeIP) ruleIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.rules {
		out = append(out, fmt.Sprintf("%d|%d|%s", r.fam, r.pref, r.tail))
	}
	return out
}

func (f *fakeIP) rulePresent(fam routeFamily, pref int, tailSubstr string) bool {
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
func (f *fakeIP) flapWAN() {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []ruleRow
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

func testEngine(cfg *model.Config, f *fakeIP) *routeEngine {
	return &routeEngine{
		cfg:     cfg,
		ipBin:   f.ipBin,
		run:     f.run,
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

// Идемпотентность: apply после apply = 0 мутирующих вербов; ndm-правила
// чужих приоритетов не тронуты; fe80 link-local не попал в вербы.
func TestRouteEngineIdempotentApply(t *testing.T) {
	f := newFakeIP()
	f.addrs["Bridge0"] = testAddrs
	// ndm-ландшафт: fwmark-правила per-device NO-VPN (100–105) + main.
	f.rules = append(f.rules,
		ruleRow{famV4, 100, "from all fwmark 0x7000000 lookup 1004"},
		ruleRow{famV4, 32766, "from all lookup main"},
		ruleRow{famV6, 32766, "from all lookup main"},
	)
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if f.verbCount() == 0 {
		t.Fatal("первый apply не дал ни одного верба")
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
	if strings.Contains(strings.Join(f.verbs, "\n"), "fe80:") {
		t.Error("link-local fe80:: попал в вербы")
	}
	// таблицы
	if f.table("|"+tblTunV4) != "default dev "+tunIface {
		t.Errorf("таблица 5401: %q, хочу default dev utkg", f.table("|"+tblTunV4))
	}
	if f.table("|"+tblBlockV4) != "unreachable default" {
		t.Errorf("таблица 5402: %q, хочу unreachable default", f.table("|"+tblBlockV4))
	}
	if f.table(" -6|"+tblBlockV6) != "unreachable default" {
		t.Errorf("таблица 5404: %q, хочу unreachable default", f.table(" -6|"+tblBlockV6))
	}
	if f.table(" -6|"+tblTunV6) != "" {
		t.Error("таблица 5403 стоит при mode=block — v6-нога не должна ставиться")
	}
	// ndm-правила не тронуты
	if !f.rulePresent(famV4, 100, "fwmark 0x7000000 lookup 1004") ||
		!f.rulePresent(famV4, 32766, "from all lookup main") {
		t.Error("чужие приоритеты (ndm/main) изменены")
	}

	// повторный/третий apply = 0 вербов
	n := f.verbCount()
	e.rebuild(logs.add)
	e.rebuild(logs.add)
	if got := f.verbCount() - n; got != 0 {
		t.Fatalf("повторный apply дал %d вербов, хочу 0 (идемпотентность)", got)
	}
	if logs.has("KGATE_FAIL") || logs.has("отклонена") {
		t.Errorf("отказы вербов в логах: %v", logs.lines)
	}
	if logs.count("применено изменений") != 1 {
		t.Errorf("лог изменений должен быть только на первом apply: %v", logs.lines)
	}
}

// kill_switch strict-vs-backup: 8000-правила смотрят в 5402/5404 vs 16387;
// при смене режима свёрка пере-ткнула правила и вычистила unused-таблицы.
func TestRouteEngineKillSwitchStrictVsBackup(t *testing.T) {
	f := newFakeIP()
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
	if f.table("|"+tblBlockV4) != "" {
		t.Error("backup: unreachable-таблица 5402 установлена (должна быть вычищена)")
	}

	// discovery подтверждает v6-маршрут в 16387 → v6-нога пере-ткнута на ISP
	f.tables[" -6|"+tblISPBackup] = "default dev eth3"
	e.rebuild(logs.add)
	if !f.rulePresent(famV6, prefBlock, "lookup 16387") {
		t.Error("backup: v6 8000 → 16387 при подтверждённой discovery")
	}
	if f.rulePresent(famV6, prefBlock, "lookup 5404") {
		t.Error("backup: v6 8000 остался на 5404 после подтверждения таблицы")
	}
	delete(f.tables, " -6|"+tblISPBackup)

	// strict поверх backup: правила пере-ткнуты, backup-таблицы вычищены
	cfg.Tun.KillSwitch = model.KillSwitchStrict
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefBlock, "lookup 5402") || !f.rulePresent(famV6, prefBlock, "lookup 5404") {
		t.Error("strict: 8000 не пере-ткнут на unreachable-таблицы")
	}
	if f.rulePresent(famV4, prefBlock, "lookup 16387") {
		t.Error("strict: осталось 8000 → 16387 (устаревшее правило не снято)")
	}
	if f.table("|"+tblBlockV4) != "unreachable default" {
		t.Error("strict: таблица 5402 не установлена")
	}
	n := f.verbCount()
	e.rebuild(logs.add)
	if f.verbCount() != n {
		t.Errorf("после смены режима повторный apply не идемпотентен: +%d вербов", f.verbCount()-n)
	}
}

// WAN-флап: ndm/ядро снесло наши правила и таблицы → и netlink-событие, и
// тик восстанавливают ТОЧНО тот же набор (≤5 с контракт kgate-012).
func TestRouteEngineWanFlapRestore(t *testing.T) {
	f := newFakeIP()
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
		t.Fatalf("не дождались: %s (правила: %v, таблицы: %v)", what, f.ruleIDs(), f.tables)
	}
	snapshot := func() []string { return f.ruleIDs() }

	waitFor("начальный apply", func() bool { return f.rulePresent(famV4, prefTun, "lookup 5401") })
	want := snapshot()

	// (a) снос + netlink-событие (PD-ротация/WAN-флап): пересборка ≤5 с
	f.flapWAN()
	start := time.Now()
	eventCh <- struct{}{}
	waitFor("восстановление по netlink-событию", func() bool { return len(f.ruleIDs()) == len(want) && f.table("|"+tblTunV4) != "" })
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
	f := newFakeIP()
	f.links = map[string]bool{} // utkg нет
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)

	e.rebuild(logs.add)
	if f.verbCount() != 0 {
		t.Errorf("деградация: поставлены вербы %v — правила должны отсутствовать", f.verbs)
	}
	if !logs.has("utkg отсутствует") {
		t.Errorf("нет громкого лога деградации: %v", logs.lines)
	}

	// sing-box поднял tun → восстановление; деградация логируется ОДИН раз
	f.links[tunIface] = true
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefTun, "lookup 5401") {
		t.Error("после появления utkg правила не поставлены")
	}
	e.rebuild(logs.add)
	if c := logs.count("utkg отсутствует"); c != 1 {
		t.Errorf("лог деградации шумит: %d раз, хочу log-once", c)
	}
}

// Легаси-поведение (tun-секция пуста) = полный zero-op: ни одного ip-вызова.
func TestRouteEngineLegacyZeroOp(t *testing.T) {
	f := newFakeIP()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block), f)

	e.rebuild(logs.add)
	if f.verbCount() != 0 {
		t.Errorf("легаси: мутирующие вербы %v при пустой tun-секции", f.verbs)
	}
	e.Start(logs.add, time.Hour)
	e.rebuild(logs.add)
	if !logs.has("tun.segments пуст") {
		t.Errorf("нет честного лога легаси-режима: %v", logs.lines)
	}
}

// PD-ротация: префикс GUA сменился → старые v6-правила сняты, новые стоят.
func TestRouteEnginePDRotation(t *testing.T) {
	f := newFakeIP()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Tunnel, "Home"), f)

	e.rebuild(logs.add)
	if !f.rulePresent(famV6, prefTun, "from 2a13:b301:4001:aa10::/64 lookup 5403") {
		t.Error("tunnel: нет v6 7900 → 5403 (v6-нога)")
	}
	if f.table(" -6|"+tblTunV6) != "default dev "+tunIface {
		t.Errorf("таблица 5403: %q", f.table(" -6|"+tblTunV6))
	}

	// PD-ротация: префикс делегирования сменился (NEWADDR)
	f.addrs["Bridge0"] = strings.Replace(testAddrs, "4001:aa10", "4002:bb20", 1)
	e.rebuild(logs.add)
	if f.rulePresent(famV6, prefTun, "from 2a13:b301:4001:aa10::/64") {
		t.Error("устаревший префикс не снят (PD-ротация)")
	}
	if !f.rulePresent(famV6, prefTun, "from 2a13:b301:4002:bb20::/64 lookup 5403") {
		t.Error("новый префикс не заведён")
	}
	n := f.verbCount()
	e.rebuild(logs.add)
	if f.verbCount() != n {
		t.Error("после ротации повторный apply не идемпотентен")
	}
}

// Sweep: чужое правило НАШЕГО приоритета снято, чужие приоритеты целы.
func TestRouteEngineForeignRuleSweep(t *testing.T) {
	f := newFakeIP()
	f.addrs["Bridge0"] = testAddrs
	f.rules = append(f.rules,
		ruleRow{famV4, 7900, "from 10.0.0.0/24 lookup 1004"},     // чужое на нашем pref
		ruleRow{famV4, 700, "from all fwmark 0xdead lookup 500"}, // чужой pref — не трогаем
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
	if !logs.has("10.0.0.0/24") == false && !strings.Contains(strings.Join(f.verbs, "\n"), "del pref 7900 from 10.0.0.0/24") {
		t.Error("del-верб чужого правила не воспроизвёл хвост дословно")
	}
}

// Деградация ndmc (hotspot недоступен): desired-state не выдумывается,
// состояние не трогается, повтор на следующем тике.
func TestRouteEngineHotspotDown(t *testing.T) {
	f := newFakeIP()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)
	e.hotspot = func() ([]routeSegment, error) {
		return nil, fmt.Errorf("ndmc не ответил на %q: ERR(exec): тихо", policy.ShowHotspotCmd)
	}

	e.rebuild(logs.add)
	if f.verbCount() != 0 {
		t.Errorf("ndmc недоступен, а вербы пошли: %v", f.verbs)
	}
	if !logs.has("desired-state недоступен") {
		t.Errorf("нет громкого лога: %v", logs.lines)
	}
}

// Rollback-скрипт: полный набор вербов (7850/7900/8000 v4+v6, flush 5401-5404,
// Proxy0 up, re-bind VPN-сегментов, aaaa=deny, intent=up), детерминированный.
func TestRouteEngineRollbackScript(t *testing.T) {
	// читаемый tun-конфиг (генерация обязана иметь живой роутерный путь —
	// волна 2 P2) — общий для happy-path и heredoc-ассертов
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	tunCfg, err := buildTunSingBoxConfig(skel, []tunSegmentInput{{
		Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"},
		IPv6: model.IPv6Tunnel, Protocols: "all", Split: "geo", RU: "direct",
	}})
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
	e := testEngine(cfg, newFakeIP())

	s, err := e.rollbackScript()
	if err != nil {
		t.Fatalf("rollbackScript: %v", err)
	}
	for _, want := range []string{
		"rule del pref 7850",
		"rule del pref 7900",
		"rule del pref 8000",
		"-6 rule del pref 7850",
		"-6 rule del pref 7900",
		"-6 rule del pref 8000",
		"route flush table 5401",
		"route flush table 5402",
		"-6 route flush table 5403",
		"-6 route flush table 5404",
		// KILLSWITCH-цепочки (каскад P1: переживают смерть демона — явная уборка)
		"-D FORWARD -j KILLSWITCH4",
		"-X KILLSWITCH4",
		"-D FORWARD -j KILLSWITCH6",
		"-X KILLSWITCH6",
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
	sBad, genErr := testEngine(badCfg, newFakeIP()).rollbackScript()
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

// Env-конфигурация пути ip (лаба с mock-ndmc).
func TestRouteEngineIPBinFromEnv(t *testing.T) {
	t.Setenv(envIPBin, "/tmp/fake-lab/ip")
	e := newRouteEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block), func(string) string { return "" })
	if e.ipBin != "/tmp/fake-lab/ip" {
		t.Errorf("ipBin %q, хочу из env %s", e.ipBin, envIPBin)
	}
	if e.run == nil || e.hotspot == nil || e.watchFn == nil {
		t.Error("прод-конструктор не поставил seams")
	}
}
