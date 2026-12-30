package daemon

// ks4_teardown_test — волна-Е E1 (KS4 контур, поле 28.12 Netcraze: KILLSWITCH4
// применяется тиком и сносится «без единой строки в логе», KILLSWITCH6 цел):
//
//	КРАСНЫЕ контуры до фикса:
//	  D1 downgrade (легаси): снос без подтверждения отрицательного (1 тик),
//	     повторные сносы молчат (warnOnce «ksghost-done» никогда не снимается),
//	     отказ сноса «успешен на веру» (echo killswitch-removed всегда rc0);
//	  T1 tun-тик: внешний снос (ndm rewrite v4-таблицы) невидим — apply идёт
//	     ДО сигнатурной сверки, свёрка видит только что перезаложенное;
//	  T2 джуп-снос (цепочка цела, -A FORWARD -j KILLSWITCH4 снят) и INPUT-accept
//	     снос не детектируются вовсе (сигнатура смотрит только листинг цепочки);
//	  T3 steady-tик штормит мутациями (apply каждый тик, «идемпотентен» ≠
//	     «read-only»);
//	  T4 flaky источник discovery (show ip hotspot ERR) — тик выходит ДО
//	     обслуживания цепочек: окно незащищённости растёт до нескольких тиков
//	     (поле: 40–90с вместо ≤15с) именно здесь;
//	  T5 при живом intent=up разрушительных вербов быть не может в принципе
//	     (гипотеза «downgrade-путь сносит призраки на WAN-транзиенте» —
//	     ОПРОВЕРГНУТА кодом: downgradeKillChains недостижим при segments>0,
//	     а его скрипт снял бы и KS6/KGEXITNAT, целые в поле) — регресс-замок.
//
//	Латч-канон 48c03179: транзиент никогда не выключает само-восстановление;
//	no-retry-ladder: один мутационный цикл на тик, повтор — следующий тик.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ksGhostN — требуемое число ПОДРЯД подтверждённых тиков перед сносом
// (разрушающие вербы — только при уверенном отрицательном; поле 28.12).
// C1 QA-Q8: алиас прод-константы, дубликат-литерал убран (значение 3 пинит
// TestC1_GhostConfirm_FixedShape в c1_obs_test.go — правка прод-числа
// требует осознанного обновления пина, а не тихого разъезда).
const ksGhostN = ksGhostConfirmTicks

// ksProbeMark — маркер комбинированной пробы filter-таблиц (v4+v6 в одном
// sh-вызове); фейк понимает и старую форму (-S KILLSWITCH4 per-chain), чтобы
// контур воспроизводился ДО фикса (красный).
const ksProbeMark = "KGATE-KS-SPLIT"

// ksStateTables — stateful-фейк iptables/ip6tables + sh-маркеров: листинги
// собираются из состояния, мутирующие вербы применяються/отказываются,
// -X/KILLSWITCH failX-режимом («Directory not empty» — цепочка используется
// чужим джупом, поле 46-й лог).
type ksStateTables struct {
	mu     sync.Mutex
	chain4 bool
	chain6 bool
	rules4 []string // строки вида "-A KILLSWITCH4 ..."
	rules6 []string
	fwd4   []string // порядок = позиции FORWARD (первые — -I 1)
	fwd6   []string
	in4    bool
	in6    bool
	// C1 F-1: KN-хост без ip6tables (класс KN, IPv6 off) / битый iptables —
	// бинарь СЕМЬИ отсутствует: проба отдаёт rc≠0 по своей семье, мутирующие
	// вербы семьи отказывают (KGATE_FAIL), читаемая вторая семья не трогается.
	ip4Broken bool
	ip6Broken bool
	// C1 Q5: транспорт пробы мёртв целиком (sh timeout/ERR) — обе семьи
	// нечитаемы, подтверждение сноса обязано СБРАСЫВАТЬСЯ (латч-канон).
	transportDead bool
	failMark      bool     // «-m mark» вербы отказывают (нет xt_mark)
	failX         bool     // -X не снимает цепочку (используется — ghost остаётся)
	natLive       bool     // KGEXITNAT жива (nat-призрак)
	scripts       []string // все прогнанные скрипты (порядок)
	// probeMode — what the fake saw as probes (для ассертов «только пробы»)
	probeRuns int
	// spoofGuard — C1 S3: v4-листинг отдаётся ПОДМЕНЫМ (comment-маска вместо
	// живого гарда), состояние цепочки не читается — чистая проверка парсера.
	spoofGuard bool
	// spoofGhost — C1 S3 downgrade-вектор: ни цепочки, ни INPUT-accept нет,
	// но текст класса призрака сидит в чужом `-m comment` (Contains-подделка).
	spoofGhost bool
	// printStyle — C4 N1: 0 = прежняя эхо-печать desired-литералов дословно
	// (фейк был слеп к нормализации iptables -S), 1 = iptables-nft 1.8.11,
	// 2 = legacy (`-m %s` безусловно для каждого match). Конвертер —
	// ksRealPrint (c4_daemon_fix_test.go).
	printStyle int
}

func (f *ksStateTables) listing(iptables bool) []string {
	if iptables && f.spoofGuard {
		// живой гард/приём снесены; их тексты сидят в чужих -m comment
		// (в т.ч. kill-REJECT маска на WAN) — Contains-парсер читает всё зелёным
		return []string{
			"-N KILLSWITCH4",
			`-A KILLSWITCH4 -m comment --comment "-o utkg -j ACCEPT" -p tcp -j DROP`,
			`-A KILLSWITCH4 -m comment --comment "old kill -o eth3 " -s 10.54.1.0/24 -p tcp -j REJECT --reject-with icmp-host-prohibited`,
			"-A FORWARD -j KILLSWITCH4",
			`-A INPUT -m comment --comment "-i utkg -j ACCEPT" -p udp -j DROP`,
		}
	}
	if iptables && f.spoofGhost {
		return []string{
			`-A SBRAW -m comment --comment "was: -N KILLSWITCH4 + -A INPUT -i utkg -j ACCEPT" -j RETURN`,
			"-A FORWARD -j SBRAW",
		}
	}
	var l []string
	if iptables {
		if f.chain4 {
			l = append(l, "-N KILLSWITCH4")
			l = append(l, f.rules4...)
		}
		for _, j := range f.fwd4 {
			l = append(l, "-A FORWARD -j "+j)
		}
		if f.in4 {
			l = append(l, "-A INPUT -i utkg -j ACCEPT")
		}
	} else {
		if f.chain6 {
			l = append(l, "-N KILLSWITCH6")
			l = append(l, f.rules6...)
		}
		for _, j := range f.fwd6 {
			l = append(l, "-A FORWARD -j "+j)
		}
		if f.in6 {
			l = append(l, "-A INPUT -i utkg -j ACCEPT")
		}
	}
	// C4 N1: эхо-печать desired (printStyle=0) vs РЕАЛЬНАЯ печать iptables -S
	// (1=nft 1.8.11, 2=legacy). Конвертер нормализует протокольные модули,
	// --icmp-type echo-request→8, rate-unit спеллинги — ровно то, что парсер
	// обязан переживать без вечного missing[].
	if f.printStyle != 0 {
		l = ksRealPrint(l, f.printStyle)
	}
	// F-6 (каскад-Е): кросс-семейный инвариант самого фейка — строки одной
	// семьи не попадают в листинг другой; иначе векторы «одна семья нечитаема/
	// чиста» теряют смысл молча.
	for _, s := range l {
		if iptables && strings.Contains(s, "KILLSWITCH6") {
			panic("ks4 fake: v6-строка в v4-листинге")
		}
		if !iptables && strings.Contains(s, "KILLSWITCH4") {
			panic("ks4 fake: v4-строка в v6-листинге")
		}
	}
	return l
}

// run — sh-seam. Понимает обе формы проб (старую per-chain и комбинированную)
// и оба набора мутирующих скриптов (apply/remove).
func (f *ksStateTables) run(script string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, script)
	// C1 F-1 полевая модель СТАРОЙ combined-пробы (один rc на две семьи):
	// sh rc = rc последней команды (ip6tables). Битый ip6tables → sh rc=127 →
	// sh() клеит ERR(...) на ВЕСЬ вывод (весь probe = unknown); битый iptables
	// при живом ip6tables → rc=0, v4-секция пустая → ложный «absent».
	isProbe := strings.Contains(script, "-t filter -S") && strings.Contains(script, ksProbeMark)
	if isProbe && f.transportDead {
		return "ERR(sh timeout 5s): "
	}
	if isProbe && !strings.Contains(script, "KGFAM4-RC") {
		if f.ip6Broken {
			v4 := strings.Join(f.listing(true), "\n")
			return "ERR(sh: ip6tables: not found): " + strings.TrimSpace(v4+"\n"+ksProbeMark)
		}
		if f.ip4Broken {
			return ksProbeMark + "\n" + strings.Join(f.listing(false), "\n")
		}
	}
	var out []string
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mark := ""
		if i := strings.Index(line, ` || echo "KGATE_FAIL:`); i >= 0 {
			mark = `KGATE_FAIL:` + strings.TrimSuffix(line[i+len(` || echo "KGATE_FAIL:`):], `"`)
			line = strings.TrimSpace(line[:i])
		}
		sfx := ""
		if i := strings.Index(line, `; echo "KGFAM`); i >= 0 {
			sfx = line[i+len(`; echo "`):] // KGFAM4-RC:$?"
			line = strings.TrimSpace(line[:i])
		}
		line = strings.TrimSuffix(line, " 2>/dev/null")
		v6 := strings.Contains(line, "ip6tables")
		split := strings.Contains(line, "echo "+ksProbeMark)
		newForm := strings.Contains(script, "KGFAM4-RC")
		// C1 F-1 новая форма: листинг семьи + её собственный rc-маркер.
		if strings.HasPrefix(sfx, "KGFAM4-RC") || strings.HasPrefix(sfx, "KGFAM6-RC") {
			f.probeRuns++
			broken := (sfx[5] == '4' && f.ip4Broken) || (sfx[5] == '6' && f.ip6Broken)
			rc := "KGFAM" + string(sfx[5]) + "-RC:"
			if broken {
				out = append(out, rc+"127") // command not found — stdout пуст
			} else {
				out = append(out, strings.Join(f.listing(sfx[5] == '4'), "\n"))
				out = append(out, rc+"0")
			}
			continue
		}
		// семья без бинаря: мутирующие вербы отказывают (маркер есть —
		// громкий, идемпотентная проба молчит), состояние не меняется
		if (v6 && f.ip6Broken) || (!v6 && f.ip4Broken && strings.Contains(line, "iptables")) {
			if mark != "" {
				out = append(out, mark)
			}
			continue
		}
		switch {
		case split:
			// комбинированная проба: v4-листинг, маркер, v6-листинг
			f.probeRuns++
			if newForm {
				// семьи уже напечатаны rc-строками — здесь только разделитель
				out = append(out, ksProbeMark)
				continue
			}
			out = append(out, strings.Join(f.listing(true), "\n"))
			out = append(out, ksProbeMark)
			out = append(out, strings.Join(f.listing(false), "\n"))
		case strings.Contains(line, "-t filter -S INPUT"):
			// старая форма: INPUT per-family ghost-проба
			out = append(out, f.listing(v6)...) // содержит INPUT-линии
		case strings.Contains(line, "-S KILLSWITCH4") || strings.Contains(line, "-S KILLSWITCH6"):
			// старая форма: per-chain листинг
			f.probeRuns++
			if v6 {
				if f.chain6 {
					out = append(out, "-N KILLSWITCH6")
					out = append(out, f.rules6...)
				}
			} else if f.chain4 {
				out = append(out, "-N KILLSWITCH4")
				out = append(out, f.rules4...)
			}
		case strings.Contains(line, "-t nat -S "+exitNatChain):
			if f.natLive {
				out = append(out, "-N "+exitNatChain)
			} else {
				out = append(out, "ERR(iptables: No chain/target/match by that name): ")
			}
		case strings.Contains(line, "-t nat -X "+exitNatChain), strings.Contains(line, "-t nat -F "+exitNatChain):
			f.natLive = false
		case strings.Contains(line, "-N KILLSWITCH4"):
			f.chain4 = true
		case strings.Contains(line, "-N KILLSWITCH6"):
			f.chain6 = true
		case strings.Contains(line, "-F KILLSWITCH4"):
			f.rules4 = nil
		case strings.Contains(line, "-F KILLSWITCH6"):
			f.rules6 = nil
		case strings.Contains(line, "-X KILLSWITCH4"):
			if !f.failX {
				f.chain4 = false
				f.rules4 = nil
			}
		case strings.Contains(line, "-X KILLSWITCH6"):
			if !f.failX {
				f.chain6 = false
				f.rules6 = nil
			}
		case strings.Contains(line, "-A KILLSWITCH4"):
			if f.failMark && strings.Contains(line, "-m mark") {
				out = append(out, mark)
				break
			}
			if f.chain4 {
				f.rules4 = append(f.rules4, strings.TrimSpace(line[strings.Index(line, "-A KILLSWITCH4"):]))
			}
		case strings.Contains(line, "-A KILLSWITCH6"):
			if f.failMark && strings.Contains(line, "-m mark") {
				out = append(out, mark)
				break
			}
			if f.chain6 {
				f.rules6 = append(f.rules6, strings.TrimSpace(line[strings.Index(line, "-A KILLSWITCH6"):]))
			}
		case strings.Contains(line, "-D FORWARD -j KILLSWITCH4"):
			f.fwd4 = removeStr(f.fwd4, ksChain4)
		case strings.Contains(line, "-D FORWARD -j KILLSWITCH6"):
			f.fwd6 = removeStr(f.fwd6, ksChain6)
		case strings.Contains(line, "-I FORWARD 1 -j KILLSWITCH4"):
			f.fwd4 = append([]string{ksChain4}, removeStr(f.fwd4, ksChain4)...)
		case strings.Contains(line, "-I FORWARD 1 -j KILLSWITCH6"):
			f.fwd6 = append([]string{ksChain6}, removeStr(f.fwd6, ksChain6)...)
		case strings.Contains(line, "-D INPUT -i utkg -j ACCEPT"):
			if v6 {
				f.in6 = false
			} else {
				f.in4 = false
			}
		case strings.Contains(line, "-I INPUT 1 -i utkg -j ACCEPT"):
			if v6 {
				f.in6 = true
			} else {
				f.in4 = true
			}
		case strings.HasPrefix(line, "echo "):
			out = append(out, strings.TrimPrefix(line, "echo "))
		}
	}
	return strings.Join(out, "\n")
}

func removeStr(s []string, x string) []string {
	r := s[:0]
	for _, v := range s {
		if v != x {
			r = append(r, v)
		}
	}
	return r
}

// count — сколько прогнанных скриптов содержат frag.
func (f *ksStateTables) count(frag string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.scripts {
		if strings.Contains(s, frag) {
			n++
		}
	}
	return n
}

func (f *ksStateTables) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.scripts)
}

// since — скрипты после позиции mark.
func (f *ksStateTables) since(mark int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.scripts[mark:]...)
}

// wipeV4 — внешний снос ndm v4-фильтра: цепочка, джуп, INPUT-accept в ноль
// (v6 не трогается — полевая асимметрия).
func (f *ksStateTables) wipeV4() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chain4 = false
	f.rules4 = nil
	f.fwd4 = removeStr(f.fwd4, ksChain4)
	f.in4 = false
}

// ---- D-контур: downgrade-пути (легаси), разрушающие вербы ----

func downgradeGhostEngine(t *testing.T, f *ksStateTables) (*routeEngine, *logcap) {
	t.Helper()
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block) // segments пуст = легаси
	e := &routeEngine{cfg: cfg, transport: newFakeTransport(), run: f.run, warned: map[string]bool{}}
	return e, &logcap{}
}

// D1 (red до фикса): снос только после N подряд подтверждённых тиков;
// каждый снос — своя строка лога (no silent teardown); транзистивная
// нечитаемость сбрасывает подтверждение.
func TestDowngradeGhost_TeardownNeedsNConfirmedTicks(t *testing.T) {
	f := &ksStateTables{chain4: true, rules4: []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}, in4: true, chain6: true,
		rules6: []string{"-A KILLSWITCH6 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}, in6: true, fwd4: []string{ksChain4}, fwd6: []string{ksChain6}}
	e, logs := downgradeGhostEngine(t, f)

	for i := 1; i < ksGhostN; i++ {
		e.rebuild(logs.add)
		if n := f.count("-X KILLSWITCH4"); n != 0 {
			t.Fatalf("тик %d: разрушающий снос БЕЗ подтверждения (прогонов remove %d) — разрушающие вербы требуют %d подряд подтверждённых тиков", i, n, ksGhostN)
		}
	}
	e.rebuild(logs.add) // тик N — подтверждено
	if n := f.count("-X KILLSWITCH4"); n != 1 {
		t.Fatalf("прогонов removal %d, хочу 1 на тике %d: %v", n, ksGhostN, logs.lines)
	}
	if !logs.has("сняты") {
		t.Fatalf("нет строки лога каждого сноса (no silent teardown): %v", logs.lines)
	}
	// чистые следующие тики — zero-op, тишина
	mark := f.mark()
	logs.lines = nil
	e.rebuild(logs.add)
	if n := f.count("-X KILLSWITCH4"); n != 1 {
		t.Errorf("чистый легаси дал повторный removal")
	}
	for _, s := range f.since(mark) {
		if strings.Contains(s, "-A KILLSWITCH") || strings.Contains(s, "-X KILLSWITCH") {
			t.Errorf("чистый тик мутировал: %s", s)
		}
	}
	_ = logs
}

// D2 (red): живой apply тиком вернул призраки (field контур apply↔снос) —
// ВТОРОЙ подтверждённый снос обязан быть в логе; warnOnce-залипание
// («ksghost-done» никогда не снимается) — корень «тихо сносится».
func TestDowngradeGhost_RepeatedTeardownsAlwaysLogged(t *testing.T) {
	f := &ksStateTables{chain4: true, rules4: []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}, in4: true}
	e, logs := downgradeGhostEngine(t, f)
	for i := 0; i < ksGhostN; i++ {
		e.rebuild(logs.add)
	}
	if n := f.count("-X KILLSWITCH4"); n != 1 {
		t.Fatalf("первый снос: прогонов %d, хочу 1", n)
	}
	// «внешний apply» вернул призраки (field: демон тиком перезакладывает)
	f.mu.Lock()
	f.chain4, f.in4 = true, true
	f.rules4 = []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}
	f.mu.Unlock()
	for i := 0; i < ksGhostN; i++ {
		e.rebuild(logs.add)
	}
	if n := f.count("-X KILLSWITCH4"); n != 2 {
		t.Fatalf("второй снос: прогонов %d, хочу 2", n)
	}
	if c := logs.count("сняты"); c != 2 {
		t.Errorf("строк сноса %d, хочу 2 (каждый снос loud — no silent teardown): %v", c, logs.lines)
	}
}

// D3 (red): отказ сноса (-X «Directory not empty», поле 46) не глотается:
// вердикт «подтверждено» только по пост-проверке; повтор следующим тиком.
func TestDowngradeGhost_TeardownFailureLoudRetry(t *testing.T) {
	f := &ksStateTables{chain4: true, rules4: []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}, failX: true}
	e, logs := downgradeGhostEngine(t, f)
	for i := 0; i < ksGhostN; i++ {
		e.rebuild(logs.add)
	}
	if !logs.has("НЕ снят") {
		t.Errorf("отказ сноса не озвучен (пост-проверка): %v", logs.lines)
	}
	// повтор на следующем тике (no ladder: один цикл на тик)
	e.rebuild(logs.add)
	if n := f.count("-X KILLSWITCH4"); n != 2 {
		t.Errorf("прогонов removal %d, хочу 2 (повтор следующим тиком): %v", n, logs.lines)
	}
	if c := logs.count("НЕ снят"); c != 2 {
		t.Errorf("повторный отказ молчит (%d строк) — отказ не должен съедаться: %v", c, logs.lines)
	}
}

// ---- T-контур: tun-тик (живой intent=up) ----

func tunTickKS4Daemon(t *testing.T, f *ksStateTables, hotspotOK *bool, wanOK *bool) (*Daemon, *logcap) {
	t.Helper()
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	cfg.Tun.KillSwitch = model.KillSwitchStrict
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: policy.PolicyVPN}}
	cfg.Daemon.SingBoxConfig = cfgFile
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	d.ndmcFn = func(cmd string) string {
		if *hotspotOK {
			if cmd == policy.ShowHotspotCmd {
				return hotspotRender
			}
			return "" // running-config: пустой рендер (паттерн tunTickDriver)
		}
		return "ERR(pty): ndmc storm — show ip hotspot не читается"
	}
	d.subnetRunFn = func(script string) string {
		if strings.HasPrefix(script, ipBinFor()+" addr show dev Bridge0") {
			return subnetRender
		}
		return "ERR(mock-ip): " + script
	}
	d.discFn = func() routeDiscovery {
		if !*wanOK {
			return (&fakeDisc{}).discovery() // main default route пуст — WAN не опознан
		}
		return (&fakeDisc{
			r4:    []netlink.Rule{{Priority: 100, Mark: 0x7000000, Table: 1004}},
			main:  []netlink.Route{{LinkIndex: 5, Dst: nil}},
			names: map[int]string{5: "eth3"},
		}).discovery()
	}
	d.shRunFn = f.run
	return d, &logcap{}
}

// T5 (regression-lock, зелёный всегда): при живом intent=up (segments>0)
// разрушающий remove-скрипт НЕ исполняется ни при каких комбинациях
// WAN-транзиента и flaky discovery — опровергнутая гипотеза полевого контура
// закреплена как инвариант.
func TestTunTick_NeverTearsDownWhileTunMode(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // чистый apply
	hok, wok = false, false
	f.wipeV4()
	d.tunTick(logs.add) // hotspot down + WAN flake + снесённый v4-гард
	hok, wok = true, true
	d.tunTick(logs.add)
	if n := f.count("killswitch-removed"); n != 0 {
		t.Errorf("remove-скрипт исполнялся в tun-режиме (%d) — при живом intent teardown недостижим", n)
	}
	for _, s := range f.since(0) {
		if strings.Contains(s, "-X KILLSWITCH") {
			t.Errorf("разрушающий -X в tun-режиме: %s", s)
		}
	}
}

// T1 (red): внешний снос v4-цепочки детектируется и ОЗВУЧИВАЕТСЯ, цепочка
// чинится тем же тиком; v6-нога не трогается без необходимости… (v6 тоже
// сверяется — цела → без её apply? apply-пара идём полным скриптом — допуск:
// детерминированная свёрка, main-ассерт — loud-строка + ремонт v4).
func TestTunTick_ExternalWipeLoggedAndRepaired(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // apply
	f.wipeV4()
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	if !logs.has("KILLSWITCH4") || !logs.has("снос") {
		t.Errorf("внешний снос KILLSWITCH4 не озвучен (поле: «без единой строки»): %v", logs.lines)
	}
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n == 0 {
		t.Errorf("снос не починен apply-скриптом: scripts=%d", len(f.since(mark)))
	}
	f.mu.Lock()
	chain4, fwd4, in4 := f.chain4, append([]string(nil), f.fwd4...), f.in4
	f.mu.Unlock()
	if !chain4 || len(fwd4) == 0 || fwd4[0] != ksChain4 || !in4 {
		t.Errorf("v4-гард не восстановлен: chain=%v fwd=%v input=%v", chain4, fwd4, in4)
	}
	// следующий чистый тик — эпизод закрыт, тишина
	mark = f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	if len(logs.lines) != 0 {
		t.Errorf("восстановление штормит повторными строками: %v", logs.lines)
	}
}

// T2a (red): снесён ТОЛЬКО FORWARD-джуп (цепочка жива) — прежняя сигнатура
// («листинг цепочки содержит -o utkg») это не видит; позиция 1 (гейт G2)
// обязана сверяться фактом.
func TestTunTick_JumpOnlyWipeDetected(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add)
	f.mu.Lock()
	f.fwd4 = removeStr(f.fwd4, ksChain4) // ndm rebuild FORWARD: наш джуп выпал
	f.mu.Unlock()
	logs.lines = nil
	d.tunTick(logs.add)
	if !logs.has("снос") {
		t.Errorf("джуп-снос невидим: %v", logs.lines)
	}
	f.mu.Lock()
	pos1 := len(f.fwd4) > 0 && f.fwd4[0] == ksChain4
	f.mu.Unlock()
	if !pos1 {
		t.Errorf("позиция 1 FORWARD не восстановлена: %v", f.fwd4)
	}
}

// T2b (red): снесён INPUT-accept utkg — TCP data-path (поле 16.12: SYN
// mourёт); свёрка обязана покрывать INPUT.
func TestTunTick_InputAcceptWipeDetected(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add)
	f.mu.Lock()
	f.in4 = false
	f.mu.Unlock()
	logs.lines = nil
	d.tunTick(logs.add)
	if !logs.has("снос") {
		t.Errorf("INPUT-accept снос невидим (data-path TCP под ударом): %v", logs.lines)
	}
	f.mu.Lock()
	in4 := f.in4
	f.mu.Unlock()
	if !in4 {
		t.Error("INPUT-accept не восстановлен")
	}
}

// T3 (red): steady-тик = read-only свёрка (идемпотентность apply к
// steady-state); мутаций нет, скриптов apply нет.
func TestTunTick_SteadyTickReadOnly(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add)
	mark := f.mark()
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	for _, s := range f.since(mark) {
		if strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-A KILLSWITCH") {
			t.Errorf("steady-тик штормит мутациями (apply каждый тик вместо свёрки): %s", firstLine(s))
			break
		}
	}
}

// T4 (red): flaky show ip hotspot (ndm storm) НЕ выносит обслуживание
// kill-цепочек за тик — ремонт из кэшированного снимка сегментов (latch-канон:
// транзиент не выключает само-восстановление). Полевое окно 40–90с живёт
// именно здесь.
func TestTunTick_HotspotDownStillRepairsFromCache(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // первый успешный тик — снимок сегментов закеширован
	hok = false         // ndm storm: host-таблица не читается
	f.wipeV4()
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n == 0 {
		t.Errorf("при недоступной host-таблице цепочки НЕ обслужены (окно незащищённости до выздоровления ndm): %v", logs.lines)
	}
	if !logs.has("снос") {
		t.Errorf("снос при hotspot-down не озвучен: %v", logs.lines)
	}
	if !logs.has("по снимку") && !logs.has("snapshot") {
		t.Errorf("нет честной строки «обслуживаю по кэшированному снимку»: %v", logs.lines)
	}
	f.mu.Lock()
	chain4 := f.chain4
	f.mu.Unlock()
	if !chain4 {
		t.Error("v4-гард не восстановлен при hotspot-down")
	}
	// no hotness: повторный hotspot-down тик без дрейфа — не штормит
	logs.lines = nil
	d.tunTick(logs.add)
	if c := logs.count("снос"); c != 0 {
		t.Errorf("чистый hotspot-down тик повторил drama-строку: %v", logs.lines)
	}
}

// T4b (red-adjacent): до первого успешного резолва (нет снимка) при
// hotspot-down — НОЛЬ мутационных вербов (флор-скрипт не должен затереть
// живые сегментные правила «пустым» резолвом) и loud-строка честно
// называет бессилие.
func TestTunTick_HotspotDownNoCacheNoMutation(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	hok = false
	d.tunTick(logs.add)
	for _, s := range f.since(0) {
		if strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-A KILLSWITCH") {
			t.Errorf("без снимка сегментов пошли мутирующие вербы (риск затереть живые правила пустым резолвом): %s", firstLine(s))
			break
		}
	}
	if !logs.has("host-таблица недоступна") {
		t.Errorf("hotspot-down не озвучен: %v", logs.lines)
	}
}

// T6 (red): отказ apply (KGATE_FAIL) — ровно один мутационный цикл на тик
// (no ladder), повтор следующим тиком до зелёной сигнатуры; после
// выздоровления модуля — чистый apply и тишина.
func TestTunTick_FailCycleOneApplyPerTick(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{failMark: true} // xt_mark нет: kill-REJECT вербы отказывают
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add)
	if n := scriptedSince(f.since(0), "-N KILLSWITCH4"); n != 1 {
		t.Errorf("тик1: прогонов apply %d, хочу 1 (один цикл на тик, без лестницы внутри тика)", n)
	}
	if !logs.has("С ОТКАЗАМИ") {
		t.Errorf("отказapply не озвучен: %v", logs.lines)
	}
	mark := f.mark()
	d.tunTick(logs.add)
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n != 1 {
		t.Errorf("тик2: прогонов apply %d, хочу 1 (повтор тиком, не лестницей): %v", n, logs.lines)
	}
	if c := logs.count("С ОТКАЗАМИ"); c != 1 {
		t.Errorf("«С ОТКАЗАМИ» штормит (%d) — log-once per состояние: %v", c, logs.lines)
	}
	f.mu.Lock()
	f.failMark = false
	f.mu.Unlock()
	d.tunTick(logs.add) // восстановление чинит apply; свёрка сходится
	mark = f.mark()
	d.tunTick(logs.add)
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n != 0 {
		t.Errorf("после зелёной свёрки снова полные apply (%d) — steady обязан быть read-only", n)
	}
	f.mu.Lock()
	chain4 := f.chain4
	f.mu.Unlock()
	if !chain4 {
		t.Error("цепочка не сошлась после выздоровления")
	}
}

// scriptedSince — count scripts containing frag.
func scriptedSince(scripts []string, frag string) int {
	n := 0
	for _, s := range scripts {
		if strings.Contains(s, frag) {
			n++
		}
	}
	return n
}

// ---- helpers to avoid lint "declared but not used" on imports ----

// ---- наблюдаемый факт в статусе (E1 п.4) + SIGTERM-пост-проверка ----

// Status.kill_switch_observed: намерение (kill_switch=strict) и ФАКТ
// (цепочки в фильтре) — разные поля; словарь: unknown → present →
// per-family absent/drift с возрастом; легаси — ключ omission'ом.
func TestKillSwitchObservedField(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	if got := d.killSwitchObservedField(d.entryNow()); got != "unknown (первый tun-тик не был)" {
		t.Errorf("до первого тика: %q", got)
	}
	d.tunTick(logs.add)
	if got := d.killSwitchObservedField(d.entryNow()); !strings.HasPrefix(got, "present") {
		t.Errorf("после чистого тика: %q, хочу present", got)
	}
	f.wipeV4()
	d.tunTick(logs.add) // детект + ремонт: fact на момент ДЕТЕКТА — absent
	// после ремонта того же тика пост-свёрка зелёная — present (честно:
	// чинились, но финальный факт тика — живой гард)
	if got := d.killSwitchObservedField(d.entryNow()); !strings.HasPrefix(got, "present") {
		t.Errorf("после ремонта: %q, хочу present", got)
	}
	// постоянный снос (цепочку чинить нечем: apply отказывает mark'ом и
	// свёрка не сходится) — absent/drift с возрастом в поле
	f.mu.Lock()
	f.failMark = true
	f.mu.Unlock()
	f.wipeV4()
	d.tunTick(logs.add)
	got := d.killSwitchObservedField(d.entryNow().Add(30 * time.Second))
	if !strings.Contains(got, "снос/дрейф") {
		t.Errorf("в незакрытом эпизоде поле обязано нести возраст: %q", got)
	}
	// легаси — omission
	d.cfg.Tun.Segments = nil
	if got := d.killSwitchObservedField(d.entryNow()); got != "" {
		t.Errorf("легаси: %q, хочу \"\" (ключ omit)", got)
	}
}

// Status JSON: новый ключ только в конце структуры, omitempty в легаси —
// байт-пин прежних статус-тестов не трогается.
func TestKillSwitchObservedInStatusJSON(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, _ := tunTickKS4Daemon(t, f, &hok, &wok)
	// статус-карта требует живой инфраструктуры — проверяем сам builder
	// (status() собирает поле из кэша). Пер-поверхностный JSON-пин (ключ в
	// хвосте структуры, значение словаря, легаси-omission) — C1 QA-Q1:
	// TestC1_KillSwitchObserved_JSONPin в c1_obs_test.go (прежняя ссылка на
	// несуществующий TestStatusGoldenFamily указывала на пин, которого нет).
	if d.killSwitchObservedField(d.entryNow()) != "unknown (первый tun-тик не был)" {
		t.Error("до тика — unknown, не выдуманное present")
	}
}

// SIGTERM-контур (E1 п.3): верб снятия при gracefulRestore обязан давать
// ОЗВУЧЕННУЮ пост-проверку — rc0 remove-скрипта не доказательство
// («Directory not empty» при чужом джупе: поле 46).
func TestGracefulRestore_TeardownPostVerifyLoud(t *testing.T) {
	f := &ksStateTables{chain4: true, in4: true, failX: true,
		rules4: []string{"-A KILLSWITCH4 -o utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"}}
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg), shRunFn: f.run}
	logs := &logcap{}
	d.gracefulRestore(logs.add)
	if !logs.has("снятие KILLSWITCH НЕ подтверждено") {
		t.Errorf("неподтверждённое снятие при SIGTERM промолчало: %v", logs.lines)
	}
}
