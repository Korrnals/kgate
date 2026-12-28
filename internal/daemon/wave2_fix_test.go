package daemon

// wave2_fix_test — микрофикс-волна 2 каскада (кластер «уборка tun-хозяйства»
// + rollback-хвост + TID-гонка + SIGTERM × rebuild + crash-loop log-once):
//
//	P2-1 downgrade × KILLSWITCH-призраки: kill -9 в tun-режиме → легаси конфиг
//	     → S99 start → цепочки обязаны уйти (фейк-iptables stateful);
//	P2-2 rollback --print: нечитаемый роутерный путь на генерации — громкий
//	     отказ, не молчаливый пропуск шага;
//	P2-3 rollback-хвост: DNS-форма по живости демона (pgrep/pidof →
//	     REDIRECT, иначе direct-DNAT с yaml-парсингом В СКРИПТЕ); killall -9
//	     только после успешных check+mv; честные step-статусы;
//	P3-4 TID-гонка: draw+check+insert под один pendMu — 200 параллельных
//	     exchange, ни один не потерян;
//	P3-5 SIGTERM × rebuild: stopping-гейт — замедленный rebuild + Stop →
//	     финал без 7850/7900/8000;
//	P3-7 спавн-отложено «до HH:MM:SS» — log-once per процесс/окно.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- P2-1: downgrade × KILLSWITCH-призраки ----

// ksGhostTables — stateful фейк iptables/ip6tables для downgrade-пути: хранит
// листинги -S KILLSWITCH4/6, -S KGEXITNAT (nat, exit_nat.go) и INPUT-accept
// призраки (поле 16.12), снимает цепочки/правило реальными вербами
// removal-скрипта (-D/-F/-X), считает прогоны removal.
type ksGhostTables struct {
	mu         sync.Mutex
	chains4    []string // листинг `-S KILLSWITCH4` (правила цепочки)
	chains6    []string
	natChain   []string // листинг `-t nat -S KGEXITNAT` (no-masquerade исключение)
	input4     bool     // INPUT-accept призрак v4 (-i utkg -j ACCEPT в INPUT)
	input6     bool     // INPUT-accept призрак v6
	removeRuns int
}

func (g *ksGhostTables) run(script string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "-t filter -S 2>/dev/null"):
			// волна-Е E1 combined-проба downgrade: синтетический листинг
			// таблицы из состояния (цепочка/INPUT-призрак), по семьям
			if strings.Contains(line, "ip6tables") {
				if len(g.chains6) > 0 {
					out = append(out, g.chains6...)
				}
				if g.input6 {
					out = append(out, "-A INPUT -i utkg -j ACCEPT")
				}
			} else {
				if len(g.chains4) > 0 {
					out = append(out, g.chains4...)
				}
				if g.input4 {
					out = append(out, "-A INPUT -i utkg -j ACCEPT")
				}
			}
			// C1 F-1: строка пробы может нести per-family rc-маркер —
			// фейк рапортует им rc=0 (листинг читается штатно)
			if strings.Contains(line, "KGFAM4-RC") {
				out = append(out, "KGFAM4-RC:0")
			} else if strings.Contains(line, "KGFAM6-RC") {
				out = append(out, "KGFAM6-RC:0")
			}
		case strings.HasPrefix(line, "echo "):
			out = append(out, strings.Trim(strings.TrimPrefix(line, "echo "), `"`))
		case strings.Contains(line, " -S KILLSWITCH4"):
			out = append(out, g.chains4...)
		case strings.Contains(line, " -S KILLSWITCH6"):
			out = append(out, g.chains6...)
		case strings.Contains(line, " -S "+exitNatChain):
			out = append(out, g.natChain...)
		case strings.Contains(line, " -S INPUT") && strings.Contains(line, "ip6tables"):
			if g.input6 {
				out = append(out, "-A INPUT -i utkg -j ACCEPT")
			}
		case strings.Contains(line, " -S INPUT"):
			if g.input4 {
				out = append(out, "-A INPUT -i utkg -j ACCEPT")
			}
		case strings.Contains(line, " -F KILLSWITCH4"), strings.Contains(line, " -X KILLSWITCH4"):
			g.chains4 = nil
		case strings.Contains(line, " -F KILLSWITCH6"), strings.Contains(line, " -X KILLSWITCH6"):
			g.chains6 = nil
		case strings.Contains(line, "-t nat -F "+exitNatChain), strings.Contains(line, "-t nat -X "+exitNatChain):
			g.natChain = nil
		case strings.Contains(line, "-D INPUT -i utkg -j ACCEPT") && strings.Contains(line, "ip6tables"):
			g.input6 = false
		case strings.Contains(line, "-D INPUT -i utkg -j ACCEPT"):
			g.input4 = false
		case strings.Contains(line, "-D FORWARD -j KILLSWITCH4"),
			strings.Contains(line, "-D FORWARD -j KILLSWITCH6"),
			strings.Contains(line, "-t nat -D POSTROUTING -j "+exitNatChain):
			// идемпотентная проба снятия позиции — ок
		case line == "echo killswitch-removed":
			out = append(out, "killswitch-removed")
		}
	}
	if strings.Contains(script, "-X KILLSWITCH4") {
		g.removeRuns++
	}
	return strings.Join(out, "\n")
}

// Контракт P2-1 (+ поле 16.12 + волна-Е E1): kill -9 в tun-режиме оставил
// цепочки И INPUT-accept; владелец перевёл конфиг в легаси; S99 start —
// разрушающий removal только после ksGhostConfirmTicks подряд
// подтверждённых тиков («видны… подтверждаю» — громко), затем цепочки и
// INPUT пусты, removal ОДИН прогон, лог «сняты подтверждённые» (каждый
// снос озвучен; log-once-залипание wave-2 убрано как корень
// «тихо сносится»).
func TestRouteEngineDowngrade_KillswitchGhosts(t *testing.T) {
	g := &ksGhostTables{
		chains4: []string{"-N KILLSWITCH4", "-A KILLSWITCH4 -o utkg -j ACCEPT", "-A KILLSWITCH4 -o eth3 -j REJECT"},
		chains6: []string{"-N KILLSWITCH6", "-A KILLSWITCH6 -o utkg -p tcp -j TCPMSS --clamp-mss-to-pmtu"},
		input4:  true,
		input6:  true,
	}
	logs := &logcap{}
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block) // легаси: segments пуст
	e := &routeEngine{cfg: cfg, transport: newFakeTransport(), run: g.run, warned: map[string]bool{}}

	for i := 1; i < ksGhostConfirmTicks; i++ {
		e.rebuild(logs.add) // подтверждение копится, разрушающих вербов нет
		g.mu.Lock()
		runs := g.removeRuns
		g.mu.Unlock()
		if runs != 0 {
			t.Fatalf("тик %d: removal БЕЗ подтверждения (%d прогонов)", i, runs)
		}
	}
	if !logs.has("подтверждаю") {
		t.Errorf("нет loud-строки подтверждения перед сносом: %v", logs.lines)
	}
	e.rebuild(logs.add) // тик N — снос

	g.mu.Lock()
	c4, c6, i4, i6, runs := append([]string(nil), g.chains4...), append([]string(nil), g.chains6...), g.input4, g.input6, g.removeRuns
	g.mu.Unlock()
	if len(c4) != 0 || len(c6) != 0 {
		t.Errorf("призраки не сняты: KILLSWITCH4=%v KILLSWITCH6=%v", c4, c6)
	}
	if i4 || i6 {
		t.Errorf("INPUT-accept призрак не снят (поле 16.12): v4=%v v6=%v", i4, i6)
	}
	if runs != 1 {
		t.Errorf("прогонов killswitchRemoveScript %d, хочу ровно 1", runs)
	}
	if !logs.has("сняты подтверждённые kill-призраки") {
		t.Errorf("нет честного лога снятия: %v", logs.lines)
	}

	// повторный тик: цепочек больше нет — zero-op, без повторного removal и
	// без повторного лога (log-once)
	logs.lines = nil
	e.rebuild(logs.add)
	g.mu.Lock()
	runs = g.removeRuns
	g.mu.Unlock()
	if runs != 1 {
		t.Errorf("повторный тик дал +%d прогонов removal (log-once/zero-op нарушен)", runs-1)
	}
	if len(logs.lines) != 0 {
		t.Errorf("повторный тик зашумел: %v", logs.lines)
	}

	// чистый легаси-хост (призраков нет) — removal не запускается вовсе
	g2 := &ksGhostTables{}
	logs2 := &logcap{}
	e2 := &routeEngine{cfg: cfg, transport: newFakeTransport(), run: g2.run, warned: map[string]bool{}}
	e2.rebuild(logs2.add)
	g2.mu.Lock()
	if g2.removeRuns != 0 {
		t.Errorf("без призраков removal запускался (%d)", g2.removeRuns)
	}
	g2.mu.Unlock()
	if logs2.has("kill-цепочки") {
		t.Errorf("чистый легаси зашумел: %v", logs2.lines)
	}
}

// Контракт P2-1-ext (поле 16.12): цепочки уже сняты (например вручную или
// чужим скриптом), а INPUT-accept пережил — downgrade обязан детектить и
// снимать призрак НЕЗАВИСИМО от цепочек (листинг INPUT по телу правила).
func TestRouteEngineDowngrade_InputAcceptGhostOnly(t *testing.T) {
	g := &ksGhostTables{input4: true, input6: true}
	logs := &logcap{}
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block) // легаси: segments пуст
	e := &routeEngine{cfg: cfg, transport: newFakeTransport(), run: g.run, warned: map[string]bool{}}

	for i := 0; i < ksGhostConfirmTicks; i++ {
		e.rebuild(logs.add) // E1: снос только после подтверждения N тиками
	}

	g.mu.Lock()
	i4, i6, runs := g.input4, g.input6, g.removeRuns
	g.mu.Unlock()
	if i4 || i6 {
		t.Errorf("INPUT-accept призрак не снят при пустых цепочках: v4=%v v6=%v", i4, i6)
	}
	if runs != 1 {
		t.Errorf("прогонов removal %d, хочу ровно 1", runs)
	}
	if !logs.has("сняты подтверждённые kill-призраки") {
		t.Errorf("нет честного лога снятия: %v", logs.lines)
	}

	// повторный тик — zero-op без повторного removal и лога (log-once)
	logs.lines = nil
	e.rebuild(logs.add)
	g.mu.Lock()
	runs = g.removeRuns
	g.mu.Unlock()
	if runs != 1 {
		t.Errorf("повторный тик дал +%d прогонов removal (log-once/zero-op нарушен)", runs-1)
	}
	if len(logs.lines) != 0 {
		t.Errorf("повторный тик зашумел: %v", logs.lines)
	}
}

// ---- P2-2 + P2-3: rollback-хвост ----

// rollbackTestScript — общий вход тестов хвоста: tun-конфиг в temp, скрипт.
func rollbackTestScript(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := dir + "/config.json"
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
	s, err := testEngine(cfg, newFakeTransport()).rollbackScript()
	if err != nil {
		t.Fatalf("rollbackScript: %v", err)
	}
	return s
}

// DNS-форма rollback по живости демона (P2-3a): скрипт несёт ОБЕ ветки —
// REDIRECT при живом kgate, direct-DNAT с yaml-парсингом ПРЯМО В СКРИПТЕ при
// мёртвом; killall -9 только после успешных check+mv (P2-3b).
func TestRollbackScript_TailByDaemonLiveness(t *testing.T) {
	s := rollbackTestScript(t)

	// (a) развилка по живости демона: обе формы в скрипте, выбор на роутере.
	// Волна 3 P2: проба — pgrep -f; голое pgrep -x kgate / pidof kgate
	// матчило САМ CLI-процесс, исполняющий rollback (cmdline «kgate routes
	// rollback») → мёртвый демон классифицировался живым. Волна 4 P3: якорь
	// ^ + канонический путь — незаякоренный substring «kgate serve» матчит
	// чужие cmdline (ложная «живость»); путь каноничен (S99kgate:3 DAEMON).
	if !strings.Contains(s, `pgrep -f "^/opt/sbin/kgate serve" >/dev/null 2>&1`) {
		t.Error(`rollback: нет якорной пробы pgrep -f "^/opt/sbin/kgate serve" — substring-матч чужих cmdline даёт ложную живость`)
	}
	if strings.Contains(s, "pgrep -x kgate") || strings.Contains(s, "pidof kgate") {
		t.Error("rollback: осталась голая проба pgrep -x/pidof kgate — матчит сам CLI-процесс rollback")
	}
	for _, want := range []string{
		"-j REDIRECT --to-ports",        // deny-ветка: живой демон держит фильтр
		"ROUTER_IP=$(sed -n",            // direct-ветка: yaml-парсинг В СКРИПТЕ
		"host:",                         //     парсится host из kgate.yaml
		"dns_filter_listen:",            //     и dns_filter_listen
		"--to-destination ${ROUTER_IP}", // DNAT на живой IP роутера
		"--to-ports ${LISTEN_PORT}",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rollback DNS-хвост без %q (direct-форма для мёртвого демона)", want)
		}
	}
	if !strings.Contains(s, "/opt/etc/kgate/kgate.yaml") {
		t.Error("direct-форма парсит не роутерный yaml /opt/etc/kgate/kgate.yaml")
	}
	// (c) INPUT-accept tun data-path снят rollback-хвостом (поле 16.12,
	// переживает kill -9 так же, как цепочки)
	if !strings.Contains(s, "/opt/sbin/iptables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null") ||
		!strings.Contains(s, "/opt/sbin/ip6tables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null") {
		t.Error("rollback-хвост не снимает INPUT-accept (призрак data-path останется)")
	}
	// sh-структура развилки: else/fi обязаны начинать СТРОКУ (билдеры форм не
	// оставляют хвостового \n — склейка глушила else: «…dns-rules-appliedelse»)
	if !strings.Contains(s, "\nelse\n") || !strings.Contains(s, "\nfi\n") {
		t.Error("else/fi развилки DNS-форм не с начала строки — sh-блок сломан")
	}

	// (b) killall -9 sing-box только ПОСЛЕ успешных check+mv: killall стоит
	// внутри if mv; ветки отказа swap объявляют «движок НЕ убит»
	iCheck := strings.Index(s, "check -c")
	iMv := strings.Index(s, "if mv ")
	iKillall := strings.Index(s, "killall -9 sing-box")
	if iCheck < 0 || iMv < 0 || iKillall < 0 {
		t.Fatalf("структура swap нарушена: check=%d mv=%d killall=%d", iCheck, iMv, iKillall)
	}
	if !(iCheck < iMv && iMv < iKillall) {
		t.Errorf("killall не после check+mv: check=%d mv=%d killall=%d", iCheck, iMv, iKillall)
	}
	for _, want := range []string{
		"движок НЕ убит", // ветки отказа swap НЕ убивают движок
		"mv не удался",
		"sing-box check отверг легаси-конфиг",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rollback-хвост без честного статуса %q", want)
		}
	}
	// killall ровно один (только в success-ветке)
	if n := strings.Count(s, "killall -9 sing-box"); n != 1 {
		t.Errorf("killall -9 sing-box встречается %d раз, хочу 1 (только после mv)", n)
	}
}

// P2-2: генерация rollback при нечитаемом роутерном пути — громкий отказ с
// подсказкой, не скрипт с молчаливо пропущенным шагом.
func TestRollbackScript_GenerationFailsOnUnreadableConfig(t *testing.T) {
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	cfg.Daemon.SingBoxConfig = "/opt/etc/sing-box/config.json" // на хосте генерации отсутствует
	_, err := RollbackScript(cfg)
	if err == nil {
		t.Fatal("генерация при отсутствии роутерного конфига обязана отказывать (волна 2 P2)")
	}
	for _, want := range []string{
		"не читается",
		"запускать на роутере либо использовать --print с живым роутерным путём",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ошибка генерации без подсказки %q: %v", want, err)
		}
	}
	// пустой singbox_config — того же класса ошибка генерации
	cfg2 := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	cfg2.Daemon.SingBoxConfig = ""
	if _, err := RollbackScript(cfg2); err == nil {
		t.Error("генерация без singbox_config обязана отказывать")
	}
}

// ---- P3-4: TID-гонка ----

// 200 параллельных регистраций — все tid различны и все в pending (атомарность
// draw+check+insert под одним pendMu hold; прежняя пара nextTID+insert могла
// выдать один tid дважды с потерей канала).
func TestRegisterTID_ConcurrentDistinct(t *testing.T) {
	f := startDNSFilterRetry(t, "127.0.0.1:0", "127.0.0.1:1")
	defer f.stop()
	const n = 200
	var mu sync.Mutex
	seen := map[uint16]bool{}
	chans := map[chan []byte]bool{}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tid, ch := f.registerTID()
			mu.Lock()
			defer mu.Unlock()
			if seen[tid] {
				t.Errorf("tid %d выдан дважды — обмен потерян (гонка вернулась)", tid)
			}
			seen[tid] = true
			chans[ch] = true
		}()
	}
	wg.Wait()
	f.pendMu.Lock()
	inPending := len(f.pending)
	f.pendMu.Unlock()
	if len(seen) != n {
		t.Errorf("уникальных tid %d из %d", len(seen), n)
	}
	if len(chans) != n {
		t.Errorf("каналов %d из %d (разделяемый канал = чужой ответ)", len(chans), n)
	}
	if inPending != n {
		t.Errorf("в pending %d из %d — регистрация не атомарна", inPending, n)
	}
}

// стресс через живой фильтр: 200 параллельных exchange — ни один не потерян
// (каждый клиент получил ответ СО СВОИМ id; потеря = таймаут чтения).
func TestFilterUDP_Stress200NoLostExchange(t *testing.T) {
	up := fakeUpstream(t)
	f := startDNSFilterRetry(t, "127.0.0.1:0", up)
	defer f.stop()
	const n = 200
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := uint16(0x3000 + i)
			query := dnsTestQuery(t, id, 1)
			resp := udpQuery(t, f.udp.LocalAddr().String(), query)
			if len(resp) < 2 || resp[0] != byte(id>>8) || resp[1] != byte(id) {
				errs <- fmt.Errorf("запрос id=%#x: ответ %v — обмен потерян", id, resp)
				return
			}
			errs <- nil
		}(i)
	}
	wg.Wait()
	close(errs)
	lost := 0
	for err := range errs {
		if err != nil {
			lost++
			if lost == 1 {
				t.Error(err) // первый потерянный обмен — с деталями
			}
		}
	}
	if lost > 0 {
		t.Errorf("потеряно обменов: %d из %d (TID-гонка/демукс)", lost, n)
	}
}

// ---- P3-5: SIGTERM × rebuild ----

// slowSubnetsTransport — замедляет ТОЛЬКО первое чтение подсетей (in-flight
// rebuild висит в discovery, держит e.mu) — kgate-017: seam переехал с run на
// transport.Subnets.
type slowSubnetsTransport struct {
	inner routeTransport
	mu    sync.Mutex
	armed bool
	in    chan struct{}
	rel   chan struct{}
}

func (t *slowSubnetsTransport) Subnets(iface string) ([]string, []string, error) {
	t.mu.Lock()
	a := t.armed
	t.armed = false
	t.mu.Unlock()
	if a && iface == "Bridge0" {
		close(t.in)
		<-t.rel // rebuild держит e.mu, пока не отпустят
	}
	return t.inner.Subnets(iface)
}

func (t *slowSubnetsTransport) ReadLive() (liveSnapshot, error) {
	return t.inner.ReadLive()
}
func (t *slowSubnetsTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	return t.inner.Apply(ops, logger)
}
func (t *slowSubnetsTransport) TunPresent() bool { return t.inner.TunPresent() }
func (t *slowSubnetsTransport) TableNonEmpty(fam routeFamily, table string) bool {
	return t.inner.TableNonEmpty(fam, table)
}

// Замедленный rebuild + сигнал: stopping-гейт отменяет apply — финал без
// правил 7850/7900/8000, мутирующий batch не исполнялся вовсе.
func TestRouteEngine_SIGTERM_AbortsInflightRebuild(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	slow := &slowSubnetsTransport{
		inner: f,
		armed: true, // блокируем ТОЛЬКО первое чтение подсетей (in-flight rebuild)
		in:    make(chan struct{}),
		rel:   make(chan struct{}),
	}
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	e := testEngine(cfg, f)
	e.transport = slow
	logs := &logcap{}
	e.Start(logs.add, time.Hour) // стартовый rebuild заходит в замедленное чтение
	<-slow.in

	// сигнал посреди rebuild (gracefulRestore: Stop ДО iptables-restore)
	go func() {
		time.Sleep(50 * time.Millisecond) // Stop успевает зайти в mu-ожидание
		close(slow.rel)
	}()
	e.Stop() // блокируется до выхода in-flight rebuild

	if got := f.opCount(); got != 0 {
		t.Errorf("мутирующих операций %d после Stop — apply не был отменён", got)
	}
	for _, pref := range []int{7850, 7900, 8000} {
		if f.rulePresent(famV4, pref, "") {
			t.Errorf("финал содержит правило pref %d — хочу чистый финал без 7850/7900/8000", pref)
		}
	}
	if !logs.has("сигнал завершения посреди rebuild") {
		t.Errorf("нет громкого лога отмены: %v", logs.lines)
	}
	// пост-Stop rebuildы невозможны (entry-gate)
	e.rebuild(logs.add)
	if got := f.opCount(); got != 0 {
		t.Errorf("rebuild после Stop уложил %d операций", got)
	}
}

// gracefulRestore зовёт routeEng.Stop ДО iptables-restore: после возврата
// restore движок в stopping (новые apply невозможны).
func TestGracefulRestore_StopsRouteEngine(t *testing.T) {
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	e := testEngine(cfg, newFakeTransport())
	e.Start(func(string) {}, time.Hour)
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	d.routeEng = e
	var iptablesCalls int
	d.shRunFn = func(string) string { iptablesCalls++; return "" }
	logs := &logcap{}
	d.gracefulRestore(logs.add)
	if iptablesCalls == 0 {
		t.Error("gracefulRestore не прогнал restore-скрипты")
	}
	e.mu.Lock()
	stopped := e.stopping.Load()
	e.mu.Unlock()
	if !stopped {
		t.Error("route-engine не остановлен до restore (волна 2 P3)")
	}
}

// ---- P3-7: спавн-отложено log-once per окно ----

func TestEnsure_DeferLogOncePerWindow(t *testing.T) {
	dir := t.TempDir()
	p := &proc{name: "sing-box", bin: "/nonexistent/sing-box",
		logfile: dir + "/l.log", pidfile: dir + "/l.pid",
		nextRetryAt: time.Now().Add(2 * time.Minute)} // мёртв, окно backoff живо
	m := &procManager{procs: []*proc{p}}

	rep := m.ensure()
	if n := countContains(rep, "отложен"); n != 1 {
		t.Errorf("первый тик: «отложен» %d раз, хочу 1: %v", n, rep)
	}
	rep = m.ensure()
	if countContains(rep, "отложен") != 0 {
		t.Errorf("тот же тик-окно зашумело: %v", rep)
	}
	// новое окно (новое nextRetryAt) — log-once заново
	p.nextRetryAt = time.Now().Add(3 * time.Minute)
	rep = m.ensure()
	if n := countContains(rep, "отложен"); n != 1 {
		t.Errorf("новое окно: «отложен» %d раз, хочу 1: %v", n, rep)
	}
}

func countContains(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// sh -n: сгенерённый rollback-скрипт парсится /bin/sh без синтакс-ошибок
// (ловит склейки строк вида «dns-rules-appliedelse»; только парсинг, без
// исполнения).
func TestRollbackScript_ShellSyntaxValid(t *testing.T) {
	s := rollbackTestScript(t)
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(s)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("rollback-скрипт не проходит sh -n: %v (%s)", err, errBuf.String())
	}
}
