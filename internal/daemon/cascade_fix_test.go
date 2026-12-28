package daemon

// cascade_fix_test — регрессион-носы фикса-волны каскада (CR-054, wave-1):
// downgrade-путь route-engine, маркеры отказа iptables + сигнатурная сверка,
// драйвер tunTick, bind-отказ DNS-фильтра, TID-forgery гейт, UDP-бинд релея,
// killInput-комбо, SIGTERM×тик, -race dnsF, crash-loop без Sleep, pidfile,
// shQuote/0600, geo-гейт rule_set, коллизия tun v4, дубли v4-подсети.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- R1: resolve fail-closed — сегмент вне SegmentBindings / hotspot без Id ----

func TestResolveTunSegments_MissingBindingAndEmptyId(t *testing.T) {
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Policies.SegmentBindings = nil // сегмент вне policies.segments
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender)); err == nil {
		t.Error("сегмент вне SegmentBindings обязан дать ошибку (fail-closed)")
	} else if !strings.Contains(err.Error(), "policies.segments") {
		t.Errorf("ошибка не называет источник привязок: %v", err)
	}

	// hotspot-рендер без id (legacy/association-рендер: id: пуст) — мост не
	// резолвится, fail-closed
	noID := `              hostname: "pc"
                   mac: aa:bb:cc:dd:ee:01
                    ip: 192.168.1.50

          interface:
               id:
             name: Home
        description: "Home"
`
	d = testTunDaemon(t, noID, subnetRender)
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(noID)); err == nil {
		t.Error("hotspot с пустым Id обязан дать ошибку (v6 fail-fast не строится)")
	} else if !strings.Contains(err.Error(), "моста") {
		t.Errorf("ошибка не называет причину (мост): %v", err)
	}
}

// ---- R2: драйвер-тест tunTick — 3 skip-ветки + перезакладка цепочек при check-отказе ----

// tunTickDriver — Daemon с полным набором сеамов: ndm/подсети/файл-конфиг/sh
// (запись скриптов без реального shell).
func tunTickDriver(t *testing.T, cfgFile string) (*Daemon, *logcap, *[]string) {
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: policy.PolicyVPN}}
	return tunTickDriverCfg(t, cfgFile, cfg)
}

// tunTickDriverCfg — вариант с внешним конфигом (деплой-лега v1.18.5:
// cfg из model.Load merged-конфига — ru_exit живёт как есть). Сегменты и
// SingBoxConfig доукомплектовываются, остальное не трогается.
func tunTickDriverCfg(t *testing.T, cfgFile string, cfg *model.Config) (*Daemon, *logcap, *[]string) {
	t.Helper()
	if len(cfg.Tun.Segments) == 0 {
		cfg.Tun.Segments = []string{"Home"}
	}
	if len(cfg.Policies.SegmentBindings) == 0 {
		cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: policy.PolicyVPN}}
	}
	cfg.Daemon.SingBoxConfig = cfgFile
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	d.ndmcFn = func(cmd string) string {
		if cmd == policy.ShowHotspotCmd {
			return hotspotRender
		}
		return ""
	}
	d.subnetRunFn = func(script string) string {
		if strings.HasPrefix(script, ipBinFor()+" addr show dev Bridge0") {
			return subnetRender
		}
		return "ERR(mock-ip): " + script
	}
	logs := &logcap{}
	scripts := []string{}
	// exitNatRules — stateful-фейк nat-цепочки KGEXITNAT (v1.18.10,
	// exit_nat.go): apply-скрипт запоминает свои -A-вербы, -S-проба отдаёт
	// их же (сигнатура сходится), remove-скрипт очищает состояние. Без
	// состояния дефолтная строка «killswitch4-applied» на пробу KGEXITNAT
	// дала бы ложную сигнатуру и шторм sig2/призрачного снятия в каждом
	// RU-тесте.
	var exitNatRules []string
	d.shRunFn = func(script string) string {
		scripts = append(scripts, script)
		if strings.Contains(script, ksProbeMark) {
			// волна-Е E1 combined-свёрка filter-таблиц: canned «всё на месте»
			// (steady-тики после первого apply — read-only)
			return "-N KILLSWITCH4\n-A KILLSWITCH4 -o utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n-A FORWARD -j KILLSWITCH4\n-A INPUT -i utkg -j ACCEPT\n" +
				ksProbeMark + "\n" +
				"-N KILLSWITCH6\n-A KILLSWITCH6 -o utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n-A FORWARD -j KILLSWITCH6\n-A INPUT -i utkg -j ACCEPT"
		}
		if strings.Contains(script, "check -c") {
			return "" // sing-box check: ok
		}
		if strings.Contains(script, "-S KILLSWITCH4") {
			return "-A KILLSWITCH4 -o utkg -j ACCEPT" // живая сигнатура (фейк)
		}
		if strings.Contains(script, "-S KILLSWITCH6") {
			return "-A KILLSWITCH6 -o utkg -j TCPMSS --clamp-mss-to-pmtu"
		}
		// ---- KGEXITNAT (no-masquerade исключение, exit_nat.go) ----
		if strings.Contains(script, "-S "+exitNatChain) {
			if len(exitNatRules) == 0 {
				return "ERR(iptables: No chain/target/match by that name)"
			}
			return strings.Join(exitNatRules, "\n")
		}
		if strings.Contains(script, "-t nat -A "+exitNatChain) {
			// apply-скрипт: -F сбрасывает, -A-вербы набирают состояние
			exitNatRules = nil
			for _, line := range strings.Split(script, "\n") {
				if i := strings.Index(line, "-A "+exitNatChain+" -s "); i >= 0 {
					spec := line[i:]
					if j := strings.Index(spec, " ||"); j >= 0 {
						spec = spec[:j]
					}
					exitNatRules = append(exitNatRules, spec)
				}
			}
			return "exitnat-applied"
		}
		if strings.Contains(script, "exitnat-removed") || strings.Contains(script, "-t nat -X "+exitNatChain) {
			exitNatRules = nil
			return "exitnat-removed"
		}
		return "killswitch4-applied\nkillswitch6-applied"
	}
	return d, logs, &scripts
}

func TestTunTick_DriverSkipBranches(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // happy-path нога (4) гонит генерацию из шаблона — диск герметичен

	// (1..3) skip-ветки волна-Е E1: без снимка сегментов (первый тик при
	// мёртвом ndm) конфиг и МУТАЦИИ цепочек не трогаются — допустима только
	// read-only свёрка (killProbeScript: факт в статус идёт и при ndm-шторме).
	skipNoMutations := func(t *testing.T, scripts *[]string) {
		t.Helper()
		for _, s := range *scripts {
			if strings.Contains(s, ksProbeMark) {
				continue
			}
			if strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-A KILLSWITCH") ||
				strings.Contains(s, "check -c") || strings.Contains(s, "-t nat -A") {
				t.Errorf("skip-ветка мутирует (хотим только read-only свёрку): %.80s", firstLine(s))
			}
		}
	}
	d, logs, scripts := tunTickDriver(t, cfgFile)
	d.ndmcFn = func(string) string { return "ERR(pty): ndmc down" }
	d.tunTick(logs.add)
	skipNoMutations(t, scripts)
	if !logs.has("host-таблица недоступна") {
		t.Errorf("нет громкого лога skip: %v", logs.lines)
	}

	// (2) сегмент вне SegmentBindings: resolve fail-closed
	d, logs, scripts = tunTickDriver(t, cfgFile)
	d.cfg.Policies.SegmentBindings = nil
	d.tunTick(logs.add)
	skipNoMutations(t, scripts)
	if !logs.has("policies.segments") {
		t.Errorf("нет громкого лога fail-closed: %v", logs.lines)
	}

	// (3) текущий sing-box конфиг нечитается
	d, logs, scripts = tunTickDriver(t, filepath.Join(dir, "no-such.json"))
	d.tunTick(logs.add)
	skipNoMutations(t, scripts)
	if !logs.has("не читаю текущий sing-box конфиг") {
		t.Errorf("нет громкого лога skip: %v", logs.lines)
	}

	// (4) happy-path: check-проба + обе kill-цепочки; конфиг заменён с 0600
	d, logs, scripts = tunTickDriver(t, cfgFile)
	d.tunTick(logs.add)
	checks, ks4, ks6 := 0, 0, 0
	for _, s := range *scripts {
		switch {
		case strings.Contains(s, "check -c"):
			checks++
		case strings.Contains(s, "-N KILLSWITCH4"):
			ks4++
		case strings.Contains(s, "-N KILLSWITCH6"):
			ks6++
		}
	}
	if checks != 1 || ks4 != 1 || ks6 != 1 {
		t.Errorf("happy-path: check=%d ks4=%d ks6=%d, хочу по 1", checks, ks4, ks6)
	}
	st, err := os.Stat(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("сгенерённый конфиг %v, хочу 0600 (каскад P3: пароли аплинков)", st.Mode().Perm())
	}
}

func TestTunTick_ChainsRelaidDespiteCheckReject(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, _ := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // check-отклонённая ветка требует УСПЕХА генерации
	d, logs, scripts := tunTickDriver(t, cfgFile)
	d.shRunFn = func(script string) string {
		if strings.Contains(script, "check -c") {
			return "ERR(exit status 1): check failed" // sing-box check отверг
		}
		if strings.Contains(script, "-S KILLSWITCH") {
			return "-A KILLSWITCH4 -o utkg -j ACCEPT" // сигнатура ок (фейк)
		}
		*scripts = append(*scripts, script)
		return "killswitch4-applied\nkillswitch6-applied"
	}
	d.tunTick(logs.add)
	// конфиг НЕ заменён (check-отказ), но цепочки ПЕРЕЗАЛОЖЕНЫ
	onDisk, _ := os.ReadFile(cfgFile)
	if string(onDisk) != string(skel) {
		t.Error("check-отказ должен оставить живой конфиг байт-в-байт")
	}
	ks := 0
	for _, s := range *scripts {
		if strings.Contains(s, "-N KILLSWITCH4") || strings.Contains(s, "-N KILLSWITCH6") {
			ks++
		}
	}
	if ks != 2 {
		t.Errorf("при check-отказе перезаложено kill-скриптов: %d, хочу 2", ks)
	}
}

// ---- каскад DevWave-20.12: отказ генерации не уводит тик мимо
// обслуживания kill-цепочек/sysctl (инвариант шапки tun_apply.go); шум
// отказа — log-once per состояние; причина невалидного bridgeHost не глотается ----

func TestTunTick_GenFailStillMaintainsChains(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	d, logs, scripts := tunTickDriver(t, cfgFile)
	// отказ генерации — дисковая нога verifyRuleSets (eb5fe082): .srs пропали
	ruleSetDiskProbe = func(string) (int64, error) { return 0, os.ErrNotExist }
	t.Cleanup(func() { ruleSetDiskProbe = prodRuleSetDiskProbe })

	d.tunTick(logs.add)
	if !logs.has("генерация конфига не удалась") {
		t.Fatalf("нет громкого лога отказа генерации: %v", logs.lines)
	}
	for _, s := range *scripts {
		if strings.Contains(s, "check -c") {
			t.Errorf("генерация отказала — check-пробы быть не должно: %s", s)
		}
	}
	ks := 0
	for _, s := range *scripts {
		if strings.Contains(s, "-N KILLSWITCH4") || strings.Contains(s, "-N KILLSWITCH6") {
			ks++
		}
	}
	if ks != 2 {
		t.Fatalf("при отказе генерации перезаложено kill-скриптов: %d, хочу 2 (цепочки независимы от генерации — каждый тик)", ks)
	}
	if onDisk, err := os.ReadFile(cfgFile); err != nil || string(onDisk) != string(skel) {
		t.Error("отказ генерации должен оставить живой конфиг байт-в-байт")
	}
	// log-once: персистентная пропажа .srs не штормит строкой каждый тик
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 1 {
		t.Fatalf("genfail-строк %d, хочу 1 (log-once per состояние): %v", c, logs.lines)
	}
	// .srs вернулись: warn пере-вооружается (восстановление молчит), конфиг
	// пересобран. Восстановление = герметичная tmp-фикстура (прод-проба здесь
	// зависела бы от хоста: на dev-боксе /opt/etc есть, в чистой среде нет —
	// verify-гейт поезда v1.18.2)
	stubRuleSetDiskFixture(t)
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 1 {
		t.Fatalf("после восстановления строк отказа %d, хочу по-прежнему 1: %v", c, logs.lines)
	}
	checks := 0
	for _, s := range *scripts {
		if strings.Contains(s, "check -c") {
			checks++
		}
	}
	if checks != 1 {
		t.Fatalf("после восстановления check-проб: %d, хочу 1 (конфиг пересобран)", checks)
	}
}

func TestTunTick_BridgeHostWarnOnce(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // тик с валидным host доходит до генерации — диск герметичен
	d, logs, _ := tunTickDriver(t, cfgFile)
	d.cfg.Host = "127.0.0.1" // loopback: ndm отвергает класс целиком (error[22544486])
	d.tunTick(logs.add)
	if !logs.has("не разрешён из декларации") || !logs.has("loopback") {
		t.Fatalf("причина невалидного bridgeHost обязана попадать в лог тика: %v", logs.lines)
	}
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 1 {
		t.Fatalf("bridge-host warn не log-once per состояние (%d): %v", c, logs.lines)
	}
}

// ---- R6 + P1-3: маркер KGATE_FAIL пойман → громкий log-once + re-apply ----

// fakeIPTables — минимальная эмуляция iptables/sh для тик-драйвера: цепочки
// мутируют реальными вербами; вербы с "-m mark" (kill-REJECT) отказываюся при
// failMark (нет модуля) — как на роутере без xt_mark в Entware-iptables.
type fakeIPTables struct {
	mu       sync.Mutex
	chains4  []string // листинг -S KILLSWITCH4
	chains6  []string
	failMark bool
	scripts  []string
}

func (f *fakeIPTables) run(script string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, script)
	var out []string
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mark := ""
		if i := strings.Index(line, ` || echo "KGATE_FAIL:`); i >= 0 {
			mark = "KGATE_FAIL:" + strings.TrimSuffix(line[i+len(` || echo "KGATE_FAIL:`):], `"`)
			line = strings.TrimSpace(line[:i])
		}
		mut := func(rules *[]string) bool {
			if f.failMark && strings.Contains(line, "-m mark") {
				out = append(out, mark)
				return true // верб отказал (нет модуля mark)
			}
			*rules = append(*rules, strings.TrimSpace(strings.TrimPrefix(line, "/opt/sbin/iptables -t filter ")))
			return false
		}
		mut6 := func(rules *[]string) bool {
			if f.failMark && strings.Contains(line, "-m mark") {
				out = append(out, mark)
				return true
			}
			*rules = append(*rules, strings.TrimSpace(strings.TrimPrefix(line, "/opt/sbin/ip6tables -t filter ")))
			return false
		}
		switch {
		case strings.Contains(line, "-t filter -S 2>/dev/null"):
			// волна-Е E1 combined-проба: синтетический листинг таблицы из
			// состояния проигранных вербов (цепочка/джуп/INPUT); C1 F-1 —
			// строка пробы может нести per-family rc-маркер, фейк рапортует rc=0
			if strings.Contains(line, "ip6tables") {
				out = append(out, f.synth6()...)
				if strings.Contains(line, "KGFAM6-RC") {
					out = append(out, "KGFAM6-RC:0")
				}
			} else {
				out = append(out, f.synth4()...)
				if strings.Contains(line, "KGFAM4-RC") {
					out = append(out, "KGFAM4-RC:0")
				}
			}
		case strings.HasPrefix(line, "echo "):
			out = append(out, strings.Trim(strings.TrimPrefix(line, "echo "), `"`))
		case strings.Contains(line, " route show table main"):
			out = append(out, "default via 10.0.0.1 dev eth3")
		case strings.HasSuffix(line, " rule"):
			out = append(out, "100:\tfrom all fwmark 0x7000000 lookup 1004")
		case strings.Contains(line, " addr show dev Bridge0"):
			out = append(out, subnetRender)
		case strings.Contains(line, " -S KILLSWITCH4"):
			out = append(out, f.chains4...)
		case strings.Contains(line, " -S KILLSWITCH6"):
			out = append(out, f.chains6...)
		case strings.Contains(line, " -N KILLSWITCH4"):
			f.chains4 = nil // проба создания (существующая цепочка — ок)
		case strings.Contains(line, " -N KILLSWITCH6"):
			f.chains6 = nil
		case strings.Contains(line, " -F KILLSWITCH4"):
			mut(&f.chains4)
		case strings.Contains(line, " -F KILLSWITCH6"):
			mut6(&f.chains6)
		case strings.Contains(line, " -A KILLSWITCH4"):
			mut(&f.chains4)
		case strings.Contains(line, " -A KILLSWITCH6"):
			mut6(&f.chains6)
		case strings.Contains(line, "FORWARD -j KILLSWITCH4") || strings.Contains(line, "FORWARD 1 -j KILLSWITCH4") ||
			strings.Contains(line, "FORWARD -j KILLSWITCH6") || strings.Contains(line, "FORWARD 1 -j KILLSWITCH6") ||
			strings.Contains(line, "INPUT 1 -i utkg") || strings.Contains(line, "INPUT -i utkg"):
			// позиция/INPUT-accept: вербы применяются к состоянию реально,
			// combined-проба отдаёт синтетический листинг (волна-Е E1)
			if strings.Contains(line, "ip6tables") {
				mut6(&f.chains6)
			} else {
				mut(&f.chains4)
			}
		}
	}
	return strings.Join(out, "\n")
}

// synth — синтетический `-S` листинг таблицы из проигранных вербов: правила
// цепочки + FORWARD-jump (последовательная реплейс -D/-I) + INPUT-accept.
func synthFake(rules []string, chain string) []string {
	l := []string{"-N " + chain}
	jump, input := false, false
	for _, r := range rules {
		r = strings.TrimSuffix(strings.TrimSpace(r), " 2>/dev/null")
		switch {
		case strings.HasPrefix(r, "-A "+chain+" "):
			l = append(l, r)
		case r == "-I FORWARD 1 -j "+chain:
			jump = true
		case r == "-D FORWARD -j "+chain:
			jump = false
		case r == "-I INPUT 1 -i utkg -j ACCEPT":
			input = true
		case r == "-D INPUT -i utkg -j ACCEPT":
			input = false
		}
	}
	if jump {
		l = append(l, "-A FORWARD -j "+chain)
	}
	if input {
		l = append(l, "-A INPUT -i utkg -j ACCEPT")
	}
	return l
}

func (f *fakeIPTables) synth4() []string { return synthFake(f.chains4, ksChain4) }
func (f *fakeIPTables) synth6() []string { return synthFake(f.chains6, ksChain6) }

func (f *fakeIPTables) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.scripts)
}

func (f *fakeIPTables) since(m int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.scripts[m:]...)
}

func (f *fakeIPTables) scriptCount(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.scripts {
		if strings.Contains(s, substr) {
			n++
		}
	}
	return n
}

func tunTickIPTablesDaemon(t *testing.T, f *fakeIPTables) (*Daemon, *logcap) {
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
	stubRuleSetDiskFixture(t) // shipped-шаблон несёт роутерные .srs — диск герметичен
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	cfg.Tun.KillSwitch = model.KillSwitchStrict
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: policy.PolicyVPN}}
	cfg.Daemon.SingBoxConfig = cfgFile
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	d.ndmcFn = func(cmd string) string {
		if cmd == policy.ShowHotspotCmd {
			return hotspotRender
		}
		return ""
	}
	d.subnetRunFn = func(script string) string {
		if strings.HasPrefix(script, ipBinFor()+" addr show dev Bridge0") {
			return subnetRender
		}
		return "ERR(mock-ip): " + script
	}
	// kgate-017: kill-discovery на netlink-структурах — детерминированный
	// ndm-ландшафт (марка 0x7000000, WAN eth3) без живого netlink.
	d.discFn = func() routeDiscovery {
		return (&fakeDisc{
			r4:    []netlink.Rule{{Priority: 100, Mark: 0x7000000, Table: 1004}},
			main:  []netlink.Route{{LinkIndex: 5, Dst: nil}},
			names: map[int]string{5: "eth3"},
		}).discovery()
	}
	d.shRunFn = f.run
	logs := &logcap{}
	return d, logs
}

// Контракт волна-Е E1 (сознательная переоценка wave-1 golden): вместо
// unconditional apply + re-apply внутри тика (лестница) — ОДИН мутационный
// цикл на тик; несошедшаяся свёрка громкая ОДИН раз на эпизод («НЕ сошлись
// после apply»), повтор — следующий тик, восстановление молчит.
func TestTunTick_FailMarkerCaughtAndReapplied(t *testing.T) {
	f := &fakeIPTables{failMark: true} // «фейк без -m mark»: kill-REJECT вербы отказывают
	d, logs := tunTickIPTablesDaemon(t, f)

	d.tunTick(logs.add)
	joined := strings.Join(logs.lines, "\n")
	if !strings.Contains(joined, "С ОТКАЗАМИ") {
		t.Errorf("маркер KGATE_FAIL не пойман (нет громкого лога): %v", logs.lines)
	}
	if !strings.Contains(joined, "НЕ сошлись после apply") {
		t.Errorf("несошедшаяся свёрка не озвучена: %v", logs.lines)
	}
	// без лестницы ретраев: ровно один прогон каждой цепочки на тик
	for _, want := range []string{"-N KILLSWITCH4", "-N KILLSWITCH6"} {
		if got := f.scriptCount(want); got != 1 {
			t.Errorf("%s прогонов %d, хочу 1 (один цикл на тик, повтор тиком)", want, got)
		}
	}
	// log-once: повторный тик в том же состоянии чинит, но НЕ штормит
	mark := f.mark()
	n := len(logs.lines)
	d.tunTick(logs.add)
	if got := scriptedSince(f.since(mark), "-N KILLSWITCH4"); got != 1 {
		t.Errorf("повторный тик: apply %d, хочу 1 (retry тиком жив): %v", got, logs.lines)
	}
	if extra := len(logs.lines) - n; extra != 0 {
		t.Errorf("log-once нарушен: + %d строк на повторном тике: %v", extra, logs.lines[n:])
	}

	// модуль появился: тик применяет чисто, свёрка сходится, warnы сняты
	f.mu.Lock()
	f.failMark = false
	f.mu.Unlock()
	d.tunTick(logs.add)
	for _, k := range []string{"С ОТКАЗАМИ", "НЕ сошлись"} {
		if c := logs.count(k); c != 1 {
			t.Errorf("warn %q остался после восстановления (%d) — восстановление должно молчать", k, c)
		}
	}
	// steady: зелёная свёрка + тот же desired → read-only тик (без мутаций)
	mark = f.mark()
	d.tunTick(logs.add)
	if got := scriptedSince(f.since(mark), "-N KILLSWITCH4"); got != 0 {
		t.Errorf("steady-тик снова full apply (%d) — идемпотентность к steady-state нарушена", got)
	}
	f.mu.Lock()
	chains4 := append([]string(nil), f.chains4...)
	chains6 := append([]string(nil), f.chains6...)
	f.mu.Unlock()
	if len(chains4) == 0 || len(chains6) == 0 {
		t.Error("цепочки пусты после чистого apply")
	}
	// kill-REJECT с маркой теперь жив (strict + wan опознан + mark-модуль есть)
	found := false
	for _, r := range chains4 {
		if strings.Contains(r, "-o eth3") && strings.Contains(r, "--mark 0x7000000") && strings.Contains(r, "-j REJECT") {
			found = true
		}
	}
	if !found {
		t.Errorf("kill-REJECT WAN-egress с fwmark-исключением не применился: %v", chains4)
	}
}

// ---- P1-2: kill×backup — REJECT-вербы только при strict ----

func TestKillInput_BackupDisablesLayerB(t *testing.T) {
	f := &fakeIPTables{}
	d, logs := tunTickIPTablesDaemon(t, f)
	d.cfg.Tun.KillSwitch = model.KillSwitchBackup
	d.tunTick(logs.add)
	f.mu.Lock()
	chains4 := append([]string(nil), f.chains4...)
	f.mu.Unlock()
	for _, r := range chains4 {
		if strings.Contains(r, "-o eth3") && strings.Contains(r, "-j REJECT") {
			t.Errorf("backup: kill-REJECT слоя (b) поставлен (ADR п.6: ISP-fallback): %s", r)
		}
	}
	// ACCEPT живого туннеля остаётся (DoS-гард и живой туннель — не слой (b))
	accept4 := false
	for _, r := range chains4 {
		if strings.Contains(r, "-s 192.168.1.0/24") && strings.Contains(r, "-o utkg") && strings.Contains(r, "-j ACCEPT") {
			accept4 = true
		}
	}
	if !accept4 {
		t.Errorf("backup: ACCEPT живого туннеля потерян: %v", chains4)
	}
	if got := f.scriptCount("-N KILLSWITCH4"); got != 1 {
		t.Errorf("backup: прогонов apply %d, хочу 1 (сигнатура без REJECT-требования сходится сразу)", got)
	}
}

// ---- R5: killInput комбо — марки живы + WAN мёртв → 1 WARN wan ----

func TestKillInput_MarksAlive_WanDead_WarnOnce(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Tun.KillSwitch = model.KillSwitchStrict
	// kgate-017: discovery на netlink-структурах — марки живы, main пуста
	disc := (&fakeDisc{
		r4: []netlink.Rule{
			{Priority: 100, Mark: 0x7000000, Table: 1004},
			{Priority: 105, Mark: 0x7100000, Table: 1005},
		},
	}).discovery()
	logs := &logcap{}
	d.killInput(logs.add, disc)
	d.killInput(logs.add, disc)
	if c := logs.count("WAN-интерфейс"); c != 1 {
		t.Errorf("wan-предупреждений %d, хочу 1 (log-once)", c)
	}
	if c := logs.count("ndm-fwmark не обнаружены"); c != 0 {
		t.Errorf("марки живы — предупреждение о них не должно приходить (%d)", c)
	}
}

// ---- P1-1: downgrade-путь — тик снимает СВОИ артефакты ----

func TestRouteEngineDowngradeSweep(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	// ndm-ландшафт — НЕ должен быть тронут downgrade'ом
	f.rules = append(f.rules, liveRule{fam: famV4, pref: 100, tail: "from all fwmark 0x7000000 lookup 1004"})
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)
	e.rebuild(logs.add)
	if len(f.ruleIDs()) == 0 {
		t.Fatal("tun apply не поставил правила — пре-условие не выполнено")
	}

	// конфиг становится легаси: тик снимает ВСЁ СВОЁ (правила + таблицы)
	e.cfg.Tun.Segments = nil
	logs.lines = nil
	e.rebuild(logs.add)
	if ids := f.ruleIDs(); len(ids) != 1 {
		t.Errorf("downgrade: осталось правил %v, хочу только ndm-fwmark", ids)
	}
	if !f.rulePresent(famV4, 100, "fwmark 0x7000000") {
		t.Error("downgrade тронул ndm-правило чужого приоритета")
	}
	for _, tbl := range []string{tableKey(famV4, tblTunV4), tableKey(famV4, tblBlockV4), tableKey(famV6, tblTunV6), tableKey(famV6, tblBlockV6)} {
		if f.table(tbl) != "" {
			t.Errorf("downgrade не flush'нул таблицу %s", tbl)
		}
	}
	if !logs.has("downgrade") {
		t.Errorf("нет честного лога downgrade: %v", logs.lines)
	}
	n := f.opCount()
	e.rebuild(logs.add)
	if f.opCount() != n {
		t.Error("downgrade не идемпотентен (второй проход дал вербы)")
	}
}

func TestRouteEngineDowngradeOnStart(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	// артефакты tun-режима от предыдущей жизни конфига
	f.rules = append(f.rules, liveRule{fam: famV4, pref: prefTun, tail: "from 10.0.0.0/8 lookup " + tblTunV4})
	f.tables[tableKey(famV4, tblTunV4)] = "default dev " + tunIface
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block), f) // легаси
	e.Start(logs.add, 30*time.Millisecond)
	defer e.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(f.ruleIDs()) == 0 && f.table(tableKey(famV4, tblTunV4)) == "" {
			return // downgrade по тику сработал
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("downgrade на старте не снял артефакты: правила %v, таблица %q", f.ruleIDs(), f.table(tableKey(famV4, tblTunV4)))
}

// ---- R8: netlinkWatch degraded — WARN-once, тикер живёт ----

func TestRouteEngineWatchDegraded(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)
	e.watchFn = func(chan<- struct{}) (func(), error) {
		return nil, fmt.Errorf("netlink socket: permission denied")
	}
	e.Start(logs.add, 30*time.Millisecond)
	defer e.Stop()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if ok() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("не дождались: %s", what)
	}
	waitFor("стартовый apply по тику", func() bool {
		return f.rulePresent(famV4, prefTun, "lookup "+tblTunV4)
	})
	if c := logs.count("netlink-watch недоступен"); c != 1 {
		t.Errorf("warn netlink %d раз, хочу 1 (log-once)", c)
	}
	// тикер живёт: WAN-флап восстанавливается БЕЗ netlink-событий
	f.flapWAN()
	waitFor("восстановление по тику", func() bool {
		return f.rulePresent(famV4, prefTun, "lookup "+tblTunV4)
	})
}

// ---- P2-15: SIGTERM×тик — финал = direct-форма ----

func TestSupervisorTick_StopsMutatingAfterSignal(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{}
	cfg.DNS.AAAA = "deny"
	cfg.Daemon.DNSFilterListen = "127.0.0.1:0"
	cfg.Daemon.RelayListen = "127.0.0.1:1"
	cfg.Daemon.SingBoxLog = filepath.Join(dir, "s.log")
	cfg.Daemon.SingBoxConfig = filepath.Join(dir, "config.json")
	os.WriteFile(cfg.Daemon.SingBoxConfig, []byte(`{"outbounds":[{"type":"hysteria2","tag":"t","server":"1.2.3.4"}]}`), 0600)
	d := New(cfg)
	var mu sync.Mutex
	var scripts []string
	d.shRunFn = func(script string) string {
		mu.Lock()
		scripts = append(scripts, script)
		mu.Unlock()
		if strings.Contains(script, "-S KILLSWITCH") {
			return "" // цепочек нет: сигнатура не сходится (тун-секция пуста — не вызывается)
		}
		return "dns-rules-applied"
	}
	d.shFn = func(string) string { return "1" }
	d.ndmcFn = func(string) string { return "state: up" }
	d.resolveFn = func(string) ([]net.IP, error) { return nil, fmt.Errorf("offline") }
	d.clashModeFn = func() string { return "unknown" }
	logs := &logcap{}

	// тик до сигнала: мутирует iptables (restore dns-rules deny-формы)
	d.supervisorTick(logs.add)

	// сигнал: restore — и финал = direct-форма
	d.gracefulRestore(logs.add)
	mu.Lock()
	joined := strings.Join(scripts, "\n---\n")
	last := scripts[len(scripts)-1]
	afterRestore := len(scripts)
	mu.Unlock()
	if !strings.Contains(joined, "DNAT --to-destination") {
		t.Errorf("restore не вернул direct-форму (нет DNAT): %s", joined)
	}
	// правило SBREDIRECT в финале — DNAT-форма (REDIRECT в -D-вербе — это
	// снятие deny-артефакта, часть direct-формы, а не deny-правило)
	if !strings.Contains(last, "-A SBREDIRECT -p udp --dport 53 -j DNAT") ||
		strings.Contains(last, "-A SBREDIRECT -p udp --dport 53 -j REDIRECT") {
		t.Errorf("финал iptables после сигнала — не direct-DNAT: %s", last)
	}

	// тик после сигнала: НИ ОДНОГО мутационного скрипта (baseline — после
	// restore: сам restore легитимно добавил direct-скрипт)
	d.supervisorTick(logs.add)
	mu.Lock()
	after := len(scripts)
	mu.Unlock()
	if after != afterRestore {
		t.Errorf("тик после сигнала сделал %d скриптов — мутации после stopping запрещены", after-afterRestore)
	}
}

// ---- P2-14: race dnsF — рестарт-тик × параллельный status() ----

func TestDNSFilterTick_RaceWithStatus(t *testing.T) {
	cfg := &model.Config{}
	cfg.DNS.AAAA = "deny"
	cfg.Daemon.DNSFilterListen = "127.0.0.1:0"
	d := New(cfg)
	d.shRunFn = func(string) string { return "dns-rules-applied" }
	d.ndmcFn = func(string) string { return "state: up" }
	d.clashModeFn = func() string { return "unknown" }
	logs := &logcap{}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				d.dnsFilterTick(logs.add)
			}
		}
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = d.status() // конкурентное чтение d.dnsF (status/сигнальный/тик)
		time.Sleep(time.Millisecond)
	}
	close(stop)
	<-done
	if f := d.dnsFilterLoad(); f != nil {
		f.stop()
	}
}

// ---- P2-4: TID-forgery — датаграмма с корректным tid с чужого порта дропается ----

func TestDNSFilterUpstream_SourceGated(t *testing.T) {
	// upstream с ЗАДЕРЖАННЫМ эхом: окно для forged-датаграммы с тем же tid
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	held := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			select {
			case held <- pkt:
			default:
			}
			go func(src net.Addr, pkt []byte) {
				time.Sleep(400 * time.Millisecond) // эхо опаздывает: окно атаки
				pkt[2] |= 0x80                     // QR
				_, _ = up.WriteTo(pkt, src)
			}(src, append([]byte(nil), pkt...))
		}
	}()

	f := startDNSFilterRetry(t, "127.0.0.1:0", up.LocalAddr().String())
	defer f.stop()

	c, err := net.Dial("udp", f.udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := dnsTestQuery(t, 0x4141, 1) // A-запрос — форвардится вверх
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	// атакующий: перехватил запрос (знает tid), шлёт «ответ» С ЧУЖОГО порта
	intercepted := <-held
	forger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer forger.Close()
	forger.SetReadDeadline(time.Now().Add(3 * time.Second))
	forged := append([]byte(nil), intercepted...)
	forged[2] |= 0x80
	if _, err := forger.WriteTo(forged, f.upUDP.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	// forged-ответ НЕ доезжает до клиента
	c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 4096)
	if n, _ := c.Read(buf); n > 0 {
		t.Fatalf("forged-датаграмма с корректным tid дошла до клиента: %v", buf[:n])
	}
	// реальный ответ upstream (та же фейковая датаграмма С ПРАВИЛЬНОГО адреса)
	// доходит: клиент получает свой ответ с исходным id
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("легитимный ответ upstream потерян: %v", err)
	}
	if buf[0] != 0x41 || buf[1] != 0x41 || buf[2]&0x80 == 0 {
		t.Fatalf("легитимный ответ не похож на ответ: %v", buf[:n])
	}
}

// ---- P2-5: UDP-бинд релея — IP листенера, не wildcard ----

func TestRelayUDPBindIP(t *testing.T) {
	loop := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1090}
	if ip := relayUDPBindIP(dummyConn{addr: loop}, "127.0.0.1:1090"); !ip.IsLoopback() || ip.Equal(net.IPv4zero) {
		t.Errorf("v4 listener: %v, хочу 127.0.0.1", ip)
	}
	v6 := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 1090}
	if ip := relayUDPBindIP(dummyConn{addr: v6}, "[::1]:1090"); !ip.Equal(net.ParseIP("::1")) {
		t.Errorf("v6 listener: %v, хочу ::1 (не IPv4zero)", ip)
	}
	// localhost резолвится в loopback (fallback при unspecified LocalAddr)
	if ip := relayUDPBindIP(dummyConn{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 1090}}, "localhost:1090"); !ip.IsLoopback() {
		t.Errorf("localhost: %v, хочу loopback", ip)
	}
	// пустой host (":1090") → 127.0.0.1 (никогда не wildcard)
	if ip := relayUDPBindIP(dummyConn{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 1090}}, ":1090"); !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf(":1090: %v, хочу 127.0.0.1", ip)
	}
}

// dummyConn — заглушка net.Conn для relayUDPBindIP (нужен только LocalAddr).
type dummyConn struct{ addr *net.TCPAddr }

func (d dummyConn) LocalAddr() net.Addr              { return d.addr }
func (d dummyConn) RemoteAddr() net.Addr             { return d.addr }
func (d dummyConn) Read([]byte) (int, error)         { return 0, nil }
func (d dummyConn) Write([]byte) (int, error)        { return 0, nil }
func (d dummyConn) Close() error                     { return nil }
func (d dummyConn) SetDeadline(time.Time) error      { return nil }
func (d dummyConn) SetReadDeadline(time.Time) error  { return nil }
func (d dummyConn) SetWriteDeadline(time.Time) error { return nil }

func TestRelayUDPAssociate_BNDEchoesListenerIP(t *testing.T) {
	m := startMockSingbox(t)
	free, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := free.Addr().String()
	free.Close()
	cfg := &model.Config{}
	cfg.Daemon.RelayListen = relayAddr
	cfg.Daemon.RelayUpstream = m.serveAddr
	cfg.Daemon.Log = filepath.Join(t.TempDir(), "relay.log")
	d := &Daemon{cfg: cfg}
	if err := d.relayListen(relayAddr, m.serveAddr); err != nil {
		t.Fatalf("relay listen localhost: %v", err)
	}
	_, rep := socksClient(t, relayAddr, 3, ipv4Hdr(0, 0, 0, 0, 0))
	if rep[1] != 0 {
		t.Fatalf("associate rejected: rep=%d", rep[1])
	}
	if bnd := net.IP(rep[4:8]); !bnd.IsLoopback() || bnd.Equal(net.IPv4zero) {
		t.Errorf("BND.ADDR = %v, хочу loopback IP листенера (UDP-бинд не wildcard)", bnd)
	}
	// датаграмма ходит по кругу: клиентский UDP-сокет → BND → mock
	bndPort := binary.BigEndian.Uint16(rep[8:10])
	uc, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", bndPort))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	frame := append([]byte{0, 0, 0}, append(ipv4Hdr(1, 2, 3, 4, 53), []byte("ping")...)...)
	if _, err := uc.Write(frame); err != nil {
		t.Fatal(err)
	}
	uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("нет pong от mock: %v", err)
	}
	if string(buf[n-4:n]) != "pong" {
		t.Errorf("pong потерян: %q", buf[:n])
	}
}

// ---- P3-17/19: crash-loop без Sleep; pidfile-отказ снимает процесс ----

func TestEnsure_BackoffGateNoSleep(t *testing.T) {
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sing-box", bin: "/nonexistent/sing-box",
		logfile: filepath.Join(dir, "l.log"), pidfile: filepath.Join(dir, "l.pid"),
	}}}
	start := time.Now()
	m.ensure() // START ERR → nextRetryAt = now+5s
	if d := time.Since(start); d > time.Second {
		t.Fatalf("ensure блокировался %v — Sleep в тике вернулся", d)
	}
	// повторный тик в backoff: отложенный спавн, тоже без сна
	start = time.Now()
	rep := m.ensure()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("backoff-тик блокировался %v", d)
	}
	joined := strings.Join(rep, "\n")
	if !strings.Contains(joined, "отложен") {
		t.Errorf("нет честного лога отложенного спавна: %v", rep)
	}
}

func TestProcStart_PidfileFailure_KillsProcess(t *testing.T) {
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		// /bin/sh — жёсткая зависимость самого демона (sh(), killAll-фильтр),
		// гарантирована в любом образе, где демон вообще работает; sh -c с
		// одиночной командой exec-оптимизируется (dash/bash/ash) — pid = сам
		// sleep, но доказательство ниже от wrapper-семантики не зависит
		// (exitCh закрывается на выход СПАВНЕНОГО процесса, кем бы он ни был).
		name: "sleeper", bin: "/bin/sh", args: []string{"-c", "sleep 30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "no-such-dir", "x.pid"), // запись не удастся
	}}}
	p := m.procs[0]
	err := m.start(p)
	if err == nil || !strings.Contains(err.Error(), "pidfile") {
		t.Fatalf("хочу ошибку pidfile: %v", err)
	}
	// Детерминизм в любом окружении (k3s-под, cpu-quota): три независимых
	// доказательства снятия вместо OS-полла kill(pid,0), который на зомби
	// возвращает УСПЕХ до репа и потому меряет планирование reaper-горутины,
	// а не смерть процесса.
	if !p.killed {
		t.Fatal("pidfile-фейл не выставил seam killed — менеджер не запросил снятие")
	}
	if !strings.Contains(err.Error(), "процесс снят") {
		t.Fatalf("доставка kill не подтверждена менеджером: %v", err)
	}
	pid := p.cmd.Process.Pid
	start := time.Now()
	// 1) Прямое доказательство смерти+репа: reaper закрыл exitCh ⇔ cmd.Wait()
	// вернулся. Не зависит от зомби-семантики kill(pid,0) и планирования
	// полла. 10s-бюджет сохранён (throttle пода замедляет всё, семантика
	// «процесс обязан умереть» не ослаблена).
	select {
	case <-p.exitCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("процесс не снят за %v после провала записи pidfile (State: %s; сирота на каждом тике)",
			time.Since(start), procState(pid))
		return
	}
	// 2) Пост-реп OS-кросс-чек: отрепанный ребёнок обязан дать kill(pid,0)→ESRCH
	// (ядро, тот же PID-ns) — это проверка пост-фактум, не ожидание, потому
	// бюджет короткий. Единственный теоретический промах — pid-reuse.
	deadline := start.Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, syscall.Signal(0)) == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("exitCh закрыт, но pid %d всё ещё виден ядру (State: %s) — pid-reuse или PID-ns аномалия",
		pid, procState(pid))
}

// procState — диагностическая выжимка /proc/<pid>/status State для фейлов:
// отличает зомби (не отрепан) от живого (сигнал не доставлен) без второго прогона.
func procState(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return "n/a (" + err.Error() + ")"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "State:") {
			return strings.TrimSpace(l)
		}
	}
	return "no State line"
}

// ---- P3-22: shQuote — sh-безопасные одинарные кавычки ----

func TestShQuote(t *testing.T) {
	tricky := `a b$(rm -rf /)'x` + "`c`"
	out := sh("printf %s " + shQuote(tricky))
	if out != tricky {
		t.Fatalf("shQuote round-trip: got %q want %q", out, tricky)
	}
}

// ---- P2-24a: geo rule_set требуется только при geo-гранулах ----

func TestBuildTunConfig_GeoRuleSetsOnlyForGeoGranules(t *testing.T) {
	// скелет БЕЗ rule_set объявлений
	noGeo := []byte(`{
  "outbounds": [{"type":"hysteria2","tag":"hy2-out","server":"s"}],
  "route": {"rules": [{"action":"sniff"}], "final": "hy2-out"}
}`)
	seg := tunSegmentInput{
		Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"},
		IPv6: model.IPv6Tunnel, Protocols: "all",
		Split: model.SplitOff, RU: model.RUDirect, // split:off — geo-правил нет
	}
	out, err := buildTunSingBoxConfig(noGeo, []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("split:off гранула не должна требовать geo rule_set: %v", err)
	}
	v := unmarshalGen(t, out)
	for _, r := range v.Route.Rules {
		if len(r.RuleSet) > 0 {
			t.Errorf("split:off гранула дала rule_set-правило: %+v", r)
		}
	}
	// geo-гранула на том же скелете — честный fail-closed
	seg.Split = model.SplitGeo
	if _, err := buildTunSingBoxConfig(noGeo, []tunSegmentInput{seg}, tunMTU); err == nil {
		t.Error("geo-гранула без rule_set обязана дать ошибку (sing-box упал бы на старте)")
	}
}

// ---- P2-24b: коллизия tun v4-ноги с подсетью сегмента = fail-closed ----

func TestBuildTunConfig_TunInetAddressCollision(t *testing.T) {
	seg := tunSegmentInput{
		Name: "Home", Iface: "Bridge0",
		CIDR4s: []string{"10.54.1.0/24"}, // пересекает 10.54.1.1/30 (tun v4)
		IPv6:   model.IPv6Tunnel, Protocols: "all", Split: model.SplitOff, RU: model.RUDirect,
	}
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err == nil {
		t.Fatalf("коллизия tun v4-ноги с подсетью сегмента обязана быть fail-closed, получили конфиг %d байт", len(out))
	}
	if !strings.Contains(err.Error(), "пересекается") {
		t.Errorf("ошибка не называет причину (коллизия): %v", err)
	}
}

// ---- P2-11: два v4-CIDR → лимиты/kill-пары для ОБЕИХ ----

func TestKillswitchScript4_TwoSubnets(t *testing.T) {
	seg := tunSegmentInput{
		Name: "Home", Iface: "Bridge0",
		CIDR4s: []string{"192.168.1.0/24", "192.168.9.0/24"},
		IPv6:   model.IPv6Tunnel, Protocols: "all", Split: model.SplitGeo, RU: model.RUDirect,
	}
	script := killswitchScript4([]tunSegmentInput{seg}, ksKillInput(), true)
	for _, c := range []string{"192.168.1.0/24", "192.168.9.0/24"} {
		for _, frag := range []string{
			"-s " + c + " -p icmp",
			"-s " + c + " -o utkg -j ACCEPT",
			"-s " + c + " -o eth3 -m mark",
		} {
			if !strings.Contains(script, frag) {
				t.Errorf("подсеть %s потеряла фрагмент %q (мультиадресность)", c, frag)
			}
		}
	}
}

// ---- P2-12: v6-маски hashlimit/connlimit = 128 ----

func TestKillswitchScript6_PerSrcIPMask128(t *testing.T) {
	script := killswitchScript6(ksSegs(), ksKillInput())
	for _, frag := range []string{"--hashlimit-srcip-mask 128", "--connlimit-mask 128"} {
		if !strings.Contains(script, frag) {
			t.Errorf("KILLSWITCH6 без %q (маска 32 на v6 срезала адрес до /32 — весь сегмент один источник)", frag)
		}
	}
	script4 := killswitchScript4(ksSegs(), ksKillInput(), true)
	if !strings.Contains(script4, "--hashlimit-srcip-mask 32") || !strings.Contains(script4, "--connlimit-mask 32") {
		t.Error("KILLSWITCH4 потерял v4-маски 32")
	}
	if strings.Contains(script4, "--connlimit-mask 128") {
		t.Error("KILLSWITCH4 получил v6-маску")
	}
}

// ---- P2-9: парсер ndm — мусорный ip пропускается с предупреждением ----

func TestParseHotspot_BadIPSkippedWithWarning(t *testing.T) {
	render := `          interface: Bridge0
             description: "Home"
              hostname: "pc"
                   mac: aa:bb:cc:dd:ee:01
                    ip: not-an-ip
                  active: yes
              hostname: "ok"
                   mac: aa:bb:cc:dd:ee:02
                    ip: 192.168.1.20
                  active: yes
`
	tbl := policy.ParseHotspot(render)
	hosts := map[string]policy.Host{}
	for _, h := range tbl.Hosts {
		hosts[h.MAC] = h
	}
	if h := hosts["aa:bb:cc:dd:ee:01"]; h.IP != "" {
		t.Errorf("мусорный ip не пропущен: %q", h.IP)
	}
	if h := hosts["aa:bb:cc:dd:ee:02"]; h.IP != "192.168.1.20" {
		t.Errorf("валидный ip потерян: %q", h.IP)
	}
	if len(tbl.Warnings) == 0 || !strings.Contains(strings.Join(tbl.Warnings, "\n"), "not-an-ip") {
		t.Errorf("нет предупреждения парсера о мусорном ip: %v", tbl.Warnings)
	}
}

// ---- R7: kill_switch без segments — Load+Validate ok, no-op ----

func TestTunTick_EmptySegments_NoOp(t *testing.T) {
	cfg := &model.Config{}
	cfg.Tun.KillSwitch = model.KillSwitchStrict
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	logs := &logcap{}
	scripts := []string{}
	d.shRunFn = func(script string) string {
		scripts = append(scripts, script)
		return ""
	}
	d.tunTick(logs.add)
	if len(scripts) != 0 || len(logs.lines) != 0 {
		t.Errorf("легаси no-op нарушен: scripts=%d logs=%v", len(scripts), logs.lines)
	}
}

// ---- R3: dns-фильтр bind-ошибка — фильтр off, LAN DNS напрямую; тик-ветка ----

func TestDNSFilterStart_BindFailureFailOpenDirect(t *testing.T) {
	// pre-bound пара UDP+TCP на ОДНОМ порту фильтра: bindBoth прод-кода
	// детерминированно отказывает (пара держится до конца теста — окна
	// close+reuse нет). Детерминизм занятия (D3 v1.19.6): эфемерный номер,
	// выданный UDP-бинду, не бронируется в TCP-пространстве — под
	// параллельной загрузкой (другие тест-бинарники/сервисы биндят tcp :0)
	// TCP на том же номере мог оказаться занят, и прежний t.Fatal на
	// preTCP был редким ложным FAIL теста, а не проверяемого пути.
	// Ретрай всей пары с новым номером: обе ноги держим до конца теста.
	var pre net.PacketConn
	var preTCP net.Listener
	for attempt := 0; attempt < 16; attempt++ {
		u, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", u.LocalAddr().String())
		if err == nil {
			pre, preTCP = u, l
			break
		}
		u.Close() // TCP-коллизия на выданном номере — пара целиком заново
	}
	if pre == nil || preTCP == nil {
		t.Fatal("16 попыток занять UDP+TCP пару на одном порту исчерпаны — устойчивая порт-коллизия (не флако-класс)")
	}
	defer pre.Close()
	defer preTCP.Close()

	cfg := &model.Config{}
	cfg.DNS.AAAA = "deny"
	cfg.Daemon.DNSFilterListen = pre.LocalAddr().String()
	d := &Daemon{cfg: cfg}
	var mu sync.Mutex
	var scripts []string
	d.shRunFn = func(script string) string {
		mu.Lock()
		scripts = append(scripts, script)
		mu.Unlock()
		return "dns-rules-applied"
	}
	logs := &logcap{}

	// старт: bind отказывает → фильтр остаётся off, громкий лог
	d.dnsFilterStart(logs.add)
	if f := d.dnsFilterLoad(); f != nil {
		t.Fatal("фильтр должен остаться off при bind-ошибке")
	}
	if c := logs.count("ОШИБКА bind"); c != 1 {
		t.Errorf("bind-отказ должен быть громким (log-once): %v", logs.lines)
	}
	// LAN DNS напрямую: apply ушёл в direct-DNAT (fail-open), не в REDIRECT
	d.iptablesApply()
	mu.Lock()
	last := scripts[len(scripts)-1]
	mu.Unlock()
	if !strings.Contains(last, "-A SBREDIRECT -p udp --dport 53 -j DNAT") {
		t.Errorf("bind-ошибка: apply не direct-форма: %s", last)
	}

	// тик-ветка dnsF=nil: перезапуск не удаётся, логи молчат (warn потрачен),
	// цепочка остаётся direct
	logs.lines = nil
	d.dnsFilterTick(logs.add)
	if f := d.dnsFilterLoad(); f != nil {
		t.Error("тик не должен поднять фильтр на занятом порту")
	}
	if c := logs.count("ОШИБКА bind"); c != 0 {
		t.Errorf("log-once нарушен: %d повторов bind-варна", c)
	}
	mu.Lock()
	last = scripts[len(scripts)-1]
	mu.Unlock()
	if !strings.Contains(last, "-A SBREDIRECT -p udp --dport 53 -j DNAT") {
		t.Errorf("тик-ветка dnsF=nil: цепочка не direct-форма: %s", last)
	}
}

// ---- R4: env-gated golden-проверка сгенерённого конфига реальным sing-box ----

func TestGoldenConfig_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}
	// реальный check: золотой конфиг обязан проходить валидатор движка
	check := sh(shQuote(bin) + " check -c " + shQuote(path))
	if strings.HasPrefix(check, "ERR(") {
		t.Fatalf("golden-конфиг отвергнут sing-box check: %s", check)
	}
}

// TestGoldenConfig_DetourMatrix_RealSingBoxCheck — sibling под тем же env-
// гейтом KGATE_SINGBOX_BIN: волна DevWave-20.12 внесла в генерат два шипа —
// выделенную relay-гранулу в голове матрицы и dns-in на LAN-хосте (мост
// ndnproxy). По отдельности golden-пробы их не покрывали (сегменты без
// detour / detour без сегментов) — здесь оба валидируются реальным check'ом
// ОДНОЙ конфигурацией (одна доп. инвокация бинарa).
func TestGoldenConfig_DetourMatrix_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	out, err := buildTunSingBoxConfigFull(testSkeleton(t), []tunSegmentInput{baseSeg()}, detourUps(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация detour+матрица: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}
	check := sh(shQuote(bin) + " check -c " + shQuote(path))
	if strings.HasPrefix(check, "ERR(") {
		t.Fatalf("detour+матрица (relay-гранула + dns-in на %s) отвергнуты sing-box check: %s", testBridgeHost, check)
	}
}

// ---- P2-7 (Code-F4): restore снимает OUTPUT-правило по РЕАЛЬНОМУ listen-порту ----

func TestDNSDirectIptablesScript_CustomListenPort(t *testing.T) {
	d := &Daemon{cfg: &model.Config{Host: "192.168.1.1"}}
	d.cfg.Daemon.DNSFilterListen = "127.0.0.1:5400"
	script := d.dnsDirectIptablesScript(dnsUpstreamPort)
	if !strings.Contains(script, "-j REDIRECT --to-ports 5400 2>/dev/null") {
		t.Errorf("restore не снимает deny-артефакт с кастомного порта 5400: %s", script)
	}
	// дефолт не изменился
	d.cfg.Daemon.DNSFilterListen = ":5399"
	if s := d.dnsDirectIptablesScript(dnsUpstreamPort); !strings.Contains(s, "--to-ports 5399 2>/dev/null") {
		t.Errorf("restore потерял дефолтный порт 5399: %s", s)
	}
}

// ---- P2-21: sweep не воспроизводит не-токен хвост живого правила в del-верб ----

func TestRouteEngineSweepTailCharsetBarrier(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	// чужое правило НАШЕМ приоритете с внешне-неконсервативным хвостом
	f.rules = append(f.rules, liveRule{fam: famV4, pref: prefTun, tail: "from 10.9.9.0/24 lookup 5401; rm -rf"})
	logs := &logcap{}
	e := testEngine(routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home"), f)
	e.rebuild(logs.add)
	// skip = правило ОСТАЁТСЯ в ядре (del-верб с не-токеном не строится),
	// WARN — каждый тик до ручной уборки
	if !f.rulePresent(famV4, prefTun, "from 10.9.9.0/24") {
		t.Error("не-токен правило не должно сниматься — хвост не проходит charset-барьер")
	}
	if !f.rulePresent(famV4, prefTun, "from 192.168.1.0/24 lookup "+tblTunV4) {
		t.Error("свои правила не применились из-за пропуска чужого не-токена")
	}
	if !logs.has("не похож на ip-токен") {
		t.Errorf("нет WARN о пропущенном правиле: %v", logs.lines)
	}
}
