package daemon

// dnshealth_d7fix_test — находки pre-review ноги dns-health (PR 5.01.C,
// ea5b614), фикс-волна D7:
//
//	F1 — ndmSyntaxRejected ловил «system failed»/«invalid» (транзиентный
//	     класс занятого ndm, документирован у ndmExecFailed в daemon.go) как
//	     syntax: latch manageBad на весь процесс убивал само-восстановление
//	     монитора, ветка ndmcFailed была почти недостижима. Syntax-класс —
//	     ТОЛЬКО детерминированный «argument parse error» (поле KN-1810,
//	     error[7405602]).
//	F2 — latch после F1 остаётся детерминированным, но апгрейд прошивки,
//	     починивший форму, не подхватывался до рестарта: медленная
//	     retry-лестница (bootDnsManageBadRetryRounds раундов), успех снимает.
//	F3 — detour-путь (remediateDetourLocked) не проверял manageBad:
//	     отвергнутый bridge-верб переиздавался каждый тик (churn — урок
//	     27.12); теперь тот же гейт + общая лестница; успех моста снимает
//	     пометку симметрично.
//	F7 — remediation не гонит вербы, пока открыто окно деплоя/reinstall
//	     (operationWindowOwns, daemon.go) — раунд пропускается с
//	     log-once-строкой, следующий тик после закрытия.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// F1 красный до фикса: транзиентный «[C] ndm: Cli::Main: system failed»
// (занятый ndm) не должен latch'ить семью manage unsupported. Раунд1 —
// транзиент, раунд2 — успех: план обязан сойтись БЕЗ latch (до фикса —
// вечный latch: гейт не выпускает верб, само-восстановление мертво).
func TestDNSRemediation_SystemFailedIsTransientNotLatched(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
	failed := false
	ndm.reject = func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "ip name-server") && !failed {
			failed = true
			return "[C] ndm: Cli::Main: system failed [0xc1111111]", true
		}
		return "", false
	}
	m := newTestMonitor(t, ups, ndm, healthyProbe)
	m.round() // раунд1: транзиент (занятый ndm) — не syntax
	m.round() // раунд2: успех — дрейф обязан закрыться
	if got := len(ndm.verbs); got != 2 {
		t.Fatalf("transient system failed: за 2 раунда вербов %d, хочу 2 (ретрай каждого раунда; %v) — latch живой до фикса F1", got, ndm.verbs)
	}
	if st := m.statusString(); strings.Contains(st, "manage unsupported") {
		t.Fatalf("транзиент «system failed» latch'нул семью manage unsupported: %q", st)
	}
	if !strings.Contains(ndm.show(), "ip name-server 77.88.8.8") {
		t.Fatalf("плечо не поставлено после транзиента: %q", ndm.show())
	}
}

// F1 парный: «argument parse error [7405602]» — детерминированный
// syntax-класс (поле KN-1810): latch держится, лестница (дефолт
// bootDnsManageBadRetryRounds=10) не выпускает верб в следующих раундах.
func TestDNSRemediation_ParseErrorLatchHoldsAcrossRounds(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
	ndm.reject = func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "ip name-server") {
			return "ndm: Cli::Main: argument parse error [7405602]", true
		}
		return "", false
	}
	m := newTestMonitor(t, ups, ndm, healthyProbe)
	for i := 0; i < 4; i++ {
		m.round()
	}
	n := 0
	for _, v := range ndm.verbs {
		if strings.HasPrefix(v, "ip name-server") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("детерминированный syntax-отказ переиздан %d раз за 4 раунда (хочу ровно 1 — лестница 10): %v", n, ndm.verbs)
	}
	if st := m.statusString(); !strings.Contains(st, "manage unsupported") {
		t.Fatalf("parse error не помечен manage unsupported: %q", st)
	}
}

// newLoggedMonitor — монитор с фейк-ndm и сбором логов (warnOnce-пины).
func newLoggedMonitor(t *testing.T, cfg *model.Config, ndm *healthNDM) (*dnsHealthMonitor, *[]string) {
	t.Helper()
	var logs []string
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) { logs = append(logs, s) })
	m.probeFn = healthyProbe
	m.ndnFn = okNdn
	return m, &logs
}

func countVerbPrefix(verbs []string, pfx string) int {
	n := 0
	for _, v := range verbs {
		if strings.HasPrefix(v, pfx) {
			n++
		}
	}
	return n
}

func countLogLines(logs []string, subs ...string) int {
	n := 0
	for _, l := range logs {
		all := true
		for _, s := range subs {
			if !strings.Contains(l, s) {
				all = false
				break
			}
		}
		if all {
			n++
		}
	}
	return n
}

// setLadder — временная смена сеамa лестницы (pin-test hygiene: restore on cleanup).
func setLadder(t *testing.T, k int) {
	t.Helper()
	old := bootDnsManageBadRetryRounds
	bootDnsManageBadRetryRounds = k
	t.Cleanup(func() { bootDnsManageBadRetryRounds = old })
}

// F2 — retry-лестница: K=3 даёт ровно одну попытку на 3 раунда (между
// попытками — отложенные раунды БЕЗ переиздания), успех попытки снимает
// latch, статус-пометку и обе log-once-щеколды; FAIL-LOUD остаётся
// log-once на эпизод.
func TestDNSRemediation_ManageBadRetryLadder(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}

	t.Run("K=3: попытка раз в 3 раунда, успех снимает latch", func(t *testing.T) {
		setLadder(t, 3)
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		attempt := 0
		ndm.reject = func(cmd string) (string, bool) {
			if !strings.HasPrefix(cmd, "ip name-server") {
				return "", false
			}
			attempt++
			if attempt < 3 { // попытки 1-2 (раунды 1 и 4) — syntax; попытка 3 (раунд 7) — успех
				return "ndm: Cli::Main: argument parse error [7405602]", true
			}
			return "", false
		}
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m, logs := newLoggedMonitor(t, cfg, ndm)
		attempts := map[int]int{1: 1, 4: 2, 7: 3} // раунд-попытка → ожидаемый счёт udp-вербов после него
		last := 0
		for r := 1; r <= 7; r++ {
			m.round()
			want, isAttempt := attempts[r]
			if !isAttempt {
				want = last // отложенный раунд лестницы — счётчик не двигается
			} else {
				last = want
			}
			if got := countVerbPrefix(ndm.verbs, "ip name-server"); got != want {
				t.Fatalf("r%d: udp-вербов %d, хочу %d (%v)", r, got, want, ndm.verbs)
			}
		}
		if st := m.statusString(); strings.Contains(st, "manage unsupported") {
			t.Fatalf("успех лестницы (r7) не снял latch: %q", st)
		}
		if n := countLogLines(*logs, "FAIL-LOUD", "7405602"); n != 1 {
			t.Fatalf("FAIL-LOUD не log-once на эпизод (совпадений %d): %v", n, *logs)
		}
		m.round() // r8: сходимость — новых вербов нет
		if got := countVerbPrefix(ndm.verbs, "ip name-server"); got != 3 {
			t.Fatalf("r8: после сходимости переиздание (%d): %v", got, ndm.verbs)
		}
	})

	t.Run("K=1: попытка каждый раунд, log-once держится", func(t *testing.T) {
		setLadder(t, 1)
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		ndm.reject = func(cmd string) (string, bool) {
			if strings.HasPrefix(cmd, "ip name-server") {
				return "ndm: Cli::Main: argument parse error [7405602]", true
			}
			return "", false
		}
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m, logs := newLoggedMonitor(t, cfg, ndm)
		for i := 0; i < 3; i++ {
			m.round()
		}
		if n := countVerbPrefix(ndm.verbs, "ip name-server"); n != 3 {
			t.Fatalf("K=1: вербов %d, хочу 3 (лестница из 1 раунда = попытка каждый тик): %v", n, ndm.verbs)
		}
		if n := countLogLines(*logs, "FAIL-LOUD", "7405602"); n != 1 {
			t.Fatalf("FAIL-LOUD строка не log-once при K=1 (совпадений %d): %v", n, *logs)
		}
		if st := m.statusString(); !strings.Contains(st, "manage unsupported") {
			t.Fatalf("лестница K=1 не в статусе: %q", st)
		}
	})

	t.Run("дефолт K=10: статус называет лестницу честно", func(t *testing.T) {
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		ndm.reject = func(cmd string) (string, bool) {
			if strings.HasPrefix(cmd, "ip name-server") {
				return "ndm: Cli::Main: argument parse error [7405602]", true
			}
			return "", false
		}
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m, _ := newLoggedMonitor(t, cfg, ndm)
		m.round()
		if st := m.statusString(); !strings.Contains(st, "manage unsupported") || !strings.Contains(st, "каждые 10 раунд") {
			t.Fatalf("статус не описывает лестницу (K=10): %q", st)
		}
	})
}

// F3 — detour-путь: syntax-отказ верба моста latch'ит udp с ОБЩЕЙ лестницей
// (переиздания каждый тик нет), успех моста снимает пометку симметрично.
func TestDNSRemediationDetour_ManageBadGateAndSymmetricClear(t *testing.T) {
	bridgeAdd := model.DNSInboundAddVerb(testBridgeHost)

	t.Run("churn-гейт: отвергнутый bridge-верб не переиздаётся каждый тик", func(t *testing.T) {
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		ndm.reject = func(cmd string) (string, bool) {
			if cmd == bridgeAdd {
				return "ndm: Cli::Main: argument parse error [7405602]", true
			}
			return "", false
		}
		cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: detourUps()}}
		m, logs := newLoggedMonitor(t, cfg, ndm)
		for i := 0; i < 3; i++ {
			m.round()
		}
		if n := countVerbPrefix(ndm.verbs, bridgeAdd); n != 1 {
			t.Fatalf("bridge-верб переиздан %d раза за 3 раунда (хочу 1 — лестница 10): %v", n, ndm.verbs)
		}
		if n := countLogLines(*logs, "FAIL-LOUD", "7405602"); n != 1 {
			t.Fatalf("detour FAIL-LOUD не log-once (%d): %v", n, *logs)
		}
		if st := m.statusString(); !strings.Contains(st, "manage unsupported") || !strings.Contains(st, "udp") {
			t.Fatalf("detour syntax-отказ не в статусе: %q", st)
		}
	})

	t.Run("успех моста снимает udp-пометку симметрично", func(t *testing.T) {
		setLadder(t, 1)
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		attempt := 0
		ndm.reject = func(cmd string) (string, bool) {
			if cmd == bridgeAdd {
				attempt++
				if attempt == 1 {
					return "ndm: Cli::Main: argument parse error [7405602]", true
				}
			}
			return "", false
		}
		cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: detourUps()}}
		m, _ := newLoggedMonitor(t, cfg, ndm)
		m.round() // r1: syntax → latch udp
		if st := m.statusString(); !strings.Contains(st, "manage unsupported") {
			t.Fatalf("r1: latch не выставлен: %q", st)
		}
		m.round() // r2 (K=1): попытка → успех → мост стоит, пометка снята
		if st := m.statusString(); strings.Contains(st, "manage unsupported") {
			t.Fatalf("успех моста не снял udp-пометку (асимметрия): %q", st)
		}
		m.round() // r3: сошлось — новых bridge-вербов нет
		if n := countVerbPrefix(ndm.verbs, bridgeAdd); n != 2 {
			t.Fatalf("bridge-вербов %d, хочу 2 (r1 reject + r2 success, r3 тишина): %v", n, ndm.verbs)
		}
	})
}

// F7 — открытое окно деплоя/reinstall: remediation не гонит вербы; раунд
// пропускается с log-once-строкой; после закрытия следующий тик работает.
// Прод- wiring пинен через dnsHealthStateDir(cfg.SourcePath) + живой штамп
// deploy.epoch (тот же файл/парсер/TTL, что Daemon.deployInFlight).
func TestDNSRemediation_OperationWindowSkipsRound(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}

	t.Run("живой deploy.epoch → 0 вербов, после снятия — пошло", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("dns: {}\n"), 0644); err != nil {
			t.Fatal(err)
		}
		epoch := filepath.Join(dir, "deploy.epoch")
		if err := os.WriteFile(epoch, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0644); err != nil {
			t.Fatal(err)
		}
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		cfg := &model.Config{SourcePath: filepath.Join(dir, "config.yaml"), DNS: model.DNS{Upstreams: ups}}
		m, logs := newLoggedMonitor(t, cfg, ndm)
		m.round() // окно открыто — ни одного ndm-вызова кроме seams проб
		if len(ndm.verbs) != 0 {
			t.Fatalf("окно деплоя живое, но вербы исполнялись: %v", ndm.verbs)
		}
		m.round()
		if len(ndm.verbs) != 0 {
			t.Fatalf("второй тик в окне: вербы исполнялись: %v", ndm.verbs)
		}
		if n := countLogLines(*logs, "окно операции"); n != 1 {
			t.Fatalf("skip-строка окна не log-once (совпадений %d): %v", n, *logs)
		}
		if err := os.Remove(epoch); err != nil {
			t.Fatal(err)
		}
		m.round() // окно закрыто — реконсилиация пошла
		if !containsID(ndm.verbs, "ip name-server 77.88.8.8") {
			t.Fatalf("после закрытия окна план не пошёл: %v", ndm.verbs)
		}
	})

	t.Run("протухший штамп (TTL) — окно закрыто, вербы идут", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("dns: {}\n"), 0644); err != nil {
			t.Fatal(err)
		}
		stale := time.Now().Add(-deployInFlightWindow - time.Second).Unix()
		if err := os.WriteFile(filepath.Join(dir, "deploy.epoch"), []byte(strconv.FormatInt(stale, 10)), 0644); err != nil {
			t.Fatal(err)
		}
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		cfg := &model.Config{SourcePath: filepath.Join(dir, "config.yaml"), DNS: model.DNS{Upstreams: ups}}
		m, _ := newLoggedMonitor(t, cfg, ndm)
		m.round()
		if !containsID(ndm.verbs, "ip name-server 77.88.8.8") {
			t.Fatalf("протухший deploy.epoch не закрыл окно (вербов 0): %v", ndm.verbs)
		}
	})
}

// F7 зеркало — fileOperationWindowProbe обязан повторять семантику
// Daemon.operationWindowOwns (deployInFlight + reinstallWindowLive) по тем же
// штампам: живой/протухший/мусорный deploy.epoch; strict/legacy/битый/протухший
// reinstall.window (fail-closed на живом/битом, как оригинал).
func TestDNSRemediation_WindowProbeMirrorsStamps(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	probe := fileOperationWindowProbe(dir)
	w := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	rm := func(name string) {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	if _, owns := probe(); owns {
		t.Fatal("пустой каталог: окно мнимое")
	}
	w("deploy.epoch", strconv.FormatInt(now, 10))
	if who, owns := probe(); !owns || !strings.Contains(who, "deploy.epoch") {
		t.Fatalf("живой deploy.epoch не виден: %q %v", who, owns)
	}
	w("deploy.epoch", strconv.FormatInt(now-600, 10)) // > TTL 270s
	if _, owns := probe(); owns {
		t.Fatal("протухший deploy.epoch считается живым")
	}
	w("deploy.epoch", "не-число")
	if _, owns := probe(); owns { // deployInFlight: мусор = НЕ окно (паритет с оригиналом)
		t.Fatal("мусорный deploy.epoch latch'ит окно (deployInFlight так не делает)")
	}
	rm("deploy.epoch")

	w("reinstall.window", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/var/rollback/blue.tgz", now))
	if who, owns := probe(); !owns || !strings.Contains(who, "reinstall") {
		t.Fatalf("живой strict reinstall.window не виден: %q %v", who, owns)
	}
	rm("reinstall.window")
	w("reinstall.window", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/var/rollback/blue.tgz", now-int64(reinstallSurvivorTTL.Seconds())-1))
	if _, owns := probe(); owns {
		t.Fatal("протухший strict reinstall.window считается живым")
	}
	rm("reinstall.window")
	w("reinstall.window", fmt.Sprintf("opened=%d\nop=reinstall", now)) // legacy: только opened+op
	if who, owns := probe(); !owns || !strings.Contains(who, "LEGACY") {
		t.Fatalf("живой legacy-штамп не виден: %q %v", who, owns)
	}
	w("reinstall.window", "total junk {{{") // чужая/битая форма → fail-closed = окно живо
	if who, owns := probe(); !owns || !strings.Contains(who, "битой формы") {
		t.Fatalf("битый reinstall.window не fail-closed: %q %v", who, owns)
	}
}

// ---- фикс-волна 4A security F9 (+ аддендум quality): единый источник
// каталога штампов для зонда окна dns-health ----

// TestDNSHealth_WindowStateDirSingleSource — prod-wiring равенство путей:
// windowStateDir, deployEpochPath, reinstallWindowStampPath и зонд
// растут из ОДНОГО каталога dir(intentFile()) (гард survivor и monitorный
// зонд не могут «видеть разные окна»).
func TestDNSHealth_WindowStateDirSingleSource(t *testing.T) {
	d, _ := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	if got := d.windowStateDir(); got != dir {
		t.Fatalf("windowStateDir=%q, хочу dir(intentFile)=%q", got, dir)
	}
	if got := filepath.Dir(d.deployEpochPath()); got != dir {
		t.Errorf("deploy.epoch вне каталога штампов: %q", got)
	}
	if got := filepath.Dir(d.reinstallWindowStampPath()); got != dir {
		t.Errorf("reinstall.window вне каталога штампов: %q", got)
	}
	// сам зонд — из того же каталога: живой epoch здесь обязан видеться
	epoch := filepath.Join(dir, "deploy.epoch")
	if err := os.WriteFile(epoch, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o644); err != nil {
		t.Fatal(err)
	}
	if who, owns := d.dnsHealthWindowProbe()(); !owns || !strings.Contains(who, "deploy.epoch") {
		t.Fatalf("зонд от windowStateDir не увидел живой штамп: %q %v", who, owns)
	}
}

// TestDNSHealth_WindowProbeProdWiringNotCfgDir — функциональный пин
// прод-проводки: dnsHealthStart обязан перезаписать зонд на КАТАЛОГ ШТАМПОВ
// ДЕМОНА. Разведённые каталоги (конфиг ≠ штампы): живой штамп в каталоге
// демона = окно; живой штамп ТОЛЬКО в каталоге конфига = окна нет
// (до фикса зонд читал cfg-каталог и на роутере с непривычным
// SourcePath смотрел бы не туда).
func TestDNSHealth_WindowProbeProdWiringNotCfgDir(t *testing.T) {
	daemonDir, cfgDir := t.TempDir(), t.TempDir()
	d, _ := testDaemon(t, "203.0.113.10")
	d.intentPath = filepath.Join(daemonDir, "intent")
	d.cfg.SourcePath = filepath.Join(cfgDir, "kgate.yaml")
	d.cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}

	// живой deploy.epoch только в каталоге конфига — зонд старта не должен
	// на него реагировать
	if err := os.WriteFile(filepath.Join(cfgDir, "deploy.epoch"), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o644); err != nil {
		t.Fatal(err)
	}
	d.dnsHealthStart(func(string) {})
	t.Cleanup(d.dnsH.stop)
	if _, owns := d.dnsH.windowOwnsFn(); owns {
		t.Fatal("зонд читает каталог конфига, а не каталог штампов демона (F9 разъехался)")
	}
	// живой штамп в каталоге демона — окно видно немедленно (тот же зонд)
	if err := os.WriteFile(filepath.Join(daemonDir, "reinstall.window"), []byte(fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/b\n", time.Now().Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	if who, owns := d.dnsH.windowOwnsFn(); !owns || !strings.Contains(who, "reinstall") {
		t.Fatalf("штамп в каталоге демона не увиден зондом: %q %v", who, owns)
	}
}

// TestDNSHealth_WindowProbeWiringShape — source-pin: dnsHealthStart вызывает
// dnsHealthWindowProbe (исключает молчаливый возврат к конструкторному
// cfg-фолбэку; прецедент структурного пина deploy_substate_test.go).
func TestDNSHealth_WindowProbeWiringShape(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "func (d *Daemon) dnsHealthStart(")
	if i < 0 {
		t.Fatal("dnsHealthStart не найдена")
	}
	body := s[i:]
	if j := strings.Index(body, "\nfunc "); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "dnsHealthWindowProbe()") {
		t.Fatal("dnsHealthStart больше не переподключает зонд окна к каталогу штампов демона (F9)")
	}
}
