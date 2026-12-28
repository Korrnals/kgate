package daemon

// Тесты no-masquerade LAN-src исключения на utkg (v1.18.10, волна L2,
// exit_nat.go). Полевое доказательство M1 деплоя v1.18.9 (23.12): нога C
// проложена верно (ip-rule 96/97 + /32-гранулы), но ndm маскарадит LAN-src
// на utkg в 10.54.1.1 — clash-connections несут src 10.54.1.1/127.0.0.1,
// гранулы реальный src не матчат, живой RU-egress ноутбука = NL вместо
// cloud.ru. Фикс: исключение ДО маскарада — цепочка KGEXITNAT на позиции 1
// nat POSTROUTING, вооружается ТЕМ ЖЕ единым резолвом (resolveExitDeviceHosts
// → Devices[].RUExit): исключение ⟺ гранула ⟺ ip-rule 96/97.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
	"kgate/internal/ruexit"
)

// ---- рендер: исключение для exit-src и НИЧЕГО для прочего LAN ----

func TestExitNatScript_ExceptionOnlyForExitSrc(t *testing.T) {
	script := exitNatScript([]string{"192.168.1.51", "192.168.1.7"})
	// приглушены только идемпотентные пробы; -F/-A/-I несут маркеры KGATE_FAIL
	assertProbeOnlySilencing(t, script, "KGEXITNAT", false)
	for _, frag := range []string{
		"-N " + exitNatChain + " 2>/dev/null",
		"-F " + exitNatChain + ` || echo "KGATE_FAIL:`,
		// per-device исключение: ACCEPT в nat = src не переписывается
		"-A " + exitNatChain + " -s 192.168.1.51/32 -o " + tunIfaceName + " -j ACCEPT",
		"-A " + exitNatChain + " -s 192.168.1.7/32 -o " + tunIfaceName + " -j ACCEPT",
		// jump ДО маскарада ndm: -D проба + -I на позицию 1 (дисциплина SBREDIRECT)
		"-t nat -D POSTROUTING -j " + exitNatChain + " 2>/dev/null",
		"-t nat -I POSTROUTING 1 -j " + exitNatChain + ` || echo "KGATE_FAIL:`,
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("apply-скрипт: нет %q", frag)
		}
	}
	// позиция 1 ставится ПОСЛЕ наполнения цепочки (порядок вербов в скрипте)
	if i := strings.Index(script, "-A "+exitNatChain+" -s "); i >= 0 {
		if j := strings.Index(script, "-I POSTROUTING 1"); j < i {
			t.Error("jump в POSTROUTING ставится до наполнения цепочки")
		}
	}
	// прочий LAN исключения НЕ получает: ни сегментная подсеть, ни чужие
	// устройства; маскарад kgate не рендерит вовсе (nat ndm не тронут)
	for _, bad := range []string{"192.168.1.0/24", "192.168.1.50", "MASQUERADE", "-j SNAT", "-j NETMAP"} {
		if strings.Contains(script, bad) {
			t.Errorf("apply-скрипт несёт %q — исключение per-device, маскарад не собственность kgate", bad)
		}
	}
	// детерминизм: тот же вход → байт-в-байт тот же скрипт (перезакладка тиком)
	if again := exitNatScript([]string{"192.168.1.51", "192.168.1.7"}); again != script {
		t.Error("apply×2 дал разные скрипты")
	}
}

func TestExitNatRemoveScript_ProbesOnly(t *testing.T) {
	rm := exitNatRemoveScript()
	assertProbeOnlySilencing(t, rm, "exitnat-remove", true)
	for _, frag := range []string{
		"-t nat -D POSTROUTING -j " + exitNatChain + " 2>/dev/null",
		"-t nat -F " + exitNatChain + " 2>/dev/null",
		"-t nat -X " + exitNatChain + " 2>/dev/null",
		"echo exitnat-removed",
	} {
		if !strings.Contains(rm, frag) {
			t.Errorf("remove-скрипт: нет %q", frag)
		}
	}
	if strings.Contains(rm, "KGATE_FAIL") {
		t.Error("remove-скрипт: маркеры отказа на идемпотентных пробах — шум ложных отказов")
	}
	// rollback/downgrade потребители несут снятие той же цепочки: nat-артефакт
	// tun-эпохи переживает kill -9, как kill-цепочки (killswitchRemoveScript)
	full := killswitchRemoveScript()
	for _, frag := range []string{
		"-t nat -D POSTROUTING -j " + exitNatChain + " 2>/dev/null",
		"-t nat -X " + exitNatChain + " 2>/dev/null",
	} {
		if !strings.Contains(full, frag) {
			t.Errorf("killswitchRemoveScript: нет %q (rollback/downgrade оставил бы nat-призрак)", frag)
		}
	}
}

// ---- единый резолв: off / пустой список / не-v4 → исключения нет ----

func TestExitNatIPs_SingleResolveInvariant(t *testing.T) {
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"phone"}
	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("валидный список не должен шуметь: %v", warns)
	}
	logs := &logcap{}
	ips := d.exitNatIPs(logs.add, segs)
	if len(ips) != 1 || ips[0] != "192.168.1.51" {
		t.Fatalf("набор исключения = %v, хочу [192.168.1.51] (/32 exit-устройства из единого резолва)", ips)
	}
	// инвариант ноги C: тот же резолв, что ставит RUExit-флаг гранулы —
	// устройство вне списка исключения не получает
	for _, seg := range segs {
		for _, dev := range seg.Devices {
			if dev.IP == "192.168.1.50" && dev.RUExit {
				t.Error("устройство вне списка получило RUExit-флаг — исключение утечёт за пределы списка")
			}
		}
	}

	// off перекрывает список (RUExit-флаг не ставится — гранул нет, исключения нет)
	d.cfg.Subscription.RUExit.Enabled = false
	segs, _, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв off: %v", err)
	}
	if ips := d.exitNatIPs(logs.add, segs); len(ips) != 0 {
		t.Errorf("off вооружает исключение %v — запрещено (off = правил нет независимо от списка)", ips)
	}

	// пустой список при on — тот же ноль (типичный ландшафт владельца)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = nil
	segs, _, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв empty: %v", err)
	}
	if ips := d.exitNatIPs(logs.add, segs); len(ips) != 0 {
		t.Errorf("пустой список вооружает исключение %v", ips)
	}
}

// Граница: не-v4 хост списка — громкая строка (log-once), исключения нет
// (v4-only, симметрично правилам 96/97 и /32-форме гранул ноги C).
func TestExitNatIPs_V6HostLoudSkip(t *testing.T) {
	hotspot6 := strings.Replace(hotspotRender, "ip: 192.168.1.51", "ip: fd72:1a2b:c3d4::51", 1)
	d := testTunDaemon(t, hotspot6, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"phone"}
	segs, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspot6))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	logs := &logcap{}
	if ips := d.exitNatIPs(logs.add, segs); len(ips) != 0 {
		t.Errorf("не-v4 хост попал в nat-исключение: %v", ips)
	}
	if !logs.has("не v4") || !logs.has("fd72:1a2b:c3d4::51") {
		t.Fatalf("нет громкой строки о не-v4 хосте (молчаливый пропуск запрещён): %v", logs.lines)
	}
	// log-once per состояние: повторный проход не штормит
	d.exitNatIPs(logs.add, segs)
	if c := logs.count("не v4"); c != 1 {
		t.Errorf("строк не-v4 %d, хочу 1 (log-once): %v", c, logs.lines)
	}
}

// ---- полный тик: исключение ⟺ гранула, roundtrip arm→off→arm ----

// exitNatScenario — драйвер полного тика с RU-сеамами ruTickScenario, но с
// доступом к скриптам shRun (нужны ассерты nat-вербов).
func exitNatScenario(t *testing.T) (*Daemon, *logcap, string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0o600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)
	d, logs, scripts := tunTickDriver(t, cfgFile)
	d.ruDirectArm()
	d.ruIfaceList = func() []string { return []string{"ppp0"} }
	d.ruIfaceProbe = func(string) (bool, string) { return true, "" }
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	d.cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443/"
	d.refreshRUDirect(func(string) {})
	m := &ruFailoverMonitor{logger: logs.add, stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.target = ruExitTag
	m.mu.Unlock()
	d.ruFO = m
	return d, logs, cfgFile, scripts
}

func countScripts(scripts []string, frag string) int {
	n := 0
	for _, s := range scripts {
		if strings.Contains(s, frag) {
			n++
		}
	}
	return n
}

func TestExitNat_TickArmMatchesGranuleRoundtrip(t *testing.T) {
	d, logs, cfgFile, scripts := exitNatScenario(t)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pc"}

	d.tunTick(logs.add)

	// исключение вооружено: /32 списка + jump на позицию 1 (до маскарада ndm)
	if n := countScripts(*scripts, "-t nat -A "+exitNatChain); n != 1 {
		t.Fatalf("apply-скриптов KGEXITNAT %d, хочу 1: %v", n, *scripts)
	}
	apply := (*scripts)[len(*scripts)-1]
	for _, s := range *scripts {
		if strings.Contains(s, "-t nat -A "+exitNatChain) {
			apply = s
		}
	}
	if !strings.Contains(apply, "-s 192.168.1.50/32 -o "+tunIfaceName+" -j ACCEPT") {
		t.Errorf("исключение не несёт /32 exit-устройства: %s", apply)
	}
	if !strings.Contains(apply, "-I POSTROUTING 1 -j "+exitNatChain) {
		t.Errorf("нет jump на позицию 1 nat POSTROUTING: %s", apply)
	}
	if !d.exitNatArmed {
		t.Error("exitNatArmed не взведён после армирования")
	}
	// сигнатура сошлась с первого раза — sig2-шума нет
	if logs.has("НЕ сошлась после пере-apply") {
		t.Errorf("ложный sig2: %v", logs.lines)
	}
	// ИНВАРИАНТ ноги C: гранула в применённом конфиге таргетит ТОТ ЖЕ реальный
	// src, что исключение (регресс granule-real-src + exception ⟺ granule)
	rules := geoRulesWithSource(t, cfgFile)
	if _, ok := geoTarget(rules, "192.168.1.50/32"); !ok {
		t.Fatalf("гранула реального src не собрана: %+v; логи: %v", rules, logs.lines)
	}
	if strings.Contains(apply, "192.168.1.0/24") || strings.Contains(apply, "192.168.1.51") {
		t.Errorf("исключение утёк за пределы списка (сегмент/чужое устройство): %s", apply)
	}

	// перезакладка КАЖДЫЙ тик (ndm затирает nat): второй тик — снова apply
	d.tunTick(logs.add)
	if n := countScripts(*scripts, "-t nat -A "+exitNatChain); n != 2 {
		t.Errorf("перезакладок %d после двух тиков, хочу 2 (каждый тик)", n)
	}

	// off → снятие + громкая строка перехода + armed=false (roundtrip, часть 1)
	d.cfg.Subscription.RUExit.Enabled = false
	d.tunTick(logs.add)
	if n := countScripts(*scripts, "-t nat -X "+exitNatChain); n != 1 {
		t.Errorf("remove-скриптов %d, хочу 1 (off снимает исключение)", n)
	}
	if !logs.has("no-masquerade исключение снято") {
		t.Errorf("нет громкой строки снятия: %v", logs.lines)
	}
	if d.exitNatArmed {
		t.Error("armed пережил off — снятие повторилось бы вечно")
	}

	// типичный ландшафт: последующие off-тики — НОЛЬ вербов nat (Once израсходован)
	mark := len(*scripts)
	d.tunTick(logs.add)
	for _, s := range (*scripts)[mark:] {
		if strings.Contains(s, exitNatChain) {
			t.Errorf("off-тик без призрака трогает nat: %s", s)
		}
	}

	// roundtrip, часть 2: обратно on → повторное армирование тем же /32
	d.cfg.Subscription.RUExit.Enabled = true
	d.tunTick(logs.add)
	if n := countScripts(*scripts, "-t nat -A "+exitNatChain); n < 3 {
		t.Errorf("повторного армирования после roundtrip нет (apply-скриптов %d)", n)
	}
	if !d.exitNatArmed {
		t.Error("armed не взведён после повторного включения")
	}
}

// Призрак после рестарта демона: цепочка переживает kill -9 в iptables,
// in-memory флаг — нет. Первый же тик с пустым списком обязан снять призрак
// (одноразовая проба), дальше — ноль вербов.
func TestExitNat_GhostTeardownAfterRestart(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0o600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)
	d, logs, scripts := tunTickDriver(t, cfgFile)
	// фейк nat-состояния: цепочка ЖИВА с прошлой жизни демона (kill -9),
	// список в текущем конфиге пуст — «рестарт» с призраком
	live := []string{"-A " + exitNatChain + " -s 192.168.1.50/32 -o " + tunIfaceName + " -j ACCEPT"}
	prev := d.shRunFn
	d.shRunFn = func(script string) string {
		if strings.Contains(script, "-S "+exitNatChain) {
			if len(live) == 0 {
				return "ERR(iptables: No chain/target/match by that name)"
			}
			return strings.Join(live, "\n")
		}
		if strings.Contains(script, "exitnat-removed") {
			live = nil
			return "exitnat-removed"
		}
		return prev(script)
	}

	d.tunTick(logs.add) // типичный ландшафт: RU-exit выключен, список пуст
	if len(live) != 0 {
		t.Fatal("призрак KGEXITNAT пережил рестарт: цепочка не снята")
	}
	if !logs.has("no-masquerade исключение снято") {
		t.Errorf("нет громкой строки снятия призрака: %v", logs.lines)
	}
	if d.exitNatArmed {
		t.Error("armed остался взведённым после снятия призрака")
	}
	// второй тик — ноль verбов nat (Once израсходован, призрака нет)
	mark := countScripts(*scripts, exitNatChain)
	d.tunTick(logs.add)
	if n := countScripts(*scripts, exitNatChain); n != mark {
		t.Errorf("повторный тик дал +%d nat-вербов (zero-op нарушен)", n-mark)
	}
}

// Отказная мода: ndm снёс цепочку сразу после apply (проба не видит её) —
// ровно один пере-apply внутри тика + громкая строка; armed взведён даже при
// отказе (снятие при опустошении списка обязательно).
func TestExitNat_SigFailReapplyLoud(t *testing.T) {
	d, logs, _, scripts := exitNatScenario(t)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pc"}
	prev := d.shRunFn
	d.shRunFn = func(script string) string {
		if strings.Contains(script, "-S "+exitNatChain) {
			return "ERR(iptables: No chain/target/match by that name)" // ndm затёр nat
		}
		return prev(script)
	}
	d.tunTick(logs.add)
	if n := countScripts(*scripts, "-t nat -A "+exitNatChain); n != 2 {
		t.Errorf("apply-скриптов %d, хочу 2 (сигнатура не сошлась → один пере-apply): %v", n, *scripts)
	}
	if !logs.has("НЕ сошлась после пере-apply") {
		t.Errorf("нет громкой строки sig2 (состояние не доверяется до зелёной сигнатуры): %v", logs.lines)
	}
	if !d.exitNatArmed {
		t.Error("armed не взведён при отказавшем apply — снятие при опустошении списка было бы пропущено")
	}
}

// Downgrade-призрак (легаси-конфиг после kill -9 в tun-режиме): nat-цепочка
// KGEXITNAT переживает смерть демона так же, как kill-цепочки; даже когда
// filter-цепочек и INPUT-accept уже нет, ОДИН nat-призрак обязан поднять
// downgrade-уборку и снять её (killswitchRemoveScript несёт nat-вербы).
func TestRouteEngineDowngrade_ExitNatGhostOnly(t *testing.T) {
	g := &ksGhostTables{
		natChain: []string{"-N " + exitNatChain, "-A " + exitNatChain + " -s 192.168.1.50/32 -o " + tunIfaceName + " -j ACCEPT"},
	}
	logs := &logcap{}
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block) // легаси: segments пуст
	e := &routeEngine{cfg: cfg, transport: newFakeTransport(), run: g.run, warned: map[string]bool{}}

	for i := 0; i < ksGhostConfirmTicks; i++ {
		e.rebuild(logs.add) // E1: снос только после подтверждения N тиками
	}

	g.mu.Lock()
	nat, runs := append([]string(nil), g.natChain...), g.removeRuns
	g.mu.Unlock()
	if len(nat) != 0 {
		t.Errorf("nat-призрак KGEXITNAT не снят в downgrade: %v", nat)
	}
	if runs != 1 {
		t.Errorf("прогонов removal %d, хочу ровно 1", runs)
	}
	if !logs.has("сняты подтверждённые kill-призраки") {
		t.Errorf("нет честного лога снятия: %v", logs.lines)
	}

	// повторный тик — zero-op (призрака больше нет, log-once не шумит)
	logs.lines = nil
	e.rebuild(logs.add)
	g.mu.Lock()
	runs = g.removeRuns
	g.mu.Unlock()
	if runs != 1 {
		t.Errorf("повторный тик дал +%d прогонов removal (zero-op нарушен)", runs-1)
	}
	if len(logs.lines) != 0 {
		t.Errorf("повторный тик зашумел: %v", logs.lines)
	}
}
