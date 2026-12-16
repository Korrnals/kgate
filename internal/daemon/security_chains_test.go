package daemon

// security_chains_test — контент-ассерты скриптов KILLSWITCH4/6 (kgate-009,
// ADR-0002 п.6b/8/3): наличие лимитов, REJECT-with, позиция FORWARD,
// идемпотентность apply×2 и дисциплина 2>/dev/null (глушатся только пробы).
// kgate-014: kill-направление слоя (b) — ACCEPT -o utkg + REJECT -o WAN
// с исключением ndm-fwmark (discovery в routes_discovery_test.go).

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

func ksSegs() []tunSegmentInput {
	return []tunSegmentInput{
		{Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"}, CIDR6s: []string{"fd72:1a2b::/64"},
			IPv6: model.IPv6Tunnel, Protocols: "all", Split: "geo", RU: "direct"},
		{Name: "Guest", Iface: "Bridge2", CIDR4s: []string{"192.168.2.0/24"},
			IPv6: model.IPv6Block, Protocols: "all", Split: "geo", RU: "direct"},
	}
}

// ksKillInput — канонический kill-вход тестов: WAN опознан (eth3), одна
// ndm-марка из discovery, kill_switch=strict (слоя (b) REJECT активен).
func ksKillInput() ksKill {
	return ksKill{Wan: "eth3", Marks: []string{"0x7000000"}, Strict: true}
}

// assertProbeOnlySilencing — ADR-0002 п.8: в скрипте могут быть приглушены
// ТОЛЬКО идемпотентные пробы (-N существующей цепочки, -D/-C/-X снятия
// отсутствующего правила; -F — только в remove-скрипте, где flush
// возможно-отсутствующей цепочки тоже проба); мутирующие вербы (-F/-A/-I)
// apply-скриптов — громкие.
func assertProbeOnlySilencing(t *testing.T, script, label string, allowFlushProbe bool) {
	t.Helper()
	for _, line := range strings.Split(script, "\n") {
		if !strings.Contains(line, "2>/dev/null") {
			continue
		}
		probe := strings.Contains(line, " -N ") || strings.Contains(line, " -D ") ||
			strings.Contains(line, " -C ") || strings.Contains(line, " -X ")
		if !probe && allowFlushProbe && strings.Contains(line, " -F ") {
			probe = true
		}
		if !probe {
			t.Errorf("%s: приглушён МУТИРУЮЩИЙ верб (не проба): %q", label, line)
		}
	}
}

func TestKillswitchScript4_Content(t *testing.T) {
	script := killswitchScript4(ksSegs(), ksKillInput(), true)
	assertProbeOnlySilencing(t, script, "KILLSWITCH4", false)

	for _, frag := range []string{
		// probe + детерминированная позиция: ПЕРЕД ndm-цепочками, каждый тик;
		// мутирующий -F несёт маркер отказа (каскад P1)
		"-N KILLSWITCH4 2>/dev/null",
		`-F KILLSWITCH4 || echo "KGATE_FAIL:`,
		"-D FORWARD -j KILLSWITCH4 2>/dev/null",
		`-I FORWARD 1 -j KILLSWITCH4 || echo "KGATE_FAIL:`,
		// лимиты ADR-0002 п.8: hashlimit per-srcip (new conns), connlimit mask 32, icmp limit
		"--icmp-type echo-request -m hashlimit --hashlimit-above 30/second",
		"--hashlimit-srcip-mask 32",
		"--connlimit-above 256 --connlimit-mask 32",
		// clamp-mss-to-pmtu на tun-интерфейсе, оба направления
		"-o utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-i utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		// INPUT-accept tun data-path (поле 16.12, M1): -D проба + -I мутант
		// с маркером; без порта — слушатель system-стека эфемерный
		"-D INPUT -i utkg -j ACCEPT 2>/dev/null",
		`-I INPUT 1 -i utkg -j ACCEPT || echo "KGATE_FAIL:`,
		// честный вербальный статус nf_conntrack (sysctl на 4.9-ndm не гарантирован)
		"nf_conntrack.max=not-applied",
		// оба сегмента
		"-s 192.168.1.0/24",
		"-s 192.168.2.0/24",
		// kill-слой (b) (kgate-014): ACCEPT живого туннеля и REJECT WAN-egress
		// для той же подсети (kgate-014: ADR-0002 п.6b слой b)
		"-s 192.168.1.0/24 -o utkg -j ACCEPT",
		"-s 192.168.1.0/24 -o eth3 -m mark ! --mark 0x7000000 -j REJECT --reject-with icmp-host-prohibited",
		"-s 192.168.2.0/24 -o utkg -j ACCEPT",
		"-s 192.168.2.0/24 -o eth3 -m mark ! --mark 0x7000000 -j REJECT --reject-with icmp-host-prohibited",
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("KILLSWITCH4: нет фрагмента %q", frag)
		}
	}
	// kill-пара per сегмент: ACCEPT-ветка строго раньше REJECT-ветки
	for _, seg := range []string{"192.168.1.0/24", "192.168.2.0/24"} {
		accept := strings.Index(script, "-s "+seg+" -o utkg -j ACCEPT")
		reject := strings.Index(script, "-s "+seg+" -o eth3 -m mark")
		if accept < 0 || reject < 0 || accept > reject {
			t.Errorf("KILLSWITCH4 %s: kill-REJECT (idx %d) обязан стоять после ACCEPT-ветки (idx %d)", seg, reject, accept)
		}
	}
	// clamp-mss стоит раньше терминального ACCEPT (иначе SYN минует clamp — MTU-чёрная дыра)
	if clamp := strings.Index(script, "-j TCPMSS"); clamp < 0 || clamp > strings.Index(script, "-o utkg -j ACCEPT") {
		t.Error("KILLSWITCH4: clamp-mss обязан стоять раньше kill-ACCEPT")
	}
	// честный статус kill-слоя в echo
	if !strings.Contains(script, `killswitch4-applied kill-wan=eth3 ndm-marks=1`) {
		t.Error("KILLSWITCH4: echo не отражает kill-слой (b)")
	}
}

func TestKillswitchScript6_FailFastBlock(t *testing.T) {
	script := killswitchScript6(ksSegs(), ksKillInput())
	assertProbeOnlySilencing(t, script, "KILLSWITCH6", false)

	for _, frag := range []string{
		// fail-fast v6-блок (ADR-0002 п.3): REJECT, не тихий дроп
		"-i Bridge2 -j REJECT --reject-with icmp6-adm-prohibited",
		"-I FORWARD 1 -j KILLSWITCH6",
		// лимиты по source-subnet; NDP не задет (лимит только echo-request)
		"-p ipv6-icmp --icmpv6-type echo-request",
		"--hashlimit-name kgate_ks6_tcp",
		"-s fd72:1a2b::/64",
		"nf_conntrack.max=not-applied",
		// kill-слой (b) только для tunnel-сегмента с префиксом
		"-s fd72:1a2b::/64 -o utkg -j ACCEPT",
		"-s fd72:1a2b::/64 -o eth3 -m mark ! --mark 0x7000000 -j REJECT --reject-with icmp6-adm-prohibited",
		// v6-симметрия INPUT-accept (поле 16.12): utkg несёт и v6 адрес;
		// accept спит (v6-форвард убит таблицей 5404), поверхность консистентна
		`ip6tables -t filter -I INPUT 1 -i utkg -j ACCEPT || echo "KGATE_FAIL:`,
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("KILLSWITCH6: нет фрагмента %q", frag)
		}
	}
	// семейства не перепутаны: ip6tables-скрипт не несёт v4-верб INPUT и наоборот
	if strings.Contains(script, "/opt/sbin/iptables -t filter -I INPUT") {
		t.Error("KILLSWITCH6: INPUT-accept построен v4-бином ip6tables-скриптом")
	}
	// tunnel-сегмент block-правила не имеет
	if strings.Contains(script, "-i Bridge0 -j REJECT") {
		t.Error("EffectiveIPv6=tunnel сегмент получил fail-fast блок — ошибка матрицы")
	}
	// блок стоит в цепочке РАНЬШЕ лимитов (block wins)
	blockIdx := strings.Index(script, "-i Bridge2 -j REJECT")
	limitIdx := strings.Index(script, "--icmpv6-type echo-request")
	if blockIdx < 0 || limitIdx < 0 || blockIdx > limitIdx {
		t.Errorf("fail-fast блок (idx %d) обязан стоять раньше лимитов (idx %d)", blockIdx, limitIdx)
	}
	// block-сегмент (Guest, без префикса) v6-kill-вербов не получает
	if strings.Contains(script, "192.168.2.0/24 -o utkg") || strings.Contains(script, "192.168.2.0/24 -o eth3") {
		t.Error("KILLSWITCH6: block-сегмент получил kill-вербы слоя (b) — он уже убит -i REJECT")
	}
}

// TestKillswitchKill_FwmarkExclusion — исключение ndm-fwmark (kgate-014):
// каждая марка discovery — свой negated -m mark в REJECT-вербе; пустой
// discovery → вербы без mark-матча (fail-closed: исключение пустое).
func TestKillswitchKill_FwmarkExclusion(t *testing.T) {
	segs := ksSegs()
	kill := ksKill{Wan: "eth3", Marks: []string{"0x7100000", "0x7000000"}, Strict: true}
	script := killswitchScript4(segs, kill, true)
	for _, mark := range []string{"0x7000000", "0x7100000"} {
		if !strings.Contains(script, "-m mark ! --mark "+mark) {
			t.Errorf("марка %s не попала в kill-REJECT", mark)
		}
	}
	// полное исключение прилетает в верб целиком (обе марки одним фрагментом)
	if !strings.Contains(script, "-s 192.168.1.0/24 -o eth3"+markExclusion(kill.Marks)+
		" -j REJECT --reject-with icmp-host-prohibited") {
		t.Error("kill-REJECT не содержит полное fwmark-исключение")
	}
	// марки отсортированы — детерминизм скрипта независимо от порядка discovery
	if strings.Index(script, "! --mark 0x7000000") > strings.Index(script, "! --mark 0x7100000") {
		t.Error("марки не отсортированы — скрипт недетерминирован по порядку discovery")
	}

	// пустой discovery: REJECT-вербы БЕЗ mark-матча (перекроют и NO-VPN —
	// это и есть fail-closed контракт; WARN у вызывающего, killInput-тест)
	empty := killswitchScript4(segs, ksKill{Wan: "eth3", Strict: true}, true)
	if strings.Contains(empty, "-m mark") {
		t.Error("пустой discovery дал mark-матч — выдуманное значение недопустимо")
	}
	if !strings.Contains(empty, "-s 192.168.1.0/24 -o eth3 -j REJECT --reject-with icmp-host-prohibited") {
		t.Error("пустой discovery потерял kill-REJECT")
	}
}

// TestKillswitchKill_WanDegraded — WAN не опознан/равен tun/не-токен:
// kill-REJECT не генерится (aim-верб строить нельзя), ACCEPT-ветка живого
// туннеля остаётся, echo честно говорит none; лимиты (DoS-гард) целы.
func TestKillswitchKill_WanDegraded(t *testing.T) {
	segs := ksSegs()
	for _, kill := range []ksKill{{Wan: "", Strict: true}, {Wan: tunIfaceName, Strict: true}, {Wan: "eth 3", Strict: true}} {
		script := killswitchScript4(segs, kill, true)
		if strings.Contains(script, "--reject-with "+ksRejectHost4) {
			t.Errorf("Wan=%q: kill-REJECT построен при деградированном aim", kill.Wan)
		}
		if !strings.Contains(script, "-s 192.168.1.0/24 -o utkg -j ACCEPT") {
			t.Errorf("Wan=%q: ACCEPT-ветка живого туннеля потеряна", kill.Wan)
		}
		if !strings.Contains(script, "killswitch4-applied kill-wan=none") {
			t.Errorf("Wan=%q: echo не показал деградацию (kill-wan=none)", kill.Wan)
		}
	}
	// деградация kill-слоя не задевает лимитные REJECT (DoS-гард цел)
	script := killswitchScript4(segs, ksKill{Strict: true}, true)
	if strings.Contains(script, " -o eth3 -j REJECT") {
		t.Error("деградированный Wan дал REJECT на WAN")
	}
	if !strings.Contains(script, "--hashlimit-name kgate_ks4_tcp -j REJECT") {
		t.Error("деградация kill-слоя сломала лимиты (DoS-гард)")
	}
}

// TestKillswitchKill_EmptySegments — деградация входа: без сегментов
// kill-секция пуста (легаси zero-op дисциплина: tunTick не вызывает
// генераторы вовсе, генератор не выдумывает сегментов).
func TestKillswitchKill_EmptySegments(t *testing.T) {
	for _, script := range []string{
		killswitchScript4(nil, ksKillInput(), true),
		killswitchScript6(nil, ksKillInput()),
	} {
		if strings.Contains(script, "-o utkg -j ACCEPT") || strings.Contains(script, " -o eth3 -m mark") {
			t.Error("пустой вход дал kill-вербы")
		}
	}
}

func TestKillswitchApplyIdempotent(t *testing.T) {
	// apply×2: одинаковый вход = байт-в-байт одинаковый скрипт; форма -N/-D
	// проб делает повторный shell-apply no-op'ом по созданию/позиции.
	segs := ksSegs()
	kill := ksKillInput()
	if s1, s2 := killswitchScript4(segs, kill, true), killswitchScript4(segs, kill, true); s1 != s2 {
		t.Error("KILLSWITCH4: apply×2 дал разные скрипты")
	}
	if s1, s2 := killswitchScript6(segs, kill), killswitchScript6(segs, kill); s1 != s2 {
		t.Error("KILLSWITCH6: apply×2 дал разные скрипты")
	}
	// перегенерация на изменённом порядке сегментов — детерминизм по имени
	if s1, s2 := killswitchScript4([]tunSegmentInput{segs[1], segs[0]}, kill, true), killswitchScript4(segs, kill, true); s1 != s2 {
		t.Error("порядок сегментов во входе не должен менять скрипт (sortSegments)")
	}
	// порядок марок во входе не должен менять скрипт (markExclusion сортирует)
	rev := ksKill{Wan: "eth3", Marks: []string{"0x7100000", "0x7000000"}, Strict: true}
	if s1, s2 := killswitchScript4(segs, rev, true), killswitchScript4(segs, ksKill{Wan: "eth3", Marks: []string{"0x7000000", "0x7100000"}, Strict: true}, true); s1 != s2 {
		t.Error("порядок марок во входе не должен менять скрипт")
	}
	rm := killswitchRemoveScript()
	for _, frag := range []string{"-D FORWARD -j KILLSWITCH4", "-X KILLSWITCH4", "-D FORWARD -j KILLSWITCH6", "-X KILLSWITCH6",
		// INPUT-accept снимается тем же скриптом (переживает kill -9 — поле 16.12)
		"/opt/sbin/iptables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null",
		"/opt/sbin/ip6tables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null",
	} {
		if !strings.Contains(rm, frag) {
			t.Errorf("remove-скрипт: нет %q", frag)
		}
	}
	assertProbeOnlySilencing(t, rm, "killswitch-remove", true)
}

// TestKillswitchInputAccept_DataPath — INPUT-accept на tun-интерфейсе
// (поле 16.12, M1 root-cause fix): system-стек sing-box stack=mixed релеит
// клиентский TCP через локальный слушатель на адресе tun-интерфейса —
// INPUT policy DROP ронял SYN к слушателю, клиентский TCP висел с таймаутом
// при живом UDP. Контракт: пара -D проба + -I мутант с маркером в ОБОИХ
// семействах, apply×2 байт-в-байт (идемпотентная перезакладка каждый тик),
// снятие в remove-скрипте (rollback + downgrade).
func TestKillswitchInputAccept_DataPath(t *testing.T) {
	s4 := killswitchScript4(ksSegs(), ksKillInput(), true)
	s6 := killswitchScript6(ksSegs(), ksKillInput())
	for _, tc := range []struct{ label, script, bin string }{
		{"KILLSWITCH4", s4, "/opt/sbin/iptables"},
		{"KILLSWITCH6", s6, "/opt/sbin/ip6tables"},
	} {
		probe := tc.bin + " -t filter -D INPUT " + ksInputAccept + " 2>/dev/null"
		mut := tc.bin + ` -t filter -I INPUT 1 ` + ksInputAccept + ` || echo "KGATE_FAIL:`
		if !strings.Contains(tc.script, probe) || !strings.Contains(tc.script, mut) {
			t.Errorf("%s: нет пары INPUT-accept (-D проба + -I мутант с маркером)", tc.label)
		}
	}
	// apply×2 — байт-в-байт (детерминизм перезакладки, гейт G2)
	kill := ksKillInput()
	if s4 != killswitchScript4(ksSegs(), kill, true) || s6 != killswitchScript6(ksSegs(), kill) {
		t.Error("INPUT-accept: apply×2 дал разные скрипты")
	}
	// семейства не перепутаны
	if strings.Contains(s6, "/opt/sbin/iptables -t filter -I INPUT") ||
		strings.Contains(s4, "/opt/sbin/ip6tables -t filter -I INPUT") {
		t.Error("INPUT-accept: v4/v6 семейства перепутаны")
	}
	// снятие зеркально в remove-скрипте (consumers: rollback + downgrade)
	rm := killswitchRemoveScript()
	if strings.Count(rm, "-D INPUT "+ksInputAccept+" 2>/dev/null") != 2 {
		t.Errorf("remove-скрипт: -D INPUT вербов %d, хочу 2 (v4+v6)", strings.Count(rm, "-D INPUT "+ksInputAccept+" 2>/dev/null"))
	}
}

func TestAAAAAutoSleepsAsDeny(t *testing.T) {
	cases := map[string]bool{"deny": true, "auto": true, "allow": false, "": false}
	for mode, want := range cases {
		d := &Daemon{cfg: &model.Config{}}
		d.cfg.DNS.AAAA = mode
		if got := d.aaaaDenyForm(); got != want {
			t.Errorf("aaaa=%q: aaaaDenyForm = %v, хочу %v", mode, got, want)
		}
	}
	// спящий режим: deny-форма генерится и для auto (probe в 011/M1)
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.DNS.AAAA = "auto"
	s := dnsFilterIptablesScript(portOfListen(d.cfg.Daemon.DNSFilterListen), dnsUpstreamPort)
	assertProbeOnlySilencing(t, s, "dns-filter-script", false)
	if !strings.Contains(s, "-I PREROUTING 1 -j SBREDIRECT") {
		t.Error("deny-форма (auto спит как deny): позиция 1 PREROUTING потеряна")
	}
}

// TestKillswitchScript4_HashlimitDegraded — capability-gate xt_hashlimit
// (поле 16.12: Entware-iptables без hashlimit, KGATE_FAIL на каждый тик):
// hashlimit=false обязан убрать rate-лимиты icmp/tcp, СОХРАНИТЬ connlimit
// (носитель DoS-гарда) и оставить маркер деградации для аудита скрипта.
func TestKillswitchScript4_HashlimitDegraded(t *testing.T) {
	script := killswitchScript4(ksSegs(), ksKillInput(), false)
	if strings.Contains(script, "-m hashlimit") {
		t.Error("hashlimit=false: rate-лимиты обязаны отсутствовать в скрипте")
	}
	if !strings.Contains(script, "-m connlimit") {
		t.Error("hashlimit=false: connlimit (DoS-гард) обязан остаться")
	}
	if !strings.Contains(script, "rate-limits skipped") {
		t.Error("hashlimit=false: маркер деградации обязан присутствовать в скрипте")
	}
	if s1, s2 := killswitchScript4(ksSegs(), ksKillInput(), false), killswitchScript4(ksSegs(), ksKillInput(), false); s1 != s2 {
		t.Error("деградированный скрипт обязан быть детерминированным")
	}
}
