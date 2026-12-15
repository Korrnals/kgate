package daemon

// security_chains_test — контент-ассерты скриптов KILLSWITCH4/6 (kgate-009,
// ADR-0002 п.6b/8/3): наличие лимитов, REJECT-with, позиция FORWARD,
// идемпотентность apply×2 и дисциплина 2>/dev/null (глушатся только пробы).

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

func ksSegs() []tunSegmentInput {
	return []tunSegmentInput{
		{Name: "Home", Iface: "Bridge0", CIDR4: "192.168.1.0/24", CIDR6: "fd72:1a2b::/64",
			IPv6: model.IPv6Tunnel, Protocols: "all", Split: "geo", RU: "direct"},
		{Name: "Guest", Iface: "Bridge2", CIDR4: "192.168.2.0/24",
			IPv6: model.IPv6Block, Protocols: "all", Split: "geo", RU: "direct"},
	}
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
	script := killswitchScript4(ksSegs())
	assertProbeOnlySilencing(t, script, "KILLSWITCH4", false)

	for _, frag := range []string{
		// probe + детерминированная позиция: ПЕРЕД ndm-цепочками, каждый тик
		"-N KILLSWITCH4 2>/dev/null",
		"-F KILLSWITCH4\n",
		"-D FORWARD -j KILLSWITCH4 2>/dev/null",
		"-I FORWARD 1 -j KILLSWITCH4",
		// лимиты ADR-0002 п.8: hashlimit per-srcip (new conns), connlimit mask 32, icmp limit
		"--icmp-type echo-request -m hashlimit --hashlimit-above 30/second",
		"--hashlimit-srcip-mask 32",
		"--connlimit-above 256 --connlimit-mask 32",
		// clamp-mss-to-pmtu на tun-интерфейсе, оба направления
		"-o utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-i utkg -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		// честный вербальный статус nf_conntrack (sysctl на 4.9-ndm не гарантирован)
		"nf_conntrack.max=not-applied",
		// оба сегмента
		"-s 192.168.1.0/24",
		"-s 192.168.2.0/24",
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("KILLSWITCH4: нет фрагмента %q", frag)
		}
	}
}

func TestKillswitchScript6_FailFastBlock(t *testing.T) {
	script := killswitchScript6(ksSegs())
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
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("KILLSWITCH6: нет фрагмента %q", frag)
		}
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
}

func TestKillswitchApplyIdempotent(t *testing.T) {
	// apply×2: одинаковый вход = байт-в-байт одинаковый скрипт; форма -N/-D
	// проб делает повторный shell-apply no-op'ом по созданию/позиции.
	segs := ksSegs()
	if s1, s2 := killswitchScript4(segs), killswitchScript4(segs); s1 != s2 {
		t.Error("KILLSWITCH4: apply×2 дал разные скрипты")
	}
	if s1, s2 := killswitchScript6(segs), killswitchScript6(segs); s1 != s2 {
		t.Error("KILLSWITCH6: apply×2 дал разные скрипты")
	}
	// перегенерация на изменённом порядке сегментов — детерминизм по имени
	if s1, s2 := killswitchScript4([]tunSegmentInput{segs[1], segs[0]}), killswitchScript4(segs); s1 != s2 {
		t.Error("порядок сегментов во входе не должен менять скрипт (sortSegments)")
	}
	rm := killswitchRemoveScript()
	for _, frag := range []string{"-D FORWARD -j KILLSWITCH4", "-X KILLSWITCH4", "-D FORWARD -j KILLSWITCH6", "-X KILLSWITCH6"} {
		if !strings.Contains(rm, frag) {
			t.Errorf("remove-скрипт: нет %q", frag)
		}
	}
	assertProbeOnlySilencing(t, rm, "killswitch-remove", true)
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
