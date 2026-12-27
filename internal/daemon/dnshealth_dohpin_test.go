package daemon

// dnshealth_dohpin_test — баг B (поле 27.12, KN-1810, KeeneticOS 5.01.C):
// kgate выставлял доh-плечо с пином вербом `dns-proxy https upstream <url>
// sni X spki Y`, живой ndm отвергает его (argument parse error[7405602]) —
// у https-верба НЕТ токена sni (SNI DoH = host URL; CLI-синтаксис KeeneticOS
// 3.8 NDM-2040 / Command Reference 4.1 разд. 3.21.12). Фикс: AddVerb для doh
// рендерит документированную форму `<url> [dnsm|json] [spki …]` без sni,
// а заведомо отклонённое семейство не переиздаётся каждый раунд (гейт
// manageBad). Оба сквозных контроля ниже.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// doh-плечо с declared spki ставится формой БЕЗ sni (токен sni в https-вербе
// = полевая смерть 27.12); spki переносится.
func TestDNSRemediation_DohPinNoSniVerb(t *testing.T) {
	pin := testSPKIPin()
	ups := []model.DNSUpstream{
		{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH,
			SNI: "cloudflare-dns.com", SPKI: pin},
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	var logs []string
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) { logs = append(logs, s) })
	m.probeFn = healthyProbe
	m.ndnFn = okNdn
	m.round()
	var dohAdd string
	for _, v := range ndm.verbs {
		if strings.HasPrefix(v, "dns-proxy https upstream") {
			dohAdd = v
		}
	}
	if dohAdd == "" {
		t.Fatalf("doh с пином не поставлен (remediation): %v", ndm.verbs)
	}
	if strings.Contains(dohAdd, " sni ") {
		t.Fatalf("sni протёк в https-верб (ndm 5.01.C отвергает — поле 27.12): %q", dohAdd)
	}
	if !strings.Contains(dohAdd, " spki "+pin) {
		t.Fatalf("spki потерян из doh-верба: %q", dohAdd)
	}
	// громкое эхо: заявленный sni в верб не лёг (log-once)
	echo := false
	for _, l := range logs {
		if strings.Contains(l, "sni в ndm-верб не идёт") {
			echo = true
		}
	}
	if !echo {
		t.Fatalf("нет log-once о непренесённом sni: %v", logs)
	}
}

// дисциплина «не оставлять дохлый верб на каждый раунд»: семейство, один раз
// отвергнутое ndm по синтаксису (error[7405602]-класс), помечается manage
// unsupported и больше НЕ дёргается в последующих раундах процесса (урок
// 27.12 — перевыставление заведомо отклоняемого верба каждые 30 с). Остальные
// семейства продолжают управляться.
func TestDNSRemediation_ManageBadFamilyNotRetried(t *testing.T) {
	pin := testSPKIPin()
	ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
	ndm.reject = func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "dns-proxy https upstream") {
			return "ndm: Cli::Main: argument parse error [7405602]", true
		}
		return "", false
	}
	var logs []string
	ups := []model.DNSUpstream{
		{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH, SPKI: pin, Priority: 2},
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 1},
	}
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) { logs = append(logs, s) })
	m.probeFn = healthyProbe
	m.ndnFn = okNdn
	for i := 0; i < 4; i++ {
		m.round()
	}
	n := 0
	for _, v := range ndm.verbs {
		if strings.HasPrefix(v, "dns-proxy https upstream") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("заведомо отвергаемый doh-верб переиздан %d раз за 4 раунда (хочу ровно 1)", n)
	}
	if !containsID(ndm.verbs, "ip name-server 77.88.8.8") {
		t.Fatalf("udp-семейство застряло вместе с гейтом: %v", ndm.verbs)
	}
	loud := 0
	for _, l := range logs {
		if strings.Contains(l, "FAIL-LOUD") && strings.Contains(l, "7405602") {
			loud++
		}
	}
	if loud != 1 {
		t.Fatalf("FAIL-LOUD строка не log-once (совпадений %d): %v", loud, logs)
	}
	if st := m.statusString(); !strings.Contains(st, "manage unsupported") || !strings.Contains(st, "doh") {
		t.Fatalf("статус без пометки manage unsupported (doh): %q", st)
	}
}
