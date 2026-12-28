package deploy

import (
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// Fixture running-config: живая поверхность KeeneticOS 4.x — top-level
// строки `ip host <fqdn> <ip>` (без отступа); indented строки внутри блока
// ip hotspot (`host <mac> policy ...`) — ДРУГОЙ парсер и сюда не попадают.
const fixtureDNSRunCfg = "ip host nas.abyss.lab 192.168.1.10\nip host vpn.abyss.lab 203.0.113.10\nip hotspot\n    host 54:ae:bc:9c:de:bf policy NO-VPN\n"

func dnsDeclaredHosts() map[string]string {
	return map[string]string{
		"nas.abyss.lab": "192.168.1.10",
		"vpn.abyss.lab": "203.0.113.10",
	}
}

func dnsVerbsCmds(plan []dnsVerb) []string {
	out := make([]string, 0, len(plan))
	for _, v := range plan {
		out = append(out, v.cmd)
	}
	return out
}

// Полное схождение: обе записи уже в running-config = пустая дельта
// (no-op при повторном apply, ndmc-записей нет).
func TestDNSHostsPlanConvergedIsNoop(t *testing.T) {
	plan := DNSHostsPlan(fixtureDNSRunCfg, dnsDeclaredHosts())
	if len(plan) != 0 {
		t.Fatalf("ожидался пустой план (no-op), получили: %v", dnsVerbsCmds(plan))
	}
}

// Дельта: запись отсутствует — единственный bind-верб той же формой.
func TestDNSHostsPlanMissingRecord(t *testing.T) {
	want := map[string]string{"nas.abyss.lab": "192.168.1.10", "app.abyss.lab": "192.168.1.20"}
	plan := DNSHostsPlan(fixtureDNSRunCfg, want)
	cmds := dnsVerbsCmds(plan)
	if len(cmds) != 1 || cmds[0] != "ip host app.abyss.lab 192.168.1.20" {
		t.Fatalf("ожидался единственный верб для app.abyss.lab, получили: %v", cmds)
	}
}

// Дельта: fqdn есть, ip другой → re-bind той же формой (ndm перезапишет).
func TestDNSHostsPlanWrongIPRebind(t *testing.T) {
	want := dnsDeclaredHosts()
	want["nas.abyss.lab"] = "192.168.1.99"
	plan := DNSHostsPlan(fixtureDNSRunCfg, want)
	cmds := dnsVerbsCmds(plan)
	if len(cmds) != 1 || cmds[0] != "ip host nas.abyss.lab 192.168.1.99" {
		t.Fatalf("ожидался re-bind nas.abyss.lab, получили: %v", cmds)
	}
}

// Детерминизм: записи обходятся по отсортированным fqdn.
func TestDNSHostsPlanDeterministicOrder(t *testing.T) {
	want := map[string]string{"zeta.abyss.lab": "10.0.0.3", "alpha.abyss.lab": "10.0.0.1", "mid.abyss.lab": "10.0.0.2"}
	a := dnsVerbsCmds(DNSHostsPlan("", want))
	b := dnsVerbsCmds(DNSHostsPlan("", want))
	if len(a) != 3 {
		t.Fatalf("ожидались 3 верба, получили %d: %v", len(a), a)
	}
	if a[0] != "ip host alpha.abyss.lab 10.0.0.1" || a[2] != "ip host zeta.abyss.lab 10.0.0.3" {
		t.Fatalf("план не в отсортированном порядке: %v", a)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("план недетерминирован: %v vs %v", a, b)
		}
	}
}

// Парсинг живой поверхности: ANSI \x1b[K + \r (PTY) + CRLF — парсить только
// после StripANSI; indented `host <mac> policy` внутри ip hotspot НЕ считается
// dns-записью (regex якорится на top-level).
func TestParseHostRecordsANSICRLF(t *testing.T) {
	raw := "ip host nas.abyss.lab 192.168.1.10\r\n\x1b[Kip host vpn.abyss.lab 203.0.113.10\r\nip hotspot\r\n    host 54:ae:bc:9c:de:bf policy NO-VPN\r\n"
	recs := parseHostRecords(policy.StripANSI(raw))
	if len(recs) != 2 {
		t.Fatalf("ожидались 2 записи, получили %v", recs)
	}
	if recs["nas.abyss.lab"] != "192.168.1.10" || recs["vpn.abyss.lab"] != "203.0.113.10" {
		t.Fatalf("значения разъехались: %v", recs)
	}
	// а без strip парсер слеп (ANSI ломает строки) — документируем инвариант
	if got := parseHostRecords(raw); len(got) == len(recs) && len(recs) == 2 {
		if _, ok := got["vpn.abyss.lab"]; ok {
			t.Fatalf("strip-инвариант нарушился: ANSI-муусор распарсился")
		}
	}
	// sanity: indented host-строка не матчится и на чистом тексте
	if recs := parseHostRecords(fixtureDNSRunCfg); len(recs) != 2 {
		t.Fatalf("indented-строки просятся в dns-записи: %v", recs)
	}
}

// Unbind-скрипт: no-форма без значения, отсортированный порядок, echo-маркер.
func TestDNSUnbindScript(t *testing.T) {
	script := dnsUnbindScript(map[string]string{"zeta.abyss.lab": "10.0.0.3", "alpha.abyss.lab": "10.0.0.1"})
	lines := strings.Split(strings.TrimSuffix(script, "\n"), "\n")
	if len(lines) != 3 || lines[0] != `ndmc -c "no ip host alpha.abyss.lab"` || lines[1] != `ndmc -c "no ip host zeta.abyss.lab"` || lines[2] != `echo "declarative dns hosts unbound"` {
		t.Fatalf("скрипт не такой: %q", script)
	}
	if strings.Contains(script, "no ip host alpha.abyss.lab 10") {
		t.Fatalf("no-форма со значением запрещена (truth table 12.11): %q", script)
	}
}

// Каскад волна-2 P2: fqdn декларации dns.hosts вне беллиста доменной формы
// НЕ рендерится в destroy-верб — верб живёт в ДВОЙНЫХ кавычках, где $var/
// бэктик/кавычка живы (command substitution от root). Громкий skip: маркер
// UNSAFE-SKIP в скрипте (печатается в консоль step'ом и на успехе), сами
// токены отвергнутых fqdn в скрипт не попадают ни в каком виде.
func TestDNSUnbindScript_InvalidFqdnSkippedLoud(t *testing.T) {
	hosts := map[string]string{
		"$(rm -rf /opt)":   "1.2.3.4",
		"x`reboot`y":       "1.2.3.5",
		"evil';drop":       "1.2.3.6",
		"UPPER.Abyss.LAB":  "1.2.3.7", // не в нижнем регистре — вне беллиста
		"sp ace.abyss.lab": "1.2.3.8",
		"good.abyss.lab":   "192.168.1.10", // валидный — снимается как раньше
	}
	script := dnsUnbindScript(hosts)
	// sh-живые символы не протекли ни в один верб/echo скрипта
	if strings.ContainsAny(script, "$`;&|<>\\") {
		t.Fatalf("sh-живые символы протекли в скрипт:\n%s", script)
	}
	// ни один из отвергнутых токенов не присутствует в скрипте даже подстрокой
	for _, evil := range []string{"rm -rf /opt", "reboot", "drop", "UPPER", "sp ace"} {
		if strings.Contains(script, evil) {
			t.Fatalf("токен %q протёк в скрипт:\n%s", evil, script)
		}
	}
	// ГРОМКИЙ skip: по echo-строке на каждый отвергнутый fqdn (5 из 6)
	if got := strings.Count(script, "UNSAFE-SKIP"); got != 5 {
		t.Fatalf("ожидались 5 громких skip-строк, получил %d:\n%s", got, script)
	}
	// валидный fqdn снялся прежней формой (truth table 12.11)
	if !strings.Contains(script, `ndmc -c "no ip host good.abyss.lab"`) {
		t.Fatalf("валидный fqdn потерян:\n%s", script)
	}
}

// dnsDeclared как gates destroy-стадии.
func TestDNSDeclared(t *testing.T) {
	if dnsDeclared(nil) || dnsDeclared(map[string]string{}) {
		t.Fatalf("пустая декларация не должна быть declared")
	}
	if !dnsDeclared(map[string]string{"a.b.c": "1.2.3.4"}) {
		t.Fatalf("непустая декларация должна быть declared")
	}
}

// Ретрай-хелпер: пустой вывод первой попытки (полевой кейс 2026-11-12) →
// успех второй; три пустых/ошибочных = провал.
func TestReadStateRetrying(t *testing.T) {
	calls := 0
	fetch := func(string) (string, error) {
		calls++
		if calls == 1 {
			return "", nil // пустой вывод при живом транспорте
		}
		return "ip host a.b.c 1.2.3.4\n", nil
	}
	out, ok := readStateRetrying(fetch, "show running-config")
	if !ok || calls != 2 || !strings.Contains(out, "ip host") {
		t.Fatalf("ретрай не сработал: ok=%v calls=%d out=%q", ok, calls, out)
	}
	calls = 0
	fetchFail := func(string) (string, error) {
		calls++
		return "", errTestFetch{}
	}
	if _, ok := readStateRetrying(fetchFail, "x"); ok || calls != 3 {
		t.Fatalf("ожидались ровно 3 попытки и провал: ok=%v calls=%d", ok, calls)
	}
	// только-ANSI вывод (\x1b[K\r) — тоже пустой
	if _, ok := readStateRetrying(func(string) (string, error) { return "\x1b[K\r\n", nil }, "x"); ok {
		t.Fatalf("ANSI-only вывод должен считаться пустым")
	}
}

type errTestFetch struct{}

func (errTestFetch) Error() string { return "transport down" }

// Guard: дельта DNSHostsPlan на фикстуре с моделью (симметрия с policies-тестом).
func TestDNSHostsPlanWithModelConfig(t *testing.T) {
	var c model.Config
	c.DNS.Hosts = dnsDeclaredHosts()
	if err := c.DNS.Validate(); err != nil {
		t.Fatalf("валидация фикстуры: %v", err)
	}
	plan := DNSHostsPlan(fixtureDNSRunCfg, c.DNS.Hosts)
	if len(plan) != 0 {
		t.Fatalf("no-op сломан: %v", dnsVerbsCmds(plan))
	}
}

// TestDnsUpstreamsUnbindScriptDedup — волна-Е (поле 28.12, purge на живом
// Netcraze): st.upstreams = декларация роутера ∪ локальная (mergePurgeDeclSources,
// hosts дедупятся map'ом, апстримы — срез-конкатенация). Одни и те же
// doh/dot-серверы в обоих источниках рендерились ДВОЙНО: первый `no
// dns-proxy …` снимает, второй — «Dns::Secure::ManagerDoh error[22610920]:
// no such DNS-over-HTTPS server: …» ×2 пары. Дедуп по рендеренному
// RemoveVerb-ключу (identical verb = identical ndm-объект); UNSAFE-SKIP-эхо
// — по ключу (proto|server) тоже один раз (индекс #N — первое вхождение).
// Уникальные записи не схлопываются (port/sni/spki различают RemoveVerb у
// dot; доh различает URL).
func TestDnsUpstreamsUnbindScriptDedup(t *testing.T) {
	doh := model.DNSUpstream{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH}
	dot := model.DNSUpstream{Server: "1.1.1.1", Proto: model.DNSProtoDOT}
	count := strings.Count
	// декларация ∪ применённое состояние: один и тот же состав дважды
	s := dnsUpstreamsUnbindScript([]model.DNSUpstream{doh, dot, doh, dot}, "")
	if got := count(s, "ndmc -c 'no dns-proxy https upstream https://1.1.1.1/dns-query'"); got != 1 {
		t.Errorf("doh-верб продублирован (%d×): поле 28.12 ×2 «no such DNS-over-HTTPS server»\n%s", got, s)
	}
	if got := count(s, "ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'"); got != 1 {
		t.Errorf("dot-верб продублирован (%d×):\n%s", got, s)
	}
	// unsafe-дубликаты: громкое эхо один раз, живого токена в скрипте нет
	bad := model.DNSUpstream{Server: "a'b", Proto: model.DNSProtoUDP}
	s2 := dnsUpstreamsUnbindScript([]model.DNSUpstream{bad, bad, doh}, "")
	if got := count(s2, "UNSAFE-SKIP dns-upstreams"); got != 1 {
		t.Errorf("UNSAFE-SKIP эхо продублировано (%d×):\n%s", got, s2)
	}
	if strings.Contains(s2, "no ip name-server a'b") {
		t.Errorf("evil-токен протёк вербом:\n%s", s2)
	}
	// разные порты dot — НЕ схлопываются (разные ndm-объекты)
	s3 := dnsUpstreamsUnbindScript([]model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 853},
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 9999},
	}, "")
	if !strings.Contains(s3, "tls upstream 1.1.1.1 853") || !strings.Contains(s3, "tls upstream 1.1.1.1 9999") {
		t.Errorf("разные dot-порты схлопнуты дедупом:\n%s", s3)
	}
}
