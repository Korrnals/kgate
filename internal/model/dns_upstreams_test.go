package model

import (
	"strings"
	"testing"
	"time"
)

// goodUpstreams — база валидных апстримов (рекомендуемый набор kgate-015:
// UDP-плечо резервное, DoT первичное).
func goodUpstreams() []DNSUpstream {
	return []DNSUpstream{
		{Server: "77.88.8.8", Proto: DNSProtoUDP, Priority: 2},
		{Server: "1.1.1.1", Proto: DNSProtoDOT, Port: 853, SNI: "cloudflare-dns.com", On: "eth3", Priority: 1},
		{Server: "https://cloudflare-dns.com/dns-query", Proto: DNSProtoDOH, SNI: "cloudflare-dns.com", On: "eth3"},
	}
}

// Секция dns.upstreams: известные proto (udp|dot|doh), формы server по
// семействам, дубликаты, health-параметры. tcp отвергается с пояснением
// (отдельной TCP-оси нет — TCP-транспорт = DoT).
func TestDNSUpstreamsValidate(t *testing.T) {
	if err := (&DNS{Upstreams: goodUpstreams()}).Validate(); err != nil {
		t.Fatalf("корректная декларация отклонена: %v", err)
	}
	// пустая секция = легаси (не управляем) — валидна
	if err := (&DNS{}).Validate(); err != nil {
		t.Fatalf("пустая секция отклонена: %v", err)
	}

	bad := []struct {
		name string
		up   DNSUpstream
	}{
		{"proto не задан", DNSUpstream{Server: "1.1.1.1"}},
		{"proto tcp отвергнут", DNSUpstream{Server: "1.1.1.1", Proto: "tcp"}},
		{"proto мусор", DNSUpstream{Server: "1.1.1.1", Proto: "quic"}},
		{"udp не IPv4", DNSUpstream{Server: "dns.google", Proto: DNSProtoUDP}},
		{"udp IPv6", DNSUpstream{Server: "2606:4700:4700::1111", Proto: DNSProtoUDP}},
		// mapped-IPv6 для udp отвергнут РАНЬШЕ To4-гейта — барьером двоеточий
		// на non-doh server: в верб ip name-server протечь не может
		// (пин семантики, каскад волны-1 P3 — без правки кода)
		{"udp mapped-IPv6", DNSUpstream{Server: "::ffff:203.0.113.9", Proto: DNSProtoUDP}},
		{"udp shell-токен", DNSUpstream{Server: "1.1.1.1; reboot", Proto: DNSProtoUDP}},
		{"udp лишний port", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoUDP, Port: 5353}},
		{"udp лишний format", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoUDP, Format: "json"}},
		{"dot не адрес", DNSUpstream{Server: "https://x", Proto: DNSProtoDOT}},
		{"dot порт велик", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, Port: 70000}},
		{"dot лишний format", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, Format: "dnsm"}},
		{"doh не URL", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOH}},
		{"doh http не https", DNSUpstream{Server: "http://dns.google/dns-query", Proto: DNSProtoDOH}},
		{"doh без host", DNSUpstream{Server: "https://", Proto: DNSProtoDOH}},
		{"doh лишний port", DNSUpstream{Server: "https://dns.google/dns-query", Proto: DNSProtoDOH, Port: 443}},
		{"doh format мусор", DNSUpstream{Server: "https://dns.google/dns-query", Proto: DNSProtoDOH, Format: "xml"}},
		{"sni не fqdn", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, SNI: "BAD HOST"}},
		{"spki не base64-форма", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, SPKI: "deadbeef"}},
		{"on недопустимый токен", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, On: "eth3;reboot"}},
	}
	for _, c := range bad {
		if err := (&DNS{Upstreams: []DNSUpstream{c.up}}).Validate(); err == nil {
			t.Fatalf("%s: ожидается отказ, принято %+v", c.name, c.up)
		}
	}

	// дубликат записи (тот же ID) — по одному вербу на запись
	dup := []DNSUpstream{
		{Server: "77.88.8.8", Proto: DNSProtoUDP},
		{Server: "77.88.8.8", Proto: DNSProtoUDP},
	}
	if err := (&DNS{Upstreams: dup}).Validate(); err == nil || !strings.Contains(err.Error(), "дважды") {
		t.Fatalf("дубликат: ожидалась ошибка «дважды», got %v", err)
	}

	healthBad := []DNS{
		{Upstreams: goodUpstreams(), Health: DNSHealth{ProbeInterval: "60x"}},
		{Upstreams: goodUpstreams(), Health: DNSHealth{Timeout: "boleto"}},
		{Upstreams: goodUpstreams(), Health: DNSHealth{DegradedMs: -5}},
		{Health: DNSHealth{DegradedMs: 1500}}, // health без upstreams = секция-полумера
	}
	for i, c := range healthBad {
		if err := c.Validate(); err == nil {
			t.Fatalf("health[%d]: ожидается отказ", i)
		}
	}
}

// Health.Params — дефолты спецификации (60s / 750ms / 1500ms) и приоритет
// явных значений.
func TestDNSHealthParams(t *testing.T) {
	pi, to, ms := DNSHealth{}.Params()
	if pi != 60*time.Second || to != 750*time.Millisecond || ms != 1500 {
		t.Fatalf("дефолты: %v %v %d", pi, to, ms)
	}
	pi, to, ms = DNSHealth{ProbeInterval: "2m", Timeout: "2s", DegradedMs: 800}.Params()
	if pi != 2*time.Minute || to != 2*time.Second || ms != 800 {
		t.Fatalf("явные значения: %v %v %d", pi, to, ms)
	}
}

// ID / AddVerb / RemoveVerb — truth table kgate-015 (CLI 5.0 Ultra разд.
// 3.23.9–3.23.13 для dns-proxy; udp — задокументированная форма deploy).
func TestDNSUpstreamVerbs(t *testing.T) {
	cases := []struct {
		up     DNSUpstream
		id     string
		add    string
		noverb string
	}{
		{DNSUpstream{Server: "77.88.8.8", Proto: DNSProtoUDP},
			"udp:77.88.8.8", "ip name-server 77.88.8.8", "no ip name-server 77.88.8.8"},
		{DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT},
			"dot:1.1.1.1:853", "dns-proxy tls upstream 1.1.1.1 853", "no dns-proxy tls upstream 1.1.1.1 853"},
		{DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, Port: 8853, SNI: "dns.google", SPKI: "aaaa", On: "eth3"},
			"dot:1.1.1.1:8853",
			"dns-proxy tls upstream 1.1.1.1 8853 sni dns.google spki aaaa",
			"no dns-proxy tls upstream 1.1.1.1 8853"},
		{DNSUpstream{Server: "https://dns.google/dns-query", Proto: DNSProtoDOH},
			"doh:https://dns.google/dns-query",
			"dns-proxy https upstream https://dns.google/dns-query",
			"no dns-proxy https upstream https://dns.google/dns-query"},
		// format — позиционный токен {dnsm|json} (CLI-синтаксис https-верба,
		// NDM-2040 3.8 / Command Reference 4.1 §3.21.12); прежний рендер
		// ключевым словом `format dnsm` в синтаксисе ndm отсутствует
		{DNSUpstream{Server: "https://dns.google/dns-query", Proto: DNSProtoDOH, Format: "dnsm", On: "eth3"},
			"doh:https://dns.google/dns-query",
			"dns-proxy https upstream https://dns.google/dns-query dnsm",
			"no dns-proxy https upstream https://dns.google/dns-query"},
		// doh с пином (поле 27.12): sni в верб НЕ идёт (токена нет —
		// error[7405602]), spki — документирован для https-верба
		{DNSUpstream{Server: "https://1.1.1.1/dns-query", Proto: DNSProtoDOH,
			Format: "json", SNI: "cloudflare-dns.com", SPKI: "AAAA", On: "eth3"},
			"doh:https://1.1.1.1/dns-query",
			"dns-proxy https upstream https://1.1.1.1/dns-query json spki AAAA",
			"no dns-proxy https upstream https://1.1.1.1/dns-query"},
	}
	for i, c := range cases {
		if c.up.ID() != c.id {
			t.Fatalf("[%d] ID: got %q want %q", i, c.up.ID(), c.id)
		}
		if c.up.AddVerb() != c.add {
			t.Fatalf("[%d] AddVerb: got %q want %q", i, c.up.AddVerb(), c.add)
		}
		if c.up.RemoveVerb() != c.noverb {
			t.Fatalf("[%d] RemoveVerb: got %q want %q", i, c.up.RemoveVerb(), c.noverb)
		}
	}
}

// Поле-факт 16.12 (живой ndm 5.01.C): глобальный `dns-proxy tls/https
// upstream` ключ `on <iface>` НЕ принимает (`… spki X on eth3` = argument
// parse error[7405602]; тот же верб без on = success, проба пошаговая).
// AddVerb обязан рендерить глобальные вербы БЕЗ on-клаузы; поле On
// декларации остаётся probe-hint-ом (см. DNSUpstream).
func TestDNSUpstreamVerbsOnNotRendered(t *testing.T) {
	cases := []struct {
		name string
		up   DNSUpstream
	}{
		{"dot", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT,
			SNI: "cloudflare-dns.com", SPKI: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", On: "eth3"}},
		{"doh", DNSUpstream{Server: "https://cloudflare-dns.com/dns-query",
			Proto: DNSProtoDOH, SNI: "cloudflare-dns.com", On: "eth3"}},
	}
	for _, c := range cases {
		v := c.up.AddVerb()
		if strings.Contains(v, " on ") {
			t.Fatalf("%s: глобальный верб с on-клаузой ndm 5.01.C отвергает: %q", c.name, v)
		}
		if c.up.On != "eth3" {
			t.Fatalf("%s: поле On декларации не должно затираться генератором", c.name)
		}
	}
}

// OrderedUpstreams — priority по убыванию, равные в порядке декларации
// (стабильность — единый порядок для remediation и configgen).
func TestOrderedUpstreams(t *testing.T) {
	ups := []DNSUpstream{
		{Server: "a", Proto: DNSProtoUDP, Priority: 1},
		{Server: "b", Proto: DNSProtoUDP, Priority: 5},
		{Server: "c", Proto: DNSProtoUDP, Priority: 1},
		{Server: "d", Proto: DNSProtoUDP},
	}
	got := OrderedUpstreams(ups)
	want := []string{"b", "a", "c", "d"}
	for i, w := range want {
		if got[i].Server != w {
			t.Fatalf("позиция %d: got %s want %s", i, got[i].Server, w)
		}
	}
}
