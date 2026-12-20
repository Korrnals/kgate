package model

// dns_detour_test — DNS-TUN (детур-режим, тикет 0a756639): валидация поля
// detour (enum ""|"tunnel", IP-литерал обязателен — петля bootstrap), флаг
// DetourMode/DetourModeOf, вербы моста ndnproxy→dns-in.

import (
	"strconv"
	"strings"
	"testing"
)

func TestDNSValidate_Detour(t *testing.T) {
	good := []DNSUpstream{
		{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel, SNI: "cloudflare-dns.com", SPKI: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{Server: "https://9.9.9.9/dns-query", Proto: DNSProtoDOH, Detour: DNSDetourTunnel, SNI: "dns.quad9.net"},
		{Server: "8.8.8.8", Proto: DNSProtoUDP, Detour: DNSDetourTunnel},
		{Server: "one.one.one.one", Proto: DNSProtoDOT, Detour: ""}, // легаси: домен без detour валиден
	}
	if err := (&DNS{Upstreams: good}).Validate(); err != nil {
		t.Fatalf("корректная detour-декларация отклонена: %v", err)
	}

	bad := []struct {
		name string
		up   DNSUpstream
	}{
		{"detour мусор", DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: "socks5"}},
		{"detour dot с доменом — петля bootstrap", DNSUpstream{Server: "one.one.one.one", Proto: DNSProtoDOT, Detour: DNSDetourTunnel}},
		{"detour doh с доменом — петля bootstrap", DNSUpstream{Server: "https://dns.google/dns-query", Proto: DNSProtoDOH, Detour: DNSDetourTunnel}},
	}
	for _, c := range bad {
		err := (&DNS{Upstreams: []DNSUpstream{c.up}}).Validate()
		if err == nil {
			t.Fatalf("%s: ожидается отказ, принято %+v", c.name, c.up)
		}
		if strings.Contains(c.name, "петля") && !strings.Contains(err.Error(), "IP-литерал") {
			t.Fatalf("%s: отказ без «IP-литерал»: %v", c.name, err)
		}
	}
}

func TestDNSDetourMode(t *testing.T) {
	allDetour := []DNSUpstream{{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel}}
	mixed := []DNSUpstream{
		{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel},
		{Server: "77.88.8.8", Proto: DNSProtoUDP},
	}
	legacy := []DNSUpstream{{Server: "1.1.1.1", Proto: DNSProtoDOT}}

	if !(&DNS{Upstreams: allDetour}).DetourMode() {
		t.Fatal("detour-апстримы — режим не распознан")
	}
	if !DetourModeOf(mixed) {
		t.Fatal("смешанный список (хоть один detour) — режим не распознан")
	}
	if (&DNS{Upstreams: legacy}).DetourMode() {
		t.Fatal("легаси-апстримы (detour пуст) ошибочно в детур-режиме")
	}
	if DetourModeOf(nil) {
		t.Fatal("пустой список ошибочно в детур-режиме")
	}
}

// testBridgeHost — LAN-адрес роутера для фикстур моста (RFC 5737 TEST-NET-1:
// гарантированно не маршрутизируется — прод-пробы тестов не бьют в живой роутер).
const testBridgeHost = "192.0.2.1"

// Мост ndnproxy→dns-in: ID в форме парсера running-config (`ip name-server
// <host>:<port>` рендерится байт-в-байт — поле 20.12), add/remove — взаимная
// no-форма (тот же контракт truth table, что у AddVerb/RemoveVerb).
func TestDNSInboundBridge(t *testing.T) {
	id := DNSInboundID(testBridgeHost)
	if id != "udp:"+testBridgeHost+":"+strconv.Itoa(DNSInboundPort) {
		t.Fatalf("DNSInboundID = %q, want udp:%s:%d", id, testBridgeHost, DNSInboundPort)
	}
	if DNSInboundPort < 1024 || DNSInboundPort > 65535 {
		t.Fatalf("порт dns-in вне пользовательского диапазона: %d", DNSInboundPort)
	}
	// порт-исключения живого стекa: ndnproxy/AAAA-фильтр/ndm-стаби/кгейт
	for _, taken := range []int{53, 1080, 1081, 1090, 5399, 40500, 40501, 8443, 9443, 9090, 5353} {
		if DNSInboundPort == taken {
			t.Fatalf("порт dns-in %d совпал с занятым стеком (%d)", DNSInboundPort, taken)
		}
	}
	if v := DNSInboundAddVerb(testBridgeHost); v != "ip name-server "+testBridgeHost+":"+strconv.Itoa(DNSInboundPort) {
		t.Fatalf("DNSInboundAddVerb = %q", v)
	}
	if v := DNSInboundRemoveVerb(testBridgeHost); v != "no ip name-server "+testBridgeHost+":"+strconv.Itoa(DNSInboundPort) {
		t.Fatalf("DNSInboundRemoveVerb = %q (no-форма не взаимна)", v)
	}
}

// Адрес моста = валидированный host декларации: IPv4-литерал, НЕ loopback
// (ndm Dns::Manager error[22544486] — класс-отказ 127.0.0.0/8, P0 20.12),
// не 0.0.0.0. Config.Validate в детур-режиме обязан отказать по тем же правилам.
func TestDNSBridgeHostValidation(t *testing.T) {
	cfg := &Config{Host: testBridgeHost}
	got, err := cfg.DNSBridgeHost()
	if err != nil || got != testBridgeHost {
		t.Fatalf("валидный host отклонён: %q %v", got, err)
	}

	for _, bad := range []string{"", "router.local", "127.0.0.1", "127.0.0.2", "0.0.0.0", "::1", "2001:db8::1", "   "} {
		if _, err := (&Config{Host: bad}).DNSBridgeHost(); err == nil {
			t.Fatalf("host %q принят (ожидается отказ)", bad)
		}
	}
	// loopback-отказ называет причину (диагностика P0-класса без чтения логов ndm)
	if _, err := (&Config{Host: "127.0.0.1"}).DNSBridgeHost(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("loopback-отказ без причины: %v", err)
	}
	// IPv4-mapped IPv6 канонизируется в dotted-quad (каскад волны-1 P2):
	// сырая форма с двоеточиями в вербе = ndm-класс «invalid IP address»
	for _, cc := range []struct{ in, want string }{
		{"::ffff:192.0.2.1", testBridgeHost},
		{"::FFFF:192.0.2.1", testBridgeHost},        // uppercase hex — тот же dotted-quad (каскад волна-2 QA)
		{"0:0:0:0:0:ffff:c000:201", testBridgeHost}, // полноформенный mapped → тот же dotted-quad
	} {
		got, err := (&Config{Host: cc.in}).DNSBridgeHost()
		if err != nil || got != cc.want {
			t.Fatalf("mapped-IPv6 %q не канонизован: got %q %v, want %q", cc.in, got, err, cc.want)
		}
	}
	// mapped-loopback отвергнут в ветке loopback (Go IsLoopback видит To4-вид,
	// канонизация его не «спасает»); диагностика называет причину
	if _, err := (&Config{Host: "::ffff:127.0.0.1"}).DNSBridgeHost(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("mapped-loopback-отказ без причины: %v", err)
	}
	// QA-таблица гейта литерала (каскад волна-2): ведущие нули и внутренний
	// пробел — не IPv4-литерал (net.ParseIP), native-IPv6 — ветка To4()==nil;
	// все три отказывают ИМЕННО веткой «не IPv4-литерал»
	for _, bad := range []string{"::ffff:001.002.003.004", "192.0.2. 1", "2001:db8::1"} {
		if _, err := (&Config{Host: bad}).DNSBridgeHost(); err == nil || !strings.Contains(err.Error(), "не IPv4-литерал") {
			t.Fatalf("host %q: ожидался отказ «не IPv4-литерал», получил %v", bad, err)
		}
	}
	// локальность НЕ валидируется — принимается любой routable-литерал:
	// ЧУЖОЙ routable-литерал ловится bind'ом движка (громкий отказ на старте
	// dns-in); декларированный СОБСТВЕННЫЙ WAN-литерал роутера забиндится
	// молча (каскад волна-4 — формулировка синхронизирована с config.go)
	if got, err := (&Config{Host: "203.0.113.9"}).DNSBridgeHost(); err != nil || got != "203.0.113.9" {
		t.Fatalf("routable-литерал отклонён мостом: %q %v", got, err)
	}
	// пробелы вокруг литерала — TrimSpace на входе: норм-форма валидна
	got, err = (&Config{Host: " " + testBridgeHost + " "}).DNSBridgeHost()
	if err != nil || got != testBridgeHost {
		t.Fatalf("host с пробелами не нормализован: %q %v", got, err)
	}

	// Config.Validate: детур-режим требует валидный bridge-host; легаси — нет
	detour := []DNSUpstream{{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel}}
	legacy := []DNSUpstream{{Server: "1.1.1.1", Proto: DNSProtoDOT}}
	if err := (&Config{Host: "127.0.0.1", DNS: DNS{Upstreams: detour}}).Validate(); err == nil {
		t.Fatal("Config.Validate пропустил детур-декларацию с loopback-хостом")
	}
	if err := (&Config{Host: testBridgeHost, DNS: DNS{Upstreams: detour}}).Validate(); err != nil {
		t.Fatalf("Config.Validate отклонил валидный детур-сетап: %v", err)
	}
	if err := (&Config{DNS: DNS{Upstreams: legacy}}).Validate(); err != nil {
		t.Fatalf("легаси-декларация не должна требовать bridge-host: %v", err)
	}
}
