package model

// dns_detour_test — DNS-TUN (детур-режим, тикет 0a756639): валидация поля
// detour (enum ""|"tunnel", IP-литерал обязателен — петля bootstrap), флаг
// DetourMode/DetourModeOf, вербы моста ndnproxy→dns-in.

import (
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

// Мост ndnproxy→dns-in: ID в форме парсера running-config, add/remove —
// взаимная no-форма (тот же контракт truth table, что у AddVerb/RemoveVerb).
func TestDNSInboundBridge(t *testing.T) {
	id := DNSInboundID()
	if id != "udp:"+DNSInboundAddr {
		t.Fatalf("DNSInboundID = %q, want udp:%s", id, DNSInboundAddr)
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
	if v := DNSInboundAddVerb(); v != "ip name-server "+DNSInboundAddr {
		t.Fatalf("DNSInboundAddVerb = %q", v)
	}
	if v := DNSInboundRemoveVerb(); v != "no ip name-server "+DNSInboundAddr {
		t.Fatalf("DNSInboundRemoveVerb = %q (no-форма не взаимна)", v)
	}
}
