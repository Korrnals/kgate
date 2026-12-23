package daemon

// configgen_dns_test — kgate-015 п. 3: dns-блок sing-box из здоровых
// апстримов (приоритет proto dot/doh > udp), легаси байт-в-байт при пустой
// секции, fail-current при пустом healthy, ride-along решение tunTick.

import (
	"encoding/json"
	"strings"
	"testing"

	"kgate/internal/model"
)

type dnsServerView struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Path       string `json:"path"`
	Detour     string `json:"detour"`
	TLS        struct {
		Enabled    bool     `json:"enabled"`
		Insecure   bool     `json:"insecure"`
		ServerName string   `json:"server_name"`
		SPKIPins   []string `json:"certificate_public_key_pin"`
	} `json:"tls"`
}

func genDNSView(t *testing.T, out []byte) (servers []dnsServerView, final, ddr string) {
	t.Helper()
	var cfg struct {
		DNS struct {
			Servers []dnsServerView `json:"servers"`
			Final   string          `json:"final"`
		} `json:"dns"`
		Route struct {
			DefaultDomainResolver struct {
				Server string `json:"server"`
			} `json:"default_domain_resolver"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("рендер конфига не читается: %v", err)
	}
	return cfg.DNS.Servers, cfg.DNS.Final, cfg.Route.DefaultDomainResolver.Server
}

// Приоритет proto dot/doh > udp (отдельной TCP-оси нет), теги детерминированы,
// нетуннельные записи — БЕЗ ключа detour (plain dialer движка; литерал
// detour:"direct" = FATAL старта sing-box 1.14, класс поля 23.12),
// default_domain_resolver перекинут на итоговый final.
func TestConfigGen_DNSBlock_ProtoPriority(t *testing.T) {
	skel := testSkeleton(t)
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 9}, // высший priority, но udp — низший rank
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 8853, SNI: "dns.google", Priority: 1},
		{Server: "https://dns.google/dns-query", Proto: model.DNSProtoDOH, SNI: "dns.google", Priority: 2},
	}
	out, err := buildTunSingBoxConfigFull(skel, nil, ups, tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	servers, final, ddr := genDNSView(t, out)
	if len(servers) != 3 {
		t.Fatalf("servers = %d, want 3", len(servers))
	}
	wantOrder := []struct{ typ, server, tag string }{
		{"tls", "1.1.1.1", "kgate-up-0"}, // dot: rank 0, внутри proto — priority desc... одна dot-запись
		{"https", "dns.google", "kgate-up-1"},
		{"udp", "77.88.8.8", "kgate-up-2"},
	}
	for i, w := range wantOrder {
		if servers[i].Type != w.typ || servers[i].Server != w.server || servers[i].Tag != w.tag {
			t.Fatalf("servers[%d] = %+v, want %v", i, servers[i], w)
		}
		if servers[i].Detour != "" {
			t.Fatalf("servers[%d]: detour %q — нетуннельный апстрим рендерится БЕЗ detour-ключа (dns-обмен идёт plain dialer'ом движка)", i, servers[i].Detour)
		}
	}
	if final != "kgate-up-0" {
		t.Fatalf("final = %q", final)
	}
	if ddr != "kgate-up-0" {
		t.Fatalf("default_domain_resolver.server = %q — dangling-тег старого сервера", ddr)
	}
	// tls-опции DoT: server_name из sni, insecure false, порт явный
	dot := servers[0]
	if dot.ServerPort != 8853 || dot.TLS.ServerName != "dns.google" || !dot.TLS.Enabled || dot.TLS.Insecure {
		t.Fatalf("tls-опции dot: %+v", dot.TLS)
	}
	// doh: path из URL
	if servers[1].Path != "/dns-query" {
		t.Fatalf("doh path = %q", servers[1].Path)
	}
}

// SPKI-пин рендерится полем `certificate_public_key_sha256` (переименован в
// 1.12; старое имя certificate_public_key_pin в 1.14.4 НЕ существует — M1
// field-verified 16.12, строгий json decode отверг бы конфиг целиком;
// верифицировано по исходнику тега v1.14.4: trust-on-pin = InsecureSkipVerify
// + VerifyPeerCertificate sha256(SPKI) — то же значение, что валидирует
// model.spkiRE и dnsprobe.spkiVerifier).
func TestConfigGen_DNSBlock_SPKIPin(t *testing.T) {
	skel := testSkeleton(t)
	pin := "uU0nuZNNPilLq1R3-BuOoqiSxPvDk2KqEmp6XcXoeD0="
	ups := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: pin}}
	out, err := buildTunSingBoxConfigFull(skel, nil, ups, tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	if !bytesContains(out, `"certificate_public_key_sha256": "`+pin+`"`) {
		t.Fatalf("пин не отрендерился полем certificate_public_key_sha256:\n%s", out)
	}
	if bytesContains(out, "certificate_public_key_pin") {
		t.Fatalf("старое имя certificate_public_key_pin в конфиге — 1.14.4 его отвергнет (unknown field):\n%s", out)
	}
	servers, _, _ := genDNSView(t, out)
	if len(servers) != 1 || len(servers[0].TLS.SPKIPins) != 0 {
		t.Fatalf("certificate_public_key_pin не должен рендериться (1.14.4 unknown field): %+v", servers)
	}
	if !servers[0].TLS.Enabled || servers[0].TLS.Insecure || servers[0].TLS.ServerName != "1.1.1.1" {
		t.Fatalf("tls-блок потерял server_name/enabled: %+v", servers[0].TLS)
	}
}

// bytesContains — подстрочный поиск сырых байтов рендера (json view выше не
// несёт поле sha256 — байтовая проверка держит золотую форму).
func bytesContains(b []byte, sub string) bool {
	return strings.Contains(string(b), sub)
}

// Легаси байт-в-байт: nil-апстримы → вывод идентичен старому вызову; оба nil
// → скелет без перекодирования.
func TestConfigGen_DNSBlock_LegacyByteForByte(t *testing.T) {
	skel := testSkeleton(t)
	out, err := buildTunSingBoxConfigFull(skel, nil, nil, tunMTU, "")
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	if string(out) != string(skel) {
		t.Fatal("Full(nil, nil) перекодировал скелет — легаси-гарантия нарушена")
	}
	seg := tunSegmentInput{Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"}, IPv6: model.IPv6Block, Protocols: model.ProtocolsAll, Split: model.SplitGeo, RU: model.RUDirect}
	base, err := buildTunSingBoxConfig(skel, []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация base: %v", err)
	}
	full, err := buildTunSingBoxConfigFull(skel, []tunSegmentInput{seg}, nil, tunMTU, "")
	if err != nil {
		t.Fatalf("генерация full: %v", err)
	}
	if string(base) != string(full) {
		t.Fatal("Full без dns-апстримов ≠ buildTunSingBoxConfig — dns-секция тронута при пустой декларации")
	}
}

// Fail-current: декларация есть, healthy пуст → dns-блок не тронут (старый
// блок продолжает работать; пустой блок никому не помогает).
func TestConfigGen_DNSBlock_NoHealthyFailCurrent(t *testing.T) {
	skel := testSkeleton(t)
	// tunTick передаёт nil при пустом healthy — этот случай = легаси-ветка;
	// тут проверяем сам контракт Full(nil-слайс healthy) для сегментов
	seg := tunSegmentInput{Name: "Home", Iface: "Bridge0", CIDR4s: []string{"192.168.1.0/24"}, IPv6: model.IPv6Block, Protocols: model.ProtocolsAll, Split: model.SplitGeo, RU: model.RUDirect}
	base, err := buildTunSingBoxConfig(skel, []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация base: %v", err)
	}
	full, err := buildTunSingBoxConfigFull(skel, []tunSegmentInput{seg}, []model.DNSUpstream{}, tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация full: %v", err)
	}
	if string(base) != string(full) {
		t.Fatal("пустой healthy изменил dns-блок — fail-current нарушен")
	}
}

// Fail-closed гранулы detour-режима (каскад DevWave-20.12, QA-дыра 8b):
// detour-апстримы с ПУСТЫМ bridgeHost (host декларации не валиден/не задан)
// не собираются вовсе — отказ ДО записи конфига, с named-причиной.
func TestConfigGen_Detour_EmptyBridgeHost_FailClosed(t *testing.T) {
	_, err := buildTunSingBoxConfigFull(testSkeleton(t), nil, detourUps(), tunMTU, "")
	if err == nil {
		t.Fatal("detour-апстримы с пустым bridgeHost обязаны валить генерацию (fail-closed)")
	}
	if !strings.Contains(err.Error(), "пуст адрес моста") {
		t.Fatalf("ошибка обязана называть причину (пуст адрес моста): %v", err)
	}
}

// ride-along решение: рестарт только когда изменилось НЕ только dns.
func TestTunDnsOnlyDiff(t *testing.T) {
	cur := []byte("a")
	genSame := []byte("a")
	genDNS := []byte("b")
	if tunDnsOnlyDiff(genSame, genSame, cur) {
		t.Fatal("нет диффа — рестарт не должен планироваться")
	}
	if !tunDnsOnlyDiff(genDNS, genSame, cur) {
		t.Fatal("только dns изменился — рестарт не оправдан")
	}
	genMatrix := []byte("c")
	if tunDnsOnlyDiff(genMatrix, genDNS, cur) {
		t.Fatal("матрица изменилась — рестарт обязан состояться")
	}
}
