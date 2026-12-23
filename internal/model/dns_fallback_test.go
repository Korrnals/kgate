package model

// dns_fallback_test — декларативные ноги отказоустойчивости DNS (P1 266d48e7):
// формы ног (DNSFallback.Legs), эффективное множество (DNS.EffectiveUpstreams,
// дедуп по ID+пути), структурные барьеры валидации и roundtrip yaml
// (урок ef28ffc7: новая yaml-поверхность обязана перевариваться Load'ом
// целиком). Host-независимость (шов-правило 433ae78c): только t.TempDir и
// локальные литералы декларации, никаких сетевых проб и внешних путей.

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func fallbackTestConfig() *Config {
	c := &Config{}
	c.Host = "192.168.1.1" // мост ndnproxy→dns-in (детур-режим)
	c.DNS.Upstreams = []DNSUpstream{
		{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel}, // единственное плечо через туннель — полевой профиль P1
	}
	return c
}

// ---- 1. формы ног ----

func TestDNSFallbackLegs(t *testing.T) {
	var f DNSFallback
	if legs := f.Legs(); len(legs) != 0 {
		t.Fatalf("пустые флаги дали ноги: %v", legs)
	}

	f = DNSFallback{DotDirect: true}
	dot := f.Legs()
	if len(dot) != 1 {
		t.Fatalf("dot_direct дал %d ног, хочу 1", len(dot))
	}
	if dot[0].Proto != DNSProtoDOT || dot[0].Server != "1.1.1.1" {
		t.Fatalf("форма dot-ноги: %+v", dot[0])
	}
	if dot[0].Detour != "" {
		t.Fatalf("dot-нога обязана быть direct (переживает смерть туннеля): %+v", dot[0])
	}
	if dot[0].EffPort() != 853 {
		t.Fatalf("порт dot-ноги: %d, хочу 853 (RFC 7858)", dot[0].EffPort())
	}
	if dot[0].SNI != "cloudflare-dns.com" {
		t.Fatalf("SNI dot-ноги: %q (форма живого ndm-верба поля)", dot[0].SNI)
	}
	if dot[0].ID() != "dot:1.1.1.1:853" {
		t.Fatalf("ID dot-ноги: %q", dot[0].ID())
	}
	if !dot[0].IsFallbackLeg() {
		t.Fatalf("dot-нога без маркера fallbackLeg: рендер не отличит синтетику от декларации (порядок «декларация первична» сломается): %+v", dot[0])
	}
	// декларация владельца маркер не несёт (порядок рендера: ноги последние)
	if (DNSUpstream{Server: "1.1.1.1", Proto: DNSProtoDOT}).IsFallbackLeg() {
		t.Fatal("апстрим декларации помечен как нога")
	}

	f = DNSFallback{DohTunnel: true}
	doh := f.Legs()
	if len(doh) != 1 {
		t.Fatalf("doh_tunnel дал %d ног, хочу 1", len(doh))
	}
	if doh[0].Proto != DNSProtoDOH || doh[0].Server != "https://1.1.1.1/dns-query" {
		t.Fatalf("форма doh-ноги: %+v", doh[0])
	}
	if doh[0].Detour != DNSDetourTunnel {
		t.Fatalf("doh-нога обязана ходить через туннель: %+v", doh[0])
	}
	if doh[0].ID() != "doh:https://1.1.1.1/dns-query" {
		t.Fatalf("ID doh-ноги: %q", doh[0].ID())
	}

	// порядок: dot_direct, затем doh_tunnel
	f = DNSFallback{DotDirect: true, DohTunnel: true}
	both := f.Legs()
	if len(both) != 2 || both[0].Proto != DNSProtoDOT || both[1].Proto != DNSProtoDOH {
		t.Fatalf("порядок ног: %+v (хочу dot, затем doh)", both)
	}
}

// ---- 2. эффективное множество: дедуп по ID+пути ----

func TestDNSEffectiveUpstreams(t *testing.T) {
	c := fallbackTestConfig()
	c.DNS.Fallback = DNSFallback{DotDirect: true, DohTunnel: true}
	eff := c.DNS.EffectiveUpstreams()
	if len(eff) != 3 {
		t.Fatalf("эффективное множество: %d записей, хочу 3 (декларация dot через туннель НЕ глушит dot_direct — другой путь); %+v", len(eff), eff)
	}
	if eff[0].Detour != DNSDetourTunnel || eff[0].Proto != DNSProtoDOT {
		t.Fatalf("декларация обязана идти первой: %+v", eff[0])
	}
	if eff[1].Proto != DNSProtoDOT && eff[1].Detour == DNSDetourTunnel {
		t.Fatalf("dot-нога потеряла direct-путь: %+v", eff[1])
	}
	if eff[1].Detour == DNSDetourTunnel || eff[1].Proto != DNSProtoDOT {
		t.Fatalf("вторая запись обязана быть dot-ногой direct: %+v", eff[1])
	}
	if eff[2].Proto != DNSProtoDOH || eff[2].Detour != DNSDetourTunnel {
		t.Fatalf("третья запись обязана быть doh-ногой через туннель: %+v", eff[2])
	}
	// маркер ноги живёт в эффективном множестве (копии структуры его несут):
	// рендер dns-блока держит ноги после декларации — декларация первична
	if eff[0].IsFallbackLeg() || !eff[1].IsFallbackLeg() || !eff[2].IsFallbackLeg() {
		t.Fatalf("маркеры fallbackLeg в эффективном множестве сбиты: %+v / %+v / %+v", eff[0], eff[1], eff[2])
	}

	// чужие direct-апстримы (другой сервер) ногу не глушат — обе записи живут
	c2 := fallbackTestConfig()
	c2.DNS.Upstreams = append(c2.DNS.Upstreams, DNSUpstream{Server: "9.9.9.9", Proto: DNSProtoDOT, SNI: "dns.quad9.net", SPKI: "RklYTUU9PT0="})
	c2.DNS.Fallback = DNSFallback{DotDirect: true}
	eff2 := c2.DNS.EffectiveUpstreams()
	if len(eff2) != 3 {
		t.Fatalf("чужой direct-апстрим не должен глушить ногу: %d записей, хочу 3: %v", len(eff2), eff2)
	}
	// задекларированный эквивалент ТОГО ЖЕ пути глушит флаг (форма владельца
	// со всеми полями первична — SNI/SPKI не замещаются синтетикой)
	c3 := fallbackTestConfig()
	c3.DNS.Upstreams = []DNSUpstream{
		{Server: "1.1.1.1", Proto: DNSProtoDOT, Detour: DNSDetourTunnel},
		{Server: "1.1.1.1", Proto: DNSProtoDOT, SNI: "my-own.example"}, // direct-форма владельца, тот же ID dot:1.1.1.1:853
	}
	c3.DNS.Fallback = DNSFallback{DotDirect: true}
	eff3 := c3.DNS.EffectiveUpstreams()
	n := 0
	for _, u := range eff3 {
		if u.Server == "1.1.1.1" && u.Detour != DNSDetourTunnel {
			n++
			if u.SNI != "my-own.example" {
				t.Fatalf("форма владельца замещена синтетикой: %+v", u)
			}
		}
	}
	if n != 1 {
		t.Fatalf("direct 1.1.1.1 в множестве: %d, хочу 1 (декларация владельца, флаг не клонирует): %v", n, eff3)
	}

	// легаси без флагов — множество = декларация байт-в-байт
	c4 := fallbackTestConfig()
	eff4 := c4.DNS.EffectiveUpstreams()
	if len(eff4) != 1 || eff4[0] != c4.DNS.Upstreams[0] {
		t.Fatalf("легаси-множество искажено: %v", eff4)
	}
}

// ---- 3. структурные барьеры валидации ----

func TestDNSFallbackValidate(t *testing.T) {
	// флаги без dns.upstreams — отказ: ноги добавляются к декларации, не заменяют
	c := fallbackTestConfig()
	c.DNS.Upstreams = nil
	c.DNS.Fallback = DNSFallback{DotDirect: true}
	if err := c.Validate(); err == nil {
		t.Fatal("fallback без dns.upstreams обязан отклоняться")
	}

	// doh_tunnel без декларированного detour-апстрима — отказ: режим рендера
	// определяется декларацией, флаги ног её не включают
	c = fallbackTestConfig()
	c.DNS.Upstreams = []DNSUpstream{{Server: "9.9.9.9", Proto: DNSProtoUDP}}
	c.DNS.Fallback = DNSFallback{DohTunnel: true}
	if err := c.Validate(); err == nil {
		t.Fatal("doh_tunnel без detour-декларации обязан отклоняться")
	}

	// dot_direct в легаси-режиме (udp-декларация) — валидно: нога direct,
	// туннель не нужен
	c = fallbackTestConfig()
	c.DNS.Upstreams = []DNSUpstream{{Server: "9.9.9.9", Proto: DNSProtoUDP}}
	c.DNS.Fallback = DNSFallback{DotDirect: true}
	if err := c.Validate(); err != nil {
		t.Fatalf("dot_direct при udp-декларации отклонён: %v", err)
	}

	// полевой профиль P1 целиком — валиден
	c = fallbackTestConfig()
	c.DNS.Fallback = DNSFallback{DotDirect: true, DohTunnel: true}
	if err := c.Validate(); err != nil {
		t.Fatalf("полевой профиль P1 отклонён: %v", err)
	}
}

// ---- 4. roundtrip yaml (урок ef28ffc7: Load обязан переваривать поверхность
// целиком, булевы флаги без !!str-сюрпризов) ----

func TestDNSFallbackLoadRoundtrip(t *testing.T) {
	dir := t.TempDir() // шов-правило 433ae78c: host-независимость
	path := filepath.Join(dir, "kgate.yaml")
	const y = `host: 192.168.1.1
dns:
  upstreams:
    - server: 1.1.1.1
      proto: dot
      detour: tunnel
  fallback:
    dot_direct: true
    doh_tunnel: true
`
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.DNS.Fallback.DotDirect || !c.DNS.Fallback.DohTunnel {
		t.Fatalf("флаги не распарсились: %+v (bool-гигиена ef28ffc7)", c.DNS.Fallback)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("загруженный конфиг не валиден: %v", err)
	}
	eff := c.DNS.EffectiveUpstreams()
	if len(eff) != 3 {
		t.Fatalf("эффективное множество из yaml: %d записей, хочу 3: %v", len(eff), eff)
	}
	// маршал → unmarshal → равенство флагов (стабильность формы)
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatalf("маршал: %v", err)
	}
	path2 := filepath.Join(dir, "kgate2.yaml")
	if err := os.WriteFile(path2, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path2)
	if err != nil {
		t.Fatalf("Load(marshaled): %v", err)
	}
	if c2.DNS.Fallback != c.DNS.Fallback {
		t.Fatalf("roundtrip исказил флаги: %+v → %+v", c.DNS.Fallback, c2.DNS.Fallback)
	}
}
