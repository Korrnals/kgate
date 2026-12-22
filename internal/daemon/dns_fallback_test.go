package daemon

// dns_fallback_test — ноги отказоустойчивости DNS в рендере (P1 266d48e7):
// (1) обе ноги доезжают до dns-блока движка в составе эффективного множества
// (serve-stale/мост детур-режима не задеты), (2) флип DNS-FAILOVER при
// dot_direct-ноге не добавляет синтетический клон (нога и есть direct-плечо),
// (3) health-монитор получает эффективное множество (пробы/remediation видят
// ноги). Host-независимость (шов-правило 433ae78c): t.TempDir + скелет из
// репо, никаких сетевых проб.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"kgate/internal/model"
)

// dnsFallbackScenario — полевой профиль P1: единственный апстрим DoT через
// туннель + обе ноги dns.fallback. Возвращает (демон, логи, путь конфига).
func dnsFallbackScenario(t *testing.T, flags model.DNSFallback) (*Daemon, *logcap, string) {
	t.Helper()
	dir := t.TempDir()
	cfgFile := dir + "/config.json"
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0o600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)

	cfg := &model.Config{}
	cfg.Host = "192.168.1.1" // мост dns-in: rebuildDNSBlock без него fail-closed
	cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}, // полевой профиль: единственное плечо через туннель
	}
	cfg.DNS.Fallback = flags
	d, logs, _ := tunTickDriverCfg(t, cfgFile, cfg)
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add) // эффективное множество без горутины монитора
	return d, logs, cfgFile
}

// dnsServersFull — servers dns-блока с type/detour (ноги различаются путём,
// не только server — у всех трёх Server "1.1.1.1").
func dnsServersFull(t *testing.T, path string) []struct {
	Server string `json:"server"`
	Type   string `json:"type"`
	Detour string `json:"detour"`
} {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("живой конфиг не читается: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []struct {
				Server string `json:"server"`
				Type   string `json:"type"`
				Detour string `json:"detour"`
			} `json:"servers"`
			Final string `json:"final"`
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	return cfg.DNS.Servers
}

// ---- 1. обе ноги рендерятся в dns-блоке движка ----

func TestDNSFallback_LegsRenderInDNSBlock(t *testing.T) {
	d, logs, cfgFile := dnsFallbackScenario(t, model.DNSFallback{DotDirect: true, DohTunnel: true})
	d.tunTick(logs.add)

	servers := dnsServersFull(t, cfgFile)
	if len(servers) != 3 {
		t.Fatalf("dns-секция: %d серверов, хочу 3 (tunnel-dot, direct-dot, doh-tunnel); логи: %v", len(servers), logs.lines)
	}
	// порядок: dot-ранг выше doh; внутри dot — декларация (туннель), затем нога
	if servers[0].Type != "tls" || servers[0].Detour != "hy2-out" {
		t.Fatalf("server[0] — декларированное плечо через туннель: %+v", servers[0])
	}
	if servers[1].Type != "tls" || servers[1].Detour != "direct" {
		t.Fatalf("server[1] — dot-нога НАПРЯМУЮ (переживает смерть туннеля): %+v", servers[1])
	}
	if servers[2].Type != "https" || servers[2].Detour != "hy2-out" {
		t.Fatalf("server[2] — doh-нога через туннель: %+v", servers[2])
	}
	// final — декларация (ноги вторичны: гонка отвечает с них, когда плечо молчит)
	var cfg struct {
		DNS struct {
			Final      string `json:"final"`
			Optimistic bool   `json:"optimistic"`
		} `json:"dns"`
	}
	b, _ := os.ReadFile(cfgFile)
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("конфиг не JSON")
	}
	if cfg.DNS.Final != "kgate-up-0" {
		t.Fatalf("final: %q, хочу kgate-up-0 (декларация первична)", cfg.DNS.Final)
	}
	if !cfg.DNS.Optimistic {
		t.Fatal("serve-stale (optimistic) потерян при рендере ног")
	}
	// синтетики фейловера нет (OFF): ровно три записи, дублей нет
	if n := strings.Count(strings.Join([]string{servers[0].Server, servers[1].Server, servers[2].Server}, ","), "1.1.1.1"); n != 3 {
		t.Fatalf("серверов 1.1.1.1: %d, хочу 3 (плечо + 2 ноги)", n)
	}
}

// ---- 2. флип фейловера с dot_direct-ногой: без синтетического клона ----

func TestDNSFailover_TunnelDead_DotDirectLegSurvives(t *testing.T) {
	d, logs, cfgFile := dnsFallbackScenario(t, model.DNSFallback{DotDirect: true, DohTunnel: true})
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true // туннель подтверждённо мёртв
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	servers := dnsServersFull(t, cfgFile)
	if len(servers) != 1 {
		t.Fatalf("dns-секция при ON: %d серверов, хочу 1 (dot-нога direct); %v", len(servers), servers)
	}
	if servers[0].Type != "tls" || servers[0].Detour != "direct" || servers[0].Server != "1.1.1.1" {
		t.Fatalf("плечо фейловера: %+v, хочу dot 1.1.1.1:853 direct", servers[0])
	}
}

// синтетика-фолбэк (без флагов и без direct-декларации) — DoT direct:853,
// не прежний udp:53 (полевой профиль: UDP:53 деградирован).
func TestDNSFailover_TunnelDead_SyntheticLegIsDot853(t *testing.T) {
	d, logs, cfgFile := dnsFallbackScenario(t, model.DNSFallback{}) // без ног
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	servers := dnsServersFull(t, cfgFile)
	if len(servers) != 1 {
		t.Fatalf("dns-секция при ON без direct-плеч: %d серверов, хочу 1; %v", len(servers), servers)
	}
	if servers[0].Type != "tls" || servers[0].Server != "1.1.1.1" {
		t.Fatalf("синтетика: %+v, хочу DoT 1.1.1.1 (tls), не udp:53", servers[0])
	}
}

// ---- 3. health-монитор получает эффективное множество ----

func TestDNSHealthMonitor_EffectiveUpsIncludesLegs(t *testing.T) {
	cfg := &model.Config{}
	cfg.Host = "192.168.1.1"
	cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel},
	}
	cfg.DNS.Fallback = model.DNSFallback{DotDirect: true, DohTunnel: true}
	logs := &logcap{}
	m := newDNSHealthMonitor(cfg, func(string) string { return "" }, logs.add)
	if len(m.ups) != 3 {
		t.Fatalf("множество монитора: %d записей, хочу 3 (декларация + ноги): %v", len(m.ups), m.ups)
	}
	// пробы detour-ноги идут по заявленной цепи (dns-in), direct-ноги — напрямую
	direct := 0
	tunneled := 0
	for _, up := range m.ups {
		if up.Detour == model.DNSDetourTunnel {
			tunneled++
		} else {
			direct++
		}
	}
	if direct != 1 || tunneled != 2 {
		t.Fatalf("пути множества: direct=%d tunnel=%d, хочу 1/2", direct, tunneled)
	}

	// дедуп: задекларированный direct-эквивалент глушит dot-ногу
	cfg.DNS.Upstreams = append(cfg.DNS.Upstreams, model.DNSUpstream{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SNI: "my-own.example"})
	m2 := newDNSHealthMonitor(cfg, func(string) string { return "" }, logs.add)
	if len(m2.ups) != 3 {
		t.Fatalf("дедуп не сработал: %d записей, хочу 3: %v", len(m2.ups), m2.ups)
	}
	for _, up := range m2.ups {
		if up.Server == "1.1.1.1" && up.Proto == model.DNSProtoDOT && up.Detour != model.DNSDetourTunnel && up.SNI != "my-own.example" {
			t.Fatalf("форма владельца замещена синтетикой: %+v", up)
		}
	}
}
