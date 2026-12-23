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
	return dnsFallbackScenarioUps(t, []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}, // полевой профиль: единственное плечо через туннель
	}, flags)
}

// dnsFallbackScenarioUps — тот же стенд с произвольной декларацией
// апстримов (ordering-кейсы: декларация только из doh и т.п.).
func dnsFallbackScenarioUps(t *testing.T, ups []model.DNSUpstream, flags model.DNSFallback) (*Daemon, *logcap, string) {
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
	cfg.DNS.Upstreams = ups
	cfg.DNS.Fallback = flags
	d, logs, _ := tunTickDriverCfg(t, cfgFile, cfg)
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add) // эффективное множество без горутины монитора
	return d, logs, cfgFile
}

// setRouteFinal — полевая форма скелета: route.final подписочного конфига —
// селекторный тег sub-proxy, а не статический hy2-out тестового шаблона.
// detour туннельных ног рендерится из route.final (buildTunSingBoxConfigFull).
func setRouteFinal(t *testing.T, cfgFile, tag string) {
	t.Helper()
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("скелет не JSON: %s", b)
	}
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		t.Fatal("скелет без route")
	}
	route["final"] = tag
	cfg["route"] = route
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dnsServersRaw — dns-серверы живым map-срезом (ловим САМО ПРИСУТСТВИЕ ключа
// detour, которое struct-декод в dnsServersFull не отличает от пустой
// строки) + dns.final.
func dnsServersRaw(t *testing.T, cfgFile string) ([]map[string]any, string) {
	t.Helper()
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("живой конфиг не читается: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Final   string           `json:"final"`
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	return cfg.DNS.Servers, cfg.DNS.Final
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
	// порядок: декларация первична, ноги после (dot-ранг выше doh)
	if servers[0].Type != "tls" || servers[0].Detour != "hy2-out" {
		t.Fatalf("server[0] — декларированное плечо через туннель: %+v", servers[0])
	}
	// dot-нога — БЕЗ ключа detour (plain dialer движка = прямой dial):
	// литерал detour:"direct" = FATAL старта sing-box 1.14 (поле 23.12,
	// «detour to an empty direct outbound makes no sense»)
	if servers[1].Type != "tls" || servers[1].Detour != "" {
		t.Fatalf("server[1] — dot-нога НАПРЯМУЮ без detour-ключа (переживает смерть туннеля): %+v", servers[1])
	}
	if servers[2].Type != "https" || servers[2].Detour != "hy2-out" {
		t.Fatalf("server[2] — doh-нога через туннель: %+v", servers[2])
	}
	// final — декларация (ноги вторичны: рабочий момент ноги — флип DNS-FAILOVER)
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
	// P1-критерий (TunnelDead → dot-нога отвечает): единственный сервер =
	// нога, БЕЗ ключа detour (plain dialer — прямой dial мимо мёртвого
	// туннеля; detour:"direct" = FATAL старта, поле 23.12) и на dns.final —
	// запросы LAN обслуживает именно она.
	if servers[0].Type != "tls" || servers[0].Detour != "" || servers[0].Server != "1.1.1.1" {
		t.Fatalf("плечо фейловера: %+v, хочу dot 1.1.1.1:853 без detour-ключа", servers[0])
	}
	assertNoDirectDetourKey(t, cfgFile)
	var cfg struct {
		DNS struct {
			Final string `json:"final"`
		} `json:"dns"`
	}
	b, _ := os.ReadFile(cfgFile)
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("конфиг не JSON")
	}
	if cfg.DNS.Final != "kgate-up-0" {
		t.Fatalf("final при ON: %q, хочу kgate-up-0 (dot-нога — единственный отвечающий)", cfg.DNS.Final)
	}
}

// assertNoDirectDetourKey — жёсткий инвариант рендера (класс полевого дефекта
// 23.12): ни одна запись dns.servers не несёт ключ detour со значением
// "direct" — sing-box 1.14 отвергает detour на встроенный пустой direct
// outbound НА СТАРТЕ (check его не ловит: box конструируется без Start).
// Проверяет именно ОТСУТСТВИЕ ключа на нетуннельных записях, а не пустую
// строку в нём.
func assertNoDirectDetourKey(t *testing.T, cfgFile string) {
	t.Helper()
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("конфиг не читается: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("конфиг не JSON: %s", b)
	}
	for i, sv := range cfg.DNS.Servers {
		d, has := sv["detour"]
		if has && d == directOutbound {
			t.Fatalf("dns.servers[%d]: detour=%v — FATAL старта sing-box 1.14 «detour to an empty direct outbound makes no sense» (direct-апстрим рендерится БЕЗ ключа detour)", i, d)
		}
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

// ---- 4. полевой repro v1.18.9 (дефект 23.12, фикс v1.18.10) ----
//
// Включение dns.fallback.dot_direct при декларированной туннельной ноге
// (полевой профиль: единственный DoT-апстрим detour=tunnel, route.final
// подписки = sub-proxy) уехало в движок записью с detour:"direct" —
// sing-box 1.14 отвергает detour на встроенный пустой direct-outbound НА
// СТАРТЕ (transport Start → InitializeDetour, «detour to an empty direct
// outbound makes no sense»; `sing-box check` класс не ловит — box
// конструируется без Start): движок умер, DNS мёртв, LAN падал. Контракт
// фикса: нога — ДОПОЛНИТЕЛЬНЫЙ апстрим со СВОЕЙ семантикой пути (прямой
// DoT:853 без detour-ключа = plain dialer движка), detour/тег/финал
// декларированной ноги НЕИЗМЕННЫ.

func TestDNSFallback_DotDirect_FieldRepro_DeclaredLegUntouched(t *testing.T) {
	d, logs, cfgFile := dnsFallbackScenario(t, model.DNSFallback{DotDirect: true})
	setRouteFinal(t, cfgFile, "sub-proxy") // полевая форма: селекторный тег подписки
	d.tunTick(logs.add)

	servers, final := dnsServersRaw(t, cfgFile)
	if len(servers) != 2 {
		t.Fatalf("dns.servers: %d записей, хочу 2 (декларация + dot-нога); логи: %v", len(servers), logs.lines)
	}
	decl := servers[0]
	if decl["tag"] != "kgate-up-0" || decl["type"] != "tls" || decl["server"] != "1.1.1.1" {
		t.Fatalf("декларированная нога потеряла форму/тег: %+v", decl)
	}
	if decl["detour"] != "sub-proxy" {
		t.Fatalf("detour декларированной туннельной ноги изменён: %v, хочу sub-proxy (дефект v1.18.9: нога переписала detour декларации → FATAL движка)", decl["detour"])
	}
	leg := servers[1]
	if leg["tag"] != "kgate-up-1" || leg["type"] != "tls" || leg["server"] != "1.1.1.1" {
		t.Fatalf("dot-нога потеряла форму/тег: %+v", leg)
	}
	if det, has := leg["detour"]; has {
		t.Fatalf("direct-нога несёт ключ detour (%v): прямой путь = plain dialer БЕЗ detour-ключа; литерал detour:\"direct\" = FATAL старта sing-box 1.14", det)
	}
	// своя семантика пути ноги: документированная DoT-форма (SNI + RFC 7858)
	tls, _ := leg["tls"].(map[string]any)
	if tls == nil || tls["server_name"] != "cloudflare-dns.com" {
		t.Fatalf("tls-форма ноги: %+v, хочу server_name cloudflare-dns.com", tls)
	}
	if leg["server_port"] != float64(853) {
		t.Fatalf("порт ноги: %v, хочу 853", leg["server_port"])
	}
	if final != "kgate-up-0" {
		t.Fatalf("dns.final = %q, хочу kgate-up-0 (декларация владельца первична)", final)
	}
	assertNoDirectDetourKey(t, cfgFile)
}

// Нога не переопределяет декларацию даже когда proto-ранг выводит её вперёд:
// декларация ТОЛЬКО из doh + dot-нога — прежний чистый proto-rank (dot < doh)
// ставил ногу на kgate-up-0 и dns.final (синтетика становилась первичным
// резолвером). После фикса ноги всегда после декларации.
func TestDNSFallback_LegsNeverOutrankDeclaration(t *testing.T) {
	d, logs, cfgFile := dnsFallbackScenarioUps(t, []model.DNSUpstream{
		{Server: "https://9.9.9.9/dns-query", Proto: model.DNSProtoDOH, Detour: model.DNSDetourTunnel},
	}, model.DNSFallback{DotDirect: true})
	d.tunTick(logs.add)

	servers, final := dnsServersRaw(t, cfgFile)
	if len(servers) != 2 {
		t.Fatalf("dns.servers: %d записей, хочу 2; логи: %v", len(servers), logs.lines)
	}
	if servers[0]["tag"] != "kgate-up-0" || servers[0]["type"] != "https" || servers[0]["server"] != "9.9.9.9" || servers[0]["detour"] != "hy2-out" {
		t.Fatalf("декларация doh потеряла первичную позицию: %+v", servers[0])
	}
	if final != "kgate-up-0" {
		t.Fatalf("dns.final = %q — нога не может стать первичным резолвером (декларация первична)", final)
	}
	if servers[1]["type"] != "tls" || servers[1]["server"] != "1.1.1.1" {
		t.Fatalf("dot-нога потеряла форму: %+v", servers[1])
	}
	if det, has := servers[1]["detour"]; has {
		t.Fatalf("direct-нога несёт detour (%v) — хочу без ключа (plain dialer)", det)
	}
	assertNoDirectDetourKey(t, cfgFile)
}
