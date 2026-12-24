package daemon

// К5-hardening п.1 (поле, деплой №1.5): doh-декларация (proto: doh, server
// https://1.1.1.1/dns-query, detour: tunnel) НЕ доезжала до живого sing-box
// конфига под ядром 1.14.10.
//
// Разбор причины (пинен этими тестами):
//  1. версия-гейт sbcaps.go (dest_ip) гейтит ТОЛЬКО guard-правила — dns-секция
//     rebuildDNSBlock на NoDestIP-профиле рендерится как прежде (тест 1:
//     ОБА сервера в кандидате на обоих профилях, dns-блок профиль-независим).
//     Полевой канал смерти был другой: check-reject ЦЕЛОГО конфига под 1.14.10
//     держал apply-канал мёртвым (легаси-рендер К5-core его открыл);
//  2. остаточный гейт доставки — dns-only-дефер tunTick: конфиг на диске от
//     OSC-отката/прошлого демона без doh + неизменная матрица = дефер глотал
//     декларационную дельту НАВСЕГДА (тест 2: первая генерация процесса
//     декларацию применяет, mid-run компромисс kgate-015 сохранён).
// Тест 3 — real-check золотая проба на сеаме KGATE_SINGBOX_BIN (1.14.10).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// dohDotView — view dns-серверов кандидата (форма rebuildDNSBlock: doh —
// host из URL + path; tls-поддерево с SPKI-пином certificate_public_key_sha256).
type dohDotView struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	Path       string `json:"path"`
	ServerPort int    `json:"server_port"`
	Detour     string `json:"detour"`
	TLS        struct {
		Enabled    bool   `json:"enabled"`
		ServerName string `json:"server_name"`
		SPKI       string `json:"certificate_public_key_sha256"`
	} `json:"tls"`
}

type dohDotConfigView struct {
	DNS struct {
		Servers []dohDotView `json:"servers"`
		Final   string       `json:"final"`
	} `json:"dns"`
	Route struct {
		Rules []tunRule `json:"rules"`
	} `json:"route"`
}

func unmarshalDohDot(t *testing.T, out []byte) dohDotConfigView {
	t.Helper()
	var v dohDotConfigView
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("кандидат не разбирается: %v\n%s", err, out)
	}
	return v
}

// skelWithTunnelFinal — скелет с route.final=hy2-out (прод-форма: detour dns
// ссылается на туннельный outbound; examples-скелет несёт final=system — тег
// dns-сервера, который rebuildDNSBlock заменяет, и detour на него был бы
// висячим).
func skelWithTunnelFinal(t *testing.T) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(testSkeleton(t), &cfg); err != nil {
		t.Fatalf("скелет не разбирается: %v", err)
	}
	route, _ := cfg["route"].(map[string]any)
	route["final"] = "hy2-out"
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// dohDotUps — декларация поля (деплой №1.5): dot + doh, оба через туннель.
func dohDotUps() []model.DNSUpstream {
	return []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: testSPKIPin(), Detour: model.DNSDetourTunnel},
		{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH, Detour: model.DNSDetourTunnel},
	}
}

// TestConfigGen_DohDot_NoDestIPProfile_BothServers — регресс поля: декларация
// dot+doh рендерится NoDestIP-профилем (ядро 1.14.10) с ОБЕИМИ серверами;
// dns-блок профиль-независим (байт-в-байт одинаков на guarded и легаси).
func TestConfigGen_DohDot_NoDestIPProfile_BothServers(t *testing.T) {
	skel := skelWithTunnelFinal(t)
	segs := []tunSegmentInput{baseSeg()}
	legacy, err := buildTunSingBoxConfigGuarded(skel, segs, dohDotUps(), tunMTU, testBridgeHost,
		tunGuardInput{NoDestIP: true})
	if err != nil {
		t.Fatalf("NoDestIP-рендер dot+doh отказал: %v", err)
	}
	v := unmarshalDohDot(t, legacy)
	if len(v.DNS.Servers) != 2 {
		t.Fatalf("dns.servers = %d записей, хочу 2 (dot И doh): %+v", len(v.DNS.Servers), v.DNS.Servers)
	}
	byType := map[string]dohDotView{}
	for _, s := range v.DNS.Servers {
		byType[s.Type] = s
	}
	tlsS, ok := byType["tls"]
	if !ok {
		t.Fatalf("dot-сервера (tls) нет в кандидате: %+v", v.DNS.Servers)
	}
	dohS, ok := byType["https"]
	if !ok {
		t.Fatalf("doh-сервера (https) нет в кандидате: %+v", v.DNS.Servers)
	}
	if tlsS.Server != "1.1.1.1" || tlsS.ServerPort != 853 || tlsS.Detour != "hy2-out" {
		t.Fatalf("dot-запись кривая: %+v", tlsS)
	}
	if tlsS.TLS.SPKI != testSPKIPin() || tlsS.TLS.ServerName != "1.1.1.1" {
		t.Fatalf("tls-поддерево dot кривое: %+v", tlsS.TLS)
	}
	if dohS.Server != "1.1.1.1" || dohS.Path != "/dns-query" || dohS.Detour != "hy2-out" {
		t.Fatalf("doh-запись кривая: %+v", dohS)
	}
	if dohS.TLS.ServerName != "1.1.1.1" || dohS.TLS.Enabled != true {
		t.Fatalf("tls-поддерево doh кривое: %+v", dohS.TLS)
	}
	if v.DNS.Final != "kgate-up-0" {
		t.Fatalf("dns.final = %q, хочу kgate-up-0", v.DNS.Final)
	}
	for i, r := range v.Route.Rules {
		if len(r.DestIP) > 0 {
			t.Fatalf("NoDestIP-кандидат несёт dest_ip (правило %d) — профиль не легаси: %+v", i, r)
		}
	}

	// профиль-независимость: guarded-рендер того же входа обязан дать
	// байт-в-байт тот же dns-блок (версия-гейт не трогает dns-секцию)
	guarded, err := buildTunSingBoxConfigGuarded(skel, segs, dohDotUps(), tunMTU, testBridgeHost,
		tunGuardInput{})
	if err != nil {
		t.Fatalf("guarded-рендер отказал: %v", err)
	}
	dnsOf := func(b []byte) string {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		dnsB, err := json.Marshal(m["dns"])
		if err != nil {
			t.Fatal(err)
		}
		return string(dnsB)
	}
	if dnsOf(legacy) != dnsOf(guarded) {
		t.Fatal("dns-блок зависит от профиля guard'а — версия-гейт трогает dns-секцию (регресс поля)")
	}
}

// TestTunTick_FirstGenAppliesDnsDeclaration_NoDefer — остаточный гейт доставки
// (поле 24.12): конфиг на диске от OSC-отката/прошлого демона без doh,
// матрица не менялась → dns-only-дефер глотал декларационную дельту навсегда.
// Первая генерация жизни процесса декларацию применяет; mid-run компромисс
// kgate-015 п.3 (dns-only без рестарта) сохранён на следующих тиках.
func TestTunTick_FirstGenAppliesDnsDeclaration_NoDefer(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)

	// прогон 1 («прошлый процесс»): монитор не заведён — диск получает
	// матрицу без dns-блока (формально: то, что оставил бы OSC-откат .bak)
	d1, logs1, _ := tunTickDriver(t, cfgFile)
	d1.tunTick(logs1.add)
	base, err := os.ReadFile(cfgFile)
	if err != nil || !strings.Contains(string(base), "KILLSWITCH") && len(base) == 0 {
		t.Fatalf("база на диске не записана: %v", err)
	}

	// прогон 2 (свежий процесс после рестарта): декларация dot+doh появилась,
	// матрица не менялась
	d2, logs2, scripts2 := tunTickDriver(t, cfgFile)
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: testSPKIPin()},
		{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH},
	}
	m := newTestMonitor(t, ups, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.round()
	d2.dnsH = m
	d2.tunTick(logs2.add)
	if c := logs2.count("изменился ТОЛЬКО dns-блок"); c != 0 {
		t.Fatalf("бут-рендер депферил dns-декларацию (%d строк) — doh застрял вне живого конфига (поле 24.12): %v", c, logs2.lines)
	}
	checks := 0
	for _, s := range *scripts2 {
		if strings.Contains(s, "check -c") {
			checks++
		}
	}
	if checks != 1 {
		t.Fatalf("бут-рендер не дошёл до apply (check-проб %d, хочу 1)", checks)
	}
	applied, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(applied), `"type": "https"`) || !strings.Contains(string(applied), `"type": "tls"`) {
		t.Fatalf("в применённом конфиге нет ОБЕИХ записей dot+doh:\n%s", applied)
	}

	// тик 2 того же процесса: dns-дельта (третий апстрим) при неизменной
	// матрице — mid-run дефер честен (компромисс kgate-015 жив)
	ups2 := append(append([]model.DNSUpstream{}, ups...),
		model.DNSUpstream{Server: "9.9.9.9", Proto: model.DNSProtoDOT, SPKI: testSPKIPin()})
	m2 := newTestMonitor(t, ups2, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m2.round()
	d2.dnsH = m2
	d2.tunTick(logs2.add)
	if c := logs2.count("изменился ТОЛЬКО dns-блок"); c != 1 {
		t.Fatalf("mid-run dns-only-дефер не отлогирован (%d, хочу 1) — компромисс kgate-015 потерян: %v", c, logs2.lines)
	}
}

// TestGoldenConfig_DohDot_NoDestIP_RealSingBoxCheck — real-check золотая
// проба (env-gate KGATE_SINGBOX_BIN, паттерн
// TestGoldenConfig_DriftCleanup_RealSingBoxCheck): кандидат NoDestIP-профиля
// с декларацией dot+doh (detour tunnel) обязан проходить check 1.14.10 —
// тип https поддерживается ядром из коробки.
func TestGoldenConfig_DohDot_NoDestIP_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	legacy, err := buildTunSingBoxConfigGuarded(skelWithTunnelFinal(t), []tunSegmentInput{baseSeg()},
		dohDotUps(), tunMTU, testBridgeHost, tunGuardInput{NoDestIP: true})
	if err != nil {
		t.Fatalf("NoDestIP-рендер dot+doh отказал: %v", err)
	}
	path := filepath.Join(t.TempDir(), "doh-dot-legacy.json")
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if check := sh(shQuote(bin) + " check -c " + shQuote(path)); strings.HasPrefix(check, "ERR(") {
		t.Fatalf("кандидат dot+doh отвергнут реальным check %s: %s", bin, check)
	}
	fmt.Fprintln(os.Stderr, "kgate-test: real-check dot+doh кандидата пройден сеамом", bin)
}
