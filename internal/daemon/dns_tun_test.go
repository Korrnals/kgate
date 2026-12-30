package daemon

// dns_tun_test — DNS-TUN (дизайн B, тикет 0a756639): золотая форма генерата
// (dns-in inbound, hijack-правило СТРОГО первым, detour-серверы tls c
// certificate_public_key_sha256, cache/optimistic/strategy), feed генератора
// декларацией, remediation ndm-поверхности = единственный мост.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"kgate/internal/dnsprobe"
	"kgate/internal/model"
)

// dnsTunView — структурная view генерата detour-режима (золотые поля).
type dnsTunView struct {
	Inbounds []struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	} `json:"inbounds"`
	Route struct {
		Rules []struct {
			Inbound any    `json:"inbound"`
			Action  string `json:"action"`
		} `json:"rules"`
	} `json:"route"`
	DNS struct {
		Servers []struct {
			Type    string `json:"type"`
			Tag     string `json:"tag"`
			Server  string `json:"server"`
			Detour  string `json:"detour"`
			TLSInfo struct {
				Enabled    bool     `json:"enabled"`
				Insecure   bool     `json:"insecure"`
				ServerName string   `json:"server_name"`
				PinSHA256  []string `json:"certificate_public_key_sha256"`
			} `json:"tls"`
		} `json:"servers"`
		Final            string `json:"final"`
		CacheCapacity    int    `json:"cache_capacity"`
		Optimistic       bool   `json:"optimistic"`
		Strategy         string `json:"strategy"`
		IndependentCache bool   `json:"independent_cache"`
	} `json:"dns"`
}

func genTunView(t *testing.T, out []byte) dnsTunView {
	t.Helper()
	var v dnsTunView
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("генерат не парсится: %v\n%s", err, out)
	}
	return v
}

func detourUps() []model.DNSUpstream {
	return []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel, SNI: "cloudflare-dns.com", Priority: 2},
		{Server: "https://9.9.9.9/dns-query", Proto: model.DNSProtoDOH, Detour: model.DNSDetourTunnel, SNI: "dns.quad9.net", Priority: 1},
	}
}

// Золотая форма detour-режима: dns-in direct-inbound на адресе роутера
// (testBridgeHost:5354 — ndm не принимает loopback в вербе моста),
// hijack-правило первым, tls/https-серверы с detour=route.final скелета,
// кэш-ключи блока, pin в поле 1.14.4, doh — host IP без path-мусора.
func TestConfigGen_DNSTun_Golden(t *testing.T) {
	out, err := buildTunSingBoxConfigFull(testSkeleton(t), nil, detourUps(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := genTunView(t, out)

	// (а) direct-inbound dns-in: loopback, порт константы, idempotent-тег
	var dnsIn *struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	}
	nDNSIn := 0
	for i := range v.Inbounds {
		if v.Inbounds[i].Tag == "dns-in" {
			nDNSIn++
			d := v.Inbounds[i]
			dnsIn = &d
		}
	}
	if nDNSIn != 1 || dnsIn == nil {
		t.Fatalf("dns-in inbound: %d штук (want ровно 1)", nDNSIn)
	}
	if dnsIn.Type != "direct" || dnsIn.Listen != testBridgeHost || dnsIn.ListenPort != model.DNSInboundPort {
		t.Fatalf("dns-in форма: %+v (want direct/%s/%d)", dnsIn, testBridgeHost, model.DNSInboundPort)
	}

	// (б) hijack-правило: СТРОГО первым (назначение 127.0.0.1 ловит
	// ip_is_private→direct catch-all — опережение обязательно), форма
	// {"inbound":"dns-in","action":"hijack-dns"} — единственная в конфиге
	if len(v.Route.Rules) == 0 {
		t.Fatal("route.rules пуст — hijack-правило не встало")
	}
	first := v.Route.Rules[0]
	if first.Action != "hijack-dns" {
		t.Fatalf("первое правило = action %q (want hijack-dns), правила: %+v", first.Action, v.Route.Rules)
	}
	if ib, ok := first.Inbound.(string); !ok || ib != "dns-in" {
		t.Fatalf("первое правило inbound = %v (want dns-in)", first.Inbound)
	}
	nHijack := 0
	for _, r := range v.Route.Rules {
		if r.Action == "hijack-dns" {
			nHijack++
		}
	}
	if nHijack != 1 {
		t.Fatalf("hijack-правил %d (want 1 — идемпотентность)", nHijack)
	}
	// скелетные правила не потеряны (sniff первым в скелете — после hijack)
	found := false
	for _, r := range v.Route.Rules[1:] {
		if r.Action == "sniff" {
			found = true
		}
	}
	if !found {
		t.Fatalf("скелетные правила после hijack потеряны: %+v", v.Route.Rules)
	}

	// (в) серверы: detour = route.final скелета (hy2-out), tls-опции, pin
	servers := v.DNS.Servers
	if len(servers) != 2 {
		t.Fatalf("servers = %d (want 2)", len(servers))
	}
	dot, doh := servers[0], servers[1]
	if dot.Type != "tls" || dot.Server != "1.1.1.1" || dot.Detour != "hy2-out" {
		t.Fatalf("dot-сервер: %+v (want tls/1.1.1.1/detour hy2-out)", dot)
	}
	if !dot.TLSInfo.Enabled || dot.TLSInfo.Insecure || dot.TLSInfo.ServerName != "cloudflare-dns.com" {
		t.Fatalf("dot tls: %+v", dot.TLSInfo)
	}
	if len(dot.TLSInfo.PinSHA256) != 0 {
		t.Fatalf("у фикстуры нет пина — поле не должно рендериться: %+v", dot.TLSInfo.PinSHA256)
	}
	if doh.Type != "https" || doh.Server != "9.9.9.9" || doh.Detour != "hy2-out" {
		t.Fatalf("doh-сервер: %+v (want https/9.9.9.9/detour hy2-out)", doh)
	}

	// (г) кэш-ключи блока: cache_capacity 4096, optimistic, strategy ipv4_only
	if v.DNS.CacheCapacity != 4096 || !v.DNS.Optimistic || v.DNS.Strategy != "ipv4_only" {
		t.Fatalf("dns-блок: cache_capacity=%d optimistic=%v strategy=%q", v.DNS.CacheCapacity, v.DNS.Optimistic, v.DNS.Strategy)
	}
	if v.DNS.IndependentCache {
		t.Fatal("independent_cache попал в генерат (deprecated 1.14 — не тащить)")
	}
	// final → детур-сервер высшего приоритета; ddr перекинут
	if v.DNS.Final != "kgate-up-0" {
		t.Fatalf("final = %q", v.DNS.Final)
	}
	if !strings.Contains(string(out), `"default_domain_resolver": {`) || !strings.Contains(string(out), `"server": "kgate-up-0"`) {
		t.Fatalf("ddr не перекинут на final:\n%s", out)
	}
}

// Смешанный список: detour-апстримы идут через туннель, легаси-записи того же
// списка — direct (per-upstream семантика, не режимный переключатель).
func TestConfigGen_DNSTun_MixedDetour(t *testing.T) {
	ups := append(detourUps(), model.DNSUpstream{Server: "77.88.8.8", Proto: model.DNSProtoUDP})
	out, err := buildTunSingBoxConfigFull(testSkeleton(t), nil, ups, tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := genTunView(t, out)
	if len(v.DNS.Servers) != 3 {
		t.Fatalf("servers = %d (want 3)", len(v.DNS.Servers))
	}
	udp := v.DNS.Servers[2]
	if udp.Detour != "" {
		t.Fatalf("легаси-запись detour = %q (want: ключ отсутствует — plain dialer; детур-ключ только на туннельных)", udp.Detour)
	}
	// смешанный список = детур-режим: мост и кэш-ключи на месте
	if v.DNS.CacheCapacity != 4096 || v.DNS.Strategy != "ipv4_only" {
		t.Fatalf("смешанный список потерял кэш-ключи: %+v", v.DNS)
	}
}

// Idempotent re-генерация: конфиг с артефактами прошлого прогона (dns-in,
// hijack, серверы) на том же входе — байт-в-байт тот же генерат.
func TestConfigGen_DNSTun_Idempotent(t *testing.T) {
	skel := testSkeleton(t)
	out1, err := buildTunSingBoxConfigFull(skel, nil, detourUps(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация 1: %v", err)
	}
	out2, err := buildTunSingBoxConfigFull(out1, nil, detourUps(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация из генерата: %v", err)
	}
	if string(out1) != string(out2) {
		t.Fatalf("re-генерация не идемпотентна (скелетом стал прошлый генерат)")
	}
}

// Легаси (все detour="") не получает ни моста, ни hijack-правила, ни
// кэш-ключей — merge-семантика прежняя (прочие dns-ключи скелета живут).
func TestConfigGen_DNSTun_LegacyUntouched(t *testing.T) {
	skel := testSkeleton(t)
	ups := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: testSPKIPin()}}
	out, err := buildTunSingBoxConfigFull(skel, nil, ups, tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	for _, forbidden := range []string{"dns-in", "hijack-dns", `"cache_capacity"`, `"optimistic"`, `"strategy"`} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("легаси-генерат содержит %q:\n%s", forbidden, out)
		}
	}
	// пин в легаси тоже рендерится (поле 1.14.4 валидно в обоих режимах)
	if !strings.Contains(string(out), "certificate_public_key_sha256") {
		t.Fatalf("легаси-генерат потерял spki-пин:\n%s", out)
	}
}

// healthyDNSUpstreams в детур-режиме кормит генератор ДЕКЛАРАЦИЕЙ
// (bootstrap-deadlock: dns-in слушает только в сгенерённом конфиге —
// probe-gating не дал бы блоку родиться), в легаси — healthy-списком.
func TestHealthyDNSUpstreams_DetourDeclaration(t *testing.T) {
	ups := detourUps()
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	d := &Daemon{cfg: cfg}
	if d.dnsH != nil {
		t.Fatal("фикстура: dnsH должен быть nil")
	}
	if got := d.healthyDNSUpstreams(); got != nil {
		t.Fatalf("без монитора ожидается nil (fail-current), got %+v", got)
	}
	// с монитором: детур — декларация целиком (пробы не важны)
	d.dnsH = newTestMonitor(t, ups, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 0, fmt.Errorf("down") // даже все мертвы — блок рождается
	})
	got := d.healthyDNSUpstreams()
	if len(got) != len(ups) || got[0].Server != "1.1.1.1" {
		t.Fatalf("детур: want декларация [%v], got %+v", ups, got)
	}
	// легаси — probe-gated healthyList
	legacy := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT}}
	cfg.DNS.Upstreams = legacy
	d.dnsH = newTestMonitor(t, legacy, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 0, fmt.Errorf("down")
	})
	if got := d.healthyDNSUpstreams(); len(got) != 0 {
		t.Fatalf("легаси all-dead: want nil, got %+v", got)
	}
}

// ---- remediation ndm-поверхности детур-режима ----

// Пустой ndm: ставится ровно мост, dot/doh-вербы апстримов НЕ генерятся.
func TestDNSRemediationDetour_BridgeOnly(t *testing.T) {
	ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
	m := newTestMonitor(t, detourUps(), ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.round()
	got := ndm.show()
	if !strings.Contains(got, "ip name-server "+model.DNSInboundAddr(testBridgeHost)) {
		t.Fatalf("мост не поставлен: %q (verbs %v)", got, ndm.verbs)
	}
	if strings.Contains(got, "dns-proxy") {
		t.Fatalf("детур-режим генерит ndm dot/doh-вербы (апстримы ndm не ходят): %q", got)
	}
	if !strings.Contains(got, "ip route 0.0.0.0/0 ISP") {
		t.Fatalf("чужие строки running-config тронуты: %q", got)
	}
}

// Легаси-хвосты (апстримы ndm / ndm-side бридж 40500) вычищаются, мост
// остаётся ровно один — пост-состояние ⊇ {мост} ≠ ∅.
func TestDNSRemediationDetour_CleansLegacySurface(t *testing.T) {
	ndm := newHealthNDM("ip name-server 77.88.8.8\nip name-server 127.0.0.1:40500\ndns-proxy tls upstream 1.1.1.1 853\nip route 0.0.0.0/0 ISP\n")
	m := newTestMonitor(t, detourUps(), ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.round()
	got := ndm.show()
	if strings.Count(got, "ip name-server") != 1 || !strings.Contains(got, "ip name-server "+model.DNSInboundAddr(testBridgeHost)) {
		t.Fatalf("после детур-remediation ndnproxy-поверхность ≠ мост: %q", got)
	}
	if strings.Contains(got, "40500") || strings.Contains(got, "dns-proxy") {
		t.Fatalf("легаси-записи не вычищены: %q", got)
	}
}

// Идемпотентность: сошедшееся (ровно мост) — следующий раунд без вербов.
func TestDNSRemediationDetour_Idempotent(t *testing.T) {
	ndm := newHealthNDM("ip name-server " + model.DNSInboundAddr(testBridgeHost) + "\n")
	m := newTestMonitor(t, detourUps(), ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.round()
	if n := len(ndm.verbs); n != 0 {
		t.Fatalf("сошедшееся состояние: вербов быть не должно, было %d (%v)", n, ndm.verbs)
	}
}

// Replace-before-remove: show недоступен — ndm не тронут (fail-current).
func TestDNSRemediationDetour_ShowUnavailable(t *testing.T) {
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	m := newTestMonitor(t, detourUps(), ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.showFn = func() string { return "" }
	m.round()
	if len(ndm.verbs) != 0 {
		t.Fatalf("show-отказ: вербы не должны исполняться: %v", ndm.verbs)
	}
}

// Detour-проба идёт в цепь dns-in (заявленный путь), легаси — напрямую.
func TestDNSProbeDetour_ChainTarget(t *testing.T) {
	cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: detourUps()}}
	var probed []string
	m := newDNSHealthMonitor(cfg, func(string) string { return "" }, func(string) {})
	m.probeFn = func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
		_ = timeout
		probed = append(probed, up.Server)
		return 10 * time.Millisecond, nil
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 5 * time.Millisecond, nil }
	m.round()
	if len(probed) != 2 {
		t.Fatalf("проб Detour-апстримов: %d (want 2)", len(probed))
	}

	// Прод-seam монитора: detour-апстрим пробуется на <host>:<dns-in>
	// (probeUpstream не для detour). Цель локализована in-process
	// loopback-слушателем (KGATE/P26): прежняя ставка на «192.0.2.1:5354
	// нерутируем» краснела на машинах, где tun-интерфейс перехватывает
	// TEST-NET и снаружи на него отвечают. bridgeHost подставлен напрямую
	// (прецедент поля: osc_toggle_test.go); деривация bridgeHost из
	// декларации (включая loopback-отказ) запинена отдельно —
	// TestDNSHealth_InvalidBridgeHost_FailClosed (эта пакета) и
	// model.TestDNSBridgeHostValidation.
	up := model.DNSUpstream{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}
	prod := newDNSHealthMonitor(cfg, func(string) string { return "" }, func(string) {})
	if prod.bridgeHost != testBridgeHost {
		t.Fatalf("bridgeHost обязан сойти из декларации host=%q, получен %q", cfg.Host, prod.bridgeHost)
	}
	prod.bridgeHost = "127.0.0.1"
	target := model.DNSInboundAddr(prod.bridgeHost)

	// (а) цепь жива: in-process dns-in listener принимает реальный
	// canary-запрос и отвечает (ID эхом, QR=1). Пинирует и цель (запрос
	// прилетает на <host>:<dns-in>, а не напрямую апстриму), и форму
	// запроса (dnsprobe-canary).
	pc, err := net.ListenPacket("udp", target)
	if err != nil {
		t.Fatalf("bind локальной цепи dns-in %s: %v (порт занят вне теста — среда негерметична)", target, err)
	}
	seen := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1024)
		n, peer, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			return
		}
		seen <- append([]byte(nil), buf[:n]...)
		resp := append([]byte(nil), buf[:n]...)
		resp[2] |= 0x80 // QR=1; ID уже совпадает эхом — критерий dnsprobe.respOK
		_, _ = pc.WriteTo(resp, peer)
	}()
	if _, err := prod.probeFn(up, time.Second); err != nil {
		pc.Close()
		t.Fatalf("живая цепь dns-in на %s: прод-proba detour обязана проходить: %v", target, err)
	}
	var q []byte
	select {
	case q = <-seen:
	case <-time.After(3 * time.Second):
		pc.Close()
		t.Fatalf("listener %s не увидел ни одного запроса: прод-proba пошла мимо цепи dns-in", target)
	}
	pc.Close()
	zone := dnsprobe.CanaryName()
	zone = zone[strings.IndexByte(zone, '.')+1:] // зона canary — из того же источника, без хардкода
	var want []byte
	for _, lb := range strings.Split(zone, ".") {
		want = append(want, byte(len(lb)))
		want = append(want, lb...)
	}
	want = append(want, 0) // корень имени
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 || !bytes.Contains(q, want) {
		t.Fatalf("listener принял не dnsprobe-canary-запрос (QDCOUNT/QNAME): % x", q)
	}

	// (б) цепь мертва: слушателя на цели нет — честный отказ на локализованной
	// цели (loopback port unreachable либо таймаут), маршрутная таблица хоста
	// не задействована. Если бы на 127.0.0.1:5354 отвечал кто-то вне теста —
	// нога краснеет как есть: среда занята, это верный вердикт, а не ложный зелёный.
	if _, err := prod.probeFn(up, time.Second); err == nil {
		t.Fatalf("мёртвая цепь dns-in: прод-proba обязана падать, получен успех — на %s отвечает кто-то вне теста", target)
	}
}
