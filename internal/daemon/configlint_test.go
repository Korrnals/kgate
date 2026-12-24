package daemon

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"kgate/internal/model"
)

// CONFIG LINT tests (wishlist №3, тикет 68a885ef п.3): известный класс —
// yaml-декларации detour и mtu дважды терялись рендером МОЛЧА. Хеппи-путь
// доказывает, что декларации ДОЕЗЖАЮТ до рендера; отрицательные тесты
// мутируют выход (модель регрессии rebuild-степа) и требуют находок.

// lintTestSkeleton — скелет из shipped-шаблона (тот же вход, что у тестов
// configgen: examples/etc/sing-box/config.json).
func lintTestSkeleton(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон examples/etc/sing-box/config.json: %v", err)
	}
	return b
}

// lintTestUpstreams — декларации обоих исторических классов: dot-апстрим
// с detour=tunnel (класс detour: рендерился direct — DNS мимо туннеля) и
// plain-udp (легаси-ветка).
func lintTestUpstreams() []model.DNSUpstream {
	return []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel, SNI: "one.one.one.one", SPKI: "ME1tqohFzVFDh3bF4wlAdsd+RFv6YeTKuKprLVIuh7s=", Priority: 10},
		{Server: "8.8.8.8", Proto: model.DNSProtoUDP},
	}
}

func lintTestInput(t *testing.T) LintInput {
	t.Helper()
	return LintInput{
		Skeleton:          lintTestSkeleton(t),
		Upstreams:         lintTestUpstreams(),
		MTU:               9000, // класс mtu: поле 16.12, откатывался на 1500 молча
		BlocklistDomains:  []string{"ads.example.com", "tracker.example.net"},
		BlocklistDeclared: true,
		BridgeHost:        "192.168.1.1",
	}
}

func lintRenderFor(t *testing.T, in LintInput) map[string]any {
	t.Helper()
	_, out, _, err := lintPipeline(in)
	if err != nil {
		t.Fatalf("lint-пайплайн: %v", err)
	}
	return out
}

func lintFindings(t *testing.T, in LintInput, skel, out map[string]any) []LintFinding {
	t.Helper()
	return lintDiff(in, skel, out).Findings
}

func lintSkelMap(t *testing.T, in LintInput) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(in.Skeleton, &m); err != nil {
		t.Fatalf("скелет: %v", err)
	}
	return m
}

// Хеппи-путь: обе декларации исторических классов доезжают до рендера,
// lint находит их на своих местах и не находит потерь.
func TestConfigLint_HappyPath_DeclarationsReachRender(t *testing.T) {
	in := lintTestInput(t)
	rep, err := LintRender(in)
	if err != nil {
		t.Fatalf("LintRender: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("ожидание 0 находок, получены: %+v", rep.Findings)
	}
	if rep.Checked < len(in.Upstreams)+1 /*mtu*/ +1 /*blocklist*/ {
		t.Fatalf("проверено деклараций %d, ожидалось ≥%d", rep.Checked, len(in.Upstreams)+2)
	}
	if rep.Leaves == 0 {
		t.Fatal("обход скелета не сверил ни одного листа")
	}
	// прямые доказательства известного класса: detour и mtu В рендере
	out := lintRenderFor(t, in)
	tun, tunOK := lookupPath(out, "inbounds").([]any)
	if !tunOK {
		t.Fatal("inbounds не массив")
	}
	mtuSeen := false
	for _, inb := range tun {
		m, _ := inb.(map[string]any)
		if tp, _ := m["type"].(string); tp == "tun" && num(m["mtu"]) == 9000 {
			mtuSeen = true
		}
	}
	if !mtuSeen {
		t.Fatal("класс mtu: tun.mtu=9000 не доехал до tun-инбаунда рендера")
	}
	sv := lookupPath(out, "dns.servers[0]")
	if sv == nil {
		t.Fatal("dns.servers пуст")
	}
	if d, _ := sv.(map[string]any)["detour"].(string); d != "hy2-out" {
		t.Fatalf("класс detour: dot-апстрим с detour=tunnel отрендерился с detour=%q, ожидался туннельный тег hy2-out", d)
	}
	if r := lookupPath(out, "dns.rules[0].rcode"); num(r) != 3 {
		t.Fatalf("блоклист: NXDOMAIN-правило не первое в dns.rules (rcode=%v)", r)
	}
}

// route-loop leg: tun.private_throws — покрытие декларации и честная
// находка, когда перекрывать нечего (скелет без catch-all ip_is_private).
func TestConfigLint_PrivateThrowsCoverage(t *testing.T) {
	in := lintTestInput(t)
	in.PrivateThrows = []string{"192.168.4.0/24", "10.1.10.0/24"}
	rep, err := LintRender(in)
	if err != nil {
		t.Fatalf("LintRender: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("throw-декларация доехала, а lint шумит: %+v", rep.Findings)
	}
	if rep.Checked < len(in.Upstreams)+1+1+len(in.PrivateThrows) {
		t.Fatalf("покрытие не посчитало throw-пулы: Checked=%d", rep.Checked)
	}
	out := lintRenderFor(t, in)
	rules, _ := lookupPath(out, "route.rules").([]any)
	catch, throw := -1, -1
	for i, r := range rules {
		m, _ := r.(map[string]any)
		if p, _ := m["ip_is_private"].(bool); p && catch < 0 {
			catch = i
		}
		if a, _ := m["action"].(string); a == "reject" {
			// K6: throw-форма генератора несёт назначение в ip_cidr
			dst, _ := m["ip_cidr"].([]any)
			for _, d := range dst {
				if s, _ := d.(string); s == "192.168.4.0/24" && throw < 0 {
					throw = i
				}
			}
		}
	}
	if throw < 0 || catch < 0 || throw > catch {
		t.Fatalf("throw-правило не встало раньше catch-all: throw=%d catch=%d", throw, catch)
	}

	// скелет без catch-all — декларация неприменима, находка с причиной
	in2 := lintTestInput(t)
	in2.PrivateThrows = []string{"192.168.4.0/24"}
	in2.Skeleton = skelWithoutCatchAll(t, in2.Skeleton)
	skel2 := lintSkelMap(t, in2)
	out2 := lintRenderFor(t, in2)
	lost := func() *LintFinding {
		fs := lintFindings(t, in2, skel2, out2)
		for i := range fs {
			if strings.HasPrefix(fs[i].Path, "tun.private_throws") {
				return &fs[i]
			}
		}
		return nil
	}()
	if lost == nil || lost.Kind != "lost" || !strings.Contains(lost.Detail, "catch-all") {
		t.Fatalf("хочу lost-находку с причиной про отсутствие catch-all, получил %+v", lost)
	}
}

// Отрицательный №1 (класс mtu): rebuild-степ потерял mtu tun-инбаунда —
// lint обязан дать находку lost.
func TestConfigLint_LostMTU_IsReported(t *testing.T) {
	in := lintTestInput(t)
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	tun := lookupPath(out, "inbounds").([]any)
	for _, inb := range tun {
		m, _ := inb.(map[string]any)
		if tp, _ := m["type"].(string); tp == "tun" {
			delete(m, "mtu") // модель регрессии rebuildInbounds
		}
	}
	f := lintFindings(t, in, skel, out)
	if len(f) == 0 || !strings.Contains(f[0].Path, "mtu") || f[0].Kind != "lost" {
		t.Fatalf("класс mtu: находка lost по mtu не поднялась, получены: %+v", f)
	}
}

// Отрицательный №2 (класс detour): rebuild-степ отрендерил detour=direct —
// lint обязан дать находку changed.
func TestConfigLint_ChangedDetour_IsReported(t *testing.T) {
	in := lintTestInput(t)
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	sv, _ := lookupPath(out, "dns.servers[0]").(map[string]any)
	sv["detour"] = "direct" // модель регрессии dnsDetourOf
	f := lintFindings(t, in, skel, out)
	found := false
	for _, x := range f {
		if strings.Contains(x.Path, "detour") && x.Kind == "changed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("класс detour: находка changed по detour не поднялась, получены: %+v", f)
	}
}

// Отрицательный №3 (общий обход): rebuild-степ снёс лист скелета вне зон
// собственности (outbounds — источник истины по туннелю) — находка.
func TestConfigLint_LostSkeletonLeaf_IsReported(t *testing.T) {
	in := lintTestInput(t)
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	obs := lookupPath(out, "outbounds").([]any)
	first, _ := obs[0].(map[string]any)
	for _, k := range []string{"server", "password", "up", "down"} {
		delete(first, k) // что-то из этого точно есть у hysteria2-аутбаунда
	}
	f := lintFindings(t, in, skel, out)
	if len(f) == 0 {
		t.Fatal("обход скелета: потерянные листья outbounds не подняты")
	}
	for _, x := range f {
		if !strings.HasPrefix(x.Path, "outbounds") {
			t.Fatalf("находка не по outbounds: %+v", x)
		}
	}
}

// Отрицательный №4 (блоклист): домен декларации потерян правилом — находка.
func TestConfigLint_BlocklistDomainLost_IsReported(t *testing.T) {
	in := lintTestInput(t)
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	rules := lookupPath(out, "dns.rules").([]any)
	r0, _ := rules[0].(map[string]any)
	r0["domain_suffix"] = []any{"ads.example.com"} // tracker.example.net потерян
	f := lintFindings(t, in, skel, out)
	found := false
	for _, x := range f {
		if strings.Contains(x.Path, "domain_suffix") && x.Kind == "changed" && strings.Contains(x.Detail, "tracker.example.net") {
			found = true
		}
	}
	if !found {
		t.Fatalf("блоклист: потеря домена не поднята, получены: %+v", f)
	}
}

// Fail-closed честность: detour-декларации без моста — рендер отказывает,
// lint НЕ маскирует это находкой, а громко отказывает (как тик демона).
func TestConfigLint_DetourWithoutBridgeHost_FailClosed(t *testing.T) {
	in := lintTestInput(t)
	in.BridgeHost = ""
	if _, err := LintRender(in); err == nil {
		t.Fatal("detour без моста: ожидался fail-closed отказ рендера")
	}
}

// Легаси-ветка: без апстримов dns-секция не трогается — lint молчит по
// dns, но mtu и обход скелета остаются под проверкой.
func TestConfigLint_Legacy_NoUpstreams_ZeroDnsFindings(t *testing.T) {
	in := lintTestInput(t)
	in.Upstreams = nil
	in.BlocklistDomains = nil
	in.BlocklistDeclared = false
	rep, err := LintRender(in)
	if err != nil {
		t.Fatalf("LintRender: %v", err)
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Path, "dns.") {
			t.Fatalf("легаси: находка по dns при пустых декларациях — allow-list течёт: %+v", f)
		}
	}
	if rep.Checked != 1 { // только mtu
		t.Fatalf("легаси: проверено деклараций %d, ожидалась 1 (mtu)", rep.Checked)
	}
}

// Отрицательный №5 (класс полевого дефекта 23.12, фикс v1.18.10):
// нетуннельная запись dns.servers с detour:"direct" — sing-box 1.14
// отвергает detour на встроенный пустой direct-outbound НА СТАРТЕ, а
// `sing-box check` класс не ловит (box конструируется без Start):
// check→swap→restart проходил гейт и убивал движок. Обязаны подняться ОБА
// барьера lint: stray-detour декларационной сверки и жёсткий инвариант
// lintNoDirectDetour (он ловит класс и на записях без пары в декларации —
// синтетических ногах dns.fallback).
func TestConfigLint_DirectDetourOnNonTunnel_IsReported(t *testing.T) {
	in := lintTestInput(t) // upstreams[1] = udp 8.8.8.8 без detour
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	servers, _ := lookupPath(out, "dns.servers").([]any)
	m, _ := servers[1].(map[string]any)
	if s, _ := m["server"].(string); s != "8.8.8.8" {
		t.Fatalf("фиксация дрейфнула: servers[1] = %v", m)
	}
	m["detour"] = directOutbound // модель регрессии: рендер снова пишет detour:"direct" на direct-запись
	stray, invariant := 0, 0
	for _, x := range lintFindings(t, in, skel, out) {
		if !strings.Contains(x.Path, "detour") || x.Kind != "changed" {
			continue
		}
		if strings.Contains(x.Detail, "empty direct outbound") {
			invariant++
		} else {
			stray++
		}
	}
	if stray == 0 || invariant == 0 {
		t.Fatalf("класс direct-detour: stray=%d invariant=%d — обязаны подняться оба барьера", stray, invariant)
	}
}

// Положительная нога (v1.18.10): эффективное множество С ногами dns.fallback
// рендерится чисто — фикс-рендер проходит собственный lint (CLI кормит
// LintInput.EffectiveUpstreams: ноги в зоне покрытия, дефект 23.12 lint
// поймал бы пре-деплой). Нога того же сервера, что декларация (1.1.1.1
// direct против 1.1.1.1 tunnel), матчится по классу пути и не даёт ложного
// stray-detour.
func TestConfigLint_FallbackLegs_CleanRender(t *testing.T) {
	in := lintTestInput(t)
	in.Upstreams = append(append([]model.DNSUpstream{}, lintTestUpstreams()...),
		model.DNSFallback{DotDirect: true, DohTunnel: true}.Legs()...)
	skel, out := lintSkelMap(t, in), lintRenderFor(t, in)
	for _, x := range lintFindings(t, in, skel, out) {
		if strings.Contains(x.Path, "detour") {
			t.Fatalf("нога дала detour-находку: %+v", x)
		}
	}
}
