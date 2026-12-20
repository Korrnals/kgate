package deploy

import (
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// wave-2 F1: детект платформы для destroy — ТОЧНОЕ сравнение после TrimSpace.
// Подстрока "openwrt" матчит и "non-openwrt" — эхо Keenetic/Entware (основной
// платформы), из-за чего destroy детерминированно отказывал там, где он
// легитимен.
func TestPlatformIsOpenWrt(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"openwrt", true},
		{"openwrt\n", true},
		{"  openwrt  ", true},
		{"non-openwrt", false},
		{"", false},
		{"\n", false},
	}
	for _, c := range cases {
		if got := platformIsOpenWrt(c.out); got != c.want {
			t.Fatalf("platformIsOpenWrt(%q) = %v, want %v", c.out, got, c.want)
		}
	}
}

// wave-3 N-7: замкнутое множество эхо детекта — пустой вывод или мусор
// (транзиентный сбой транспорта ssh) НЕ считаются детектированными;
// destroy обязан отказать, а не продолжать вслепую.
func TestPlatformDetectKnown(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"openwrt", true},
		{"non-openwrt", true},
		{"openwrt\n", true},
		{"  non-openwrt  ", true},
		{"", false},
		{"\n", false},
		{"мусор", false},
		{"openwrt non-openwrt", false},
		{"OpenWrt", false},
	}
	for _, c := range cases {
		if got := platformDetectKnown(c.out); got != c.want {
			t.Fatalf("platformDetectKnown(%q) = %v, want %v", c.out, got, c.want)
		}
	}
}

// ---- каскад-2: декларативные dns.upstreams (структурный близнец dns.hosts) ----

func upstreamsFixture() []model.DNSUpstream {
	return []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP},
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 5, SNI: "cloudflare-dns.com",
			SPKI: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", On: "eth3"},
		{Server: "https://dns.google/dns-query", Proto: model.DNSProtoDOH, Priority: 1},
	}
}

// Пустой running-config: все три семейства в плане, порядок = priority desc
// (dot 5 → doh 1 → udp 0), вербы — truth table kgate-015 (AddVerb).
func TestDNSUpstreamsPlan_AllMissing(t *testing.T) {
	plan := DNSUpstreamsPlan("", upstreamsFixture(), "")
	cmds := dnsVerbsCmds(plan)
	want := []string{
		// поле-факт 16.12: on у глобального tls upstream ndm 5.01.C отвергает —
		// верб без on-клаузы, поле On декларации остаётся probe-hint-ом
		"dns-proxy tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"dns-proxy https upstream https://dns.google/dns-query",
		"ip name-server 77.88.8.8",
	}
	if len(cmds) != len(want) {
		t.Fatalf("план = %v, want %d вербов", cmds, len(want))
	}
	for i := range want {
		if cmds[i] != want[i] {
			t.Fatalf("план[%d] = %q, want %q", i, cmds[i], want[i])
		}
	}
}

// Сходимость: записи уже в running-config (в т.ч. dot c хвостом sni/spki/on и
// doh) — план пуст (no-op при повторном apply).
func TestDNSUpstreamsPlan_ConvergedIsNoop(t *testing.T) {
	rc := `ip host nas.abyss.lab 192.168.1.10
ip name-server 77.88.8.8
dns-proxy tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= on eth3
dns-proxy https upstream https://dns.google/dns-query
ip route 0.0.0.0/0 ISP`
	if plan := DNSUpstreamsPlan(rc, upstreamsFixture(), ""); len(plan) != 0 {
		t.Fatalf("ожидался no-op, получили: %v", dnsVerbsCmds(plan))
	}
}

// Частичный дрейф: udp чужой (8.8.8.8 вместо декларированного 77.88.8.8) —
// вербы для всех недостающих; dot-рендер без порта СОХОДИТСЯ по ID (дефолт
// 853) — не порождает лишний верб.
func TestDNSUpstreamsPlan_Drift(t *testing.T) {
	rc := "ip name-server 8.8.8.8\ndns-proxy tls upstream 1.1.1.1\n"
	plan := DNSUpstreamsPlan(rc, upstreamsFixture(), "")
	cmds := dnsVerbsCmds(plan)
	if len(cmds) != 2 {
		t.Fatalf("ожидались 2 верба (dot no-port сошёлся по дефолту 853), получили %d: %v", len(cmds), cmds)
	}
	if !strings.Contains(strings.Join(cmds, "\n"), "ip name-server 77.88.8.8") {
		t.Fatalf("недостающий udp-верб потерян: %v", cmds)
	}
}

// Детерминизм: одинаковый вход → одинаковый план.
func TestDNSUpstreamsPlan_Deterministic(t *testing.T) {
	a := dnsVerbsCmds(DNSUpstreamsPlan("", upstreamsFixture(), ""))
	b := dnsVerbsCmds(DNSUpstreamsPlan("", upstreamsFixture(), ""))
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("план недетерминирован: %v vs %v", a, b)
		}
	}
}

// Парсер running-config: ANSI/CR-мусор (PTY) вычищается StripANSI на стороне
// стадии; indented-строки других секций не матчатся.
func TestParseUpstreamIDs_ANSICRLF(t *testing.T) {
	raw := "ip name-server 77.88.8.8\r\n\x1b[Kdns-proxy tls upstream 1.1.1.1 853 sni x\r\nip hotspot\r\n    host 54:ae:bc:9c:de:bf policy NO-VPN\r\n"
	ids := parseUpstreamIDs(policy.StripANSI(raw))
	want := []string{"udp:77.88.8.8", "dot:1.1.1.1:853"}
	if len(ids) != 2 || ids[0] != want[0] || ids[1] != want[1] {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
}

// P2-6: unbind-скрипт декларативных апстримов — табличная генерация
// (декларация → no-формы), краевые входы.
func TestDNSUpstreamsUnbindScript(t *testing.T) {
	table := []struct {
		name string
		ups  []model.DNSUpstream
		want []string // no-вербы в порядке декларации (echo-маркер добавляется сам)
	}{
		{
			name: "все семейства в порядке декларации",
			ups: []model.DNSUpstream{
				{Server: "77.88.8.8", Proto: model.DNSProtoUDP},
				{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 553, SNI: "x.test", SPKI: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="},
				{Server: "https://dns.google/dns-query", Proto: model.DNSProtoDOH},
			},
			want: []string{
				`ndmc -c 'no ip name-server 77.88.8.8'`,
				`ndmc -c 'no dns-proxy tls upstream 1.1.1.1 553'`, // без sni/spki-хвоста
				`ndmc -c 'no dns-proxy https upstream https://dns.google/dns-query'`,
			},
		},
		{
			name: "dot без порта — дефолт 853 в no-форме",
			ups:  []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT}},
			want: []string{`ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'`},
		},
		{name: "пустая декларация — только echo", ups: nil, want: nil},
		{name: "пустой слайс — только echo", ups: []model.DNSUpstream{}, want: nil},
	}
	for _, c := range table {
		script := dnsUpstreamsUnbindScript(c.ups, "192.0.2.1")
		lines := strings.Split(strings.TrimSuffix(script, "\n"), "\n")
		want := append([]string{}, c.want...)
		want = append(want, `echo "declarative dns upstreams unbound"`)
		if len(lines) != len(want) {
			t.Fatalf("[%s] скрипт: got %d строк (%q), want %d", c.name, len(lines), script, len(want))
		}
		for i := range want {
			if lines[i] != want[i] {
				t.Fatalf("[%s] строка %d = %q, want %q (весь скрипт: %q)", c.name, i, lines[i], want[i], script)
			}
		}
	}
}

// DNS-TUN (детур-режим, тикет 0a756639): план = ровно мост ndnproxy→dns-in,
// dot/doh/udp-вербы апстримов в ndm НЕ ставятся; сошедшийся мост — no-op.
func TestDNSUpstreamsPlan_DetourBridge(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel, SNI: "cloudflare-dns.com"},
		{Server: "https://9.9.9.9/dns-query", Proto: model.DNSProtoDOH, Detour: model.DNSDetourTunnel},
	}
	cmds := dnsVerbsCmds(DNSUpstreamsPlan("", ups, "192.0.2.1"))
	if len(cmds) != 1 || cmds[0] != "ip name-server "+model.DNSInboundAddr("192.0.2.1") {
		t.Fatalf("детур-план = %v, want ровно мост ip name-server %s", cmds, model.DNSInboundAddr("192.0.2.1"))
	}
	// мост стоит — план пуст
	rc := "ip name-server " + model.DNSInboundAddr("192.0.2.1") + "\nip route 0.0.0.0/0 ISP"
	if plan := DNSUpstreamsPlan(rc, ups, "192.0.2.1"); len(plan) != 0 {
		t.Fatalf("сошедшийся мост — ожидался no-op: %v", dnsVerbsCmds(plan))
	}
}

// Unbind в детур-режиме: дополнительно снимается мост; per-upstream no-вербы
// остаются (вычищают легаси-хвосты конфига, жившего до перехода).
func TestDNSUpstreamsUnbindScript_Detour(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}}
	script := dnsUpstreamsUnbindScript(ups, "192.0.2.1")
	if !strings.Contains(script, `ndmc -c 'no ip name-server `+model.DNSInboundAddr("192.0.2.1")+`'`) {
		t.Fatalf("unbind-скрипт не снимает мост: %q", script)
	}
	if !strings.Contains(script, `ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'`) {
		t.Fatalf("unbind-скрипт потерял per-upstream no-верб: %q", script)
	}
	// легаси-декларация мост не снимает
	script = dnsUpstreamsUnbindScript([]model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT}}, "192.0.2.1")
	if strings.Contains(script, model.DNSInboundAddr("192.0.2.1")) {
		t.Fatalf("легаси unbind трогает мост: %q", script)
	}
}

// Каскад security P2 (фикс-волна 20.12): destroy читает декларацию БЕЗ
// Config.Validate, и на невалидном host прежний fallback клал сырую строку
// host: в sh-одинарные кавычки мост-верба — `'`, `;`, newline рвали quoting
// скрипта вплоть до лишних команд от root. Контракт deploy.go: отказ
// DNSBridgeHost → пустой bridgeHost → мост-верб пропускается ЦЕЛИКОМ
// (мост с таким адресом kgate поставить не мог — no-op), per-upstream
// no-вербы остаются best-effort.
func TestDNSUpstreamsUnbindScript_InvalidBridgeHostSkipped(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel},
		{Server: "8.8.8.8", Proto: model.DNSProtoUDP},
	}
	for _, evil := range []string{"192.0.2.1'; rm -rf /opt", "x';y", "a\nb", "v;5354"} {
		cfg := &model.Config{Host: evil, DNS: model.DNS{Upstreams: ups}}
		if _, err := cfg.DNSBridgeHost(); err == nil {
			t.Fatalf("DNSBridgeHost принял инъекцию %q — fail-loud гейт сломан", evil)
		}
		script := dnsUpstreamsUnbindScript(ups, "")
		if strings.Contains(script, evil) {
			t.Fatalf("хостовые символы %q протекли в скрипт: %q", evil, script)
		}
		if strings.Contains(script, ":5354") {
			t.Fatalf("мост-верб не пропущен на невалидном host: %q", script)
		}
		if !strings.Contains(script, `ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'`) ||
			!strings.Contains(script, `ndmc -c 'no ip name-server 8.8.8.8'`) {
			t.Fatalf("per-upstream no-вербы потеряны при evil-host %q: %q", evil, script)
		}
	}
}
