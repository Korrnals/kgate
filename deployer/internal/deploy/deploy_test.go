package deploy

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		// громкий маркер пропуска (каскад волна-2 P3): тихий skip вводил в
		// заблуждение — destroy отчитывался о снятии, которого не было;
		// подстраховка — структурный свип мостов destroy-стадии
		if !strings.Contains(script, "UNSAFE-SKIP dns-bridge") {
			t.Fatalf("мост-скип на невалидном host тих (нет громкой echo-строки): %q", script)
		}
	}
}

// Каскад волна-2 P2: server вне ndm/sh-чарсета рвёт ОДНАРНЫЕ кавычки верба
// (`8.8.8.8'; reboot'` = лишние команды от root) — destroy читает декларацию
// БЕЗ Config.Validate, барьер на билдере. Громкий skip; SNI в no-верб НЕ
// рендерится (model.RemoveVerb несёт только server и порт) — потому не
// барьерится и в скрипт не попадает (контроль в последней строке таблицы).
func TestDNSUpstreamsUnbindScript_InvalidServerSkippedLoud(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "8.8.8.8'; reboot'", Proto: model.DNSProtoUDP},
		{Server: "1.1.1.1\nX", Proto: model.DNSProtoDOT},
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP},                   // валидный — снимается
		{Server: "1.0.0.1", Proto: model.DNSProtoDOT, SNI: "x'; reboot'"}, // SNI не рендерится в no-верб
	}
	script := dnsUpstreamsUnbindScript(ups, "")
	if strings.ContainsAny(script, "$`;&|<>\\") {
		t.Fatalf("sh-живые символы протекли в скрипт:\n%s", script)
	}
	for _, evil := range []string{"reboot'", "1.1.1.1\nX", "x'; reboot'"} {
		if strings.Contains(script, evil) {
			t.Fatalf("токен %q протёк в скрипт:\n%s", evil, script)
		}
	}
	if got := strings.Count(script, "UNSAFE-SKIP"); got != 2 {
		t.Fatalf("ожидались 2 громких skip-строки, получил %d:\n%s", got, script)
	}
	if !strings.Contains(script, `ndmc -c 'no ip name-server 77.88.8.8'`) ||
		!strings.Contains(script, `ndmc -c 'no dns-proxy tls upstream 1.0.0.1 853'`) {
		t.Fatalf("валидные unbind-вербы потеряны:\n%s", script)
	}
}

// Каскад волна-2 P3: структурный свип мостов — канонический парсер
// (parseUpstreamIDs) находит ВСЕ :5354-записи running-config независимо от
// декларации; легаси-апстрим (голый IPv4) и чужие порты — не мосты; токен с
// sh-живыми символами за барьер не проходит.
// Каскад волна-3 (QA г + security): trailing-comment и indented формы
// находятся; v6-литералы ([::1], fd00::1) — кандидаты :5354, но форма хоста
// вне барьера → skip с ПОДСЧЁТОМ (сканер молчит, destroy-стадия кричит
// громкой строкой, cleanliness-гейт красит остаток).
func TestScanBridgeHosts(t *testing.T) {
	rc := strings.Join([]string{
		"ip name-server 192.168.1.1:5354",  // мост
		"ip name-server 8.8.8.8",           // легаси-апстрим — не мост
		"ip name-server 192.168.1.1:40500", // другой порт — не мост
		"dns-proxy tls upstream one.one.one.one 853",
		"ip route 0.0.0.0/0 ISP",
	}, "\n")
	got, skipped := scanBridgeHosts(rc)
	if len(got) != 1 || got[0] != "192.168.1.1" || skipped != 0 {
		t.Fatalf("свип: got %v skipped=%d, want [192.168.1.1] skipped=0", got, skipped)
	}
	// несколько мостов (смена host между деплоями без cleanup) — все, отсортированно
	multi, _ := scanBridgeHosts("ip name-server 192.168.1.2:5354\nip name-server 192.168.1.1:5354\n")
	if len(multi) != 2 || multi[0] != "192.168.1.1" || multi[1] != "192.168.1.2" {
		t.Fatalf("мульти-свип: %v", multi)
	}
	evil, skipped := scanBridgeHosts("ip name-server evil';x:5354\n")
	if len(evil) != 0 || skipped != 1 {
		t.Fatalf("инъекция из running-config: hosts=%v skipped=%d, хочу []/1", evil, skipped)
	}
	if got, _ := scanBridgeHosts(""); len(got) != 0 {
		t.Fatalf("пустой running-config дал хосты: %v", got)
	}
	// trailing-comment и indented формы записи парсятся (Fields по TrimSpace)
	// — ручная чужая запись моста не ускользает от свипа из-за формы строки
	commented, _ := scanBridgeHosts(strings.Join([]string{
		"  ip name-server 10.0.0.8:5354   # ручной мост, чужая запись",
		"\tip name-server 10.0.0.9:5354",
	}, "\n"))
	if len(commented) != 2 || commented[0] != "10.0.0.8" || commented[1] != "10.0.0.9" {
		t.Fatalf("comment/indent формы потеряны: %v", commented)
	}
	// v6-формы: skip без рендера, кандидаты посчитаны (свип v4 не меняется)
	v6, v6skipped := scanBridgeHosts(strings.Join([]string{
		"ip name-server fd00::1:5354",
		"ip name-server [::1]:5354",
	}, "\n"))
	if len(v6) != 0 || v6skipped != 2 {
		t.Fatalf("v6-кандидаты: hosts=%v skipped=%d, хочу []/2", v6, v6skipped)
	}
}

// Скрипт структурного снятия: no-форма моста + echo-маркер.
func TestDNSBridgeSweepScript(t *testing.T) {
	s := dnsBridgeSweepScript([]string{"192.168.1.1"})
	if !strings.Contains(s, `ndmc -c 'no ip name-server 192.168.1.1:5354'`) ||
		!strings.Contains(s, "structural dns-in bridge sweep done") {
		t.Fatalf("скрипт свипа не тот: %q", s)
	}
}

// Каскад волна-2 P2b: wiring destroy-уровня (Config строится НАПРЯМУЮ —
// load-нога покрыта отдельным TestDestroyWiring_YamlLegLoadNewDestroy,
// волна-3). Испорченная декларация
// (evil fqdn, evil server, host невалиден) + чужой мост в running-config:
// барьеры билдеров держат ВЕСЬ журнал скриптов, осиротевший мост снимается
// структурно независимо от декларации, громкие маркеры доезжают до скриптов
// (и в консоль через step).
func TestDestroyWiring_BarriersAndBridgeSweep(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local" // DNSBridgeHost откажет — декларационный мост-верб пропустится
	c.ServerIP = "192.0.2.10"
	c.DNS.Hosts = map[string]string{
		"good.abyss.lab":    "192.168.1.10",
		"$(touch /tmp/pwn)": "192.168.1.11",
	}
	c.DNS.Upstreams = []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel},
		{Server: "8.8.8.8'; reboot'", Proto: model.DNSProtoUDP},
	}
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\nNDMC_RC=0\n", nil // осиротевший мост + rc-маркер (контент-гвард волны-6/7)
		}
		return "", nil
	}}
	r.ssh = tr
	r.Destroy()

	// sh-живые символы не протекли ни в один из скриптов, собираемых ИЗ
	// декларации (dns.hosts / dns.upstreams / свип; продовые step-скрипты
	// вне проверки — те легитимно несут ; и && в sh-синтаксисе)
	for _, s := range tr.scripts {
		dnsScript := strings.Contains(s, "declarative dns") ||
			strings.Contains(s, "structural dns-in bridge sweep")
		if dnsScript && strings.ContainsAny(s, "$`;&|<>\\") {
			t.Fatalf("sh-живой символ протек в dns-скрипт destroy:\n%s", s)
		}
	}
	joined := strings.Join(tr.scripts, "\n")
	for _, evil := range []string{"touch /tmp/pwn", "8.8.8.8'", "reboot'"} {
		if strings.Contains(joined, evil) {
			t.Fatalf("токен %q протёк в destroy-скрипты", evil)
		}
	}
	// декларационные вербы валидных токенов на месте
	if !strings.Contains(joined, `ndmc -c "no ip host good.abyss.lab"`) ||
		!strings.Contains(joined, `ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'`) {
		t.Fatalf("валидные unbind-вербы потеряны:\n%s", joined)
	}
	// громкие маркеры барьеров дошли до скриптов
	for _, marker := range []string{"UNSAFE-SKIP dns-hosts", "UNSAFE-SKIP dns-upstreams", "UNSAFE-SKIP dns-bridge"} {
		if !strings.Contains(joined, marker) {
			t.Fatalf("нет громкого маркера %q в destroy-скриптах", marker)
		}
	}
	// структурный свип: чужой мост снят при невалидной декларации
	if !strings.Contains(joined, `ndmc -c 'no ip name-server 192.168.1.1:5354'`) {
		t.Fatalf("осиротевший мост не снят структурно:\n%s", joined)
	}
}

// Волна-3 (docs F2 + security F2): wiring-тест досылает yaml-ногу — полный
// путь yaml-файла → model.Load → New → Destroy с evil-токенами В YAML
// (комментарий теста волны-2 заявлял «load() → New → Destroy», а строил
// Config напрямую; CHANGELOG говорит тем же языком — теперь это честно).
// model.Load НЕ валидирует (только дефолты) — evil-токены доходят до
// барьеров билдеров, и те обязаны держать весь журнал скриптов.
func TestDestroyWiring_YamlLegLoadNewDestroy(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "kgate.yaml")
	yamlSrc := `host: router.local
server_ip: 192.0.2.10
dns:
  hosts:
    "good.abyss.lab": "192.168.1.10"
    "$(touch /tmp/pwn)": "192.168.1.11"
  upstreams:
    - server: "1.1.1.1"
      proto: dot
    - server: "8.8.8.8'; reboot'"
      proto: udp
`
	if err := os.WriteFile(yamlPath, []byte(yamlSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := model.Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Load не валидирует — evil-токены дошли до барьеров (пин честности пути)
	if c.DNS.Hosts["$(touch /tmp/pwn)"] != "192.168.1.11" {
		t.Fatalf("evil fqdn не дочитался из yaml: %v", c.DNS.Hosts)
	}
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			// безмостовый конфиг (не пустой и с rc-маркером: пустой/без
			// маркера = провал попытки readStateValidated с бэкоффом 6с —
			// свипу хватает «мостов нет»)
			return "ip route 0.0.0.0/0 ISP\nNDMC_RC=0\n", nil
		}
		return "", nil
	}}
	r.ssh = tr
	captureStdout(t, r.Destroy)

	joined := strings.Join(tr.scripts, "\n")
	for _, evil := range []string{"touch /tmp/pwn", "8.8.8.8'", "reboot'"} {
		if strings.Contains(joined, evil) {
			t.Fatalf("yaml-токен %q протёк в destroy-скрипты:\n%s", evil, joined)
		}
	}
	if !strings.Contains(joined, `ndmc -c "no ip host good.abyss.lab"`) ||
		!strings.Contains(joined, `ndmc -c 'no dns-proxy tls upstream 1.1.1.1 853'`) {
		t.Fatalf("валидные unbind-вербы потеряны:\n%s", joined)
	}
	if got := strings.Count(joined, "UNSAFE-SKIP"); got < 2 {
		t.Fatalf("громких skip-строк %d, хочу ≥ 2 (evil fqdn + evil server):\n%s", got, joined)
	}
}

// Волна-3 (design): cleanliness-гейт :5354. Свип снял v4-мост → гейт внизу
// встречает чистый конфиг (grep дал бы 0); счётчик name-server35 в гейте
// пинится тремя строками. v6-форма (`ip name-server fd00::1:5354`) свипом НЕ
// снимается (форма хоста вне барьера; достижимость ndm-формы —
// [unverified-hypothesis]): декларационного верба на неё нет, свип-стадия
// кричит громкой строкой «N candidate … не свипается», «мостов нет» НЕ
// печатается, а гейт на таком остатке красит (grep дал бы 1 → step ✗).
func TestDestroyWiring_CleanlinessGate5354(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"

	// 1) v4-мост снят свипом; гейт несёт счётчик :5354. RC-ответ загрязнён
	// ANSI-хвостом (\x1b[K — полевой шум ndmc, truth table 08.11): и свип,
	// и гейт обязаны StripANSI-ить до парсинга/рендера (волна-5 P3).
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\x1b[K\nNDMC_RC=0\n", nil
		case strings.Contains(script, "show ip route"):
			return fieldRouteTableClean + "NDMC_RC=0\n", nil // полевой табличный рендер (микро-раунд-7)
		}
		return "", nil
	}}
	r.ssh = tr
	captureStdout(t, r.Destroy)
	joined := strings.Join(tr.scripts, "\n")
	if !strings.Contains(joined, `ndmc -c 'no ip name-server 192.168.1.1:5354'`) {
		t.Fatalf("v4-мост не снят свипом:\n%s", joined)
	}
	gate := ""
	for _, s := range tr.scripts {
		if strings.Contains(s, "leftover=") {
			gate = s
		}
	}
	for _, want := range []string{
		`NS35=$(printf '%s\n' "$RC" | grep -c "name-server .*:5354[[:space:]]*$" || true)`,
		`echo "leftover=$LEFT pins=$PINS name-server35=$NS35"`,
		`test "$LEFT" -eq 0 -a "$PINS" -eq 0 -a "$NS35" -eq 0`,
	} {
		if gate == "" || !strings.Contains(gate, want) {
			t.Fatalf("в cleanliness-гейте нет %q:\n%s", want, gate)
		}
	}
	if strings.Contains(gate, "\x1b") {
		t.Fatalf("ANSI-мусор въехал в отрендеренный гейт — StripANSI канала удалён (волна-5 P3):\n%q", gate)
	}

	// 2) v6-остаток: свип скипнулся — громкая строка вместо «мостов нет»,
	// верба снятия на v6-форму нет
	r2 := New(c, false)
	tr2 := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			return "ip name-server fd00::1:5354\nNDMC_RC=0\n", nil
		case strings.Contains(script, "show ip route"):
			return fieldRouteTableClean + "NDMC_RC=0\n", nil // полевой табличный рендер (микро-раунд-7)
		}
		return "", nil
	}}
	r2.ssh = tr2
	out := captureStdout(t, r2.Destroy)
	joined2 := strings.Join(tr2.scripts, "\n")
	if !strings.Contains(out, "candidate :5354-записей не свипается") {
		t.Fatalf("нет громкой строки о нессипанных :5354-кандидатах:\n%s", out)
	}
	if strings.Contains(out, "записей-мостов dns-in в running-config нет") {
		t.Fatalf("«мостов нет» напечатано при живых кандидатах:\n%s", out)
	}
	if strings.Contains(joined2, "no ip name-server fd00") {
		t.Fatalf("v6-форма отрендерилась в верб вопреки барьеру:\n%s", joined2)
	}
}

// Волна-3 (QA б): свип fail-loud — running-config нечитается за 3 попытки
// (транспорт отвечает ошибкой) → failures растут, громкая строка «слепой свип
// запрещён», вербов свипа нет (destroy не продолжает вслепую).
func TestDestroyWiring_BlindSweepFailLoud(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			// нечитаемый running-config: 3 попытки у КАЖДОГО потребителя
			// (матч по Contains: команды несут хвост `; echo "NDMC_RC=$?"`
			// контент-гварда волны-6/7)
			return "", errTestSSH{}
		}
		return "", nil
	}}
	r.ssh = tr
	out := captureStdout(t, r.Destroy)
	if !strings.Contains(out, "слепой свип мостов запрещён") {
		t.Fatalf("нет громкой строки fail-loud:\n%s", out)
	}
	// волна-6/7 P2 (зеркальная нога cleanliness-гейта, по образцу свипа):
	// тот же нечитаемый RC валит и гейт громкой строкой — гейт НЕ рендерится
	// (никакого leftover= в скриптах), failures растут
	if !strings.Contains(out, "слепой cleanliness-гейт запрещён") {
		t.Fatalf("гейт не отработал громкой строкой по нечитаемому running-config:\n%s", out)
	}
	if strings.Contains(strings.Join(tr.scripts, "\n"), "leftover=") {
		t.Fatalf("гейт отрендерился по нечитаемому running-config:\n%s", strings.Join(tr.scripts, "\n"))
	}
	if r.Failures() == 0 {
		t.Fatal("нечитаемый running-config обязан красить destroy (failures=0)")
	}
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "structural dns-in bridge sweep") {
		t.Fatalf("свип отработал по нечитаемому running-config:\n%s", joined)
	}
}

// Волна-4 (design): NS35-гейт исполняется на shell-уровне — реальная строка
// гейта извлекается из destroy-скрипта и гоняется через sh -c на пяти
// образцах running-config. До волны-4 red-path не исполнялся ни разу (пин
// был только текстовым), и незаякоренный паттерн краснел бы на чужой записи
// :53546 и на v6 с хвостом-гекстетом (:5354:1); конец-якорь их снимает,
// сохраняя краснение настоящих остатков (v4- и v6-мост).
func TestDestroyWiring_NS35GateShellExecuted(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\x1b[K\nNDMC_RC=0\n", nil
		case strings.Contains(script, "show ip route"):
			return fieldRouteTableClean + "NDMC_RC=0\n", nil // полевой табличный рендер (микро-раунд-7)
		}
		return "", nil
	}}
	r.ssh = tr
	captureStdout(t, r.Destroy)

	ns35 := ""
	for _, s := range tr.scripts {
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "NS35=") {
				ns35 = l
			}
		}
	}
	if ns35 == "" {
		t.Fatal("в destroy-скриптах нет NS35-строки гейта")
	}
	if !strings.Contains(ns35, `:5354[[:space:]]*$`) {
		t.Fatalf("NS35-паттерн не заякорен в конец строки: %q", ns35)
	}
	// run — канал-верная форма: продовый путь гейта (волна-5 P2) прогоняет
	// образец через StripANSI ДО shell-паттерна, поэтому и здесь так.
	run := func(rc string) string {
		rc = policy.StripANSI(rc)
		cmd := exec.Command("sh", "-c", ns35+"\necho \"RES=$NS35\"")
		cmd.Env = append(os.Environ(), "RC="+rc)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh -c строки гейта упал: %v\n%s", err, out)
		}
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.HasPrefix(l, "RES=") {
				return strings.TrimPrefix(l, "RES=")
			}
		}
		t.Fatalf("нет RES= в выводе гейта: %s", out)
		return ""
	}
	// runRaw — та же строка БЕЗ StripANSI: сырому концевому якорю ANSI-хвост
	// слепит матч (:5354\x1b[K не есть :5354 на конце строки) — пин того,
	// почему StripANSI в канале гейта обязателен, а не косметика.
	runRaw := func(rc string) string {
		cmd := exec.Command("sh", "-c", ns35+"\necho \"RES=$NS35\"")
		cmd.Env = append(os.Environ(), "RC="+rc)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh -c строки гейта упал: %v\n%s", err, out)
		}
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.HasPrefix(l, "RES=") {
				return strings.TrimPrefix(l, "RES=")
			}
		}
		t.Fatalf("нет RES= в выводе гейта: %s", out)
		return ""
	}
	for _, tc := range []struct{ name, rc, want string }{
		{"мост", "ip name-server 192.168.1.1:5354\n", "1"},
		{"чисто", "ip name-server 1.1.1.1\n", "0"},
		{"чужая :53546", "ip name-server 192.168.1.1:53546\n", "0"},
		{"v6-хвост-гекстет", "ip name-server fd00::5354:1\n", "0"},
		{"v6-остаток моста красит", "ip name-server fd00::1:5354\n", "1"},
		// волна-5 P3: ANSI-загрязнённый хвост моста — через StripANSI канала
		// красится, сырым паттерном слепнет (пин runRaw ниже).
		{"ANSI-хвост моста (канал со StripANSI)", "ip name-server 192.168.1.1:5354\x1b[K\n", "1"},
	} {
		if got := run(tc.rc); got != tc.want {
			t.Fatalf("%s: NS35=%s, хочу %s (rc=%q)", tc.name, got, tc.want, tc.rc)
		}
	}
	if got := runRaw("ip name-server 192.168.1.1:5354\x1b[K\n"); got != "0" {
		t.Fatalf("сырой паттерн обязан слепнуть на ANSI-хвосте (иначе пин StripANSI пустой): NS35=%s", got)
	}
}

// Волна-4 (design): mixed-случай — v4-мост снят свипом, v6-остаток ушёл в
// skip. Advisory о нессипанных печатается НЕЗАВИСИМО от hosts (до волны-4
// hosts>0 && skipped>0 уходил без строки), красит failures симметрично
// blind-sweep; «мостов нет» не печатается; свип v4 исполнен, v6-форма в верб
// не рендерится.
func TestDestroyWiring_MixedSweepSkippedAdvisory(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(script, "show running-config"):
			return "ip name-server 192.168.1.1:5354\nip name-server fd00::1:5354\nNDMC_RC=0\n", nil
		}
		return "", nil
	}}
	r.ssh = tr
	out := captureStdout(t, r.Destroy)
	if !strings.Contains(out, "candidate :5354-записей не свипается") {
		t.Fatalf("mixed-случай: нет advisory о нессипанных:\n%s", out)
	}
	if strings.Contains(out, "записей-мостов dns-in в running-config нет") {
		t.Fatalf("mixed-случай: «мостов нет» напечатано при живом v6-остатке:\n%s", out)
	}
	joined := strings.Join(tr.scripts, "\n")
	if !strings.Contains(joined, `ndmc -c 'no ip name-server 192.168.1.1:5354'`) {
		t.Fatalf("mixed-случай: v4-мост не снят свипом:\n%s", joined)
	}
	if strings.Contains(joined, "no ip name-server fd00") {
		t.Fatalf("v6-форма отрендерилась в верб вопреки барьеру:\n%s", joined)
	}
	if r.Failures() == 0 {
		t.Fatal("skip-адвизори обязан красить destroy (failures=0, симметрия с blind-sweep)")
	}
}

// TestDestroy_AssertPidofSemantics — полевая улика #2 (27.12) в destroy:
// ассерт «процессы мертвы» — pidof (имя процесса), НЕ ps-греп (старый греп
// матчнул собственный sh -c argv — литерал sing-box из killall-строки — и
// красил всегда). Скоуп name-level killall kgate sing-box — ассерт
// зеркально name-level; fail-closed-гвард на отсутствие pidof.
func TestDestroy_AssertPidofSemantics(t *testing.T) {
	c := &model.Config{}
	c.Host = "router.local"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "openwrt_release") {
			return "non-openwrt\n", nil
		}
		if strings.Contains(script, "proc/net/fib_rules") {
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		}
		return "", nil
	}}
	r.ssh = tr
	captureStdout(t, r.Destroy)

	assert := ""
	for _, s := range tr.scripts {
		if strings.Contains(s, "processes dead") {
			assert = s
		}
	}
	if assert == "" {
		t.Fatal("destroy-скрипты не содержат ассерта смерти процессов")
	}
	if !strings.Contains(assert, "pidof kgate sing-box") {
		t.Fatalf("ассерт смерти не на pidof-механике:\n%s", assert)
	}
	if strings.Contains(assert, `grep -E "[s]ing-box`) {
		t.Fatalf("ассерт смерти остался на ps-грепе — self-match собственного sh -c argv (поле 27.12):\n%s", assert)
	}
	if !strings.Contains(assert, "command -v pidof") {
		t.Fatalf("нет pidof-гварда — смерть недоказуема без fail-closed:\n%s", assert)
	}
}

// TestDestroy_AssertLiveShellNoSelfMatch — живой shell-прогон продового
// ассерта: его собственный sh -c argv несёт литералы kgate/sing-box (точная
// форма поля 27.12) — pidof обязан дать маркер смерти без ложного отказа.
func TestDestroy_AssertLiveShellNoSelfMatch(t *testing.T) {
	if _, err := exec.LookPath("pidof"); err != nil {
		t.Skip("pidof недоступен на хосте — живой shell-прогон невозможен")
	}
	if out, err := exec.Command("sh", "-c", "pidof kgate sing-box").CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
		t.Skip("на хосте живые kgate/sing-box процессы: " + strings.TrimSpace(string(out)))
	}
	c := &model.Config{}
	c.Host = "router.local"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "processes dead") {
			out, err := exec.Command("sh", "-c", script).CombinedOutput() // живое исполнение ассерта
			return string(out), err
		}
		if strings.Contains(script, "openwrt_release") {
			return "non-openwrt\n", nil
		}
		if strings.Contains(script, "proc/net/fib_rules") {
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		}
		return "", nil
	}}
	r.ssh = tr
	out := captureStdout(t, r.Destroy)
	if !strings.Contains(out, "processes dead") {
		t.Fatalf("живой ассерт не дал маркер смерти (self-match?):\n%s", out)
	}
}

// Волна-4 (QA г): skipped дедуплицируется той же seen-мапой, что и hosts —
// одна сломанная форма в N строках = один кандидат (счётчик советует ровно N
// рукопроверок).
func TestScanBridgeHosts_SkippedDedup(t *testing.T) {
	_, skipped := scanBridgeHosts("ip name-server fd00::1:5354\nip name-server fd00::1:5354\n")
	if skipped != 1 {
		t.Fatalf("дубликат v6-строки: skipped=%d, хочу 1", skipped)
	}
	_, skipped2 := scanBridgeHosts("ip name-server fd00::1:5354\nip name-server fd00::2:5354\n")
	if skipped2 != 2 {
		t.Fatalf("два разных v6-хоста: skipped=%d, хочу 2 (дедуп не должен схлопывать разные хосты)", skipped2)
	}
}

// Волна-5 (QA в): mixed-случай в ОДНОМ вызове — снимаемый v4-хост и
// дублирующаяся v6-форма рядом: hosts=1 (v4 уходит в свип), skipped=1
// (v6-дубль дедупится той же seen-мапой) — снятие и подсчёт не расходятся.
func TestScanBridgeHosts_MixedSingleCall(t *testing.T) {
	hosts, skipped := scanBridgeHosts("ip name-server 192.168.1.1:5354\nip name-server fd00::1:5354\nip name-server fd00::1:5354\n")
	if len(hosts) != 1 || hosts[0] != "192.168.1.1" || skipped != 1 {
		t.Fatalf("mixed один вызов: hosts=%v skipped=%d, хочу [192.168.1.1]/1 (v6-дубль дедупится той же seen-мапой)", hosts, skipped)
	}
}

// ---- фикс-волна 5C design P2-2: destroy самогейтится по штампу окна ----

// TestDestroy_WindowStampRefusesBeforeMutations — живой reinstall.window
// (в т.ч. crash-leftover ≤TTL) на входе Destroy обязан отказывать: прежде
// гейт видел только lease-pid живой сессии purge, а rm -rf /opt/etc/kgate
// сносил штамп — survivor-гард молча разоружался на ENOENT, откат по
// ADR-0005 §3 НЕ происходил (нарушение исхода, а не логики). Форма —
// purgeWindowRefusal (fail-closed: живой/протухший/битый/нечитаемый =
// отказ). Отказ = нуль мутирующих скриптов (стоп/opkg/rm не выпущены),
// а текст отказа (want-колонка) ассертится в stdout по классу ветки —
// колесо 6 QA P3: без ассерта подмена сообщения молчаливой «отказкой»
// прошла бы зелёной (panic-seam доказывал только факт выхода).
// Red на базе: destroy шёл до конца, штамп снесён, 0 отказов.
func TestDestroy_WindowStampRefusesBeforeMutations(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name         string
		body         string
		transportErr bool
		want         string // подстрока текста отказа (r.fatal печатает в stdout) — ассертится ниже (колесо 6 QA P3)
	}{
		{"живой strict", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-x\n", now-60), false, "ЖИВОЕ окно reinstall"},
		{"живой LEGACY (crash-leftover)", fmt.Sprintf("opened=%d\nop=reinstall\n", now-60), false, "ЖИВОЕ окно reinstall"},
		{"протухший штамп", fmt.Sprintf("opened=%d\nop=reinstall\n", now-int64(2*ReinstallWindowTTL.Seconds())), false, "ПРОТУХШИЙ"},
		{"битая форма", "opened=не-число\n", false, "НЕПАРСИРУЕМЫЙ"},
		{"нечитаемый штамп (fail-closed)", "", true, "не прочитан"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &fakeTransport{respond: func(s string) (string, error) {
				switch {
				case strings.Contains(s, "openwrt_release"):
					return "non-openwrt\n", nil
				case strings.Contains(s, reinstallPhaseMarker+"winprobe"):
					if tc.transportErr {
						return "", fmt.Errorf("ssh: connection reset")
					}
					if tc.body != "" {
						return tc.body + "\nREINSTALL_WINDOW:PRESENT", nil
					}
					return "REINSTALL_WINDOW:ABSENT", nil
				}
				return "", nil
			}}
			c := &model.Config{}
			c.Host = "emulated-router"
			r := New(c, false)
			r.ssh = tr
			savedExit := deployExitFn
			deployExitFn = func(int) { panic(fakeExit{}) }
			var exited bool
			var out string
			func() {
				// stdout-перехват panic-safe (свой defer до recover): текст
				// отказа печатает r.fatal, наружу он не возвращается —
				// want-колонка ассертится по печати (колесо 6 QA P3;
				// captureStdout для этого не годится — не раскручивает панику).
				orig := os.Stdout
				pr, pw, perr := os.Pipe()
				if perr != nil {
					t.Fatal(perr)
				}
				os.Stdout = pw
				done := make(chan string, 1)
				go func() {
					var sb strings.Builder
					io.Copy(&sb, pr) //nolint:errcheck // читаем до закрытия writer
					done <- sb.String()
				}()
				defer func() {
					os.Stdout = orig
					pw.Close()
					out = <-done
				}()
				defer func() {
					if rec := recover(); rec != nil {
						if _, ok := rec.(fakeExit); ok {
							exited = true
							return
						}
						panic(rec)
					}
				}()
				r.Destroy()
			}()
			deployExitFn = savedExit
			if !exited {
				t.Fatalf("destroy под окном (%s) не отказан: %d скриптов в журнале", tc.name, len(tr.scripts))
			}
			// Отказ обязан называть причину именно текстом purgeWindowRefusal
			// (классификация живой/протухший/битый/нечитаемый), а не просто
			// фактом выхода: раньше колонка want не ассертилась вовсе и
			// подмена сообщения молчаливой «отказкой» прошла бы зелёной.
			if !strings.Contains(out, tc.want) {
				t.Errorf("отказ destroy (%s) не называет причину: в печати нет %q:\n%s", tc.name, tc.want, out)
			}
			joined := strings.Join(tr.scripts, "\n")
			for _, forbidden := range []string{
				"S99kgate stop",
				"opkg remove",
				"rm -rf /opt/etc/kgate",
				"killall",
				"no ip route",
			} {
				if strings.Contains(joined, forbidden) {
					t.Errorf("мутация выпущена под живым/битым окном reinstall (%q ∈ журналов) — отказ обязан стоять до первой мутации: %s", forbidden, tc.name)
				}
			}
			if !strings.Contains(joined, "REINSTALL_WINDOW:") && !strings.Contains(joined, "cat /opt/etc/kgate/reinstall.window") {
				t.Error("проба штампа окна не выполнялась — самогейта нет")
			}
		})
	}
}

// Свободный роутер (ABSENT) — destroy идёт как прежде (пин против кирпича).
func TestDestroy_WindowAbsentProceeds(t *testing.T) {
	tr := &fakeTransport{respond: func(s string) (string, error) {
		switch {
		case strings.Contains(s, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(s, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер без stale-правил
		case strings.Contains(s, reinstallPhaseMarker+"winprobe"):
			return "REINSTALL_WINDOW:ABSENT", nil
		case strings.Contains(s, "show running-config"):
			return "NDMC_RC=0\n", nil
		case strings.Contains(s, "show ip route"):
			return "NDMC_RC=0\n0.0.0.0/0 192.168.1.254 ISP\n", nil
		}
		return "", nil
	}}
	c := &model.Config{}
	c.Host = "emulated-router"
	r := New(c, false)
	r.ssh = tr
	savedExit := deployExitFn
	deployExitFn = func(int) { panic(fakeExit{}) }
	defer func() {
		deployExitFn = savedExit
		if rec := recover(); rec != nil {
			if _, ok := rec.(fakeExit); ok {
				t.Fatalf("destroy при ABSENT окне отказал (кирпич): %d скриптов", len(tr.scripts))
			}
			panic(rec)
		}
	}()
	r.Destroy()
	joined := strings.Join(tr.scripts, "\n")
	if !strings.Contains(joined, "rm -rf /opt/etc/kgate") {
		t.Errorf("штатный destroy не дошёл до снятия файлов: %d скриптов", len(tr.scripts))
	}
}

// fakeExit — сентинел seama deployExitFn (см. TestDestroy_WindowStamp...).
type fakeExit struct{}
