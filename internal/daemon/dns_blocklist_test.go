package daemon

// DNS-BLOCKLIST (v1.18.7, фича a9efe4be): резолв блок-домена → NXDOMAIN
// (dns-правило predefined rcode 3), неблок-домены живы, выкл — чистый
// рендер, roundtrip через model.Load, fail-closed reconciler как в
// dns_failover (тот же тик, тот же apply fail-closed).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/ruexit"
)

// стартовые домены владельца (документированы в examples/kgate.yaml.example;
// массово по умолчанию НЕ включаются — владелец вводит по одному)
var dnsBLStarter = []string{"an.yandex.ru", "ad.adfox.ru", "yandexadexchange.net", "mc.yandex.ru"}

func dnsBlocklistScenario(t *testing.T, bl model.DNSBlocklist) (*Daemon, *logcap, string) {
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
	cfg.Host = "192.168.1.1" // мост dns-in (fail-closed генерации без него)
	cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel},
	}
	cfg.DNS.Blocklist = bl
	d, logs, _ := tunTickDriverCfg(t, cfgFile, cfg)
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add)
	return d, logs, cfgFile
}

type dnsBLRule struct {
	DomainSuffix []string `json:"domain_suffix"`
	Action       string   `json:"action"`
	Rcode        int      `json:"rcode"`
}

func dnsBlocklistRules(t *testing.T, path string) dnsBLRule {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("живой конфиг не читается: %v", err)
	}
	var cfg struct {
		DNS struct {
			Rules []dnsBLRule `json:"rules"`
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	for _, r := range cfg.DNS.Rules {
		if r.Action == "predefined" {
			return r
		}
	}
	return dnsBLRule{}
}

// блок-домен → NXDOMAIN-правило; неблок-домены в правиле не участвуют,
// путь обычного резолва не тронут (final/серверы на месте).
func TestDNSBlocklist_BlockNXDOMAIN_NonBlockAlive(t *testing.T) {
	d, logs, cfgFile := dnsBlocklistScenario(t, model.DNSBlocklist{Enabled: true, Domains: dnsBLStarter})

	d.tunTick(logs.add)
	rule := dnsBlocklistRules(t, cfgFile)
	if rule.Action != "predefined" || rule.Rcode != 3 {
		t.Fatalf("правило не NXDOMAIN-predefined: %+v", rule)
	}
	if len(rule.DomainSuffix) != len(dnsBLStarter) {
		t.Fatalf("доменов в правиле %d, хочу %d", len(rule.DomainSuffix), len(dnsBLStarter))
	}
	joined := strings.Join(rule.DomainSuffix, ",")
	for _, want := range dnsBLStarter {
		if !strings.Contains(joined, want) {
			t.Fatalf("стартовый домен %q не в правиле: %v", want, rule.DomainSuffix)
		}
	}
	// неблок-домен в правиле не появился (блок только по списку)
	for _, other := range []string{"wikipedia.org", "mc.adriver.ru"} {
		if strings.Contains(joined, other) {
			t.Fatalf("неблок-домен %q попал в правило: %v", other, rule.DomainSuffix)
		}
	}
	// обычный резолв жив: dns.final и апстримы на месте
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		DNS struct {
			Final   string `json:"final"`
			Servers []struct {
				Server string `json:"server"`
			} `json:"servers"`
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("живой конфиг не JSON")
	}
	if cfg.DNS.Final == "" || len(cfg.DNS.Servers) == 0 {
		t.Fatalf("обычный путь резолва потерян: final=%q servers=%v", cfg.DNS.Final, cfg.DNS.Servers)
	}
	if !strings.Contains(strings.Join(logs.lines, "\n"), "DNS-BLOCKLIST: применён (4 домена)") {
		t.Fatalf("громкая строка применён не найдена; логи: %v", logs.lines)
	}
}

// выкл — чистый рендер: правила нет; артефакт прошлого включения вычистен
// (roundtrip-класс снятия); громкая строка «снят».
func TestDNSBlocklist_Off_CleanRender(t *testing.T) {
	d, logs, cfgFile := dnsBlocklistScenario(t, model.DNSBlocklist{Enabled: true, Domains: dnsBLStarter})
	d.tunTick(logs.add)
	if dnsBlocklistRules(t, cfgFile).Action != "predefined" {
		t.Fatal("включение не отрендерилось — нет базы для снятия")
	}

	// выкл (осознанная правка yaml владельцем)
	d.cfg.DNS.Blocklist.Enabled = false
	d.tunTick(logs.add)
	if rule := dnsBlocklistRules(t, cfgFile); rule.Action == "predefined" {
		t.Fatalf("выключенный блок-лист остался в рендере: %+v; логи: %v", rule, logs.lines)
	}
	if !strings.Contains(strings.Join(logs.lines, "\n"), "DNS-BLOCKLIST: снят") {
		t.Fatalf("громкая строка снят не найдена; логи: %v", logs.lines)
	}
}

// idempotent: два тика подряд — правило ровно одно (не дублируется).
func TestDNSBlocklist_Idempotent_NoDuplicates(t *testing.T) {
	d, logs, cfgFile := dnsBlocklistScenario(t, model.DNSBlocklist{Enabled: true, Domains: dnsBLStarter})
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"action": "predefined"`); n != 1 {
		t.Fatalf("predefined-правил в секции: %d, хочу 1:\n%s", n, b)
	}
}

// include-файл: домены мерджатся с декларацией, комментарии пропускаются,
// мусорная строка вычёркивается с громкой строкой; отсутствующий файл —
// громкая строка, декларация продолжает применяться.
func TestDNSBlocklist_FileInclude_MergeAndLoud(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(file, []byte("# мой список\nad.adriver.ru\nне домен, а мусор\nmc.yandex.ru\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, logs, cfgFile := dnsBlocklistScenario(t, model.DNSBlocklist{Enabled: true, Domains: []string{"an.yandex.ru"}, File: file})

	d.tunTick(logs.add)
	rule := dnsBlocklistRules(t, cfgFile)
	joined := strings.Join(rule.DomainSuffix, ",")
	if !strings.Contains(joined, "an.yandex.ru") || !strings.Contains(joined, "ad.adriver.ru") || !strings.Contains(joined, "mc.yandex.ru") {
		t.Fatalf("merge декларации и файла неполный: %v", rule.DomainSuffix)
	}
	if strings.Contains(joined, "не домен") {
		t.Fatalf("мусорная строка файла попала в правило: %v", rule.DomainSuffix)
	}
	if !strings.Contains(strings.Join(logs.lines, "\n"), "не похожа на домен") {
		t.Fatalf("громкая строка вычёркивания не найдена; логи: %v", logs.lines)
	}

	// правка файла доезжает следующим тиком (без рестарта)
	if err := os.WriteFile(file, []byte("ad.adriver.ru\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.tunTick(logs.add)
	rule = dnsBlocklistRules(t, cfgFile)
	joined = strings.Join(rule.DomainSuffix, ",")
	if strings.Contains(joined, "mc.yandex.ru") || !strings.Contains(joined, "ad.adriver.ru") {
		t.Fatalf("правка include-файла не доехала: %v; логи: %v", rule.DomainSuffix, logs.lines)
	}

	// файл пропал — громкая строка, декларация применяется
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	d.tunTick(logs.add)
	if !strings.Contains(strings.Join(logs.lines, "\n"), "include-файл не читается") {
		t.Fatalf("громкая строка отсутствия файла не найдена; логи: %v", logs.lines)
	}
	rule = dnsBlocklistRules(t, cfgFile)
	if !strings.Contains(strings.Join(rule.DomainSuffix, ","), "an.yandex.ru") {
		t.Fatalf("декларация пропала при отсутствующем файле: %v", rule.DomainSuffix)
	}
}

// счётчик в статусе: blocklist=N при включённом, отсутствует при выключенном.
func TestDNSBlocklist_StatusCounter(t *testing.T) {
	d, logs, cfgFile := dnsBlocklistScenario(t, model.DNSBlocklist{Enabled: true, Domains: dnsBLStarter})
	d.tunTick(logs.add)
	if got := d.dnsStatusField(); !strings.Contains(got, "blocklist=4") {
		t.Fatalf("статус без счётчика: %q", got)
	}
	_ = cfgFile
	_ = logs

	d.cfg.DNS.Blocklist.Enabled = false
	d.tunTick(logs.add)
	if strings.Contains(d.dnsStatusField(), "blocklist=") {
		t.Fatalf("счётчик пережил выключение: %q", d.dnsStatusField())
	}
}

// roundtrip через model.Load: декларация читается из yaml целиком.
func TestDNSBlocklist_RoundtripModelLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	body := `host: 192.168.1.1
dns:
  upstreams:
    - server: 9.9.9.9
      proto: udp
      detour: tunnel
  blocklist:
    enabled: true
    domains:
      - an.yandex.ru
      - ad.adfox.ru
    file: ` + filepath.Join(dir, "bl.txt") + `
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load: %v", err)
	}
	bl := c.DNS.Blocklist
	if !bl.Enabled || len(bl.Domains) != 2 || bl.Domains[0] != "an.yandex.ru" || bl.File == "" {
		t.Fatalf("roundtrip потерял декларацию: %+v", bl)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидация декларации: %v", err)
	}
}

// fail-loud валидация: включён без содержимого; включён без dns.upstreams.
func TestDNSBlocklist_ValidateFailLoud(t *testing.T) {
	c := &model.Config{}
	c.DNS.Blocklist = model.DNSBlocklist{Enabled: true}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns.blocklist") {
		t.Fatalf("включён без содержимого — не отвергнут: %v", err)
	}
	c.DNS.Blocklist.Domains = []string{"an.yandex.ru"}
	c.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP}}
	if err := c.Validate(); err != nil {
		t.Fatalf("содержимое есть — отвергнуто: %v", err)
	}
	c.DNS.Upstreams = nil
	c.DNS.Blocklist.Domains = []string{"an.yandex.ru"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns.upstreams") {
		t.Fatalf("включён без dns.upstreams — не отвергнут: %v", err)
	}
	// форма токена: мусорный домен (пробелы/$/пустой) — fail-loud с подсказкой
	for _, junk := range []string{"", "плохой домен", "$(touch /tmp/pwn)", "a b", "dom;ain"} {
		c.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP}}
		c.DNS.Blocklist.Domains = []string{"an.yandex.ru", junk}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns.blocklist[") {
			t.Fatalf("мусорный домен %q не отвергнут: %v", junk, err)
		}
	}
	// валидные формы проходят: plain, поддоменный "+.", многоуровневый с дефисом
	c.DNS.Blocklist.Domains = []string{"an.yandex.ru", "+.yandexadexchange.net", "a-b.c.example"}
	c.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP}}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидные формы отвергнуты: %v", err)
	}
}

// golden-проба с реальным sing-box: predefined rcode 3 движок 1.14.10
// принимает (env-gate KGATE_SINGBOX_BIN, паттерн TestGoldenConfig).
func TestGoldenConfig_Blocklist_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	// P3 ревью: «бинаря нет — это не reject»: невалидный путь — внятный SKIP,
	// существующий бинарь + ERR от check — честный FAIL.
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("KGATE_SINGBOX_BIN указан, но бинаря нет (%v) — это не reject движка, golden-проба пропущена", err)
	}
	d := &Daemon{cfg: &model.Config{Host: testBridgeHost}}
	d.cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel},
	}
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, func(string) {})
	skel := testSkeleton(t)
	cur := d.augmentDNSBlocklist(skel, dnsBLStarter, func(string) {})
	out, err := buildTunSingBoxConfigFull(cur, []tunSegmentInput{baseSeg()}, d.healthyDNSUpstreams(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}
	check := sh(shQuote(bin) + " check -c " + shQuote(path))
	if strings.HasPrefix(check, "ERR(") {
		t.Fatalf("blocklist-конфиг отвергнут sing-box check: %s", check)
	}
}

// P2-блокер ревью: pin-only смена узла (route ru node beget) обязана доехать
// до файла — снапшот curFile снят ДО пина, gen != curFile → apply. До фикса
// снапшот стоял после пина: gen == curFile → SKIP → старый фронт в движке
// при рапорте успеха клиенту.
func TestTunTick_PinChange_LandsInFile(t *testing.T) {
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
	cfg.Host = "192.168.1.1"
	cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel},
	}
	cfg.Subscription.RUExit.Enabled = true
	cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@176.109.101.84:443/?sni=ru.example"
	cfg.Subscription.RUExit.Node = ruexit.NodeCloud
	d, logs, _ := tunTickDriverCfg(t, cfgFile, cfg)
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add)
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }

	d.tunTick(logs.add)
	ruExitServer := func() string {
		b, err := os.ReadFile(cfgFile)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Outbounds []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
			} `json:"outbounds"`
		}
		if json.Unmarshal(b, &cfg) != nil {
			t.Fatalf("живой конфиг не JSON: %s", b)
		}
		for _, ob := range cfg.Outbounds {
			if ob.Tag == ruExitTag {
				return ob.Server
			}
		}
		t.Fatalf("outbound ru-exit не найден в применённом конфиге:\n%s", b)
		return ""
	}
	if got := ruExitServer(); got != ruexit.CloudAddr {
		t.Fatalf("первый пин: server %q, хочу %q", got, ruexit.CloudAddr)
	}

	// владелец меняет узел как реальный Apply: ПЕРЕПИСЫВАЕТСЯ URI в yaml
	// (kate-URI beget — хост фронта в учётке), конфиг перечитывается
	// (класс reload/deploy-merge), второй тик сажает новый фронт
	mergedPath := filepath.Join(dir, "merged.yaml")
	mergedYaml := `host: 192.168.1.1
dns:
  upstreams:
    - server: 9.9.9.9
      proto: udp
      detour: tunnel
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://acct:not-a-secret@` + ruexit.BegetAddr + `:443/?sni=ru.example
    node: ` + ruexit.NodeBeget + `
`
	if err := os.WriteFile(mergedPath, []byte(mergedYaml), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Load(mergedPath)
	if err != nil {
		t.Fatalf("model.Load beget-URI: %v", err)
	}
	if !strings.Contains(reloaded.Subscription.RUExit.URI, ruexit.BegetAddr) {
		t.Fatalf("beget-URI не дочитан: %q", reloaded.Subscription.RUExit.URI)
	}
	reloaded.Daemon.SingBoxConfig = cfgFile // fixture-нога драйвера
	reloaded.Tun.Segments = cfg.Tun.Segments
	reloaded.Policies = cfg.Policies
	d.cfg = reloaded

	d.tunTick(logs.add)
	if got := ruExitServer(); got != ruexit.BegetAddr {
		t.Fatalf("посадка пина: server %q, хочу %q — URI/pin-only смена не доехала до файла (SKIP-класс)", got, ruexit.BegetAddr)
	}
}
