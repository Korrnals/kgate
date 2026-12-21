package daemon

// DNS-FAILOVER (поле P0): смерть туннеля вешала LAN-резолв — все DoT
// апстримы шли detour через мёртвый транспорт, веб-панель роутера не
// резолвилась. Фейловер при смерти туннеля рендерит dns-блок из одного
// direct-апстрима; возврат при оживлении; «DNS не дублируется».

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- 1. гистерезис 3/10 + громкие строки ----

func TestDNSFailover_HysteresisAndLoudLines(t *testing.T) {
	logs := &logcap{}
	m := &dnsFailoverMonitor{logger: logs.add, stopCh: make(chan struct{})}
	m.probeFn = func() bool { return false } // туннель мёртв
	for i := 0; i < dnsFOFailThreshold; i++ {
		m.probeRound()
	}
	if !m.onState() {
		t.Fatal("3 подряд неудачи не подняли фейловер")
	}
	const wantOn = "DNS-FAILOVER: туннель мёртв (3 пробы) — LAN-резолв переведён на direct upstream (1.1.1.1:53, минуя туннель)"
	if logs.count(wantOn) != 1 {
		t.Fatalf("громкая строка ON не найдена; логи: %v", logs.lines)
	}
	// одиночный успех не гасит (анти-дребезг)
	m.probeFn = func() bool { return true }
	m.probeRound()
	if !m.onState() {
		t.Fatal("один успех погасил фейловер")
	}
	// 10 подряд успехов → возврат
	for i := 0; i < dnsFOOkThreshold-1; i++ {
		m.probeRound()
	}
	const wantOff = "DNS-FAILOVER: туннель восстановлен (10 проб) — возврат на декларированные upstreams"
	if logs.count(wantOff) != 1 {
		t.Fatalf("громкая строка OFF не найдена; логи: %v", logs.lines)
	}
	if m.onState() {
		t.Fatal("10 подряд успехов не вернули декларацию")
	}
}

// ---- 2. рендер: ON замещает dns-блок direct-апстримом; OFF — декларация ----

func dnsServers(t *testing.T, path string) []string {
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
		} `json:"dns"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	if testing.Verbose() {
		raw, _ := json.Marshal(cfg.DNS.Servers)
		t.Logf("dns.servers: %s", raw)
	}
	var out []string
	for _, s := range cfg.DNS.Servers {
		tag := s.Server
		if s.Detour != "" {
			tag += "→" + s.Detour
		}
		out = append(out, tag)
	}
	return out
}

func dnsFailoverTickScenario(t *testing.T) (*Daemon, *logcap, string) {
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
		{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel}, // DetourMode, умирает с туннелем
	}
	d, logs, _ := tunTickDriverCfg(t, cfgFile, cfg)
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add) // healthyDNSUpstreams без горутины монитора
	return d, logs, cfgFile
}

func TestDNSFailover_Render_TunnelDeadLANResolvesLive(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true // фейловер активен (смерть туннеля подтверждена пробами)
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	servers := dnsServers(t, cfgFile)
	if len(servers) == 0 {
		t.Fatalf("dns-секция пуста при активном фейловере; логи: %v", logs.lines)
	}
	for _, s := range servers {
		if strings.Contains(s, "9.9.9.9") {
			t.Fatalf("detour-апстрим мёртвого туннеля остался в dns-блоке: %v", servers)
		}
	}
	if !strings.Contains(strings.Join(servers, ","), dnsFOFallbackServer) {
		t.Fatalf("direct-апстрим фейловера не в секции: %v", servers)
	}
	// ровно один 1.1.1.1 — «DNS не дублируется»
	n := strings.Count(strings.Join(servers, ","), dnsFOFallbackServer)
	if n != 1 {
		t.Fatalf("экземпляров %s в dns-секции: %d, хочу 1 (%v)", dnsFOFallbackServer, n, servers)
	}
}

func TestDNSFailover_Render_TunnelAliveDeclarationOnly(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	// фейловер OFF (dnsFO nil = не заводился / туннель жив)
	d.tunTick(logs.add)
	servers := dnsServers(t, cfgFile)
	joined := strings.Join(servers, ",")
	if !strings.Contains(joined, "9.9.9.9") {
		t.Fatalf("декларированный апстрим пропал при OFF: %v", servers)
	}
	// синтетического direct-фейловера нет (не дублируется с декларацией)
	if strings.Count(joined, dnsFOFallbackServer+"→") > 0 {
		t.Fatalf("синтетический direct-фейловер при OFF: %v", servers)
	}
}

func TestDNSFailover_Dedup_OwnDeclarationUsed(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	// владелец сам декларировал direct 1.1.1.1:53 — фейловер рендерит ЕГО
	d.cfg.DNS.Upstreams = append(d.cfg.DNS.Upstreams,
		model.DNSUpstream{Server: dnsFOFallbackServer, Proto: model.DNSProtoUDP, Port: dnsFOFallbackPort})
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, logs.add)
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	servers := dnsServers(t, cfgFile)
	joined := strings.Join(servers, ",")
	n := strings.Count(joined, dnsFOFallbackServer)
	if n != 1 {
		t.Fatalf("экземпляров %s: %d, хочу ровно 1 (декларация, не синтетический клон): %v", dnsFOFallbackServer, n, servers)
	}
	if strings.Contains(joined, "9.9.9.9") {
		t.Fatalf("detour-апстрим при ON не убран: %v", servers)
	}
}

// ---- 3. статус: «dns: dead» уходит при фейловере ----

func TestDNSFailover_StatusOverridesDead(t *testing.T) {
	d := &Daemon{cfg: newTestDNSCfg()}
	if got := d.dnsStatusField(); got != "unmanaged" {
		t.Fatalf("без мониторов: %q, хочу unmanaged", got)
	}
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	d.dnsFO = m
	if got := d.dnsStatusField(); got != dnsFOStatusField {
		t.Fatalf("при ON: %q, хочу %q (dns: dead не должен оставаться)", got, dnsFOStatusField)
	}
	m.mu.Lock()
	m.on = false
	m.mu.Unlock()
	if got := d.dnsStatusField(); got != "unmanaged" {
		t.Fatalf("после OFF: %q, хочу прежний словарь", got)
	}
}

func newTestDNSCfg() *model.Config { return &model.Config{} }

// ---- 4. старт-гейт: DNS не через туннель — фейловер не заводится ----

func TestDNSFailover_StartGate(t *testing.T) {
	logs := &logcap{}
	// легаси-direct (без detour): туннель не влияет на резолв
	cfg := &model.Config{}
	cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP}}
	d := &Daemon{cfg: cfg}
	d.dnsH = newDNSHealthMonitor(cfg, d.ndm, logs.add)
	d.dnsFailoverStart(logs.add)
	if d.dnsFO != nil {
		t.Fatal("фейловер завёлся на direct-декларации — не нужен и дублировал бы")
	}
	// detour есть, но tun-секции нет (нет рендер-поверхности)
	cfg2 := &model.Config{}
	cfg2.DNS.Upstreams = []model.DNSUpstream{{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel}}
	d2 := &Daemon{cfg: cfg2}
	d2.dnsH = newDNSHealthMonitor(cfg2, d2.ndm, logs.add)
	d2.dnsFailoverStart(logs.add)
	if d2.dnsFO != nil {
		t.Fatal("фейловер завёлся без tun-секции")
	}
	if !strings.Contains(strings.Join(logs.lines, "\n"), "dns-failover: монитор стартовал") {
		// тишина легаси — ни одной стартовой строки для незаведённых мониторов
	}
}

// ---- 5. прод-проба: route.final из живого конфига, вердикт по delay ----

func TestDNSFailover_ProdProbe_UsesRouteFinal(t *testing.T) {
	dir := t.TempDir()
	cfgFile := dir + "/config.json"
	live := `{"route":{"final":"hy2-out"},"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.9","server_port":443}]}`
	if err := os.WriteFile(cfgFile, []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Daemon.SingBoxConfig = cfgFile
	d.entryProbeBases = []string{"http://127.0.0.1:9090"}
	var seenURL string
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		seenURL = u
		return http.StatusOK, []byte(`{"delay":64}`), nil
	}
	if !d.prodDNSFailoverProbe() {
		t.Fatal("зелёная delay-проба туннеля не распознана")
	}
	if !strings.Contains(seenURL, "/proxies/hy2-out/delay") {
		t.Fatalf("проба не по route.final: %q", seenURL)
	}
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return http.StatusServiceUnavailable, []byte(`{"message":"error in the delay test"}`), nil
	}
	if d.prodDNSFailoverProbe() {
		t.Fatal("красная delay-проба туннеля признана живой")
	}
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return 0, nil, os.ErrDeadlineExceeded
	}
	if d.prodDNSFailoverProbe() {
		t.Fatal("транспортный отказ признан живым")
	}
}
