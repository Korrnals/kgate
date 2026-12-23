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
	// P1 266d48e7: синтетика фейловера — DoT direct:853 (прямой UDP:53 в поле
	// деградирован рандом-дропами провайдера — прежняя форма была мёртвой ногой)
	const wantOn = "DNS-FAILOVER: туннель мёртв (3 пробы) — LAN-резолв переведён на direct upstream (dot 1.1.1.1:853, минуя туннель)"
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

// item 2: кастомный direct 1.1.1.1 udp:53 c SPKI + DoT-вариант декларации —
// декларация владельца живёт при ON без синтетического клона.
func TestDNSFailover_Dedup_OwnDeclarationUsed(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	const spki = "RklYTUU9PT0xMjM0NTY3ODkwMTIzNA=="
	d.cfg.DNS.Upstreams = append(d.cfg.DNS.Upstreams,
		model.DNSUpstream{Server: dnsFOFallbackServer, Proto: model.DNSProtoUDP, Port: dnsFOFallbackPort, SPKI: spki, On: "probe-hint"})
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
		t.Fatalf("экземпляров %s: %d, хочу ровно 1 (декларация владельца, не синтетический клон): %v", dnsFOFallbackServer, n, servers)
	}
	if strings.Contains(joined, "9.9.9.9") {
		t.Fatalf("detour-апстрим при ON не убран: %v", servers)
	}
	// синтетик не появился: ровно один сервер 1.1.1.1 в секции (декларация)
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), `"server": "`+dnsFOFallbackServer+`"`) != 1 {
		t.Fatalf("декларированный udp 1.1.1.1 продублирован синтетикой:\n%s", b)
	}
}

// item 4 (TL-решение): ON сохраняет ВСЕ direct-апстримы декларации со
// всеми полями (SPKI-пин DoT, кастомный 8.8.8.8) — «не терять поля
// владельца»; синтетик добавляется только если direct-апстримов нет.
func TestDNSFailover_CustomDirectKeepsFields(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	const spki = "RklYTUU9PT0xMjM0NTY3ODkwMTIzNA=="
	d.cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "9.9.9.9", Proto: model.DNSProtoDOT, Port: 853, Detour: model.DNSDetourTunnel}, // умирает с туннелем
		{Server: "8.8.8.8", Proto: model.DNSProtoUDP, Port: 53},                                 // кастомный direct владельца
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 853, SPKI: spki},                    // DoT-direct с пином
	}
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, logs.add)
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	payload := string(b)
	if strings.Contains(payload, "9.9.9.9") {
		t.Fatalf("detour-апстрим при ON не убран:\n%s", payload)
	}
	if !strings.Contains(payload, `"server": "8.8.8.8"`) {
		t.Fatalf("кастомный direct 8.8.8.8 владельца потерян:\n%s", payload)
	}
	if !strings.Contains(payload, spki) {
		t.Fatalf("SPKI-пин DoT-direct потерян при ON:\n%s", payload)
	}
	// DoT-direct 1.1.1.1:853 владельца жив (dot-вариант декларации)
	if !strings.Contains(payload, `"server": "1.1.1.1"`) {
		t.Fatalf("DoT-direct 1.1.1.1:853 владельца потерян:\n%s", payload)
	}
	// синтетика не добавлена: direct-апстримы есть — в секции ровно ДВА
	// владельческих (8.8.8.8 udp + 1.1.1.1 dot c SPKI); третья запись была бы
	// синтетикой фейловера. Дискриминатор — счёт + пин: синтетик со времён
	// 266d48e7 тоже DoT 1.1.1.1:853 и по server от декларации владельца
	// неотличим (прежняя проверка `s == "1.1.1.1"` ловила старую udp-форму и
	// ослепла вместе с detour-суффиксом helper'а — v1.18.10: direct-ноги
	// рендерятся БЕЗ detour-ключа).
	if servers := dnsServers(t, cfgFile); len(servers) != 2 {
		t.Fatalf("dns.servers при ON: %v, хочу ровно два direct-апстрима владельца (синтетик не добавляется при живых direct)", servers)
	}
}

// item 4, вторая нога: mixed-декларация — кастомный direct 8.8.8.8 жив при
// ON, detour-апстрим убран, синтетик не добавлен.
func TestDNSFailover_MixedDeclaration_CustomDirectSurvives(t *testing.T) {
	d, logs, cfgFile := dnsFailoverTickScenario(t)
	d.cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "9.9.9.9", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel},
		{Server: "8.8.8.8", Proto: model.DNSProtoUDP, Port: 53},
	}
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, logs.add)
	m := &dnsFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	d.dnsFO = m

	d.tunTick(logs.add)
	servers := dnsServers(t, cfgFile)
	joined := strings.Join(servers, ",")
	if !strings.Contains(joined, "8.8.8.8") {
		t.Fatalf("кастомный direct 8.8.8.8 потерян при ON: %v", servers)
	}
	if strings.Contains(joined, "9.9.9.9") || strings.Contains(joined, dnsFOFallbackServer) {
		t.Fatalf("лишние серверы при живом direct владельца: %v", servers)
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
	if strings.Contains(strings.Join(logs.lines, "\n"), "dns-failover: монитор стартовал") {
		t.Fatalf("стартовая строка при незаведённом мониторе: %v", logs.lines)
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
