package daemon

// Тесты OSC каркаса фазы-1 (срез К1, спека docs/spec-osc-v1.md): оси
// snapshotHealth §1.1 (кэш мониторов, ноль живых DNS-проб — класс
// b83f0d40), API-нога /api/v1/health-snapshot, артефакт osc-state
// (ротация на последний + GC тиком, TL §8.7).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/policy"
)

// oscClockMonitor — монитор DNS на фейковом времени (один успешный probe-
// раунд: upstream healthy, ndn-плечо healthy, rounds=1 → tick=ok). Без detour
// (голый UDP-апстрим) — dns-in в снапшоте честно «absent».
func oscClockMonitor(t *testing.T) (*dnsHealthMonitor, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	cfg := &model.Config{DNS: model.DNS{Upstreams: []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}}}
	m := newDNSHealthMonitor(cfg, func(string) string { return "" }, func(string) {})
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) { return 20 * time.Millisecond, nil }
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
	m.nowFn = func() time.Time { return now }
	m.round()
	return m, now
}

// Оси §1.1 на детерминированном ландшафте: proxy0 up (read=ok), кэш монитора
// (absent dns-in / healthy ndn / upstream), живые биндинги (формат
// ride-through-захвата), intent, sha256 config.json, route_guard без маркера.
// Дисциплина: ровно 3 ndm-show вызова, НОЛЬ shell-проб (кэш мониторов).
func TestSnapshotHealth_Axes(t *testing.T) {
	d, fake, _ := rtTestDaemon(t, "state: up")
	m, now := oscClockMonitor(t)
	d.dnsH = m
	d.routeGuard.Store("throw=0 pin=2 iface=UsbLte0")
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := d.snapshotHealth("toggle", now)

	if s.Schema != osc.SnapshotSchema || s.Cmd != "toggle" {
		t.Fatalf("schema/cmd: %q/%q", s.Schema, s.Cmd)
	}
	if s.TakenAt != now.UTC().Format(time.RFC3339) {
		t.Fatalf("taken_at = %q, хочу %q", s.TakenAt, now.UTC().Format(time.RFC3339))
	}
	if !s.Proxy0.OK || !strings.Contains(s.Proxy0.Detail, "state: up") || !strings.Contains(s.Proxy0.Detail, "read=ok") {
		t.Fatalf("proxy0 ось: %+v (хочу up + класс чтения)", s.Proxy0)
	}
	if !s.NDM.OK || !strings.Contains(s.NDM.Detail, "sentinel") {
		t.Fatalf("ndm ось: %+v", s.NDM)
	}
	if !s.DNSIn.OK || !strings.Contains(s.DNSIn.Detail, "absent") {
		t.Fatalf("dns_in ось: %+v (голый UDP-апстрим = absent)", s.DNSIn)
	}
	if !s.NdnProxy.OK || !strings.Contains(s.NdnProxy.Detail, "healthy") || !strings.Contains(s.NdnProxy.Detail, "tick=ok") {
		t.Fatalf("ndnproxy canary ось: %+v", s.NdnProxy)
	}
	if len(s.Upstreams) != 1 || s.Upstreams[0].ID != "udp:192.0.2.53" || s.Upstreams[0].State != "healthy" {
		t.Fatalf("upstreams ось: %+v", s.Upstreams)
	}
	if len(s.Bindings) != 2 ||
		s.Bindings["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN || // laptop: явный host-биндинг
		s.Bindings["aa:bb:cc:dd:ee:02"] != policy.PolicyNone { // tv: наследование Home=VPN
		t.Fatalf("биндинги = %+v, хочу захват ride-through (laptop=VPN, tv=none)", s.Bindings)
	}
	if s.BindingsError != "" {
		t.Fatalf("захват не должен был отказать: %q", s.BindingsError)
	}
	if s.Intent != "down" {
		t.Fatalf("intent ось = %q, хочу down", s.Intent)
	}
	wantSHA, err := fileSHA256(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		t.Fatal(err)
	}
	if s.ConfigSHA256 != wantSHA || len(s.ConfigSHA256) != 64 {
		t.Fatalf("config_sha256 = %q, хочу sha256 живого конфига %q", s.ConfigSHA256, wantSHA)
	}
	if s.RouteGuard != "throw=0 pin=2 iface=UsbLte0" || s.ApplyMarker {
		t.Fatalf("route_guard ось: %q marker=%v (маркера быть не должно)", s.RouteGuard, s.ApplyMarker)
	}
	// класс b83f0d40 (пин TestStatus_DNSChain_NoLiveProbes): снапшот — только
	// show-чтения через ndm-seam, shell-проб нет вовсе.
	if len(fake.cmds) != 3 {
		t.Fatalf("ndm вызовов = %d, хочу ровно 3 (Proxy0 + hotspot + running-config): %v", len(fake.cmds), fake.cmds)
	}
	if d.shFn != nil {
		t.Fatalf("snapshotHealth не имеет права трогать shell-пробы (shFn должен остаться незадействованным)")
	}
}

// apply-маркер (нога F1) зелёным НЕ заметается: route_guard с apply=* несёт
// ApplyMarker=true.
func TestSnapshotHealth_ApplyMarkerNotSwept(t *testing.T) {
	d, _, _ := rtTestDaemon(t, "state: up")
	m, now := oscClockMonitor(t)
	d.dnsH = m
	d.routeGuard.Store("throw=0 pin=0 iface=— apply=check-rejected")
	s := d.snapshotHealth("toggle", now)
	if !s.ApplyMarker {
		t.Fatalf("apply-маркер обязан быть виден: %+v", s)
	}
	if !strings.Contains(s.RouteGuard, "apply=check-rejected") {
		t.Fatalf("route_guard должен нести маркер как есть: %q", s.RouteGuard)
	}
}

// ndm/breaker sentinel (ndm_budget.go): открытый breaker → Proxy0 и NDM
// красные с причиной-сентинелом, захват биндингов честно «неизвестен»
// (consumer pre-flight решает отказ/эскейп — TL §8.4).
func TestSnapshotHealth_BreakerSentinelRed(t *testing.T) {
	d, fake, _ := rtTestDaemon(t, "state: up")
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}

	s := d.snapshotHealth("toggle", time.Now())

	if len(fake.cmds) != 0 {
		t.Fatalf("sentinel не должен спавнить ndm: %v", fake.cmds)
	}
	if s.Proxy0.OK || !strings.Contains(s.Proxy0.Detail, "circuit-breaker") {
		t.Fatalf("proxy0 при открытом breaker: %+v", s.Proxy0)
	}
	if s.NDM.OK || !strings.Contains(s.NDM.Detail, "sentinel: ERR(") {
		t.Fatalf("ndm ось обязана нести sentinel: %+v", s.NDM)
	}
	if s.BindingsError == "" || s.Bindings != nil {
		t.Fatalf("захват биндингов при мёртвом ndm = честная ошибка, %+v/%q", s.Bindings, s.BindingsError)
	}
}

// config.json не читается → sha256 пуст ("" = «не посчитан», не «совпадает»).
func TestSnapshotHealth_ConfigSHAEmptyHonest(t *testing.T) {
	d, _, _ := rtTestDaemon(t, "state: up")
	os.Remove(d.cfg.Daemon.SingBoxConfig)
	s := d.snapshotHealth("toggle", time.Now())
	if s.ConfigSHA256 != "" {
		t.Fatalf("sha256 отсутствующего конфига = %q, хочу пустоту", s.ConfigSHA256)
	}
}

// GET /api/v1/health-snapshot: read-only нога — схема + снапшот cmd="api";
// POST = 405 (методный гвард read-only).
func TestHealthSnapshotHandler(t *testing.T) {
	d, _, _ := rtTestDaemon(t, "state: up")
	m, _ := oscClockMonitor(t)
	d.dnsH = m

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health-snapshot", nil)
	d.healthSnapshotHandler()(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d, хочу 200: %s", rec.Code, rec.Body.String())
	}
	// конверт ответа: ровно schema + snapshot (ключи контракта)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("ответ не JSON: %v", err)
	}
	if _, ok := raw["schema"]; !ok {
		t.Fatalf("в ответе нет schema: %s", rec.Body.String())
	}
	var snapRaw map[string]any
	if err := json.Unmarshal(raw["snapshot"], &snapRaw); err != nil {
		t.Fatalf("snapshot не разбирается: %v", err)
	}
	for _, key := range []string{"schema", "cmd", "taken_at", "proxy0", "dns_in", "ndnproxy", "ndm", "intent", "config_sha256", "route_guard", "apply_marker"} {
		if _, ok := snapRaw[key]; !ok {
			t.Fatalf("в snapshot нет %q (golden-схема §6): %v", key, snapRaw)
		}
	}
	var resp HealthSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("не декодируется в HealthSnapshotResponse: %v", err)
	}
	if resp.Schema != osc.SnapshotSchema || resp.Snapshot.Cmd != "api" {
		t.Fatalf("schema/cmd = %q/%q", resp.Schema, resp.Snapshot.Cmd)
	}
	if !resp.Snapshot.Proxy0.OK {
		t.Fatalf("proxy0 в API-снапшоте: %+v", resp.Snapshot.Proxy0)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/health-snapshot", nil)
	d.healthSnapshotHandler()(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST на read-only = %d, хочу 405", rec.Code)
	}
}

// Артефакт osc-state: запись + РОТАЦИЯ НА ПОСЛЕДНИЙ снапшот (один файл на
// команду, tmp+rename), чужой cmd отвергается guard'ом.
func TestOscState_WriteRotate(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	var logs []string
	logger := func(s string) { logs = append(logs, s) }

	t1 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	s1 := d.snapshotHealth("toggle", t1)
	if err := d.writeOscState(s1, logger); err != nil {
		t.Fatalf("writeOscState: %v", err)
	}
	path := filepath.Join(dir, "osc-state-toggle.json")
	b1, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("артефакт не записан: %v", err)
	}
	parsed, err := osc.ParseSnapshot(b1)
	if err != nil || parsed.TakenAt != s1.TakenAt {
		t.Fatalf("снапшот в артефакте: %+v, %v", parsed, err)
	}

	// ротация: второй снапшот ПЕРЕЗАПИСЫВАЕТ (последний побеждает)
	t2 := t1.Add(time.Minute)
	s2 := d.snapshotHealth("toggle", t2)
	if err := d.writeOscState(s2, logger); err != nil {
		t.Fatalf("writeOscState (ротация): %v", err)
	}
	b2, _ := os.ReadFile(path)
	parsed2, err := osc.ParseSnapshot(b2)
	if err != nil || parsed2.TakenAt != s2.TakenAt {
		t.Fatalf("ротация не оставила последний: %+v, %v", parsed2, err)
	}
	entries, _ := os.ReadDir(dir)
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "osc-state-") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("артефактов osc-state = %d, хочу 1 (ротация, не копилка)", n)
	}
	// tmp-файл после rename не остался
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("tmp-файл остался после rename")
	}
	// guard имени: инъекция в путь через cmd = отказ
	if err := d.writeOscState(osc.Snapshot{Cmd: "../evil"}, logger); err == nil {
		t.Fatalf("cmd вне словаря обязан отказать")
	}
}

// GC тиком (TL §8.7): просроченные (TTL = deployInFlightWindow) сняты, свежий
// жив, битый снят громко, ЧУЖИЕ файлы каталога (intent/ridethrough) не тронуты.
func TestOscState_GCTick(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	now := time.Now()

	mk := func(cmd string, taken time.Time) osc.Snapshot {
		return osc.Snapshot{Schema: osc.SnapshotSchema, Cmd: cmd, TakenAt: taken.UTC().Format(time.RFC3339)}
	}
	var logs []string
	logger := func(s string) { logs = append(logs, s) }

	if err := d.writeOscState(mk("toggle", now.Add(-10*time.Second)), logger); err != nil {
		t.Fatal(err)
	} // свежий — живёт
	if err := d.writeOscState(mk("deploy", now.Add(-deployInFlightWindow-time.Minute)), logger); err != nil {
		t.Fatal(err)
	} // просроченный — под GC
	junk := filepath.Join(dir, "osc-state-junk.json")
	if err := os.WriteFile(junk, []byte("{битый"), 0644); err != nil {
		t.Fatal(err)
	}
	intent := d.intentFile()
	if err := os.WriteFile(intent, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rt := filepath.Join(dir, policy.RideThroughStateFile)
	if err := os.WriteFile(rt, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	d.gcOscStateTick(logger)

	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); err != nil {
		t.Fatalf("свежий артефакт обязан жить: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "osc-state-deploy.json")); !os.IsNotExist(err) {
		t.Fatalf("просроченный артефакт обязан быть снят (TTL %s)", deployInFlightWindow)
	}
	if _, err := os.Stat(junk); !os.IsNotExist(err) {
		t.Fatalf("битый артефакт обязан быть снят громко")
	}
	if !logsContain(logs, "osc-state-junk.json", "не разбирается") {
		t.Fatalf("снятие битого артефакта обязано быть громким: %v", logs)
	}
	for _, keep := range []string{intent, rt} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("GC тронул чужой файл %s: %v", keep, err)
		}
	}
}

// logsContain — есть ли в логах строка, несущая ВСЕ подстроки.
func logsContain(logs []string, substrs ...string) bool {
	for _, l := range logs {
		ok := true
		for _, s := range substrs {
			if !strings.Contains(l, s) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
