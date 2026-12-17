package daemon

// Тесты fallback-слоя (поле 2026-12-17, полный блэкаут VPN): растормозка
// probe-классификации (503/504 = смерть входа), reality-first переключение
// правил, возврат по зелёным пробам, 404 = фича off, кольцо приостановлено.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// fallbackDriver — Daemon с конфигом hy2-out + reality-out + правила/final на
// hy2-out (форма живого конфига семьи). Сеамы как entryFODriver.
func fallbackDriver(t *testing.T, liveServer string, entries ...string) (*Daemon, *entryFOHarness) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	skel := fmt.Sprintf(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": %q, "server_port": 443},
    {"type": "vless", "tag": "reality-out", "server": "176.109.101.84", "server_port": 443},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "final": "hy2-out",
    "rules": [
      {"rule_set": ["geosite-category-ru"], "outbound": "direct"},
      {"domain_suffix": [".ru"], "outbound": "direct"},
      {"outbound": "hy2-out"}
    ]
  },
  "inbounds": []
}`, liveServer)
	if err := os.WriteFile(cfgPath, []byte(skel), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = cfgPath
	cfg.Tun.EntryFailover = entries
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg), intentPath: filepath.Join(dir, "intent")}
	d.entryAliveFn = func() bool { return true }
	restarts := 0
	d.entryRestartFn = func() error { restarts++; return nil }
	h := &entryFOHarness{
		logs:     &logcap{},
		restarts: &restarts,
		probeN:   new(int),
		clock:    time.Unix(1_900_000_000, 0),
		cfgPath:  cfgPath,
	}
	d.entryNowFn = func() time.Time { return h.clock }
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		return 0, nil, fmt.Errorf("probe not scripted")
	}
	return d, h
}

// scriptFallbackProbe — различаем hy2-пробу и reality-пробу по URL.
// hy2Fn/realityFn: nil = дефолт (hy2 fail 503, reality alive).
func scriptFallbackProbe(d *Daemon, hy2Fn, realityFn func() (int, []byte, error)) {
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		if strings.Contains(u, "/proxies/"+fallbackOutbound+"/") {
			if realityFn != nil {
				return realityFn()
			}
			return http.StatusOK, []byte(`{"delay":99}`), nil
		}
		if hy2Fn != nil {
			return hy2Fn()
		}
		return http.StatusServiceUnavailable, []byte(`{"message":"An error occurred in the delay test"}`), nil
	}
}

// countOutboundRefs — сколько раз "outbound": "<tag>" встречается в конфиге
// (правила + final; "tag": "<tag>" аутбаунда НЕ считается — ключ другой).
func countOutboundRefs(t *testing.T, path, tag string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), `"outbound": "`+tag+`"`)
}

func TestFallback_Trigger503_RepointToReality(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil) // hy2 = 503, reality = жив
	before := countOutboundRefs(t, h.cfgPath, "hy2-out")
	if before == 0 {
		t.Fatalf("фикстура без правил на hy2-out — тест бессмысленен")
	}
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if got := countOutboundRefs(t, h.cfgPath, "hy2-out"); got != 0 {
		t.Fatalf("правила не перепонтированы на reality: hy2-out ссылок = %d, хочу 0", got)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != before {
		t.Fatalf("reality-out ссылок = %d, хочу %d (все правила+final)", got, before)
	}
	if *h.restarts == 0 {
		t.Fatalf("transport-switch без recycle-рестарта")
	}
	if !h.logs.has("reality-TCP жив") {
		t.Fatal("нет лога переключения на reality")
	}
	if entryServer(t, h.cfgPath) != "198.51.100.10" {
		t.Fatalf("server hy2-out изменён кольцом при reality-переключении: %s", entryServer(t, h.cfgPath))
	}
}

func TestFallback_Recovery_After3Greens(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if countOutboundRefs(t, h.cfgPath, "reality-out") == 0 {
		t.Fatal("precondition: фолбэк не включился")
	}
	// hy2 выздоровел: 3 зелёных пробы подряд → возврат (streak)
	scriptFallbackProbe(d, probeOK, nil)
	for i := 0; i < 8; i++ {
		h.step(d) // 4 probe-цикла: 3 зелёных + запас
	}
	if countOutboundRefs(t, h.cfgPath, "hy2-out") == 0 {
		t.Fatalf("возврат на hy2 не произошёл после %d зелёных", fallbackRecoverStreak)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != 0 {
		t.Fatalf("после возврата должны быть ноль reality-out ссылок (перепонтирование меняет местами), а не %d", got)
	}
	if !h.logs.has("возврат с reality-fallback") {
		t.Fatal("нет лога возврата")
	}
}

func TestFallback_Off404_RingInstead(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusNotFound, []byte(`{"message":"Resource not found"}`), nil
	})
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got != "203.0.113.20" {
		t.Fatalf("при off-фиче кольцо должно было переключить вход: server = %s, хочу 203.0.113.20", got)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != 0 {
		t.Fatalf("правила перепонтированы при off-фиче: %d reality-out ссылок", got)
	}
	if !h.logs.has("переключено на") {
		t.Fatal("нет лога кольцевого свитча")
	}
}

func TestFallback_RingSuspendedInRealityMode(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	// в reality-режиме hy2 продолжает умирать: кольцо не должно молотить
	// server-переписывания (возврат только через зелёные)
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusGatewayTimeout, []byte(`{"message":"Timeout"}`), nil
	})
	h.advance(d, 5*time.Minute)
	for i := 0; i < 6; i++ {
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got != "198.51.100.10" {
		t.Fatalf("кольцо молотило входы в reality-режиме: server = %s", got)
	}
	if !h.logs.has("кольцо приостановлено") {
		t.Fatal("нет лога приостановки кольца")
	}
}

func TestFallback_RealityDead_RingProceeds(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	// hy2 = 503, reality = 504 (мёртв) → обычный кольцевой свитч
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusGatewayTimeout, []byte(`{"message":"Timeout"}`), nil
	})
	h.advance(d, 3*time.Minute) // cooldown за окном
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got != "203.0.113.20" {
		t.Fatalf("при мёртвом reality кольцо должно переключить вход: server = %s", got)
	}
	if !h.logs.has("reality-fallback не проходим") {
		t.Fatal("нет лога мёртвого фолбэка")
	}
}

// ---- растормозка probe-классификации (поле 17.12) ----

func TestEntryProbeClient_HTTP503and504_CountAsDeath(t *testing.T) {
	d := &Daemon{}
	cases := []struct {
		name   string
		status int
		body   string
		wantV  entryProbeVerdict
	}{
		{"503 delay-test error", http.StatusServiceUnavailable, `{"message":"An error occurred in the delay test"}`, entryProbeDead},
		{"504 timeout", http.StatusGatewayTimeout, `{"message":"Timeout"}`, entryProbeDead},
		{"401 secret added", http.StatusUnauthorized, `{"message":"Unauthorized"}`, entryProbeInfra},
		{"404 disabled", http.StatusNotFound, `{"message":"Resource not found"}`, entryProbeInfra},
		{"502 unknown infra", http.StatusBadGateway, `{"message":"x"}`, entryProbeInfra},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			d.entryProbeBases = []string{srv.URL}
			v, _ := d.entryProbe()
			if v != tc.wantV {
				t.Fatalf("verdict = %v, хочу %v", v, tc.wantV)
			}
		})
	}
}

// TestServerHosts_RingKeepsPins — кольцо entry-failover целиком в serverHosts
// (поле 17.12: пин покрывал только текущий вход — кольцевые входы теряли пин).
func TestServerHosts_RingKeepsPins(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := fmt.Sprintf(`{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"198.51.100.10","server_port":443},{"type":"direct","tag":"direct"}],"route":{"final":"hy2-out"},"inbounds":[]}`)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Daemon.SingBoxConfig = cfgPath
	d.cfg.Tun.EntryFailover = []string{"198.51.100.10", "203.0.113.20"}
	hosts := map[string]bool{}
	for _, h := range d.serverHosts() {
		hosts[h] = true
	}
	if !hosts["203.0.113.20"] {
		t.Fatal("кольцевой вход 203.0.113.20 отсутствует в serverHosts — пин потеряется")
	}
	if !hosts["198.51.100.10"] {
		t.Fatal("текущий вход отсутствует в serverHosts")
	}
}
