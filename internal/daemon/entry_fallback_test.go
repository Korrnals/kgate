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
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443},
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

// countOutboundRefs — сколько раз "outbound": "<tag>" И "final": "<tag>"
// встречается в конфиге (правила + final; "tag": "<tag>" аутбаунда НЕ
// считается — ключ другой). Финал — главный носитель в tun-режиме
// (регенератор матрицы строит правила из tunnelTag=final).
func countOutboundRefs(t *testing.T, path, tag string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), `"outbound": "`+tag+`"`) +
		strings.Count(string(b), `"final": "`+tag+`"`)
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
	// в reality-режиме hy2 продолжает умирать (reality жив): кольцо не должно
	// молотить server-переписывания (возврат только через зелёные)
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
	if d.entryFOState().fallbackMode != fallbackModeReality {
		t.Fatalf("mode = %s, хочу reality (reality жив — режим держится)", d.entryFOState().fallbackMode)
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

// TestFallback_RegenRevert_FinalSelfHeals — security-ревью 0ceb40b P1-в:
// регенератор/деплой откатил final на hy2-out при mode=reality — ре-детект
// на тике обязан вернуть mode=hy2 и разморозить кольцо (свитч на следующий
// вход), иначе система запирается в reality-режиме с мёртвым UDP.
func TestFallback_RegenRevert_FinalSelfHeals(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if countOutboundRefs(t, h.cfgPath, "reality-out") == 0 {
		t.Fatal("precondition: фолбэк не включился")
	}
	// «Регенератор» откатил transport на hy2-out целиком (как и делает:
	// перестраивает матрицу правил из tunnelTag=final) — mode обязан
	// пере-детектиться в hy2.
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	nb := strings.ReplaceAll(string(b), `"outbound": "reality-out"`, `"outbound": "hy2-out"`)
	nb = strings.Replace(nb, `"final": "reality-out"`, `"final": "hy2-out"`, 1)
	if err := os.WriteFile(h.cfgPath, []byte(nb), 0600); err != nil {
		t.Fatal(err)
	}
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusGatewayTimeout, []byte(`{"message":"Timeout"}`), nil
	})
	// P3-фикс 17.12: вход в reality штампует lastSwitch — кольцо выдерживает
	// entrySwitchCooldown (защита от пинг-понга) и только затем свитчит вход
	h.advance(d, entrySwitchCooldown)
	for i := 0; i < 6; i++ {
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got == "198.51.100.10" {
		t.Fatalf("кольцо не ожило после ре-детекта режима: server = %s", got)
	}
	if !h.logs.has("режим fallback-слоя reality → hy2") {
		t.Fatal("нет лога ре-детекта режима")
	}
}

// ---- failure-ветки матрицы (state-machine ревью: 7/8/13/14) ----

// TestFallback_RepointFail_RingProceeds — repoint не находит токен (config
// без правил на hy2-out) → fbfail → обычный кольцевой свитч.
func TestFallback_RepointFail_RingProceeds(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	// ломаем config: убираем ВСЕ hy2-out ссылки (правила+final) — repoint
	// не найдёт токенов
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	nb := strings.ReplaceAll(string(b), `"outbound": "hy2-out"`, `"outbound": "direct"`)
	nb = strings.Replace(nb, `"final": "hy2-out"`, `"final": "direct"`, 1)
	if err := os.WriteFile(h.cfgPath, []byte(nb), 0600); err != nil {
		t.Fatal(err)
	}
	scriptFallbackProbe(d, nil, nil) // hy2 503, reality жив
	h.advance(d, 3*time.Minute)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if !h.logs.has("переключение на reality не удалось") {
		t.Fatal("нет лога fbfail (repoint не удался)")
	}
	if !h.logs.has("переключено на") {
		t.Fatal("кольцо не продолжило работу после fbfail")
	}
}

// TestFallback_RestartFail_RollbackKeepsConsistency — рестарт провалился,
// откат перепонтирования сработал: правила остаются на hy2, mode=hy2
// (десинхрон-гвард), кольцо продолжает.
func TestFallback_RestartFail_RollbackKeepsConsistency(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	restarts := 0
	restartErr := false
	baseRestart := d.entryRestartFn
	d.entryRestartFn = func() error {
		restarts++
		if restartErr {
			return fmt.Errorf("restart failed (test)")
		}
		return baseRestart()
	}
	scriptFallbackProbe(d, nil, nil) // hy2 503, reality жив
	h.advance(d, 3*time.Minute)
	restartErr = true
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	restartErr = false
	// Рестарт упал → откат перепонтирования вернул правила на hy2-out
	// (desync-гвард пере-детектит mode из живого конфига).
	if got := strings.Count(mustRead(t, h.cfgPath), `"outbound": "reality-out"`); got != 0 {
		// двойной отказ (рестарт+откат) — mode обязан пере-детектиться в
		// reality по живому конфигу; проверяем консистентность, не форму
		if !h.logs.has("ОТКАТ перепонтирования не удался") {
			t.Fatal("двойной отказ без громкого лога неудавшегося отката")
		}
		if d.entryFOState().fallbackMode != fallbackModeReality {
			t.Fatalf("mode = %s, хочу reality (правила остались на reality)", d.entryFOState().fallbackMode)
		}
		return
	}
	if d.entryFOState().fallbackMode != fallbackModeHy2 {
		t.Fatalf("mode = %s, хочу hy2 (правила откатились на hy2-out)", d.entryFOState().fallbackMode)
	}
}

// ---- no-op-rollback гвард fallbackTransportSwitch (quality-P3, 503e05a) ----
// Провал рестарта: откат выполняется ТОЛЬКО если перепонтирование реально
// меняло правила; no-op (правила уже на цели) откату не подлежит — «откат»
// увёл бы конфиг с корректного состояния. Тесты ниже — прямые вызовы
// fallbackTransportSwitch (unit-уровень, состояние машины не участвует).

// TestFallback_Switch_NoopRestartFail_NoRollback — ветка no-op: конфиг уже
// указывает на цель (идемпотентный повтор свитча), рестарт падает → откат
// НЕ вызывается, конфиг остаётся корректным, лог громко объясняет.
func TestFallback_Switch_NoopRestartFail_NoRollback(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	hy2Refs := countOutboundRefs(t, h.cfgPath, "hy2-out")
	if hy2Refs == 0 {
		t.Fatal("фикстура без правил на hy2-out — тест бессмысленен")
	}
	// конфиг уже на hy2-out: свитч на hy2 = перепонтирование no-op (n=0)
	d.entryRestartFn = func() error { return fmt.Errorf("restart failed (test)") }
	err := d.fallbackTransportSwitch(h.logs.add, fallbackModeHy2)
	if err == nil {
		t.Fatal("провал рестарта должен быть честно возвращён как ошибка")
	}
	if !h.logs.has("перепонтирование было no-op — откат не требуется") {
		t.Fatal("нет лога no-op-ветки (откат не требуется)")
	}
	if got := countOutboundRefs(t, h.cfgPath, "hy2-out"); got != hy2Refs {
		t.Fatalf("после no-op-ветки конфиг изменён: hy2-out ссылок = %d, было %d (откат переписал бы их на reality-out)", got, hy2Refs)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != 0 {
		t.Fatalf("откат всё же выполнился: %d reality-out ссылок", got)
	}
}

// TestFallback_Switch_RepointRestartFail_RollbackRuns — ветка реального
// изменения: перепонтирование меняло правила (n>0), рестарт упал → откат
// возвращает конфиг на исходный транспорт.
func TestFallback_Switch_RepointRestartFail_RollbackRuns(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	hy2Refs := countOutboundRefs(t, h.cfgPath, "hy2-out")
	d.entryRestartFn = func() error { return fmt.Errorf("restart failed (test)") }
	err := d.fallbackTransportSwitch(h.logs.add, fallbackModeReality)
	if err == nil {
		t.Fatal("провал рестарта должен быть честно возвращён как ошибка")
	}
	if h.logs.has("перепонтирование было no-op") {
		t.Fatal("перепонтирование было реальным — no-op-ветка не должна срабатывать")
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != 0 {
		t.Fatalf("откат не вернул правила с reality-out: %d ссылок", got)
	}
	if got := countOutboundRefs(t, h.cfgPath, "hy2-out"); got != hy2Refs {
		t.Fatalf("после отката правила должны быть на hy2-out в исходном объёме: %d, хочу %d", got, hy2Refs)
	}
}

// TestFallback_Switch_RollbackAlsoFails_LoudLog — двойной отказ (рестарт +
// откат): конфиг остаётся перепонтированным при упавшем движке — громкий
// лог «ОТКАТ перепонтирования не удался» обязан прозвучать (разбор руками).
func TestFallback_Switch_RollbackAlsoFails_LoudLog(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	d.entryRestartFn = func() error {
		// второй отказ смоделирован сносом файла конфига в момент рестарта:
		// откат не сможет его прочитать (repointOutbound вернёт ошибку)
		if err := os.Remove(h.cfgPath); err != nil {
			t.Errorf("снос конфига в тесте: %v", err)
		}
		return fmt.Errorf("restart failed (test)")
	}
	err := d.fallbackTransportSwitch(h.logs.add, fallbackModeReality)
	if err == nil {
		t.Fatal("провал рестарта должен быть честно возвращён как ошибка")
	}
	if !h.logs.has("ОТКАТ перепонтирования не удался") {
		t.Fatal("нет громкого лога неудавшегося отката (двойной отказ)")
	}
	if h.logs.has("перепонтирование было no-op") {
		t.Fatal("перепонтирование было реальным — no-op-ветка не должна срабатывать")
	}
}

// TestFallback_Recovery_RestartFail_StaysReality — рестарт возврата провалился:
// остаёмся на reality, streak сброшен, повтор на следующих зелёных (13/14).
func TestFallback_Recovery_RestartFail_StaysReality(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	restartErr := false
	baseRestart := d.entryRestartFn
	d.entryRestartFn = func() error {
		if restartErr {
			return fmt.Errorf("restart failed (test)")
		}
		return baseRestart()
	}
	scriptFallbackProbe(d, nil, nil)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if countOutboundRefs(t, h.cfgPath, "reality-out") == 0 {
		t.Fatal("precondition: фолбэк не включился")
	}
	scriptFallbackProbe(d, probeOK, nil)
	restartErr = true
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	restartErr = false
	if d.entryFOState().fallbackMode != fallbackModeReality {
		t.Fatalf("mode = %s, хочу reality (рестарт возврата упал)", d.entryFOState().fallbackMode)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got == 0 {
		t.Fatal("правила ушли с reality при провале рестарта возврата")
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestFallbackDetectMode_Table — детект режима по живому конфигу (16).
func TestFallbackDetectMode_Table(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{"rules+final hy2", `{"route":{"final":"hy2-out","rules":[{"outbound":"hy2-out"}]}}`, fallbackModeHy2},
		{"rules reality", `{"route":{"final":"hy2-out","rules":[{"outbound":"reality-out"}]}}`, fallbackModeReality},
		{"final reality", `{"route":{"final":"reality-out","rules":[]}}`, fallbackModeReality},
		{"empty", `{}`, fallbackModeHy2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "config.json")
			if err := os.WriteFile(p, []byte(tc.cfg), 0600); err != nil {
				t.Fatal(err)
			}
			d := &Daemon{cfg: &model.Config{}}
			d.cfg.Daemon.SingBoxConfig = p
			if got := d.fallbackDetectMode(); got != tc.want {
				t.Fatalf("mode = %s, хочу %s", got, tc.want)
			}
		})
	}
}

// TestFallback_RealityDeath_BackToRing — devil's advocate: в reality-режиме
// умер сам reality (3 красных подряд) → возврат на hy2-кольцо, которое
// продолжает пробовать входы (без этого система замирает на мёртвом TCP).
func TestFallback_RealityDeath_BackToRing(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil) // hy2 503, reality жив → фолбэк
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if countOutboundRefs(t, h.cfgPath, "reality-out") == 0 {
		t.Fatal("precondition: фолбэк не включился")
	}
	// reality умер (504), hy2 всё ещё 503: 3 красных reality → возврат на
	// hy2-кольцо → кольцо свитчит вход на 203.0.113.20
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusGatewayTimeout, []byte(`{"message":"Timeout"}`), nil
	})
	h.advance(d, 3*time.Minute)
	returnedToHy2 := false
	for i := 0; i < 12; i++ {
		h.step(d)
		t.Logf("step %d: mode=%s server=%s fails=%d hy2Green=%d", i, d.entryFOState().fallbackMode, entryServer(t, h.cfgPath), d.entryFOState().fails, d.entryFOState().hy2Green)
		if d.entryFOState().fallbackMode == fallbackModeHy2 {
			returnedToHy2 = true
			break
		}
	}
	if !returnedToHy2 {
		t.Fatalf("mode = %s, хочу hy2 (reality умер — кольцо возвращено)", d.entryFOState().fallbackMode)
	}
	// P3-фикс 17.12: транспортный переход штампует lastSwitch — кольцо
	// выдерживает entrySwitchCooldown (защита от пинг-понга), потом свитчит вход
	h.advance(d, entrySwitchCooldown)
	for i := 0; i < 6; i++ {
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got != "203.0.113.20" {
		t.Fatalf("кольцо после возврата не переключило вход: server = %s", got)
	}
}

// TestFallback_Latch404_ReArms — devil's advocate P2 + волн-2 P2: latch 404
// снимается по появлению живого reality-out БЕЗ рестарта демона (локальный
// счётчик latchDead: окно re-probe = каждые 3 мёртвые пробы hy2).
func TestFallback_Latch404_ReArms(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	realityCalls := 0
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		realityCalls++
		if realityCalls <= 3 { // первые 2 окна re-probe: reality ещё не армирован
			return http.StatusNotFound, []byte(`{"message":"Resource not found"}`), nil
		}
		return http.StatusOK, []byte(`{"delay":77}`), nil // оператор армировал
	})
	for i := 0; i < 6; i++ {
		h.step(d) // 3 мёртвых hy2-пробы → latch armed (404), latchDead=0
	}
	if d.entryFOState().fallbackUsable {
		t.Fatal("precondition: latch не сработал")
	}
	for i := 0; i < 16; i++ { // 2 окна (3 мёртвых + re-probe 404) + окно с Alive → un-latch
		h.step(d)
	}
	if !d.entryFOState().fallbackUsable {
		t.Fatal("latch не снялся после армирования reality-out")
	}
	if !h.logs.has("fallback-слой перевооружён") {
		t.Fatal("нет громкого лога перевооружения")
	}
}

// TestFallback_OffDesync_RepointsToRing — P2 ревью 17.12 (QA+Quality):
// правила перепонтированы на reality-out, но outbound исчез (десинхрон:
// subscribe update заменил конфиг, упали рестарт+откат). Раньше — молча
// обнулялись счётчики (мёртвое зависание); теперь громкий WARN + репойнт
// на hy2-кольцо. Репойнт стоит за cooldown-гейтом (защита от пинг-понга).
func TestFallback_OffDesync_RepointsToRing(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil) // hy2 503, reality жив → фолбэк
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if d.entryFOState().fallbackMode != fallbackModeReality {
		t.Fatal("precondition: фолбэк не включился")
	}
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return http.StatusNotFound, []byte(`{"message":"Object Not Found"}`), nil
	})
	h.advance(d, entrySwitchCooldown) // репойнт десинхрона стоит за cooldown-гейтом
	for i := 0; i < 6; i++ {
		h.step(d)
	}
	if d.entryFOState().fallbackMode != fallbackModeHy2 {
		t.Fatalf("mode = %s, хочу hy2 (десинхрон устранён репойнтом)", d.entryFOState().fallbackMode)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got != 0 {
		t.Fatalf("правила всё ещё ссылаются на reality-out: %d", got)
	}
	if !h.logs.has("десинхрон") {
		t.Fatal("нет громкого WARN о десинхроне")
	}
}

// TestFallback_InfraFreezesRealityRed — P2 ревью 17.12 (Design+Quality):
// отказ канала наблюдения (инфра) НЕ тикает в порог смерти reality —
// счётчик заморожен (та же доктрина, что entryProbeInfra на hy2-стороне).
func TestFallback_InfraFreezesRealityRed(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, nil)
	for i := 0; i < 4; i++ {
		h.step(d)
	}
	if d.entryFOState().fallbackMode != fallbackModeReality {
		t.Fatal("precondition: фолбэк не включился")
	}
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return 0, nil, fmt.Errorf("dial clash: connection refused")
	})
	h.advance(d, entrySwitchCooldown)
	for i := 0; i < 8; i++ { // 8 тиков ≈ 2 порога смерти reality — если бы инфра тикала
		h.step(d)
	}
	if d.entryFOState().fallbackMode != fallbackModeReality {
		t.Fatalf("mode = %s, хочу reality (инфра-пробы не считаются в смерть)", d.entryFOState().fallbackMode)
	}
	if got := d.entryFOState().realityRed; got != 0 {
		t.Fatalf("realityRed = %d, хочу 0 (прямой ассерт заморозки, P3 quality-ревью 17.12)", got)
	}
	if got := countOutboundRefs(t, h.cfgPath, "reality-out"); got == 0 {
		t.Fatal("правила ушли с reality на инфра-пробах — заморозка не работает")
	}
	if !h.logs.has("заморожен") {
		t.Fatal("нет WARN о заморозке счётчика")
	}
}

// TestFallback_PrimaryInfra_HoldsRing — P3 ревью 17.12 (QA): инфра-проба
// reality при деградировавшем hy2 НЕ расходует кольцевой свитч (перепроба
// на следующем тике; интерливинг канала наблюдения не сжигает вход).
func TestFallback_PrimaryInfra_HoldsRing(t *testing.T) {
	d, h := fallbackDriver(t, "198.51.100.10", "198.51.100.10", "203.0.113.20")
	scriptFallbackProbe(d, nil, func() (int, []byte, error) {
		return 0, nil, fmt.Errorf("dial clash: connection refused")
	})
	for i := 0; i < 5; i++ { // hy2 деградирует до порога при инфра-пробах reality
		h.step(d)
	}
	if got := entryServer(t, h.cfgPath); got != "198.51.100.10" {
		t.Fatalf("кольцевой свитч израсходован на инфра-пробах: server = %s", got)
	}
	if !h.logs.has("свитч отложен") {
		t.Fatal("нет WARN об отложенном свитче")
	}
}
