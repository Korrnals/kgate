package daemon

// Тесты entry-failover (поле 15.12/16.12): probe-клиент clash API (httptest),
// количественный порог, круговое переключение, cooldown, stick-to-working,
// точечная правка конфига, гейты (движок/intent/деплой), пин-покрытие и
// non-interference (пустой список = ноль активности).

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// entryFOHarness — доступ к spy-сеамам драйвера.
type entryFOHarness struct {
	logs     *logcap
	restarts *int
	probeN   *int
	clock    time.Time
	cfgPath  string
}

// step — один «пробный» шаг: entryFailoverTick вызывается дважды (тик-счётчик:
// проба на каждом 2-м тике — тот же ритм, что в проде).
func (h *entryFOHarness) step(d *Daemon) {
	d.entryFailoverTick(h.logs.add)
	d.entryFailoverTick(h.logs.add)
}

// advance — сдвинуть часы демона (cooldown-гейт живёт на них).
func (h *entryFOHarness) advance(d *Daemon, dt time.Duration) {
	h.clock = h.clock.Add(dt)
	d.entryNowFn = func() time.Time { return h.clock }
}

// entryFODriver — Daemon с полным набором фейловер-сеамов: temp-конфиг
// sing-box с hy2-out outbound (server = liveServer, он же первый в entries —
// иначе фича честно инертна «текущий вход вне списка»), spy-рестарт,
// управляемая проба, фиксированные часы, живой движок, intent-файл в temp.
func entryFODriver(t *testing.T, liveServer string, entries ...string) (*Daemon, *entryFOHarness) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	skel := fmt.Sprintf(`{
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": %q, "server_port": 443},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {"final": "hy2-out", "rules": []},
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
		clock:    time.Unix(1_800_000_000, 0),
		cfgPath:  cfgPath,
	}
	d.entryNowFn = func() time.Time { return h.clock }
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		return 0, nil, fmt.Errorf("probe not scripted")
	}
	return d, h
}

// scriptProbe — задать исход пробы (детерминированная state machine без HTTP):
// сеам возвращает HTTP-status + тело (prod-клиент отдаёт resp.StatusCode).
func scriptProbe(d *Daemon, fn func() (int, []byte, error)) {
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) { return fn() }
}

func probeFail(msg string) (int, []byte, error) {
	return http.StatusOK, []byte(`{"message":"` + msg + `"}`), nil
}

func probeOK() (int, []byte, error) { return http.StatusOK, []byte(`{"delay":123}`), nil }

// entryServer — текущий server hy2-out из живого конфига (тот же JSON-взгляд,
// что у демона в entryCurrentServer).
func entryServer(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var sb struct {
		Outbounds []struct {
			Tag    string `json:"tag"`
			Server string `json:"server"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(b, &sb) != nil {
		t.Fatalf("конфиг сломан после свитча: %s", b)
	}
	for _, ob := range sb.Outbounds {
		if ob.Tag == entryProbeOutbound {
			return ob.Server
		}
	}
	return ""
}

// ---- probe-клиент: живой ответ, error-message, таймаут, мусор, refused ----

func TestEntryProbeClient_HTTPShapes(t *testing.T) {
	d := &Daemon{}
	cases := []struct {
		name    string
		status  int
		body    string
		delay   time.Duration
		wantV   entryProbeVerdict
		wantWhy string
	}{
		{"alive", 200, `{"delay":123}`, 0, entryProbeAlive, "delay=123ms"},
		{"non-200 infra", 502, `{"message":"An error occurred in the delay test"}`, 0, entryProbeInfra, "HTTP 502"},
		// клиент-таймаут = clash API сам не ответил за 6s (отказ пробы движка
		// {"message":"timeout"} успевает приехать за 5s query и считается по
		// ДАННЫМ, скриптовые тесты ниже) — инфра, не смерть входа (P2)
		{"client timeout infra", 200, `{"delay":123}`, 300 * time.Millisecond, entryProbeInfra, "probe:"},
		{"bad json dead", 200, `hello`, 0, entryProbeDead, "не-JSON"},
		{"empty dead", 200, `{}`, 0, entryProbeDead, "пустой ответ без delay"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "/proxies/"+entryProbeOutbound+"/delay") {
					t.Errorf("путь пробы неожиданный: %s", r.URL.Path)
				}
				if r.URL.Query().Get("timeout") != "5000" {
					t.Errorf("query timeout = %q, хочу 5000", r.URL.Query().Get("timeout"))
				}
				if got := r.URL.Query().Get("url"); got != "http://www.gstatic.com/generate_204" {
					t.Errorf("query url = %q", got)
				}
				if tc.delay > 0 {
					time.Sleep(tc.delay)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			d.entryProbeBases = []string{srv.URL}
			d.entryProbeTimeout = 50 * time.Millisecond // короче sleep'а timeout-кейса
			v, why := d.entryProbe()
			if v != tc.wantV {
				t.Fatalf("verdict = %v, хочу %v (why %q)", v, tc.wantV, why)
			}
			if !strings.Contains(why, tc.wantWhy) {
				t.Fatalf("why = %q, хочу подстроку %q", why, tc.wantWhy)
			}
		})
	}
}

func TestEntryProbeClient_ConnRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // порт освобождён — соединение отклоняется
	d := &Daemon{entryProbeBases: []string{url}}
	v, why := d.entryProbe()
	if v != entryProbeInfra {
		t.Fatalf("verdict = %v, хочу инфра-аномалию (refused — отказ канала, не смерть входа)", v)
	}
	if !strings.Contains(why, "probe:") {
		t.Fatalf("why = %q, хочу транспортную ошибку с префиксом probe:", why)
	}
}

// ---- P1: перебор bind'ов clashEndpoints() — кеш рабочего, re-fallback ----

// Первый bind мёртв, второй жив: проба проходит через второй endpoint —
// хардкод одного bind'а на LAN-конфиге давал бы вечный «свитч+рестарт» на
// ЗДОРОВОМ входе (review P1).
func TestEntryProbeEndpoints_FailoverToSecondBind(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close() // первый bind: соединение отклоняется
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"delay":7}`)
	}))
	defer live.Close()
	d := &Daemon{entryProbeBases: []string{deadURL, live.URL}, entryProbeTimeout: 2 * time.Second}
	v, why := d.entryProbe()
	if v != entryProbeAlive {
		t.Fatalf("verdict = %v, хочу alive через второй bind (why %q)", v, why)
	}
	if !strings.Contains(why, "delay=7ms") {
		t.Fatalf("why = %q, хочу delay второго bind'а", why)
	}
}

// Тик-уровень: LAN-bind жив, локальный мёртв — ни одной ложной деградации
// за 5 пробных шагов, свитчей нет (инфра-классификация P2 + перебор P1).
func TestEntryFailover_SecondBindAlive_NoFalseDegradation(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	hits := 0
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/proxies/"+entryProbeOutbound+"/delay") {
			t.Errorf("путь пробы неожиданный: %s", r.URL.Path)
		}
		hits++
		fmt.Fprint(w, `{"delay":42}`)
	}))
	defer live.Close()
	d.entryProbeGet = nil // реальный HTTP через prod-клиент (сеам спай выключен)
	d.entryProbeBases = []string{deadURL, live.URL}
	d.entryProbeTimeout = 2 * time.Second
	for i := 0; i < 5; i++ {
		h.step(d)
	}
	if *h.restarts != 0 {
		t.Fatalf("второй bind жив — свитчей быть не должно (рестартов %d)", *h.restarts)
	}
	if h.logs.has("деградировал") {
		t.Fatalf("транспортный отказ первого bind'а попал в порог деградации: %v", h.logs.lines)
	}
	if hits != 5 {
		t.Fatalf("проб через живой bind = %d, хочу 5", hits)
	}
}

// Кеш рабочего bind'а: повторная проба идёт в закешированный ПЕРВЫМ, и его
// данные авторитетны — probe-protocol отказ кешированного bind'а не
// проваливается в другой живой bind (канал-то жив, вердикт — по данным).
func TestEntryProbeEndpoints_CachedBindTriedFirst(t *testing.T) {
	hits1, hits2 := 0, 0
	dead1 := false
	ep1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits1++
		if dead1 {
			fmt.Fprint(w, `{"message":"timeout"}`)
			return
		}
		fmt.Fprint(w, `{"delay":1}`)
	}))
	defer ep1.Close()
	ep2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2++
		fmt.Fprint(w, `{"delay":2}`)
	}))
	defer ep2.Close()
	d := &Daemon{entryProbeBases: []string{ep1.URL, ep2.URL}, entryProbeTimeout: 2 * time.Second}
	v, why := d.entryProbe()
	if v != entryProbeAlive || d.entryFOState().probeEP != ep1.URL {
		t.Fatalf("первая проба: verdict=%v probeEP=%q, хочу alive+кеш ep1 (why %q)", v, d.entryFOState().probeEP, why)
	}
	dead1 = true
	v, why = d.entryProbe()
	if v != entryProbeDead || !strings.Contains(why, "timeout") {
		t.Fatalf("кеш должен пробоваться первым и его данные авторитетны: verdict=%v why=%q", v, why)
	}
	if hits1 != 2 || hits2 != 0 {
		t.Fatalf("hits ep1=%d ep2=%d — хочу 2/0 (ep2 не дёргается при живом кеше)", hits1, hits2)
	}
}

// Re-fallback: кешированный bind умер — перебор доходит до живого, кеш
// переезжает; когда мёртвы оба — инфра-аномалия и кеш сброшен.
func TestEntryProbeEndpoints_ReFallbackWhenCachedDies(t *testing.T) {
	hits2 := 0
	ep1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"delay":1}`)
	}))
	ep2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2++
		fmt.Fprint(w, `{"delay":2}`)
	}))
	defer ep2.Close()
	d := &Daemon{entryProbeBases: []string{ep1.URL, ep2.URL}, entryProbeTimeout: 2 * time.Second}
	if v, _ := d.entryProbe(); v != entryProbeAlive || d.entryFOState().probeEP != ep1.URL {
		t.Fatalf("старт: хочу alive с кешем ep1, есть verdict=%v probeEP=%q", v, d.entryFOState().probeEP)
	}
	ep1.Close() // кешированный bind умер
	v, why := d.entryProbe()
	if v != entryProbeAlive || d.entryFOState().probeEP != ep2.URL {
		t.Fatalf("re-fallback: хочу alive с кешем ep2, есть verdict=%v probeEP=%q (why %q)", v, d.entryFOState().probeEP, why)
	}
	if hits2 != 1 {
		t.Fatalf("hits ep2 = %d, хочу 1", hits2)
	}
	if v, _ := d.entryProbe(); v != entryProbeAlive || hits2 != 2 {
		t.Fatalf("повтор должен идти в новый кеш ep2: verdict=%v hits2=%d", v, hits2)
	}
	ep2.Close() // мёртвы оба: инфра, кеш сброшен
	v, why = d.entryProbe()
	if v != entryProbeInfra || !strings.HasPrefix(why, "probe:") {
		t.Fatalf("оба bind'а мертвы: хочу инфра-аномалию, есть verdict=%v why=%q", v, why)
	}
	if d.entryFOState().probeEP != "" {
		t.Fatalf("при смерти всех bind'ов кеш должен сбрасываться, остался %q", d.entryFOState().probeEP)
	}
}

// ---- state machine: порог, круг, cooldown, stick-to-working ----

func TestEntryFailover_ThresholdSwitchesAndLogs(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	d.pins = map[string]string{} // сверка пинов уже шла (syncServerPin), пина нет
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	for i := 0; i < 2; i++ { // две неудачи — порога нет
		h.step(d)
	}
	if *h.restarts != 0 {
		t.Fatalf("2 неудачи не могут давать свитч (рестартов %d)", *h.restarts)
	}
	h.step(d) // третья подряд → порог → свитч
	if *h.restarts != 1 {
		t.Fatalf("после 3 неудач хочу 1 рестарт, есть %d", *h.restarts)
	}
	if got := entryServer(t, h.cfgPath); got != "198.51.100.10" {
		t.Fatalf("server после свитча = %q, хочу 198.51.100.10", got)
	}
	if !h.logs.has("деградировал (3 таймаутов)") || !h.logs.has("переключаю на 198.51.100.10") {
		t.Fatalf("нет громкого лога деградации/свитча: %v", h.logs.lines)
	}
	if !h.logs.has("нет route-pin") {
		t.Fatalf("нет WARN про пин нового входа (динамическая сверка ставит его на ближайшем тике): %v", h.logs.lines)
	}
	// wave-4 п.8: pin adoption-grace — успешный свитч ставит lastSelfToggle
	if d.lastSelfToggle.IsZero() {
		t.Fatal("успешный свитч не поставил markSelfToggle — окно adoption-grace (30s) не вооружено")
	}
}

func TestEntryFailover_GreenResetsCounter_AwaitGreenLog(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	fail := true
	scriptProbe(d, func() (int, []byte, error) {
		if fail {
			return probeFail("timeout")
		}
		return probeOK()
	})
	h.step(d) // fails=1
	h.step(d) // fails=2
	fail = false
	h.step(d) // зелёная проба — счётчик в ноль, свитча нет
	if *h.restarts != 0 {
		t.Fatal("зелёная проба не должна свитчить")
	}
	if h.logs.has("поднялся, hy2 OK") {
		t.Fatal("«поднялся» без свитча быть не должно (awaitGreen)")
	}
	// свитч был → awaitGreen: первая зелёная проба логирует поднятие ровно раз
	fo := d.entryFOState()
	fo.awaitGreen = true
	h.step(d)
	if !h.logs.has("поднялся, hy2 OK (delay=123ms)") {
		t.Fatalf("нет лога поднятия после свитча: %v", h.logs.lines)
	}
	if h.logs.count("поднялся, hy2 OK") != 1 {
		t.Fatalf("лог поднятия дублируется: %d", h.logs.count("поднялся, hy2 OK"))
	}
}

func TestEntryFailover_CooldownGate(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10", "203.0.113.10")
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	h.step(d) // fails=1
	h.step(d) // fails=2
	h.step(d) // fails=3 → свитч на 198.51.100.10
	if *h.restarts != 1 {
		t.Fatalf("хочу 1 рестарт, есть %d", *h.restarts)
	}
	h.step(d) // 45-й тоже мёртв: fails=1
	h.step(d) // fails=2
	h.step(d) // fails=3, но cooldown 60s не истёк → свитча нет
	if *h.restarts != 1 {
		t.Fatalf("cooldown должен удержать свитч (рестартов %d)", *h.restarts)
	}
	if !h.logs.has("cooldown 1m0s не истёк") {
		t.Fatalf("нет лога cooldown: %v", h.logs.lines)
	}
	h.advance(d, entrySwitchCooldown+time.Second)
	h.step(d) // порог держится, cooldown истёк → свитч на 203.0.113.10
	if *h.restarts != 2 {
		t.Fatalf("после cooldown хочу свитч (рестартов %d)", *h.restarts)
	}
	if got := entryServer(t, h.cfgPath); got != "203.0.113.10" {
		t.Fatalf("server = %q, хочу 203.0.113.10 (круг по списку)", got)
	}
}

func TestEntryFailover_CircularRotation_Wraps(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.10", "203.0.113.20", "198.51.100.10", "203.0.113.10")
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	h.step(d)
	h.step(d)
	h.step(d) // 203.0.113.10 (позиция 2) → next = (2+1)%3 = 0 — обертка круга
	if got := entryServer(t, h.cfgPath); got != "203.0.113.20" {
		t.Fatalf("server = %q, хочу 203.0.113.20 (обертка круга)", got)
	}
}

func TestEntryFailover_StickToWorking_NoAutoReturn(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	h.step(d)
	h.step(d)
	h.step(d) // свитч на 198.51.100.10
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	for i := 0; i < 20; i++ { // новый вход живёт — сколько угодно тиков
		h.step(d)
	}
	if *h.restarts != 1 {
		t.Fatalf("stick-to-working нарушен: рестартов %d (авто-возврата на первый нет)", *h.restarts)
	}
	if got := entryServer(t, h.cfgPath); got != "198.51.100.10" {
		t.Fatalf("server откатился на %q — авто-возврат запрещён осознанно", got)
	}
}

// ---- P2: инфра-аномалия канала наблюдения ≠ смерть входа ----

// Транспортный отказ clash API и не-200 (401 — secret на clash_api, 404 —
// выключена) НЕ считаются в порог деградации: счётчик заморожен, WARN-once,
// свитча нет (review P2: отказ канала наблюдения не должен свитчить здоровый
// вход).
func TestEntryFailover_InfraFailures_FreezeCounter_WarnOnce(t *testing.T) {
	infraCases := []struct {
		name string
		out  func() (int, []byte, error)
	}{
		{"refused", func() (int, []byte, error) {
			return 0, nil, fmt.Errorf("dial tcp 127.0.0.1:9090: connect: connection refused")
		}},
		{"401", func() (int, []byte, error) {
			return http.StatusUnauthorized, []byte(`{"message":"Unauthorized"}`), nil
		}},
		{"404", func() (int, []byte, error) {
			return http.StatusNotFound, []byte(`404 page not found`), nil
		}},
	}
	for _, tc := range infraCases {
		t.Run(tc.name, func(t *testing.T) {
			d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
			scriptProbe(d, tc.out)
			for i := 0; i < 4; i++ {
				h.step(d)
			}
			if *h.restarts != 0 {
				t.Fatalf("инфра-отказ %s дал свитч (рестартов %d) — канал наблюдения не свидетель о входе", tc.name, *h.restarts)
			}
			if h.logs.has("деградировал") {
				t.Fatalf("инфра-отказ %s попал в порог деградации: %v", tc.name, h.logs.lines)
			}
			if h.logs.count("заморожен") != 1 {
				t.Fatalf("инфра-WARN %s не log-once (%d вхождений за 4 шага)", tc.name, h.logs.count("заморожен"))
			}
		})
	}
}

// Заморозка ≠ сброс и ≠ инкремент: fail,fail,infra,fail — свитч ровно на
// четвёртом шаге (reset сделал бы его 5-м несостоявшимся, ++ — на инфра-шаге).
func TestEntryFailover_InfraFreeze_NotResetNotIncrement(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	infra := false
	scriptProbe(d, func() (int, []byte, error) {
		if infra {
			return 0, nil, fmt.Errorf("connection refused")
		}
		return probeFail("timeout")
	})
	h.step(d) // fails=1
	h.step(d) // fails=2
	infra = true
	h.step(d) // инфра: счётчик заморожен — не 0 и не 3
	if *h.restarts != 0 || h.logs.has("деградировал") {
		t.Fatalf("инфра-проба не должна ни сбрасывать, ни инкрементировать счётчик (рестартов %d): %v", *h.restarts, h.logs.lines)
	}
	infra = false
	h.step(d) // fails=3 → порог → свитч
	if *h.restarts != 1 {
		t.Fatalf("после инфры счётчик должен остаться 2 (свитч на 3-м считаемом отказе), рестартов %d", *h.restarts)
	}
	if !h.logs.has("деградировал (3 таймаутов)") {
		t.Fatalf("нет громкого лога деградации на 3-м считаемом отказе: %v", h.logs.lines)
	}
}

// Зелёная проба пере-вооружает инфра-WARN: следующий инфра-эпизод WARN-ит
// заново (log-once — per эпизод, не per жизнь процесса).
func TestEntryFailover_InfraWarn_ReArmsAfterGreen(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	infra := false
	scriptProbe(d, func() (int, []byte, error) {
		if infra {
			return 0, nil, fmt.Errorf("connection refused")
		}
		return probeOK()
	})
	h.step(d) // зелёная: WARN'ов нет
	infra = true
	h.step(d) // инфра-эпизод 1: WARN
	h.step(d) // всё ещё инфра: WARN не дублируется
	if got := h.logs.count("заморожен"); got != 1 {
		t.Fatalf("WARN внутри эпизода дублируется (%d)", got)
	}
	infra = false
	h.step(d) // зелёная: канал восстановился — WARN пере-вооружается
	infra = true
	h.step(d) // инфра-эпизод 2: WARN заново
	if got := h.logs.count("заморожен"); got != 2 {
		t.Fatalf("после зелёной пробы WARN должен пере-вооружиться: %d вхождений, хочу 2", got)
	}
}

// ---- гейты: выключенная фича, движок, intent, деплой, неопознанный вход ----

func TestEntryFailover_EmptyList_ZeroActivity(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20") // список пуст — фича выключена
	before, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		d.entryFailoverTick(h.logs.add)
	}
	if *h.probeN != 0 || *h.restarts != 0 || len(h.logs.lines) != 0 {
		t.Fatalf("пустой список дал активность: probe=%d restarts=%d logs=%v", *h.probeN, *h.restarts, h.logs.lines)
	}
	after, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("пустой список тронул живой конфиг — байт-в-байт совместимость нарушена")
	}
}

func TestEntryFailover_SingleEntry_InertWarn(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "cdn.srwx.app")
	h.step(d)
	if *h.probeN != 0 || *h.restarts != 0 {
		t.Fatal("один вход = фича инертна")
	}
	if !h.logs.has("переключаться некуда") {
		t.Fatalf("нет WARN про вырожденный список: %v", h.logs.lines)
	}
	n := h.logs.count("переключаться некуда")
	h.step(d)
	if h.logs.count("переключаться некуда") != n {
		t.Fatal("WARN не log-once")
	}
	// статус честен: инертная фича не отчитывается каноном «hy2-out»
	// (читался бы как «здоров») — off-класс «off: single» (каскад
	// DevWave-20.12, п.7)
	if st := d.failoverStatusField(); st != "off: single" {
		t.Fatalf("failover status = %q, хочу \"off: single\" (инертная фича не должна выглядеть здоровым каноном)", st)
	}
}

func TestEntryFailover_EngineDead_NoProbe(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	d.entryAliveFn = func() bool { return false } // движок мёртв целиком — зона супервизора
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	for i := 0; i < 10; i++ {
		h.step(d)
	}
	if *h.probeN != 0 || *h.restarts != 0 {
		t.Fatalf("мёртвый движок: проб/рестартов быть не должно (probe=%d restarts=%d)", *h.probeN, *h.restarts)
	}
}

func TestEntryFailover_IntentDown_ResetsCounter(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	h.step(d) // fails=1
	h.step(d) // fails=2
	if err := os.WriteFile(d.intentFile(), []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h.step(d) // intent=down: мониторинг спит, счётчик в ноль
	if err := os.WriteFile(d.intentFile(), []byte("up\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h.step(d) // fails=1 заново — до порога далеко
	if *h.restarts != 0 {
		t.Fatalf("intent-гейт не обнулил счётчик: рестартов %d после 1 неудачи", *h.restarts)
	}
	if h.logs.has("деградировал (3 таймаутов)") {
		t.Fatalf("счётчик не сброшен intent-гейтом (деградация «наступила» с хвостом): %v", h.logs.lines)
	}
}

func TestEntryFailover_CurrentNotInList_InertWarn(t *testing.T) {
	d, h := entryFODriver(t, "198.51.100.7", "cdn.srwx.app", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if *h.probeN != 0 {
		t.Fatal("неопознанный текущий вход не должен пробоваться")
	}
	if !h.logs.has("вне tun.entry_failover") {
		t.Fatalf("нет WARN: %v", h.logs.lines)
	}
}

// ---- ремап тега туннельного outbound (ночной инцидент 20.12, тикет
// 4697e8f6): подписочный merge переименовал hy2-out — прежний фейловер
// молчал вечно. Матрица: канон на месте / переименован+однозначный кандидат
// (ремап) / ноль кандидатов (blocked) / несколько (blocked со списком). ----

// entryFODriverConfig — драйвер с ЗАДАННЫМ живым конфигом (матрица ремапа).
func entryFODriverConfig(t *testing.T, liveConfig string, entries ...string) (*Daemon, *entryFOHarness) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(liveConfig), 0600); err != nil {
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
		clock:    time.Unix(1_800_000_000, 0),
		cfgPath:  cfgPath,
	}
	d.entryNowFn = func() time.Time { return h.clock }
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		return 0, nil, fmt.Errorf("probe not scripted")
	}
	return d, h
}

func TestEntryFailover_TagExists_NoRemap(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		return probeOK()
	}
	h.step(d)
	if *h.probeN == 0 {
		t.Fatal("канонический тег на месте — проба обязана идти")
	}
	if h.logs.has("РЕМАП") || h.logs.has("ЗАБЛОКИРОВАН") {
		t.Fatalf("ремап/блокировка на валидном конфиге не допустимы: %v", h.logs.lines)
	}
	// проба бьёт по каноническому тегу
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("failover status = %q, хочу канон %q", st, entryProbeOutbound)
	}
}

func TestEntryFailover_TagRenamed_UniqueCandidate_Remap(t *testing.T) {
	// подписочный merge: hy2-out переименован в sub-proxy, кандидат один
	skel := `{"outbounds":[{"type":"hysteria2","tag":"sub-proxy","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	var probedURL string
	scriptProbe(d, func() (int, []byte, error) {
		return probeOK()
	})
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		probedURL = u
		return probeOK()
	}
	h.step(d)
	if *h.probeN == 0 {
		t.Fatal("однозначный кандидат — проба обязана идти по ремапнутому тегу")
	}
	if !strings.Contains(probedURL, "/proxies/sub-proxy/delay") {
		t.Fatalf("проба бьёт не по ремапнутому тегу: %s", probedURL)
	}
	if !h.logs.has("РЕМАП") || !h.logs.has("sub-proxy") {
		t.Fatalf("нет громкого лога ремапа с тегом: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "remap: sub-proxy") {
		t.Fatalf("failover status = %q, хочу remap: sub-proxy …", st)
	}
	// деградация ремапнутого входа доходит до свитча server (токен server
	// не зависит от тега) — фейловер действительно работает
	for i := 0; i < 8 && !h.logs.has("переключено на 198.51.100.10"); i++ {
		scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
		h.advance(d, 2*time.Minute) // cooldown 60s чистый между шагами
		h.step(d)
	}
	if !h.logs.has("переключено на 198.51.100.10") {
		t.Fatalf("кольцо не сработало на ремапнутом outbound: %v", h.logs.lines)
	}
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"server": "198.51.100.10"`) {
		t.Fatalf("server в живом конфиге не переключён: %s", b)
	}
}

func TestEntryFailover_TagRenamed_ZeroCandidates_Blocked(t *testing.T) {
	// туннельного outbound нет вовсе: только direct (server пуст)
	skel := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if *h.probeN != 0 {
		t.Fatal("ноль кандидатов — пробовать нечего")
	}
	if !h.logs.has("ЗАБЛОКИРОВАН") {
		t.Fatalf("нет громкой блокировки: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("failover status = %q, хочу blocked: …", st)
	}
}

// Волна-Е E5: пул «несколько кандидатов с server» больше НЕ является
// автоматическим blocked — если путь туннеля (route.final/селектор) или тип
// входа различает кандидатов, ремап детеминированный (см.
// entry_failover_v1196_test). Blocked со списком остаётся за ИСТИННО
// неоднозначным ландшафтом: два hy2-участника селектора — их не различает
// ни структура, ни тип.
func TestEntryFailover_TagRenamed_MultipleCandidates_BlockedWithList(t *testing.T) {
	skel := `{"outbounds":[
		{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443},
		{"type":"hysteria2","tag":"sub-c","server":"198.51.100.10","server_port":443},
		{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","sub-c"]}
	],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if *h.probeN != 0 {
		t.Fatal("несколько кандидатов — однозначного ремапа нет, пробовать нечего")
	}
	if !h.logs.has("ЗАБЛОКИРОВАН") || !h.logs.has("sub-a") || !h.logs.has("sub-c") {
		t.Fatalf("блокировка обязана называть ВСЕХ кандидатов списком: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("failover status = %q, хочу blocked: …", st)
	}
}

func TestEntryFailover_UnreadableConfig_Blocked(t *testing.T) {
	d, h := entryFODriverConfig(t, "не-json", "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if *h.probeN != 0 {
		t.Fatal("нечитаемый конфиг — пробовать нечего")
	}
	if !h.logs.has("нечитаем") {
		t.Fatalf("нет громкого WARN о нечитаемом конфиге: %v", h.logs.lines)
	}
}

func TestEntryFailover_RemapClears_WhenCanonicalReturns(t *testing.T) {
	skel := `{"outbounds":[{"type":"hysteria2","tag":"sub-proxy","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if !h.logs.has("РЕМАП") {
		t.Fatalf("ремап не случился: %v", h.logs.lines)
	}
	// деплой/refresh вернул канонический тег — ремап снимается громко
	canonical := fmt.Sprintf(`{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`)
	if err := os.WriteFile(h.cfgPath, []byte(canonical), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if !h.logs.has("ремап на sub-proxy снят") {
		t.Fatalf("нет лога снятия ремапа: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("failover status = %q, хочу канон после возврата тега", st)
	}
}

// TestEntryProbe_TagPathEscaped — тег из живого конфига (при ремапе —
// произвольный тег подписки) с пробелами обязан экранироваться в URL-пути
// пробы (каскад DevWave-20.12, п.6 P2 security). Волна-4: слэш-форма того же
// семейства — за traversal-барьером билдера (%-декодирующий посредник
// расщепляет сегмент, «..%2Fx» → «../x»): такая проба НЕ отправляется —
// локальный infra-отказ без HTTP.
func TestEntryProbe_TagPathEscaped(t *testing.T) {
	skel := `{"outbounds":[{"type":"hysteria2","tag":"sub proxy","server":"203.0.113.20","server_port":443}],"route":{"final":"sub proxy"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	var got string
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		got = u
		return probeOK()
	}
	h.step(d)
	if *h.probeN == 0 {
		t.Fatal("однозначный кандидат — проба обязана идти")
	}
	want := "/proxies/" + url.PathEscape("sub proxy") + "/delay"
	if !strings.Contains(got, want) {
		t.Fatalf("в URL пробы нет экранированного тега %q: %s", want, got)
	}
	if strings.Contains(got, "/proxies/sub proxy/") {
		t.Fatalf("сырой тег попал в URL-путь: %s", got)
	}

	// слэш-тег «sub proxy/1»: резолв (ремап) состоялся, но проба за
	// traversal-барьером — HTTP-вызова нет, infra-WARN называет барьер
	if err := os.WriteFile(h.cfgPath, []byte(strings.Replace(skel, `"sub proxy"`, `"sub proxy/1"`, 2)), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if *h.probeN != 1 {
		t.Fatalf("слэш-тег ушёл в HTTP (%d вызовов), хочу по-прежнему 1 — traversal-барьер обязан сработать локально", *h.probeN)
	}
	if !h.logs.has("декодируется со слэшем") {
		t.Fatalf("нет traversal-WARN на слэш-теге: %v", h.logs.lines)
	}
}

// TestEntryFailover_Reremap_NewUniqueCandidate — перенесён в
// micro_w2_fix_test.go (микро-волна-2 п.6: семантика ring-warn переопределена
// — log-once per ремап-эпизод с re-arm от возврата канона).

// TestEntryFailover_BlockedClears_WhenCanonicalReturns — blocked (несколько
// кандидатов) → конфиг починили к канону → статус вернулся в hy2-out,
// blocked снят и ПЕРЕ-ВООРУЖЁН: повторная поломка логируется заново
// (каскад DevWave-20.12, QA-дыра 9b — RemapClears покрывал только
// remap→canonical).
func TestEntryFailover_BlockedClears_WhenCanonicalReturns(t *testing.T) {
	// E5: неоднозначный пул = два hy2-участника селектора (ни путь, ни тип не
	// различают) — семантика blocked-эпизода прежняя, фикстура адаптирована.
	multi := `{"outbounds":[
		{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443},
		{"type":"hysteria2","tag":"sub-c","server":"198.51.100.10","server_port":443},
		{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","sub-c"]}
	],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, multi, "203.0.113.20", "198.51.100.10")
	probes := 0
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		probes++
		return probeOK()
	}
	h.step(d)
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("failover status = %q, хочу blocked: …", st)
	}
	if probes != 0 {
		t.Fatal("blocked — пробовать нечего")
	}
	// конфиг починили к канону: blocked снят, статус снова канон, проба идёт
	canonical := `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	if err := os.WriteFile(h.cfgPath, []byte(canonical), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("failover status = %q, хочу канон %q после починки конфига", st, entryProbeOutbound)
	}
	if probes == 0 {
		t.Fatal("после возврата канона проба обязана идти")
	}
	// конфиг снова сломался — blocked пере-вооружён и логируется заново
	if err := os.WriteFile(h.cfgPath, []byte(multi), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("failover status = %q, хочу снова blocked: … при повторной поломке", st)
	}
	if c := h.logs.count("ЗАБЛОКИРОВАН"); c != 2 {
		t.Fatalf("blocked-WARN %d, хочу 2 (пере-вооружение после починки): %v", c, h.logs.lines)
	}
}

// ---- точечная правка конфига ----

func TestEntryRewrite_TokenLevelAndBytePreserving(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	orig := "{\n  \"outbounds\": [\n    {\"type\": \"hysteria2\", \"tag\": \"hy2-out\", \"server\": \"203.0.113.20\", \"server_port\": 443, \"password\": \"field-password\"},\n    {\"type\": \"direct\", \"tag\": \"direct\"}\n  ]\n}\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = path
	d := &Daemon{cfg: cfg}
	n, err := d.entryRewriteServer("203.0.113.20", "198.51.100.10")
	if err != nil {
		t.Fatalf("правка не удалась: %v", err)
	}
	if n != 1 {
		t.Fatalf("замен %d, хочу 1", n)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(orig, `"server": "203.0.113.20"`, `"server": "198.51.100.10"`, 1)
	if string(b) != want {
		t.Fatalf("правка не точечная:\n got: %s\nwant: %s", b, want)
	}
	if !strings.Contains(string(b), "field-password") {
		t.Fatal("соседние поля потерялись при точечной правке")
	}
	if _, err := os.Stat(path + ".new"); !os.IsNotExist(err) {
		t.Fatal(".new пережил rename")
	}
}

func TestEntryRewrite_HandSpacedForm_Matches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	orig := "{\"outbounds\":[{\"type\":\"hysteria2\",\"tag\":\"hy2-out\",\"server\":\"203.0.113.20\",\"server_port\":443}]}\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = path
	d := &Daemon{cfg: cfg}
	n, err := d.entryRewriteServer("203.0.113.20", "198.51.100.10")
	if err != nil || n != 1 {
		t.Fatalf("рукописный spacing должен матчиться: n=%d err=%v", n, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"server": "198.51.100.10"`) {
		t.Fatalf("замена не canonical-формой: %s", b)
	}
}

func TestEntryRewrite_MultipleOutboundsSameServer_AllSwitched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	orig := "{\n  \"outbounds\": [\n    {\"type\": \"hysteria2\", \"tag\": \"hy2-out\", \"server\": \"203.0.113.20\"},\n    {\"type\": \"hysteria2\", \"tag\": \"sub-a\", \"server\": \"203.0.113.20\"}\n  ]\n}\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = path
	d := &Daemon{cfg: cfg}
	n, err := d.entryRewriteServer("203.0.113.20", "198.51.100.10")
	if err != nil || n != 2 {
		t.Fatalf("оба outbound'а на мёртвом входе обязаны переключиться: n=%d err=%v", n, err)
	}
}

func TestEntryRewrite_FailLoud_NoToken_NoCharset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	orig := "{\n  \"outbounds\": [\n    {\"tag\": \"hy2-out\", \"server\": \"10.0.0.1\"}\n  ]\n}\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = path
	d := &Daemon{cfg: cfg}
	// (1) токена нет — fail-loud, файл не тронут
	if _, err := d.entryRewriteServer("999.999.999.999", "198.51.100.10"); err == nil {
		t.Fatal("отсутствие токена обязано дать ошибку")
	}
	b1, _ := os.ReadFile(path)
	if string(b1) != orig {
		t.Fatal("неудавшаяся правка тронула живой конфиг")
	}
	// (2) charset-барьер ДО любого IO: недопустимые next/old
	if _, err := d.entryRewriteServer("10.0.0.1", `x"; evil`); err == nil {
		t.Fatal("charset-барьер обязан отвергнуть токен next с кавычкой")
	}
	if _, err := d.entryRewriteServer(`10.0.0.1"`, "198.51.100.10"); err == nil {
		t.Fatal("charset-барьер обязан отвергнуть токен old с кавычкой")
	}
	b2, _ := os.ReadFile(path)
	if string(b2) != orig {
		t.Fatal("charset-отказ тронул живой конфиг")
	}
	if _, err := os.Stat(path + ".new"); !os.IsNotExist(err) {
		t.Fatal(".new остался после отказа")
	}
}

// ---- пин-покрытие (WARN, не трогая пины syncServerPin) ----

func TestEntryFailover_PinCoverageWarn(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	// (1) пинов ещё нет (syncServerPin не начинал сверку) — проверка молчит
	h.step(d)
	if h.logs.has("route-pin") {
		t.Fatalf("до первой сверки пинов WARN ложный: %v", h.logs.lines)
	}
	// (2) сверка началась, пина на текущий вход нет — WARN log-once
	d.pins = map[string]string{}
	d.entryFOState().started = false
	h.step(d)
	if !h.logs.has("нет route-pin") {
		t.Fatalf("нет WARN про пин: %v", h.logs.lines)
	}
	n := h.logs.count("нет route-pin")
	h.step(d)
	if h.logs.count("нет route-pin") != n {
		t.Fatal("WARN про пин не log-once")
	}
	// (3) пин появился — WARN замолкает
	d.pins["203.0.113.20"] = "203.0.113.20"
	d.entryFOState().started = false
	h.step(d)
	if h.logs.count("нет route-pin") != n {
		t.Fatal("покрытый пин не должен WARN-ить")
	}
	// (4) доменный вход: DNS-отказ резолвера — свой WARN (не «нет пина»)
	d.resolveFn = func(host string) ([]net.IP, error) { return nil, fmt.Errorf("dns down") }
	d.entryPinCoverage(h.logs.add, "cdn.srwx.app")
	if !h.logs.has("пин входа cdn.srwx.app не проверяется") {
		t.Fatalf("нет WARN DNS-отказа: %v", h.logs.lines)
	}
}

// ---- деплой-гейт: окно деплоя сбрасывает счётчик (рестарты легитимны) ----

func TestEntryFailover_DeployWindow_ResetsCounter(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	h.step(d) // fails=1
	h.step(d) // fails=2
	// деплой-штамп свежий (deploy пишет его перед рестартом движка); время
	// deployInFlight — реальное time.Now, штамп пишем от него
	if err := os.WriteFile(filepath.Join(filepath.Dir(d.intentFile()), "deploy.epoch"),
		[]byte(fmt.Sprint(time.Now().Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	h.step(d) // деплой-окно: счётчик в ноль, пробы молчат
	if err := os.Remove(filepath.Join(filepath.Dir(d.intentFile()), "deploy.epoch")); err != nil {
		t.Fatal(err)
	}
	h.step(d) // fails=1 заново
	if *h.restarts != 0 {
		t.Fatalf("деплой-гейт не сбросил счётчик: свитч случился (рестартов %d)", *h.restarts)
	}
	if h.logs.has("деградировал (3 таймаутов)") {
		t.Fatalf("счётчик не сброшен деплой-гейтом: %v", h.logs.lines)
	}
}

// ---- configgen preservation: свитч переживает регенерацию (cur-preserve) ----

// После фейловер-свитча живой конфиг несёт server резервного входа; tunTick
// каждый тик регенерирует конфиг из живого скелета — генератор НЕ имеет права
// вернуть server к «каноническому» (он просто не знает про server: outbounds
// переносятся как есть). Регрессия здесь = немедленный откат свитча + рестарт
// движка на мёртвый вход (поле 15.12/16.12).
func TestConfiggen_PreservesSwitchedServerOnRegeneration(t *testing.T) {
	skel := `{
  "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 1080}],
  "outbounds": [
    {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.10", "server_port": 443, "password": "field-password"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {"final": "hy2-out", "rules": [{"action": "sniff"}]}
}`
	segs := []tunSegmentInput{{
		Name:   "Home",
		Iface:  "Bridge0",
		CIDR4s: []string{"192.168.1.0/24"},
		Split:  model.SplitOff, // без geo-правил — rule_set скелета не нужен
	}}
	gen, err := buildTunSingBoxConfig([]byte(skel), segs, model.TunDefaultMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	var sb struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Server   string `json:"server"`
			Password string `json:"password"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(gen, &sb) != nil {
		t.Fatalf("перегенерированный конфиг не JSON: %s", gen)
	}
	var hy2 *struct {
		Tag      string `json:"tag"`
		Server   string `json:"server"`
		Password string `json:"password"`
	}
	for i := range sb.Outbounds {
		if sb.Outbounds[i].Tag == entryProbeOutbound {
			hy2 = &sb.Outbounds[i]
		}
	}
	if hy2 == nil {
		t.Fatal("hy2-out потерян при регенерации")
	}
	if hy2.Server != "198.51.100.10" {
		t.Fatalf("регенерация ОТКАТИЛА server свитча на %q — фейловер не переживёт tunTick", hy2.Server)
	}
	if hy2.Password != "field-password" {
		t.Fatal("outbounds при регенерации мутируются — точечность нарушена")
	}
}
