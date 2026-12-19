package daemon

// subscribe_refresh_test — daemon-side автообновление подписки (v1.17.0,
// слайс subscribe-autorefresh). Паттерн — сеамы демона (зеркало тестов
// entry-failover): фетч/проба/рестарт/часы/шелл/state-путь подменяются,
// тик вызывается напрямую (subscribeRefreshTick — та же секция supervisorTick
// под tickMu). Негативные ветки (вылом → красный → вернуть) пинят: fetch-fail,
// parse-fail, merge fail-loud, check-fail, health-красный→откат,
// no-change→ноль рестартов, disabled→легаси байт-в-байт, degraded bootstrap,
// intent=down, deploy-окно. Мок не исполняет shell/sing-box — check пинится
// фактом удаления .new и отсутствием рестарта.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/subscribe"
)

// refreshEnv — детерминированный ландшафт одного теста refresh.
type refreshEnv struct {
	d          *Daemon
	dir        string
	statePath  string
	livePath   string
	now        time.Time
	logs       []string
	fetches    int
	payloads   []string // очередь фетчей по индексу вызова; сверх очереди — ошибка
	probeCalls []string
	probeResp  func(i int) (int, []byte, error)
	restarts   int
	restartErr func(n int) error
	checkOut   string // ответ shRunFn на sing-box check ("" = rc 0)
	scripts    []string
}

const refreshSubURL = "https://sub.srwx.app/sub/<SUBID>"
const refreshFeedA = "hysteria2://pass-1@203.0.113.21:443/?sni=node-a.example#NodeA\n"

// liveConfigFixture — «подписочный дом»: direct + старый узел подписки
// (sub-old, владение в state.Nodes) + операторский аутбаунд (sub-op —
// passthrough обязан пережить refresh) + селектор, route.final = sub-proxy.
const liveConfigFixture = `{"outbounds":[` +
	`{"type":"direct","tag":"direct"},` +
	`{"type":"vless","tag":"sub-old","server":"203.0.113.20","server_port":443,"uuid":"old-uuid"},` +
	`{"type":"vless","tag":"sub-op","server":"198.51.100.5","server_port":443,"uuid":"op-uuid"},` +
	`{"type":"selector","tag":"sub-proxy","outbounds":["sub-old","sub-op"],"default":"sub-old"}` +
	`],"route":{"final":"sub-proxy","rules":[]}}`

func newRefreshEnv(t *testing.T, opts func(*refreshEnv)) *refreshEnv {
	t.Helper()
	env := &refreshEnv{dir: t.TempDir(), now: time.Unix(1766000000, 0)}
	env.livePath = filepath.Join(env.dir, "sing-box", "config.json")
	env.statePath = filepath.Join(env.dir, "kgate", "subscribe-state.json")
	if err := os.MkdirAll(filepath.Dir(env.livePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.livePath, []byte(liveConfigFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Subscription.URL = refreshSubURL
	cfg.Subscription.AutoRefresh.Enabled = true
	cfg.Subscription.AutoRefresh.Interval = "30m"
	cfg.Daemon.SingBoxConfig = env.livePath
	cfg.Daemon.SingBoxBin = "/opt/sbin/sing-box"
	d := &Daemon{cfg: cfg, pinWarned: map[string]bool{}}
	env.d = d

	d.entryNowFn = func() time.Time { return env.now }
	d.intentPath = filepath.Join(env.dir, "intent")
	d.subStatePathOverride = env.statePath
	d.subRandFn = func() float64 { return 0 } // jitter детерминированно нулевой
	d.shRunFn = func(script string) string {
		env.scripts = append(env.scripts, script)
		if strings.Contains(script, "check -c") {
			return env.checkOut
		}
		return ""
	}
	d.subFetchFn = func(u string, timeout time.Duration) ([]byte, error) {
		i := env.fetches
		env.fetches++
		if timeout != subFetchTimeout {
			env.logs = append(env.logs, "BUG: таймаут фетча не "+subFetchTimeout.String())
		}
		if i < len(env.payloads) {
			return []byte(env.payloads[i]), nil
		}
		return nil, fmt.Errorf("сценарий фетча #%d не задан", i)
	}
	d.subRestartFn = func() error {
		env.restarts++
		if env.restartErr != nil {
			return env.restartErr(env.restarts)
		}
		return nil
	}
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		env.probeCalls = append(env.probeCalls, u)
		if env.probeResp == nil {
			return 200, []byte(`{"delay":42}`), nil
		}
		return env.probeResp(len(env.probeCalls) - 1)
	}
	if opts != nil {
		opts(env)
	}
	d.subRF = &subRefreshState{}
	return env
}

// tick — один вызов тик-фазы (та же секция supervisorTick под tickMu).
func (env *refreshEnv) tick() {
	env.d.subscribeRefreshTick(func(s string) { env.logs = append(env.logs, s) })
}

// waitFetch — дождаться завершения горутины фетча (handoff в тик готов).
func (env *refreshEnv) waitFetch(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		env.d.subRF.mu.Lock()
		done := env.d.subRF.fetchDone
		env.d.subRF.mu.Unlock()
		if done {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("горутина фетча не завершилась за 2s")
}

// writeState — положить роутерное состояние (bootstrap CLI apply).
func (env *refreshEnv) writeState(t *testing.T, st *subscribe.RouterState) {
	t.Helper()
	if err := subscribe.WriteRouterState(env.statePath, st); err != nil {
		t.Fatal(err)
	}
}

func envState(t *testing.T, env *refreshEnv) *subscribe.RouterState {
	t.Helper()
	st, err := subscribe.ReadRouterState(env.statePath)
	if err != nil {
		t.Fatalf("состояние нечитаемо: %v", err)
	}
	return st
}

// ---- пин легаси: enabled=false = ноль активности ----

func TestSubscribeRefresh_Disabled_LegacyByteForByte(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.d.cfg.Subscription.AutoRefresh.Enabled = false
	env.d.subRF = nil
	var logs []string
	env.d.subscribeRefreshStart(func(s string) { logs = append(logs, s) })
	if env.d.subRF != nil {
		t.Fatal("выключенная фича обязана оставить subRF == nil (ни горутины, ни state-файла)")
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "выключено") {
		t.Fatalf("старт выключенной фичи — ровно одна информационная строка: %v", logs)
	}
	env.d.subscribeRefreshTick(func(s string) { env.logs = append(env.logs, s) })
	if env.fetches != 0 || len(env.probeCalls) != 0 || env.restarts != 0 {
		t.Fatalf("легаси-тик дёргал активность: fetch=%d probe=%d restart=%d", env.fetches, len(env.probeCalls), env.restarts)
	}
	if _, err := os.Stat(env.statePath); !os.IsNotExist(err) {
		t.Fatalf("легаси создал state-файл: %v", err)
	}
}

// ---- happy path: фетч → merge → check → swap → restart → зелёная → adopt ----

func TestSubscribeRefresh_HappyAdopt(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})

	env.tick() // планирование: фетч стартовал
	env.waitFetch(t)
	if env.fetches != 1 {
		t.Fatalf("фетч не стартовал на первом тике: %d", env.fetches)
	}
	env.tick() // apply: swap + restart + pending
	if env.restarts != 1 {
		t.Fatalf("после apply рестартов %d, хочу 1", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	for _, want := range []string{"sub-NodeA", `"sub-op"`} {
		if !strings.Contains(string(live), want) {
			t.Fatalf("применённый конфиг потерял %s (узел фида/операторский passthrough):\n%s", want, live)
		}
	}
	if !strings.Contains(string(live), `"final": "sub-proxy"`) {
		t.Fatalf("route.final потерян:\n%s", live)
	}
	// состояние ещё НЕ обновлено (push-first: только после подтверждения)
	if st := envState(t, env); st.LastResult == "adopted" {
		t.Fatal("adopt зафиксирован ДО зелёной пробы — состояние врёт")
	}
	// бэкап pre-refresh на диске (источник отката)
	if _, err := os.Stat(env.livePath + ".pre-refresh"); err != nil {
		t.Fatalf("бэкап pre-refresh отсутствует: %v", err)
	}
	if !strings.Contains(strings.Join(env.probeCalls, "|"), "/proxies/sub-proxy/delay") {
		t.Fatalf("проба должна идти по route.final (sub-proxy): %v", env.probeCalls)
	}

	env.tick() // наблюдение: зелёная → adopt
	if st := envState(t, env); st == nil || st.LastResult != "adopted" ||
		len(st.Nodes) != 1 || st.Nodes[0] != "sub-NodeA" || st.FeedHash == "stale" || st.FailStreak != 0 {
		t.Fatalf("adopt не зафиксирован честно: %+v", st)
	}
	if env.restarts != 1 {
		t.Fatalf("adopt не должен рестартовать повторно: %d", env.restarts)
	}
}

// ---- негативные ветки ----

func TestSubscribeRefresh_FetchFailPostpones(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = nil // сверх очереди = ошибка фетча
	})
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick() // consume: fetch failed
	if env.restarts != 0 {
		t.Fatalf("fetch-fail рестартовал движок: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("fetch-fail тронул живой конфиг")
	}
	st := envState(t, env)
	if st.FailStreak != 1 || st.LastResult != "failed" {
		t.Fatalf("fetch-fail не зафиксирован: %+v", st)
	}
}

func TestSubscribeRefresh_ParseFailPostpones(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{"не URI и не json"}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 || env.fetches != 1 {
		t.Fatalf("parse-fail: restarts=%d fetches=%d", env.restarts, env.fetches)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("parse-fail тронул живой конфиг")
	}
	if st := envState(t, env); st.FailStreak != 1 {
		t.Fatalf("parse-fail не в fail_streak: %+v", st)
	}
}

// fail-loud passthrough: коллизия тега операторского аутбаунда с узлом фида —
// авто-режим ОБЯЗАН отложить, не ослаблять гейт.
func TestSubscribeRefresh_MergeCollisionPostpones(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA + "vless://uuid-x@198.51.100.5:443?sni=x#op\n"} // узел с тегом sub-op = коллизия с операторским
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 {
		t.Fatalf("fail-loud коллизия довела до рестарта: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("fail-loud merge тронул живой конфиг")
	}
	found := false
	for _, l := range env.logs {
		if strings.Contains(l, "merge:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("fail-loud merge не залогирован: %v", env.logs)
	}
}

func TestSubscribeRefresh_CheckFailRemovesNewNoSwap(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.checkOut = "ERR(sing-box: invalid config)"
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 {
		t.Fatalf("check-fail довёл до рестарта: %d", env.restarts)
	}
	if _, err := os.Stat(env.livePath + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new не подчищен после check-fail: %v", err)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("check-fail тронул живой конфиг")
	}
	if st := envState(t, env); st.FailStreak != 1 {
		t.Fatalf("check-fail не в fail_streak: %+v", st)
	}
}

// health-gate: красная проба применённого конфига = регрессия → откат,
// прежний конфиг байт-в-байт, рестарт дважды (swap + rollback).
func TestSubscribeRefresh_HealthRedRollback(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.probeResp = func(i int) (int, []byte, error) {
		return 504, []byte(`{"message":"Timeout"}`), nil
	}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick() // apply: swap + restart (пока без пробы)
	env.tick() // наблюдение: красная → откат
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("откат вернул НЕ байт-в-байт прежний конфиг")
	}
	if env.restarts != 2 {
		t.Fatalf("откат обязан рестартовать (swap+rollback): %d", env.restarts)
	}
	st := envState(t, env)
	if st.FailStreak != 1 || st.LastResult != "failed" {
		t.Fatalf("откат не зафиксирован как неудача: %+v", st)
	}
	rollbackLogged := false
	for _, l := range env.logs {
		if strings.Contains(l, "ОТКАТ на прежний конфиг") {
			rollbackLogged = true
		}
	}
	if !rollbackLogged {
		t.Fatalf("громкий лог отката отсутствует: %v", env.logs)
	}
	// вылом-проверка: без красной пробы тест падал бы на байт-в-байтовом пине
	// (зелёная ветка покрыта HappyAdopt)
	if len(env.probeCalls) == 0 {
		t.Fatal("проба egress не вызывалась")
	}
}

// infra за всё окно наблюдения: вердикта нет — конфиг оставлен (check прошёл,
// recycle подтверждён), состояние отражает применённый фид (факт на диске).
func TestSubscribeRefresh_HealthInfraWindowKeeps(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.probeResp = func(i int) (int, []byte, error) {
		return 0, nil, errors.New("connection refused") // транспортный отказ всех bind'ов = infra
	}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	env.tick()
	env.waitFetch(t)
	env.tick() // apply
	for i := 0; i < subObserveDeadlineTicks; i++ {
		env.tick() // окно наблюдения: infra, infra, ... → вердикт keep
	}
	st := envState(t, env)
	if st.LastResult != "kept-unverified" {
		t.Fatalf("infra-окно не зафиксировало keep: %+v", st)
	}
	if len(st.Nodes) != 1 || st.Nodes[0] != "sub-NodeA" {
		t.Fatalf("state обязан отражать применённый фид (владение = факт на диске): %+v", st.Nodes)
	}
	if env.d.subRF.pending != nil {
		t.Fatal("наблюдение не завершено после окна")
	}
}

// change detection: тот же фид — ноль рестартов, state помечен no-change.
func TestSubscribeRefresh_NoChangeSkipsApply(t *testing.T) {
	env := newRefreshEnv(t, nil)
	nodes, err := subscribe.Parse([]byte(refreshFeedA))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := subscribe.NodesFeedHash(nodes)
	if err != nil {
		t.Fatal(err)
	}
	env.payloads = []string{refreshFeedA}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-NodeA"}, FeedHash: hash})
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 {
		t.Fatalf("no-change рестартовал движок: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("no-change тронул живой конфиг")
	}
	if st := envState(t, env); st.LastResult != "no-change" || st.FailStreak != 0 {
		t.Fatalf("no-change не зафиксирован: %+v", st)
	}
}

// degraded bootstrap (ратифицировано): state нет — фетч/парс идут, apply
// откладывается с громким «выполните kgate subscribe apply», эвристик нет.
func TestSubscribeRefresh_DegradedBootstrapPostpones(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 {
		t.Fatalf("bootstrap довёл до рестарта: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("bootstrap тронул живой конфиг")
	}
	found := false
	for _, l := range env.logs {
		if strings.Contains(l, "kgate subscribe apply") && strings.Contains(l, "degraded") {
			found = true
		}
	}
	if !found {
		t.Fatalf("bootstrap-подсказка не залогирована: %v", env.logs)
	}
}

// intent=down: фетч/парс/merge идут, apply откладывается (движок не дёргаем).
func TestSubscribeRefresh_IntentDownPostpones(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.payloads = []string{refreshFeedA}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})
	if err := os.WriteFile(env.d.intentFile(), []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 0 {
		t.Fatalf("intent=down рестартовал движок: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("intent=down тронул живой конфиг")
	}
	if st := envState(t, env); st.LastResult != "intent-down" {
		t.Fatalf("intent=down не зафиксирован: %+v", st)
	}
}

// deploy-окно (deploy.epoch свежий): тик не фетчит и не применяет.
func TestSubscribeRefresh_DeployInFlightHoldsCycle(t *testing.T) {
	env := newRefreshEnv(t, nil)
	epochPath := filepath.Join(filepath.Dir(env.d.intentFile()), "deploy.epoch")
	if err := os.WriteFile(epochPath, []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	env.tick()
	time.Sleep(20 * time.Millisecond) // горутине фетча негде быть: она не стартовала
	if env.fetches != 0 {
		t.Fatalf("deploy-окно не удержало цикл: fetches=%d", env.fetches)
	}
}

// ---- лог-маскирование URL (CR-055: токен живёт в пути — путь не печатается) ----

func TestMaskedSubURLHidesPathAndQuery(t *testing.T) {
	cases := map[string]string{
		"https://sub.srwx.app/sub/<SUBID>":        "https://sub.srwx.app/…",
		"https://user:secret@panel.example/x?k=1": "https://panel.example/…",
		"мусор": "<url не разбирается — не печатаю>",
	}
	for in, want := range cases {
		if got := maskedSubURL(in); got != want {
			t.Fatalf("maskedSubURL(%q) = %q, хочу %q", in, got, want)
		}
	}
}
