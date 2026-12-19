package daemon

// subscribe_bootstrap_test — hostname-пины daemon-side refresh (слайс
// subscribe-bootstrap 19.12, HYST-058 «нулевая ротация»). Роутер НЕ резолвит:
// (а) state.Resolved — пины CLI-резолва (главный ротационный кейс: тот же
// hostname, НОВЫЕ креды → своп без единого DNS-запроса); (б) bootstrap_dns —
// конфиговый резерв, результат едет в state при adopt/keep; (в) без обоих —
// hostname как есть под health-gate. Резолв-сеам subscribe.ResolveHostFn
// подменяется моком; хэш-контракт (сырые узлы ДО пинов) пинится no-change
// тестом: резолв-вариативность не должна ломать change detection.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"kgate/internal/subscribe"
)

// rotationFeed — ротационный фид: ТЕТ ЖЕ hostname, НОВЫЕ креды (HYST-058).
const rotationFeed = "hysteria2://new-pass@cdn.example.net:443/?sni=node-a.example#NodeA\n"

// oldRotationFeed — ПРЕДЫДУЩИЙ фид (старые креды), чей хэш лежит в state:
// ротация = новое содержимое при том же URL, change detection обязан увидеть
// смену контента.
const oldRotationFeed = "hysteria2://old-pass@cdn.example.net:443/?sni=node-a.example#NodeA\n"

// feedHashOf — хэш СЫРЫХ узлов фида (контракт NodesFeedHash: до пинов —
// тест вычисляет его тем же кодом, что CLI и демон).
func feedHashOf(t *testing.T, feed string) string {
	t.Helper()
	nodes, err := subscribe.Parse([]byte(feed))
	if err != nil {
		t.Fatalf("фикстура фида не парсится: %v", err)
	}
	h, err := subscribe.NodesFeedHash(nodes)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// rotationState — state CLI apply прошлой жизни: пин hostname→IP + хэш
// ПРЕДЫДУЩЕГО фида (старые креды).
func rotationState(t *testing.T) *subscribe.RouterState {
	t.Helper()
	return &subscribe.RouterState{
		URL:      refreshSubURL,
		Nodes:    []string{"sub-NodeA"},
		FeedHash: feedHashOf(t, oldRotationFeed),
		Resolved: map[string]string{"cdn.example.net": "203.0.113.10"},
	}
}

// mockResolver — подмена subscribe.ResolveHostFn с журналом вызовов.
func mockResolver(t *testing.T, replies map[string]string, errs map[string]error) *[]string {
	t.Helper()
	orig := subscribe.ResolveHostFn
	calls := &[]string{}
	subscribe.ResolveHostFn = func(host string, resolvers []string) ([]string, error) {
		*calls = append(*calls, host+"|"+strings.Join(resolvers, ","))
		if err, ok := errs[host]; ok {
			return nil, err
		}
		if ip, ok := replies[host]; ok {
			return []string{ip}, nil
		}
		return nil, fmt.Errorf("mock: no answer for %s", host)
	}
	t.Cleanup(func() { subscribe.ResolveHostFn = orig })
	return calls
}

// ГЛАВНЫЙ РОТАЦИОННЫЙ ПИН (fail→keep-last): state.Resolved хранит пин
// hostname→IP; новый фид — тот же hostname + НОВЫЕ креды (резолв ноутбука
// в кризис недоступен, демон не резолвит ВООБЩЕ) → outbound получает
// запиненный IP И новый пароль, server_ports не тронут → health green →
// adopt; state.Resolved сохранён, FeedHash обновлён (контент фида сменился).
func TestSubscribeRefresh_RotationPinFromState(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{rotationFeed}
	})
	calls := mockResolver(t, nil, nil) // ни одного резолва не должно случиться
	env.writeState(t, rotationState(t))

	env.tick()
	env.waitFetch(t)
	env.tick() // apply: пины из state → swap + restart
	if env.restarts != 1 {
		t.Fatalf("ротационный своп не дошёл до рестарта: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	// пин из state: hostname заменён ИЗВЕСТНЫМ IP
	if !strings.Contains(string(live), `"server": "203.0.113.10"`) {
		t.Fatalf("пин из state не лёг в outbound (ротация при мёртвом DNS сломана):\n%s", live)
	}
	if !strings.Contains(string(live), `"password": "new-pass"`) {
		t.Fatalf("новые креды не доехали со свопом:\n%s", live)
	}
	if strings.Contains(string(live), `"server": "cdn.example.net"`) {
		t.Fatalf("hostname остался в outbound при живом пине:\n%s", live)
	}
	if len(*calls) != 0 {
		t.Fatalf("демон резолвил без резолверов (TL-дизайн: ноль резолва на роутере): %v", *calls)
	}

	env.tick() // зелёная #1
	env.tick() // зелёная #2 → adopt
	st := envState(t, env)
	if st == nil || st.LastResult != "adopted" {
		t.Fatalf("ротационный своп не подтверждён: %+v", st)
	}
	if st.Resolved["cdn.example.net"] != "203.0.113.10" {
		t.Fatalf("state.Resolved не пережил adopt (следующая ротация сломается): %+v", st)
	}
	nodes, _ := subscribe.Parse([]byte(rotationFeed))
	wantHash, _ := subscribe.NodesFeedHash(nodes)
	if st.FeedHash != wantHash {
		t.Fatalf("FeedHash после adopt не равен хэшу СЫРЫХ узлов нового фида: %s ≠ %s", st.FeedHash, wantHash)
	}
}

// no-change при живых пинах: хэш сырых узлов совпал → свопа нет, резолв не
// вызывается, state.Resolved не тронут. Контракт «хэш до пинов» в обратную
// сторону: если бы хэш считался после пинов, CLI-хэш (запиненный) разошёлся
// бы с демон-хэшем (сырой) — вечный churn.
func TestSubscribeRefresh_NoChangeWithStatePins(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{rotationFeed}
	})
	calls := mockResolver(t, nil, nil)
	stSame := rotationState(t)
	stSame.FeedHash = feedHashOf(t, rotationFeed) // state = хэш ЭТОГО же фида → no-change
	env.writeState(t, stSame)

	env.tick()
	env.waitFetch(t)
	env.tick() // consume: hash совпал → no-change
	if env.restarts != 0 {
		t.Fatalf("no-change рестартовал движок: %d", env.restarts)
	}
	if len(*calls) != 0 {
		t.Fatalf("no-change должен отсекаться ДО пинов/резолва: %v", *calls)
	}
	st := envState(t, env)
	if st.LastResult != "no-change" {
		t.Fatalf("no-change не зафиксирован: %+v", st)
	}
	if st.Resolved["cdn.example.net"] != "203.0.113.10" {
		t.Fatalf("no-change тронул state.Resolved: %+v", st)
	}
}

// bootstrap_dns как резерв: пина в state нет → резолв по конфиговым
// серверам → пин в outbound + НОВЫЙ пин в state при adopt.
func TestSubscribeRefresh_BootstrapDNSResolvesAndAdopts(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{rotationFeed}
		e.d.cfg.Subscription.BootstrapDNS = []string{"10.66.6.6"}
	})
	calls := mockResolver(t, map[string]string{"cdn.example.net": "203.0.113.77"}, nil)
	st0 := rotationState(t)
	st0.Resolved = nil // bootstrap-кейс: CLI-пинов ещё не было
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 1 {
		t.Fatalf("bootstrap-резолв не довёл до свопа: %d", env.restarts)
	}
	if len(*calls) != 1 || !strings.HasSuffix((*calls)[0], "|10.66.6.6") {
		t.Fatalf("резолв должен идти по конфиговым серверам: %v", *calls)
	}
	live, _ := os.ReadFile(env.livePath)
	if !strings.Contains(string(live), `"server": "203.0.113.77"`) {
		t.Fatalf("bootstrap-пин не лёг в outbound:\n%s", live)
	}
	env.tick()
	env.tick() // 2 зелёные → adopt
	st := envState(t, env)
	if st.LastResult != "adopted" {
		t.Fatalf("bootstrap-своп не подтверждён: %+v", st)
	}
	if st.Resolved["cdn.example.net"] != "203.0.113.77" {
		t.Fatalf("новый bootstrap-пин не доехал до state.Resolved при adopt: %+v", st)
	}
}

// bootstrap_dns не ответил → hostname остаётся как есть, новых пинов в state
// нет (деградация под health-gate, осознанная).
func TestSubscribeRefresh_BootstrapDNSFailKeepsHostname(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{rotationFeed}
		e.d.cfg.Subscription.BootstrapDNS = []string{"10.66.6.6"}
	})
	mockResolver(t, nil, map[string]error{"cdn.example.net": fmt.Errorf("mock: refused")})
	st0 := rotationState(t)
	st0.Resolved = nil
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 1 {
		t.Fatalf("деградация hostname должна дойти до свопа (health-gate решает): %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if !strings.Contains(string(live), `"server": "cdn.example.net"`) {
		t.Fatalf("hostname не должен подменяться при провале резолва:\n%s", live)
	}
	joined := strings.Join(env.logs, "\n")
	if !strings.Contains(joined, "bootstrap_dns не ответил") || !strings.Contains(joined, "без пина и без резолва") {
		t.Fatalf("деградация не залогирована громко: %v", env.logs)
	}
	env.tick()
	env.tick()
	st := envState(t, env)
	if st.LastResult != "adopted" || st.Resolved != nil {
		t.Fatalf("провал резолва не должен создавать пинов: %+v", st)
	}
}

// Ни пинов, ни bootstrap_dns: hostname остаётся, резолв не вызывается
// вовсе (легаси-поведение нулевой конфигурации), лог громкий.
func TestSubscribeRefresh_NoPinsNoBootstrapStaysHostname(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{rotationFeed}
	})
	calls := mockResolver(t, nil, nil)
	st0 := rotationState(t)
	st0.Resolved = nil
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	if len(*calls) != 0 {
		t.Fatalf("без bootstrap_dns резолв вызываться не должен: %v", *calls)
	}
	live, _ := os.ReadFile(env.livePath)
	if !strings.Contains(string(live), `"server": "cdn.example.net"`) {
		t.Fatalf("hostname должен остаться без единого механизма резолва:\n%s", live)
	}
	if !strings.Contains(strings.Join(env.logs, "\n"), "без пина и без резолва") {
		t.Fatalf("деградация не залогирована: %v", env.logs)
	}
}

// Двух-node hostname-фид для P3-пинов ре-ревью (один узел запинен state'ом,
// второй — missing).
const bootstrapFeed = "hysteria2://new-pass@cdn1.example.net:443/?sni=x#NodeA\nhysteria2://new-pass@cdn2.example.net:443/?sni=x#NodeB\n"
const oldBootstrapFeed = "hysteria2://old-pass@cdn1.example.net:443/?sni=x#NodeA\nhysteria2://old-pass@cdn2.example.net:443/?sni=x#NodeB\n"

// P3 ре-ревью: bootstrap-резолв гоняется ТОЛЬКО по missing hostname'ам
// (без state-пинов) — запиненный cdn1 резолверу не скармливается
// (tickMu-wall ≤5s×N при мёртвых резолверах); state-пин cdn1 при этом
// работает и переживает adopt.
func TestSubscribeRefresh_BootstrapOnlyMissingHosts(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{bootstrapFeed}
		e.d.cfg.Subscription.BootstrapDNS = []string{"10.66.6.6"}
	})
	calls := mockResolver(t, map[string]string{"cdn2.example.net": "203.0.113.20"}, nil)
	st0 := &subscribe.RouterState{
		URL:      refreshSubURL,
		Nodes:    []string{"sub-NodeA", "sub-NodeB"},
		FeedHash: feedHashOf(t, oldBootstrapFeed),
		Resolved: map[string]string{"cdn1.example.net": "203.0.113.10"},
	}
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	if env.restarts != 1 {
		t.Fatalf("своп не дошёл до рестарта: %d", env.restarts)
	}
	if len(*calls) != 1 || !strings.HasPrefix((*calls)[0], "cdn2.example.net|") {
		t.Fatalf("резолв обязан идти ТОЛЬКО по missing (cdn2), вызовы: %v", *calls)
	}
	live, _ := os.ReadFile(env.livePath)
	if !strings.Contains(string(live), `"server": "203.0.113.10"`) || !strings.Contains(string(live), `"server": "203.0.113.20"`) {
		t.Fatalf("state-пин cdn1 и bootstrap-пин cdn2 обязаны быть в outbound:\n%s", live)
	}
	env.tick()
	env.tick()
	st := envState(t, env)
	if st.LastResult != "adopted" || st.Resolved["cdn1.example.net"] != "203.0.113.10" || st.Resolved["cdn2.example.net"] != "203.0.113.20" {
		t.Fatalf("adopt обязан сохранить state-пин и добавить bootstrap-пин: %+v", st)
	}
}

// P3 ре-ревью: НЕ-IP пин в state (root-подмена) — отброшен, узел трактуется
// как unresolved (спасает bootstrap-резолв), яд не пере-persistится:
// после adopt в state лежит ВАЛИДНЫЙ bootstrap-IP, не мусор.
func TestSubscribeRefresh_PoisonStatePinRejected(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{bootstrapFeed}
		e.d.cfg.Subscription.BootstrapDNS = []string{"10.66.6.6"}
	})
	mockResolver(t, map[string]string{"cdn1.example.net": "203.0.113.77", "cdn2.example.net": "203.0.113.20"}, nil)
	st0 := &subscribe.RouterState{
		URL:      refreshSubURL,
		Nodes:    []string{"sub-NodeA", "sub-NodeB"},
		FeedHash: feedHashOf(t, oldBootstrapFeed),
		Resolved: map[string]string{"cdn1.example.net": "not-an-ip"},
	}
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	joined := strings.Join(env.logs, "\n")
	if !strings.Contains(joined, "не IP-адрес, ОТБРОШЕН") || !strings.Contains(joined, "cdn1.example.net") {
		t.Fatalf("яд-пин обязан быть отброшен громко, без эха значения: %v", env.logs)
	}
	live, _ := os.ReadFile(env.livePath)
	if strings.Contains(string(live), "not-an-ip") {
		t.Fatalf("яд просочился в outbound:\n%s", live)
	}
	if !strings.Contains(string(live), `"server": "203.0.113.77"`) || !strings.Contains(string(live), `"server": "203.0.113.20"`) {
		t.Fatalf("bootstrap обязан спасти оба узла после отброса яда:\n%s", live)
	}
	env.tick()
	env.tick()
	st := envState(t, env)
	if st.LastResult != "adopted" || st.Resolved["cdn1.example.net"] != "203.0.113.77" {
		t.Fatalf("state.Resolved после adopt обязан нести валидный bootstrap-IP, не яд: %+v", st)
	}
}

// P3 ре-ревью, смешанный случай: яд cdn1 bootstrap НЕ спас (резолвер ответил
// только за cdn2) — при построении resolvedNew яд из старого state не
// пере-persistится: в новом state его нет вовсе (валидный пин cdn2 — есть),
// cdn1 остаётся hostname под health-gate.
func TestSubscribeRefresh_PoisonPinNotRepersistedWhenBootstrapMisses(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{bootstrapFeed}
		e.d.cfg.Subscription.BootstrapDNS = []string{"10.66.6.6"}
	})
	mockResolver(t, map[string]string{"cdn2.example.net": "203.0.113.20"}, nil) // cdn1 НЕ отвечает
	st0 := &subscribe.RouterState{
		URL:      refreshSubURL,
		Nodes:    []string{"sub-NodeA", "sub-NodeB"},
		FeedHash: feedHashOf(t, oldBootstrapFeed),
		Resolved: map[string]string{"cdn1.example.net": "not-an-ip"},
	}
	env.writeState(t, st0)

	env.tick()
	env.waitFetch(t)
	env.tick()
	joined := strings.Join(env.logs, "\n")
	if !strings.Contains(joined, "не IP-адрес, ОТБРОШЕН") {
		t.Fatalf("яд-пин обязан быть отброшен громко: %v", env.logs)
	}
	live, _ := os.ReadFile(env.livePath)
	if strings.Contains(string(live), "not-an-ip") {
		t.Fatalf("яд просочился в outbound:\n%s", live)
	}
	if !strings.Contains(string(live), `"server": "cdn1.example.net"`) || !strings.Contains(string(live), `"server": "203.0.113.20"`) {
		t.Fatalf("неспасённый cdn1 остаётся hostname, cdn2 — bootstrap-IP:\n%s", live)
	}
	env.tick()
	env.tick()
	st := envState(t, env)
	if st.LastResult != "adopted" {
		t.Fatalf("adopt обязан состояться: %+v", st)
	}
	if v, ok := st.Resolved["cdn1.example.net"]; ok {
		t.Fatalf("яд cdn1 не обязан переехать в новый state (не-IP не пере-persistится), лежит: %q", v)
	}
	if st.Resolved["cdn2.example.net"] != "203.0.113.20" {
		t.Fatalf("валидный bootstrap-пин cdn2 обязан быть в state: %+v", st.Resolved)
	}
}
