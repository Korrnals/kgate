package daemon

// feed_convergence_test — конвергенция поколения в refresh-цикле демона
// (архком 23.12 п.7, b587fe0d): разошлись → НЕ применяем (ни своп, ни
// рестарт), backoff пар ≤3, потом ГРОМКИЙ статус feed=divergent(since,
// attempts) в состоянии (`kgate subscribe status` показывает) + старое
// поколение активно; совпало → применяем с фиксацией feed_fp.
// Churn-guard: ≤1 double-fetch на цикл (структурно — single-flight +
// одна пара в горуине), цикл ≥5 мин (floor планировщика).

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"kgate/internal/subscribe"
)

const refreshFeedB = "hysteria2://pass-2@203.0.113.22:443/?sni=node-b.example#NodeB\n"

// divergeOnceFn — converged-сеам: первые n циклов отдают вердикт
// расхождения (поколения A/B), далее — стабильный body.
func divergeOnceFn(env *refreshEnv, cyclesDiverged int, body string) func(string, time.Duration) ([]byte, error) {
	calls := 0
	return func(u string, timeout time.Duration) ([]byte, error) {
		env.fetches++
		calls++
		if calls <= cyclesDiverged {
			return nil, &subscribe.FeedDivergedError{
				FPFirst:  subscribe.GenerationFp([]byte(refreshFeedA)),
				FPSecond: subscribe.GenerationFp([]byte(refreshFeedB)),
				Gap:      20 * time.Second,
			}
		}
		return []byte(body), nil
	}
}

// Пары расходятся ≤3 раз: НОЛЬ применений, вердикт divergent в состоянии
// (since+attempts), старое поколение живо, после лимита — fail-backoff,
// затем совпавшая пара снимает вердикт и применяет поколение с fp.
func TestSubscribeRefresh_DivergedPairsBackoffThenConverged(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{refreshFeedA, refreshFeedA}
	})
	env.writeState(t, &subscribe.RouterState{
		URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale",
		FeedFp: "fp-stare", // применённое ПРЕЖНЕЕ поколение
	})
	env.d.subFetchConvergedFn = divergeOnceFn(env, 3, refreshFeedA)

	advance := func(d time.Duration) { env.now = env.now.Add(d); env.tick(); env.waitFetch(t); env.tick() }

	// пара #1 (t0)
	env.tick() // планирование: фетч стартовал
	env.waitFetch(t)
	env.tick() // consume: вердикт
	if env.restarts != 0 {
		t.Fatalf("расхождение не смеет рестартать: %d", env.restarts)
	}
	live, _ := os.ReadFile(env.livePath)
	if string(live) != liveConfigFixture {
		t.Fatal("расхождение тронуло живой конфиг")
	}
	st := envState(t, env)
	if st.LastResult != "divergent" || st.DivergedPairs != 1 || st.DivergedSince == "" {
		t.Fatalf("пара #1 не зафиксирована как divergent: %+v", st)
	}
	if st.FeedFp != "fp-stare" || st.FeedHash != "stale" {
		t.Fatalf("старое поколение ОБЯЗАНО оставаться зафиксированным: %+v", st)
	}
	if st.FailStreak != 0 {
		t.Fatalf("до лимита пар fail_streak не растём (это не отказ транспорта): %+v", st)
	}
	// loud-строка каждой пары: «не сошлась» + «ротацию» + «старое активно»
	if !hasLog(env.logs, "не сошлась") || !hasLog(env.logs, "ротацию") {
		t.Fatalf("вердикт обязан быть громким: %v", env.logs)
	}

	// пара #2 через backoff 5м
	advance(subDivergedPairGap)
	if st := envState(t, env); st.DivergedPairs != 2 {
		t.Fatalf("пара #2: %+v", st)
	}

	// пара #3 — лимит: feed=divergent(since, attempts=3) + fail-backoff
	before := env.now
	advance(subDivergedPairGap)
	st = envState(t, env)
	if st.DivergedPairs != 3 || st.LastResult != "divergent" || st.FailStreak != 1 {
		t.Fatalf("лимит пар: %+v", st)
	}
	since, serr := time.Parse(time.RFC3339, st.DivergedSince)
	if serr != nil || !since.Before(before.Add(time.Minute)) {
		t.Fatalf("since должен быть моментом ПЕРВОЙ расшедшейся пары: %q", st.DivergedSince)
	}

	// ЧУМ-гард до лимита: за 3 цикла — ровно 3 пары (env.fetches=3
	// converged-вызова), внеплановых повторов нет; план после лимита —
	// обычный backoff ×2 (fail_streak=1 → ≥5м floor).
	if env.fetches != 3 {
		t.Fatalf("converged-проб %d, хочу ровно 3 (≤1 double-fetch на цикл): %d", env.fetches, env.fetches)
	}

	// совпавшая пара закрывает серию: divergent снят, поколение применено
	advance(time.Hour)
	if env.restarts != 1 {
		t.Fatalf("конвергировавшая пара должна применить (restart): %d", env.restarts)
	}
	if st := envState(t, env); st.DivergedPairs != 0 || st.DivergedSince != "" {
		t.Fatalf("совпадение обязано снять вердикт: %+v", st)
	}
}

// Стабильная выдача: feed_fp применяется в состоянии на BOTH путях —
// no-change (тело то же, рестарта нет) и adopt (новое поколение).
func TestSubscribeRefresh_ConvergedRecordsFeedFp(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{refreshFeedA, refreshFeedA}
	})
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale"})

	env.tick()
	env.waitFetch(t)
	env.tick() // consume → apply (swap+restart+pending)
	env.tick() // observe green 1
	env.tick() // observe green 2 → adopt
	st := envState(t, env)
	if st.LastResult != "adopted" {
		t.Fatalf("условие теста сломано: %+v", st)
	}
	if st.FeedFp != subscribe.GenerationFp([]byte(refreshFeedA)) {
		t.Fatalf("feed_fp = sha256(converged тела)+len, хочу %s, дал %q",
			subscribe.GenerationFp([]byte(refreshFeedA)), st.FeedFp)
	}

	// второй цикл — тот же фид: no-change, fp подтверждается (сырое тело
	// совпало по ПОКОЛЕНИЮ), рестарта нет
	env.fetches = 0
	env.now = env.now.Add(time.Hour)
	env.tick()
	env.waitFetch(t)
	env.tick()
	st = envState(t, env)
	if st.LastResult != "no-change" || env.restarts != 1 {
		t.Fatalf("no-change при равном хэше не трогает движок: result=%s restarts=%d", st.LastResult, env.restarts)
	}
	if st.FeedFp != subscribe.GenerationFp([]byte(refreshFeedA)) {
		t.Fatalf("no-change обязан подтвердить feed_fp: %q", st.FeedFp)
	}
}

// Churn-guard floor: interval мисконфига 1m не смеет гонять пары чаще
// 5 минут (double-fetch на цикл = двойная нагрузка выдачи).
func TestSubscribeRefresh_CycleFloorFiveMinutes(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{refreshFeedA, refreshFeedA}
	})
	env.d.cfg.Subscription.AutoRefresh.Interval = "1m"
	nodes, perr := subscribe.Parse([]byte(refreshFeedA))
	if perr != nil {
		t.Fatal(perr)
	}
	hash, herr := subscribe.NodesFeedHash(nodes)
	if herr != nil {
		t.Fatal(herr)
	}
	env.writeState(t, &subscribe.RouterState{URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: hash})

	env.tick()
	env.waitFetch(t)
	env.tick() // no-change (hash совпал) — nextAttempt переназначен при старте фетча

	if d := env.d.subNextAttempt(env.now); d.Sub(env.now) < subMinCycleGap {
		t.Fatalf("план цикла %.v — ниже floor 5м (churn-guard п.7)", d.Sub(env.now))
	}
	before := env.fetches
	env.now = env.now.Add(4 * time.Minute)
	env.tick()
	if env.fetches != before {
		t.Fatal("цикл раньше 5м не стартует")
	}
}

// Вердикт divergent переживает рестарт демона (state — источник): счётчик
// серии не обнуляется перезапуском процесса (зеркало fail_streak-доктрины).
func TestSubscribeRefresh_DivergentSurvivesRestart(t *testing.T) {
	env := newRefreshEnv(t, func(e *refreshEnv) {
		e.payloads = []string{refreshFeedA}
	})
	env.writeState(t, &subscribe.RouterState{
		URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale",
		DivergedSince: "2026-12-23T12:00:00Z", DivergedPairs: 2,
	})
	env.d.subFetchConvergedFn = divergeOnceFn(env, 1, refreshFeedA)

	env.d.subscribeRefreshStart(func(s string) { env.logs = append(env.logs, s) })
	if env.d.subRF.divergedPairs != 2 || env.d.subRF.divergedSince.IsZero() {
		t.Fatalf("серия расхождений не гидратирована из состояния: %+v", env.d.subRF)
	}
	env.tick()
	env.waitFetch(t)
	env.tick()
	st := envState(t, env)
	if st.DivergedPairs != 3 || st.DivergedSince != "2026-12-23T12:00:00Z" {
		t.Fatalf("третья пара при since из state: %+v", st)
	}
	if st.FailStreak != 1 {
		t.Fatalf("лимит пар после гидрации обязан уйти в fail-backoff: %+v", st)
	}
}

// Ошибка любой из проб — НЕ вердикт конвергенции (прерванный цикл, обычный
// fetch-fail путь): divergent-поля не двигаются.
func TestSubscribeRefresh_PairErrorNotDivergent(t *testing.T) {
	env := newRefreshEnv(t, nil)
	env.writeState(t, &subscribe.RouterState{
		URL: refreshSubURL, Nodes: []string{"sub-old"}, FeedHash: "stale",
		DivergedSince: "2026-12-23T12:00:00Z", DivergedPairs: 1,
	})
	env.d.subFetchConvergedFn = func(u string, timeout time.Duration) ([]byte, error) {
		env.fetches++
		return nil, errors.New("read tcp: i/o timeout")
	}
	env.tick()
	env.waitFetch(t)
	env.tick()
	st := envState(t, env)
	if st.DivergedPairs != 1 || st.LastResult != "failed" {
		t.Fatalf("транспортная ошибка пары — обычный failed, не divergent: %+v", st)
	}
	if !hasLog(env.logs, "fetch:") {
		t.Fatalf("текст обязан называть fetch-отказ: %v", env.logs)
	}
}

func hasLog(logs []string, sub string) bool {
	for _, l := range logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
