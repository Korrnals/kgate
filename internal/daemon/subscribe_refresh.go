package daemon

// subscribe_refresh — daemon-side САМООБНОВЛЕНИЕ подписки (v1.17.0, слайс
// subscribe-autorefresh; дизайн-спека 19.12 ратифицирована TL, директива
// владельца 2026-12-19). Роутер сам подтягивает обновлённый конфиг из
// подписки — как клиенты-подписки на телефоне — без ноутбука. Целевой кейс:
// HYST-058 (ротация кредов hysteria): после reissue роутер получает
// auth-fail ДО обновления конфига; автообновление закрывает это окно.
//
// Архитектура (всё переиспользует существующие механизмы):
//
//	фласк планирования — супервизорный тик (без cron и своей горутины-
//	планировщика: один источник времени, все мутации под tickMu);
//	фетч — single-flight горутина ВНЕ tickMu (прецедент dnsHealth:
//	долгий сетевой I/O не растягивает тик и не задерживает SIGTERM),
//	результат передаётся в тик через mutex-handoff;
//	merge — тот же subscribe.MergeLive(live, live, nodes, prevNodes):
//	live-as-skeleton (Merge берёт из скелета только direct + всю структуру —
//	inbounds/dns/rule_set/route, configgen.go считает скелетом живой файл),
//	passthrough переносит операторские аутбаунды, prevNodes из
//	/opt/etc/kgate/subscribe-state.json (пишет CLI apply, переписывает демон);
//	apply — дисциплина applyGeneratedConfig (tun_apply.go): .new 0600 →
//	sing-box check на роутере → атомарный rename → верифицированный
//	recycle-рестарт (mgr.restart); перед свопом — бэкап config.json.pre-refresh
//	(источник отката после краша между swap и фиксацией состояния);
//	health-gate — clash delay-проба тега route.final (механика entryProbe:
//	те же endpoints, get-сеам и вердикты alive/dead/infra);
//		URL фетча — только декларированный (state → yaml), https-only +
//		same-host redirect — политика subscribe.HTTPSClient; TLS — system pool,
//		при отсутствии firmware /etc/ssl/certs — RootCAs из ca-bundle
//		(зеркало daemonEnv; бандл доставляют ipk и deploy — filesUntarScript);
//	коммит 3 = движок + простой гейт (1 зелёная → adopt, красная → откат,
//	infra → окно наблюдения); коммит 4 = матрица было/стало (green→red откат,
//	red→green adopt, red→red СОХРАНИТЬ — кейс ротации: старый конфиг и есть
//	причина красной пробы), backoff 2^n cap 24h, fast-path «туннель
//	деградировал → внеплановый refresh» (min-gap 15m).
//
// Легаси: секция auto_refresh отсутствует / enabled=false → subRF == nil →
// ни одной горутины, ни одного файла, ни одного фетча (байт-в-байт).

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"kgate/internal/policy"
	"kgate/internal/subscribe"
)

// Ратифицированные параметры (дизайн-спека 19.12; меняются только через
// владельца — тесты завязаны на значения).
const (
	// subFetchTimeout — таймаут фетча демона: короче лаптопного 60s, чтобы
	// окно горутины не задерживало SIGTERM/gracefulRestore дольше минуты.
	subFetchTimeout = 30 * time.Second
	// subAdoptGreenStreak — зелёных проб egress ПОДРЯД для adopt (гейт от
	// единичного флапа в окне прогрева движка; матрица красных — не стриком,
	// а сравнением было/стало, см. subscribeObserveTick).
	subAdoptGreenStreak = 2
	// subObserveDeadlineTicks — тик-лимит наблюдения post-swap: если за окно
	// (~1 мин при тике 15s) канал наблюдения так и не ответил (infra),
	// вердикт «проверить нечем» — конфиг оставлен с громким логом (check
	// прошёл, recycle подтверждён; откат по неопровержимой инфре = churn).
	subObserveDeadlineTicks = 4
	// subFastPathGap — min-gap внепланового refresh по деградации туннеля
	// (ратифицировано: fast-path «туннель деградировал + enabled + min-gap
	// 15m → refresh»): окно ротации HYST-058 сжимается до минут независимо
	// от планового интервала; backoff на fast-path не действует (деградация
	// срочнее экономии фетчей), gap — единственный ограничитель.
	subFastPathGap = 15 * time.Minute
	// subBackoffCap — потолок экспоненциального backoff планового цикла
	// (interval × 2^min(fail_streak, 4), cap 24h).
	subBackoffCap = 24 * time.Hour
	// subMinCycleGap — floor refresh-цикла (churn-guard п.7, 23.12):
	// double-fetch на цикл удваивает нагрузку выдачи — цикл не чаще, чем
	// раз в 5 минут, как бы ни был настроен interval (0=off трактуется
	// дефолтом 30m; floor защищает от мисконфига и от накопления пар).
	subMinCycleGap = 5 * time.Minute
	// subDivergedPairGap — backoff между ПАРАМИ проб при расхождении
	// выдачи (не чаще 5 мин пару; протокол b587fe0d: «разошлись → не
	// применять, backoff пар»).
	subDivergedPairGap = 5 * time.Minute
	// subDivergedMaxPairs — пар расхождения подряд до ГРОМКОГО статуса
	// feed=divergent(since, attempts) с уходом в обычный fail-backoff:
	// после третьего расхождения клиент перестаёт молча ждать — выдача
	// подозревается публично, старое поколение активно (49da1872: не
	// рефетчить вслепую, спросить выдачу «была ли ротация»).
	subDivergedMaxPairs = 3
)

// subSwapPending — пост-свопное наблюдение (конфиг уже применён и движок
// перезапущен; вердикт здоровья определяет adopt/откат). nodes/feedHash —
// применённый фид: фиксируются в состоянии только при adopt/keep (состояние
// обязано отражать ФАКТИЧЕСКИ применённый конфиг, не попытку).
type subSwapPending struct {
	finalTag   string            // тег пробы: route.final применённого конфига
	preVerdict entryProbeVerdict // проба ДО свопа (коммит 4: матрица было/стало)
	preDetail  string
	nodes      []string          // теги применённого фида (фиксация при adopt/keep)
	feedHash   string            // хэш применённого фида
	feedFp     string            // GenerationFp сырого converged-тела применённого фида (п.7)
	resolved   map[string]string // НОВЫЕ bootstrap-пины hostname→IP (subscribe-bootstrap): фиксация при adopt/keep; nil = state.Resolved не трогаем (rollback тоже теряет их осознанно — применённый конфиг откатился)
	greens     int               // зелёных проб подряд
	ticks      int               // тиков в наблюдении (лимит subObserveDeadlineTicks)
}

// subRefreshState — состояние фичи (одна на жизнь процесса; tick-only поля —
// сериализованы tickMu, handoff-поля под mu).
type subRefreshState struct {
	// ---- handoff горутина-фетч → тик (только под mu) ----
	mu            sync.Mutex
	fetching      bool                         // single-flight: горутина фетча в полёте
	fetchDone     bool                         // результат готов (тело ИЛИ ошибка)
	fetchBody     []byte                       // payload (fetchErr == "")
	fetchErr      string                       // "" = успех
	fetchDiverged *subscribe.FeedDivergedError // вердикт «выдача не сошлась» (п.7) — под mu, различим из строки handoff

	// ---- tick-only (tickMu сериализует с остальными reconciler'ами) ----
	nextAttempt   time.Time       // ноль = «пора» (первый цикл на первом тике)
	lastAttempt   time.Time       // момент старта ПОСЛЕДНЕГО фетча (min-gap fast-path)
	failStreak    int             // зеркало state.FailStreak (инициализация на старте; бэкофф планового цикла)
	pending       *subSwapPending // наблюдение post-swap (nil = нет)
	probeEP       string          // кеш отвечающего clash-bind (паттерн fo.probeEP)
	warned        map[string]bool // log-once per состояние (паттерн ksWarnOnce)
	restarts      int             // тестовый счётчик (пины no-change/rollback)
	divergedSince time.Time       // первая расшедшаяся пара серии (вердикт divergent: since; зеркала state.DivergedSince)
	divergedPairs int             // пар расхождения подряд (зеркало state.DivergedPairs; обнуляется совпавшей парой)
}

func (s *subRefreshState) warnOnce(logger func(string), key, msg string) {
	if s.warned == nil {
		s.warned = map[string]bool{}
	}
	if s.warned[key] {
		return
	}
	s.warned[key] = true
	logger(msg)
}

func (s *subRefreshState) clearWarn(key string) { delete(s.warned, key) }

// ---- старт/тик ----

// subscribeRefreshStart — вызов из Run() ДО тикера. Выключенная фича =
// одна информационная строка и ноль активности (легаси-пин: ни горутины,
// ни state-файла, ни фетчей).
func (d *Daemon) subscribeRefreshStart(logger func(string)) {
	if !d.cfg.Subscription.AutoRefresh.Enabled {
		logger("subscribe: автообновление выключено (subscription.auto_refresh.enabled)")
		return
	}
	d.subRF = &subRefreshState{}
	// fail_streak переживает рестарт демона (state — источник): бэкофф
	// проваленного цикла не обнуляется перезапуском процесса. Счётчик
	// расхождений — там же (вердикт feed=divergent не стирается рестартом:
	// «подозревай ротацию» живёт, пока выдача не сойдётся).
	if st, err := subscribe.ReadRouterState(d.subStatePath()); err == nil && st != nil {
		d.subRF.failStreak = st.FailStreak
		d.subRF.divergedPairs = st.DivergedPairs
		if ts, terr := time.Parse(time.RFC3339, st.DivergedSince); terr == nil && st.DivergedSince != "" {
			d.subRF.divergedSince = ts
		}
	}
	logger(fmt.Sprintf("subscribe: автообновление включено (интервал %v + jitter до %v; URL %s)",
		d.cfg.AutoRefreshInterval(), d.cfg.AutoRefreshJitter(), maskedSubURL(d.subURL())))
}

// subscribeRefreshTick — вызов из supervisorTick (под tickMu) ПОСЛЕ
// reconciler'ов (tunTick/dnsFilterTick): apply видит конфиг, приведённый
// тиком к актуальной route-матрице.
func (d *Daemon) subscribeRefreshTick(logger func(string)) {
	sr := d.subRF
	if sr == nil || d.stopping.Load() {
		return
	}
	// деплой-окно: рестарты движка легитимны — пробы и apply лгут
	// (зеркало гейта entry-failover; epoch живёт ≤4.5 мин как TTL-потолок,
	// но CLI снимает его по любому вердикту — clear-on-done v1.19.0 leg-1
	// п.3b: refresh проснётся сразу по окончании деплоя; наблюдение
	// пост-свопа просто продолжится после)
	if d.deployInFlight() {
		return
	}
	now := d.entryNow()

	// 1) наблюдение post-swap — пока не решён вердикт, новые циклы не
	// стартуют (следующий фетч мог бы применить конфиг ПОВЕРХ невыясненного)
	if sr.pending != nil {
		d.subscribeObserveTick(logger, now)
		return
	}

	// 2) consume результата фетча (handoff из горутины)
	sr.mu.Lock()
	done, body, ferr := sr.fetchDone, sr.fetchBody, sr.fetchErr
	diverged := sr.fetchDiverged
	if done {
		sr.fetchDone = false
		sr.fetchBody = nil
		sr.fetchErr = ""
		sr.fetchDiverged = nil
	}
	fetching := sr.fetching
	sr.mu.Unlock()
	if done {
		switch {
		case diverged != nil:
			// Вердикт п.7, НЕ ошибка транспорта: пары расходятся — НЕ
			// применяем, старое поколение активно, статус divergent.
			d.subscribeDivergedCycle(logger, now, diverged)
		case ferr != "":
			d.subscribeCycleFailed(logger, now, "fetch: "+ferr)
		default:
			d.subscribeApplyCycle(body, logger, now)
		}
	}

	// 3) планирование: плановый срок подошёл (или ни разу не фетчили) — либо
	// fast-path: туннель деградировал по количественному порогу entry-failover
	// (ратифицировано; HYST-058: reissue кладёт auth-fail'ом старые креды —
	// внеплановый refresh подтягивает новые без ноутбука), не чаще subFastPathGap
	due := !fetching && (sr.nextAttempt.IsZero() || !now.Before(sr.nextAttempt))
	fast := !fetching && d.entryTunnelDegraded() &&
		(sr.lastAttempt.IsZero() || now.Sub(sr.lastAttempt) >= subFastPathGap)
	if due || fast {
		if fast && !due {
			logger("subscribe: туннель деградировал (порог entry-failover) — внеплановый refresh (min-gap " + subFastPathGap.String() + ")")
		}
		url := d.subURL()
		if url == "" {
			sr.warnOnce(logger, "nourl", "subscribe: нет URL подписки (ни в state, ни в yaml) — цикл пропущен")
			sr.nextAttempt = now.Add(time.Hour) // не молотить каждый тик
			return
		}
		sr.nextAttempt = d.subNextAttempt(now)
		sr.lastAttempt = now
		d.subscribeFetchAsync(url)
	}
}

// subNextAttempt — срок следующей ПЛАНОВОЙ попытки: now + effectiveInterval +
// jitter (равномерно 0..jitter). effectiveInterval = interval × 2^min(fail_streak, 4),
// cap 24h — экспоненциальный backoff подряд неудачных циклов (fetch/parse/
// merge/check/health), сброс по adopt/no-change; fast-path деградации от
// бэкоффа НЕ зависит (срочнее экономии фетчей, ограничен min-gap).
func (d *Daemon) subNextAttempt(now time.Time) time.Time {
	interval := d.cfg.AutoRefreshInterval()
	eff := interval
	// churn-guard (п.7): cycle floor 5min — пара проб на цикл удваивает
	// нагрузку выдачи, мисконфиг interval<5m не должен плодить её
	if eff < subMinCycleGap {
		eff = subMinCycleGap
	}
	if d.subRF.failStreak > 0 {
		// экспоненциально: ×2^streak (стрик выше 4 не наращивает), cap 24h;
		// cap никогда не укорачивает паузу НИЖЕ базового интервала
		// (interval > cap у оператора = осознанная редкость циклов)
		eff = interval * time.Duration(1<<min(d.subRF.failStreak, 4))
		if eff > interval && eff > subBackoffCap {
			eff = max(subBackoffCap, interval)
		}
	}
	jitter := time.Duration(0)
	if max := d.cfg.AutoRefreshJitter(); max > 0 {
		jitter = time.Duration(d.subRand() * float64(max))
	}
	return now.Add(eff + jitter)
}

func (d *Daemon) subRand() float64 {
	if d.subRandFn != nil {
		return d.subRandFn()
	}
	return rand.Float64()
}

// subURL — URL фетча: применённая подписка (state) приоритетнее, yaml —
// фолбэк (приоритет зеркалит лаптопный subscribe update —
// internal/deployer/deployer.go, re-пин F2; до F2 — main.go: state url → yaml).
func (d *Daemon) subURL() string {
	if st, err := subscribe.ReadRouterState(d.subStatePath()); err == nil && st != nil && st.URL != "" {
		return st.URL
	}
	return d.cfg.Subscription.URL
}

func (d *Daemon) subStatePath() string {
	if d.subStatePathOverride != "" {
		return d.subStatePathOverride
	}
	return subscribe.RouterStatePath()
}

// subscribeFetchAsync — single-flight фетч ВНЕ tickMu (dnsHealth-прецедент:
// сеть в тик не тащим). Повторный вызов при живой горутине — no-op.
func (d *Daemon) subscribeFetchAsync(url string) {
	sr := d.subRF
	sr.mu.Lock()
	if sr.fetching {
		sr.mu.Unlock()
		return
	}
	sr.fetching = true
	sr.mu.Unlock()
	go func() {
		body, err := d.subFetchConverged(url)
		sr.mu.Lock()
		sr.fetching = false
		sr.fetchDone = true
		if err != nil {
			sr.fetchBody = nil
			// вердикт расхождения различима структурой (не парсингом строки);
			// тело в handoff не попадает — применённое поколение обязано
			// быть СОВПАВШИМ
			var de *subscribe.FeedDivergedError
			if errors.As(err, &de) {
				sr.fetchDiverged = de
			}
			// P1-1 фикс-волны 19.12: санитизация ДО handoff — *url.Error
			// печатает исходный URL ЦЕЛИКОМ (stripPassword маскирует только
			// userinfo-пароль, токен в пути /sub/<SUBID> проходит), а текст
			// уедет в постоянный лог 0644 через subscribeCycleFailed
			sr.fetchErr = subscribe.SanitizeFetchErr(err)
		} else {
			sr.fetchBody = body
			sr.fetchErr = ""
		}
		sr.mu.Unlock()
	}()
}

// subFetchConverged — фетч поколения ДВУМЯ пробами (архком 23.12 п.7):
// single-flight горутина уже вне tickMu, пауза 15–30с живёт в ней (окно
// горутины растёт до ~60с при двух таймаутах — SIGTERM её не ждёт, цикл
// просто не успеет примениться и честно отложится). Churn-guard: одна
// пара = один refresh-цикл (планирование nextAttempt не дёргает вторую
// пару раньше срока). Сеам subFetchConvergedFn — тестам; прод =
// ConvergeWith поверх d.subFetch (сохраняет subFetchFn-мок и тестовый
// ca-bundle/таймаут-путь).
func (d *Daemon) subFetchConverged(url string) ([]byte, error) {
	if d.subFetchConvergedFn != nil {
		return d.subFetchConvergedFn(url, subFetchTimeout)
	}
	return subscribe.ConvergeWith(url, func() ([]byte, error) { return d.subFetch(url) })
}

func (d *Daemon) subFetch(url string) ([]byte, error) {
	if d.subFetchFn != nil {
		return d.subFetchFn(url, subFetchTimeout) // тесты: детерминированный фетч
	}
	client := subscribe.HTTPSClient(subFetchTimeout)
	if tr := subscribeTLSTransport(); tr != nil {
		client.Transport = tr
	}
	return subscribe.FetchWithClient(url, client)
}

// ca-bundle пути — var (seam тестов): прод-значения зеркалят daemonEnv.
var (
	subSystemCertsDir = "/etc/ssl/certs"
	subCABundlePath   = "/opt/etc/kgate/ca-bundle.crt"
)

// subscribeTLSTransport — Entware-хосты без firmware /etc/ssl/certs: фетч
// подписки демоном идёт с RootCAs из доставленного ca-bundle (ipk и deploy
// кладут /opt/etc/kgate/ca-bundle.crt). Логика байт-в-байт daemonEnv:
// системный каталог есть → nil (system pool, не перекрываем свежие firmware
// корни устаревшим бандлом); каталога нет + бандл есть → Transport с бандлом;
// нет ни того ни другого → nil (честный x509-отказ — не молча http).
func subscribeTLSTransport() http.RoundTripper {
	if _, err := os.Stat(subSystemCertsDir); err == nil {
		return nil
	}
	b, err := os.ReadFile(subCABundlePath)
	if err != nil || len(b) == 0 {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil // битый бандл — system pool откажет честно, громко
	}
	return &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
}

// ---- apply-цикл ----

// subscribeApplyCycle — фетч удался: parse → change detection → merge →
// check → swap → restart → наблюдение. Любой отказ = ОТЛОЖИТЬ ЦИКЛ: живой
// конфиг и движок не тронуты, счётчик неудач растёт (частичного применения
// нет по построению — swap только после check, состояние только после
// подтверждённого успеха; push-first доктрина wave-1 MAJOR-4).
func (d *Daemon) subscribeApplyCycle(body []byte, logger func(string), now time.Time) {
	sr := d.subRF
	st, err := subscribe.ReadRouterState(d.subStatePath())
	if err != nil {
		sr.warnOnce(logger, "state-read", "subscribe: файл состояния нечитаем — цикл отложен ("+err.Error()+"); разберитесь вручную или выполните kgate subscribe update")
		return
	}
	if st == nil {
		// degraded bootstrap (ратифицировано TL 19.12): фетч/парс идут,
		// apply откладывается — без владельческого списка prevNodes merge
		// врёт (старые узлы выглядят операторскими). Эвристик нет.
		if _, perr := subscribe.Parse(body); perr != nil {
			logger("subscribe: фид не парсится (bootstrap): " + perr.Error())
		}
		sr.warnOnce(logger, "bootstrap", "subscribe: на роутере нет состояния подписки — выполните ОДИН раз kgate subscribe update с ноутбука; автообновление в degraded-режиме (фетч/парс идут, apply отложен)")
		return
	}
	if st.URL == "" && d.cfg.Subscription.URL == "" {
		d.subscribeCycleFailed(logger, now, "нет URL подписки ни в state, ни в yaml")
		return
	}

	// Совпавшая пара = выдача КОНВЕРГИРОВАЛА: серия расхождений закрыта
	// (вердикт divergent снимается, даже если цикл затем провалится на
	// parse/merge — расхождение выдачи и битый фид разные факты).
	if sr.divergedPairs != 0 || !sr.divergedSince.IsZero() {
		sr.divergedPairs = 0
		sr.divergedSince = time.Time{}
		st.DivergedPairs = 0
		st.DivergedSince = ""
		d.subWriteState(logger, st)
	}
	fp := subscribe.GenerationFp(body)

	nodes, err := subscribe.Parse(body)
	if err != nil {
		d.subscribeCycleFailed(logger, now, "parse: "+err.Error())
		return
	}
	if len(d.cfg.Subscription.DropProtocols) > 0 {
		var dropped int
		nodes, dropped = subscribe.FilterNodes(nodes, d.cfg.Subscription.DropProtocols)
		if dropped > 0 {
			logger(fmt.Sprintf("subscribe: отброшено нод (%v): %d — неподдерживаемые протоколы на этой архитектуре", d.cfg.Subscription.DropProtocols, dropped))
		}
		if len(nodes) == 0 {
			d.subscribeCycleFailed(logger, now, fmt.Sprintf("после фильтра %v не осталось ни одной ноды", d.cfg.Subscription.DropProtocols))
			return
		}
	}
	hash, err := subscribe.NodesFeedHash(nodes)
	if err != nil {
		d.subscribeCycleFailed(logger, now, "hash: "+err.Error())
		return
	}
	if hash == st.FeedHash {
		// change detection: фид тот же — рестарт движка не оправдан
		// (доктрина «рестарт только при изменении»; фетч при этом честно
		// зафиксирован: last_attempt обновлён, fail_streak сброшен).
		// feed_fp обновляется: сырое тело совпало по ПОКОЛЕНИЮ (байты),
		// FeedHash — по узлам; расхождение пары ловится раньше, сюда
		// доходит только converged-тело.
		st.FailStreak = 0
		sr.failStreak = 0
		st.FeedFp = fp
		st.LastAttempt = rfc3339(now)
		st.LastResult = "no-change"
		d.subWriteState(logger, st)
		return
	}

	// ---- hostname-пины (subscribe-bootstrap 19.12): демон НЕ резолвит ----
	// Хэш посчитан по СЫРЫМ узлам ДО пинов (контракт NodesFeedHash) — пины
	// меняют только Outbound["server"], change detection не зависит от
	// резолва. Порядок приоритета: (а) state.Resolved — последний известный
	// CLI-резолв (главный ротационный путь HYST-058: тот же hostname, НОВЫЕ
	// креды → пин из state, своп работает без единого DNS-запроса);
	// (б) cfg.Subscription.BootstrapDNS — опциональный конфиговый резерв,
	// новый результат едет в state при adopt/keep; (в) без того и другого —
	// hostname как есть: health-gate (green→red rollback) и backoff защитят.
	statePins := map[string]string{}
	var missingPins []string
	for i := range nodes {
		h := nodes[i].ServerHost
		if h == "" {
			continue
		}
		if ip, ok := st.Resolved[h]; ok && ip != "" {
			statePins[h] = ip
		} else {
			missingPins = append(missingPins, h)
		}
	}
	_, rejected := subscribe.PinResolvedServers(nodes, statePins)
	for _, h := range rejected {
		// НЕ-IP пин в state (root-подмена, P3 ре-ревью d28ee5d2): отброшен,
		// узел трактуется как unresolved (может спасти bootstrap-резолв);
		// значение пина не эхоим — root-контроль над содержимым
		sr.warnOnce(logger, "bad-pin-"+h, "subscribe: пин hostname→IP из state для "+h+" — не IP-адрес, ОТБРОШЕН (узел остался hostname; проверь "+d.subStatePath()+")")
		missingPins = append(missingPins, h)
	}
	var resolvedNew map[string]string
	if len(missingPins) > 0 && len(d.cfg.Subscription.BootstrapDNS) > 0 {
		// P3 ре-ревью: резолв ТОЛЬКО по missing hostname'ам (без state-пинов) —
		// полный фид молотил бы резолверы и для уже запиненных узлов
		// (tickMu-wall до 5s × N при мёртвых резолверах).
		missingSet := map[string]bool{}
		for _, h := range missingPins {
			missingSet[h] = true
		}
		var missingNodes []subscribe.Node
		for i := range nodes {
			if missingSet[nodes[i].ServerHost] {
				missingNodes = append(missingNodes, nodes[i])
			}
		}
		boot, failed := subscribe.ResolveNodeHosts(missingNodes, d.cfg.Subscription.BootstrapDNS)
		bootPins := map[string]string{}
		for _, h := range missingPins {
			if ip, ok := boot[h]; ok && ip != "" {
				bootPins[h] = ip
			}
		}
		if len(bootPins) > 0 {
			if _, bootRejected := subscribe.PinResolvedServers(nodes, bootPins); len(bootRejected) > 0 {
				// bootstrap-ответы по построению IP — ветка защитная; хосты с
				// отброшенным пином остаются hostname (health-gate защитит)
				logger("subscribe: bootstrap-ответ не IP — отброшен: " + strings.Join(bootRejected, ", "))
			}
			resolvedNew = map[string]string{}
			for h, ip := range st.Resolved {
				// Яд из старого state (не-IP пин, root-подмена — P3 ре-ревью
				// d28ee5d2) в НОВЫЙ state не переезжает: валидные пины
				// переживают adopt, не-IP мусор — нет (в т.ч. устаревший яд
				// узла, которого в фиде больше нет).
				if net.ParseIP(ip) == nil {
					continue
				}
				resolvedNew[h] = ip
			}
			for h, ip := range bootPins {
				resolvedNew[h] = ip
			}
			logger(fmt.Sprintf("subscribe: bootstrap_dns резолвил hostname→IP (%d) — пины поедут в state при adopt/keep", len(bootPins)))
		}
		if len(failed) > 0 {
			logger("subscribe: bootstrap_dns не ответил: " + strings.Join(failed, ", "))
		}
		var stillMissing []string
		for _, h := range missingPins {
			if _, ok := bootPins[h]; !ok {
				stillMissing = append(stillMissing, h)
			}
		}
		missingPins = stillMissing
	}
	if len(missingPins) > 0 {
		sr.warnOnce(logger, "no-pin", "subscribe: hostname без пина и без резолва — остаются hostname в конфиге ("+
			strings.Join(missingPins, ", ")+"): state.Resolved пуст и bootstrap_dns не задан/не ответил — задай subscription.bootstrap_dns или выполни kgate subscribe update с ноутбука; health-gate защитит")
	}

	live, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		d.subscribeCycleFailed(logger, now, "живой конфиг "+d.cfg.Daemon.SingBoxConfig+" нечитаем: "+err.Error())
		return
	}
	// live-as-skeleton (ратифицировано): Merge берёт из скелета только
	// direct + структуру, passthrough переносит операторские аутбаунды
	// из того же live; fail-loud гейты (коллизия/безтеговый/дубль/пустой
	// member-список) НЕ ослабляются для авто-режима — отложить цикл.
	merged, res, err := subscribe.MergeLive(live, live, nodes, st.Nodes)
	if err != nil {
		d.subscribeCycleFailed(logger, now, "merge: "+err.Error())
		return
	}
	// DNS-POISON ИНВАРИАНТ (hotfix3, аддендум-4 TL): daemon-refresh —
	// поверхность «яд возвращается при каждом apply» (MergeLive несёт
	// dns-секцию скелета as-is; полевой инцидент 20.12: DoT 77.88.8.8:853
	// SNI dns.yandex.ru при серте *.dot.dns.yandex.net = x509 mismatch
	// каждого обмена = шторм health-проб). Санитизация: poison вырезается,
	// dns.final/ссылки → первый чистый апстрим; все-ядо секция = цикл
	// провален громко (шипить все-ядо = шторм без изменений).
	if clean, rep, perr := policy.SanitizeDNSPoison(merged); perr != nil {
		d.subscribeCycleFailed(logger, now, "dns-инвариант: "+perr.Error())
		return
	} else if rep.Poisoned() {
		merged = clean
		for _, l := range rep.LoudLines() {
			logger("subscribe refresh dns-инвариант: " + l)
		}
	}
	// отчёт passthrough громко логируется — третий прод-потребитель наряду
	// с deploy.Files и CLI apply (контракт «каждый Skipped громко
	// логируется»; прежний `_` терял факты сноса detour/чистки member и
	// потери правок по kgate-owned тегам). Kept — одной строкой (%q —
	// log-spoofing-гигиена, мр-10 W12b): на этом пути merged = direct +
	// узлы свежего фида + селектор (Merge берёт из «скелета»-live только
	// direct), операторские аутбаунды live — в т.ч. reality-out —
	// переносятся extras'ами (обычный Kept). Skipped с телом без изменений
	// (SkippedUnchanged — direct байт-в-байт из live-скелета) — агрегатной
	// строкой, per-tag «потеря» только для SkippedChanged: различающееся
	// тело кричало бы «потеря» на каждом цикле для рутинных тегов (мр-10
	// W12b-sec). Циклы с неизменным фид-хэшем до merge не доходят
	// (no-change гейт выше) — спама нет.
	if len(res.Kept) > 0 {
		logger(fmt.Sprintf("subscribe refresh: passthrough сохранил операторские аутбаунды (%d): %q", len(res.Kept), res.Kept))
	}
	if len(res.SkippedUnchanged) > 0 {
		logger(fmt.Sprintf("subscribe refresh: kgate-owned аутбаунды заменены штатно, тело живого без изменений (%d): %q", len(res.SkippedUnchanged), res.SkippedUnchanged))
	}
	for _, tg := range res.SkippedChanged() {
		logger(fmt.Sprintf("subscribe refresh: аутбаунд %q живого конфига kgate-owned — не перенесён (заменён свежим парсом/скелетом); ручная правка по этому тегу потеряна", tg))
	}
	for _, tg := range res.Detours {
		logger(fmt.Sprintf("subscribe refresh: у операторского аутбаунда %q снесён висячий detour (ссылка на убывший тег) — проверьте конфиг", tg))
	}
	for _, tg := range res.Members {
		logger(fmt.Sprintf("subscribe refresh: у операторского аутбаунда %q почищен member-список (умершие члены убраны) — проверьте конфиг", tg))
	}

	if d.intentDown() {
		// туннель явно выключен владельцем: фетч/парс/merge сделаны (ранняя
		// валидация фида), но движок не дёргаем
		sr.warnOnce(logger, "intentdown", "subscribe: intent=down (туннель выключен владельцем) — apply отложен, конфиг не тронут")
		st.LastAttempt = rfc3339(now)
		st.LastResult = "intent-down"
		d.subWriteState(logger, st)
		return
	}

	// проба ДО свопа — база матрицы было/стало (коммит 4; коммит 3 — фиксация)
	preTag, tagErr := finalTagOf(live)
	preV, preWhy := entryProbeInfra, "probe: route.final не найден"
	if tagErr == nil {
		preV, preWhy = d.subscribeProbe(preTag)
	}

	// .new → check (дисциплина applyGeneratedConfig: PATH демона не
	// гарантирует /opt/sbin — полный путь бинаря)
	tmp := d.cfg.Daemon.SingBoxConfig + ".new"
	if err := os.WriteFile(tmp, merged, 0600); err != nil {
		d.subscribeCycleFailed(logger, now, "запись "+tmp+": "+err.Error())
		return
	}
	check := d.shRun(shQuote(d.cfg.Daemon.SingBoxBin) + " check -c " + shQuote(tmp))
	if strings.HasPrefix(check, "ERR(") {
		os.Remove(tmp)
		d.subscribeCycleFailed(logger, now, "sing-box check отверг merged-конфиг: "+check)
		return
	}
	// бэкап прежнего конфига ДО свопа: источник отката, если краш случится
	// между rename и фиксацией состояния (в памяти cur есть, краш его теряет)
	if err := d.subWriteAtomic(d.cfg.Daemon.SingBoxConfig+".pre-refresh", live); err != nil {
		os.Remove(tmp)
		d.subscribeCycleFailed(logger, now, "бэкап pre-refresh: "+err.Error())
		return
	}
	if err := os.Rename(tmp, d.cfg.Daemon.SingBoxConfig); err != nil {
		os.Remove(tmp)
		d.subscribeCycleFailed(logger, now, "подмена конфига: "+err.Error())
		return
	}
	if err := d.subRestartEngine(logger); err != nil {
		// рестарт не подтверждён — конфиг возвращается (зеркало
		// fallbackTransportSwitch: НЕ ПОДТВЕРЖДЁННЫЙ рестарт не фиксируется);
		// ensure() следующего тика поднимет движок на откаченном конфиге
		if rberr := d.subRestoreBackup(live, logger); rberr != nil {
			logger("subscribe: ОТКАТ после несостоявшегося рестарта НЕ УДАЛСЯ: " + rberr.Error() + " — конфиг остался новым при мёртвом/старом движке, разберись руками")
		}
		d.subscribeCycleFailed(logger, now, "рестарт не подтверждён — откат на прежний конфиг: "+err.Error())
		return
	}
	// flap-контракт (прецедент entry-failover): свежий startedAt + 30s
	// markSelfToggle — иначе flapSelfHeal в окне прогрева примет Proxy0-вниз
	// за «веб-тумблер» и заглушит туннель
	d.markEngineStart(d.entryNow())
	d.markSelfToggle()

	sr.pending = &subSwapPending{
		finalTag:   preTag,
		preVerdict: preV,
		preDetail:  preWhy,
		nodes:      nodeTags(nodes),
		feedHash:   hash,
		feedFp:     fp,
		resolved:   resolvedNew,
	}
	logger(fmt.Sprintf("subscribe: конфиг подписки обновлён (%d узлов, URL %s) — движок перезапущен (recycle подтверждён), наблюдаю пробу egress %s",
		len(nodes), maskedSubURL(st.URL), preTag))
	d.conntrackRecycle(logger) // строка на recycle (v1.19.0 п.2, conntrack_obs.go)
}

// subscribeObserveTick — проба egress применённого конфига, матрица
// было/стало (ратифицирована TL 19.12):
//
//	green→green (2 подряд) → adopt;
//	green→red  — регрессия против прежнего состояния → ОТКАТ немедленно;
//	red→red / база неизвестна (off/infra до свопа) → СОХРАНИТЬ новый конфиг
//	с громким логом (кейс ротации HYST-058: старый конфиг auth-dead — откат
//	возвращал бы причину);
//	infra post-swap — окно наблюдения; за пределами окна — keep (check прошёл,
//	recycle подтверждён; откат по неопровержимой инфре = churn).
func (d *Daemon) subscribeObserveTick(logger func(string), now time.Time) {
	sr := d.subRF
	p := sr.pending
	if p.finalTag == "" {
		// merged всегда несёт селектор и route.final — пустой тег означает
		// нечитаемую форму конфига: наблюдение бессмысленно, конфиг оставлен
		// (check прошёл), громко
		sr.warnOnce(logger, "notag", "subscribe: route.final применённого конфига не опознан — проба egress невозможна, конфиг оставлен (проверь kgate verify)")
		d.subscribeRecordKept(logger, now, "kept-unverified")
		return
	}
	v, why := d.subscribeProbe(p.finalTag)
	p.ticks++
	switch v {
	case entryProbeAlive:
		p.greens++
		if p.greens >= subAdoptGreenStreak {
			logger("subscribe: проба egress зелёная " + fmt.Sprint(p.greens) + " раза подряд (" + why + ") — конфиг подписки подтверждён")
			d.subscribeRecordAdopt(logger, now)
		}
	case entryProbeDead:
		if p.preVerdict == entryProbeAlive {
			// green→red: прежний конфиг был жив, применённый мёртв —
			// регрессия фида, откат немедленно
			logger("subscribe: egress был жив ДО свопа, мёртв ПОСЛЕ (" + why + ") — регрессия применённого фида")
			d.subscribeRollback(logger, now, why)
			return
		}
		// red→red или база неизвестна (проба до свопа не ответила/тег не
		// нашёлся): регрессии НЕТ — прежний конфиг и сам был мёртв или
		// неверифицируем. Откат возвращал бы причину (кейс ротации) —
		// применённый фид сохраняется, громко.
		logger("subscribe: egress мёртв после свопа (" + why + "), проба до свопа: " + p.preDetail + " — регрессии нет, конфиг оставлен (кейс ротации: старый конфиг и есть причина красной пробы)")
		d.subscribeRecordKept(logger, now, "kept-degraded")
	case entryProbeInfra:
		if p.ticks >= subObserveDeadlineTicks {
			// канал наблюдения не ответил за всё окно: вердикта нет —
			// откат по неопровержимой инфре был бы churn (check прошёл,
			// recycle подтверждён); конфиг оставлен, громко
			sr.warnOnce(logger, "infra-window", "subscribe: канал наблюдения (clash API) не ответил за "+fmt.Sprint(subObserveDeadlineTicks)+" тиков — вердикта нет, конфиг оставлен (проверь kgate verify)")
			d.subscribeRecordKept(logger, now, "kept-unverified")
		}
		// else: ждём следующего тика в пределах окна
	}
}

// subscribeRecordAdopt — фиксация применённого фида: владельческие теги и
// хэш обновляются, счётчик неудач сброшен (пуш-первым был конфиг, состояние —
// только после подтверждённого здоровья).
func (d *Daemon) subscribeRecordAdopt(logger func(string), now time.Time) {
	sr := d.subRF
	p := sr.pending
	st, err := subscribe.ReadRouterState(d.subStatePath())
	if err != nil || st == nil {
		logger("subscribe: ОШИБКА фиксации adopt — состояние нечитаемо: " + fmt.Sprint(err))
		sr.pending = nil
		return
	}
	st.Nodes = p.nodes
	st.FeedHash = p.feedHash
	st.FeedFp = p.feedFp // отпечаток применённого ПОКОЛЕНИЯ (п.7) — только у подтверждённого adopt
	if p.resolved != nil {
		st.Resolved = p.resolved // новые bootstrap-пины применённого фида (subscribe-bootstrap)
	}
	st.FailStreak = 0
	sr.failStreak = 0
	st.LastAttempt = rfc3339(now)
	st.LastSuccess = rfc3339(now)
	st.LastResult = "adopted"
	d.subWriteState(logger, st)
	sr.pending = nil
}

// subscribeRecordKept — конфиг оставлен без подтверждения здоровья (infra-
// окно / неопознанный route.final): состояние ОБЯЗАНО отразить применённый
// фид (владение тегами = факт на диске, не вердикт пробы), счётчик неудач НЕ
// сбрасывается (подтверждения здоровья не было).
func (d *Daemon) subscribeRecordKept(logger func(string), now time.Time, result string) {
	sr := d.subRF
	p := sr.pending
	st, err := subscribe.ReadRouterState(d.subStatePath())
	if err != nil || st == nil {
		logger("subscribe: ОШИБКА фиксации keep — состояние нечитаемо: " + fmt.Sprint(err))
		sr.pending = nil
		return
	}
	st.Nodes = p.nodes
	st.FeedHash = p.feedHash
	st.FeedFp = p.feedFp // фид ФАКТИЧЕСКИ применён (keep = владение на диске, не вердикт пробы)
	if p.resolved != nil {
		st.Resolved = p.resolved // новые bootstrap-пины применённого фида (subscribe-bootstrap)
	}
	st.LastAttempt = rfc3339(now)
	st.LastResult = result
	d.subWriteState(logger, st)
	sr.pending = nil
}

// subscribeRollback — green→red (регрессия применённого фида): вернуть
// config.json.pre-refresh, перезапустить движок, громкий лог + fail_streak.
// Красная проба при мёртвой/неверифицируемой базе (red→red) сюда НЕ доходит —
// матрица сохраняет новый конфиг (кейс ротации).
func (d *Daemon) subscribeRollback(logger func(string), now time.Time, why string) {
	sr := d.subRF
	backup, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig + ".pre-refresh")
	if err != nil {
		// бэкап нечитаем — откатить нечем: применённый конфиг остаётся
		// (check прошёл, recycle подтверждён), громко и с fail_streak
		sr.warnOnce(logger, "nobackup", "subscribe: ОТКАТ НЕВОЗМОЖЕН (бэкап pre-refresh нечитаем: "+err.Error()+") — конфиг оставлен, разберись руками (kgate verify)")
		d.subscribeCycleFailed(logger, now, "откат невозможен: "+err.Error())
		sr.pending = nil
		return
	}
	if err := d.subWriteAtomic(d.cfg.Daemon.SingBoxConfig, backup); err != nil {
		logger("subscribe: ОТКАТ НЕ УДАЛСЯ (запись прежнего конфига): " + err.Error() + " — конфиг остался новым, разберись руками")
		d.subscribeCycleFailed(logger, now, "откат: запись прежнего конфига: "+err.Error())
		sr.pending = nil
		return
	}
	if err := d.subRestartEngine(logger); err != nil {
		logger("subscribe: ОТКАТ: рестарт на прежнем конфиге НЕ ПОДТВЕРЖДЁН: " + err.Error() + " — супервизор повторит на следующем тике (конфиг на диске уже прежний)")
	}
	logger("subscribe: ЗДОРОВЬЕ НЕ ПОДТВЕРЖДЕНО (" + why + ") — ОТКАТ на прежний конфиг, движок перезапускается")
	d.subscribeCycleFailed(logger, now, "health-gate: откат на прежний конфиг ("+why+")")
	sr.pending = nil
}

// subscribeCycleFailed — отложенный цикл: конфиг/движок не тронуты (или
// вернулись к прежним), fail_streak растёт (state + зеркало для бэкоффа),
// факт в состоянии. Формула бэкоффа — КОНТРАКТ: nextAttempt назначался при
// старте фетча со СТАРЫМ стриком (0), поэтому после первой неудачи он
// переназначается здесь — иначе пауза после 1-й неудачи была бы базовым
// интервалом без ×2 (P3-1 фикс-волны 19.12).
func (d *Daemon) subscribeCycleFailed(logger func(string), now time.Time, why string) {
	d.subRF.failStreak++
	d.subRF.nextAttempt = d.subNextAttempt(now)
	st, err := subscribe.ReadRouterState(d.subStatePath())
	if err == nil && st != nil {
		st.FailStreak = d.subRF.failStreak
		st.LastAttempt = rfc3339(now)
		st.LastResult = "failed"
		d.subWriteState(logger, st)
	}
	logger(fmt.Sprintf("subscribe: цикл отложен (%s) — следующая плановая попытка через %v", why, d.subRF.nextAttempt.Sub(now)))
}

// subscribeDivergedCycle — вердикт конвергенции «выдача не сошлась» (п.7,
// b587fe0d): тело НЕ применялось (в tick до applyCycle не доходит), живой
// конфиг и движок не тронуты — СТАРОЕ ПОКОЛЕНИЕ активно, FeedFp/FeedHash
// state отражают именно его. Пары расхождения считаются ПОДРЯД: backoff
// между парами subDivergedPairGap; после subDivergedMaxPairs громкий
// статус feed=divergent(since, attempts) фиксируется в состоянии
// (`kgate subscribe status` читает его с роутера) и цикл уходит в обычный
// fail-backoff — retry-until-stable ЗАПРЕЩЁН (Security 5ead0d7f: расхождение
// = вердикт «подозревай ротацию, спроси выдачу», а не повод долбить CDN).
func (d *Daemon) subscribeDivergedCycle(logger func(string), now time.Time, de *subscribe.FeedDivergedError) {
	sr := d.subRF
	if sr.divergedSince.IsZero() {
		sr.divergedSince = now
	}
	sr.divergedPairs++
	hint := fmt.Sprintf(", следующая пара через %v", subDivergedPairGap)
	if sr.divergedPairs >= subDivergedMaxPairs {
		hint = fmt.Sprintf(", лимит пар %d исчерпан — feed=divergent с %s; уход в backoff, НЕТ retry-until-stable",
			subDivergedMaxPairs, rfc3339(sr.divergedSince))
	}
	// ГРОМКО и в каждой паре (не warnOnce): окно ротации — именно то время,
	// когда оператор смотрит в статус; fp — хэши, секретов не несут.
	logger(fmt.Sprintf("subscribe: выдача не сошлась (пара #%d за %v: %s ≠ %s) — поколение НЕ применено, старое активно; подозревай ротацию у провайдера — вопрос выдаче: была ли ротация%s",
		sr.divergedPairs, de.Gap, de.FPFirst, de.FPSecond, hint))
	st, err := subscribe.ReadRouterState(d.subStatePath())
	if err != nil || st == nil {
		// без состояния фиксировать некуда (bootstrap-режим уже громчит на
		// своём пути); вердикт всё равно не применяет
		return
	}
	st.DivergedSince = rfc3339(sr.divergedSince)
	st.DivergedPairs = sr.divergedPairs
	st.LastAttempt = rfc3339(now)
	st.LastResult = "divergent"
	if sr.divergedPairs >= subDivergedMaxPairs {
		sr.failStreak++
		st.FailStreak = sr.failStreak
		sr.nextAttempt = d.subNextAttempt(now)
	} else {
		sr.nextAttempt = now.Add(subDivergedPairGap)
	}
	d.subWriteState(logger, st)
}

// subRestartEngine — верифицированный recycle движка (mgr.restart: старый
// pid → новый живой pid, stability-окно, 1 ретрай). Сеам — тестам.
func (d *Daemon) subRestartEngine(logger func(string)) error {
	if d.subRestartFn != nil {
		d.subRF.restarts++
		return d.subRestartFn()
	}
	if d.mgr == nil {
		return fmt.Errorf("procManager не сконструирован")
	}
	return d.mgr.restart(d.mgr.procs[0])
}

// subRestoreBackup — возврат прежнего конфига на диск (атомарно).
func (d *Daemon) subRestoreBackup(live []byte, logger func(string)) error {
	if err := d.subWriteAtomic(d.cfg.Daemon.SingBoxConfig, live); err != nil {
		return err
	}
	logger("subscribe: прежний конфиг возвращён на диск")
	return nil
}

// subWriteState — best-effort запись состояния: провал записи громкий, но
// не валит вердикт (конфиг уже применён — состояние догоняет факт).
func (d *Daemon) subWriteState(logger func(string), st *subscribe.RouterState) {
	if err := subscribe.WriteRouterState(d.subStatePath(), st); err != nil {
		logger("subscribe: ОШИБКА записи состояния " + d.subStatePath() + ": " + err.Error())
	}
}

// subWriteAtomic — атомарная запись файла рядом с конфигом (.new 0600
// O_EXCL|O_NOFOLLOW + rename; общий харденинг writeConfigAtomic, но с
// произвольным именем — бэкап pre-refresh / возврат прежнего конфига).
func (d *Daemon) subWriteAtomic(path string, b []byte) error {
	tmp := path + ".new"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	// O_NOFOLLOW — заявленная дисциплина writeConfigAtomic: tmp в общем
	// каталоге /opt/etc/sing-box, симлинк-подмена = запись конфига/бэкапа
	// в чужой файл (P3-2 фикс-волны 19.12: флаг доставлен, не только текст)
	tf, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("создание %s: %w", tmp, err)
	}
	_, werr := tf.Write(b)
	cerr := tf.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp)
		if werr != nil {
			return fmt.Errorf("запись %s: %w", tmp, werr)
		}
		return fmt.Errorf("закрытие %s: %w", tmp, cerr)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("подмена %s: %w", path, err)
	}
	return nil
}

// subscribeProbe — одна проба egress через clash API по тегу route.final:
// GET {base}/proxies/<PathEscape(tag)>/delay?timeout=5000&url=gstatic-204 —
// механика и билдер URL ОБЩИЕ с entryProbe (probeDelayURL, entry_failover.go),
// параметризованная тегом: в подписочном доме final = sub-proxy (селектор),
// в статичном — hy2-out. Кеш отвечающего bind'а — свой (sr.probeEP), чтобы не
// трогать кеш фейловера. Классификация вердиктов идентична entryProbe
// (503/504 = смерть; 401/404/транспорт = инфра).
func (d *Daemon) subscribeProbe(tag string) (entryProbeVerdict, string) {
	eps := d.entryProbeEndpointList()
	sr := d.subRF
	if len(eps) == 0 {
		return entryProbeInfra, "probe: список clash-endpoint'ов пуст"
	}
	timeout := entryProbeTimeout
	if d.entryProbeTimeout > 0 {
		timeout = d.entryProbeTimeout // тесты: короткий таймаут
	}
	get := d.entryProbeGet
	if get == nil {
		get = prodProbeGet
	}
	order := make([]string, 0, len(eps))
	if sr.probeEP != "" {
		order = append(order, sr.probeEP)
	}
	for _, ep := range eps {
		if ep != sr.probeEP {
			order = append(order, ep)
		}
	}
	var lastErr error
	for _, ep := range order {
		// билдер ОБЩИЙ с entryProbe (микро-волна-2 P2): PathEscape тега
		// (пробелы в подписочном route.final экранируются и доезжают;
		// слэш-теги — волна-5: fail-closed барьером билдера ДО HTTP —
		// traversal-канон, узлы подписки с «/» в имени переименовывать;
		// раньше экран спасал только от 404) + барьеры dot/%2e-сегментов
		// (теги «..»/«%2e%2e» не отправляются вовсе)
		target, barrier := probeDelayURL(ep, tag)
		if barrier != "" {
			return entryProbeInfra, barrier
		}
		status, b, err := get(target, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		sr.probeEP = ep
		if status == http.StatusUnauthorized || status == http.StatusNotFound {
			return entryProbeInfra, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		if status == http.StatusGatewayTimeout || status == http.StatusServiceUnavailable {
			// 504 «Timeout» / 503 «error in the delay test» — задокументированные
			// отказы delay-теста sing-box: канал жив, egress мёртв (поле 17.12)
			return entryProbeDead, "probe: HTTP " + fmt.Sprint(status) + ": " + truncateForLog(string(b))
		}
		if status != http.StatusOK {
			return entryProbeInfra, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		var r struct {
			Delay   int    `json:"delay"`
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &r) != nil {
			return entryProbeDead, "probe: не-JSON ответ: " + truncateForLog(string(b))
		}
		if r.Delay > 0 {
			return entryProbeAlive, "delay=" + fmt.Sprint(r.Delay) + "ms"
		}
		if r.Message != "" {
			return entryProbeDead, "probe: " + r.Message
		}
		return entryProbeDead, "probe: пустой ответ без delay: " + truncateForLog(string(b))
	}
	sr.probeEP = ""
	if lastErr == nil {
		lastErr = fmt.Errorf("нет endpoint'ов для пробы")
	}
	return entryProbeInfra, "probe: " + lastErr.Error()
}

// prodProbeGet — прод-реализация get-сеама пробы (HTTP GET с таймаутом,
// тело ≤4KB); вынесена, чтобы subscribeProbe не дублировал замыкание.
func prodProbeGet(u string, t time.Duration) (int, []byte, error) {
	client := &http.Client{Timeout: t}
	resp, err := client.Get(u)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := readAllLimited(resp.Body, 4096)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// finalTagOf — тег пробы: route.final конфига (в подписочном доме sub-proxy;
// configgen не хардкодит туннельный тег — configgen.go:146-151). Пусто/битый
// JSON = ошибка: пробить egress нечем.
func finalTagOf(cfg []byte) (string, error) {
	var c struct {
		Route struct {
			Final string `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfg, &c); err != nil {
		return "", fmt.Errorf("живой конфиг: %w", err)
	}
	if c.Route.Final == "" {
		return "", fmt.Errorf("в конфиге нет route.final — тег пробы egress не определить")
	}
	return c.Route.Final, nil
}

// maskedSubURL — делегат к единой реализации в subscribe (P1-1 фикс-волны
// 19.12: одна маска для логов демона И сообщений subscribe; у подписочных
// URL ТОКЕН живёт в пути (/sub/<SUBID>) — путь не печатается вовсе).
func maskedSubURL(raw string) string { return subscribe.MaskedURL(raw) }

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func nodeTags(nodes []subscribe.Node) []string {
	tags := make([]string, len(nodes))
	for i, n := range nodes {
		tags[i] = n.Tag
	}
	return tags
}
