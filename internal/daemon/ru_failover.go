package daemon

// ru_failover — RU-FAILOVER v1.18.4 (кандидат b5ca5061, поле 20.12/21.12):
// автоматический перевод RU-трафика с прямого пути провайдера на failover-цель
// при ПОДТВЕРЖДЁННОЙ смерти прямого пути и возврат при оздоровлении.
//
// Полевая фактура: провайдер CGNAT-блэкхолит RU-направление (ya.ru
// direct-by-IP = 000/10s таймаут, замеры 21.12) при живом туннеле — весь
// RU-сегмент browsing-а владельца мёртв. RU-правило (geosite-ru + RU-IP →
// direct) — design-intent; демон дополняет его отказоустойчивостью: смерть
// прямого пути подтверждается пробой, рендер переворачивается на верхнем
// уровне (поверхность configgen, паттерн poison-guard — без ndm-хирургии).
//
// АРХИТЕКТУРА ЦЕПИ (коррекция MAIN 21.12, полный контекст hysteria):
// туннель kgate = RU-ВХОД (hysteria RU-фронт 176.109.101.84, hy2+vless) +
// ИНОСТРАННЫЙ ВЫХОД (AWG mesh → NL). RU→direct введён 15.12 осознанно:
// Yandex режет TLS с NL-выходов. Цели флипа — ДВЕ:
//
//   - INTERIM: селектор подписки sub-proxy (NL-выход) — восстанавливает весь
//     RU-кроме-Яндекса немедленно, экстренная мера;
//   - ПОЛНАЯ: выделенный RU-EXIT outbound (тег ru-exit) из yaml-декларации
//     subscription.ru_exit.uri — hysteria-механизм _ru-пиннутых кред
//     (ADR-0026 §10: юзер с суффиксом _ru → server-side direct-out = трафик
//     выходит С РУ-АДРЕСА сервера) — чинит даже Яндекса. Креду выдаёт
//     hysteria-проект (server-side); kgate-сторона: outbound рендерится из
//     декларации на каждом рендере (идемпотентно, тег kgate-generated), при
//     появлении креды всё заработает конфигом.
//
// РЕПОИНТ ПО HEALTH: preference цели — ru-exit (задекларирован + delay-проба
// clash API зелёная), иначе sub-proxy (есть в живом конфиге), иначе цели нет
// (громкая строка, рендер не меняется). Пока RU-FAILOVER=ON, цель
// пере-разрешается каждые ruRetargetRounds раундов: ru-exit деградировал
// (3 красных) → откат на sub-proxy; оздоровел (2 зелёных) → повышение до
// ru-exit — каждая смена цели = ререндер (fail-closed apply).
//
// ПРОБА: чистый TCP-dial 77.88.55.242:443 (пиновый IP ya.ru, static_a)
// напрямую с роутера, short timeout 3s, интервал 5s. БЕЗ ndmc — бюджет ndm
// не тратится (новая поверхность не добавляет ни одного ndm-вызова). Dial
// БЕЗ bind'а источника: source-unspecified lookup не матчит
// source-constrained ip-rule таблицы 5401 (tun-матрица) — соединение уходит
// по main-таблице дефолтом в WAN и меряет РОВНО прямой путь провайдера.
// Route-pin'ы туннельных endpoint'ов на цель не влияют (цель — не endpoint).
//
// ГИСТЕРЕЗИС (асимметричный, анти-дребезг): 3 подряд неудачи → RU-FAILOVER=ON
// (~15s подтверждённой смерти); 10 подряд успехов → OFF (~50s подтверждённого
// оздоровления). Встречный результат сбрасывает счётчик противоположного
// плеча.
//
// СОСТОЯНИЕ БЕЗ ФАЙЛА (философия poison-guard): on/fails/oks/target живут в
// памяти демона; на старте состояние OFF и re-деривится пробами
// (self-healing: мёртвый direct переоткрывается за 3 пробы, ререндер
// переводит RU-класс на failover-цель). Никакой окаменевшей деградации и
// никакого износа flash.
//
// ФЛИП — РЕНДЕР-УРОВЕНЬ: geo-правила гранул split:geo + ru:direct
// (geosite-category-ru / geoip-ru) при ON целятся в failover-цель вместо
// direct (форма tunGranuleRules — точечная замена outbound'а гео-ветки;
// не-geo части гранулы и прочие оси не трогаются). Флип вызывает
// ререндер+push (тот же reconciler tunTick: check → swap → restart, apply
// fail-closed) ПОД tickMu — сериализация с супервизорным тиком; после
// SIGTERM мутаций нет (гейт stopping, паттерн supervisorTick).
//
// Громкие строки (префикс вербатим дизайна, цель честная — коррекция MAIN):
//
//	RU-FAILOVER: direct мёртв (3 пробы) — RU-трафик переведён в туннель (цель: sub-proxy)
//	RU-FAILOVER: direct восстановлен (10 проб) — возврат на direct
//
// ИЗВЕСТНОЕ ОГРАНИЧЕНИЕ (scope-граница v1.18.4, НЕ забытый кейс): сервисы
// Яндекса недоступны на direct (CGNAT-блэкхол) и через interim-цель sub-proxy
// (Yandex режет TLS с NL-выходов, замер 20.12) — их чинит ТОЛЬКО полная цель
// ru-exit (креда ждёт слова владельца на инфра-мутацию). Документировано в
// docs/admin/segments-and-policies.md.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"kgate/internal/subscribe"
)

// Ратифицированные параметры пробы/гистерезиса (дизайн v1.18.4).
const (
	// ruProbeAddr — пиновый IP ya.ru (static_a), TCP:443. Смена = константа +
	// тесты завязаны на поле.
	ruProbeAddr = "77.88.55.242:443"
	// ruProbeTimeout — короткий таймаут одной пробы (прямая смерть
	// провайдера — 10s+ тишины; 3s достаточно для вердикта).
	ruProbeTimeout = 3 * time.Second
	// ruProbeInterval — период пробы.
	ruProbeInterval = 5 * time.Second
	// ruFailThreshold — подряд неудач → RU-FAILOVER=ON (~15s). Тот же порог
	// — откат цели с ru-exit на interim при деградации ru-exit.
	ruFailThreshold = 3
	// ruOkThreshold — подряд успехов → OFF (~50s; асимметрия против
	// дребезга на болтающемся direct).
	ruOkThreshold = 10
)

// Цели флипа (коррекция MAIN 21.12).
const (
	// ruExitTag — канонический тег ru-exit outbound (kgate-generated из
	// subscription.ru_exit.uri; ПОЛНАЯ цель: RU-адрес выхода — чинит и
	// Яндекса). Единственный эмиттер — augmentRUExitOutbound.
	ruExitTag = "ru-exit"
	// ruFlipInterimTag — interim-цель: селектор подписки (NL-выход — весь RU
	// кроме Яндекса). Тег — ТОТ ЖЕ, что subscribe.selectorTag (единственный
	// источник там, константа unexported): эквивалентность пинится тестом
	// TestRUFailover_InterimTagMatchesSubscribeSelector — расхождение = красная
	// сюита (переименование тега селектора в subscribe молча ломало бы цель
	// флипа — недопустимо).
	ruFlipInterimTag = "sub-proxy"
	// ruRetargetRounds — период пере-разрешения цели в эпизоде ON
	// (репоинт по health: раунды монитора × 5s; 12 = ~1 мин).
	ruRetargetRounds = 12
	// ruHealthUpStreak — зелёных delay-проб ru-exit подряд → повышение цели
	// до ru-exit (анти-дребезг подъёма).
	ruHealthUpStreak = 2
)

// Словарь статуса (Status.RUMode, bookkeeping).
const (
	ruModeDirect = "direct"          // RU-ось рендерится как прежде (direct)
	ruModeTunnel = "failover-tunnel" // RU-FAILOVER=ON с валидной целью: RU-класс на failover-цели
	ruModeAbsent = "—"               // легаси/нет tun-секции — поверхности RU-оси нет
	// ruModeRuNode — v1.18.10 (семья b83f0d40): `kgate ru` включен + непустой
	// exit_devices — перечисленные устройства реально едут RU через ru-exit.
	// Значение добавлено в словарь: пре-1.18.10 клиент его не печатал, но
	// ru_mode в статусе только bookkeeping (panel-карточки поле не рендерят).
	ruModeRuNode = "ru-node"
)

// ruFailoverMonitor — пробник + счётчики гистерезиса + цель флипа + триггер
// ререндера. Собственный тикер (ruProbeInterval), НЕ супервизорный 15s:
// пороги заданы в пробах (3×5s / 10×5s). Единственный писатель состояния —
// горутина run() (паттерн dnsHealthMonitor: пробная фаза без mu, запись под
// mu; читатели — onState/targetLocked).
type ruFailoverMonitor struct {
	mu      sync.Mutex
	on      bool   // RU-FAILOVER: false = direct (render как прежде)
	target  string // цель флипа эпизода ("" = цели нет — рендер не меняется)
	fails   int    // подряд неудач (плечо OFF→ON; также порог отката ru-exit)
	oks     int    // подряд успехов (плечо ON→OFF)
	rounds  int    // всего проб с начала эпизода ON (расписание пере-разрешения)
	ruRed   int    // подряд красных delay-проб ru-exit в эпизоде
	ruGreen int    // подряд зелёных delay-проб ru-exit в эпизоде

	stopCh   chan struct{}
	stopOnce sync.Once

	// сеамы (nil в проде = прод-реализация; тесты подменяют): dial пробы
	// прямого пути, resolver цели флипа при ON (прод — d.ruFlipResolve),
	// interim-резолв для отката цели (прод — d.ruInterimResolve), delay-проба
	// ru-exit (nil = декларации нет — пробовать нечего), ререндер (прод —
	// d.ruRerender под tickMu), логгер.
	dialFn    func(addr string, timeout time.Duration) error
	resolveFn func(logger func(string)) string
	interimFn func(logger func(string)) string
	healthFn  func() bool
	logger    func(string)
	rerender  func()
	// warmFn — волна-Е E5 (KN-1810): движок/машина в окне прогрева после
	// бута/свопа. nil = гейта нет (прямые сборки в тестах — поведение
	// байт-в-байт прежнее). Красный dial в окне — СЕРАЯ ЗОНА: раунд
	// замораживается целиком (rounds не тикают — расписание ре-таргета не
	// сдвигается «в никуда», счётчики не двигаются), флипа OFF→ON нет;
	// зелёный dial считается обычным шагом (возврат/подъём цели не
	// задерживаются без нужды). Ре-таргет по health (delay-проба идёт через
	// тот же прогревающийся движок) в окне тоже спит. За окном пороги 3/10 —
	// прежние (steady-детекция не ослаблена).
	warmFn         func() bool
	warmLoggedOnce bool
}

// inWarm — флаг прогрева (nil-seam = никогда не прогрет).
func (m *ruFailoverMonitor) inWarm() bool { return m.warmFn != nil && m.warmFn() }

// prodRUProbeDial — прод-проба: чистый TCP-dial (успех = путь жив, отказ =
// таймаут/RST/недоступен). Комментарий о политике маршрутизации — в шапке
// файла (source-unspecified → main-таблица → WAN).
func prodRUProbeDial(addr string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	return c.Close()
}

// step — один результат пробы через счётчики (асимметричный гистерезис).
// Возвращает факт флипа и глубину плеча, вызвавшего его (для вербатим-строки:
// на дефолтных порогах — 3 и 10). Встречный результат обнуляет противоположное
// плечо; состоявшийся флип обнуляет своё плечо (новая серия для следующего
// перехода).
func (m *ruFailoverMonitor) step(ok bool) (flipped bool, streak int) {
	if ok {
		m.fails = 0
		m.oks++
		if m.on && m.oks >= ruOkThreshold {
			m.on = false
			streak = ruOkThreshold
			m.oks = 0
			return true, streak
		}
		return false, 0
	}
	m.oks = 0
	m.fails++
	if !m.on && m.fails >= ruFailThreshold {
		m.on = true
		streak = ruFailThreshold
		m.fails = 0
		return true, streak
	}
	return false, 0
}

// onState — чтение флип-гейта (nil-монитор трактуется вызывающим как OFF).
func (m *ruFailoverMonitor) onState() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.on
}

// targetLocked — цель флипа эпизода ("" = нет цели/монитор OFF).
func (m *ruFailoverMonitor) targetLocked() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.target
}

// probeRound — одна проба прямого пути → счётчики → флип/пере-разрешение
// цели → громкая строка → ререндер. Под mu: и запись состояния, и вызов
// logger/rerender — смена состояния обязана доезжать до рендера до следующей
// пробы (горутина одна, mu защищает только читателей onState/targetLocked).
func (m *ruFailoverMonitor) probeRound() {
	dial := m.dialFn
	if dial == nil {
		dial = prodRUProbeDial
	}
	err := dial(ruProbeAddr, ruProbeTimeout)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil && m.inWarm() {
		// E5/KN-1810 серая зона: раунд замораживается ЦЕЛИКОМ (rounds не
		// тикают, счётчики не двигаются) — «3 подряд неудачи» на
		// прогревающейся ноге ещё не отказ прямого пути.
		if !m.warmLoggedOnce {
			m.logLocked("RU-FAILOVER: машина в окне прогрева (KN-1810) — красная проба прямого пути не считается в порог, раунд заморожен; пороги включатся после прогрева")
			m.warmLoggedOnce = true
		}
		return
	}
	m.warmLoggedOnce = false // зелёная/за-окном проба пере-вооружает гремучесть
	m.rounds++
	flipped, streak := m.step(err == nil)
	if flipped {
		m.onFlipLocked(streak)
		return
	}
	// эпизод ON: пере-разрешение цели по health (репоинт) по расписанию
	if m.on && m.healthFn != nil && m.rounds%ruRetargetRounds == 0 && !m.inWarm() {
		m.retargetLocked() // в окне прогрева delay-проба через движок — та же серая зона
	}
}

// onFlipLocked — громкая строка + резолв цели + ререндер при флипе (под mu).
func (m *ruFailoverMonitor) onFlipLocked(streak int) {
	if m.on {
		// OFF→ON: новая серия для отката/повышения цели
		m.rounds = 0
		m.ruRed, m.ruGreen = 0, 0
		m.target = ""
		if m.resolveFn != nil {
			m.target = m.resolveFn(m.logger)
		}
		var line string
		if m.target != "" {
			line = fmt.Sprintf("RU-FAILOVER: direct мёртв (%d %s) — RU-трафик переведён в туннель (цель: %s)",
				streak, ruProbePlural(streak), m.target)
		} else {
			line = fmt.Sprintf("RU-FAILOVER: direct мёртв (%d %s) — цели флипа нет (режим off или учётка не задана) — рендер не меняется",
				streak, ruProbePlural(streak))
		}
		m.logLocked(line)
	} else {
		// ON→OFF: сброс эпизода, вербатим возврата
		m.target = ""
		m.rounds, m.ruRed, m.ruGreen = 0, 0, 0
		m.logLocked(fmt.Sprintf("RU-FAILOVER: direct восстановлен (%d %s) — возврат на direct",
			streak, ruProbePlural(streak)))
	}
	if m.rerender != nil {
		m.rerender()
	}
}

// retargetLocked — РЕПОИНТ ПО HEALTH в эпизоде ON: delay-проба ru-exit по
// расписанию ruRetargetRounds (healthFn nil = декларации нет — пробовать
// нечего, interim и так максимум); деградация (ruFailThreshold красных) →
// откат цели на interim; оздоровление (ruHealthUpStreak зелёных) → повышение
// до ru-exit. Смена цели = ререндер (fail-closed apply).
func (m *ruFailoverMonitor) retargetLocked() {
	// Решение TL (v1.18.5): репоинт жив только при назначенной цели — в off
	// (пустой резолв) повышение до ru-exit по зелёной delay-пробе запрещено,
	// иначе мёртвый direct поднимал бы цель без продуктового режима.
	// Инвариант: цель монитора и рендер согласованы — пустой резолв значит
	// «off», и никакая проба не возвращает автоматику; включение цели
	// возможно только продуктовым on (kgate route ru auto|ru-node).
	if m.healthFn == nil || m.target == "" {
		return
	}
	if !m.healthFn() {
		m.ruGreen = 0
		m.ruRed++
		if m.target == ruExitTag && m.ruRed >= ruFailThreshold {
			m.ruRed = 0
			m.retargetLockedDown()
		}
		return
	}
	m.ruRed = 0
	m.ruGreen++
	if m.target != ruExitTag && m.ruGreen >= ruHealthUpStreak {
		m.ruGreen = 0
		m.retargetLockedUp()
	}
}

// retargetLockedUp/Down — смена цели с громкой строкой + ререндер (под mu).
func (m *ruFailoverMonitor) retargetLockedUp() {
	m.logLocked("RU-FAILOVER: ru-exit оздоровел (" + strconv.Itoa(ruHealthUpStreak) + " зелёных delay-пробы) — цель флипа повышена до " + ruExitTag + " (RU-адрес выхода; чинит и Яндекса)")
	m.target = ruExitTag
	m.rerenderLocked()
}

func (m *ruFailoverMonitor) retargetLockedDown() {
	next := ""
	if m.interimFn != nil {
		next = m.interimFn(m.logger)
	}
	if next != "" {
		m.logLocked("RU-FAILOVER: ru-exit деградировал (" + strconv.Itoa(ruFailThreshold) + " красных delay-проб) — цель флипа откатилась на " + next)
		m.target = next
		m.rerenderLocked() // рендер меняется только при реальной смене цели
	} else {
		// NL-откат погашен (решение TL): цель и рендер остаются на ru-exit
		m.logLocked("RU-FAILOVER: ru-exit деградировал (" + strconv.Itoa(ruFailThreshold) + " красных delay-проб) — замены нет, цель остаётся ru-exit, рендер не меняется")
	}
}

// rerenderLocked — триггер ререндера (nil-safe).
func (m *ruFailoverMonitor) rerenderLocked() {
	if m.rerender != nil {
		m.rerender()
	}
}

// logLocked — логгер под mu (nil-safe: прямая сборка в тестах без logger).
func (m *ruFailoverMonitor) logLocked(line string) {
	if m.logger != nil {
		m.logger(line)
	}
}

// ruProbePlural — русская plural-форма «проба» для счётчика в громкой строке
// (1 проба / 2-4 пробы / 5+ проб, с исключениями 11-14). На дефолтных порогах
// даёт вербатим дизайна: «3 пробы», «10 проб».
func ruProbePlural(n int) string {
	n10, n100 := n%10, n%100
	switch {
	case n10 == 1 && n100 != 11:
		return "проба"
	case n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14):
		return "пробы"
	default:
		return "проб"
	}
}

// run — цикл монитора: первая проба сразу (re-деривация состояния на старте:
// мёртвый direct переоткрывается за 3 пробы, ререндер уходит под tickMu),
// далее по ruProbeInterval (паттерн dnsHealthMonitor.run).
func (m *ruFailoverMonitor) run() {
	m.probeRound()
	t := time.NewTicker(ruProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.probeRound()
		}
	}
}

// stop — останов цикла (идущая проба доезжает естественно; ререндер после
// останова отсечён гейтом stopping у ruRerender — gracefulRestore).
func (m *ruFailoverMonitor) stop() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

// ruFailoverStart — старт монитора RU-FAILOVER (v1.18.4): только при непустой
// tun-секции (поверхность флипа — рендер матрицы; в fallback/легаси RU-оси
// нет — поведение байт-в-байт). Вызывается из Run ПОСЛЕ стартового tunTick и
// запуска тикера: флип-ререндер всегда сериализуется tickMu против живого
// reconciler-цикла (стартовый tunTick не конкурент — он до старта горутины).
// Задекларированный ru_exit.uri валидируется парсером подписки СРАЗУ
// (fail-loud при старте — не молчаливый отказ на первом эпизоде).
func (d *Daemon) ruFailoverStart(logger func(string)) {
	if len(d.cfg.Tun.Segments) == 0 {
		return
	}
	if uri := d.cfg.Subscription.RUExit.URI; uri != "" {
		if _, err := subscribe.Parse([]byte(uri)); err != nil {
			logger(fmt.Sprintf("ru-failover: FAIL-LOUD: subscription.ru_exit.uri не парсится (%v) — ru-exit outbound рендериться не будет, цель флипа уйдёт в interim; почини декларацию", err))
		}
	}
	m := &ruFailoverMonitor{logger: logger, stopCh: make(chan struct{})}
	m.warmFn = d.engineWarm // E5/KN-1810: серая зона прогрева (см. поле struct'а)
	m.dialFn = d.ruDialFn()
	m.resolveFn = func(lg func(string)) string { return d.ruFlipResolve(lg) }
	m.interimFn = func(lg func(string)) string { return d.ruInterimResolve(lg) }
	if d.cfg.Subscription.RUExit.URI != "" {
		m.healthFn = func() bool { return d.ruExitHealthy() } // репоинт по health — только при задекларированном ru-exit
	}
	m.rerender = func() { d.ruRerender(logger) }
	d.ruFO = m
	go m.run()
	logger(fmt.Sprintf("ru-failover: монитор стартовал (проба прямого пути — набор целей ya.ru TLS 77.88.55.242:443 + lenta.ru TLS с привязкой к живому не-VPN интерфейсу, один TCP порт — не здоровье; timeout %v, интервал %v; пороги: %d подряд неудач → failover, %d подряд успехов → direct; цель: ru-exit по health | %s | без цели; состояние re-деривится пробами — без файла)", ruProbeTimeout, ruProbeInterval, ruFailThreshold, ruOkThreshold, ruFlipInterimTag))
}

// ruRerender — ререндер+push конфига при флипе/смене цели: тот же reconciler
// tunTick (resolveTunSegments → генерация → sing-box check → атомарный swap →
// restart с подтверждением recycle; apply fail-closed — отказ НЕ трогает
// живой конфиг). Под tickMu: сериализация с супервизорным тиком и
// verifySupervisor. Гейт stopping дважды (до и после взятия tickMu) —
// паттерн supervisorTick: после SIGTERM мутаций нет (gracefulRestore ждёт
// tickMu, потом восстанавливает direct-форму — ререндер поверх restore
// недопустим).
func (d *Daemon) ruRerender(logger func(string)) {
	if d.stopping.Load() {
		return
	}
	d.tickMu.Lock()
	defer d.tickMu.Unlock()
	if d.stopping.Load() {
		return // сигнал пришёл, пока ждали tickMu
	}
	d.tunTick(logger)
}

// ruModeStatusField — словарь Status.RUMode: отражает РЕАЛЬНУЮ effective-
// конфигурацию RU-оси, а не только эпизод монитора (fix v1.18.10, семья
// b83f0d40 — поле 23.12: `kgate status` ru_mode: direct при «kgate ru
// включен»). Источник истины — живой d.cfg.Subscription.RUExit (handler
// /api/v1/ru синхронизирует Enabled/ExitDevices в памяти и в yaml на
// каждый apply; статуса-кэша на CLI-side нет, kgate ru и status читают
// один демон). Словарь:
//   - «—»                — nil-монитор: tun-секции нет, поверхности RU-оси нет;
//   - «failover-tunnel»  — эпизод монитора ON с валидной целью (рендер
//     перевернут живыми пробами — сильнее декларации, приоритет);
//   - «ru-node»          — ru on + непустой exit_devices: декларированный
//     per-device RU-EXIT v1.18.8 реально несёт устройства через ru-exit;
//   - «direct»           — ru off (детерминированный direct) ИЛИ ru on с
//     пустым exit_devices (v1.18.8: on ≡ off по поверхности правил —
//     честно «direct», узел при этом виден в kgate ru).
func (d *Daemon) ruModeStatusField() string {
	if d.ruFO == nil {
		return ruModeAbsent
	}
	if d.ruFO.onState() && d.ruFO.targetLocked() != "" {
		return ruModeTunnel
	}
	if d.cfg != nil && d.cfg.Subscription.RUExit.Enabled &&
		len(d.cfg.Subscription.RUExit.ExitDevices) > 0 {
		return ruModeRuNode
	}
	return ruModeDirect
}

// ---- цель флипа: резолв по режиму + аугментация ru-exit outbound ----
// ruFlipResolve — решение TL v1.18.5: off гасит автоматику, on держит ru-exit.
func (d *Daemon) ruFlipResolve(logger func(string)) string {
	// Решение TL (v1.18.5, семантика владельца): RU-FAILOVER в off глошится —
	// off = детерминированный direct, automatic цель не назначается; прямой
	// путь мёртв → громкий reject на рендере (tun_apply), не молча ru-exit.
	if d.cfg == nil || !d.cfg.Subscription.RUExit.Enabled {
		logger("RU-FAILOVER: погашен режимом off — direct детерминирован, цели не назначаю (direct мёртв → reject; включите kgate route ru auto|ru-node)")
		return ""
	}
	// on: цель всегда ru-exit — учётка обязательна (пустая = громкий отказ
	// ruFlipForced), sub-proxy/NL недостижимы: тег ru-exit ставится тем же
	// тиком (augment до резолва), валидацию против скелета держит
	// ruFlipTagFor (apply fail-closed), репоинт по delay-пробе снят.
	if tag, stop := d.ruFlipForced(logger); stop {
		return tag
	}
	return ruExitTag
	// История тела: interim-фолбэк на sub-proxy (по отсутствию тега/красной
	// delay-пробе), репоинт по health и громкая строка «цели флипа нет» для
	// пустого ландшафта убраны решением TL как автоматический увод RU на NL.
	// Нечитаемый живой конфиг резолву цели больше не нужен: рендер
	// валидирует тег отдельно и при пропаже ru-exit честно уходит в reject.
	// Монитор при пустом резолве логирует «цели флипа нет» (текст приведён
	// к режимам в onFlipLocked) и рендер не меняет — инвариант прежний.
	// Статусная нога: ruModeStatusField в off-режиме с пустым резолвом
	// показывает direct — отдельного «failover-tunnel» в off больше нет.
}

// liveOutboundTags — множество тегов outbounds живого конфига (nil = файл
// не читается/не парсится — вызывающий fail-loud).
func liveOutboundTags(path string) map[string]bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var cfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		return nil
	}
	tags := map[string]bool{}
	for _, ob := range cfg.Outbounds {
		tags[ob.Tag] = true
	}
	return tags
}

// ruExitHealthy — health ru-exit (репоинт по health): delay-проба clash API
// (паттерн entryProbe: GET {ep}/proxies/{tag}/delay — 200+delay = жив).
// Hysteria2/QUIC TCP-диалом не пробуется (TCP к QUIC-порту не отвечает —
// проба была бы ложно красной); delay-тест — протокольная проба сквозь
// outbound. Клиент — тот же сеам entryProbeGet (nil = прод net/http,
// зеркально entryProbe — entry-failover вне зоны фичи не тронут).
func (d *Daemon) ruExitHealthy() bool {
	get := d.entryProbeGet
	if get == nil {
		get = func(u string, t time.Duration) (int, []byte, error) {
			client := &http.Client{Timeout: t}
			resp, err := client.Get(u)
			if err != nil {
				return 0, nil, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil {
				return resp.StatusCode, nil, err
			}
			return resp.StatusCode, body, nil
		}
	}
	for _, ep := range d.entryProbeEndpointList() {
		target, barrier := probeDelayURL(ep, ruExitTag)
		if barrier != "" {
			return false // dot/слэш-тег — инфра-отказ барьера (ruExitTag каноничен — недостижимо)
		}
		status, b, err := get(target, ruProbeTimeout)
		if err != nil {
			continue // этот bind недостижим — пробуем следующий
		}
		if status != http.StatusOK {
			return false // отказ delay-теста (503/504) и неизвестные не-200 — честно красная
		}
		var r struct {
			Delay int `json:"delay"`
		}
		return json.Unmarshal(b, &r) == nil && r.Delay > 0
	}
	return false
}

// ruInterimResolve — interim-цель отката. Решение TL (v1.18.5): sub-proxy
// недостижим ни в одном режиме — off гасит автоматику целиком, on держит
// ru-exit без NL-отката; деградация = громкая строка «замены нет» (в
// retargetLockedDown), рендер не меняется, цель остаётся ru-exit.
func (d *Daemon) ruInterimResolve(logger func(string)) string {
	logger("RU-FAILOVER: interim sub-proxy запрещён — off гасит автоматику, on держит ru-exit (рендер не меняется)")
	return ""
}

// История тела: прежний резолв селектора в живом конфиге (interim NL-выход)
// и громкая строка «interim-замены нет» удалены как dead-путь — вызов
// возможен только из retargetLockedDown в on-режиме, где Enabled=true.
// Прежний гвард Enabled («запрещён, пока включён») стал тотальным: до
// решения TL interim был легальным фолбэком выключенного режима, теперь
// off резолв цели не вызывает вовсе (см. ruFlipResolve).
// Пин тега sub-proxy жив тестом литерала (константа цитируется сообщением
// отказа ruFlipTagFor и пин-тестом эквивалентности с подпиской).
// Вызов с nil-логгером безопасен (logger монитора задаётся при старте).
// healthFn (URI задекларирован) пробует ru-exit в on-режиме: деградация
// видна в логе, трафик остаётся на ru-exit. augment ниже — пин цитаты.

// augmentRUExitOutbound — outbound из subscription.ru_exit.uri под тегом
// ru-exit, идемпотентно. uri пуст → no-op. Ошибки парса и drop_protocols —
// fail-loud, скелет не меняется. Приоритет декларации.
func (d *Daemon) augmentRUExitOutbound(cur []byte, logger func(string)) []byte {
	uri := d.cfg.Subscription.RUExit.URI
	if uri == "" {
		return cur
	}
	nodes, err := subscribe.Parse([]byte(uri))
	if err != nil || len(nodes) != 1 {
		d.ksWarnOnce(logger, "ru-exit:parse", fmt.Sprintf("ru-failover: FAIL-LOUD: ru_exit.uri не парсится в один узел (%v) — ru-exit outbound не рендерится, цель флипа уйдёт в interim", err))
		return cur
	}
	if dropProtocolsHas(d.cfg.Subscription.DropProtocols, nodes[0].Type) {
		d.ksWarnOnce(logger, "ru-exit:drop", fmt.Sprintf("ru-failover: FAIL-LOUD: ru-exit узел %q вырезается subscription.drop_protocols на этом боксе (mipsle без QUIC) — outbound не рендерится, цель флипа уйдёт в interim", nodes[0].Type))
		return cur
	}
	ob := nodes[0].Outbound
	if ob == nil {
		d.ksWarnOnce(logger, "ru-exit:parse", "ru-failover: FAIL-LOUD: парсер подписки вернул узел без outbound — ru-exit не рендерится")
		return cur
	}
	ob["tag"] = ruExitTag
	var cfg map[string]any
	if err := json.Unmarshal(cur, &cfg); err != nil {
		d.ksWarnOnce(logger, "ru-exit:json", fmt.Sprintf("ru-failover: живой конфиг не парсится (%v) — ru-exit outbound не рендерится", err))
		return cur
	}
	obs, _ := cfg["outbounds"].([]any)
	for i, o := range obs {
		m, _ := o.(map[string]any)
		if tag, _ := m["tag"].(string); tag == ruExitTag {
			// идемпотентность по контенту: равен → байт-в-байт no-op
			// (json.Marshal(map) детерминирован — ключи отсортированы)
			want, werr := json.Marshal(ob)
			have, herr := json.Marshal(m)
			if werr == nil && herr == nil && string(want) == string(have) {
				return cur
			}
			obs[i] = ob // приоритет декларации (тег kgate-generated)
			return remarshalRU(cfg, cur, logger)
		}
	}
	cfg["outbounds"] = append(obs, ob)
	return remarshalRU(cfg, cur, logger)
}

// remarshalRU — маршал аугментированного скелета (форма генератора —
// MarshalIndent 2 пробела + завершающий перевод строки). Отказ маршала —
// fail-current: исходные байты (без аугментации), громкая строка.
func remarshalRU(cfg map[string]any, orig []byte, logger func(string)) []byte {
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		logger("ru-failover: FAIL-LOUD: маршал аугментированного конфига не удался: " + err.Error() + " — ru-exit outbound не рендерится")
		return orig
	}
	return append(out, '\n')
}

// dropProtocolsHas — гвард subscription.drop_protocols (mipsle-боксы без
// QUIC: hysteria2/tuic outbound валит движок — ru-exit на таком боксе не
// рендерится).
func dropProtocolsHas(list []string, proto string) bool {
	for _, p := range list {
		if p == proto {
			return true
		}
	}
	return false
}

// ruFlipTagFor — валидация цели ru-exit против живого скелета (apply
// fail-closed: несуществующий outbound-тег sing-box check отверг бы —
// честнее рендерить reject + громкая строка, чем ронять весь ререндер).
// Решение TL (v1.18.5): цель монитора при рендере не участвует — off гасит
// автоматику, on держит ru-exit; interim-фолбэк на sub-proxy удалён как
// dead-путь. Вызывается только из on-ветки тика (tun_apply).
func (d *Daemon) ruFlipTagFor(skel []byte, logger func(string)) string {
	tags := outboundTagSet(skel)
	if tags[ruExitTag] {
		return ruExitTag
	}
	d.ksWarnOnce(logger, "ru-exit:notag", "RU-EXIT: FAIL-LOUD: режим включён, но outbound ru-exit нет — не ухожу на sub-proxy/NL")
	return ""
}

// outboundTagSet — теги outbounds скелета (аугментированного).
func outboundTagSet(skel []byte) map[string]bool {
	tags := map[string]bool{}
	var cfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(skel, &cfg) != nil {
		return tags
	}
	for _, ob := range cfg.Outbounds {
		tags[ob.Tag] = true
	}
	return tags
}

// reset — сброс эпизода монитора при продуктовом переключении ru on → off
// (v1.18.5): устаревшая цель (ru-exit/sub-proxy) не должна держать RU-правила
// после выключения режима. Счётчики обнуляются — следующая серия проб начнётся
// с чистого состояния (re-деривация, философия «состояние без файла»).
func (m *ruFailoverMonitor) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.on = false
	m.target = ""
	m.fails, m.oks, m.rounds, m.ruRed, m.ruGreen = 0, 0, 0, 0, 0
}
