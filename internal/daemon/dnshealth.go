package daemon

// dnshealth — DNS health monitor (kgate-015). Каждый тик пробника
// (dns.health.probe_interval, дефолт 60s):
//
//	(a) проба КАЖДОГО декларативного апстрима независимым canary-запросом
//	    (internal/dnsprobe; ndnproxy — ПАРАЛЛЕЛЬНАЯ ГОНКА, не
//	    sequential-fallback, поэтому плечи меряются по отдельности);
//	(b) латентность резолва через ndnproxy 127.0.0.1 (canary, timeout 2s) —
//	    при deny-форме честно редиректится OUTPUT-правилом через локальный
//	    фильтр и меряет реальный путь локального процесса;
//	(c) state-машина per-апстрим: healthy → degraded (p50 > degraded_ms ИЛИ
//	    ≥1 потеря из 3) → dead (3 подряд провала) → восстановление (2 подряд
//	    успеха);
//	(d) идемпотентная remediation: running-config сверяется с healthy-подмножеством
//	    (порядок по приоритету), дрейф → добавление/удаление вербов ДВУХ
//	    семейств — `ip name-server` (udp-плечо) и `dns-proxy tls/https
//	    upstream` (TCP-плечо, CLI 5.0 Ultra разд. 3.23.9–3.23.13).
//
// ЖЕЛЕЗНЫЕ ИНВАРИАНТЫ (урок инцидента 15.12: удаление единственного
// апстрима = смерть всей сети, question-mark WiFi у всех устройств):
//   - replace-before-remove: ВСЕ добавления обоих семейств исполняются и
//     ПОДТВЕРЖДАЮТСЯ ndmc-результатом ДО первого снятия (неуспешное add —
//     снятия откладываются до следующего раунда: лишний апстрим безвреден,
//     пустой список смертелен);
//   - last-healthy ЧЕРЕЗ ВСЕ ПРОТОКОЛЫ: снятие записи допустимо только пока
//     суммарно ≥1 healthy-апстрим любого протокола остаётся (пост-состояние
//     всегда ⊇ desired ≠ ∅);
//   - ВСЕ апстримы нездоровы → НИЧЕГО не удалять, CRITICAL-статус
//     (fail-current > fail-empty);
//   - syntax-отказ верба = ДЕТЕРМИНИРОВАННЫЙ класс «argument parse error
//     [7405602]» (поле KN-1810: форму такой версии ndm не принимает) —
//     громкий log-once + пометка семейства manage unsupported в статусе,
//     не молчаливый пропуск (урок сигнатурных маркеров KGATE_FAIL); с
//     волны D7 (F2) пометка идёт с медленной лестницей повторов: одна
//     попытка на bootDnsManageBadRetryRounds раундов (апгрейд прошивки,
//     починивший форму, подхватывается без рестарта), успех верба
//     семейства снимает пометку. «system failed»/«invalid»/«ERR(» —
//     ТРАНЗИЕНТный класс занятого ndm / исполнения (документирован у
//     ndmExecFailed в daemon.go): ретрай каждого раунда через
//     ndmcFailed, БЕЗ latch (урок D7 F1: latch на транзиент убивал
//     само-восстановление монитора на весь процесс).
//
// ДИСЦИПЛИНА СОСТОЯНИЯ: вербы идут через ndmc-seam (ndmcFn) в режиме
// read-modify-verify; flash НЕ сохраняется умышленно — health-свертки
// runtime-only, при ребуте роутер возвращается к deploy-базе (ndm-commands.sh),
// никакого износа flash и никакой окаменевшей деградации. На SIGTERM
// name-servers не откатываются: последний healthy-набор продолжает резолвить.
// Вербы dns-proxy tls/https задокументированы (CLI 5.0, confidence high).
// Поле 27.12 (KN-1810, 5.01.C) подтвердил применение (закрывает M1-окно
// kgate-011): tls-верб со sni+spki принят и рендерится БЛОЧНОЙ секцией
// dns-proxy в running-config (см. parseDNSUpstreamIDs); форма https-верба —
// model.DNSUpstream.AddVerb. Синтакс-отказ на устройстве попадает в
// fail-loud ветку выше.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kgate/internal/dnsprobe"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// Состояния state-машины и параметры (spec kgate-015 п. 2c).
const (
	upHealthy  = "healthy"
	upDegraded = "degraded"
	upDead     = "dead"

	lossRingLen    = 3               // окно «≥1 потеря из 3»
	deadStreak     = 3               // подряд провалов → dead
	recoverStreak  = 2               // подряд успехов → восстановление
	p50Window      = 9               // глубина окна латентностей для p50
	ndnProbeBudget = 2 * time.Second // таймаут ndnproxy-пробы (spec п. 2b)
	ndnDeadStreak  = 2               // подряд провалов ndnproxy-пробы → degraded (ndnproxy dead) (каскад-2)

	// dwellRounds — DWELL-гейт выхода (archcom 23.12 п.5, task:dns-dwell-v1190):
	// degraded→healthy требует recoverStreak=2 И ≥ dwellRounds probe-раундов
	// пребывания в нездоровом состоянии. Порог входа 1/3 НЕ поднят (маскировка
	// хуже флапа — PA/AL единогласно); лечится именно ВЫХОД: p50-канал, где
	// серия успехов уже выполнена на входе, давал эпизод за один раунд (~60с,
	// строб); с dwell одиночный транзиент = один эпизод ≥2 раундов (~120с при
	// дефолтном интервале). Потери-канал счётчиком не укорачивается
	// (recoverStreak сам две пробы), dead-канал — не затронут (backoff
	// гарантированно длиннее dwell). Счётчик раундов, НЕ wall-clock: dwell
	// измеряется в РАУНДАХ пробы (интервал — knob dns.health.probe_interval).
	dwellRounds = 2

	// upBackoffCap — ПОТОЛОК backoff-паузы в раундах (ночной инцидент
	// 20.12, тикет fd-шторма: мёртвый DoT-апстрим пробовался КАЖДЫЙ раунд
	// вечно — ретрай без ограничения держал fd-пол демона на пиках 89%).
	// При дефолтном интервале 60s потолок = одна проба в ~16 минут на
	// стабильно мёртвый апстрим.
	upBackoffCap = 15
)

// bootDnsManageBadRetryRounds — лестница повторных попыток manageBad (D7 F2):
// после детерминированного syntax-отказа (argument parse error) семейство
// остаётся manage unsupported, НО одна попытка верба исполняется на каждые
// K раундов проб — апгрейд прошивки, починивший форму, подхватывается без
// рестарта демона. K=10 при дефолтном интервале 60s ≈ 10 минут (≈5 минут на
// поле с интервалом 30s). var — тестовый сеам (тесты ставят 1/3). Значение
// <1 трактуется как 1.
var bootDnsManageBadRetryRounds = 10

// ladderK — эффективная длина лестницы (<1 клампится в 1): один источник
// числа и для исполнения (manageBadLatch), и для честных строк лога.
func ladderK() int {
	if bootDnsManageBadRetryRounds < 1 {
		return 1
	}
	return bootDnsManageBadRetryRounds
}

// upstreamState — state-машина одного апстрима (владелец — ключ в
// monitor.st, сам апстрим живёт в monitor.ups).
type upstreamState struct {
	state     string
	prevState string            // для лога переходов (round пишет в лог один раз)
	fails     int               // подряд провалов
	oks       int               // подряд успехов
	ring      [lossRingLen]bool // последние 3 результата (true = успех)
	ringN     int
	ringI     int
	lats      []time.Duration // последние успешные латентности (окно p50)
	lastLat   time.Duration   // латентность последней пробы (0 = не было)
	// dwell/chain-view (task:dns-dwell-v1190): since — момент входа в ТЕКУЩЕЕ
	// состояние; lastProbe — момент последней применённой пробы (не раунда —
	// на скипе backoff пробы нет); badRounds — сколько probe-раундов апстрим
	// ОТДАЛ в нездоровом состоянии (degraded|dead) — знаменатель dwell-гейта
	// выхода. Все три пишет только горутина run()/round() через step()
	// (шапка монитора: единый писатель), читатели — под m.mu.
	since     time.Time
	lastProbe time.Time
	badRounds int
	// skipRounds — раунды backoff до СЛЕДУЮЩЕЙ пробы мёртвого апстрима
	// (экспоненциально от fails, потолок upBackoffCap; сброс успешной
	// пробой). Владелец — единственная горутина run()/round(): пишется и
	// читается только в ней (пробная фаза декрементирует, фаза применения —
	// выставляет), другие горутины поля не касаются.
	skipRounds int
	// lastSkip — уровень паузы, УЖЕ отлогированный: лог backoff — на СМЕНЕ
	// уровня, не на каждой dead-пробе (каскад DevWave-20.12: прежнее
	// сравнение с остатком skipRounds всегда давало 0≠skip — строка на
	// каждой dead-пробе). Владелец — та же единственная горутина
	// run()/round(); сброс успешной пробой — новая серия провалов логирует
	// уровень 1 заново.
	lastSkip int
}

// upstreamBackoffSkip — пауза (в раундах) после пробы dead-апстрима:
// экспоненциально от глубины fails, с потолком. До dead-порога паузы нет —
// state-машина детектирует смерть за те же 3 пробы, что и прежде. Чистая
// функция формулы — тесты пинят рост/сброс/потолок без монитора.
func upstreamBackoffSkip(fails int) int {
	if fails < deadStreak {
		return 0
	}
	shift := fails - deadStreak
	if shift > 30 {
		shift = 30 // страховка от сдвигового переполнения — потолок ниже всё равно режет
	}
	s := 1 << uint(shift)
	if s > upBackoffCap {
		s = upBackoffCap
	}
	return s
}

// step — один результат пробы через машину (чистые переходы по spec п. 2c
// + dwell-гейт выхода archcom п.5). now — часы вызывающего (монитор передаёт
// m.now(): фейковый clock в тестах таймит since/staleness; прод — time.Now).
func (s *upstreamState) step(ok bool, lat time.Duration, degradedMs int, now time.Time) {
	s.prevState = s.state
	s.lastLat = lat
	s.lastProbe = now
	// dwell-знаменатель: раунд ЗАСЧИТЫВАется в эпизод, если апстрим В него
	// вошёл (degraded|dead на входе шага). На раунде входа (здоров на входе)
	// счётчик ещё нулевой — эпизод от потери длится ≥dwellRounds раундов
	// наблюдений, при 60с-интервале ≈120с.
	if s.state == upDegraded || s.state == upDead {
		s.badRounds++
	}
	s.ring[s.ringI] = ok
	s.ringI = (s.ringI + 1) % lossRingLen
	if s.ringN < lossRingLen {
		s.ringN++
	}
	if ok {
		s.fails = 0
		s.oks++
		s.lats = append(s.lats, lat)
		if len(s.lats) > p50Window {
			s.lats = s.lats[len(s.lats)-p50Window:]
		}
	} else {
		s.oks = 0
		s.fails++
	}
	// 1. восстановление: 2 подряд успехов И dwell ≥ dwellRounds раундов в
	//    нездоровом состоянии поднимают degraded|dead → healthy; окно потерь
	//    сбрасывается — новый отсчёт после восстановления (иначе застарелые
	//    потери держали бы «выздоровевшего» в degraded). Вход 1/3 не тронут
	//    (п.3 ниже): маскировка хуже флапа, строб лечится выходом (dwellRounds).
	if (s.state == upDegraded || s.state == upDead) && s.oks >= recoverStreak && s.badRounds >= dwellRounds {
		s.state = upHealthy
		s.fails = 0
		s.badRounds = 0
		s.ringN = 0
		s.ringI = 0
	}
	// 2. смерть: 3 подряд провалов из healthy|degraded
	if (s.state == upHealthy || s.state == upDegraded) && s.fails >= deadStreak {
		s.state = upDead
	}
	// 3. деградация из healthy: ≥1 потеря из 3 ИЛИ p50 выше порога; потери
	//    считаются по АКТУАЛЬНОМУ окну (после возможного сброса восстановлением)
	losses := 0
	for i := 0; i < s.ringN; i++ {
		if !s.ring[i] {
			losses++
		}
	}
	if s.state == upHealthy && (losses >= 1 || p50(s.lats) > time.Duration(degradedMs)*time.Millisecond) {
		s.state = upDegraded
	}
	// chain-view: since — момент входа в ТЕКУЩЕЕ состояние (смена за раунд
	// не видна снаружи: round логирует только итоговый переход prevState→state)
	if s.state != s.prevState {
		s.since = now
	}
}

// p50 — медиана окна успешных латентностей (0 = нет данных).
func p50(lats []time.Duration) time.Duration {
	if len(lats) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), lats...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

// dnsHealthMonitor — пробник + state-машины + remediation. Собственный тикер
// (dns.health.probe_interval), НЕ супервизорный 15s: раунд с N апстримами
// занимает до N×timeout+2s и не должен стопорить supervisorTick.
type dnsHealthMonitor struct {
	ups           []model.DNSUpstream // в порядке декларации (упорядочивание — в healthyList)
	probeInterval time.Duration       // период раунда (dns.health.probe_interval, resolved)
	probeTimeout  time.Duration
	degradedMs    int
	detourMode    bool   // DNS-TUN: проба detour-апстримов через цепь dns-in; ndm-поверхность = запись-мост
	bridgeHost    string // адрес моста ndnproxy→dns-in (Config.DNSBridgeHost; "" = не разрешён — пробы/ремедиация detour отложены)

	mu        sync.Mutex
	st        map[string]*upstreamState // по up.ID()
	ndnLats   []time.Duration           // окно p50 ndnproxy-пробы
	ndnStreak int                       // подряд провалов ndnproxy-пробы (каскад-2: ndnproxy-dead)
	rounds    int
	// manageBad — proto → ДЕТЕРМИНИРОВАННЫЙ syntax-отказ вербов семейства
	// (argument parse error, класс error[7405602]; D7 F1 — транзиенты
	// system failed/invalid/ERR( сюда НЕ попадают). Гейт в
	// remediate/remediateDetour не выпускает заведомо отвергаемый верб на
	// каждый тик (churn — урок 27.12).
	manageBad map[string]bool
	// manageBadRetry — раундов до следующей попытки семейства (лестница
	// D7 F2; manageBadDue/manageBadLatch/manageBadClear). 0 при latch =
	// попытка в следующем раунде (лестница K=1).
	manageBadRetry map[string]int
	warned         map[string]bool // log-once per состояние (паттерн ksWarnOnce)

	// chain-view кэш (task:dns-dwell-v1190, PA-поля вишлиста №4; читается
	// status() ТОЛЬКО под mu — живых iptables/ndm в момент вызова status нет,
	// класс b83f0d40):
	//   lastRound  — wall-clock последнего завершённого раунда (staleness);
	//   ndnBadSince— момент входа ndn-плеча в деградацию (streak≥2 или p50 за
	//                порог; сбрасывается на здоровом показе);
	//   dnsInSeen/dnsInOK/dnsInAt — итог последних проб, ЦЕЛЬЮ которых был
	//                dns-in (detour-плечи бьют ровно в DNSInboundAddr):
	//                yes = цепь отвечала, no = молчала; нет проб в тике —
	//                «unknown» (dnsInAt старше тика).
	lastRound   time.Time
	ndnBadSince time.Time
	dnsInSeen   bool
	dnsInOK     bool
	dnsInAt     time.Time
	// nowFn — часы (nil = time.Now; тесты ставят фейковый clock).
	nowFn func() time.Time

	stopCh   chan struct{}
	stopOnce sync.Once

	// сеамы (nil в проде = прод-реализация; тесты подменяют фейками):
	probeFn func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error)
	ndnFn   func(timeout time.Duration) (time.Duration, error)
	showFn  func() string           // show running-config (ndm, вычищенный от ANSI)
	verbFn  func(cmd string) string // ndm-верб (ndm)
	logger  func(string)
	// windowOwnsFn — живой владелец операционного окна машины (D7 F7):
	// открытый деплой/круг мутации/reinstall = remediation НЕ исполняет
	// вербы, раунд пропускается (следующий тик после закрытия). Прод —
	// fileOperationWindowProbe (те же штампы и семантика, что у
	// Daemon.operationWindowOwns в daemon.go); тесты подменяют фейком.
	windowOwnsFn func() (string, bool)
}

// stateLoadPort — фактический порт проб/резолва апстрима (гвард state-load
// матчит ТО, куда демон реально стучится, а не форму декларации): dot —
// EffPort (853 при незаданном — та же семантика DoT-дефолта, что у
// poisonDNSHit), udp — 53 (probeUpstream и верб `ip name-server` порт не
// носят), doh — 0 (порт не матчится, решают SNI-маркеры реестра).
func stateLoadPort(up model.DNSUpstream) int {
	switch up.Proto {
	case model.DNSProtoDOT:
		return up.EffPort()
	case model.DNSProtoUDP:
		return 53
	default:
		return 0
	}
}

// poisonFreeUpstreams — гвард state-load (hotfix4, полевой вердикт MAIN
// 21.12: после ndm-чистки x509-шторм возобновился со второго источника —
// health-монитор нёс kgate-up-0 из pre-sanitize СТЕЙТА демона; гварды
// hotfix3 огородили рендер/пуш/подписку, но собственный стейт демона
// (yaml-декларация на роутере) чистки пережил — монитор вечно пробовал яд,
// а детур-фид рендерил его обратно в движок).
//
// Каждый апстрим декларации, входящий в рабочий набор монитора (пробы,
// remediation, фид генератора), сверяется с реестром policy.PoisonUpstreams
// через policy.IsPoisonUpstream (единый источник правды с санитайзером).
// Poison-апстрим НЕ попадает в рабочий набор: монитор его не пробует,
// резолв через него не идёт, ndm-вербов для него нет. Роутер/движок гвард
// НЕ трогает — отказ = вычёркивание при загрузке (reconciler-дисциплина
// цела). Все-ядо декларация: монитор деградирует честно — пустой рабочий
// набор, громкая строка здесь + штатный all-dead CRITICAL remediation,
// не молча шипит ядом.
func poisonFreeUpstreams(ups []model.DNSUpstream, source string, logger func(string)) []model.DNSUpstream {
	if source == "" {
		source = "конфиг" // программно собранный конфиг (тесты) — честный ярлык
	}
	clean := make([]model.DNSUpstream, 0, len(ups))
	poisonN := 0
	for _, up := range ups {
		marker, hit := policy.IsPoisonUpstream(up.Server, stateLoadPort(up), up.SNI)
		if !hit {
			clean = append(clean, up)
			continue
		}
		poisonN++
		logger(fmt.Sprintf("kgate: poison upstream %q отклонён из стейта (маркер %q) — источник: %s", up.ID(), marker, source))
	}
	if poisonN > 0 && poisonN == len(ups) {
		logger(fmt.Sprintf("kgate: все %d апстримов стейта ядовиты — монитор деградирует (проб не будет, роутер/движок не тронуты); почини декларацию: %s", poisonN, source))
	}
	if len(clean) == 0 {
		return nil
	}
	return clean
}

// newDNSHealthMonitor — монитор по декларативной секции (вызывается только
// при cfg.DNS.Managed()). ndm — тот же seam, что у супервизора.
func newDNSHealthMonitor(cfg *model.Config, ndm func(string) string, logger func(string)) *dnsHealthMonitor {
	interval, timeout, degradedMs := cfg.DNS.Health.Params()
	m := &dnsHealthMonitor{
		// эффективное множество: декларация + ноги dns.fallback (P1 266d48e7)
		// — пробы/remediation/генератор видят одно множество;
		// poison-гвард проходит по нему целиком
		ups:            poisonFreeUpstreams(cfg.DNS.EffectiveUpstreams(), cfg.SourcePath, logger),
		probeInterval:  interval,
		probeTimeout:   timeout,
		degradedMs:     degradedMs,
		detourMode:     cfg.DNS.DetourMode(),
		st:             map[string]*upstreamState{},
		manageBad:      map[string]bool{},
		manageBadRetry: map[string]int{},
		warned:         map[string]bool{},
		stopCh:         make(chan struct{}),
		logger:         logger,
	}
	if m.nowFn == nil {
		m.nowFn = time.Now
	}
	// D7 F7: прод-гейт окна — те же штампы state-каталога, что читает
	// Daemon.operationWindowOwns (daemon.go untouched, зонд дублируется
	// здесь; state-каталог = каталог конфига (продакшн /opt/etc/kgate,
	// совпадает с dir(intentFile) демона и CLI-деплоя).
	m.windowOwnsFn = fileOperationWindowProbe(dnsHealthStateDir(cfg))
	if m.detourMode {
		// невалидный host (loopback/не литерал) → bridgeHost остаётся "":
		// пробы detour и remediation откладываются с loud-строкой, демон живёт
		// (конфиг-класс ошибки ловится раньше на Config.Validate при старте)
		if h, err := cfg.DNSBridgeHost(); err == nil {
			m.bridgeHost = h
		}
	}
	m.probeFn = func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
		if up.Detour == model.DNSDetourTunnel {
			// DNS-TUN: проба по ЗАЯВЛЕННОМУ пути — цепь dns-in → detour
			// (туннель) → апстрим (тикет 0a756639). Прямой пробы detour-серверу
			// нет: заявленный путь — туннель (прямой в ТСПУ мёртв — детур ради
			// того и заводится); silent-timeout sing-box при dead-цепи =
			// честный провал пробы за таймаут.
			if m.bridgeHost == "" {
				return 0, fmt.Errorf("мост dns-in не разрешён из декларации (host) — проба цепи detour невозможна")
			}
			return dnsprobe.ProbeUDP(model.DNSInboundAddr(m.bridgeHost), timeout)
		}
		return probeUpstream(up, timeout)
	}
	m.ndnFn = func(timeout time.Duration) (time.Duration, error) {
		return dnsprobe.ProbeUDP("127.0.0.1:53", timeout)
	}
	m.showFn = func() string { return ndm("show running-config") }
	m.verbFn = ndm
	return m
}

// dnsHealthStateDir — каталог операционных штампов для зонда окна (D7 F7):
// ФИКС-ВОЛНА 4A (security F9 + аддендум quality-ноги): каноническим
// источником каталога штампов в проде является КАТАЛОГ ШТАМПОВ ДЕМОНА —
// dir(intentFile()) (Daemon.windowStateDir в daemon.go; из него же растут
// deployEpochPath/reinstallWindowStampPath — то есть гард survivor и
// operationWindowOwns). Прод-wiring (dnsHealthStart) ОБЯЗАН перезаписать
// windowOwnsFn зондом от d.windowStateDir(); остающийся здесь cfg-вывод —
// только фолбэк конструктора для ПРОГРАММНЫХ конфигов/тестов (пустой
// SourcePath → каталог defaultIntentPath = тот же дефолт, что у демона без
// intentPath-сеама). Расхождение каталогов «конфиг ≠ штампы демона» на
// роутере недостижимо легальными путями (deploy пишет и config, и штампы в
// /opt/etc/kgate), а тестовые конфиги умышленно разносят каталоги —
// пинированный путь фолбэка (TestDNSRemediation_OperationWindowSkipsRound)
// поэтому сохранён, но прод его не использует.
func dnsHealthStateDir(cfg *model.Config) string {
	if cfg != nil && cfg.SourcePath != "" {
		return filepath.Dir(cfg.SourcePath)
	}
	return filepath.Dir(defaultIntentPath)
}

// fileOperationWindowProbe — мониторный близнец Daemon.operationWindowOwns
// (daemon.go:1843; файл вне этой ноги, поэтому зонд собран здесь по ТЕМ ЖЕ
// штампам и ТЕМ ЖЕ константам TTL — deployInFlightWindow,
// reinstallSurvivorTTL, parseReinstallWindowStamp/legacy-семья). Семантика
// зеркальна, включая fail-closed для reinstall: живой deploy.epoch или
// живой/битый/нечитаемый reinstall.window = окно владеет машиной. Дрейф
// против оригинала закрывает пин TestDNSRemediation_WindowProbeMirrorsStamps.
func fileOperationWindowProbe(stateDir string) func() (string, bool) {
	return func() (string, bool) {
		if b, err := os.ReadFile(filepath.Join(stateDir, "deploy.epoch")); err == nil {
			epoch, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			if perr == nil && time.Since(time.Unix(epoch, 0)) < deployInFlightWindow {
				return "живой штамп deploy.epoch (окно деплоя, TTL ≤" + deployInFlightWindow.String() + ")", true
			}
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, "reinstall.window"))
		if err != nil {
			if os.IsNotExist(err) {
				return "", false
			}
			return "штамп reinstall.window не читается (" + err.Error() + ")", true
		}
		st, perr := parseReinstallWindowStamp(raw)
		if perr != nil {
			opened, legacy := legacyReinstallWindowStampBody(raw)
			if !legacy {
				return "штамп reinstall.window чужой/битой формы — " + firstLine(perr.Error()), true
			}
			if age := time.Since(time.Unix(opened, 0)); age < reinstallSurvivorTTL {
				return fmt.Sprintf("LEGACY-окно reinstall открыто %v назад (TTL %v)", age.Round(time.Second), reinstallSurvivorTTL), true
			}
			return "", false
		}
		if age := time.Since(time.Unix(st.opened, 0)); age < reinstallSurvivorTTL {
			return fmt.Sprintf("окно reinstall открыто %v назад (TTL %v)", age.Round(time.Second), reinstallSurvivorTTL), true
		}
		return "", false
	}
}

// manageBadDue — лестница D7 F2: true = верб семейства исполняется в ЭТОМ
// раунде (семейство не помечено, либо отсчёт лестницы исчерпан); false =
// раунд отложен (отсчёт прорежется сам). Вызывается только под m.mu.
func (m *dnsHealthMonitor) manageBadDue(proto string) bool {
	if !m.manageBad[proto] {
		return true
	}
	if m.manageBadRetry[proto] > 0 {
		m.manageBadRetry[proto]--
		return false
	}
	return true
}

// manageBadLatch — детерминированный syntax-отказ: пометить семейство
// manage unsupported и завести лестницу (K−1 отложенных раундов, следующая
// попытка на K-м).
func (m *dnsHealthMonitor) manageBadLatch(proto string) {
	m.manageBad[proto] = true
	m.manageBadRetry[proto] = ladderK() - 1
}

// manageBadClear — успех верба семейства снимает пометку, лестницу и обе
// log-once-строки (новый отказ залает громко заново).
func (m *dnsHealthMonitor) manageBadClear(proto string) {
	delete(m.manageBad, proto)
	delete(m.manageBadRetry, proto)
	m.clearWarn("syntax:" + proto)
	m.clearWarn("bad:" + proto)
}

// probeUpstream — прод-проба по proto (udp/dot/doh — реальные сокеты,
// см. internal/dnsprobe).
func probeUpstream(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
	switch up.Proto {
	case model.DNSProtoDOT:
		sn := up.SNI // пусто → Go возьмёт dial-адрес
		return dnsprobe.ProbeDOT(dnsprobe.JoinPort(up.Server, up.EffPort()), sn, up.SPKI, timeout)
	case model.DNSProtoDOH:
		return dnsprobe.ProbeDOH(up.Server, up.SNI, up.SPKI, timeout)
	default:
		return dnsprobe.ProbeUDP(dnsprobe.JoinPort(up.Server, 53), timeout)
	}
}

// run — цикл монитора: первый раунд сразу (к моменту первого tunTick уже
// есть данные или честный fail-current), далее по probe_interval.
func (m *dnsHealthMonitor) run() {
	m.round()
	t := time.NewTicker(m.probeInterval)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.round()
		}
	}
}

// stop — останов цикла (идущий раунд доезжает естественно; вербы не откатываются,
// см. шапку файла).
func (m *dnsHealthMonitor) stop() { m.stopOnce.Do(func() { close(m.stopCh) }) }

// round — один раунд: (a) пробы всех апстримов, (b) ndnproxy-проба,
// (d) remediation. Последовательно: домашний объём — единицы апстримов,
// последовательные пробы не делят слабый CPU роутера на горутины. Пробы
// (секунды) идут БЕЗ mu — status()/healthyList() не ждут раунд; под mu —
// только запись результатов и ndm-вербы remediation (быстрые pty-вызовы).
//
// BACKOFF (ночной инцидент 20.12, тикет fd-шторма): dead-апстрим пробуется
// НЕ каждый раунд — экспоненциальная пауза (upstreamBackoffSkip) съедается
// раундами молчания и сбрасывается успешной пробой. Горутина run() одна:
// чтение/декремент skipRounds в пробной фазе и запись в фазе применения —
// без mu безопасны (чужие горутины поле не трогают), state-машина и
// remediation не изменены.
func (m *dnsHealthMonitor) round() {
	type probeRes struct {
		up  model.DNSUpstream
		ok  bool
		lat time.Duration
	}
	results := make([]probeRes, 0, len(m.ups))
	now := m.now()
	// dns-in кэш: detour-пробы бьют ровно в DNSInboundAddr — их итог и есть
	// «dns-in :5354 слушает/нет» для chain-view (молчание = цепь dns-in→
	// туннель не ответила, честный unknown-класс ниже в in-view).
	var dnsInSaw bool
	var dnsInAnyOK bool
	for _, up := range m.ups {
		if st, ok := m.st[up.ID()]; ok && st.skipRounds > 0 {
			st.skipRounds-- // пауза: раунд молчания вместо пробы (fd-шторм 20.12)
			continue
		}
		lat, err := m.probeFn(up, m.probeTimeout)
		results = append(results, probeRes{up: up, ok: err == nil, lat: lat})
		if up.Detour == model.DNSDetourTunnel {
			dnsInSaw = true
			dnsInAnyOK = dnsInAnyOK || err == nil
		}
	}
	nlat, nerr := m.ndnFn(ndnProbeBudget)

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range results {
		st, ok := m.st[r.up.ID()]
		if !ok {
			st = &upstreamState{state: upHealthy, prevState: upHealthy}
			m.st[r.up.ID()] = st
		}
		st.step(r.ok, r.lat, m.degradedMs, now)
		if st.state != st.prevState {
			m.logger("dns-health: " + r.up.ID() + " " + st.prevState + " → " + st.state + " " + st.detail())
		}
		// backoff-учёт: dead и снова провалился — пауза до следующей пробы
		// растёт экспоненциально; успешная проба паузу сбрасывает. Лог — на
		// СМЕНЕ УРОВНЯ паузы (lastSkip: на потолке строка одна, частота сама
		// затухает — чем глубже backoff, тем реже пробы и логи).
		// TRADEOFF (каскад DevWave-20.12): backoff ограничивает живость
		// обнаружения ВОССТАНОВЛЕНИЯ — оживший апстрим замечается не раньше
		// чем через skipRounds×probe_interval (потолок ≈15×60s ≈ 16 мин);
		// СМЕРТЬ детектируется как прежде (3 пробы подряд — до порога
		// backoff не действует).
		if !r.ok && st.fails >= deadStreak {
			skip := upstreamBackoffSkip(st.fails)
			if skip != st.lastSkip {
				m.logger("dns-health: " + r.up.ID() + " dead: пробы с backoff — пауза " + strconv.Itoa(skip) + " раунд(ов) (экспоненциально, потолок " + strconv.Itoa(upBackoffCap) + " при " + m.probeInterval.Round(time.Second).String() + " интервале)")
			}
			st.skipRounds = skip
			st.lastSkip = skip
		} else if r.ok {
			// сброс backoff-эпизода: проба выполняется ТОЛЬКО на нулевом
			// остатке skipRounds (пауза съедена раундами молчания), поэтому
			// признак живого эпизода — lastSkip, не skipRounds (прежнее
			// условие skipRounds>0 было недостижимо — строка не писалась
			// никогда); ровно одна строка на эпизод
			if st.lastSkip > 0 {
				m.logger("dns-health: " + r.up.ID() + " backoff сброшен (проба успешна)")
			}
			st.lastSkip = 0 // новая серия провалов начнёт лог с уровня 1
		}
	}
	if nerr == nil {
		m.ndnStreak = 0
		m.clearWarn("ndnproxy-dead") // успех — предупреждение снято (каскад-2)
		m.ndnLats = append(m.ndnLats, nlat)
		if len(m.ndnLats) > p50Window {
			m.ndnLats = m.ndnLats[len(m.ndnLats)-p50Window:]
		}
	} else {
		m.ndnStreak++
		if m.ndnStreak >= ndnDeadStreak {
			m.warnOnce("ndnproxy-dead", "ndnproxy-проба (127.0.0.1:53) не отвечает "+strconv.Itoa(m.ndnStreak)+" подряд — локальный резолв LAN под вопросом; status: degraded (ndnproxy dead)")
		}
	}
	// chain-view кэш тика: ndn-эпизод (вход/выход по тому же критерию, что и
	// словарь statusString — дериват и первичное поле из ОДНОГО состояния,
	// двойной флап двух полей убивается как класс), dns-in итог тика,
	// wall-clock раунда для staleness.
	ndnBad := m.ndnStreak >= ndnDeadStreak || p50(m.ndnLats) > time.Duration(m.degradedMs)*time.Millisecond
	if ndnBad && m.ndnBadSince.IsZero() {
		m.ndnBadSince = now
	} else if !ndnBad {
		m.ndnBadSince = time.Time{}
	}
	if dnsInSaw {
		m.dnsInSeen = true
		m.dnsInOK = dnsInAnyOK
		m.dnsInAt = now
	}
	m.lastRound = now
	m.rounds++
	m.remediateLocked()
}

// now — часы монитора (seam; nil = time.Now — прямые конструкции в тестах).
func (m *dnsHealthMonitor) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// detail — человеческая детализация последнего результата (лог переходов).
func (s *upstreamState) detail() string {
	if s.lastLat == 0 {
		return "(нет ответа)"
	}
	return "(" + s.lastLat.Round(time.Millisecond).String() + ")"
}

// healthyList — здоровые апстримы в порядке приоритета (priority desc,
// порядок декларации внутри равных). Источник для remediation (порядок
// `ip name-server`) и dns-блока sing-box.
func (m *dnsHealthMonitor) healthyList() []model.DNSUpstream {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.healthyListLocked()
}

func (m *dnsHealthMonitor) healthyListLocked() []model.DNSUpstream {
	var healthy []model.DNSUpstream
	for _, up := range m.ups {
		if st, ok := m.st[up.ID()]; ok && st.state == upHealthy {
			healthy = append(healthy, up)
		}
	}
	return model.OrderedUpstreams(healthy)
}

// warnOnce / clearWarn — log-once per состояние (паттерн ksWarnOnce/pinWarned).
func (m *dnsHealthMonitor) warnOnce(key, msg string) {
	if m.warned[key] {
		return
	}
	m.warned[key] = true
	m.logger("dns-health: " + msg)
}

func (m *dnsHealthMonitor) clearWarn(key string) { delete(m.warned, key) }

// parseDNSUpstreamIDs — записи DNS-апстримов из running-config в канонические
// ID (форма model.DNSUpstream.ID). Вызывается ТОЛЬКО на выводе ndm через
// ptyRun — он вычищен от ANSI/CR (kgate-002).
//
// Две формы рендера dns-proxy-поверхности (поле 27.12, KN-1810, 5.01.C):
//   - плоская (старые прошивки и тестовые фикстуры каскада-2): команды
//     верхнего уровня `dns-proxy tls upstream <addr> [port] …` /
//     `dns-proxy https upstream <url> …` / `ip name-server <addr>`;
//   - блочная (ndm 5.01.C): заголовок-секция `dns-proxy` (одна строка без
//     аргументов), внутри неё индентированные `tls upstream <addr> [port] …`
//     и `https upstream <url> [dnsm|json] …` (токены со сдвигом −1), блок
//     закрыт `!` (конвенция ndm-секций) либо любой другой top-level строкой.
//
// Дисциплина секций: bare-паттерны `tls/https upstream` (члены блока)
// матчатся ТОЛЬКО внутри открытой секции dns-proxy — indented-строки чужих
// секций не ловятся (эквивалент старого ^-ядра). Flat-паттерны (команда
// целиком) матчатся на любой строке, как прежде: волна-3 Пинила, что
// indented/trailing-comment формы ручной записи моста обязаны находиться
// свипом — семантика не меняется. Bare `name-server <addr>` внутри блока
// (interface-форма, D7 F6) ловится индентированно в ЛЮБОЙ секции — тот же
// класс, что плоский `ip name-server` (purge-сканеры знали форму всегда,
// парсеры-близнецы догоняют в этом же коммите). Undocumented-рендер секции
// dns-proxy в running-config — пункт M1-чеклиста; канон-фикстура поля —
// internal/dnsfixture.Mixed (общий вход тройки парсеров, 4A QA P2).
//
// БЛИЗНЕЦЫ (канон «близнецы в одном коммите», с D7 F4 — на ТРОИХ): этот
// парсер ↔ deploy.parseUpstreamIDs (dnsupstreams.go, field-сторона стадии)
// ↔ deploy-сканеры остатков/атрибуции (purge.go: ndmLeftoverCount,
// checkPurgeCleanliness, isKgateRCLine через dnsProxyUpstreamScan). При
// расхождении форм рендера чинить ВСЮ ТРОЙКУ одним коммитом.
func parseDNSUpstreamIDs(runCfg string) []string {
	var ids []string
	inDNSProxy := false
	for _, l := range strings.Split(runCfg, "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if t == "!" {
			inDNSProxy = false // явное закрытие ndm-секции
			continue
		}
		f := strings.Fields(t)
		indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		if !indented {
			// top-level строка перекрывает контекст секции; одиночный
			// заголовок `dns-proxy` — вход в блочную секцию (5.01.C)
			inDNSProxy = t == "dns-proxy"
			if inDNSProxy {
				continue
			}
		}
		switch {
		case len(f) >= 3 && f[0] == "ip" && f[1] == "name-server":
			ids = append(ids, "udp:"+f[2])
		case len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "tls" && f[2] == "upstream":
			// каскад-2: рендер без порта (len==4) — был недостижимый фолбэк
			// (гейт len>=5 отсекал строку целиком); дефолт RFC 7858 = 853,
			// нечисловой токен порта (мусор/ANSI) — тоже дефолт
			port := "853"
			if len(f) >= 5 {
				if _, err := strconv.Atoi(f[4]); err == nil {
					port = f[4]
				}
			}
			ids = append(ids, "dot:"+f[3]+":"+port)
		case len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "https" && f[2] == "upstream":
			ids = append(ids, "doh:"+f[3])
		case indented && len(f) >= 2 && f[0] == "name-server":
			// D7 F6: interface-форма `name-server <addr>` внутри блока —
			// тот же udp-класс, что `ip name-server <addr>` (purge знает
			// форму; парсеры-близнецы — здесь и в dnsupstreams.go)
			ids = append(ids, "udp:"+f[1])
		case indented && inDNSProxy && len(f) >= 3 && f[0] == "tls" && f[1] == "upstream":
			// блочная форма 5.01.C: адрес f[2], порт f[3]; те же дефолты,
			// что у плоской (сдвиг токенов −1)
			port := "853"
			if len(f) >= 4 {
				if _, err := strconv.Atoi(f[3]); err == nil {
					port = f[3]
				}
			}
			ids = append(ids, "dot:"+f[2]+":"+port)
		case indented && inDNSProxy && len(f) >= 3 && f[0] == "https" && f[1] == "upstream":
			// опции (dnsm|json, spki) игнорируются; URL без пробелов
			ids = append(ids, "doh:"+f[2])
		}
	}
	return ids
}

// removeVerbFor — верб снятия по каноническому ID (обратная сторона parse;
// пары ID↔no-верб — единая truth table kgate-015).
func removeVerbFor(id string) string {
	switch {
	case strings.HasPrefix(id, "dot:"):
		rest := strings.TrimPrefix(id, "dot:")
		i := strings.LastIndexByte(rest, ':')
		if i < 0 {
			return "no dns-proxy tls upstream " + rest + " 853"
		}
		return "no dns-proxy tls upstream " + rest[:i] + " " + rest[i+1:]
	case strings.HasPrefix(id, "doh:"):
		return "no dns-proxy https upstream " + strings.TrimPrefix(id, "doh:")
	default:
		return "no ip name-server " + strings.TrimPrefix(id, "udp:")
	}
}

// ndmSyntaxRejected — ДЕТЕРМИНИРОВАННЫЙ syntax-класс отказа верба: ТОЛЬКО
// «argument parse error» (класс error[7405602], поле KN-1810): верб такой
// ФОРМЫ это устройство не принимает — слепой ретрай бессмыслен, семейство
// помечается manage unsupported с медленной лестницей повторов (D7 F2,
// bootDnsManageBadRetryRounds). «system failed»/«invalid» — занятый ndm /
// invalid-параметры: ТРАНЗИЕНТ, ретрай следующего раунда через ndmcFailed.
// Exec-отказы (ERR( от pty/таймаута) — тоже транзиент. D7 F1: прежний
// широкий набор (parse error ∪ system failed ∪ invalid) latch'ил семью на
// весь процесс по транзиенту занятого ndm — само-восстановление монитора
// умирало, ветка ndmcFailed становилась почти недостижимой.
func ndmSyntaxRejected(out string) bool {
	return strings.Contains(strings.ToLower(out), "parse error")
}

// remedyNow — разовая синхронная remediation ВНЕ раунда монитора (OSC-откат
// toggle, срез К2: re-assert моста ndnproxy→dns-in по §2). Тот же
// remediateLocked под mu (идемпотентность + replace-before-remove +
// verify-сходимость — инварианты шапки файла); расхождение, не сошедшееся
// за вызов, повторит штатный раунд монитора (warnOnce-дисциплина та же).
func (m *dnsHealthMonitor) remedyNow() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remediateLocked()
}

// remediateLocked — идемпотентная remediation (spec п. 2d, инварианты в
// шапке файла). Вызывается под m.mu в конце раунда.
func (m *dnsHealthMonitor) remediateLocked() {
	// D7 F7: открытое окно деплоя/круга мутации/reinstall владеет машиной —
	// вербы не гоняем (порядок стека в окне правит держатель окна); раунд
	// пропускается с log-once-строкой, реконсилиация — следующий тик после
	// закрытия (clearWarn перезаводит warnOnce на новое окно).
	if m.windowOwnsFn != nil {
		if who, owns := m.windowOwnsFn(); owns {
			m.warnOnce("op-window", "remediation: открыто окно операции ("+who+") — ndm-вербы не исполняю, реконсилиация на следующем тике после закрытия")
			return
		}
		m.clearWarn("op-window")
	}
	if m.detourMode {
		m.remediateDetourLocked()
		return
	}
	healthy := m.healthyListLocked()
	if len(healthy) == 0 {
		// ЖЕЛЕЗНЫЙ ИНВАРИАНТ: ВСЕ нездоровы → ничего не удалять
		// (fail-current > fail-empty; CRITICAL-урок инцидента 15.12)
		m.warnOnce("all-dead", "CRITICAL: все декларативные апстримы нездоровы — ndm-вербы не трогаю (fail-current), ndnproxy работает на последнем живом наборе")
		return
	}
	m.clearWarn("all-dead")

	// spki-гейт (каскад-2, MITM-нога): dot/doh БЕЗ пина не подлежат
	// remediation — чужой ЛЕГАЛЬНЫЙ сертификат (MITM с валидной CA-цепочкой)
	// не должен попадать в ndm-конфиг роутера автономным решением кгейта.
	// Плечо остаётся probe-only: пробы и статус живут, ndm-вербов нет
	// (sing-box-плечо не затронуто — у него своя chain-validation,
	// insecure=false). excludedIDs собирается по ВСЕЙ декларации (не только
	// по healthy): probe-only поверхность управляется ни в одну сторону —
	// нездоровое без-spki плечо, стоящее в running-config (руками/прежде),
	// тоже НЕ снимается ndm-вербом: remediation такое плечо больше не
	// ставит, снятие вычистило бы его навсегда без автономного
	// восстановления (волна 2 P2: снятие только по managed-поверхности).
	excludedIDs := map[string]bool{}
	for _, up := range m.ups {
		if (up.Proto == model.DNSProtoDOT || up.Proto == model.DNSProtoDOH) && up.SPKI == "" {
			excludedIDs[up.ID()] = true
		}
	}
	var managed []model.DNSUpstream
	for _, up := range healthy {
		if excludedIDs[up.ID()] {
			m.warnOnce("spki:"+up.ID(), "remediation: "+up.ID()+" (dot/doh без spki) исключён из remediation — probe-only; задекларируй spki-пин, чтобы плечо управлялось ndm")
			continue
		}
		managed = append(managed, up)
	}

	runCfg := m.showFn()
	if ndmExecFailed(runCfg) || strings.TrimSpace(runCfg) == "" {
		m.warnOnce("show", "show running-config недоступен ("+firstLine(runCfg)+") — remediation отложена (fail-current)")
		return
	}
	m.clearWarn("show")

	desired := map[string]bool{}
	for _, up := range healthy {
		desired[up.ID()] = true
	}
	current := parseDNSUpstreamIDs(runCfg)
	var adds []model.DNSUpstream
	addIDs := map[string]bool{}
	for _, up := range managed {
		if !containsID(current, up.ID()) {
			adds = append(adds, up)
			addIDs[up.ID()] = true
		}
	}
	var removes []string
	for _, id := range current {
		if excludedIDs[id] {
			// probe-only плечо в running-config — снятие только по
			// managed-поверхности (волна 2 P2): верб вычистил бы
			// задекларированное плечо навсегда (remediation его не ставит).
			m.warnOnce("spki-rm:"+id, "remediation: "+id+" (dot/doh без spki) стоит в running-config, но probe-only — НЕ снимается (убери руками при необходимости; для управления задекларируй spki-пин)")
			continue
		}
		if !desired[id] {
			removes = append(removes, id)
		}
	}
	if len(adds) == 0 && len(removes) == 0 {
		m.clearWarn("drift")
		m.clearWarn("defer")
		return // сходится — ndm не тронут (идемпотентность)
	}
	m.warnOnce("drift", "remediation: дрейф running-config с декларацией — +"+strconv.Itoa(len(adds))+" / −"+strconv.Itoa(len(removes)))

	// replace-before-remove: ВСЕ добавления обоих семейств — и подтверждение
	// каждого ndmc-результатом — ДО первого снятия. Гейт отказа — КОМБИНИРОВАННЫЙ
	// и ДИЗЪЮНКТИВНЫЙ (D7 F1): ndmSyntaxRejected — только детерминированный
	// «argument parse error» (класс error[7405602], в ndmcFailed-словарь не
	// попадает; полевая проба 15.12: `ip name-server X tcp-port 53` = argument
	// parse error при живом вербе) → latch с лестницей; ndmcFailed
	// (system failed/invalid/ERR() — транзиент занятого ndm) → ретрай каждого
	// раунда без latch. Молчаливый пропуск здесь = ложный успех.
	pending := 0
	for _, up := range adds {
		if up.Proto == model.DNSProtoDOH && up.SNI != "" {
			// Поле 27.12 (error[7405602]): у ndm `dns-proxy https upstream`
			// нет токена sni (SNI DoH = host URL; CLI-синтаксис NDM-2040,
			// 3.8) — заявленный sni в верб физически не переносится и остаётся
			// probe-hint-ом проб/движка. Эхо громкое, log-once: плечо
			// ставится без него, пин spki переносится.
			m.warnOnce("doh-sni:"+up.ID(), "remediation: "+up.ID()+" — заявленный sni в ndm-верб не идёт (у https-верба нет токена sni — поле 27.12 error[7405602]); spki переносится, sni работает как probe-hint")
		}
		if !m.manageBadDue(up.Proto) {
			// Синтакс-отказ детерминирован (верб такой ФОРМЫ устройство не
			// принимает): переиздавать заведомо отклоняемый верб каждый
			// раунд = churn (урок 27.12). Семейство остаётся manage
			// unsupported с медленной лестницей D7 F2: одна попытка на K
			// раундов (апгрейд прошивки, починивший форму, подхватывается
			// без рестарта); успех верба семейства снимает пометку
			// (manageBadClear). До попытки плечо держит раунд в pending —
			// снятия остаются отложены (replace-before-remove без
			// подтверждённой постановки смертельно).
			m.warnOnce("bad:"+up.Proto, "remediation: семейство "+up.Proto+" помечено manage unsupported (syntax-отказ; медленная повторная попытка каждые "+strconv.Itoa(ladderK())+" раунд(ов)) — вербы постановки сейчас отложены (плечо остаётся под пробами монитора; снятия отложены)")
			pending++
			continue
		}
		out := m.verbFn(up.AddVerb())
		switch {
		case ndmSyntaxRejected(out):
			m.manageBadLatch(up.Proto)
			m.warnOnce("syntax:"+up.Proto, "FAIL-LOUD: ndm отклонил верб постановки по форме (argument parse error — детерминированный syntax-класс): "+up.AddVerb()+" → "+firstLine(out)+" — семейство "+up.Proto+" помечено manage unsupported; медленная повторная попытка каждые "+strconv.Itoa(ladderK())+" раунд(ов)")
			pending++
		case ndmcFailed(out):
			// транзиент (занятый ndm / invalid-параметры / exec ERR():
			// ретрай следующего раунда, БЕЗ latch (D7 F1)
			m.warnOnce("verb:"+up.ID(), "верб постановки не подтверждён ("+firstLine(out)+") — повтор на следующем раунде")
			pending++
		default:
			m.manageBadClear(up.Proto)
			m.logger("dns-health: + " + up.ID())
		}
	}
	if pending > 0 {
		m.warnOnce("defer", "есть неподтверждённые добавления — снятия отложены до следующего раунда (replace-before-remove; лишний апстрим безвреден, пустой список смертелен)")
		return
	}
	m.clearWarn("defer")

	// Снятия: пост-состояние всегда ⊇ desired ≠ ∅ (last-healthy через ВСЕ
	// протоколы; дубль-гейт против регрессии — assert честного плана).
	for _, id := range removes {
		if len(desired) == 0 {
			m.logger("dns-health: ГЕЙТ: удаление отменено — healthy-набор опустел посреди плана")
			return
		}
		out := m.verbFn(removeVerbFor(id))
		if ndmSyntaxRejected(out) || ndmcFailed(out) {
			if ndmSyntaxRejected(out) {
				m.manageBadLatch(protoOfID(id))
				m.warnOnce("syntax:"+protoOfID(id), "FAIL-LOUD: ndm отклонил верб снятия по форме (argument parse error — детерминированный syntax-класс): "+removeVerbFor(id)+" → "+firstLine(out)+" — семейство помечено manage unsupported (постановка этого семейства от лестницы; снятия других плеч идут)")
			} else {
				m.warnOnce("rm:"+id, "верб снятия "+id+" не подтверждён ("+firstLine(out)+") — повтор на следующем раунде")
			}
			continue
		}
		m.logger("dns-health: − " + id)
	}

	// verify: перечитываем running-config — сходимость обязательна, иначе
	// повтор на следующем раунде (read-modify-verify, дисциплина syncServerPin).
	// Сверка по managed: spki-исключённые плечи вербов не получали — их
	// отсутствие в running-config не дрейф (probe-only).
	if out2 := m.showFn(); !ndmExecFailed(out2) {
		var missing []string
		for _, up := range managed {
			if !containsID(parseDNSUpstreamIDs(out2), up.ID()) {
				missing = append(missing, up.ID())
			}
		}
		if len(missing) > 0 {
			m.warnOnce("verify", "верификация не сошлась — в running-config нет "+strings.Join(missing, ", ")+" (повтор на следующем раунде)")
			return
		}
		m.clearWarn("verify")
	}
}

func containsID(ids []string, id string) bool {
	for _, s := range ids {
		if s == id {
			return true
		}
	}
	return false
}

// remediateDetourLocked — ndm-поверхность DNS-TUN (тикет 0a756639): ровно
// ОДНА запись-мост ndnproxy→dns-in (`ip name-server <host>:DNSInboundPort`,
// host — LAN-адрес роутера из декларации: ndm отвергает loopback-класс —
// см. model.DNSBridgeHost). Апстримы в ndm в этом режиме НЕ живут — их
// поверхность есть dns-блок sing-box (configgen): dot/doh-вербы и spki-логика
// не применяются вовсе. Инварианты шапки файла сохраняются:
// replace-before-remove (мост ставится и подтверждается ndmc-результатом ДО
// первого снятия), снятие всего недекларированного (kgate владеет всей
// поверхностью ndnproxy-апстримов при непустой dns.upstreams — легаси-записи
// уходят при переходе в детур, включая ndm-side бридж 40500/40501),
// show-отказ → отложено, verify-сходимость.
func (m *dnsHealthMonitor) remediateDetourLocked() {
	if m.bridgeHost == "" {
		m.warnOnce("bridge-host", "FAIL-LOUD: host декларации не даёт валидного адреса моста (ndm не принимает loopback/не-литерал — см. Config.DNSBridgeHost) — remediation DNS-TUN отложена до правки host:")
		return
	}
	runCfg := m.showFn()
	if ndmExecFailed(runCfg) || strings.TrimSpace(runCfg) == "" {
		m.warnOnce("show", "show running-config недоступен ("+firstLine(runCfg)+") — remediation отложена (fail-current)")
		return
	}
	m.clearWarn("show")

	bridge := model.DNSInboundID(m.bridgeHost)
	current := parseDNSUpstreamIDs(runCfg)
	if len(current) == 1 && current[0] == bridge {
		m.clearWarn("drift")
		m.clearWarn("defer")
		m.clearWarn("verify")
		return // сходится — ndm не тронут (идемпотентность)
	}

	var removes []string
	bridgePresent := containsID(current, bridge)
	if !bridgePresent {
		m.warnOnce("drift", "remediation: дрейф running-config с декларацией (детур) — +мост "+bridge+" / −"+strconv.Itoa(len(current)))
		// D7 F3: тот же гейт manageBad и общая retry-лестница (F2), что у
		// основной ветки — раньше bridge-верб переиздавался каждый тик после
		// syntax-отказа (churn, урок 27.12). Успех моста снимает udp-пометку
		// симметрично (manageBadClear). До попытки раунда снятия отложены
		// (replace-before-remove: мост не подтверждён).
		if !m.manageBadDue(model.DNSProtoUDP) {
			m.warnOnce("bad:"+model.DNSProtoUDP, "remediation (детур): семейство udp помечено manage unsupported (syntax-отказ верба моста; медленная повторная попытка каждые "+strconv.Itoa(ladderK())+" раунд(ов)) — переиздание отложено, снятия тоже (replace-before-remove)")
			return
		}
		out := m.verbFn(model.DNSInboundAddVerb(m.bridgeHost))
		switch {
		case ndmSyntaxRejected(out):
			m.manageBadLatch(model.DNSProtoUDP)
			m.warnOnce("syntax:"+model.DNSProtoUDP, "FAIL-LOUD: ndm отклонил верб моста по форме (argument parse error — детерминированный syntax-класс): "+model.DNSInboundAddVerb(m.bridgeHost)+" → "+firstLine(out)+" — семейство udp помечено manage unsupported; медленная повторная попытка каждые "+strconv.Itoa(ladderK())+" раунд(ов)")
			return // моста нет — снятия отложены (replace-before-remove)
		case ndmcFailed(out):
			// транзиент (занятый ndm): ретрай следующего раунда (D7 F1)
			m.warnOnce("verb:"+bridge, "верб моста не подтверждён ("+firstLine(out)+") — снятия отложены (replace-before-remove; пустой ndnproxy-список смертелен)")
			return
		default:
			m.manageBadClear(model.DNSProtoUDP)
			m.logger("dns-health: + " + bridge)
			bridgePresent = true
		}
	}
	if bridgePresent {
		for _, id := range current {
			if id != bridge {
				removes = append(removes, id)
			}
		}
	}
	// снятия: мост подтверждён — пост-состояние всегда ⊇ {мост} ≠ ∅
	for _, id := range removes {
		out := m.verbFn(removeVerbFor(id))
		if ndmSyntaxRejected(out) || ndmcFailed(out) {
			if ndmSyntaxRejected(out) {
				m.manageBadLatch(protoOfID(id))
				m.warnOnce("syntax:"+protoOfID(id), "FAIL-LOUD: ndm отклонил верб снятия по форме (argument parse error — детерминированный syntax-класс): "+removeVerbFor(id)+" → "+firstLine(out))
			} else {
				m.warnOnce("rm:"+id, "верб снятия "+id+" не подтверждён ("+firstLine(out)+") — повтор на следующем раунде")
			}
			continue
		}
		m.logger("dns-health: − " + id)
	}

	// verify: перечитываем running-config — сходимость обязательна (целевое
	// состояние: ровно мост), иначе повтор на следующем раунде.
	if out2 := m.showFn(); !ndmExecFailed(out2) {
		now := parseDNSUpstreamIDs(out2)
		if !containsID(now, bridge) {
			m.warnOnce("verify", "верификация не сошлась — в running-config нет моста "+bridge+" (повтор на следующем раунде)")
			return
		}
		for _, id := range now {
			if id != bridge {
				m.warnOnce("verify", "верификация не сошлась — в running-config остались "+id+" (повтор на следующем раунде)")
				return
			}
		}
		m.clearWarn("verify")
	}
}

// protoOfID — семейство канонического ID (для пометки manage unsupported).
func protoOfID(id string) string {
	if i := strings.IndexByte(id, ':'); i > 0 {
		return id[:i]
	}
	return ""
}

// statusString — словарь поля status.dns (kgate-015 п. 4): healthy |
// degraded (<proto> <server> <latency|dead>) | degraded (ndnproxy <lat>) |
// dead (all upstreams) | unmanaged; пометка manage unsupported при
// отклонённых ndm вербах. Честность: до первого раунда — "starting".
func (m *dnsHealthMonitor) statusString() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	note := ""
	var bad []string
	for proto := range m.manageBad {
		bad = append(bad, proto)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		note = " (manage unsupported: ndm отклонил верб по форме [" + strings.Join(bad, ",") + "] — медленная повторная попытка каждые " + strconv.Itoa(ladderK()) + " раунд(ов), успех снимает; см. лог)"
	}
	if m.rounds == 0 {
		return "starting (проб не было)" + note
	}
	deadN, degradedN, probedN := 0, 0, 0
	for _, up := range m.ups {
		if st, ok := m.st[up.ID()]; ok {
			probedN++
			switch st.state {
			case upDead:
				deadN++
			case upDegraded:
				degradedN++
			}
		}
	}
	if probedN == 0 {
		return "unmanaged" // пробных (udp/dot/doh) апстримов нет — не управляем
	}
	if deadN == probedN {
		return "dead (all upstreams)" + note
	}
	if deadN > 0 {
		// первый dead в порядке декларации — proto server dead (словарь п. 4:
		// proto входит в вывод статуса)
		for _, up := range m.ups {
			if st, ok := m.st[up.ID()]; ok && st.state == upDead {
				return "degraded (" + up.Proto + " " + up.Server + " dead)" + note
			}
		}
	}
	if degradedN > 0 {
		// худший по последней латентности degraded-апстрим
		worst, worstLat := "", time.Duration(0)
		for _, up := range m.ups {
			st, ok := m.st[up.ID()]
			if !ok || st.state != upDegraded {
				continue
			}
			if st.lastLat >= worstLat {
				worst, worstLat = up.Proto+" "+up.Server, st.lastLat
			}
		}
		lat := worstLat.Round(10 * time.Millisecond).String()
		if worstLat == 0 {
			lat = "нет ответа"
		}
		return "degraded (" + worst + " " + lat + ")" + note
	}
	if m.ndnStreak >= ndnDeadStreak {
		// каскад-2: локальный резолв-плечо мёртв (≥2 подряд провалов пробы
		// 127.0.0.1:53) — для дома это хуже медленного апстрима, статус честно
		// называет ndnproxy dead (WARN уже отлогирован в раунде)
		return "degraded (ndnproxy dead)" + note
	}
	if p50(m.ndnLats) > time.Duration(m.degradedMs)*time.Millisecond {
		return "degraded (ndnproxy " + p50(m.ndnLats).Round(10*time.Millisecond).String() + ")" + note
	}
	return "healthy" + note
}
