// Package daemon is the server side of kgate: the VPN-stack supervisor plus
// the mTLS API. It replaces the legacy glue (S99sing-box, rc-redirect v5,
// rc-redirect-watchdog, boot-autoup). Runs on the router as root
// (iptables/ndmc). Every supervisor tick:
//  1. make sure sing-box is alive (restart with backoff, inherited RLIMIT_NOFILE)
//  2. make sure the SBREDIRECT DNS chain survives in nat (ndm likes to wipe it)
package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"kgate/internal/build"
	"kgate/internal/client"
	"kgate/internal/engineguard"
	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/policy"
	"kgate/internal/ruexit"
)

type Daemon struct {
	cfg     *model.Config
	mgr     *procManager
	cfgWarn bool // template placeholders detected: do not auto-raise a dead tunnel
	// web-switch adoption (поле-приёмка 2026-11-11): внешний down/up Proxy0
	// (веб-тумблер, ручной ndmc) принимается как намерение владельца —
	// supervisor переписывает intent-файл, а не откатывает действие.
	lastSelfToggleMu sync.Mutex
	lastSelfToggle   time.Time   // момент последнего СОБСТВЕННОГО toggle демона
	singboxAliveFn   func() bool // seam для тестов: жив ли процесс sing-box
	// singboxStartedAt: когда движок последний раз СТАРТОВАЛ (старт демона /
	// рестарт стека). Adoption «внешнего выключения» игнорирует warm-up
	// (движок свежий + Proxy0 вниз = прогрев, не оператор; поле 2026-11-11:
	// рестарт стека дважды принимался за тумблер OFF — туннель зависал вниз).
	// Волна-Е E5: это же окно кормит серую зону прогрева failover-мониторов
	// (dnsFO/ruFO грейсят красные пробы до конца прогрева — KN-1810), а их
	// горутины читают флаг конкурирюще с тиковыми записями → все прод-записи
	// идут через markEngineStart, чтения — через engineWarmAt (мутекс).
	// Тесты по-прежнему присваивают поле напрямую (однопоточны, гонок нет).
	singboxStartedAt time.Time
	singboxStartedMu sync.Mutex
	// engineWarmFn — тестовый шов окна прогрева (nil = прод: сравнение
	// singboxStartedAt с engineWarmupGrace; один признак для entry-тейла и
	// обоих мониторов, чтобы окно bounce не расъезжалось по местам).
	engineWarmFn func() bool
	// proxyUpSeen (v1.19.0-батч п.6, протокол acf5144d / дизайн PA b587fe0d):
	// Proxy0 наблюдался UP хотя бы раз с момента этого бута. Adoption-ветка
	// flapSelfHeal принимает внешний down ТОЛЬКО с этим флагом: down при
	// never-up — не операторский «веб-тумблер», а незавершённый autoup
	// (поле 78e4b99/rc2: ложный отказ autoup через 90с атрибутировался
	// оператору, intent переписывался в down — туннель висел вниз до
	// ручного toggle).
	proxyUpSeen atomic.Bool
	// daemonStartedAt — момент запуска ЭТОГО процесса демона (New). Читатель —
	// early-up детекция already-up гейта (каскад 1.19.6 P1-2): Proxy0 поднят
	// ПОЗЖЕ этого момента ⇒ подъём принадлежит текущему буту (не ride-through
	// предыдущего раннера). Нулевое значение (прямые сборки в тестах) =
	// детекция выключена, поведение как прежде.
	daemonStartedAt time.Time
	// autoupReraiseActive — переподъём раннего up В ПОЛЁТЕ: наш down-верб уже
	// мог уйти, штатный подъём ещё не подтверждён (каскад 1.19.6 P1-1).
	// flapSelfHeal обязан ранне-return'ить, как на deployInFlight: без флага
	// пауза лестницы (1м+) переживает grace selfToggleFresh (30с), а
	// already-up ветка вооружает proxyUpSeen ещё ДО down — супервизор читает
	// НАШ down как «веб-тумблер» и угоняет intent=down при статусе ok
	// (field 27.12 KN-1810 репро-разбор). Сброс — при выходе из функции,
	// ведущей переподъём (принятый up / все терминалы ветки).
	autoupReraiseActive atomic.Bool
	// autoup-машинка статуса (п.6-г): "" (не запускался/пропущен) → pending →
	// ok | failed(reason, ts). Поле отдаётся в Status.Aditive: клиенты
	// ≤1.18.11 новый ключ игнорируют. neverUpWarned — log-once adoption-
	// блокировки (единственный писатель — supervisor-горутина тика).
	autoupMu            sync.Mutex
	autoupPhase         string
	autoupReason        string
	autoupFailedAt      time.Time
	autoupNeverUpWarned bool
	// selfStopAtBoot — свежий при СТАРТЕ демона штамп self-stop (E6-F1,
	// KN-1810): окно собственности S99kgate stop. Писатель — Run до спавна
	// тикера/autoup (boot-capture), читатели — bootAutoup (remedy-строка
	// вместо тихого пропуска intent=down). Обычный false.
	selfStopAtBoot bool
	// quietRecheck — C4 (design F-1): таймер отложенной сверки, вооружаемый
	// на тихий пропуск bootAutoup при ЖИВОМ операционном окне
	// (armQuietSkipRecheck). nil = сверка не вооружена. C5 (design-1a):
	// сверка БОУНДЕНО перевзводится (≤ quietRecheckMaxRearms), поэтому
	// писателей два — горoutine bootAutoup и сам тикер AfterFunc; поле
	// под quietRecheckMu (в проде один arm на жизнь процесса — гонку даёт
	// только re-arm против потенциального второго arm).
	quietRecheck   *time.Timer
	quietRecheckMu sync.Mutex
	// selfStopWarned — log-once строки подавления adoption в живом окне
	// (сброс на тике без живого штампа). Единственный писатель — supervisor-
	// горoutine тика (тот же контракт, что autoupNeverUpWarned).
	selfStopWarned bool
	// ---- H3 (v1.19.8) dead-egress контур: runtime-поля ----
	// Единственный писатель — supervisor-горoutine тика (deadEgressTick /
	// rideThroughTick), паттерн selfStopWarned: параллельных читателей нет,
	// статусное поле не выставляется (наблюдаемость — громкие строки лога
	// + маркер-файл dead-egress).
	// deadEgStreak — подряд идущие красные egress-пробы при Proxy0 admin-up
	// (гистерезис подтверждения; сброс на зелёной/смене состояния/окне).
	deadEgStreak int
	// deadEgCycles/deadEgLastDown — лестница анти-карусели: число деградаций
	// и момент последней (окно флапа deadEgressFlapWindow).
	deadEgCycles   int
	deadEgLastDown time.Time
	// deadEgSticky — лестница исчерпана: авто-подъём по green снят, возврат
	// решает оператор (флап-шторм ndm-записей хуже болезни — шапка ridethrough.go).
	deadEgSticky bool
	// deadEgDegraded — деградация живёт (in-memory зеркало маркер-файла;
	// с диска поднимается лениво при первом тике после рестарта демона).
	deadEgDegraded bool
	// deadEgGreenAt — первая зелёная проба в окне деградации (hold лестницы);
	// красная проба обнуляет (_HOLD_ обязана быть непрерывной).
	deadEgGreenAt time.Time
	// deadEgWaitWarned / deadEgStickyWarned / deadEgNoAddrWarned — log-once
	// строки ожидания/липучки/без-адреса (reset на смене эпизода).
	deadEgWaitWarned   bool
	deadEgStickyWarned bool
	deadEgNoAddrWarned bool
	// rtEgHoldWarned — log-once hold-строки rideThroughTick (H4 v1.19.8):
	// окно держится на красном egress; reset на закрытии/уходе окна-вниз.
	rtEgHoldWarned bool
	// route-pin: источник истины — фактический `show ip route`; pins содержит
	// только пины, которые мы сами подтвердили (ip → хост-владелец из конфига;
	// "" = seed ServerIP от deploy до первой сверки)
	pins       map[string]string
	pinWarned  map[string]bool                // log-once: аномалии пина молчат не дольше одного состояния
	ndmcFn     func(string) string            // seam для тестов: подмена ndm CLI
	resolveFn  func(string) ([]net.IP, error) // seam для тестов: подмена резолвера
	intentPath string                         // seam для тестов: путь intent-файла ("" = дефолт)
	// rpGW — TTL-кэш next-hop дефолтного маршрута для route-pin вербов
	// (routepin_gateway.go, P0-1+P1-3): один show ip route на окно TTL
	// вместо вызова на каждый верб; miss и инвалидация не кэшируются.
	rpGW rpGWCache
	// waitPortFn — seam для тестов: ожидание порта движка (nil = прод-диал;
	// рестарт-цикл bootAutoup тестируется без реального :1080).
	waitPortFn func(addr string, timeout time.Duration) bool
	// egressProbeFn — seam egress-пробы стартового reconcile: already-up ветка
	// bootAutoup/лестницы дожитания (поле 27.12: ndm поднял Proxy0 при буте РАНЬШЕ
	// движка — «state: up» при мёртвом туннеле). nil = вердикта нет (прямые сборки
	// в тестах): already-up ветка живёт как прежде, без переподъёма; прод (New) —
	// egressProbe через relay.
	egressProbeFn func(addr string) error
	// ndmBr — budget/circuit-breaker на ndm-вызовы (ndm_budget.go): budget
	// на окно тика + backoff при недоступности core (поле 20.12: клин
	// превращался в stall тика ~2.7 мин, wedged sh-спавны копили pipe-fd).
	// Нулевое значение = passthrough (демоны без New() — тесты — не режутся).
	ndmBr ndmBreaker
	// enginePinPath/engineBackupPath — сеамы тестов гарда движка ("" = дефолт
	// engineguard.PinPath / BackupPath): /opt/etc в тестах не существует.
	enginePinPath    string
	engineBackupPath string
	// engineStatePath — сеам тестов: путь щеколды log-once громкого WARN
	// ("" = дефолт engineguard.StatePath; v1.19.5 B3).
	engineStatePath string
	// сеамы проб status() (kgate-010; nil = прод-реализация, паттерн ndm()):
	// тестам нужен детерминированный Status без shell/dial/clash-опроса.
	shFn        func(string) string // shell-пробы status(): pins/dns/fd/uptime/debugRaw
	clashModeFn func() string       // опрос clash /configs (на хосте без :9090 вернул бы unknown)
	ifaceFn     func(string) string // состояние интерфейса: "up" | "down" | "" (нет такого)
	// ruStatusFn — seam статуса ru (GET /api/v1/ru + respondRUDevices):
	// тестам нужно форсировать err-ветку 500 (аудит контрактов 1.19.6 P2:
	// err Apply раньше глотался — статус молча деградировал в zero-value).
	// nil = прод (ruStatus).
	ruStatusFn func() (ruexit.Result, error)
	// shRunFn — seam мутирующих shell-путей (iptables/tun-скрипты): тестам
	// нужен прогон тиков/restore БЕЗ реального sh. nil = прод sh().
	shRunFn func(string) string
	// subnetRunFn — seam чтения подсетей интерфейса (readIfaceSubnets):
	// тестам нужен детерминированный `ip addr show`. nil = прод sh().
	subnetRunFn func(string) string
	// discFn — seam kill-discovery (routeDiscovery, kgate-017: netlink вместо
	// листинга `ip rule`): тестам нужен детерминированный ndm-ландшафт без
	// живого netlink. nil = прод netlinkDiscovery().
	discFn func() routeDiscovery
	// dnsF — dns.aaaa: deny (1.11.0): локальный фильтр AAAA; nil = выключен.
	// atomic (каскад P2, Code-F2): писатель — тик рестарта фильтра, читатели —
	// status()/сигнальный обработчик; -race чисто через Load/Store.
	dnsF atomic.Pointer[dnsFilter]
	// dnsFWarned — log-once: ошибка bind фильтра молчит после первой.
	dnsFWarned bool
	// ctObs — conntrack-observability (батч v1.19.0 п.2, conntrack_obs.go):
	// read-only снапшот счётчиков ядерной таблицы conntrack на тик +
	// пороги/триггер.
	// Мутаций ядра нет по инварианту ADR-0002.8 (M1-manual). Писатель —
	// тело тика, читатель — status() без tickMu → свой mutex внутри.
	ctObs conntrackObs
	// stopping — SIGTERM/SIGINT получен (каскад P2, Code-F3): тик после флага
	// НЕ мутирует iptables; gracefulRestore дожидается текущего тика под
	// tickMu и возвращает direct-форму.
	stopping atomic.Bool
	// tickMu — сериализация тела тика с gracefulRestore (restore после
	// ОСТАНОВА тика, не посреди него).
	tickMu sync.Mutex
	// relayAssertWarned — log-once для тик-ассерта loopback-бинда релея
	// (ADR-0002 п.8; bind-time ассерт отказывает до поднятия, тик — контроль).
	relayAssertWarned bool
	// relayLogSeq/relayLogEvery — сэмплер per-connection lifecycle-логов релея
	// (поле 16.12: kgate.log 466MB/мес — каждая «cmd=N … accepted» строка).
	// relayLogSeq atomic: каждое соединение — своя горутина. relayLogEvery —
	// тестовый шов (0 = прод-дефолт relayLogSample).
	relayLogSeq   atomic.Uint64
	relayLogEvery int
	// relaySessions — gauge живых TCP-pipe сессий релея; relayCloseIdle/EOF/Reset —
	// счётчики причин закрытия pipe за жизнь демона (архком 23.12 п.1, AL M1.4:
	// без них пункт не принимается): idle = транспортный keepalive убил ногу
	// (ka-dead, blackhole без FIN), eof = чистый FIN/EOF, reset = прочее
	// (ECONNRESET/EPIPE и обрывы). Атомарные: по инкременту на conn-горутину,
	// читаются из status-горутин без блокировок.
	relaySessions   atomic.Int64
	relayCloseIdle  atomic.Int64
	relayCloseEOF   atomic.Int64
	relayCloseReset atomic.Int64
	// relayUDPSessions — gauge живых UDP-ассоциаций; relayUDPCloseIdle/Timeout/EOF
	// — счётчики причин их закрытия (заполнение наблюдаемости board 81a8ce16:
	// reap UDP жив, но TCP-only gauge закрывающиеся ассоциации не видел).
	// Словарь udpClose* в relay.go; атомарные, как TCP-пара выше.
	relayUDPSessions     atomic.Int64
	relayUDPCloseIdle    atomic.Int64
	relayUDPCloseTimeout atomic.Int64
	relayUDPCloseEOF     atomic.Int64
	// relayGrace/relayKA — тестовые швы таймингов pipe (0 = прод-дефолты
	// relayTCPFinGrace/relayKeepAlivePeriod). udpIdle/udpGrace — швы таймеров
	// UDP-ассоциации (0 = прод udpIdleTimeout/udpPeerGraceTimeout). Пишутся до
	// поднятия листенера.
	relayGrace time.Duration
	relayKA    time.Duration
	udpIdle    time.Duration
	udpGrace   time.Duration
	// relayPipeEvents — тестовый шов событий TCP-pipe (nil = прод, ноль
	// накладных): "up" — сразу после relaySessions.Add(1) (pipe под гейджем);
	// причина закрытия ("eof"/"idle"/"reset") — ПОСЛЕ всех обновлений
	// счётчиков pipe (noteClose + gauge-декремент в defer). Детерминированная
	// синхронизация тестов счётчиков вместо поллинга атомиков (D3 v1.19.6).
	relayPipeEvents chan string
	// Трекинг живости relay-слушателя (тикет 358c19ff): accept-горутина при
	// выходе закрывает relayDead (канал передан ей локально — урок 6afc8f69:
	// никакого close по полю), relayHealthTick на тике ловит смерть и
	// переподнявает слушатель. relayFails/relayNextRebind — бэкофф
	// мгновенных повторных смертей (3 попытки, дальше раз в минуту).
	// Писатели: Run (до старта тикера) и relayHealthTick (под tickMu);
	// согласование — под relayMu.
	relayMu         sync.Mutex
	relayLn         net.Listener
	relayDead       chan struct{}
	relayFails      int
	relayNextRebind time.Time
	// rebirth/quiet — wave B leg B1 (relayguard.go): per-destination backoff
	// + window budget bounding the ndm-side SNX rebirth retry loop at the
	// relay gate, and the windowed aggregator for per-attempt noise (upstream
	// dial errors / rejects / gated attempts). Lazy nil-safe init via
	// rebirthGuardFor/quietAggFor: tests construct Daemon{} directly.
	rebirthMu sync.Mutex
	rebirth   *rebirthGuard
	quietMu   sync.Mutex
	quiet     *quietAgg
	// logRotateKeep — тестовый шов размера хвоста ротации (0 = прод 10MB).
	logRotateKeep int64
	// memPress/memHeapMB — anti-thrash guard (v1.19.0 leg-4, memguard.go):
	// факт heap-давления с последнего замера (status mem: ok|pressure|n/a) и
	// HeapInuse MiB последнего замера (0 = кап выключен/замера не было).
	// Писатель — memGuardTick (тик под tickMu + boot-вызов Run до старта
	// горутин); читатели — status()/HTTP-горутины БЕЗ tickMu — atomic
	// (класс гонок alive/poisonLogged, волна 4 P3).
	memPress  atomic.Bool
	memHeapMB atomic.Uint64
	// ksKillWarned — log-once: аномалии discovery kill-слоя (b) (kgate-014,
	// WAN-iface / ndm-fwmark) молчат не дольше одного состояния.
	ksKillWarned map[string]bool
	// loudRoll — щеколда тик-повторов с окном/свёрткой (loudroll.go, волна G
	// нога D G5-1): общее пространство ключей с ksKillWarned, та же
	// дисциплина очистки (ksClearWarn/ksClearWarnPrefix гасят обе щеколды —
	// ОДИН механизм). Писатель — тиковая/вотчерная горутина под tickMu или
	// boot-путь до старта горутин (паттерн ksKillWarned, lock не вводится).
	loudRoll loudTracker
	// lastSupTick — момент последнего supervisorTick (пишется под tickMu в
	// начале тика; читается под тем же tickMu в verifySupervisor — nil-safe
	// вердикт «supervisor» вместо «<nil>» в /api/v1/verify, волна G нога D
	// G5-3, ночная находка v1.19.6: при живых тиках поле печаталось <nil>).
	lastSupTick time.Time
	// ksHLOnce/ksHLok — capability-проба xt_hashlimit один раз за жизнь
	// процесса (поле 16.12, Ultra: Entware-iptables без hashlimit — вербы
	// rate-лимитов KGATE_FAIL'или весь kill-батч каждый тик, INPUT-accept
	// тонул в красном батче). false = rate-лимиты icmp/tcp пропускаются,
	// DoS-гард несёт connlimit (он жив на этом ядре).
	ksHLOnce sync.Once
	ksHLok   atomic.Bool
	// ---- наблюдаемый факт kill-гарда (волна-Е E1, поле 28.12: статус рапортовал
	// kill_switch: strict — намерение, а не факт; цепочки сносились молча ----
	// ksFp — fingerprint последнего применённого desired (steady = ноль
	// мутаций); ksEverGood4/6 — семья хоть раз observed green в этой жизни
	// процесса (холодный первый тик НЕ объявляется «сносом»; per-family —
	// C1 F-1: KN-хост с IPv6-off не должен глушить loud-строку сноса v4);
	// tunKsSegs/tunKsSegsAt — снимок сегментов последнего успешного резолва
	// (обслуживание цепочек при флапе host-таблицы); ksBadSince4/6 — момент
	// перехода КАЖДОЙ СЕМЬИ в ЧИТАЕМЫЙ bad (возраст сноса; нечитаемый тик
	// своей семьи его не двигает — C1 F-3; per-family ведение — C4 W2-5,
	// прежний scopeGood терял эпизод v4 на partially-unknown тике); ksFactAt
	// — момент последней свёрки, давшей ХОТЬ ОДНУ читаемую семью (ok4||ok6 —
	// C4 W2-4 привёл тексты к коду; возраст последнего факта для
	// unknown-формы статуса).
	// Пишет ТОЛЬКО тиковая горутина под tickMu (паттерн reconfigRecycle);
	// ksObs — атомарный снапшот для status() без tickMu (паттерн routeGuard).
	ksFp        string
	ksEverGood4 bool
	ksEverGood6 bool
	tunKsSegs   []tunSegmentInput
	tunKsSegsAt time.Time
	ksBadSince4 time.Time
	ksBadSince6 time.Time
	ksFactAt    time.Time
	ksObs       atomic.Value // ksObsSnap
	// ---- KGATE/P33 (ks_watch.go): вотчер структуры KILLSWITCH + принудительный
	// guard-sweep на закрытии деплой-окна. Поля пишет/читает ТОЛЬКО горутина
	// вотчера под tickMu (тот же сериализатор, что у тика); ksWatchDone/
	// ksWatchStopOnce — lifecycle (паттерн ruFailoverMonitor). done-канал nil
	// до старта (легаси — вотчера нет, stop nil-safe).
	ksWatchWant     string // digest структурного среза последней сверки
	ksWatchCalm     int    // спокойных циклов на текущей ступени лестницы
	ksWatchUnknown  int    // подряд полностью нечитаемых проб (латч)
	ksWatchWinLive  bool   // deploy.epoch живым наблюдался (переход → свип)
	ksWatchStep     int    // индекс интервальной лестницы
	ksWatchDone     chan struct{}
	ksWatchStopOnce sync.Once
	// routeEng — активный route-engine (волна 2 P3, SIGTERM × rebuild):
	// gracefulRestore зовёт Stop() (stopping-гейт + mu-wait) ДО
	// iptables-restore — SIGTERM посреди rebuild не укладывает правила после
	// restore. nil до routesStart (тесты конструируют демон без движка).
	routeEng *routeEngine
	// dnsH — DNS health monitor (kgate-015): собственный тикер
	// dns.health.probe_interval, state-машины апстримов и идемпотентная
	// remediation ndm-вербов. nil = секция dns.upstreams пуста (легаси,
	// unmanaged — поведение байт-в-байт).
	dnsH *dnsHealthMonitor
	// entryFO — состояние фейловера hy2-входа (поле 15.12/16.12,
	// entry_failover.go). nil = ещё не было непустого tun.entry_failover —
	// ленивая инициализация в entryFailoverTick (байт-в-байт: пустой список =
	// ни состояния, ни активности).
	entryFO *entryFOState
	// foNote — статусная заметка фейловера для Status.Failover (тикет 4697e8f6:
	// деградация видима в /api/v1/status, не только в логе). Пишет только
	// тиковая горутина (entryResolveOutbound), читает HTTP-статус — отдельный
	// мьютекс, НЕ tickMu (status() зовётся без него).
	foNoteMu sync.Mutex
	foNote   string
	// exitIP cache (P3-7, v1.19.4): the tunnel's public egress IP for
	// Status.ExitIP and the panel payload — ONE probe path per process (the
	// panel no longer keeps its own). Written/read by HTTP status goroutines
	// — separate mutex, NOT tickMu (same discipline as foNote above).
	// exitIPCached() is the only probe entry point.
	exitIPMu sync.Mutex
	exitIP   string
	exitIPAt time.Time
	// Сеамы фейловера (nil = прод; тесты подменяют пробу/время/рестарт/живость
	// — детерминированная state machine без реального HTTP и спавна):
	entryProbeBases   []string         // базы clash API для перебора (nil/пусто = прод d.clashEndpoints(): 127.0.0.1 + 192.168.1.1)
	entryProbeTimeout time.Duration    // HTTP-таймаут пробы (0 = прод 6s)
	entryProbeGet     entryProbeGetFn  // HTTP GET пробы (nil = прод net/http)
	entryNowFn        func() time.Time // часы (nil = time.Now) — cooldown-тесты
	entryRestartFn    func() error     // рестарт движка (nil = прод mgr.restart) — spy; error = честный провал recycle (BUG-S99 wave-3)
	entryAliveFn      func() bool      // «движок жив» (nil = прод mgr.aliveRead)
	// subRF — состояние автообновления подписки (v1.17.0, subscribe_refresh.go).
	// nil = фича выключена декларацией (легаси: ни горутины, ни state-файла).
	subRF *subRefreshState
	// ruFO — RU-FAILOVER монитор (v1.18.4, ru_failover.go): проба прямого
	// пути провайдера + гистерезис + триггер ререндера при флипе. nil =
	// tun-секция пуста (легаси/fallback — поверхности RU-оси нет, поведение
	// байт-в-байт).
	ruFO *ruFailoverMonitor
	// ruProbeDialFn — сеам TCP-пробы RU-FAILOVER (тесты: детерминированный
	// вердикт без сети). nil = прод prodRUProbeDial.
	ruProbeDialFn func(addr string, timeout time.Duration) error
	// Сеамы автообновления (nil = прод): фетч, рестарт движка, путь
	// state-файла, рандом jitter — детерминированные тесты цикла.
	subFetchFn func(url string, timeout time.Duration) ([]byte, error)
	// subFetchConvergedFn — сеам ПАРНОЙ пробы поколения (конвергенция
	// 23.12 п.7): возвращает СОВЕРШЕННО тело (или *subscribe.FeedDivergedError,
	// или ошибку). nil = прод: два subFetch с интервалом PairGap. Тестам
	// подаётся напрямую (одна «цикловая» проба очереди payload).
	subFetchConvergedFn  func(url string, timeout time.Duration) ([]byte, error)
	subRestartFn         func() error
	subStatePathOverride string
	subRandFn            func() float64
	// v1.18.5: прямой исход RU привязан к живому не-VPN интерфейсу;
	// российский выход — продуктовый режим, не clash Global.
	ruDirectArmed bool
	ruPathMu      sync.Mutex
	ruIface       string
	ruPathHealthy bool
	ruPathAt      time.Time
	ruLog         func(string)
	ruIfaceList   func() []string
	ruIfaceProbe  func(string) (bool, string)
	ruFrontProbe  func(ruexit.Front) bool
	ruNodeSticky  string
	ruPrevEnabled bool
	// routeGuard — loud-счётчик anti-loop guard'а последнего рендера
	// (нога route-loop v1.19.x, summarizeTunGuard): «throw=N pin=M iface=X»
	// | «off». Пишется tunTick под tickMu, читается status() — atomic, без
	// новой блокировки (паттерн memHeapMB).
	routeGuard atomic.Value // string
	// lastOscVerdict — состояние OSC-поля статуса (oscRoundMark): "running"
	// (круг идёт, К5-hardening п.4) или вердикт последнего завершённого круга
	// toggle (osc_toggle.go), "" = кругов не было. Пишет HTTP-горутина
	// toggleHandler, читает status() — atomic (паттерн routeGuard).
	lastOscVerdict atomic.Value // oscRoundMark
	// stackMode — текущий режим стека с моментом вступления (К7-A, лег A-1):
	// fallback = деградация (эпизод 25.12 09:44-12:00: демон автостартовал в
	// окно без tun и 2ч16м жил в fallback молча — поле stack факт показывало,
	// но ни «since», ни вступления/повышения никто не видел). Пишут boot и
	// supervisorTick, читает status() — atomic (паттерн routeGuard).
	stackMode atomic.Value // stackModeMark
	// circleMu — guard круга мутации (каскад-ревью GUARD, спека §4 «вторая
	// мутация при открытом окне = отказ»): toggle-круг и policy set/all-круги
	// сериализуются им; вторая мутация при открытом круге (или при живом
	// операционном окне — deploy.epoch/реinstall.window, design P2
	// фикс-волны 3A) отказывается ДО любых вербов. Под этим же
	// mutex'ом выполняются baseline-писатели read-modify-write
	// (policy_persist.go recordPolicyBinding) — конкуренция двух записей
	// baseline физически исключена. circleStamp — содержимое штампа
	// deploy.epoch, записанного ЭТИМ кругом (снятие — только своё: чужой
	// штамп deploy-CLI не затирается).
	circleMu    sync.Mutex
	circleStamp string
	// tunGenSeen — успешная генерация конфига tunTick уже была (К5-hardening
	// п.1, поле 24.12: doh-декларация не доезжала до живого конфига). На
	// ПЕРВОЙ генерации жизни процесса dns-only-дефер запрещён (см. tunTick):
	// конфиг на диске мог остаться от OSC-отката/прошлого демона ДО смены
	// декларации, и дефер глотал декларационную дельту dns-блока навсегда.
	// Пишется только под tickMu (тело tunTick) — atomic ради честного
	// happens-before с тестами, тикающими мимо мьютекса.
	tunGenSeen atomic.Bool
	// sbVersionFn — тест-сеам зонда версии ядра (nil = прод shRun
	// `sing-box version`), паттерн shRunFn/restartFn.
	sbVersionFn func() string
	// сеамы пробы набора целей (nil = прод TLS/резолв с привязкой к интерфейсу)
	ruProbeTLS     func(iface, addr, sni string, timeout time.Duration) error
	ruProbeResolve func(iface, name string, timeout time.Duration) (string, error)
	// dnsFO — DNS-FAILOVER монитор (dns_failover.go): смерть туннеля вешала
	// LAN-резолв (detour-апстримы через мёртвый транспорт). nil = DNS не
	// через туннель или секция не управляется — фейловер не заводится.
	dnsFO *dnsFailoverMonitor
	// dnsBL — состояние громких строк/счётчика DNS-BLOCKLIST
	// (dns_blocklist.go); в памяти, без файла. nil = тик ещё не был —
	// ленивая инициализация в dnsBlocklistTick.
	dnsBL *dnsBLState
	// exitNatArmed — цепочка KGEXITNAT (no-masquerade исключение LAN-src
	// exit-устройств на utkg, exit_nat.go, v1.18.10) вооружена тиком: при
	// опустошении exit_devices/off её надо снять (даже если ndm затёр правила —
	// снятие идемпотентно). exitNatGhostChecked — одноразовая проба призрака
	// на жизнь процесса: цепочка переживает kill -9 в iptables, in-memory флаг
	// — нет (симметрия downgradeKillChains); взводится после любого
	// собственного верба (вооружение/верифицированное снятие), дальше пустой
	// список = ноль вербов. Оба поля пишет ТОЛЬКО тиковая горутина (tickMu).
	exitNatArmed        bool
	exitNatGhostChecked bool
	// reconfigRecycle — коалесинг целевых reconfig-рестартов движка (v1.19.0
	// leg-1, архком 23.12 п.3c): tunTick меняет конфиг на диске сразу,
	// recycle откладывается до истечения окна тишины (reconfigRecycleWindow);
	// повторная декларация внутри окна переставляет pending-цель (последняя
	// побеждает) — полевой churn «одна правка = 2 полных рестарта через
	// 7-14с» (31 recycle/сутки, позиция SRE c1b97885) схлопывается в один.
	// Путь crash-restart супервизора (mgr.ensure) сюда не проходит и НЕ
	// подавляется (resilience); pending не переносится через deploy.epoch
	// (отменяется — деплой сам рестартует движок, тик перезаявит при надобности).
	// Писатель — только тиковая горутина (tickMu).
	reconfigRecycle struct {
		pending bool
		since   time.Time // момент последней декларации — окно отсчитывается от неё
		count   int       // сколько деклараций сливается в этот recycle
	}
	// reconfigRestartFn — сеам recycle-флуша (nil = прод mgr.restart),
	// паттерн entryRestartFn: тесты — spy без реального спавна.
	reconfigRestartFn func() error
}

// dnsFilterLoad / dnsFilterStore — единственный доступ к dnsF (atomic).
func (d *Daemon) dnsFilterLoad() *dnsFilter { return d.dnsF.Load() }

func (d *Daemon) dnsFilterStore(f *dnsFilter) { d.dnsF.Store(f) }

// shRun — shell для МУТИРУЮЩИХ путей (iptables/tun-скрипты, restore). nil
// seam = прод sh(). Отличие от shp: shp — read-only пробы status().
func (d *Daemon) shRun(script string) string {
	if d.shRunFn != nil {
		return d.shRunFn(script)
	}
	return sh(script)
}

// shQuote — sh-одинарные кавычки (каскад P3): внутри '...' /bin/sh не
// интерпретирует НИЧЕГО кроме закрывающей кавычки — путь с пробелами,
// "$", backticks безопасен. (strconv.Quote — Go-литерал, НЕ shell: "$(x)"
// и `cat` внутри него исполняются.)
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// firstLine — первая строка многострочного sh-вывода (компактный лог).
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// iptablesApplyFailed — поверхность отказа iptables-apply: ERR-префикс sh()
// ИЛИ маркер отказа верба (каскад P1: мутирующие вербы носят KGATE_FAIL:<i>).
func iptablesApplyFailed(out string) bool {
	return strings.HasPrefix(out, "ERR(") || strings.Contains(out, "KGATE_FAIL:")
}

func New(cfg *model.Config) *Daemon {
	daemonTZ = cfg.Daemon.LogTZ
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg), pinWarned: map[string]bool{}}
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, nowFn: time.Now}
	d.ndmcFn = d.ndmc                  // тесты подменяют ndmcFn/resolveFn фейками
	d.resolveFn = tcpLookupIP          // endpoint-пины: DNS-over-TCP (анти- poisoning)
	d.singboxAliveFn = procScanSingbox // web-switch adoption: жив ли движок (тесты подменяют)
	d.egressProbeFn = d.egressProbe    // already-up egress-гейт bootAutoup: проба через relay (тесты подменяют)
	bootAt := time.Now()
	d.markEngineStart(bootAt)  // движок стартует вместе с демоном (E5: под мьютексом — мониторы читают окно прогрева)
	d.daemonStartedAt = bootAt // граница «подъём этого бута» для early-up детекции (P1-2)
	// C1 design F-2: любой успешный спавн движка (ensure crash-путь, recycle
	// restart) взводит окно прогрева тем же примитивом. Тестовые сборки
	// Daemon{} без New() вешают attachEngineSpawnStamp сами, где это — предмет теста.
	d.attachEngineSpawnStamp()
	d.shFn = sh
	d.clashModeFn = d.clashMode
	d.ifaceFn = interfaceState
	return d
}

// ndm — вызов ndm CLI через seam (в проде это d.ndmc, тесты подменяют
// ndmcFn). Перед спавном — дверь breaker'а (ndm_budget.go): budget окна тика
// + backoff при недоступности core; зарезанный вызов возвращает ERR-sentinel
// (ndmcFailed/ndmExecFailed совместимы), реальный спавн не выполняется —
// wedged core больше не будит stall тика и не копит exec-спавны.
func (d *Daemon) ndm(cmd string) string {
	if sentinel, blocked := d.ndmBr.gate(); blocked {
		return sentinel
	}
	var out string
	if d.ndmcFn != nil {
		out = d.ndmcFn(cmd)
	} else {
		out = d.ndmc(cmd)
	}
	d.ndmBr.observe(out)
	return out
}

// shp — shell-проба status() через seam (в проде sh(); nil = прод, чтобы
// прямо сконструированные в тестах демоны не падали).
func (d *Daemon) shp(script string) string {
	if d.shFn != nil {
		return d.shFn(script)
	}
	return sh(script)
}

// clashState — опрос clash-режима через seam (в проде d.clashMode()).
func (d *Daemon) clashState() string {
	if d.clashModeFn != nil {
		return d.clashModeFn()
	}
	return d.clashMode()
}

// ifaceStateFn — состояние интерфейса через seam (в проде interfaceState).
func (d *Daemon) ifaceStateFn(name string) string {
	if d.ifaceFn != nil {
		return d.ifaceFn(name)
	}
	return interfaceState(name)
}

// warnPlaceholders fails loud on un-edited template configs: the packaged
// examples carry placeholder credentials, and a daemon silently supervising a
// placeholder sing-box looks healthy (Proxy0 up) while no traffic moves.
func (d *Daemon) warnPlaceholders(logger func(string)) {
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		return // missing config is reported elsewhere; do not duplicate
	}
	var hits []string
	for _, m := range []string{"HY2_PASSWORD", "hy2.example.com"} {
		if strings.Contains(string(b), m) {
			hits = append(hits, m)
		}
	}
	if len(hits) == 0 {
		return
	}
	d.cfgWarn = true
	_ = d.toggle("down") // a stale raised Proxy0 would blackhole the whole LAN
	logger("КОНФИГ НЕ НАСТРОЕН: " + d.cfg.Daemon.SingBoxConfig +
		" содержит плейсхолдеры (" + strings.Join(hits, ", ") + ") — туннель работать НЕ будет.")
	logger("Замени server/password реальными значениями, затем: /opt/etc/init.d/S99kgate restart")
}

// ---- shell wrappers ----

// shTimeout — потолок одного sh()-вызова. Прежний sh() висел навсегда на
// wedged ndm core внутри скрипта (пробы status() с вложенным /bin/ndmc):
// каждый вешавшийся вызов держал pipe-концы и HTTP-конн до смерти дерева —
// exec-спавны дали 8420 pipe-fd в fd-таблице демона (поле 20.12, зонд
// 21.12). Потолок роняет вызов в ERR-поверхность, вызывающий освобождается
// детерминированно.
var shTimeout = 35 * time.Second

// shWorkerSettled — тестовый шов завершения воркера sh() (паттерн
// PVSleep/oscSettleSleep, К7-C5): воркер дёргает его ПОСЛЕ завершения своей
// ветви (репа дерева + журнал + поверхность в done). Прод — nil (ноль
// стоимости). Тесты spawn-pending гонки (ndm_budget_test) ждут шов вместо
// реальных sleep-опросов /proc+журнала: детерминизм вместо гонки
// планировщика с 3s-дедлайнами.
var shWorkerSettled func()

// shWrapSuffix — хвост обёртки тела скрипта. Обязателен: sh (dash) EXEC-
// оптимизирует последнюю простую команду — одно-командный скрипт («ps w»)
// замещает sh тем же pid, cmdline перестаёт быть «/bin/sh -c …», и
// валидация журнала сирот (sh_ledger.go: точная атрибуция по cmdline+hash)
// отказала бы каждому такому дереву. Хвост — builtins (exec-opt исключён)
// с СОХРАНЕНИЕМ exit-статуса тела ($_rc): без него обёртка маскировала бы
// ненулевой exit оригинала (check-гейт sing-box, iptables ERR-поверхности).
const shWrapSuffix = "\n_rc=$?\nexit $_rc"

// shWrapScript — тело, которое реально исполняется и попадает в журнал
// (hash атрибуции считается над этой же строкой — консистентность).
func shWrapScript(script string) string {
	return script + shWrapSuffix
}

// sh — shell-вызов с таймаутом и детерминированной зачисткой дерева.
// Ребёнок живёт в СВОЕЙ процесс-группе (Setsid): на таймауте групповой
// SIGKILL добивает и sh, и вложенный ndmc (прямой Kill добил бы только sh,
// а чтение пайпа висело бы дальше — вложенный ndmc держал бы write-конец).
// Похоронный агент дожидается в фоне завершения (EOF пайпов → Wait → репа →
// закрытие пайп-fd) — при True-D-state вложенном процессе (ядро держит
// процесс до выхода из системного вызова) пайпы освобождаются в момент
// смерти дерева; вызывающий и его конн freed в любом случае. Сироты после
// смерти САМОГО демона подчищает старт-свип по журналу (sh_ledger.go,
// требование TL-гейта: Pdeathsig+trap недостоверны — шелл-трап не срабатывает
// под ожиданием wedged-внука в подстановке).
func sh(script string) string {
	body := shWrapScript(script)
	// Снимок потолка на входе: async-горутины ниже (воркер, самопроверка)
	// читают локал, а не изменяемый глобал — чтение шва из фоновой горутины
	// гонится с его restore в тестах (верdict -race волны-13).
	timeout := shTimeout
	cmd := exec.Command("/bin/sh", "-c", body)
	cmd.Env = daemonEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	// pid — atomic: его пишет спавн-горутина (после Start), читают обе ветви
	// select'а; прямой доступ cmd.Process из ветвей = data race.
	var pid atomic.Int64
	// Дедлайн един для обеих сторон гонки «таймаут vs медленный Start»:
	// ветвь таймаута select'а выходит по нему, спавн-горутина после
	// успешного Start() сверяется с ним же (самопроверка ниже).
	deadline := time.Now().Add(timeout)
	head := firstLine(script)
	if len(head) > 200 {
		head = head[:200]
	}
	done := make(chan string, 1)
	go func() {
		// снимок шва на входе горутины: тест ставит его ДО sh() — гонки с
		// restore в cleanup нет (happens-before через go-стейтмент)
		if settled := shWorkerSettled; settled != nil {
			defer settled()
		}
		if err := cmd.Start(); err != nil {
			done <- fmt.Sprintf("ERR(%v): ", err)
			return
		}
		pid.Store(int64(cmd.Process.Pid))
		shLedgerAdd(int(pid.Load()), body) // журнал сирот-рестарта (sh_ledger.go)
		// Самопроверка дедлайна (гонка таймаута с голодным Start): ветвь
		// таймаута могла выйти при pid==0 — Start ещё не вернулся (голодание
		// планировщика под load), kill'а не было и некому было: дерево
		// дозаводится БЕЗ присмотра/потолка. Воркер сам добивает группу,
		// репает (Wait ниже), снимает запись журнала и возвращает ту же
		// ERR-поверхность в буферизованный done — sh() уже вышел, читателя
		// нет, канал не течёт.
		if time.Now().After(deadline) {
			_ = syscall.Kill(-int(pid.Load()), syscall.SIGKILL)
			_ = cmd.Wait() // репа дерева: EOF пайпов → закрытие fd, зомби убран
			shLedgerRemove(int(pid.Load()))
			done <- fmt.Sprintf("ERR(sh timeout %v): %s", timeout, head)
			return
		}
		waitErr := cmd.Wait() // Wait дожидается и копий пайпов (EOF → закрытие)
		if waitErr != nil {
			done <- fmt.Sprintf("ERR(%v): ", waitErr) + strings.TrimSpace(buf.String())
			return
		}
		done <- strings.TrimSpace(buf.String())
	}()
	select {
	case out := <-done:
		if p := pid.Load(); p != 0 {
			shLedgerRemove(int(p))
		}
		return out
	case <-time.After(time.Until(deadline)):
		if p := pid.Load(); p != 0 {
			_ = syscall.Kill(-int(p), syscall.SIGKILL) // вся группа: sh + вложенный ndmc
			go func() {
				<-done // похоронный агент: репа + закрытие пайп-fd + снятие записи журнала
				shLedgerRemove(int(p))
			}()
			return fmt.Sprintf("ERR(sh timeout %v): %s", timeout, head)
		}
		// Start ещё не вернулся (pid==0): killить некого — прежний код выходил
		// БЕЗ kill/похоронного агента. Спавн-горутина после Start видит
		// истёкший дедлайн и убирает дерево сама (самопроверка выше); здесь
		// честный sentinel о зависшем спавне.
		return fmt.Sprintf("ERR(sh timeout %v): spawn pending: %s", timeout, head)
	}
}

// daemonTZ — таймзона логов демона (yaml daemon.log_tz). Пусто = системная;
// на Keenetic /etc/localtime обычно отсутствует → Go пишет UTC, что путает
// сверку с ndm-логами (поле 2026-12-01: «замёрзший лог» оказался UTC/MSK-конфузом).
var daemonTZ string

// daemonEnv returns a deterministic environment: rc.unslung may hand a
// stripped env at boot, making ndmc/grep inside status scripts behave
// differently compared to a restart from an ssh session.
func daemonEnv() []string {
	env := []string{
		"PATH=/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin:/sbin:/usr/sbin:/bin:/usr/bin",
		"HOME=/",
		"TERM=linux",
	}
	if daemonTZ != "" {
		env = append(env, "TZ="+daemonTZ)
	}
	// CA fallback: firmware normally ships /etc/ssl/certs (sing-box TLS to the
	// hy2 server works out of the box). The ipk-shipped bundle covers firmware
	// builds without a system cert dir; only set it then, so we never override
	// fresher firmware roots with a stale bundle.
	if _, err := os.Stat("/etc/ssl/certs"); err != nil {
		if _, err := os.Stat("/opt/etc/kgate/ca-bundle.crt"); err == nil {
			env = append(env, "SSL_CERT_FILE=/opt/etc/kgate/ca-bundle.crt")
		}
	}
	return env
}

func (d *Daemon) ndmc(cmd string) string {
	// defense-in-depth (wave-1 D6): the filter stays — ndm parses the verb
	// itself and no legitimate call site passes $/backtick; refusal instead
	// of partial escaping. kgate-002: the verb now goes to /bin/ndmc as a
	// DIRECT argv element under a PTY — no shell in between, so the old
	// quote-escaping into sh -c "…" is gone together with the interpolation
	// surface.
	if strings.ContainsAny(cmd, "$`") {
		return fmt.Sprintf("ERR(ndmc: cmd rejected, '$'/backtick not allowed: %q)", cmd)
	}
	// PTY обязателен: без tty ndmc клипует вывод (хвост show running-config
	// теряется при росте конфига — полевой факт 2026-11-12, CHANGELOG 1.8.2;
	// ssh-нога закрыта deploy'ем, локальная демон-нога — kgate-002).
	// sh()-совместимая ERR-поверхность — контракты ndmExecFailed/ndmcFailed.
	out, err := ptyRun(ndmCmd(cmd), ndmcTimeout)
	if err != nil {
		return fmt.Sprintf("ERR(%v): %s", err, strings.TrimSpace(out))
	}
	return strings.TrimSpace(out)
}

// ---- process manager ----

type proc struct {
	name        string
	bin         string
	args        []string
	logfile     string
	pidfile     string
	cmd         *exec.Cmd
	backoff     time.Duration // растущий интервал задержки спавна (crash-loop)
	nextRetryAt time.Time     // МЕНЬШЕ которого спавн отложен (каскад P3: вместо Sleep, блокировавшего весь тик до 5 минут)
	lastStart   time.Time     // момент последнего успешного спавна (crash-loop детект)
	fastDeaths  int           // подряд умерших в течение тика после старта
	// deferLoggedFor — «спавн отложен до HH:MM:SS» залогирован для ЭТОГО окна
	// (волна 2 P3): каждый тик в том же backoff-окне молчит; новое окно
	// (новое nextRetryAt) шумит один раз.
	deferLoggedFor time.Time
	// poisonLogged — «pidfile отравлен, процесс жив по ps» залогирован для
	// ЭТОГО эпизода (волна 2 P3, паттерн deferLoggedFor): тики в том же
	// poisoned-состоянии молчат; сброс при выходе из состояния — следующий
	// эпизод шумит один раз.
	poisonLogged bool
	// killed — seam тестов: pidfile-фейл-путь запросил снятие процесса
	// (выставляется ДО Kill, независимо от исхода доставки — факт запроса,
	// не подтверждение смерти; смерть подтверждает exitCh).
	killed bool
	// exitCh — seam тестов: закрыт, когда reaper-горутина дождалась выхода
	// (cmd.Wait() вернулся). Прямое доказательство «вышел И отрепан» —
	// в отличие от kill(pid,0), который на зомби возвращает успех до репа.
	exitCh chan struct{}
	// poisoned — pidfile существует, но нечитаем/мусор (каскад-2): pid
	// владельца неизвестен. Спавн без подтверждённой смерти старого процесса
	// = сирота (два движка на один конфиг и порт); до ps-подтверждения смерти
	// спавн заблокирован (ensure).
	poisoned bool
	// adoptWaitLogged — «живой движок найден (pid N), но health-порт не
	// отвечает — спавн отложен» залогировано для ЭТОГО эпизода (log-once,
	// паттерн poisonLogged; тикет b83f0d40). Сброс: движок исчез из /proc
	// или принят (adopt).
	adoptWaitLogged bool
}

func newProcManager(cfg *model.Config) *procManager {
	d := cfg.Daemon
	m := &procManager{cfg: cfg}
	// xray is no longer used: replaced by the built-in tolerant SOCKS relay (:1090).
	m.procs = []*proc{
		{name: "sing-box", bin: d.SingBoxBin, args: []string{"run", "-c", d.SingBoxConfig}, logfile: d.SingBoxLog,
			pidfile: "/opt/var/run/kgate-singbox.pid"},
	}
	return m
}

type procManager struct {
	cfg   *model.Config
	procs []*proc
	// psFn — seam тестов: снимок "ps w" (прод: sh()). nil = прод-путь.
	psFn func() string
	// liveEnginePIDFn — seam тестов adopt-ветки ensure (тикет b83f0d40):
	// pid живого внешнего sing-box, 0 = нет. nil = прод /proc-scan
	// (scanLiveEnginePID). Вызывается только когда adopt-гейт пройден
	// (proc — сконфигурированный движок, relay_upstream задан).
	liveEnginePIDFn func() int
	// onEngineSpawn — хук успешного спавна (фикс-подсрез C1, design F-2):
	// вызывается в конце start() ПОСЛЕ записи pidfile — ensure (crash-spawn)
	// и restart (recycle) идут через него. nil = тестовые сборки без
	// демона. New() вешает markEngineStart: любой САМОДЕЛАНЫЙ рестарт
	// взводит окно прогрева, иначе dnsFO/ruFO/flapSelfHeal/adoption видят
	// свежеподнятый движок «не прогретым» (тот же stale кормит гейты).
	onEngineSpawn func()
}

// aliveCheck — ЧИСТАЯ проверка живости (pidfile → pid → /proc): proc-поля не
// трогает. poisonedOk=false ⇒ pidfile отсутствует — состояние эпизода не
// определено, вызывающий не должен менять p.poisoned.
func (m *procManager) aliveCheck(p *proc) (running bool, poisoned bool, poisonedOk bool) {
	b, err := os.ReadFile(p.pidfile)
	if err != nil {
		// pidfile есть, но нечитаем (права/диск) — отравлен: владельца не знаем
		if !os.IsNotExist(err) {
			return false, true, true
		}
		return false, false, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		// мусор в pidfile (обрыв записи, чужая строка) — отравлен (каскад-2)
		return false, true, true
	}
	st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false, false, true
	}
	// a zombie sits in /proc but is not running — do not count it as alive
	for _, l := range strings.Split(string(st), "\n") {
		if strings.HasPrefix(l, "State:") && strings.Contains(l, "Z") {
			return false, false, true
		}
	}
	return true, false, true
}

// alive — ensure-путь (ТОЛЬКО под tickMu): проверка + обновление
// poisoned/poisonLogged. Мутации этих флагов — только под tickMu (ensure и restart-путь tunTick): HTTP-горутина
// с мутирующей alive = гонка с supervisorTick (волна 4 P3).
func (m *procManager) alive(p *proc) bool {
	running, poisoned, ok := m.aliveCheck(p)
	if ok {
		p.poisoned = poisoned
		if !poisoned {
			p.poisonLogged = false // выход из poisoned-состояния (pidfile снова читаем)
		}
	}
	return running
}

// aliveRead — status-путь (HTTP-горутины /api/v1/status и /api/v1/verify
// зовут status() БЕЗ tickMu): та же чистая проверка, НО без мутаций
// poisoned/poisonLogged — иначе параллельно с supervisorTick потерянные
// апдейты флагов (волна 4 P3).
func (m *procManager) aliveRead(p *proc) bool {
	running, _, _ := m.aliveCheck(p)
	return running
}

func (m *procManager) start(p *proc) error {
	if spawnHook != nil {
		spawnHook() // seam тестов (BUG-S99 wave-2): счётчик спавнов restart-цикла
	}
	logf, err := os.OpenFile(p.logfile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer logf.Close()
	// the FD limit is set on the DAEMON (unix.Setrlimit in Run) — children inherit it.
	// (SysProcAttr.Rlimit is unavailable on arm64, and busybox ash chokes on the
	// sh-wrap ulimit form.)
	cmd := exec.Command(p.bin, p.args...)
	// capacity (v1.18.8): GOMEMLIMIT движку — рендер limits.memory_mb в cmd.Env
	// (sing-box — Go-процесс, своей конфиг-ручки memory-limit не имеет; env
	// при спавне — продуктовый путь). off → nil → наследование env демона
	// как прежде; on → явный ключ в хвосте os.Environ() (Go dedup: последний
	// ключ выигрывает — лимит детерминирован независимо от того, как
	// стартовал сам демон; internal/model/limits.go).
	cmd.Env = m.cfg.MemoryLimitEnv(os.Environ())
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// reaper: collect the exit status of a dead child (otherwise zombies in /proc
	// lie to alive); exitCh — детерминированный сигнал «отрепан» для тестов.
	// Канал фиксируется ЛОКАЛЬНО (тикет 6afc8f69): прежний close(p.exitCh)
	// читал ПОЛЕ в момент close — при crash-loop (spawn→смерть→spawn) второй
	// start перезаписывал p.exitCh новым каналом раньше, чем первый reaper
	// добирался до close; первый reaper закрывал УЖЕ НОВЫЙ канал, второй
	// падал «close of closed channel» — паника валила ВЕСЬ демон (поле
	// 01:10:13Z: стек мёртв до ручного S99 start).
	exitCh := make(chan struct{})
	p.exitCh = exitCh
	p.cmd = cmd
	go func() {
		_ = cmd.Wait()
		close(exitCh)
	}()
	p.backoff = 0
	p.nextRetryAt = time.Time{}
	p.lastStart = time.Now()
	// pidfile — контракт alive(): запись не удалась → процесс немедленно снят
	// (каскад P3: иначе живой процесс БЕЗ pidfile переживал бы следующий тик
	// как «мёртвый» и на каждом тике спавнился заново — стая сирот).
	if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(cmd.Process.Pid)), 0644); err != nil {
		p.killed = true
		if kerr := cmd.Process.Kill(); kerr != nil {
			// Либо уже умер и отрепан (os: process already done), либо доставка
			// не удалась (harden-поды: seccomp/AppArmor signal mediation) — до
			// этого места ошибка глоталась и сирота оставалась невидимой.
			select {
			case <-p.exitCh: // умер и отрепан — «снят» выполнено, kerr не важен
			case <-time.After(2 * time.Second):
				return fmt.Errorf("pidfile %s: %w (kill: %v — процесс НЕ подтверждённо снят)", p.pidfile, err, kerr)
			}
		}
		return fmt.Errorf("pidfile %s: %w (процесс снят)", p.pidfile, err)
	}
	if m.onEngineSpawn != nil {
		m.onEngineSpawn() // C1 design F-2: успешный спавн — окно прогрева взводится (см. поле)
	}
	return nil
}

func (m *procManager) killAll() {
	// via ps (busybox killall is unreliable for these names)
	out := sh(`ps w | awk "/[s]ing-box|[x]ray/ && \$NF !~ /awk|sh -c/ {print \$1}"`)
	for _, s := range strings.Fields(out) {
		if pid, err := strconv.Atoi(s); err == nil && pid != os.Getpid() {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	for _, p := range m.procs {
		os.Remove(p.pidfile)
	}
	time.Sleep(time.Second)
}

// processAliveByName — подтверждение смерти без pid (pidfile отравлен):
// имя бинаря ищется в снимке "ps w" как argv-токен. Собственный sh-процесс,
// исполняющий ps, имени бинаря не несёт — самоповтор исключён.
func (m *procManager) processAliveByName(p *proc) bool {
	snap := sh("ps w")
	if m.psFn != nil {
		snap = m.psFn()
	}
	name := filepath.Base(p.bin)
	for _, line := range strings.Split(snap, "\n") {
		for _, f := range strings.Fields(line) {
			if f == name || strings.HasSuffix(f, "/"+name) {
				return true
			}
		}
	}
	return false
}

// liveEnginePID — pid живого внешнего sing-box (0 = нет). Seam тестов
// liveEnginePIDFn; прод — /proc-scan по argv-токену «sing-box» (паттерн
// processAliveByName, но по /proc — нужен именно PID для adopt'а).
// Вызывается из ensure только после adopt-гейта (proc — сконфигурированный
// движок).
func (m *procManager) liveEnginePID(p *proc) int {
	if m.liveEnginePIDFn != nil {
		return m.liveEnginePIDFn()
	}
	return scanLiveEnginePID(filepath.Base(p.bin))
}

// scanLiveEnginePID — /proc-scan живого процесса по имени бинаря: argv
// содержит точный токен name или путь, оканчивающийся на /name. Зомби
// пропускается: запись в /proc есть, но ни bbolt-lock, ни порт зомби не
// держит — adopt'ить нечего, спавн-путь легитимен. Ошибка чтения /proc
// («движка нет») — spawn-путь без ложного adopt'а.
func scanLiveEnginePID(name string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if !e.IsDir() || !isPid(e.Name()) {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue // исчез при скане / нечитаем — мимо
		}
		if !cmdlineHasArg(b, name) {
			continue
		}
		if st, err := os.ReadFile("/proc/" + e.Name() + "/status"); err == nil && isZombieStatus(st) {
			continue
		}
		pid, _ := strconv.Atoi(e.Name())
		return pid
	}
	return 0
}

// cmdlineHasArg — NUL-разделённый argv процесса содержит точный токен name
// или путь с хвостом /name. Подстрочный Contains не годится: «…--config
// sing-box.json…» чужого процесса дал бы ложный adopt.
func cmdlineHasArg(cmdline []byte, name string) bool {
	for _, f := range strings.Split(string(cmdline), "\x00") {
		if f == name || strings.HasSuffix(f, "/"+name) {
			return true
		}
	}
	return false
}

// isZombieStatus — /proc/<pid>/status в состоянии State: … Z (зомби).
func isZombieStatus(status []byte) bool {
	for _, l := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(l, "State:") && strings.Contains(l, "Z") {
			return true
		}
	}
	return false
}

// engineHealthy — движок отвечает на своём порту: TCP-проба relay_upstream
// (тот же адрес, куда стучится релей; TCP-accept = слушает и принимает —
// «живой и здоровый» из брифа тикета b83f0d40).
func engineHealthy(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (m *procManager) ensure() []string {
	var report []string
	for _, p := range m.procs {
		if m.alive(p) {
			if p.backoff != 0 { // log only the Dead->Alive transition
				report = append(report, p.name+": running (восстановлен)")
				p.backoff = 0
				p.nextRetryAt = time.Time{}
			}
			if !p.lastStart.IsZero() && time.Since(p.lastStart) > 5*time.Minute {
				p.fastDeaths = 0 // живёт дольше 5 минут — crash-loop счётчик в ноль
			}
			continue
		}
		// pidfile-poisoned (каскад-2): pidfile нечитаем/мусор — pid владельца
		// неизвестен, alive() пометил p.poisoned. Спавн без подтверждённой
		// смерти старого процесса = сирота (второй движок на тот же конфиг и
		// порт); до ps-подтверждения смерти спавн заблокирован.
		if p.poisoned {
			if m.processAliveByName(p) {
				// log-once per эпизод (волна 2 P3, паттерн deferLoggedFor):
				// прежде строка append'илась каждый тик супервизора
				if !p.poisonLogged {
					p.poisonLogged = true
					report = append(report, p.name+": pidfile отравлен (нечитаем/мусор), процесс жив по ps — спавн заблокирован до подтверждённой смерти")
				}
				continue
			}
			os.Remove(p.pidfile) // смерть подтверждена: чистим мусорный pidfile
			p.poisoned = false
			p.poisonLogged = false // выход из poisoned-состояния — эпизод закрыт
			report = append(report, p.name+": pidfile отравлен, процесс мёртв (ps подтверждена) — pidfile очищен, спавню заново")
		}
		// adopt живого движка (тикет b83f0d40): pidfile указывает на мёртвый
		// pid, но в /proc есть живой sing-box — сирота умершего демона или
		// внешний спавн. Он держит bbolt-lock cache-file и порт 1080: спавн
		// конкурента = FATAL «initialize cache-file: timeout» через 9-14с,
		// вечный crash-loop и «DEAD» в статусе при живом serving-движке.
		// Живой и здоровый (health-порт отвечает) — берём под менеджмент:
		// pid переписывается в pidfile, движок считается нашим. Живой, но
		// не отвечающий — спавн всё равно бессмыслен (лок удерживается):
		// спавн отложен до следующего тика, health может прийти — тогда
		// adopt. Гейт: только proc, которым ЭТОТ конфиг управляет
		// (p.bin == daemon.singbox_bin — инвариант newProcManager),
		// health-проба требует relay_upstream; тестовые фикстуры с подменным
		// бинарем и конфиги без адреса пробы идут легаси-путём.
		if m.cfg != nil && filepath.Base(p.bin) == "sing-box" &&
			p.bin == m.cfg.Daemon.SingBoxBin && m.cfg.Daemon.RelayUpstream != "" {
			if pid := m.liveEnginePID(p); pid > 0 {
				if engineHealthy(m.cfg.Daemon.RelayUpstream) {
					if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(pid)), 0644); err != nil {
						report = append(report, p.name+": живой движок (pid "+strconv.Itoa(pid)+") найден, но pidfile не записан: "+err.Error()+" — адаптация отменена")
						continue
					}
					p.backoff, p.nextRetryAt, p.fastDeaths, p.deferLoggedFor = 0, time.Time{}, 0, time.Time{}
					p.adoptWaitLogged = false
					report = append(report, fmt.Sprintf("%s: принял уже работающий движок (pid %d, %s отвечает) — спавн конкурента отменён", p.name, pid, m.cfg.Daemon.RelayUpstream))
				} else if !p.adoptWaitLogged {
					p.adoptWaitLogged = true
					report = append(report, p.name+": найден живой движок (pid "+strconv.Itoa(pid)+"), но "+m.cfg.Daemon.RelayUpstream+" не отвечает — спавн отложен до следующего тика (второго держателя cache-file не будет)")
				}
				continue
			}
			p.adoptWaitLogged = false // движок исчез из /proc — эпизод adopt-ожидания закрыт
		}
		// backoff-гейт (каскад P3): спавн отложен до nextRetryAt — ЗАМЕНА
		// прежнего time.Sleep прямо в тике, который блокировал ВЕСЬ супервизор
		// (dns-rules/pins/tun) до 5 минут на каждый crash-loop тик.
		if !p.nextRetryAt.IsZero() {
			if now := time.Now(); now.Before(p.nextRetryAt) {
				// log-once per окно (волна 2 P3): один и тот же «отложен до
				// HH:MM:SS» не повторяется каждый тик; новое окно (новый
				// nextRetryAt после crash-loop/START ERR) логируется один раз.
				if !p.deferLoggedFor.Equal(p.nextRetryAt) {
					p.deferLoggedFor = p.nextRetryAt
					report = append(report, fmt.Sprintf("%s: мёртв — спавн отложен до %s (crash-loop backoff)",
						p.name, p.nextRetryAt.Format("15:04:05")))
				}
				continue
			}
			p.nextRetryAt = time.Time{}
		}
		// fast-death detection (field 2026-12-05): процесс, который успешно
		// стартовал и умер в пределах тика, — crash-loop; каждый спавн на
		// 32-битном роутере течёт (~2.6МБ → 528МБ RSS за 52 мин, поле).
		// Вместо спавна каждый тик — нарастающая задержка (спавн на СЛЕДУЮЩЕМ
		// тике после nextRetryAt, тик не спит).
		if !p.lastStart.IsZero() && time.Since(p.lastStart) < 90*time.Second {
			p.fastDeaths++
			delay := time.Duration(p.fastDeaths) * 30 * time.Second
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			p.backoff = delay
			p.nextRetryAt = time.Now().Add(delay)
			report = append(report, fmt.Sprintf("%s: умер через %dс после старта (crash-loop #%d) — следующий спавн через %s",
				p.name, int(time.Since(p.lastStart).Seconds()), p.fastDeaths, delay))
			continue
		}
		p.fastDeaths = 0
		if err := m.start(p); err != nil {
			report = append(report, p.name+": START ERR "+err.Error())
			if p.backoff < 30*time.Second {
				p.backoff *= 2
			}
			if p.backoff == 0 {
				p.backoff = 5 * time.Second
			}
			p.nextRetryAt = time.Now().Add(p.backoff)
		} else {
			p.backoff = 0
			p.nextRetryAt = time.Time{}
			report = append(report, p.name+": started (был мёртв)")
		}
	}
	return report
}

// ---- iptables DNS-DNAT (the former rc-redirect v5, now inside the daemon) ----

// tzOffsetRE — POSIX-форма "MSK-3"/"UTC+2" (IANA-имена идут через
// time.LoadLocation, но на Keenetic zoneinfo-базы нет).
var tzOffsetRE = regexp.MustCompile(`^([A-Za-z]{2,5})([+-])([0-9]{1,2})(:[0-9]{2})?$`)

// routePinTarget переехал в routepin_gateway.go (P0-1+P1-3): шлюз дефолта
// через физический интерфейс, TTL-кэш, skip без валидного next-hop
// (on-link "0.0.0.0" и туннельные плечи больше не становятся целью верба).

// wanDNS — легаси-цель SBREDIRECT, оставлена как фолбэк: ТСПУ-провайдеры
// блокируют внешние UDP:53 (поле 2026-12-05: 77.88.8.8 неотвечаем с роутера),
// поэтому рабочая цель — dnsRedirectIP() (собственный DNS-прокси роутера).
const wanDNS = "77.88.8.8"

// dnsRedirectIP — куда DNAT'ить клиентский DNS в цепочке SBREDIRECT.
// Предпочтение — собственный DNS-прокси роутера (cfg.Host): резолвит через
// рабочий апстрим и не зависит от блокировок внешнего UDP:53. Фолбэк —
// старый константный 77.88.8.8 (если cfg.Host не IP).
func (d *Daemon) dnsRedirectIP() string {
	if ip := net.ParseIP(d.cfg.Host); ip != nil && !ip.IsLoopback() {
		return ip.String()
	}
	return wanDNS
}

func (d *Daemon) iptablesOK() bool {
	if !d.aaaaDenyForm() { // deny-форма и для auto (спящий режим, kgate-009)
		out := d.shp("/opt/sbin/iptables -t nat -L PREROUTING -n 2>/dev/null | grep -c SBREDIRECT")
		return strings.HasPrefix(out, "1")
	}
	// deny (1.11.0): SBREDIRECT обязан стоять ПЕРВОЙ правилом PREROUTING —
	// иначе ndm (_NDM_HOTSPOT_DNSREDIR) уводит DNS «на сам роутер» в свой
	// резолвер мимо фильтра (поле 15.12: счётчики SBREDIRECT в нуле при живых
	// запросах). Плюс OUTPUT-петле-правило для loopback-DNS локальных процессов.
	// ВАЖНО: правила в -L выводе начинаются со строки 3 (1 = Chain-заголовок,
	// 2 = шапка колонок); sed -n 2p хватал шапку и делал проверку вечно false
	// (поле 15.12: 131 реставрация, счётчики сбрасывались каждые 15с).
	lp := portOfListen(d.cfg.Daemon.DNSFilterListen)
	out := d.shp(`/opt/sbin/iptables -t nat -L PREROUTING -n 2>/dev/null | sed -n 3p | grep -c SBREDIRECT; /opt/sbin/iptables -t nat -L OUTPUT -n 2>/dev/null | grep -c "redir ports ` + lp + `"`)
	lines := strings.Fields(strings.ReplaceAll(strings.TrimSpace(out), "\n", " "))
	return len(lines) == 2 && lines[0] == "1" && lines[1] == "1"
}

// Дисциплина 2>/dev/null в наших iptables/ip6tables-скриптах (ADR-0002 п.8):
// глушатся ТОЛЬКО идемпотентные пробы — -N создания СУЩЕСТВУЮЩЕЙ цепочки,
// -D/-C снятия ОТСУТСТВУЮЩЕГО правила (повторный apply обязан быть no-op).
// Мутирующие вербы (-F/-A/-I) — громкие: отказ виден в sh-выводе (ERR-префикс
// поднимается iptablesApply/вызывающими в лог).

// sbredir6Block — анти-утечка DNS по IPv6-транспорту (общая для обеих форм).
// Мутирующие вербы несут маркеры KGATE_FAIL (каскад P1); -C — идемпотентная
// проба, fallback -A — мутирующий верб со своим маркером.
const sbredir6Block = `/opt/sbin/ip6tables -t filter -N SBREDIR6 2>/dev/null
/opt/sbin/ip6tables -t filter -F SBREDIR6 || echo "KGATE_FAIL:6"
/opt/sbin/ip6tables -t filter -A SBREDIR6 -i Bridge0 -p udp --dport 53 -j DROP || echo "KGATE_FAIL:7"
/opt/sbin/ip6tables -t filter -A SBREDIR6 -p tcp --dport 53 -j DROP || echo "KGATE_FAIL:8"
/opt/sbin/ip6tables -t filter -C FORWARD -j SBREDIR6 2>/dev/null || { /opt/sbin/ip6tables -t filter -A FORWARD -j SBREDIR6 || echo "KGATE_FAIL:9"; }`

// dnsFilterIptablesScript — deny-форма (1.11.0): REDIRECT port 53 на локальный
// фильтр. SBREDIRECT вставляется ПЕРВОЙ правилом PREROUTING (-D + -I 1 —
// детерминированная позиция при каждом apply): ndm-цепочки (_NDM_HOTSPOT_DNSREDIR
// и др.) стоят раньше appended-правил и уводят DNS «на сам роутер» в свой
// резолвер мимо фильтра. OUTPUT-правило ловит loopback-DNS локальных процессов
// (resolv.conf = 127.0.0.1 → transmissiond и соседи), исключая собственный
// upstream фильтра по source-port (анти-петля; порт = dnsUpstreamPort).
// Дисциплина маркеров (каскад P1): мутирующий верб — `|| echo KGATE_FAIL:<i>`,
// идемпотентные пробы (-N/-D с 2>/dev/null) — без маркера.
func dnsFilterIptablesScript(listenPort, upstreamPort string) string {
	return `/opt/sbin/iptables -t nat -N SBREDIRECT 2>/dev/null
/opt/sbin/iptables -t nat -F SBREDIRECT || echo "KGATE_FAIL:0"
/opt/sbin/iptables -t nat -A SBREDIRECT -p udp --dport 53 -j REDIRECT --to-ports ` + listenPort + ` || echo "KGATE_FAIL:1"
/opt/sbin/iptables -t nat -A SBREDIRECT -p tcp --dport 53 -j REDIRECT --to-ports ` + listenPort + ` || echo "KGATE_FAIL:2"
/opt/sbin/iptables -t nat -D PREROUTING -j SBREDIRECT 2>/dev/null
/opt/sbin/iptables -t nat -I PREROUTING 1 -j SBREDIRECT || echo "KGATE_FAIL:3"
/opt/sbin/iptables -t nat -D OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport ` + upstreamPort + ` -j REDIRECT --to-ports ` + listenPort + ` 2>/dev/null
/opt/sbin/iptables -t nat -A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport ` + upstreamPort + ` -j REDIRECT --to-ports ` + listenPort + ` || echo "KGATE_FAIL:4"
` + sbredir6Block + `
echo dns-rules-applied`
}

// dnsDirectIptablesScript — легаси-форма (allow / restore-путь): DNAT на
// динамический dnsRedirectIP() (WAN-шлюз на NAT'd-аплинках; фолбэк wanDNS —
// фикс 6a7f37e), jump возвращается в хвост PREROUTING, deny-артефакты
// (OUTPUT-правило, позиция 1) снимаются — прямое восстановление до-1.11
// поведения. Снятие OUTPUT-правила — по РЕАЛЬНОМУ listen-порту конфига
// (каскад P2, Code-F4: прежний portOfListenDefault снимал правило с чужим
// портом при кастомном dns_filter_listen — deny-артефакт переживал restore).
// dnsDirectIptablesBody — тело direct-формы (DNAT на targetIP): общий
// билдер для restore-пути демона (dnsDirectIptablesScript, target известен
// на генерации) и rollback-скрипта при мёртвом демоне (rollbackDirectDNSScript
// в routes.go, target парсит сам sh — переменные ${ROUTER_IP}/${LISTEN_PORT}).
func dnsDirectIptablesBody(targetIP, listenPort, upstreamPort string) string {
	return `/opt/sbin/iptables -t nat -N SBREDIRECT 2>/dev/null
/opt/sbin/iptables -t nat -F SBREDIRECT || echo "KGATE_FAIL:0"
/opt/sbin/iptables -t nat -A SBREDIRECT -p udp --dport 53 -j DNAT --to-destination ` + targetIP + ` || echo "KGATE_FAIL:1"
/opt/sbin/iptables -t nat -A SBREDIRECT -p tcp --dport 53 -j DNAT --to-destination ` + targetIP + ` || echo "KGATE_FAIL:2"
/opt/sbin/iptables -t nat -D OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport ` + upstreamPort + ` -j REDIRECT --to-ports ` + listenPort + ` 2>/dev/null
/opt/sbin/iptables -t nat -D PREROUTING -j SBREDIRECT 2>/dev/null
/opt/sbin/iptables -t nat -A PREROUTING -j SBREDIRECT || echo "KGATE_FAIL:3"
` + sbredir6Block + `
echo dns-rules-applied`
}

func (d *Daemon) dnsDirectIptablesScript(upstreamPort string) string {
	lp := portOfListen(d.cfg.Daemon.DNSFilterListen)
	return dnsDirectIptablesBody(d.dnsRedirectIP(), lp, upstreamPort)
}

// iptablesApplyDirect — restore-путь (SIGTERM, фолбэк bind-ошибки).
func (d *Daemon) iptablesApplyDirect() string {
	return d.shRun(d.dnsDirectIptablesScript(dnsUpstreamPort))
}

// aaaaDenyForm — действует ли deny-форма dns.aaaa (1.11.0 + ADR-0002 п.4).
// "deny" — явный фильтр; "auto" — СОННО держит deny-форму: авто-allow
// включится зелёным v6-пробником сквозь туннель (проба в kgate-011/M1, до
// того fail-closed deny). Статус-словарь и авто-переключение — kgate-010/011;
// здесь только форма цепочек.
func (d *Daemon) aaaaDenyForm() bool {
	return d.cfg.DNS.AAAA == "deny" || d.cfg.DNS.AAAA == "auto"
}

// iptablesApply — текущая форма цепочек по конфигу (фильтр или legacy).
func (d *Daemon) iptablesApply() string {
	if d.aaaaDenyForm() && d.dnsFilterLoad() == nil {
		// фильтр не поднялся (bind-ошибка) — REDIRECT в пустоту зачёрнил бы
		// весь LAN DNS: применяем direct-форму (fail-open, loud log при старте)
		return d.iptablesApplyDirect()
	}
	if d.aaaaDenyForm() {
		return d.shRun(dnsFilterIptablesScript(portOfListen(d.cfg.Daemon.DNSFilterListen), dnsUpstreamPort))
	}
	return d.iptablesApplyDirect()
}

// ---- hy2 server route-pin (dynamic) ----

// tcpLookupIP resolves host via DNS-over-TCP (system resolver, forced TCP
// transport). Endpoint pinning MUST NOT trust plain UDP answers: the tunnel
// front domain (cdn.srwx.ru) is a prime ТСПУ poisoning target — poisoned UDP
// answers returned bogus IPs (incl. the DNS pin's own 77.88.8.8), which the
// daemon then pinned as tunnel endpoints, blackholing traffic intermittently
// (field 2026-11-11: the whole day's «tunnel flaps» boil down to this).
// DNS-over-TCP responses cannot be injected the same way.
func tcpLookupIP(host string) ([]net.IP, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", address) // force TCP transport
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// serverHosts extracts EVERY non-direct outbound endpoint from the sing-box
// config: the static hy2 out plus any subscription nodes (vless/trojan/ss/
// hysteria2 — whatever the provider feed merged in). The daemon is the source
// of truth for tunnel endpoints; subscription configs drop hy2-out entirely,
// so the old first-hysteria2 scan went blind on them (wave-1 review MAJOR-2).
func (d *Daemon) serverHosts() []string {
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		return []string{d.cfg.ServerIP} // fallback: operator yaml value
	}
	var sb struct {
		Outbounds []struct {
			Type   string `json:"type"`
			Server string `json:"server"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(b, &sb) != nil {
		return []string{d.cfg.ServerIP}
	}
	seen := map[string]bool{}
	hosts := []string{}
	// Кольцо entry-failover целиком (поле 2026-12-17: пин покрывал только
	// ТЕКУЩИЙ вход — кольцевые входы теряли пин, и после свитча новый вход
	// до 15s ходил без route-pin; в t2s0-домах UDP в это окно мёртв).
	for _, e := range d.cfg.Tun.EntryFailover {
		if !seen[e] {
			seen[e] = true
			hosts = append(hosts, e)
		}
	}
	for _, ob := range sb.Outbounds {
		if ob.Server == "" || ob.Type == "direct" {
			continue
		}
		if !seen[ob.Server] {
			seen[ob.Server] = true
			hosts = append(hosts, ob.Server)
		}
	}
	return hosts
}

// syncServerPin keeps the ndm route-pins pointed at the CURRENT addresses of
// every tunnel endpoint. The server-side DNS watchdog flips cdn.srwx.ru
// between exits (failover); a stale pin routes the tunnel's own traffic
// through Proxy0 — self-loop, no internet (the 03.11 class). Runs every
// supervisor tick.
//
// Reconciliation discipline (wave-1 review MAJOR-1): d.pins holds ONLY pins
// whose ndmc result we confirmed (plus the deploy-seeded ServerIP); failed
// ndmc calls are logged loudly, leave the state untouched and retry next
// tick. Anomalies (resolver down, AAAA-only, no endpoints) log once per
// state via pinWarned (wave-1 review MINOR-3).
func (d *Daemon) syncServerPin(logger func(string)) {
	if d.pins == nil { // first tick: deploy already pinned cfg.ServerIP (seed: "" = владелец-неизвестен)
		d.pins = map[string]string{}
		if ip := net.ParseIP(d.cfg.ServerIP); ip != nil {
			d.pins[ip.String()] = ""
		}
	}
	if d.pinWarned == nil {
		d.pinWarned = map[string]bool{}
	}
	warn := func(key, msg string) {
		if d.pinWarned[key] {
			return
		}
		d.pinWarned[key] = true
		logger(msg)
	}
	clearWarn := func(key string) { delete(d.pinWarned, key) }

	want := map[string]bool{}
	hostsByIP := map[string]string{} // провенанс: какой хост дал этот IP
	knownHosts := map[string]bool{}  // все хосты, живущие в конфиге сейчас
	resolvedOK := map[string]bool{}  // хосты, давшие ≥1 дозваниваемый v4 в этом тике
	resolveFailed := false           // хоть один хост не резолвится в этом тике
	nov4Seen := false                // хоть один хост AAAA-only (W4-3: тоже DNS-нездоровье)
	for _, h := range d.serverHosts() {
		knownHosts[h] = true
		if ip := net.ParseIP(h); ip != nil { // literal endpoint: no DNS to follow
			resolvedOK[h] = true // литерал всегда «здоров» для removal-гейта
			if v4 := ip.To4(); v4 != nil {
				want[v4.String()] = true
				hostsByIP[v4.String()] = h
			} else {
				warn("literal6:"+h, "route-pin: endpoint "+h+" — не IPv4, пин не ставлю")
			}
			continue
		}
		ips, err := d.resolveFn(h)
		if err != nil {
			resolveFailed = true
			warn("resolve:"+h, "route-pin: DNS "+h+" не резолвится ("+err.Error()+") — держу текущие пины")
			continue
		}
		clearWarn("resolve:" + h)
		n := 0
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				want[v4.String()] = true
				if hostsByIP[v4.String()] == "" {
					hostsByIP[v4.String()] = h
				}
				n++
			}
		}
		if n == 0 {
			// AAAA-only (wave-3 F-3): хозяин жив, но дозваниваемого v4 не дал —
			// replacement-определённость неизвестна → его пины удерживаются
			// provenance-гейтом (resolvedOK не выставляется) + seed-гейтом (W4-3)
			nov4Seen = true
			warn("nov4:"+h, "route-pin: у "+h+" нет A-записей (только AAAA?) — пин не ставлю")
		} else {
			clearWarn("nov4:" + h)
			resolvedOK[h] = true // волна-4 W4-1: здоровый доменный хост ре-стампится КАЖДЫЙ тик
		}
	}
	if len(want) == 0 {
		warn("noendpoints", "route-pin: в конфиге нет ни одного endpoint — пины не обновляю (риск петли при смене выхода сервера)")
		return
	}
	clearWarn("noendpoints")
	dnsUnhealthy := resolveFailed || nov4Seen // W4-3: seed-гейт видит полное DNS-здоровье тика

	// Целевой шлюз пинов — ОДНА развёртка на тик (TTL-кэш внутри, P1-3;
	// прежний код звал show ip route на каждый верб — жёг per-tick бюджет).
	// ok=false (P0-1, клин 24.12): валидного физического next-hop нет —
	// дефолт только on-link (0.0.0.0) или туннельный (Proxy0/utkg*). Верб
	// НЕ строим вовсе: `ip route <ip> 0.0.0.0` ndm отклоняет (exit 123 —
	// шторм отказов 24.12), а on-link форма `ip route <ip> ISP` ломает
	// НАТ-дома. Stale-пин = прямой маршрут — безопасно; повтор на следующем
	// тике (физический дефолт может вернуться).
	gw, _, gwOK := d.routePinTarget()
	if !gwOK {
		warn("routegw", "route-pin: валидного физического next-hop в show ip route нет (дефолт on-link/туннельный?) — вербы пинов не строю в этом тике (stale-пин = прямой маршрут, безопасно)")
		return
	}
	clearWarn("routegw")

	// Adds first, then stale removes; every ndmc result is checked — on
	// failure the pin state stays untouched and the next tick retries.
	// Removals are gated on ALL adds being confirmed: otherwise a failed add
	// plus a successful remove leaves ZERO pins (unpinned endpoint — loop
	// risk); keeping the stale pin one extra tick is safe (direct route).
	pendingAdds := 0
	for ip := range want {
		if _, ok := d.pins[ip]; ok {
			continue
		}
		out := d.ndm("ip route " + ip + " " + gw)
		if ndmcFailed(out) {
			d.rpGWInvalidate() // шлюз мог смениться под нами — перечитать на следующем тике
			logger("route-pin: НЕ удалось запинить " + ip + " (ndmc: " + strings.TrimSpace(out) + ") — повтор на следующем тике")
			pendingAdds++
			continue
		}
		d.pins[ip] = hostsByIP[ip] // провенанс: какой хост дал этот IP ("" = seed)
		logger("route-pin: + " + ip + " (endpoint актуализирован)")
	}
	if pendingAdds > 0 {
		warn("removals-deferred", "route-pin: есть неподтверждённые добавления — снятие устаревших пинов отложено до следующего тика")
		clearWarn("removals-deferred-dns")
		return
	}
	clearWarn("removals-deferred")
	// wave-3 F-1: provenance-scoped DNS gate (замена глобального). Пин
	// удерживается, если его ВЛАДЕЛЕЦ ещё в конфиге, но DNS-нездоров в этом
	// тике (ошибка резолва или AAAA-only — replacement-определённость
	// неизвестна; wave-3 F-3). Пины владельцев, ушедших из конфига, или чьи
	// владельцы резолвятся нормально — снимаются. Ownerless seed (deploy)
	// ждёт полностью здорового тика. Stale-пин = прямой маршрут — safe
	// direction, удержание всегда безопасно.
	removedDeferred := false
	for ip, owner := range d.pins {
		if want[ip] {
			continue
		}
		if ip == wanDNS {
			// DNS-пин из deploy-скрипта — не endpoint туннеля; reconciler не
			// должен его снимать (поле 2026-11-11: пин 77.88.8.8 исчезал)
			continue
		}
		if (knownHosts[owner] && !resolvedOK[owner]) || (owner == "" && dnsUnhealthy) {
			removedDeferred = true
			continue
		}
		out := d.ndm("no ip route " + ip + " " + gw)
		if ndmcFailed(out) {
			d.rpGWInvalidate() // симметрично add: шлюз мог смениться — перечитать
			logger("route-pin: НЕ удалось снять устаревший пин " + ip + " (ndmc: " + strings.TrimSpace(out) + ") — повтор на следующем тике")
			continue
		}
		delete(d.pins, ip)
		logger("route-pin: − " + ip + " (endpoint ушёл — DNS сервера уехал)")
	}
	if removedDeferred {
		warn("removals-deferred-dns", "route-pin: часть endpoint'ов DNS-нездорова — их пины удержаны (stale-пин = прямой маршрут, безопасно)")
	} else {
		clearWarn("removals-deferred-dns")
	}
}

// ndmcFailed reads the ndm CLI's failure surface: errors come back as
// "[C] ... system failed [0x...]" / "invalid parameters"; exec-level failures
// surface as sh()'s "ERR(...)" prefix (wave-2 review). Success for
// `ip route` / `no ip route` is silence.
func ndmcFailed(out string) bool {
	o := strings.ToLower(out)
	return strings.Contains(o, "system failed") || strings.Contains(o, "invalid") || strings.Contains(o, "err(")
}

// ndmExecFailed is the SHOW-path matcher (wave-2 F5): PREFIX-only matching.
// A failed exec surfaces as the sh()/ndmc() "ERR(" prefix; an ndmc that ran
// but failed reports "[C] ndm: Cli::Main: system failed" at the very start
// of the output. Verdict-verbs (bind/save/toggle) use ndmcFailed; SHOW
// output must NOT be word-matched — a legitimate hostname/policy containing
// "invalid" or "err(" would false-500.
func ndmExecFailed(out string) bool {
	return strings.HasPrefix(out, "ERR(") || strings.HasPrefix(out, "[C] ndm")
}

// ---- tunnel ----

func (d *Daemon) toggle(state string) string {
	return d.ndm("interface Proxy0 " + state)
}

// intentPath holds the OPERATOR intent for the tunnel switch ("up"/"down").
// The sc view cannot serve this role: it mirrors the live state (an interface
// down → the up-node vanishes), so "owner turned it off" and "flap" are
// indistinguishable there. kgate toggle on/off writes this file; the web
// switch does NOT — a web click (which writes a raw down to a live tunnel)
// is overridden by flapSelfHeal within one tick. This is deliberate: the
// off-switch is `kgate toggle off`, documented in operations.md.
const defaultIntentPath = "/opt/etc/kgate/intent"

func (d *Daemon) intentDown() bool {
	b, err := os.ReadFile(d.intentFile())
	if err != nil {
		return false // no file = no explicit off → default up (deploy intent)
	}
	return strings.TrimSpace(string(b)) == "down"
}

func (d *Daemon) intentFile() string {
	if d.intentPath != "" {
		return d.intentPath
	}
	return defaultIntentPath
}

// superviseProxy (kgate-1.4.4 self-heal, переработано поле-приёмкой
// 2026-11-11 — «веб-тумблер должен работать»):
//
//	down + intent=down            → ничего (оператор выключил, уважаем)
//	down + intent=up + sing-box ЖИВ >90с + Proxy0 НАБЛЮДАЛСЯ up → ВНЕШНЕЕ
//	                                  выключение (веб-тумблер / ndmc) —
//	                                  ПРИНИМАЕМ: intent := down, НЕ поднимаем
//	down + intent=up + sing-box ЖИВ >90с + never-up с бута → незавершённый
//	                                  autoup (п.6): down НЕ принимаем — ретраи
//	                                  за лестницей bootAutoup, тик тихий
//	down + intent=up + sing-box МЁРТВ → крэш движка — flap self-heal: поднимаем
//	down + штамп self-stop жив (окно stop→start, E6/KN-1810) → НЕ принимаем:
//	                                  ни adoption, ни self-heal — стоп владеет
//	                                  машиной, подъём сделает bootAutoup
//	up + intent=down + sing-box ЖИВ  → внешнее включение — принимаем: intent := up
//
// Ветку never-up вводит v1.19.0 п.6 (acf5144d): без перехода up→down
// «отказ autoup» и «ручной тумблер» неразличимы (AL 6900aa43 M6.2) —
// до флага первый же отказ подъёма ложно принимался за оператора.
// Осознанный компромисс протокола: РЕАЛЬНЫЙ веб-down в never-up окне
// будет принят только после исчерпания лестницы (≤38 мин) — см. header
// bootAutoup и docs/admin/operations.md.
//
// Собственные toggle демона (CLI/API/autoup/heal) помечаются lastSelfToggle и
// 30с не участвуют в adoption — гасит гонку «intent записан, верб в полёте».
func (d *Daemon) flapSelfHeal(logger func(string)) {
	// design P2 (фикс-волна 3A, каскад 1.19.6): гейт окна — operationWindowOwns,
	// а НЕ только deployInFlight. В ХВОСТЕ reinstall-окна (save/снос/client-kit,
	// до defer-снятия штампа) deploy.epoch уже протух (TTL 270с < TTL окна 720с),
	// и прежний гейт молчал именно там: операторский off/apply, пришедший в
	// зазор, adoption угоняла intent посреди чужой операции. Живое окно
	// (любого из двух штампов) — супервизор молчит целиком (adoption, heal,
	// ре-райз): окно само сносит/поднимает стек в своём порядке.
	if _, owns := d.operationWindowOwns(); owns {
		return // deploy-окно (рестарт движка) или живое окно reinstall: молчание
	}
	if d.autoupReraiseActive.Load() {
		// Переподъём раннего up в полёте (P1-1): уже-up ветка вооружила
		// proxyUpSeen ДО своего down-верба; штатный подъём ещё не подтверждён,
		// а пауза лестницы (1м) переживает grace selfToggleFresh (30с) при
		// возрасте демона >90с. Без этого return НАШ down читался бы как
		// «веб-тумблер» → writeIntent(down) при статусе ok — угон intent
		// собственного переподъёма. Внешний down после выхода из ветки
		// (флаг снят) принимается как прежде — флаг окно держит, не тумблер.
		return
	}
	state := d.proxyState()
	if strings.Contains(state, "state: down") {
		if d.intentDown() {
			return // operator intent: off (kgate toggle off / принятый веб-тумблер)
		}
		if d.selfToggleFresh() {
			return // собственное действие демона в полёте — не вмешиваемся
		}
		if why, live := d.selfStopStampLive(); live {
			// E6-F1 (KN-1810): опускание принадлежит `S99kgate stop` — штамп
			// написан скриптом ДО своего ndm-down. В окне stop→start супервизор
			// молчит целиком (ни adoption, ни flap self-heal): демон прямо сейчас
			// убивают/перезапускают, подъём сделает bootAutoup по intent=up.
			// Без этого окно — исход поля: «веб-тумблер» → intent=down →
			// тихий skip → чёрная дыра до ручного toggle on.
			if !d.selfStopWarned {
				d.selfStopWarned = true
				logger("supervisor: Proxy0 down — " + why + ": идёт собственный стоп kgate — down не операторский тумблер, не принимаю и не залечиваю (подъём сделает autoup при старте; KN-1810)")
			}
			return
		}
		d.selfStopWarned = false // окно закрыто (TTL/снятие) — следующая отметка снова громкая
		// движок жив ДОЛГОЕ ВРЕМЯ + Proxy0 вниз = оператор (веб-тумблер).
		// Свежий движок + Proxy0 вниз = рестарт/warm-up — НЕ оператор:
		// adoption рвал сессии на каждом рестарте стека (поле 2026-11-11 ×2).
		if d.singboxAlive() && !d.engineWarmAt(time.Now()) { // > engineWarmupGrace (E5: то же окно греет failover-мониторы)
			if !d.proxyUpSeen.Load() {
				// П.6 adoption-блок (дизайн PA, принята acf5144d целиком):
				// Proxy0 с момента бута не поднимался НИ РАЗУ — это не
				// операторский тумблер, а ложный/незавершённый autoup.
				// Intent НЕ переворачиваем, вербов не шлём (шторм гасит
				// лестница bootAutoup со своим бюджетом), статус — поле
				// autoup. Реальный веб-down в этом окне будет принят после
				// исчерпания лестницы — компромисс ≤38 мин, документирован.
				if !d.autoupNeverUpWarned {
					d.autoupNeverUpWarned = true
					logger("supervisor: Proxy0 down и не поднимался с бута — принятие за веб-тумблер заблокировано (autoup не завершён; ретраи ведёт лестница, см. поле autoup в status)")
				}
				return
			}
			if err := d.writeIntent("down"); err != nil {
				logger("supervisor: веб-тумблер опустил Proxy0, но intent записать не удалось: " + err.Error())
				return
			}
			logger("supervisor: Proxy0 опущен вне kgate (веб-тумблер) — принят как intent=down, туннель остаётся выключенным")
			return
		}
		// sing-box мёртв — это крэш движка, не действие оператора: flap self-heal
		out := d.toggle("up")
		d.markSelfToggle()
		if ndmcFailed(out) {
			logger("supervisor: подъём Proxy0 отклонён ndm: " + strings.TrimSpace(out) + " — вероятен fallback-режим")
			return
		}
		logger("supervisor: Proxy0 упал при intent=up (движок мёртв) — поднимаю (flap self-heal)")
		return
	}
	// Proxy0 наблюдался up (п.6): включает adoption для последующих
	// переходов down (up→down различим), снимает маркер autoup-failed по
	// правилу «успешный up любым путём».
	if strings.Contains(state, "state: up") {
		d.selfStopWarned = false // туннель жив — следующий стоп-цикл обязан звенеть снова
		d.markProxyUp(logger)
	}
	// Proxy0 поднят, но intent говорит down: внешний up (веб-тумблер ON) —
	// принимаем как намерение (симметрично down), иначе self-heal позже
	// задушит легитимное включение.
	if d.intentDown() && d.singboxAlive() && !d.selfToggleFresh() {
		if err := d.writeIntent("up"); err == nil {
			logger("supervisor: Proxy0 поднят вне kgate (веб-тумблер) — принят как intent=up")
		}
	}
}

// markSelfToggle помечает момент собственного toggle демона (grace-окно для
// superviseProxy — не путать собственное действие с внешним переключением).
func (d *Daemon) markSelfToggle() {
	d.lastSelfToggleMu.Lock()
	defer d.lastSelfToggleMu.Unlock()
	d.lastSelfToggle = time.Now()
}

// supervisorTickDefault — дефолт периода супервизорного тика (Run ticker;
// конфиг daemon.interval перебивает). Именован по C1 QA: строки «первый
// пробный тик ~Ns» в entry-failover выводятся из этой базы × entryProbeEveryTicks,
// литерал ×15 в тексте больше не дублируется (drift-устойчивость).
const supervisorTickDefault = 15 * time.Second

// engineWarmupGrace — окно прогрева движка после его старта (boot/bounce).
// flapSelfHeal живёт на нём с поля 2026-11-11 (прежний литерал 90s; E5 дала
// имя без смены значения); волна-Е E5 тем же окном греет failover-мониторы:
// KN-1810 (mipsel softfloat) первые dial'ы после бута/свопа живут контекстами
// ~1м21с (singbox.log outbound/vless[sub-auto-tls]; урок F2/D6-семьи
// 7219a991 — вердикт «3 красных» на медленной ноге опережает озеленение), так
// что красные пробы в окне — серая зона, а не отказ. Пороги за окном —
// байт-в-байт прежние (steady-детекция не ослаблена).
const engineWarmupGrace = 90 * time.Second

// attachEngineSpawnStamp — wiring C1 design F-2: хук procManager.start() →
// markEngineStart. Идемпотентна (перезапись поля-функции), вызывается из
// New() и из тестов, конструирующих Daemon напрямую.
func (d *Daemon) attachEngineSpawnStamp() {
	d.mgr.onEngineSpawn = func() { d.markEngineStart(time.Now()) }
}

// markEngineStart — запись момента старта движка (единственный прод-писатель
// поля; горутины мониторов читают окно через engineWarmAt под тем же мьютексом).
func (d *Daemon) markEngineStart(t time.Time) {
	d.singboxStartedMu.Lock()
	d.singboxStartedAt = t
	d.singboxStartedMu.Unlock()
}

// engineWarmAt — движок в окне прогрева относительно now? Нулевой
// singboxStartedAt (прямые сборки в тестах) = НЕ прогрет (совпадает с прежним
// поведением: время с нуля — «давно»). Шов engineWarmFn — детерминизм тестов.
func (d *Daemon) engineWarmAt(now time.Time) bool {
	if d.engineWarmFn != nil {
		return d.engineWarmFn()
	}
	d.singboxStartedMu.Lock()
	st := d.singboxStartedAt
	d.singboxStartedMu.Unlock()
	if st.IsZero() {
		return false
	}
	return now.Sub(st) < engineWarmupGrace
}

// engineWarm — прод-часы (пробные горутины dnsFO/ruFO без своего шва времени).
func (d *Daemon) engineWarm() bool { return d.engineWarmAt(time.Now()) }

// deployInFlightWindow — окно молчания супервизора/автообновления при
// деплое (v1.19.0 leg-1, архком 23.12 п.3a). Прежние 180с переживались
// худшим суммарным гейтом ~255с (boot-wait ≤45 + PushConfig/restart +
// waitUp ≤90 + boot-tolerant пробы ≤115; поле 653e895e, бой 23.12 14:15:
// гонка health-гейта → ложный вердикт → лишний авто-откат ~40мин). 270с
// покрывает худший путь с запасом. CLI снимает маркер FINALLY по любому
// вердикту деплоя (clear-on-done, п.3b) — TTL остаётся только
// crash-fallback (CLI умер до снятия: окно живёт ≤4.5 мин, как прежде).
const deployInFlightWindow = 270 * time.Second

// ---- v1.19.0-батч п.6: маркер и статус autoup (дизайн PA b587fe0d, принята
// acf5144d; приёмка AL 6900aa43 M6.1/M6.2). Маркер /opt/etc/kgate/autoup-failed
// {reason, ts} — честное свидетельство отказавшего подъёма: пишется при
// исчерпании bootAutoupAttempts, живёт до успешного up (любой путь), явного
// kgate toggle off или перехода up→down (adoption с proxyUpSeen). Статусное
// поле autoup: pending | ok | failed(reason, ts) — аддитивно в конец Status.

// autoupReasonRejected — единственная на сегодня причина маркера: ndm отверг
// подъём при исчерпании attempts (engine-down — путь супервизорного heal,
// не приговор autoup; маркера нет по протоколу).
const autoupReasonRejected = "ndm-rejected"

func (d *Daemon) autoupMarkerFile() string {
	return filepath.Join(filepath.Dir(d.intentFile()), "autoup-failed")
}

// writeAutoupMarker — {reason, ts}. Провал записи громок, но не фатален:
// маркер — наблюдаемость, решение держат in-memory поля + лестница.
func (d *Daemon) writeAutoupMarker(logger func(string), reason string) time.Time {
	ts := time.Now()
	body := fmt.Sprintf("reason=%s ts=%d\n", reason, ts.Unix())
	if err := os.WriteFile(d.autoupMarkerFile(), []byte(body), 0644); err != nil {
		logger("autoup: маркер " + d.autoupMarkerFile() + " не записан: " + err.Error())
	}
	return ts
}

func (d *Daemon) clearAutoupMarker(logger func(string)) {
	if err := os.Remove(d.autoupMarkerFile()); err != nil && !os.IsNotExist(err) {
		logger("autoup: маркер не снят (" + d.autoupMarkerFile() + "): " + err.Error())
	}
}

// markProxyUp — Proxy0 поднят/наблюдался up: с этого момента переход down
// различим как операторский (adoption включается), маркер autoup-failed
// снят («успешный up любым путём»), статус ok. На горячих тиках (уже
// видели, уже ok) — без fs-сисколлов.
//
// P3-4 (каскад-ревью 1.19.6), ОСОЗНАННАЯ семантика — выбран вариант
// «комментируем», не «переносим после подтверждения»: сигнал здесь — ФАКТ
// наблюдения «state: up» (строгий рендер ndm), а не вердикт egress.
// Поэтому already-up ветка гейта вооружает adoption ДО своего down-верба:
// up когда-либо наблюдался — значит переход up→down различим, и never-up
// ветка не должна маскировать реальный веб-down владельца. Риск угона intent
// собственным down, который из раннего вооружения растёт, глушится флагом
// autoupReraiseActive (P1-1), а НЕ откладыванием вооружения: отложенное
// вооружение потеряло бы настоящий операторский off-click в окне переподъёма
// (adoption не принял бы внешний down до подтверждения нашего переподъёма).
// Тесты-синхронизаторы семантики: TestBootAutoup_ReraiseInFlight_FlapSelfHealSkips,
// TestBootAutoup_ReraiseDone_ExternalDownStillAdopted.
func (d *Daemon) markProxyUp(logger func(string)) {
	first := !d.proxyUpSeen.Swap(true)
	d.autoupMu.Lock()
	alreadyOK := d.autoupPhase == "ok"
	if !alreadyOK {
		d.autoupPhase = "ok"
		d.autoupReason = ""
	}
	d.autoupMu.Unlock()
	if !first && alreadyOK {
		return
	}
	d.clearAutoupMarker(logger)
}

// setAutoupPending — подъём задуман и ещё не доведён до вердикта.
func (d *Daemon) setAutoupPending() {
	d.autoupMu.Lock()
	if d.autoupPhase == "" {
		d.autoupPhase = "pending"
	}
	d.autoupMu.Unlock()
}

// setAutoupFailed — потолок достигнут: причина + момент исчерпания attempts
// (ts маркера). Intent НЕ переворачивается — статус честный, действие за
// владельцем (remedy: kgate toggle on).
func (d *Daemon) setAutoupFailed(reason string, ts time.Time) {
	d.autoupMu.Lock()
	d.autoupPhase = "failed"
	d.autoupReason = reason
	d.autoupFailedAt = ts
	d.autoupMu.Unlock()
}

// autoupOperatorOff — явное kgate toggle off: история autoup закрыта
// (маркер снят, поле гасится, если ok не был достигнут). Дискриминатор AL
// M6.2: ручной down после наблюдавшегося up выглядит как ok + proxy0 down;
// ручной off в never-up окне — поля autoup нет вовсе, intent=down виден.
func (d *Daemon) autoupOperatorOff(logger func(string)) {
	d.clearAutoupMarker(logger)
	d.autoupMu.Lock()
	if d.autoupPhase != "ok" {
		d.autoupPhase = ""
		d.autoupReason = ""
	}
	d.autoupMu.Unlock()
}

// autoupStatusField — словарь поля Status.AutoUp ("" = ключ omission'ом).
func (d *Daemon) autoupStatusField() string {
	d.autoupMu.Lock()
	defer d.autoupMu.Unlock()
	switch d.autoupPhase {
	case "pending", "ok":
		return d.autoupPhase
	case "failed":
		return fmt.Sprintf("failed(%s,%s)", d.autoupReason, d.autoupFailedAt.UTC().Format(time.RFC3339))
	}
	return ""
}

// ---- engine guard (k8-план v1.19.4 P1-2) ----

// enginePinFile / engineBackupFile — пути пина и бэкапа движка; "" в сеамах
// = прод-константы engineguard (тесты подставляют временные каталоги —
// /opt/etc на тестовом хосте не существует).
func (d *Daemon) enginePinFile() string {
	if d.enginePinPath != "" {
		return d.enginePinPath
	}
	return engineguard.PinPath
}

func (d *Daemon) engineBackupFile() string {
	if d.engineBackupPath != "" {
		return d.engineBackupPath
	}
	return engineguard.BackupPath
}

// engineStateFile — путь щеколды log-once громкого WARN гарда
// (v1.19.5 B3): "" в сеаме = прод-константа engineguard.StatePath.
func (d *Daemon) engineStateFile() string {
	if d.engineStatePath != "" {
		return d.engineStatePath
	}
	return engineguard.StatePath
}

// engineGuardBoot — sha/версия-чек полевого движка при старте демона против
// объявленного пина (engine.pin, пишет ipk-постинст из сборочных деклараций).
// Цель (инцидент 25.12: релизный ipk 1.19.3 подменил /opt/sbin/sing-box
// 1.14.11 → 1.14.10, восстановлен вручную ДО рестарта): ipk с чужим движком
// не сносит поле МОЛЧА. Механика:
//   - Mismatch → ГРОМКИЙ WARN (stdout → boot.log + kgate.log через logger)
//     с restore-подсказкой; туннель НЕ глушим — availability first;
//     log-once-щеколда (v1.19.5 B3, LoudTick): первое состояние/смена —
//     полный блок, ПОВТОР того же mismatch на следующем старте — одна
//     строка-повтор (прежний stateless-гард клал полный блок в kgate.log
//     заново на каждом рестарте, пока состояние не устранено);
//   - Match → бэкап refresh (restore-источник = подтверждённый движок) +
//     снятие щеколды (re-arm);
//   - NoPin → тихая строка (легаси-инсталляции без ipk ≥ v1.19.4) + снятие
//     щеколды;
//   - NoEngine/BadPin → громкие аномалии окружения (спавн всё равно упадёт).
func (d *Daemon) engineGuardBoot(logger func(string)) {
	engine := engineguard.EnginePath
	if d.cfg != nil && d.cfg.Daemon.SingBoxBin != "" {
		engine = d.cfg.Daemon.SingBoxBin
	}
	res := engineguard.Check(engine, d.enginePinFile())
	switch res.Status {
	case engineguard.StatusMatch:
		if err := engineguard.EnsureBackup(engine, d.engineBackupFile()); err != nil {
			logger("engine-guard: бэкап движка НЕ обновлён (" + err.Error() + ") — restore-исходник может отсутствовать")
		}
		engineguard.ClearState(d.engineStateFile())
		logger("engine-guard: движок соответствует пину (" + res.Pin.String() + ")")
	case engineguard.StatusMismatch:
		for _, line := range res.LoudTick(d.engineStateFile()) {
			logger(line)
		}
	case engineguard.StatusNoPin:
		engineguard.ClearState(d.engineStateFile())
		logger("engine-guard: пин движка отсутствует (" + d.enginePinFile() + ") — чек пропущен (легаси-инсталляция; пин пишет ipk ≥ v1.19.4)")
	case engineguard.StatusNoEngine:
		logger("engine-guard: ГРОМКИЙ WARN: движок " + engine + " не найден — спавн движка упадёт; restore: " + engineguard.RestoreHint)
	case engineguard.StatusBadPin:
		logger("engine-guard: ГРОМКИЙ WARN: пин движка нечитаем (" + res.Reason + ") — переустанови ipk; чек пропущен")
	}
}

// deployInFlight сообщает, что на роутере идёт/недавно прошёл deploy: штамп
// deploy.epoch ставит Services-шаг деплоя перед рестартом движка (и CLI
// apply перед своим гейтом); по завершении деплоя CLI снимает маркер,
// TTL — crash-fallback. В этом окне Proxy0 закономерно вниз, sing-box жив —
// без маркера adoption принимал бы деплой за «веб-тумблер» и глушил intent
// (поле 2026-11-11: туннель завис вниз после деплоя, autoup пропустил
// подъём по принятому intent=down).
//
// TODO(quality F-4, каскад-Е — кандидат в реестр CR-071, вне скоупа C2):
// deployInFlight FAIL-OPEN (нечитаемый/битой формы штамп = «окна нет»),
// тогда как selfStopStampLive/reinstallWindowLive — fail-CLOSED на том же
// readWindowStamp-классе. Асимметрия осознанно НЕ правилась в этой волне
// (менять владельца рестарта посреди deploy-пути дороже шума); пин
// TestSelfStop_DeployInFlight_FailOpenPinned держит обе семантики видимыми.
func (d *Daemon) deployInFlight() bool {
	return d.deployEpochRemaining() > 0
}

// deployEpochRemaining — C5 (design-4): ОДИН шов решения deploy.epoch на трёх
// читателей (deployInFlight, windowRemaining, dnshealth-близнец
// fileOperationWindowProbe): остаток живого окна деплоя; 0 = окна нет
// (нет файла/мусорное тело/протух). Семантика fail-open НЕ меняется
// (KGATE/P4: мусорное тело ≠ окно; часы писателя впереди — живой остаток
// больше TTL, как и прежде у всех трёх).
func (d *Daemon) deployEpochRemaining() time.Duration {
	return deployEpochRemainingAt(d.deployEpochPath())
}

// deployEpochRemainingAt — шов по пути (мониторный близнец живёт без
// *Daemon, dnshealth.go; каталог штампов — единый windowStateDir).
func deployEpochRemainingAt(path string) time.Duration {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	if r := deployInFlightWindow - time.Since(time.Unix(epoch, 0)); r > 0 {
		return r
	}
	return 0
}

// windowStateDir — ЕДИНЫЙ источник каталога операционных штампов демона
// (фикс-волна 4A, security F9): dir(intentFile()). Из него деривируются
// deployEpochPath и reinstallWindowStampPath (гард survivor,
// operationWindowOwns), и им же обязан пользоваться мониторный зонд окна
// (dnsHealthWindowProbe) — «зонд читает не тот каталог, где гард/писатели»
// исключён по построению (прецедент расхождения D1-5 закрыт выбором
// источника, а не divergence-логом: второй легальный каталог штампов на
// роутере отсутствует).
func (d *Daemon) windowStateDir() string {
	return filepath.Dir(d.intentFile())
}

// dnsHealthWindowProbe — prod-wiring зонда окна dns-health: тот же
// каталог штампов, что у operationWindowOwns/survivor (windowStateDir), НЕ
// каталог конфига (аддендум quality-ноги 4A). Пины: равенство путей
// источника и функциональная ветка «штамп в каталоге демона ≠ каталогу
// конфига» (dnshealth_d7fix_test.go).
func (d *Daemon) dnsHealthWindowProbe() func() (string, bool) {
	return fileOperationWindowProbe(d.windowStateDir())
}

// ---- общий примитив живого окна по штампу (C4; quality W2-2 + design F-2
// + security N4/TL-хвост C2) ----
//
// Читателей операционных штампов четыре, и прежде логика доверия жила в
// каждой копии СВОЕЙ: reinstallWindowLive/selfStopStampLive получили
// mtime-границу (C2, TL-хвост), а dnshealth-близнец fileOperationWindowProbe
// — НЕТ (битый/будущий штамп = owns навсегда), и routes-rollback тоже нет
// (битый штамп = вечный отказ rollback). Разъезд именно «близнецового»
// класса. readWindowStamp — ЕДИНАЯ механика решения:
//
//	файла нет                          → окно закрыто (тихо);
//	доверенное тело                    → живость по возрасту тела;
//	НЕдоверенное тело (файл не читается/битая форма/часы писателя впереди)
//	                                   → граница по mtime ядра: mtime свежий
//	                                   (< ttl, в обе стороны часов) — окно
//	                                   живое (fail-closed), протухший — окно
//	                                   ГРОМКО снято (вечное владение
//	                                   запрещено).
//
// Формулировки (windowTexts) остаются у вызывающих: pin-строки статуса не
// разъезжаются, а Паритетная таблица (TestWindowProbeParity…) проверяет,
// что близнецы решают ОДНАКОВО на mtime-рядах, а не только на свежих.

type windowState int

const (
	winAbsent        windowState = iota // файла нет
	winBodyLive                         // тело доверенное, возраст < ttl
	winBodyStale                        // тело доверенное, возраст ≥ ttl
	winUntrustedLive                    // тело недоверенно, mtime живой (fail-closed)
	winUntrustedDead                    // тело недоверенно, mtime протух/stat-ошибка
)

type windowStampRead struct {
	State windowState
	// доверенное тело:
	Opened int64
	Legacy bool          // LEGACY-форма тела (влияет на формулировку)
	Age    time.Duration // возраст тела
	// недоверенное тело:
	Why    string        // класс недоверия (base, без mtime-хвоста)
	MTAge  time.Duration // возраст mtime (отрицательный — часы ушли назад)
	MTStat error         // stat не читается (mtime недоступен)
	// Class — C5 (design-3): ЭНАМ класса отказа рядом с текстом Why.
	// Единственный читатель веток (routes.go) раньше снюбфодил Why
	// подстроками: формулировки принадлежат texts-читателю, и рассинхрон
	// текста с sniff'ом тихо перекладывал класс (отказ «битой формы»
	// читался бы как «не прочитан»). Класс ставится в точке генерации.
	Class windowWhyClass
}

// windowWhyClass — класс недоверия штампа (winUntrustedLive/Dead).
type windowWhyClass int

const (
	winWhyNone    windowWhyClass = iota // тело доверенно (незначимо)
	winWhyUnread                        // ошибка чтения файла (не ENOENT): права/ФС
	winWhyFuture                        // часы писателя впереди (форма тела парсится)
	winWhyBadForm                       // чужая/битая форма тела
)

// windowBody — разбор тела; why != "" — тело НЕдоверенно (битая/чужая
// форма), opened/legacy не значимы.
type windowBody func(raw []byte) (opened int64, legacy bool, why string)

// windowTexts — формулировки читателя (все обязательны).
type windowTexts struct {
	// Live — вердикт по доверенному телу.
	Live func(age time.Duration, legacy bool) string
	// UntrustedLive — окно живо по mtime (clockBack>0 — часы ушли назад
	// сразу после записи, mtime впереди).
	UntrustedLive func(why string, clockBack time.Duration) string
	// UntrustedDead — окно снято по mtime-границе; statErr != nil — mtime
	// не читается вовсе.
	UntrustedDead func(why string, mtAge time.Duration, statErr error) string
}

// readWindowStamp читает штамп path и решает живость окна (см. шапку
// блока). unread/future — формулировки классов недоверия (read-error и
// часы-вперёд), body — разбор тела.
func readWindowStamp(path string, ttl time.Duration, body windowBody,
	unread func(error) string, future func(legacy bool) string) windowStampRead {
	raw, err := os.ReadFile(path)
	var why string
	var cls windowWhyClass
	switch {
	case err != nil && os.IsNotExist(err):
		return windowStampRead{State: winAbsent}
	case err != nil:
		why, cls = unread(err), winWhyUnread
	default:
		opened, legacy, bwhy := body(raw)
		switch {
		case bwhy != "":
			why, cls = bwhy, winWhyBadForm
		default:
			age := time.Since(time.Unix(opened, 0))
			if age < 0 {
				// Часы писателя впереди: содержимому не доверяем (та же
				// категория, что битой форме — S2/F6), граница — mtime.
				why, cls = future(legacy), winWhyFuture
			} else if age < ttl {
				return windowStampRead{State: winBodyLive, Opened: opened, Legacy: legacy, Age: age}
			} else {
				return windowStampRead{State: winBodyStale, Opened: opened, Legacy: legacy, Age: age}
			}
		}
	}
	v := windowStampRead{State: winUntrustedDead, Why: why, Class: cls}
	st, serr := os.Stat(path)
	if serr != nil {
		v.MTStat = serr
		return v
	}
	v.MTAge = time.Since(st.ModTime())
	if windowMTLive(v.MTAge, ttl) {
		v.State = winUntrustedLive
	}
	return v
}

// windowMTLive — C8 (design F-1, колесо-4): СИММЕТРИЧНАЯ mtime-граница
// недоверенного окна: живо только при −ttl < mtAge < ttl. Отрицательный
// mtAge (mtime впереди часов — «часы вперёд на записи, потом назад»)
// judged по |mtAge|: та же цена недоверия часам с обеих сторон шкалы.
// Прежняя формулировка была эквивалентна, но жила текстом в двух местах:
// примитив уже закрывал окно при |MTAge|≥ttl («ГРОМКО снимаю»), а survivor
// в future-ветке трактовал своё `mtAge < ttl` как «ждать до wall=mtime+ttl»
// — при скачке часов вперёд-назад гард досиживал до мнимого дедлайна и
// выстреливал auto-rollback по машине, которую читатели уже отпустили
// (двойные руки, ADR-0005 zero-outage). Граница — один шов, на него смотрят
// обе стороны (readWindowStamp и reinstallSurvivorTick).
func windowMTLive(mtAge, ttl time.Duration) bool {
	return mtAge > -ttl && mtAge < ttl
}

// owns формулирует вердикт (who, live) texts-читателя.
func (v windowStampRead) owns(ttl time.Duration, tx windowTexts) (string, bool) {
	switch v.State {
	case winBodyLive:
		return tx.Live(v.Age, v.Legacy), true
	case winUntrustedLive:
		cb := time.Duration(0)
		if v.MTAge < 0 {
			cb = -v.MTAge
		}
		return tx.UntrustedLive(v.Why, cb), true
	case winUntrustedDead:
		return tx.UntrustedDead(v.Why, v.MTAge, v.MTStat), false
	}
	return "", false
}

// windowBodyReinstall — тело reinstall.window: strict → trusted; LEGACY
// (opened+op без blue — своя форма survivor-семьи) → trusted с флагом;
// прочее → «чужой/битой формы» с первой строкой ошибки парсера.
func windowBodyReinstall(raw []byte) (int64, bool, string) {
	st, err := parseReinstallWindowStamp(raw)
	if err == nil {
		return st.opened, false, ""
	}
	if opened, legacy := legacyReinstallWindowStampBody(raw); legacy {
		return opened, true, ""
	}
	return 0, false, "штамп reinstall.window чужой/битой формы — " + firstLine(err.Error())
}

// windowTextsReinstall — канон формулировок reinstall.window (TL-хвост C2):
// живой по mtime — ТОЛЬКО base без суффикса (паритет с dns-health зондой:
// TestWindowProbeParityWithOperationWindowOwns сравнивает и тексты), снятие
// — громкое (вечная блокировка запрещена).
func windowTextsReinstall(ttl time.Duration) windowTexts {
	return windowTexts{
		Live: func(age time.Duration, legacy bool) string {
			if legacy {
				return fmt.Sprintf("LEGACY-окно reinstall открыто %v назад (TTL %v)", age.Round(time.Second), ttl)
			}
			return fmt.Sprintf("окно reinstall открыто %v назад (TTL %v)", age.Round(time.Second), ttl)
		},
		UntrustedLive: func(why string, clockBack time.Duration) string { return why },
		UntrustedDead: func(why string, mtAge time.Duration, statErr error) string {
			if statErr != nil {
				return why + ", mtime не читается (" + statErr.Error() + ") — окно снято"
			}
			return why + ", mtime старше TTL " + ttl.String() + " — ГРОМКО снимаю невалидный штамп reinstall (вечная блокировка запрещена)"
		},
	}
}

// readReinstallWindow — reinstall.window демона примитивом (один шов для
// reinstallWindowLive/routes и dnshealth-зонда; survivor с C5/design-2
// идёт примитивом ПОСЛЕДОВАТЕЛЬНО: строгое тело он парсит СВОИМ парсером —
// fire-решению нужно значение opened для конверта (шапка
// reinstall_survivor.go), — а age-решение future-opened ветки приведено к
// той же mtime-границе, что и здесь: нечитаемое/чужое тело у гарда имеет
// собственные first-seen/grace-щеколды, не owns/dead. С C8 (design F-1)
// граница future-ветки — тот же seam windowMTLive, что и здесь, а не
// текстовая копия условия: при mtAge≤−TTL гард объявляет окно мёртвым и
// снимает владение БЕЗ отката (перенятая читателями машина — не его рука).
func readReinstallWindow(path string) windowStampRead {
	return readWindowStamp(path, reinstallSurvivorTTL, windowBodyReinstall,
		func(err error) string {
			return "штамп reinstall.window не читается (" + err.Error() + ")"
		},
		func(legacy bool) string {
			if legacy {
				return "LEGACY-штамп reinstall записан часами вперёд"
			}
			return "штамп reinstall.window записан часами вперёд"
		})
}

// windowBodySelfStop — тело self-stop: чистый unix-epoch.
func windowBodySelfStop(raw []byte) (int64, bool, string) {
	ts, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false, "штамп self-stop чужой/битой формы"
	}
	return ts, false, ""
}

// readSelfStopWindow — self-stop штамп примитивом. Формулировки — прежние
// C2 (S2/F6): живой mtime именуется, снятие громкое.
func readSelfStopWindow(path string) windowStampRead {
	return readWindowStamp(path, selfStopWindow, windowBodySelfStop,
		// C8 (design F-3, daemon-часть): класс отказа называется — EISDIR и
		// EACCES раньше печатались одной строкой («не читается» без err),
		// оператор различал их только через ls. Паритет с reinstall-текстом
		// (там err.Error() включён); log-once не ломается: текст стабилен на
		// состояние (ошибка FS не меняется между тиками).
		func(err error) string { return "штамп self-stop не читается (" + err.Error() + ")" },
		func(bool) string { return "штамп self-stop записан часами вперёд" })
}

func windowTextsSelfStop() windowTexts {
	return windowTexts{
		Live: func(age time.Duration, legacy bool) string {
			return "штамп self-stop записан меньше " + selfStopWindow.String() + " назад"
		},
		UntrustedLive: func(why string, clockBack time.Duration) string {
			if clockBack > 0 {
				return why + ", часы ушли назад сразу после записи штампа (mtime впереди на " + clockBack.Round(time.Second).String() + ")"
			}
			return why + ", mtime штампа меньше " + selfStopWindow.String() + " назад"
		},
		UntrustedDead: func(why string, mtAge time.Duration, statErr error) string {
			if statErr != nil {
				return why + ", mtime не читается (" + statErr.Error() + ") — окно снято"
			}
			return why + ", mtime старше окна " + selfStopWindow.String() + " — ГРОМКО снимаю окно само-стопа (штамп неликвиден, вечная блокировка запрещена)"
		},
	}
}

// deployEpochPath — путь штампа deploy.epoch (рядом с intent-файлом; тот же
// файл пишут CLI-деплой и круг мутации демона — читатель один, deployInFlight).
func (d *Daemon) deployEpochPath() string {
	return filepath.Join(d.windowStateDir(), "deploy.epoch")
}

// ---- E6-F1 (KN-1810, поле 28.12): штамп собственности стоп-последовательности ----
//
// `S99kgate stop` (ручной рестарт, site-side kg-watchdog) выполняет
// `interface Proxy0 down` ДО SIGTERM живому демону. Тик flapSelfHeal в зазоре
// stop→start видит down при intent=up, живом движке (>90с) и proxyUpSeen — и
// принимает его за «веб-тумблер»: writeIntent(down). Рестартует новый демон —
// bootAutoup уважает intent=down и ТИХО пропускает подъём; при WiFi=VPN +
// kill_switch=strict сегмент висит в чёрной дыре до ручного toggle on
// (поле: ~10 мин). deploy.epoch/reinstall.window (operationWindowOwns) этот
// путь НЕ покрывают: голый S99-стоп не деплой и не reinstall — полевая улика
// подтверждена кодом (штамп пишут только CLI-деплой/rollback/круг мутации).
//
// Фикс — отдельный штамп self-stop: скрипт stop пишет его ДО своего ndm-down
// (examples/S99kgate, STOPSTAMP); consumers:
//   - flapSelfHeal: живое окно — down не принимается вообще (ни adoption, ни
//     crash-heal) — симметрично доктрине «живое окно владеет машиной целиком»;
//   - Run→consumeSelfStopAtBoot: старт демона закрывает окно (штамп снимается),
//     но факт свежести запоминается для bootAutoup — recoverability: если
//     intent=down всё же стоит при свежем штампе (легаси-бинарь успел угнать,
//     гонка тика, сбой записи) — тихий пропуск превращается в ГРОМКУЮ строку с
//     remedy, а не в дыру.
//
// Легитимные пути не тронуты: `kgate toggle off` / API пишут intent напрямую
// (штамп не вооружён — тихий skip сохранён бит-в-бит), веб-тумблер вне окна
// принимается как прежде (прецеденты TestSuperviseProxy_ExternalDown_*,
// D6-семья).
const selfStopWindow = 3 * time.Minute

func (d *Daemon) selfStopStampPath() string {
	return filepath.Join(d.windowStateDir(), "self-stop")
}

// selfStopStampLive — живо ли окно само-стопа. why — стабильный текст для
// log-once (без меняющегося возраста: тик 15с пережил бы «раз за тик»).
// Fail-closed по прецеденту reinstallWindowLive: нечитаемый/чужой/битой формы
// или часы писателя впереди = окно живое (цена ложного подавления ≤TTL ниже
// цены угона intent посреди рестарт-последовательности). Нет файла — false.
// C2 (security S2 + design F6, каскад-Е): fail-closed НЕ вечный — контенту
// такого штампа не доверяем, но граница по mtime (os.Stat) обязана жить:
// S99kgate писал штамп неатомарно (date+%s > file), рваный запись = битая
// форма, а «живой forever» без окна = перманентное подавление flapSelfHeal.
// Свежий mtime (< selfStopWindow) — окно живое; протухший — ГРОМКО снять
// (caller печатает returned why на boot-capture).
func (d *Daemon) selfStopStampLive() (why string, live bool) {
	return readSelfStopWindow(d.selfStopStampPath()).owns(selfStopWindow, windowTextsSelfStop())
}

// consumeSelfStopAtBoot — boot-capture в Run: запоминает свежесть окна для
// remedy-ветки bootAutoup и ЗАКРЫВАЕТ окно стартом демона (штамп снимается;
// не снялся — подстрахует TTL). Единственный писатель selfStopAtBoot —
// горoutine Run до спавна supervisor-тика/autoup (happens-before по go).
func (d *Daemon) consumeSelfStopAtBoot(logger func(string)) {
	why, live := d.selfStopStampLive()
	d.selfStopAtBoot = live
	if !live && why != "" {
		// C2 (S2/F6): ГРОМКО снятие штампа с недоверенным содержимым, чей
		// mtime старше окна — окно не живо, но факт «штамп был и не читался»
		// оператор видит (вечная тишина = вечное окно до этого фикса).
		logger("self-stop штамп при старте демона: " + why)
	}
	if err := os.Remove(d.selfStopStampPath()); err != nil && !os.IsNotExist(err) {
		logger("self-stop штамп " + d.selfStopStampPath() + " не снят стартом демона — окно закроет TTL (" + selfStopWindow.String() + "): " + err.Error())
	}
}

// selfStopE6RemedyLine — E6-F1 (KN-1810) ГРОМКАЯ строка recoverability:
// единственный текст remedy для «down при живом self-stop штампе» (bootAutoup
// и отложенная сверка C4 печатают ОДНУ строку — не две рядом-версии).
func selfStopE6RemedyLine() string {
	return "autoup: ГРОМКО: intent=down, но при старте штамп self-stop был свеж (< " + selfStopWindow.String() + ") — возможно это не владелец выключил, а прежний супервизор принял опускание Proxy0 при S99kgate stop/restart за веб-тумблер (KN-1810). Если выключали не вы: поднимите kgate toggle on; если выключали — ничего не требуется, intent=down уважаю, вербов нет"
}

// windowRemaining — остаток живого операционного окна (секундомер для
// отложенной сверки quiet-skip). Максимум по владельцам (окно может быть
// короче и дольше — сверка обязана произойти ПОСЛЕ закрытия всех): протухший
// deploy.epoch даёт ноль (fail-open как у readers, общий шов
// deployEpochRemaining), живой reinstall — TTL−age.
// C5 (design-1в/W3q-2): untrusted-live с отрицательным MTAge (mtime впереди
// — часы ушли назад сразу после записи) даёт TTL−MTAge СО ЗНАКОМ (TTL+skew):
// прежний отброс знака стрелял сверкой РАНЬШЕ закрытия окна — owns на
// срабатывании → преждевременная сдача (с bounded re-arm не навсегда, но
// выстрелы в живое окно — пустые; теперь секундомер честный).
func (d *Daemon) windowRemaining() time.Duration {
	rem := d.deployEpochRemaining()
	v := readReinstallWindow(d.reinstallWindowStampPath())
	switch v.State {
	case winBodyLive:
		if r := reinstallSurvivorTTL - v.Age; r > rem {
			rem = r
		}
	case winUntrustedLive:
		if r := reinstallSurvivorTTL - v.MTAge; r > rem {
			rem = r
		}
	}
	return rem
}

// quietRecheckMaxRearms — C5 (design-1a/1б, W3q-3): сколько раз сверка
// перевзводится, если на срабатывании окно ещё живо или состояние Proxy0
// не читается. Одноразовость давала две тихие дыры: (а) живое/перезаряженное
// окно в момент сверки — сдача навсегда, а операция может умереть ПОСЛЕ
// сверки (двух-оконный прогон scratch-ноги: SecondWindowSwallowsRecheck);
// (б) unknown Proxy0 — тихий абандон без вердикта. Бесконечный re-arm тоже
// запрещён (шум/таймеры), поэтому серия конечна: ≤3 перевзвода.
const quietRecheckMaxRearms = 3

// armQuietSkipRecheck — C4 (design F-1): ГРАНИЦА тихого пропуска. При
// живом окне bootAutoup ТИХО уважает рестарт операции (шум на каждом
// деплое запрещён — KN-1810 фикс C2). Но одноразовость пропуска на буте
// означала: операция, умершая посреди окна (деплой/reinstall упал после
// epoch/stamp, до re-raise intent=up), оставляет туннель внизу при
// intent=down НАВСЕГДА — неотличимо от операторского off (сломан
// дискриминатор AL M6.2; до C2 хотя бы ГРОМКАЯ строка была). Вооружаем
// отложенную сверку на истечение TTL владея (C5 — bounded re-arm ≤3):
// на срабатывании — если окно не подтверждено живыми признаками
// (перезаряженное = операция жива → тишина + перевзвод), intent всё ещё
// down и Proxy0 внизу — та же E6-F1 remedy-строка. Вербов нет; живой
// деплой не шумит (обратный пин TestC4_QuietSkip_WindowReArmed).
func (d *Daemon) armQuietSkipRecheck(logger func(string)) {
	d.armQuietSkipRecheckAt(logger, 0)
}

func (d *Daemon) armQuietSkipRecheckAt(logger func(string), attempt int) {
	// C9 (design P3-1б): arm-путь закрыт после stopping — «после
	// quietRecheckHalt вооружение невозможно» есть инвариант, а не гонка
	// halt против re-arm: прежний замыкание-перевзвод (:recheckRearm*) мог
	// вооружить таймер после снятия — вердикт печатался после shutdown-вербов.
	if d.stopping.Load() {
		return
	}
	rem := d.windowRemaining()
	if rem < time.Second {
		rem = time.Second // floor: сверка не в той же миллисекунде, где stamp мог перезаармиться
	}
	d.quietRecheckMu.Lock()
	if d.quietRecheck != nil {
		d.quietRecheck.Stop()
	}
	d.quietRecheck = time.AfterFunc(rem, func() {
		switch d.quietRecheckFire(logger) {
		case recheckRearmWindow:
			// живое/перезаряженное окно: перевзвод; на исчерпании серии —
			// молчание верно (машина принадлежит операции, обратный пин
			// TestC4_QuietSkip_WindowReArmed).
			if attempt < quietRecheckMaxRearms {
				d.armQuietSkipRecheckAt(logger, attempt+1)
			}
		case recheckRearmUnknown:
			if attempt < quietRecheckMaxRearms {
				d.armQuietSkipRecheckAt(logger, attempt+1)
				return
			}
			// (б) серия исчерпана, conclusive-вердикт не собран — тихий
			// абандон запрещён: честная ГРОМКАЯ строка (окно на живость
			// смотрел quietRecheckFire перед тем, как вернуть unknown).
			// C9 (design P3-1а): re-check stopping прямо перед печатью —
			// колбэк, начатый до сигнала, не смеет выносить вердикт после
			// начала shutdown (remedy-ветка гейтится так же внутри fire).
			if d.stopping.Load() {
				return
			}
			logger(quietRecheckInconclusiveLine())
		}
	})
	d.quietRecheckMu.Unlock()
}

type quietRecheckOutcome int

const (
	recheckSettled      quietRecheckOutcome = iota // вердикт вынесен (шум или чистое молчание)
	recheckRearmWindow                             // окно живо/перезаряжено — перевзвод
	recheckRearmUnknown                            // Proxy0 unknown — дыра недоказуема и неопровержима — перевзвод
)

// quietRecheckHalt — C8 (W4q-2): явное снятие таймера отложенной сверки на
// пути останова (gracefulRestore — единый funnel SIGTERM/SIGINT). Без этого
// выстрел в зазоре «сигнал → os.Exit» печатал E6-remedy строку ПОСЛЕ
// shutdown-вербов (гарантией был побочный эффект os.Exit, а не код —
// находка quality-ноги колеса-4).
// C9 (design P3-1в): возврат осмыслен — gracefulRestore называет снятие
// pending-таймера строкой в shutdown-логе. Stop()==false = pending-таймер не
// снят: его не было, либо выстрел уже в полёте — начатый вызов этой гонкой не
// отменяется, ms-гонка логов сознательно вне гейта; re-check d.stopping перед
// каждой печатью-вердиктом (fire/замыкание) закрывает окно до самой строки.
func (d *Daemon) quietRecheckHalt() bool {
	d.quietRecheckMu.Lock()
	defer d.quietRecheckMu.Unlock()
	if d.quietRecheck == nil {
		return false
	}
	return d.quietRecheck.Stop()
}

// quietRecheckFire — один выстрел отложенной сверки (вынесен из замыкания
// AfterFunc ради поведенческих тестов без TTL-масштабных sleeps). Логирует
// remedy ровно при подтверждённой дыре (окно мертво + intent=down +
// Proxy0 down); в остальных случаях возвращает исход.
// C8 (W4q-2, второй рубеж): после stopping демон машиной не владеет —
// вердикт не выносится и перевзвод не вооружается (закрывающий Stop в
// gracefulRestore снимает pending, инвэйл-выстрел гасит этот гейт).
// C9 (design P3-1а): входной гейт НЕ покрывает уже начатый колбэк — между
// ним и печатью вердикта лежат ndmc-пробы (секунды), сигнал может встать
// там; поэтому перед каждой logger-печатью — собственный re-check
// d.stopping. Остаточная гонка сознательная и не латается (quality P3-1
// хвост): строка, для которой logger() уже вызван, невыносима назад — в
// худшем случае начатая печать проскочит между shutdown-вербами на ms.
func (d *Daemon) quietRecheckFire(logger func(string)) quietRecheckOutcome {
	if d.stopping.Load() {
		return recheckSettled
	}
	if _, owns := d.operationWindowOwns(); owns {
		return recheckRearmWindow // окно живо/перезаряжено — операция поднимает своим порядком
	}
	if !d.intentDown() {
		return recheckSettled // владелец включил туннель — дыры нет
	}
	ps := d.proxyState()
	switch {
	case strings.Contains(ps, "state: down"):
		// C9 (design P3-1а): re-check как можно ближе к печати — stopping
		// мог встать во время proxyState; вердикт принадлежал бы демону,
		// который машиной уже не владеет.
		if d.stopping.Load() {
			return recheckSettled
		}
		logger(selfStopE6RemedyLine())
		return recheckSettled
	case strings.Contains(ps, "state: unknown"):
		// C5 (1б): unknown — НЕ «дыры нет»: состояние не читается, дыра
		// может сидеть под ним. Перевзвод; после серии — inconclusive.
		return recheckRearmUnknown
	}
	// туннель не внизу (операция/подъём доехали) — сверка не подтвердила дыру
	return recheckSettled
}

// quietRecheckInconclusiveLine — ГРОМКАЯ строка исчерпанной серии без
// conclusive-вердикта (unknown Proxy0): честное признание, что сверка
// слепла, с названными руками проверки; вербов нет.
func quietRecheckInconclusiveLine() string {
	return "autoup: ГРОМКО: отложенная сверка quiet-skip исчерпала " + strconv.Itoa(quietRecheckMaxRearms) +
		" перевзвода, а состояние Proxy0 так и не прочиталось (unknown) — дыра KN-1810 ни подтверждена, ни опровергнута; " +
		"проверьте руками: kgate status / kgate verify, при сомнении поднимите kgate toggle on (вербов сверка не выдавала)"
}

// operationWindowOwns — живой операционный окно-владелец машины (P2-2,
// каскад-ревью 1.19.6; потребитель расширен фикс-волной 3A, design P2):
// штамп deploy.epoch в TTL (деплой/круг мутации) или окно reinstall.window.
// Потребители: flapSelfHeal (adoption/heal молчат в любом живом окне — не
// только deploy: в хвосте reinstall-окна epoch протух, а окно живо),
// beginMutationCircle (круг не стартует в чужом окне) и already-up гейт
// (autoupDropStaleUp не шлёт down, пока чужое окно открыто: оно само
// сносит/поднимает стек в правильном порядке — движок раньше подъёма).
func (d *Daemon) operationWindowOwns() (who string, owns bool) {
	if d.deployInFlight() {
		return "живой штамп deploy.epoch (окно деплоя, TTL ≤" + deployInFlightWindow.String() + ")", true
	}
	return d.reinstallWindowLive()
}

// reinstallWindowLive — живое окно reinstall по штампу reinstall.window
// (тот же файл/парсер, что у survivor-гарда; TTL — константа гарда) —
// ОБЩИЙ readWindowStamp-примитив (C4). FAIL-CLOSED для мутационного пути:
// нечитаемый (не-ENOENT)/чужой-битой формы штамп или часы писателя впереди =
// окно живое, ПОКА mtime ядра свежий (<TTL) — down не шлю (цена лишнего
// пропуска переподъёма на следующем тике/буте ниже цены сноса Proxy0 внутри
// чужой операции). Протухшее доверенное тело (≥TTL) или недоверенное с
// древним mtime — закрытое (ГРОМКО снято: вечная блокировка запрещена):
// survivor выстрелил/штамп неликвиден, машина свободна, переподъём
// легитимен. Формулировка живого владельца — base БЕЗ mtime-суффикса
// (паритет с dns-health зондой, TestWindowProbeParity…).
func (d *Daemon) reinstallWindowLive() (who string, owns bool) {
	return readReinstallWindow(d.reinstallWindowStampPath()).owns(reinstallSurvivorTTL, windowTextsReinstall(reinstallSurvivorTTL))
}

// reraiseWindowChoke — перепроверка живого окна перед КАЖДЫМ вербом
// переподъёмной лестницы (QA P3-4, фикс-волна 3A): раньше operationWindowOwns
// проверялся один раз до down-верба; reinstall, начатый посреди лестницы,
// игнорировался — оставшиеся шаги роняли/поднимали Proxy0 внутри чужой
// операции. Живое окно → стоп с громкой строкой «окно владеет»: уже
// опущенный Proxy0 честно остаётся внизу (окно поднимет его своим порядком),
// переподъём вернётся после закрытия окна. where — метка сайта лестницы.
// false = продолжать нельзя.
func (d *Daemon) reraiseWindowChoke(logger func(string), where string) bool {
	if who, owns := d.operationWindowOwns(); owns {
		logger("autoup: переподъём остановлен — живое окно владеет машиной: " + who +
			" — вербов больше нет, Proxy0 остаётся как есть (окно поднимет своим порядком; переподъём вернётся после закрытия окна)" + where)
		return false
	}
	return true
}

// beginMutationCircle — вход в круг мутации (каскад-ревью GUARD, спека §4).
// Отказ (false): живое операционное окно открыто (deploy.epoch — CLI-деплой,
// или reinstall.window — survivor-окно P2; design P2, фикс-волна 3A: вслепую
// в хвосте окна не мутацируем, иначе круг вклинивается в чужой порядок
// «stop → старт → подъём») ИЛИ другой круг уже идёт (TryLock — вторая
// мутация отказом, не очередью). На успех: штамп deploy.epoch на СВОЁ время —
// супервизор/adoption молчат в круге (та же механика деплоя), снимается
// endMutationCircle.
func (d *Daemon) beginMutationCircle() bool {
	if d.deployInFlight() {
		return false
	}
	if who, owns := d.reinstallWindowLive(); owns {
		// Громкая строка (скоуп §4 — отказ оператору наблюдаем): тот же
		// канал, что у штатных printf-предупреждений функции.
		fmt.Printf("kgate: круг мутации ОТКЛОНЁН — живое окно reinstall владеет машиной (%s): вторая пара рук запрещена (§4); вербов и записей нет, повтори после закрытия окна\n", who)
		return false
	}
	if !d.circleMu.TryLock() {
		return false
	}
	stamp := fmt.Sprint(time.Now().Unix())
	if err := os.WriteFile(d.deployEpochPath(), []byte(stamp), 0644); err != nil {
		// штамп не записан — супервизор не уведомлён о круге; круг всё равно
		// идёт под mutex'ом (вторая мутация отказом), запись intent/верб
		// продолжается: окно короче deployInFlightWindow, риск гонки
		// adoption-тика минимален, а отказывать мутацию из-за fs-ошибки
		// маркера — ломать оператора об наблюдаемость.
		fmt.Printf("kgate: штамп %s не записан (%v) — супервизор НЕ уведомлён о круге мутации\n", d.deployEpochPath(), err)
	}
	d.circleStamp = stamp
	return true
}

// endMutationCircle — выход из круга: штамп снимается ТОЛЬКО свой
// (чужой штамп deploy-CLI переживает конец круга), mutex отпускается.
func (d *Daemon) endMutationCircle() {
	if b, err := os.ReadFile(d.deployEpochPath()); err == nil && string(b) == d.circleStamp {
		if err := os.Remove(d.deployEpochPath()); err != nil && !os.IsNotExist(err) {
			fmt.Printf("kgate: штамп %s не снят (%v) — TTL ≤%v подстрахуют\n", d.deployEpochPath(), err, deployInFlightWindow)
		}
	}
	d.circleStamp = ""
	d.circleMu.Unlock()
}

func (d *Daemon) selfToggleFresh() bool {
	d.lastSelfToggleMu.Lock()
	defer d.lastSelfToggleMu.Unlock()
	return time.Since(d.lastSelfToggle) < 30*time.Second
}

// singboxAlive проверяет, жив ли процесс sing-box на роутере (локальный proc
// скан: демон исполняется на том же хосте). Различает «крэш движка» (heal) и
// «ручное выключение тумблером» (adopt): тумблер опускает ТОЛЬКО интерфейс,
// процесс sing-box остаётся жить.
func (d *Daemon) singboxAlive() bool {
	if d.singboxAliveFn != nil {
		return d.singboxAliveFn()
	}
	return false // nil seam (прямая сборка в тестах): детерминированно «мёртв» → heal-путь; прод-конструктор New() ставит procScanSingbox
}

// procScanSingbox — /proc cmdline scan for a live sing-box process.
func procScanSingbox() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true // не смогли проверить — считаем живым (не откатываем внешнее)
	}
	for _, e := range entries {
		if !e.IsDir() || !isPid(e.Name()) {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "sing-box") {
			return true
		}
	}
	return false
}

func isPid(name string) bool {
	for _, r := range name {
		if r < '0' || r > '9' {
			return false
		}
	}
	return name != ""
}

// writeIntent пишет intent-файл (adopt-путь супервизора; toggle-хендлер и
// deploy пишут сами). Ошибка возвращается вызывающему — adopt молчит.
func (d *Daemon) writeIntent(state string) error {
	return os.WriteFile(d.intentFile(), []byte(state+"\n"), 0644)
}

// proxyState — состояние Proxy0 по строгому чтению (ndmread.go): garbage/
// пустота рендера получают bounded-ретрай свежей PTY-сессией, а не первую
// попавшуюся строку «state:» из повреждённого вывода (поле 23.12: обрывок
// чужого рендера матчился «state:» и уводил супервизора в ложные ветки).
// Контракт строк прежний: "state: up" | "state: down" | "state: unknown".
func (d *Daemon) proxyState() string {
	return d.ndmInterfaceRead("Proxy0").proxyLine()
}

// proxyUnavailable сообщает, что usable Proxy0 в ndm нет: интерфейс не создан,
// потому что ndm-компонент «Клиент прокси» не скачался/не установлен (поле
// 2026-12-05: "unsupported interface type Proxy" / "argument parse error" на
// компонент-лесс KN-1810). В этом состоянии стек живёт в FALLBACK-режиме:
// tcp выбранных устройств идёт через iptables REDIRECT :1081.
func (d *Daemon) proxyUnavailable() bool {
	return d.proxyState() == "state: unknown"
}

// ---- stack mode: громкое fallback-вступление + автоповышение (К7-A) ----

// stackModeMark — маркер режима стека (К7-A, лег A-1): fallback-вступление
// обязано быть ГРОМКИМ — эпизоды rollback-без-демона 24.12 и fallback-окна
// 25.12 09:44-12:00: поле stack факт несло, но момента вступления и перехода
// назад не видел никто (ни лог-хвост владельца, ни rollback-верификация).
type stackModeMark struct {
	fallback bool
	since    string // RFC3339 UTC момент вступления в ТЕКУЩИЙ режим
}

// stackModeEnter — фиксация вступления в режим (fallback=true = ДЕГРАДАЦИЯ)
// с громкой строкой лога ОДИН раз на вступление: тик (15s) не спамит лог.
// Не-переход (режим не сменился) — no-op.
func (d *Daemon) stackModeEnter(fallback bool, logger func(string)) {
	if cur, ok := d.stackMode.Load().(stackModeMark); ok && cur.fallback == fallback {
		return
	}
	m := stackModeMark{fallback: fallback, since: time.Now().UTC().Format(time.RFC3339)}
	d.stackMode.Store(m)
	if fallback {
		logger("stack: ДЕГРАДАЦИЯ — вступление в FALLBACK с " + m.since +
			": Proxy0 недоступен, VPN-устройства без туннеля (kgate status: stack=fallback, stack_since=" + m.since + "); возврат Proxy0 даст громкое автоповышение")
	} else {
		logger("stack: режим proxy0 с " + m.since)
	}
}

// stackModeLeave — АВТОПОВЫШЕНИЕ из FALLBACK после поднятия туннеля (К7-A):
// громкая строка + снятие KGATE_FB в легаси-доме (без tun-секции fallbackApply
// ставил REDIRECT :1081 — без снятия устройства остаются на прямом редиректе
// вместо Proxy0 и после возврата компонента). Туннельный дом (route-engine
// ведёт маршрутизацию) — только громкая строка. Не был в fallback — no-op.
func (d *Daemon) stackModeLeave(logger func(string)) {
	cur, ok := d.stackMode.Load().(stackModeMark)
	if !ok || !cur.fallback {
		return
	}
	logger("stack: Proxy0 вернулся — АВТОПОВЫШЕНИЕ из FALLBACK (был с " + cur.since + "): tcp выбранных устройств снова через Proxy0")
	d.stackMode.Store(stackModeMark{fallback: false, since: time.Now().UTC().Format(time.RFC3339)})
	if len(d.cfg.Tun.Segments) == 0 {
		out := d.shRun("/opt/sbin/iptables -t nat -D PREROUTING -j KGATE_FB 2>/dev/null; /opt/sbin/iptables -t nat -F KGATE_FB 2>/dev/null; /opt/sbin/iptables -t nat -X KGATE_FB 2>/dev/null\necho withdrawn")
		if iptablesApplyFailed(out) {
			logger("stack: снятие KGATE_FB при повышении ОШИБКА: " + firstLine(out))
		}
	}
}

// stackModeSince — значение поля stack_since статуса (К7-A): RFC3339
// вступления в ТЕКУЩИЙ режим; "" = ещё не замерялся (до первой пробы Proxy0).
func (d *Daemon) stackModeSince() string {
	if m, ok := d.stackMode.Load().(stackModeMark); ok {
		return m.since
	}
	return ""
}

// fallbackApply синхронизирует iptables REDIRECT-правила для устройств,
// привязанных к политике VPN (источник истины — живой `show ip hotspot`,
// та же таблица, что у policy API). Полная пересборка цепочки KGATE_FB на
// каждый вызов; идемпотентно и безопасно на каждом тике.
// Гейты (каскад P2):
//   - tun-режим активен (tun.segments) — НЕ применяется: маршрутизацию ведёт
//     route-engine, redirect-in :1081 в tun-конфиге не существует (configgen
//     его снимает) — REDIRECT отправил бы трафик в никуда;
//   - некорректный IP устройства (мусор ndm-рендера) — skip + WARN, в верб
//     идёт нормализованный ParseIP-рендер (не сырой текст).
func (d *Daemon) fallbackApply(logger func(string)) {
	if len(d.cfg.Tun.Segments) > 0 {
		logger("fallback: tun data-path активен — KGATE_FB не применяю (маршрутизацию ведёт route-engine; redirect-in :1081 в tun-режиме отсутствует)")
		return
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		logger("fallback: таблица hotspot недоступна: " + err.Error())
		return
	}
	for _, w := range tbl.Warnings {
		logger("fallback: ndm-рендер: " + w)
	}
	ips := []string{}
	for _, h := range tbl.Hosts {
		if h.Policy != policy.PolicyVPN || h.IP == "" {
			continue
		}
		ip := net.ParseIP(h.IP)
		if ip == nil {
			logger("fallback: устройство " + h.Hostname + " (" + h.MAC + ") с некорректным IP " + strconv.Quote(h.IP) + " — пропущено (мусор ndm-рендера, в iptables-верб не проходит)")
			continue
		}
		ips = append(ips, ip.String())
	}
	script := "/opt/sbin/iptables -t nat -N KGATE_FB 2>/dev/null\n" +
		"/opt/sbin/iptables -t nat -F KGATE_FB\n"
	for _, ip := range ips {
		script += "/opt/sbin/iptables -t nat -A KGATE_FB -s " + ip + " -p tcp -j REDIRECT --to-ports 1081\n"
	}
	script += "/opt/sbin/iptables -t nat -C PREROUTING -j KGATE_FB 2>/dev/null || /opt/sbin/iptables -t nat -A PREROUTING -j KGATE_FB\necho applied"
	out := d.shRun(script)
	if iptablesApplyFailed(out) {
		logger("fallback: iptables ошибка: " + out)
		return
	}
	logger(fmt.Sprintf("fallback: в туннель перенаправлено устройств: %d (tcp → REDIRECT :1081)", len(ips)))
}

// waitPort blocks until the sing-box port accepts connections (avoids the boot race)
func (d *Daemon) waitPort(addr string, timeout time.Duration) bool {
	if d.waitPortFn != nil {
		return d.waitPortFn(addr, timeout)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

// ---- already-up egress-гейт стартового reconcile (поле 27.12, KN-1810) ----
//
// Прецедент (kgate 1.19.5, mipsel): бут 16:54:53, /opt смонтирован 16:59:05,
// ndm поднял Proxy0 (t2s0) в 16:59:1x-3x — ДО того, как sing-box начал
// слушать; демон принял стек 16:59:59, relay открылся 17:00:05, autoup увидел
// «state: up» и в 17:00:32 ушёл без единого действия — egress мёртв до ручного
// S99kgate restart (17:01:11: stop глушит Proxy0, новый демон поднял его ПОСЛЕ
// готовности движка — egress жив). «state: up» — operational-флаг ndm, он
// переживает мёртвый аплинк socks5-клиента интерфейса; проверять можно только
// реальным запросом через туннель.

// bootEgressProbeAttempts — окно egress-проб гейта (P3-2, каскад-ревью
// 1.19.6: формулировка приведена в соответствие с реализацией; выбран честный
// комментарий, не 2-зелёный стрик — меньший риск для бута). КРАСНАЯ сторона —
// окно (стрик, не одна проба): одиночная красная сразу после открытия порта —
// штатный прогрев data-plane движка, а не вердикт; это и есть зеркало
// стрик-логики healthgate/автогейта деплоя. ЗЕЛЁНАЯ сторона — ОДИН запрос по
// дизайну: первая зелёная доказывает пронос туннеля НА СЕЙЧАС (proof-of-
// transit: стрик к доказанному ничего не добавляет) и держит бут-экономику —
// ride-through стоит гейту ровно один пробник без пауз, лишний зелёный стрик
// платил бы 5s таймаутом на каждом рестарте демона при живом туннеле (частый
// путь). «мёртв» = ВСЕ пробы окна красные. Потолок красного пути ≈ attempts×5s
// (таймаут пробника) + (attempts-1)×pause ≈ 25s; зелёного — одна проба ≤5s.
const bootEgressProbeAttempts = 3

// bootEgressProbePause — пауза между красными пробами; var — сеам тестов.
var bootEgressProbePause = 5 * time.Second

// Потолки ожидания состояний Proxy0 в переподъёме (бут не висит: истёкший
// потолок = громкая строка, не цикл). bootProxySettleWait — down после
// down-верба (ndm должен успеть свернуть socks5-клиента интерфейса),
// bootProxyRaiseWait — up после up-верба; bootProxyStatePause — шаг опроса.
// var — сеамы тестов. Шаг 2с (P3-3, каскад-ревью 1.19.6), не 1с: каждый тик
// опроса — строгое чтение ndm (до 3 PTY-сессий на garbage/empty), а весь
// переподъём живёт внутри окна тика с бюджетом ndmBudgetPerTick=32 — при
// шаге 1с только ожидание up съедало бы до половины бюджета и толкало
// соседние пути (status/route-pin) к budget-sentinel. 2с даёт ≤8 чтений на
// 15-секундный потолок при той же разрешающей способности вердиктов.
var (
	bootProxySettleWait = 5 * time.Second
	bootProxyRaiseWait  = 15 * time.Second
	bootProxyStatePause = 2 * time.Second
)

// autoupStaleUpMsg — громкая строка уже-up ветки при мёртвом egress (полевая
// метка проверки на роутере — слово «переподнимаю»).
const autoupStaleUpMsg = "Proxy0 уже up, но egress мёртв — вероятно, Proxy0 поднялся раньше движка (ndm при буте): переподнимаю после готовности движка"

// egressProbeAddr — куда бьёт egress-проба: relay (daemon.relay_listen) —
// ровно тот socks5-upstream, на который смотрит Proxy0 в ndm («interface
// Proxy0 proxy upstream 127.0.0.1 1090»): проба проходит ВСЮ локальную
// цепочку после Proxy0 — relay → движок → туннель. RelayListen пуст — запасной
// адрес движка RelayUpstream; оба пусты — проба невозможна ("").
func (d *Daemon) egressProbeAddr() string {
	if d.cfg == nil {
		return ""
	}
	if d.cfg.Daemon.RelayListen != "" {
		return d.cfg.Daemon.RelayListen
	}
	return d.cfg.Daemon.RelayUpstream
}

// egressProbe — прод egressProbeFn: тем же пробником, что exit_ip статуса
// (fetchExitIPFn → client.FetchExitIP: socks5 CONNECT + HTTPS, потолок 5s
// внутри). Ошибка = туннель не проносит трафик СЕЙЧАС.
func (d *Daemon) egressProbe(addr string) error {
	_, err := fetchExitIPFn(addr)
	return err
}

// egressConfirmedRed — ОДНОПРОБНЫЙ runtime-вердикт «egress мёртв ПОДТВЕРЖДЁННО»
// (H4 v1.19.8): true только при подключённом сеаме, заданном адресе и КРАСНОЙ
// пробе. false = зелёная проба ИЛИ вердикта нет (seam nil / адрес пуст —
// «неизвестно ≠ мёртв», доктрина alreadyUpEgressDead: интерфейс/окно по
// невердикту НЕ трогаем, легаси-поведение сохраняется). Потребители:
// rideThroughTick (закрытие окна — только не-красное), toggle-on возврат,
// лестница подтверждения деградации (deadEgressStreakBar — независимые пробы
// по тикам, не одна серия: гистерезис против флапа).
func (d *Daemon) egressConfirmedRed() bool {
	if d.egressProbeFn == nil {
		return false
	}
	addr := d.egressProbeAddr()
	if addr == "" {
		return false
	}
	return d.egressProbeFn(addr) != nil
}

// alreadyUpEgressDead — вердикт «Proxy0 up, а egress мёртв»: окно проб
// bootEgressProbeAttempts с паузой, первая зелёная закрывает (строка в лог —
// результат пробы виден и на зелёном пути). false = жив ИЛИ вердикта нет:
// сеам не подключён (прямые сборки в тестах), адрес не задан («неизвестно»
// ≠ «мёртв» — интерфейс не трогаем), стоп-сигнал в паузе (Code-F3).
func (d *Daemon) alreadyUpEgressDead(logger func(string)) bool {
	probe := d.egressProbeFn
	if probe == nil {
		return false
	}
	addr := d.egressProbeAddr()
	if addr == "" {
		logger("autoup: already-up Proxy0: egress проверить нечем (relay_listen/relay_upstream не заданы) — оставляю без переподъёма")
		return false
	}
	for attempt := 1; attempt <= bootEgressProbeAttempts; attempt++ {
		err := probe(addr)
		if err == nil {
			logger("autoup: egress-проба через " + addr + " зелёная (попытка " + strconv.Itoa(attempt) + "/" + strconv.Itoa(bootEgressProbeAttempts) + ")")
			return false
		}
		logger(fmt.Sprintf("autoup: egress-проба %d/%d через %s красная: %v", attempt, bootEgressProbeAttempts, addr, err))
		if attempt < bootEgressProbeAttempts {
			time.Sleep(bootEgressProbePause)
			if d.stopping.Load() {
				// Осознанное исключение из reraiseStillWanted-потока (quality
				// P3-1): это НЕ решение «прервать переподъём», а досрочная
				// отмена ВЕРДИКТА пробы (ап-вербов не было, intent не читаем —
				// off-klik поймает gate перед down). Тихий выход — семантика
				// «вердикта нет», лог-строка прерывания здесь лгала бы.
				return false // сигнал в окне проб — вердикта нет, мутаций нет (Code-F3)
			}
		}
	}
	return true
}

// ---- P1-2 (каскад-ревью 1.19.6): доказанный ранний up по данным ndm ----
//
// Ограничение egress-пробы: цепочка пробы relay(:1090) → движок → туннель
// проверяет ПУТЬ ВЫХОДА, но НЕ состояние socks5-клиента интерфейса Proxy0 —
// а root-cause KN-1810 именно он («мёртвый аплинк клиента интерфейса»).
// Полевой таймлайн (relay зелёный 17:00:05, вердикт already-up 17:00:32,
// device-egress мёртв до ручного restart) допускает ЗЕЛЁНУЮ пробу при
// мёртвом туннеле устройств — тогда одна только проба фикс не совершила бы.
// Наблюдаемо в том же рендере «show interface Proxy0» (поле test2/3/4
// v1.19.5): uptime: N (секунд с подъёма интерфейса), link: up|down,
// connected: yes|no, summary.layer (conf/link/ipv4/ctrl) — в proxyState()
// исторически парсится ТОЛЬКО state:. Здесь парсуется uptime как порядок
// событий бута: ранний up ДОКАЗАН, когда интерфейс поднят после старта
// этого демона (значит НЕ подъём предыдущего раннера — ride-through живёт)
// и до готовности движка. Доказанный ранний up — достаточный сигнал
// переподъёма независимо от пробы; проба остаётся (наблюдаемость + красный
// путь верб-ветки). Остаток честности: подъём ДО daemonStartedAt в том же
// буте от ride-through по данным ndm не отличим — задокументирован:
// docs/admin/operations.md, блок «Остаток честности (D6)» раздела
// «Диагностика по boot-логу» (именно так, с фикс-волны 5C quality P9:
// прежде указатель называл раздел «Лестница дожития движка (autoup)» —
// блок живёт не в нём;Contains-пин — reinstall_survivor_test.go);
// сверка на поле — отчёт ноги (5A nit).

// parseProxy0Uptime — возраст подъёма Proxy0 из рендера «show interface
// Proxy0»: поле «uptime: <секунды>». Отсутствие поля/нечитаемое значение =
// false (вердикта нет — интерфейс НЕ трогаем по этому сигналу).
func parseProxy0Uptime(render string) (time.Duration, bool) {
	for _, ln := range strings.Split(render, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "uptime:") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(ln, "uptime:"))
		secs, err := strconv.ParseFloat(v, 64)
		if err != nil || secs < 0 {
			return 0, false
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	return 0, false
}

// proxy0RenderDiag — диагвостик строки переподъёма: связка link:/connected:
// из того же рендера (не триггер — только наблюдаемость: поле test2 при
// залипшем клиенте давала «link: down / connected: no» поверх state: up).
func proxy0RenderDiag(render string) string {
	fields := map[string]string{}
	for _, ln := range strings.Split(render, "\n") {
		ln = strings.TrimSpace(ln)
		for _, k := range []string{"link:", "connected:"} {
			if strings.HasPrefix(ln, k) {
				fields[k] = strings.TrimSpace(strings.TrimPrefix(ln, k))
			}
		}
	}
	if len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	for _, k := range []string{"link:", "connected:"} { // детерминированный порядок
		if v, ok := fields[k]; ok {
			b.WriteString(" " + strings.TrimSuffix(k, ":") + "=" + v)
		}
	}
	return b.String()
}

// alreadyUpReraiseNeeded — вердикт already-up ветки: переподъём НУЖЕН, если
// egress мёртв по окну проб ИЛИ ранний up ДОКАЗАН по данным ndm (P1-2).
// Парсит единственный строгий рендер r (состояние уже проверено вызывающим)
// — второй PTY-сессии нет. Хвост (logger, where) — ЕДИНЫЙ шв обоих помощников
// строк переподъёма (quality P3-2, фикс-волна 3A): где раньше был первым
// аргументом и вставлялся в середину фразы у reraiseStillWanted — теперь оба
// печатают where суффиксом, собранным единственным способом (reraiseSite).
// Громкая строка с словом «переподнимаю» (полевая метка) печатается на
// both-ветках.
func (d *Daemon) alreadyUpReraiseNeeded(r ifaceRead, engineReadyAt time.Time, logger func(string), where string) bool {
	early := false
	var raisedAt time.Time
	var age time.Duration
	if !d.daemonStartedAt.IsZero() && !engineReadyAt.IsZero() {
		// Нет границ бута (прямая сборка в тестах / движок ещё не слушал) —
		// ранний up недоказуем, остаётся только проба (поведение ea638cf).
		if a, ok := parseProxy0Uptime(r.Render); ok {
			age = a
			raisedAt = time.Now().Add(-age)
			// ride-through-гейт: подъём до старта этого демона — работа прежнего
			// раннера (легитимный живой туннель), НЕ ранний up этого бута;
			// подъём после готовности движка — штатный порядок.
			early = !raisedAt.Before(d.daemonStartedAt) && raisedAt.Before(engineReadyAt)
		}
	}
	dead := d.alreadyUpEgressDead(logger)
	switch {
	case early:
		logger(fmt.Sprintf("autoup: Proxy0 уже up, РАННИЙ UP ДОКАЗАН по данным ndm: интерфейс поднят %v назад (%s), этот демон запущен %v назад, движок слушает с %s — подъём принадлежит буту и лежит ДО готовности движка; переподнимаю после готовности (ровно один; egress-проба: %s — она идёт relay→движок→туннель и не покрывает socks5-клиент интерфейса Proxy0)%s",
			age.Round(time.Second), raisedAt.Format("15:04:05"),
			time.Since(d.daemonStartedAt).Round(time.Second),
			engineReadyAt.Format("15:04:05"),
			map[bool]string{true: "красная", false: "зелёная или без вердикта"}[dead],
			proxy0RenderDiag(r.Render)) + where)
		return true
	case dead:
		logger("autoup: " + autoupStaleUpMsg + where)
		return true
	}
	return false
}

// reraiseStop — вердикт решения «стоп/off-клик» на сайтах подъёма/переподъёма
// (quality P3-1, фикс-волна 3A). Различение сигналов обязательно: off-клик
// влечёт autoupOperatorOff (маркер снят, история погашена), стоп-сигнал —
// нет (Code-F3: мутаций нет, вердикт не пишется). Слияние двух проверок в
// одну тихую ветку — тот самый drift, который этот шов убивает.
type reraiseStop uint8

const (
	reraiseProceed  reraiseStop = iota // продолжать
	reraiseBySignal                    // стоп-сигнал (stopping)
	reraiseByIntent                    // off-клик владельца (intent=down)
)

// reraiseStopCheck — СИЛЕНТНЫЙ примитив решения (без лога): явный
// silent-вариант для мест, где лог неуместен по семантике (окно egress-проб:
// стоп там = «вердикта нет», не «прерывание переподъёма»). Все сайты
// переподъёма обязаны идти через reraiseStillWanted (логи лучше везде).
func (d *Daemon) reraiseStopCheck() reraiseStop {
	if d.stopping.Load() {
		return reraiseBySignal
	}
	if d.intentDown() {
		return reraiseByIntent
	}
	return reraiseProceed
}

// reraiseStillWanted — ЕДИНАЯ точка решения «стоп/off-клик» с честной
// громкой строкой (quality P3-1): раньше ~8 сайтов проверяли
// stopping/intentDown инлайнами — тихо и разными формулировками. Off-клик
// владельца и стоп-сигнал уважаются по ОБЕ стороны down-верба переподъёма
// (паттерн 42f51a52: окно проб/пауза — те же окна ожидания, что и waitPort):
// до down Proxy0 не трогаем, после down — честно оставляем внизу (up-верб не
// затирает intent владельца). where — метка сайта, собранная reraiseSite;
// печатается суффиксом (единый шв where — quality P3-2).
func (d *Daemon) reraiseStillWanted(logger func(string), where string) reraiseStop {
	v := d.reraiseStopCheck()
	switch v {
	case reraiseBySignal:
		logger("autoup: подъём прерван стоп-сигналом — мутаций больше нет (Code-F3)" + where)
	case reraiseByIntent:
		logger("autoup: подъём прерван — intent=down (off-клик уважён мгновенно)" + where)
	}
	return v
}

// autoupDropStaleUp — снять РАННИЙ up Proxy0 (поднят ndm до готовности
// движка): первый шаг переподъёма; сам подъём делает вызывающий ШТАТНОЙ
// дисциплиной (intent=up ДО верба, bounded-ретрай, лестница) — не второй
// копией цикла. proceed=true = down-верб принят (state down не подтверждён за
// bootProxySettleWait — верб up всё равно уйдёт: оставить Proxy0 внизу хуже,
// чем поднять поверх). proceed=false — переподъём не начат/прерван; stillUp
// различает исходы для вызывающего (P3-1, сайт C): true = интерфейс НЕ
// опущен (живое окно владеет, ndmc/budget отклонили down, off-клик/стоп ДО
// верба — внешнее поднятие остаётся закрытым исходом лестницы), false =
// прерван ПОСЛЕ принятого down (Proxy0 честно внизу — стоп/off-клик).
// ladder/step — сайт вызова (quality P3-1): решения «стоп/off-клик» идут
// через единый шов с честной меткой места.
func (d *Daemon) autoupDropStaleUp(logger func(string), ladder string, step int) (proceed, stillUp bool) {
	if v := d.reraiseStillWanted(logger, reraiseSite(ladder, step, "до down — Proxy0 не трогаю")); v != reraiseProceed {
		return false, true
	}
	// P2-2 (каскад-ревью 1.19.6): гейт не имеет права дропать Proxy0 внутри
	// чужого открытого окна — деплой/reinstall уже владеют машиной и своим
	// порядком «stop → старт → подъём после готовности движка». Дроп здесь
	// ломал бы их гейт-логику (ReinstallWindowRefusal-семья) и добавлял бы
	// лишний down-верб в чужую последовательность. Живое окно → громкая
	// строка, вербов нет;
	// переподъём вернётся на следующем буте/шаге, когда окно закроется.
	if who, owns := d.operationWindowOwns(); owns {
		logger("autoup: ГРОМКО: окно владеет, гейт пропускает переподъём — " + who + ", down Proxy0 не шлю (штатный порядок окна не рвём)")
		return false, true
	}
	// P1-1: с этой строки наш down может уйти, а штатный подъём ещё не
	// подтверждён — супервизор глушится флагом до выхода вызывающей функции
	// (defer autoupReraiseActive.Store(false) на сайтах A/B/C).
	d.autoupReraiseActive.Store(true)
	out := d.toggle("down")
	d.markSelfToggle()
	if ndmcFailed(out) {
		// P3-3 (каскад-ревью 1.19.6): budget/breaker-сентинелы — НЕ отказ живого
		// core: вызов зарезан до спавна, core не спрашивали. Прежняя строка
		// «ndmc отклонил down» при отказе-от-бюджета лжёт атрибуцией (класс
		// ndm-rejected) и советует ручной remedy там, где достаточно окна.
		switch {
		case strings.Contains(out, "ndm budget исчерпан"):
			logger("autoup: переподъём не начат — down Proxy0 НЕ ВЫПОЛНЯЛСЯ: бюджет ndm-вызовов на окно тика исчерпан (core не спрашивали); состояние Proxy0 не тронуто, окно бюджета отпустит на следующем тике/шаге")
		case strings.Contains(out, "circuit-breaker открыт"):
			logger("autoup: переподъём не начат — down Proxy0 НЕ ВЫПОЛНЯЛСЯ: ndm core недоступен (circuit-breaker открыт, core не спрашивали); состояние Proxy0 не тронуто")
		default:
			logger("autoup: переподъём не начат — ndmc отклонил down Proxy0: " + strings.TrimSpace(out) + "; Proxy0 оставляю как есть, remedy: kgate toggle on")
		}
		return false, true
	}
	if !d.waitProxyState("down", bootProxySettleWait) {
		logger("autoup: переподъём: state down не подтверждён за " + bootProxySettleWait.String() +
			" (" + strings.TrimSpace(d.proxyState()) + ") — верб up уйдёт всё равно")
	}
	if v := d.reraiseStillWanted(logger, reraiseSite(ladder, step, "после down — Proxy0 остаётся внизу")); v == reraiseProceed {
		return true, false
	}
	return false, false
}

// reraiseConfirmDelay — E6-F2 (KN-1810, поле 28.12 17:04:43→17:05:40): окно
// egress-проб подтверждения (3×~5c + паузы) короче прогрева движка на mipsel
// softfloat — первые dial'ы после bounce идут контекстами ~1м, и вердикт
// «egress НЕ подтверждён» опережает фактическое озеленение ~на минуту. После
// красного окна — РОВНО ОДНА отложенная серия подтверждения (вердикт, не
// вербы: доктрина ровно-один-переподъём PR-2/D6 не тронута, бесконечного
// авторетрая нет). Озеленилась — переподъём подтверждён с лагом; красная —
// прежний ГРОМКО-remedy, но уже с честным участием обеих серий.
// var — сеам тестов (harness ужимает до мс).
var reraiseConfirmDelay = 60 * time.Second

// autoupConfirmReraise — подтверждение переподъёма: state up в окне
// bootProxyRaiseWait, повторная egress-проба тем же гейтом, результат — в лог.
// Зелёная = полевой эталон (ручной S99kgate restart 27.12 17:01: Proxy0 поднят
// ПОСЛЕ готовности движка — egress жив). Красная — ещё не вердикт для медленных
// платформ: одна отложенная серия (reraiseConfirmDelay, E6-F2); ГРОМКО с remedy
// — только если и она красная. Второй переподъём на вызов bootAutoup не
// делается ни при каком исходе (шторм недопустим) — дальше лестницы/супервизор
// и руки владельца.
func (d *Daemon) autoupConfirmReraise(logger func(string)) {
	if !d.waitProxyState("up", bootProxyRaiseWait) {
		logger("autoup: ГРОМКО: Proxy0 переподнимается, но state up не подтверждён за " + bootProxyRaiseWait.String() +
			" (" + strings.TrimSpace(d.proxyState()) + ") — egress не проверял; remedy: kgate toggle on, диагностика: kgate status")
		return
	}
	if !d.alreadyUpEgressDead(logger) {
		logger("autoup: Proxy0 переподнят после готовности движка — egress подтверждён (проба через " + d.egressProbeAddr() + ")")
		return
	}
	// красное окно подтверждения — E6-F2: ровно одна отложенная серия.
	// Стоп/off-клик в этом окне отменяет серию (вердикта нет — не кричим на
	// умирающий процесс и не зовём toggle on при свежем off-клике владельца).
	if v := d.reraiseStopCheck(); v != reraiseProceed {
		d.confirmReraiseCancel(logger, v)
		return
	}
	time.Sleep(reraiseConfirmDelay)
	if v := d.reraiseStopCheck(); v != reraiseProceed {
		d.confirmReraiseCancel(logger, v)
		return
	}
	if !d.alreadyUpEgressDead(logger) {
		logger("autoup: отложенная egress-серия (+" + reraiseConfirmDelay.String() + " после красного окна) озеленилась: переподъём подтверждён с лагом прогрева движка (KN-1810) — вербов больше нет")
		return
	}
	logger("autoup: ГРОМКО: Proxy0 переподнят после готовности движка, но egress НЕ подтверждён (" +
		strconv.Itoa(bootEgressProbeAttempts) + " красных проб через " + d.egressProbeAddr() +
		", отложенная серия +" + reraiseConfirmDelay.String() + " — тоже красные) — второй переподъём не делаю; remedy: kgate toggle on / S99kgate restart, диагностика: kgate verify, kgate logs")
}

// confirmReraiseCancel — честная отмена отложенной серии E6-F2 (оба терминала
// различимы в логе: стоп-сигнал ≠ off-клик, прецедент reraiseStop/reraiseStillWanted).
func (d *Daemon) confirmReraiseCancel(logger func(string), v reraiseStop) {
	switch v {
	case reraiseBySignal:
		logger("autoup: отложенная egress-серия отменена стоп-сигналом — вердикта нет, ГРОМКО не печатаю (Code-F3)")
	case reraiseByIntent:
		logger("autoup: отложенная egress-серия отменена — intent=down (off-клик владельца уважён, вербов нет)")
	}
}

// ---- H3 (v1.19.8): dead-egress рантайм-контур — детект/деградация/возврат ----
//
// Инцидент 30.12: «Proxy0 up» был административным, egress мёртв (плейсхолдер
// подписки/шторм), и весь default держался на мёртвом туннеле — тотальный
// отказ интернета при живом ISP. flapSelfHeal видит только state:down
// (adoption/heal на опущенный интерфейс) и пропускает класс «up + мёртв»;
// уже-up гейт (alreadyUpEgressDead/alreadyUpReraiseNeeded) покрывает СТАРТ.
// Контур закрывает рантайм: Proxy0 admin-up + ПОДТВЕРЖДЁННО мёртвый egress →
// ГРОМКО «ДЕГРАДАЦИЯ» + ремедиация — опустить Proxy0 (intent down + interface
// Proxy0 down), чтобы ndm вернул main-default на ISP (И1 «база священна»:
// приоритеты ISP 700 < Proxy0 1200). ТОЛЬКО main/Proxy0: привязки/политики/
// цепи НЕ трогаются НИ ОДНИМ вербом — bound-устройства остаются fail-closed
// своими правилами 7900/8000/5402 и цепями (Security-условие архкома);
// unbound/direct устройства возвращают интернет через ISP.
//
// Восстановление — egress-green проба (тот же seam egressProbeFn, тот же
// floor endpoint: relay → движок → туннель), НЕ admin-up (H4): подъём тем же
// штатным порядком (intent=up ДО верба, markSelfToggle — прецедент
// alreadyUpReraiseNeeded/autoupDropStaleUp).
//
// Гейты (байт-прецеденты flapSelfHeal/autoupDropStaleUp): сериализация под
// tickMu в supervisorTick (stopping-гейт уже в начале тика — Code-F3), живое
// операционное окно (deploy/reinstall владеет машиной — молчание + сброс
// streak, вердикт обязан быть свежим после окна), autoupReraiseActive
// (стартовый переподъём в полёте), selfToggleFresh (grace собственных вербов
// 30с), engineWarmAt (KN-1810: красные пробы в окне прогрева — серая зона,
// не отказ), intent=down (off-клик оператора сильнее контура — деградации нет).
//
// Гистерезис: мёртвость подтверждается deadEgressStreakBar НЕЗАВИСИМЫМИ
// прогобами ПОДРЯД (пробы разделены тиком — мерцание egress не даёт верб);
// бар деградации = streakBar×(тик+проба) ≈ 40s при дефолтах 15s/5s ≤ 60s —
// пин TestDeadEgress_DetectBarWithinSpec.
//
// Анти-карусель (лестница, поле 23.12 «флап-шторм ndm-записей хуже болезни»):
// цикл 1 — авто-подъём на первой зелёной; цикл 2 в окне deadEgressFlapWindow —
// зелёная обязана держатся deadEgressRaiseHold (60s, зеркало
// reraiseConfirmDelay E6-F2) перед подъёмом; цикл ≥ deadEgressStickyCycles —
// sticky: авто-подъём снят, возврат решает оператор (loud-строка warn-once).
// Состояние контура — маркер-файл dead-egress рядом с intent (crash-safety,
// паттерн autoup-failed): после рестарта демона bootAutoup уважает наш
// intent=down, а маркер объясняет причину и держит лестницу. Передача
// оператору: intent≠down при живом маркере — маркер снят громко, контур
// начинает с чистого streak.

// deadEgressStreakBar — порог подтверждения мёртвости: ≥2 независимые
// красные пробы подряд (спека H3 v1.19.8; гистерезис против флапа).
const deadEgressStreakBar = 2

// deadEgressFlapWindow/deadEgressStickyCycles — лестница анти-карусели:
// циклы деградация→возврат, уместившиеся в окно; после потолка авто-подъём
// снимается оператору.
const (
	deadEgressFlapWindow   = 15 * time.Minute
	deadEgressStickyCycles = 3
)

// deadEgressRaiseHold — удержание непрерывно-зелёного перед авто-подъёмом на
// 2-м цикле в окне (лестница; на первом цикле подъём по первой зелёной —
// спека H3 «egress-green проба → авто-подъём»). var — тестовый шов (паттерн
// reraiseConfirmDelay).
var deadEgressRaiseHold = 60 * time.Second

// deadEgressMaxDetectBar — расчётный бар «смерть egress → деградация» для
// данного тика/пробы: streakBar тиков, каждый с пробой до probeCeiling.
// Тест-пин SPEC-бара ≤60s живёт на дефолтах (supervisorTickDefault,
// fetchExitIP-потолок 5s), не на этом помощнике.
func deadEgressMaxDetectBar(interval, probeCeiling time.Duration) time.Duration {
	return time.Duration(deadEgressStreakBar) * (interval + probeCeiling)
}

// deadEgressMarkerFile — маркер деградации рядом с intent (тот же каталог,
// что rideThrough/deploy.epoch/autoup-failed; intentPath-сеам тестов переносит).
func (d *Daemon) deadEgressMarkerFile() string {
	return filepath.Join(filepath.Dir(d.intentFile()), "dead-egress")
}

// writeDeadEgressMarker — состояние лестницы на диск (crash-safe). Провал
// записи громок, но НЕ откатывает уже принятый down-верб: деградацияlive —
// факт состояния ndm, маркер — его свидетельство (паттерн writeAutoupMarker).
func (d *Daemon) writeDeadEgressMarker(logger func(string)) {
	body := fmt.Sprintf("cycles=%d last=%d sticky=%d\n",
		d.deadEgCycles, d.deadEgLastDown.Unix(), map[bool]int{true: 1, false: 0}[d.deadEgSticky])
	if err := os.WriteFile(d.deadEgressMarkerFile(), []byte(body), 0644); err != nil {
		logger("dead-egress: ГРОМКО: маркер " + d.deadEgressMarkerFile() + " не записан: " + err.Error() +
			" — после рестарта демона лестница начнётся заново, подъём решит оператор по intent")
	}
}

// clearDeadEgressMarker — снятие маркера (возврат/передача оператору).
// Отсутствие файла — успех (идемпотентно).
func (d *Daemon) clearDeadEgressMarker(logger func(string)) {
	if err := os.Remove(d.deadEgressMarkerFile()); err != nil && !os.IsNotExist(err) {
		logger("dead-egress: маркер не снят (" + d.deadEgressMarkerFile() + "): " + err.Error())
	}
}

// loadDeadEgressMarker — ленивый подъём состояния с диска после рестарта
// демона (один раз на жизнь маркера: deadEgDegraded ставится здесь же).
// Битый маркер = fail-safe: лестница «исчерпана» (sticky), авто-подъём вслепую
// не делается — вердикт и вербы остаются за тиком/оператором.
func (d *Daemon) loadDeadEgressMarker(logger func(string)) {
	b, err := os.ReadFile(d.deadEgressMarkerFile())
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		logger("dead-egress: ГРОМКО: маркер не читается (" + d.deadEgressMarkerFile() + "): " + err.Error() +
			" — авто-подъём снят оператору (sticky fail-safe)")
		d.deadEgDegraded, d.deadEgSticky = true, true
		return
	}
	var cycles, last, sticky int
	if _, perr := fmt.Sscanf(string(b), "cycles=%d last=%d sticky=%d", &cycles, &last, &sticky); perr != nil {
		logger("dead-egress: ГРОМКО: маркер битой формы (" + firstLine(string(b)) + ") — авто-подъём снят оператору (sticky fail-safe)")
		d.deadEgDegraded, d.deadEgSticky = true, true
		return
	}
	d.deadEgDegraded = true
	d.deadEgCycles = cycles
	d.deadEgLastDown = time.Unix(int64(last), 0)
	d.deadEgSticky = sticky != 0
	logger("dead-egress: маркер поднят после рестарта: цикл " + strconv.Itoa(cycles) +
		", деградация с " + d.deadEgLastDown.Format("2006-01-02 15:04:05") + map[bool]string{true: ", sticky", false: ""}[d.deadEgSticky] +
		" — возврат решается по egress-green (лестница жива)")
}

// deadEgressTick — тело H3-контура (вызывается из supervisorTick под tickMu).
// Две ветки: не-деградированная — детект (streak красных проб при admin-up →
// деградация), деградированная — ожидание egress-green с лестницей.
func (d *Daemon) deadEgressTick(logger func(string)) {
	// Seam не подключён (юнит-сборки без H3 / легаси-демоны) — вердикта нет,
	// мутаций нет (доктрина alreadyUpEgressDead).
	if d.egressProbeFn == nil {
		return
	}
	if _, owns := d.operationWindowOwns(); owns {
		// Живое окно владеет машиной (deploy/reinstall): контур нем, streak
		// сбрасывается — вердикт после окна обязан быть свежим (P2-2, design P2).
		d.deadEgStreak = 0
		return
	}
	if d.autoupReraiseActive.Load() || d.selfToggleFresh() {
		return // стартовый переподъём в полёте / собственный верб в grace-окне
	}
	if !d.deadEgDegraded {
		if _, err := os.Stat(d.deadEgressMarkerFile()); err == nil {
			d.loadDeadEgressMarker(logger)
		}
	}
	if d.deadEgDegraded {
		d.deadEgressRecover(logger)
		return
	}
	// ---- детект ----
	if d.intentDown() {
		d.deadEgStreak = 0 // off-клик оператора: контур не воюет с intent
		return
	}
	if d.engineWarmAt(time.Now()) {
		return // KN-1810: серая зона прогрева — красные пробы не вердикт
	}
	if !strings.Contains(d.proxyState(), "state: up") {
		d.deadEgStreak = 0 // не admin-up (down/unknown) — класс не H3
		return
	}
	addr := d.egressProbeAddr()
	if addr == "" {
		if !d.deadEgNoAddrWarned {
			d.deadEgNoAddrWarned = true
			logger("dead-egress: egress проверить нечем (relay_listen/relay_upstream не заданы) — контур молчит, Proxy0 не трогаю")
		}
		return
	}
	d.deadEgNoAddrWarned = false
	if err := d.egressProbeFn(addr); err == nil {
		d.deadEgStreak = 0 // зелёная проба обнуляет streak (подтверждение — подряд)
		return
	}
	d.deadEgStreak++
	if d.deadEgStreak < deadEgressStreakBar {
		logger("dead-egress: egress-проба через " + addr + " красная (" + strconv.Itoa(d.deadEgStreak) +
			"/" + strconv.Itoa(deadEgressStreakBar) + ") — подтверждаю следующей пробой, вербов нет")
		return
	}
	d.deadEgressDegrade(logger, addr)
}

// deadEgressDegrade — деградация: лестница-счётчик, intent=down ДО верба
// (паттерн toggleHandler/wave-2 F4: unrecorded down не удержится), штатный
// toggle("down") + markSelfToggle. Привязки/политики/цепи НЕ трогаются.
// Отклонённый ndm down = маркер НЕ пишется (интерфейс не опущен — вердикт
// переснимется), ГРОМКО с руками remedy.
func (d *Daemon) deadEgressDegrade(logger func(string), addr string) {
	now := time.Now()
	if d.deadEgLastDown.IsZero() || now.Sub(d.deadEgLastDown) > deadEgressFlapWindow {
		d.deadEgCycles = 1
	} else {
		d.deadEgCycles++
	}
	d.deadEgLastDown = now
	d.deadEgSticky = d.deadEgCycles >= deadEgressStickyCycles
	if err := d.writeIntent("down"); err != nil {
		logger("dead-egress: ГРОМКО: intent=down не записан (" + err.Error() + ") — верба не шлю, Proxy0 не трогаю (off-switch без записи не удержится, wave-2 F4)")
		return
	}
	out := d.toggle("down")
	d.markSelfToggle()
	if ndmcFailed(out) {
		logger("dead-egress: ГРОМКО: ndm ОТКЛОНИЛ down Proxy0 (" + strings.TrimSpace(out) +
			") — main-default остаётся на мёртвом туннеле; remedy руками: kgate toggle off + interface Proxy0 down в ndm")
		return
	}
	d.deadEgDegraded = true
	d.deadEgStreak = 0
	d.deadEgGreenAt = time.Time{}
	d.deadEgWaitWarned = false
	d.deadEgStickyWarned = false
	d.writeDeadEgressMarker(logger)
	logger("dead-egress: ДЕГРАДАЦИЯ (цикл " + strconv.Itoa(d.deadEgCycles) + ") — Proxy0 был admin-up, а egress мёртв подтверждённо (" +
		intPlural(deadEgressStreakBar, "красная проба", "красные пробы", "красных проб") + " подряд через " + addr +
		"): опустил Proxy0 (intent down + interface Proxy0 down), чтобы ndm вернул main-default на ISP; " +
		"привязки/политики/цепи НЕ тронуты — bound-устройства остаются fail-closed (7900/8000/5402), unbound/direct живы через ISP. " +
		"Remedy: починить туннель (kgate subscribe update, kgate verify); возврат автоматический по egress-green" +
		map[bool]string{true: "; ВНИМАНИЕ: цикл ≥3 за окно — включён sticky-режим, авто-подъём снят оператору", false: ""}[d.deadEgSticky])
}

// deadEgressRecover — ветка живой деградации: ждём egress-green. Сначала —
// проверка передачи оператору (intent≠down при нашем маркере = внешняя рука:
// kgate toggle off/on, adoption flapSelfHeal или ручная правка — лестница
// начинается заново). Зелёная проба: цикл 1 — подъём сразу; цикл 2 — hold
// непрерывной зелёной deadEgressRaiseHold; sticky — подъёма нет, warn-once.
func (d *Daemon) deadEgressRecover(logger func(string)) {
	if !d.intentDown() {
		d.clearDeadEgressMarker(logger)
		d.deadEgDegraded = false
		d.deadEgCycles, d.deadEgLastDown, d.deadEgSticky = 0, time.Time{}, false
		d.deadEgStreak = 0
		d.deadEgGreenAt = time.Time{}
		logger("dead-egress: intent≠down при маркере деградации — состояние передано оператору, маркер снят, контур начинает с чистого streak")
		return
	}
	addr := d.egressProbeAddr()
	if addr == "" {
		return // пробать нечем — деградация живёт, вербов нет («неизвестно ≠ мёртв»)
	}
	now := time.Now()
	if err := d.egressProbeFn(addr); err != nil {
		d.deadEgGreenAt = time.Time{} // мерцание: hold требует НЕПРЕРЫВНОЙ зелёной
		// Ре-raise при живом маркере: Proxy0 снова admin-up (рука оператора
		// через ndm-веб при мёртвом движке — adoption молчит; либо crash-gap
		// между down-вербом и маркером) — снова инцидентное состояние
		// «default на мёртвом туннеле». Опускаю обратно ТЕМ же вербом (тот же
		// эпизод: цикл не растёт; шторм гасится grace selfToggleFresh 30с).
		if strings.Contains(d.proxyState(), "state: up") {
			out := d.toggle("down")
			d.markSelfToggle()
			if ndmcFailed(out) {
				logger("dead-egress: ГРОМКО: ре-raise Proxy0 при живой деградации, но ndm ОТКЛОНИЛ повторный down (" + strings.TrimSpace(out) + ") — main-default снова на мёртвом туннеле, remedy руками: kgate toggle off")
			} else {
				logger("dead-egress: ГРОМКО: Proxy0 поднят повторно при живом маркере деградации и красном egress — снова опустил (тот же цикл " + strconv.Itoa(d.deadEgCycles) + ", инцидентный класс «default на мёртвом» не оставляю)")
			}
		}
		if !d.deadEgWaitWarned {
			d.deadEgWaitWarned = true
			logger("dead-egress: жду egress-green (проба через " + addr + " всё ещё красная) — main-default на ISP, direct жив, bound fail-closed; вербов нет")
		}
		return
	}
	if d.deadEgSticky {
		if !d.deadEgStickyWarned {
			d.deadEgStickyWarned = true
			logger("dead-egress: ГРОМКО: egress снова зелёное, НО авто-подъём снят лестницей флапа (цикл " + strconv.Itoa(d.deadEgCycles) +
				" за окно " + deadEgressFlapWindow.String() + ") — решает оператор: kgate toggle on после починки подписки (sticky до его действия)")
		}
		return
	}
	hold := time.Duration(0)
	if d.deadEgCycles >= 2 {
		hold = deadEgressRaiseHold
	}
	if d.deadEgGreenAt.IsZero() {
		d.deadEgGreenAt = now
	}
	if hold > 0 && now.Sub(d.deadEgGreenAt) < hold {
		logger("dead-egress: egress зелёное, но цикл " + strconv.Itoa(d.deadEgCycles) +
			" в окне флапа — держу зелёную " + hold.String() + " перед авто-подъёмом (анти-карусель)")
		return
	}
	// Возврат: штатная дисциплина подъёма — intent=up ДО верба (паттерн
	// toggleHandler), ровно один toggle("up") + markSelfToggle; подтверждение
	// — следующие тики (state up + зелёная → no-op; красная → новый streak).
	if err := d.writeIntent("up"); err != nil {
		logger("dead-egress: ГРОМКО: intent=up не записан (" + err.Error() + ") — верба подъёма не шлю")
		return
	}
	out := d.toggle("up")
	d.markSelfToggle()
	if ndmcFailed(out) {
		logger("dead-egress: egress зелёное, но ndm отклонил подъём Proxy0 (" + strings.TrimSpace(out) + ") — повторю на следующем тике (маркер жив)")
		return
	}
	logger("dead-egress: возврат — Proxy0 поднят по egress-green (цикл " + strconv.Itoa(d.deadEgCycles) +
		" завершён), main-default снова на Proxy0; счётчик циклов ЖИВЁТ до выхода за окно флапа (лестница анти-карусели), сбрасывается передачей оператору")
	d.clearDeadEgressMarker(logger)
	// ВНИМАНИЕ: deadEgCycles/deadEgLastDown/deadEgSticky НЕ сбрасываются —
	// лестница считает именно чередования деградация→возврат (merцание egress
	// не должно уходить в карусель down/up-вербов). Полный сброс — только при
	// передаче оператору (intent≠down при маркере) или по истечении окна
	// (следующая деградация начнёт счёт заново).
	d.deadEgDegraded = false
	d.deadEgStreak = 0
	d.deadEgGreenAt = time.Time{}
	d.deadEgWaitWarned = false
	d.deadEgStickyWarned = false
}

// waitProxyState — ограниченное ожидание состояния Proxy0 (шаг
// bootProxyStatePause; потолок обязателен — бут не висит). Чтение — тот же
// строгий proxyState(), что у супервизора.
func (d *Daemon) waitProxyState(want string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(d.proxyState(), "state: "+want) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(bootProxyStatePause)
	}
}

// bootAutoupAttempts — потолок попыток верба подъёма в стартовом reconcile
// (рестарт-цикл: отказ ndm-core в окне бута — транзиент, не приговор; шторм
// недопустим — bounded, как один автотоггл автогейта).
const bootAutoupAttempts = 3

// bootAutoupRetryPause — пауза между попытками верба; var — сеам тестов.
var bootAutoupRetryPause = 10 * time.Second

// autoupReasonEngineDown — причина громкого FAIL окна «рестарт → туннель
// ≤60с» (k8-план v1.19.4 P1-1): движок не поднялся в окне ожидания. Пишется
// и в маркер autoup-failed, и в статус-поле autoup.
const autoupReasonEngineDown = "engine-down-60s"

// engineWaitWindow — окно ожидания движка (стартовый reconcile + каждый шаг
// лестницы дожития). var — сеам тестов (waitPortFn перекрывает целиком,
// значение важно только прод-диалу).
var engineWaitWindow = 60 * time.Second

// bootAutoup — стартовый reconcile туннеля (v1.18.10, AUTOUP-ГЭП):
// INTENT-драйвен, а не flag-драйвен. Поле: boot_autoup не сработал дважды
// за историю (2026-11-11 холодный деплой; 23.12 деплой 3 — гейт пропустил
// skip-ом, Proxy0 остался down до ручного toggle): undeclared-флаг
// (zero-value в полевом yaml) молча глушил подъём, хотя intent-файл —
// ЕДИНСТВЕННЫЙ off-switch продукта (kgate-1.4.6). Контракт с этого релиза:
//   - intent=down → Proxy0 не трогаем (владелец выключил явно);
//   - intent=up / файла нет (default up = deploy intent) → ждём движок
//     (:1080, окно 60с) и поднимаем Proxy0 дисциплиной toggleHandler
//     (нога B): intent=up ДО верба (wave-2 F4: незаписанный intent гонит
//     adoption), markSelfToggle ПОСЛЕ, ndmc-отказ громкий, bounded-retry
//     рестарт-цикла (bootAutoupAttempts); intent re-check ПОСЛЕ waitPort и
//     МЕЖДУ попытками (P2 follow-up 42f51a52: off-клик владельца в окне
//     ожидания/ретрая не затирается вербом up);
//   - Proxy0 уже up → egress-гейт (поле 27.12, KN-1810) двумя сигналами
//     (P1-2, каскад 1.19.6): ранний up, ДОКАЗАННЫЙ по данным ndm (uptime
//     рендера: подъём принадлежит буту и лежит до готовности движка —
//     переподъём независимо от пробы, ride-through при этом не тронут:
//     подъём до старта демона не считается), и окно egress-проб; проба жива
//     И ранний up не доказан — верба нет (лишняя ndm-запись/моментум ни к
//     чему); мёртв — ровно один переподъём после готовности движка: down
//     здесь, up — штатной дисциплиной ниже, повторная проба — в лог;
//     вердикта нет (сеам/адрес/uptime) — как прежде, без вербов;
//   - daemon.boot_autoup — СМЕНА ДЕФОЛТА (model *bool, fillDefaults: недекларированный
//     = true): поле ×2 молчало именно потому, что zero-value false глушил подъём.
//     Явный `boot_autoup: false` (yaml/env) остаётся легитимным OFF-knob'ом —
//     но ГРОМКИМ (строка пропуска), не тихим; штатный off-switch продукта при
//     этом по-прежнему `kgate toggle off` (intent=down).
//
// БЕЗ admin-проверки (revert vol.3): running-config ЗЕРКАЛИТ operational
// state — в окне прогрева движка там закономерно `down`, и чек принимал
// прогрев за операторский OFF, глуша подъём навсегда (field 2026-11-11).
// OFF-клик в deploy-окне (~60-90с) — известная потеря, документирована.
//
// v1.19.0 п.6 (acf5144d): исчерпание рестарт-цикла больше не отдаёт туннель
// на откуп adoption-ветке — пишется маркер autoup-failed{reason,ts},
// запускается ОГРАНИЧЕННАЯ лестница ретраев autoupLadder (1/2/5/10/20 мин,
// ≤38 суммарно; re-check intent перед КАЖДЫМ шагом — паттерн 42f51a52).
// После лестницы — потолок: тишина (ни вербов, ни переворота intent),
// статус failed(reason, ts), remedy остаётся ручной `kgate toggle on`.
// КОМПРОМИСС ПРОТОКОЛА (осознанный; строка и в docs/admin/operations.md):
// реальный веб-down, щёлкнутый в never-up окне, будет принят супервизором
// только после исчерпания лестницы — лаг до ~38 мин; kgate toggle off
// (intent=down) уважается мгновенно на любом шаге.
//
// v1.19.4 P1-1 (k8-план, поле 25.12 ×2): движок, не поднявшийся в окне
// ожидания, — больше НЕ тихий терминал. Граница «рестарт → туннель ≤60с»
// завершается громким FAIL (маркер autoup-failed + статус failed), за ним
// идёт лестница дожития движка (engineDownSurvivalLadder): движок ожил —
// туннель поднимается дисциплиной bootAutoup; исчерпана — тишина (протокол
// п.6 без изменений), remedy: kgate toggle on.
func (d *Daemon) bootAutoup(logger func(string)) {
	// Явный opt-out из задекларированного конфига (nil после fillDefaults не
	// бывает; nil-проверка — прямые сборки в тестах).
	if d.cfg != nil && d.cfg.Daemon.BootAutoup != nil && !*d.cfg.Daemon.BootAutoup {
		logger("autoup: пропущен — boot_autoup=false в конфиге (opt-out), Proxy0 не трогаю; подъём вручную: kgate toggle on")
		return
	}
	delay := model.Dur(d.cfg.Daemon.AutoupDelay, 25*time.Second)
	time.Sleep(delay)
	if d.cfgWarn {
		logger("autoup: пропущен — конфиг не настроен (шаблон с плейсхолдерами), Proxy0 не трогаю")
		return
	}
	if d.intentDown() {
		if d.selfStopAtBoot {
			// C2 (design F1, каскад-Е): живой window-штамп (deploy.epoch /
			// reinstall.window) значит, что рестарт принадлежит ОПЕРАЦИИ —
			// S99kgate stop её штатная часть, а не голый ручной стоп. Тревога
			// KN-1810 здесь — гарантированный шум на каждом деплое (поле
			// 28.12); тихий skip с названным владельцем окна.
			if who, owns := d.operationWindowOwns(); owns {
				logger("autoup: пропущен — intent=down, при старте живо " + who + ": рестарт принадлежит операции (деплой/переустановка), подъём/спуск — её порядок, вербов нет")
				// C4 (design F-1): у тихого skip появилась ГРАНИЦА — если
				// операция умрёт посреди окна (упала после epoch/stamp, до
				// re-raise intent=up), туннель низ при intent=down навсегда
				// неотличим от операторского off (дискриминатор AL M6.2).
				// Одноразовая сверка на истечение TTL владея.
				d.armQuietSkipRecheck(logger)
				return
			}
			// E6-F1 recoverability (KN-1810): down стоящий сразу после
			// собственного стопа — с вероятностью артефакт прежнего
			// супервизора (легаси-бинарь до фикса успел угнать adoption,
			// гонка тика до записи штампа, сбой записи — скрипт тогда печатает
			// WARN). Тихий skip = та самая чёрная дыра; кричать вербами тоже
			// нельзя — off-клик владельца легок. Итог: ГРОМКО + remedy, intent
			// уважается (мутаций нет). Та же строка возвращается при
			// отложенной сверке умершего окна (armQuietSkipRecheck, C4).
			logger(selfStopE6RemedyLine())
			return
		}
		logger("autoup: пропущен — intent=down (туннель явно выключен владельцем)")
		return
	}
	d.setAutoupPending() // п.6-г: попытка идёт — поле autoup виден с первого решения
	if !d.waitPort("127.0.0.1:1080", engineWaitWindow) {
		// ГРОМКИЙ FAIL границы «рестарт → туннель ≤60с» (k8-план v1.19.4 P1-1;
		// поле 25.12 ×2 — 13:00 и 14:12: autoup не поднял Proxy0 после
		// деплой-рестарта, потребовался ручной toggle on). Прежний путь умирал
		// ТИХО: статус failed без маркера, ноль ретраев — движок оживает позже
		// (crash-heal супервизора), а туннель никто не поднимает до ручного
		// toggle. Теперь: маркер autoup-failed (виден в status) + лестница
		// дожития движка: на каждом шаге движок ДОЖИДАЕТСЯ заново, верб —
		// только живому движку; intent off-клик уважается мгновенно.
		ts := d.writeAutoupMarker(logger, autoupReasonEngineDown)
		d.setAutoupFailed(autoupReasonEngineDown, ts)
		logger("autoup: ГРОМКИЙ FAIL: sing-box не поднялся за 60с после рестарта — туннель НЕ подтверждён " +
			"(маркер autoup-failed, status failed(" + autoupReasonEngineDown + ")); remedy сейчас: kgate toggle on; " +
			"запускаю лестницу дожития движка (" + strconv.Itoa(len(autoupLadder)) +
			" шагов) — подниму Proxy0, как только движок оживёт")
		d.engineDownSurvivalLadder(logger)
		return
	}
	// Стоп-сигнал и off-клик, полученные, пока ждали движок, — единый шов
	// (quality P3-1, фикс-волна 3A; раньше — два инлайна, стоп тихий).
	// Чекпойнт 42f51a52: off-клик в 60с окне waitPort иначе затирался бы
	// writeIntent("up") ниже — тумблер обязан уважаться.
	if v := d.reraiseStillWanted(logger, reraiseSite("стартовый цикл, в окне ожидания движка", -1)); v != reraiseProceed {
		return
	}
	// Граница готовности движка для early-up детекции (P1-2, каскад 1.19.6):
	// waitPort вернул true только что (шаг опроса 1с — граница ±1с, окно
	// раннего up измеряется десятками секунд, погрешность несущественна).
	engineReadyAt := time.Now()
	// already-up Proxy0: «state: up» — operational-флаг ndm, он переживает мёртвый
	// аплинк (поле 27.12: ndm поднял Proxy0 при буте РАНЬШЕ движка — socks5-клиент
	// интерфейса остался на нерабочем upstream, egress был мёртв до ручного
	// S99kgate restart). Ветка гейтится ДВУМЯ сигналами (P1-2): ранний up,
	// ДОКАЗАННЫЙ по данным ndm (uptime рендера — порядок событий бута), и окно
	// egress-проб; любой из них — ровно один переподъём после готовности
	// движка (снятие раннего up здесь, подъём — штатной дисциплиной ниже);
	// проба зелёная И ранний up не доказан / вердикта нет — как прежде, без вербов.
	stale := false // ранний up снят — успешный верб ниже обязан подтвердить egress
	if r := d.ndmInterfaceRead("Proxy0"); strings.Contains(r.proxyLine(), "state: up") {
		d.markProxyUp(logger) // п.6: up наблюдён — adoption включается, маркера нет
		if !d.alreadyUpReraiseNeeded(r, engineReadyAt, logger, reraiseSite("стартовый reconcile", -1)) {
			logger("autoup: Proxy0 уже up — стартовый верб не нужен")
			return
		}
		defer d.autoupReraiseActive.Store(false) // P1-1: флаг живёт до конца переподъёма (любой терминал функции)
		if ok, _ := d.autoupDropStaleUp(logger, "стартовый reconcile", -1); !ok {
			return
		}
		stale = true
	}
	// toggleHandler-дисциплина (нога B): intent=up ДО верба — adoption
	// супервизора читает файл, «intent записан, верб в полёте» не гонится.
	if err := d.writeIntent("up"); err != nil {
		d.setAutoupFailed("intent-write-failed", time.Now())
		logger("autoup: intent=up НЕ записан (" + err.Error() + ") — подъём отменён (off-switch контракт, wave-2 F4)")
		return
	}
	for attempt := 1; attempt <= bootAutoupAttempts; attempt++ {
		out := d.toggle("up")
		d.markSelfToggle()
		if !ndmcFailed(out) {
			d.markProxyUp(logger) // п.6: подъём удался — ok, маркер не пишут
			if stale {
				d.autoupConfirmReraise(logger) // поле 27.12: state up + повторная egress-проба, результат в лог
				return
			}
			logger("autoup: Proxy0 up (tunnel engine готов)")
			return
		}
		logger(fmt.Sprintf("autoup: ndmc отклонил подъём Proxy0 (попытка %d/%d): %s", attempt, bootAutoupAttempts, strings.TrimSpace(out)))
		if attempt < bootAutoupAttempts {
			time.Sleep(bootAutoupRetryPause)
			// Re-check стоп/off между попытками (P2 follow-up 42f51a52):
			// off-клик в retry-окне не затирается следующим вербом up.
			// Единый шов (quality P3-1): раньше — два инлайна, стоп тихий.
			if v := d.reraiseStillWanted(logger, reraiseSite("стартовый цикл, между попытками", -1)); v != reraiseProceed {
				return
			}
		}
	}
	reject := "подъём Proxy0 отклонён ndm " + strconv.Itoa(bootAutoupAttempts) +
		" раза подряд — вероятная причина: ndm-компонент «Клиент прокси» не установлен (см. kgate status → stack)"
	ts := d.writeAutoupMarker(logger, autoupReasonRejected)
	logger("autoup: " + reject + " — маркер " + filepath.Base(d.autoupMarkerFile()) +
		" записан (reason=" + autoupReasonRejected + ", ts=" + strconv.FormatInt(ts.Unix(), 10) +
		"), запускаю лестницу ретраев из " + strconv.Itoa(len(autoupLadder)) + " шагов (≤38 мин)")
	raised, windowStopped := d.autoupRetryLadder(logger, engineReadyAt)
	if raised {
		return
	}
	if windowStopped {
		// лестница ОСТАНОВЛЕНА живым окном, а не исчерпана (QA P3-4):
		// failed(rejected)-вердикт здесь лжёт атрибуцией (отказа ndm на
		// шаге не было — верб не уходил); строку дал reraiseWindowChoke,
		// переподъём вернётся после закрытия окна.
		return
	}
	// Единый шов вместо слитой тихой ветки stopping||intentDown (drift,
	// quality P3-1): оба сигнала теперь логируются раздельно и честно.
	if v := d.reraiseStillWanted(logger, reraiseSite("после лестницы ретраев — вердикт за оператором, не за autoup", -1)); v != reraiseProceed {
		return // стоп-сигнал или явный off (хендлер уже снял маркер) — failed не пишем
	}
	d.setAutoupFailed(autoupReasonRejected, ts)
	logger("autoup: " + reject + "; лестница ретраев из " + strconv.Itoa(len(autoupLadder)) +
		" шагов (≤38 мин) исчерпана — туннель не поднят; статус autoup: failed(" +
		autoupReasonRejected + ", ts маркера); дальше тишина (intent не тронут), remedy: kgate toggle on")
}

// engineDownSurvivalLadder — лестница дожития движка после громкого FAIL
// окна «рестарт → туннель ≤60с» (k8-план v1.19.4 P1-1; поле 25.12 ×2 —
// после деплой-рестарта autoup умирал тихо, туннель поднимали руками).
// Движок может ожить ПОСЛЕ окна ожидания (crash-heal супервизора на тиках,
// медленный бут, чужой/подменённый движок на подъёме) — тогда туннель
// обязан подняться дисциплиной bootAutoup, а не ждать ручного toggle.
// Шаг = waitPort(engineWaitWindow): движок жив → штатный подъём
// (intent re-check мгновенно уважает off-клик — паттерн 42f51a52; intent=up
// ДО верба; markSelfToggle ПОСЛЕ; markProxyUp при успехе снимает маркер);
// движок мёртв → верба НЕТ (шторм против мёртвого движка недопустим), пауза
// шага. Потолок — len(autoupLadder) шагов (1/2/5/10/20м), затем тишина:
// ни вербов, ни переворота intent (протокол v1.19.0 п.6), статус остаётся
// failed(engine-down-60s), remedy: kgate toggle on.
func (d *Daemon) engineDownSurvivalLadder(logger func(string)) {
	// stale — ранний up снят для переподъёма (поле 27.12). Поднят над циклом
	// (P3-1 консистентность): если down этого шага принят, а подъём отклонён,
	// успех на ЛЮБОМ следующем шаге остаётся stale-путём и обязан подтвердить
	// egress, а не печатать обычную строку подъёма.
	stale := false
	for i, wait := range autoupLadder {
		// Единый шов (quality P3-1): стоп/off уважаются до шага — раньше
		// off-клик в мёртвом движком окне ловился только после waitPort
		// (шаг ≤60с), а инлайн-проверки были безразличны к сигналу.
		if v := d.reraiseStillWanted(logger, reraiseSite("окно дожитания", i, "ожидание движка")); v != reraiseProceed {
			if v == reraiseByIntent {
				d.autoupOperatorOff(logger)
			}
			return
		}
		if d.waitPort("127.0.0.1:1080", engineWaitWindow) {
			// Сигнал/off в окне дожития — тот же шов; off влечёт снятие
			// маркера (autoupOperatorOff), стоп — нет (Code-F3).
			if v := d.reraiseStillWanted(logger, reraiseSite("окно дожитания", i, "движок ожил, вербов шага ещё нет")); v != reraiseProceed {
				if v == reraiseByIntent {
					d.autoupOperatorOff(logger)
				}
				return
			}
			// QA P3-4 (фикс-волна 3A): живое окно перепроверяется перед
			// каждым вербом шага — reinstall, начатый посреди лестницы,
			// глушит оставшиеся вербы (уже опущенный Proxy0 остаётся внизу).
			if !d.reraiseWindowChoke(logger, reraiseSite("окно дожитания", i)) {
				return
			}
			// Граница готовности движка — момент возврата waitPort этого шага
			// (early-up детекция P1-2: подъём ndm в мёртвое движком окно бута
			// лежит ДО этой границы и ПОСЛЕ старта демона).
			engineReadyAt := time.Now()
			if r := d.ndmInterfaceRead("Proxy0"); strings.Contains(r.proxyLine(), "state: up") {
				d.markProxyUp(logger)
				if !d.alreadyUpReraiseNeeded(r, engineReadyAt, logger, reraiseSite("окно дожитания", i)) {
					logger("autoup: Proxy0 поднят внешним действием в окне дожития — лестница остановлена на шаге " +
						strconv.Itoa(i+1) + "/" + strconv.Itoa(len(autoupLadder)))
					return
				}
				defer d.autoupReraiseActive.Store(false) // P1-1: сброс на любом выходе лестницы — флаг держит и оставшиеся шаги после отклонённого верба
				if ok, _ := d.autoupDropStaleUp(logger, "окно дожитания", i); !ok {
					return
				}
				stale = true
				if !d.reraiseWindowChoke(logger, reraiseSite("окно дожитания", i)) {
					return // down принят, окно открылось до up-верба — Proxy0 честно остаётся внизу
				}
			}
			// toggleHandler-дисциплина: intent=up ДО верба (adoption читает
			// файл, «intent записан, верб в полёте» не гонится).
			if err := d.writeIntent("up"); err != nil {
				logger("autoup: intent=up НЕ записан в окне дожития (" + err.Error() + ") — подъём отменён (off-switch контракт)")
				return
			}
			out := d.toggle("up")
			d.markSelfToggle()
			if !ndmcFailed(out) {
				if stale {
					d.markProxyUp(logger)
					d.autoupConfirmReraise(logger) // поле 27.12: state up + повторная egress-проба, результат в лог
					return
				}
				logger("autoup: Proxy0 поднят в окне дожития (шаг " + strconv.Itoa(i+1) + "/" +
					strconv.Itoa(len(autoupLadder)) + ", движок ожил) — autoup ok, маркер снят")
				d.markProxyUp(logger)
				return
			}
			logger("autoup: подъём в окне дожития отклонён ndm (шаг " + strconv.Itoa(i+1) + "/" +
				strconv.Itoa(len(autoupLadder)) + "): " + strings.TrimSpace(out))
		} else {
			logger("autoup: шаг дожития " + strconv.Itoa(i+1) + "/" + strconv.Itoa(len(autoupLadder)) +
				": движок всё ещё мёртв — верб не шлю, пауза " + wait.String())
		}
		time.Sleep(wait)
	}
	logger("autoup: лестница дожития исчерпана (" + strconv.Itoa(len(autoupLadder)) + " шагов) — туннель не поднят; " +
		"дальше тишина (intent не тронут), статус autoup: failed(" + autoupReasonEngineDown +
		"), remedy: kgate toggle on")
}

// autoupLadder — лестница ограниченных ретраев после отказа autoup ndm-ом
// (v1.19.0 п.6, PA b587fe0d): 1/2/5/10/20 мин, ≤38 суммарно; re-check
// intent перед КАЖДЫМ шагом (паттерн 42f51a52). var — сеам тестов.
// Потолок после неё: тишина + статус failed(reason, ts), НИКАКОГО
// переворота intent — веб-down в never-up окне принимается с лагом
// (документированный компромисс acf5144d, строка и в operations.md).
var autoupLadder = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute,
}

// reraiseSite — ЕДИНЫЙ конструктор where-меток сайтов переподъёма для обоих
// швов строк (quality P3-2, фикс-волна 3A: один способ сборки вместо трёх;
// метка всегда печатается суффиксом строки). ladder — имя лестницы/сайта
// ("" = без него); i — индекс шага (<0 = шага нет); phase — фаза верба
// («до down — …», «перед up-вербом»). Пустой ввод = "" (стартовый сайт).
func reraiseSite(ladder string, i int, phase ...string) string {
	var parts []string
	if ladder != "" {
		parts = append(parts, ladder)
	}
	if i >= 0 {
		parts = append(parts, fmt.Sprintf("шаг %d/%d", i+1, len(autoupLadder)))
	}
	for _, p := range phase {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// autoupRetryLadder ведёт лестницу; raised — туннель поднят (наш верб либо
// внешнее действие); windowStopped — лестница ОСТАНОВЛЕНА живым окном
// (перепроверка перед каждым вербом, QA P3-4), не исчерпана: вызывающий не
// пишет failed-вердикт отказа подъёма (атрибуция была бы ложной).
// Ветка «Proxy0 уже поднят» шага — тот же класс раннего up
// (поле 27.12): гейтится alreadyUpReraiseNeeded на общих основаниях (P3-1,
// каскад-ревью 1.19.6 — претензия commit message ea638cf «covers both»
// веткой не выполнялась: третий already-up-branch обходился без вердикта).
// engineReadyAt — граница готовности движка стартового reconcile (P1-2).
func (d *Daemon) autoupRetryLadder(logger func(string), engineReadyAt time.Time) (raised, windowStopped bool) {
	staleStep := false // ранний up снят лестницей — успех шага обязан подтвердить egress
	for i, wait := range autoupLadder {
		time.Sleep(wait)
		// Явное kgate-действие/стоп посреди лестницы — мгновенно уважаем;
		// единый шов (quality P3-1): раньше — два инлайна, стоп тихий.
		if v := d.reraiseStillWanted(logger, reraiseSite("лестница ретраев", i, "перед вербами шага")); v != reraiseProceed {
			if v == reraiseByIntent {
				d.autoupOperatorOff(logger) // маркер снят, поле погашено (оператор, не autoup)
			}
			return false, false
		}
		// QA P3-4 (фикс-волна 3A): окно, открытое ПОСЛЕ gate-решения до down,
		// перепроверяется перед каждым вербом шага — reinstall посреди
		// лестницы больше не игнорируется.
		if !d.reraiseWindowChoke(logger, reraiseSite("лестница ретраев", i)) {
			return false, true
		}
		if r := d.ndmInterfaceRead("Proxy0"); strings.Contains(r.proxyLine(), "state: up") {
			d.markProxyUp(logger) // п.6: up наблюдён — факт (P3-4)
			if !d.alreadyUpReraiseNeeded(r, engineReadyAt, logger, reraiseSite("лестница ретраев", i)) {
				logger("autoup: Proxy0 уже поднят (внешнее действие) — лестница остановлена на шаге " + strconv.Itoa(i+1))
				return true, false
			}
			defer d.autoupReraiseActive.Store(false) // P1-1: флаг до конца переподъёма (любой выход лестницы)
			if proceed, stillUp := d.autoupDropStaleUp(logger, "лестница ретраев", i); !proceed {
				if stillUp {
					return true, false // Proxy0 не опущен (окно владеет / отказ верба / off-клик до верба) — внешнее поднятие остаётся в силе
				}
				return false, false // прерван ПОСЛЕ нашего down (стоп/off-клик): интерфейс честно внизу, это не «внешний up»
			}
			staleStep = true
			// наш down принят, а окно открылось между ним и up-вербом —
			// лестница стоп, опущенный Proxy0 честно остаётся внизу (окно).
			if !d.reraiseWindowChoke(logger, reraiseSite("лестница ретраев", i)) {
				return false, true
			}
		}
		out := d.toggle("up")
		d.markSelfToggle()
		if !ndmcFailed(out) {
			d.markProxyUp(logger)
			if staleStep {
				d.autoupConfirmReraise(logger) // поле 27.12: state up + повторная egress-проба, результат в лог
				return true, false
			}
			logger("autoup: Proxy0 поднят на шаге " + strconv.Itoa(i+1) + "/" + strconv.Itoa(len(autoupLadder)) + " лестницы — autoup ok")
			return true, false
		}
		logger("autoup: шаг " + strconv.Itoa(i+1) + "/" + strconv.Itoa(len(autoupLadder)) +
			" лестницы отклонён ndm: " + strings.TrimSpace(out))
	}
	return false, false
}

// ---- status / verification ----

// ksObsSnap — снапшот наблюдаемого факта kill-гарда (волна-Е E1): что
// РЕАЛЬНО в filter-таблицах по последней тиковой свёрке, а не конфиг-намерение.
type ksObsSnap struct {
	seen     bool      // тиковая свёрка состоялась хотя бы раз
	v4       string    // вердикт KILLSWITCH4: present | absent | drift(bits) | unreadable
	v6       string    // вердикт KILLSWITCH6
	allGood  bool      // обе семьи читаемы и зелёны на той свёрке
	anyBad   bool      // хотя бы одна ЧИТАЕМАЯ семья bad (снос/дрейф доказан); !allGood ∧ !anyBad = unknown (C1 F-1/F-3)
	at       time.Time // момент свёрки (возраст факта)
	factAt   time.Time // последняя свёрка с хоть одной читаемой семьёй (ok4||ok6) — возраст «последнего факта» (C4/W2-4: текст=код)
	badSince time.Time // старейший из живых ЧИТАЕМЫХ bad-эпизодов СЕМЕЙ (возраст сноса; per-family with ksBadSince4/6, C4/W2-5); zero = good
	// scopeV4Only (C4/design F-7): v4 зелёная, v6 нечитаема и семья НЕ
	// применима по декларации (policies.ipv6.mode ≠ tunnel) — KN-норма,
	// статус подаёт аддитивную present-форму со scope вместо unknown.
	scopeV4Only bool
}

// killSwitchObservedField — значение status kill_switch_observed (факт, не
// намерение; парное к kill_switch=strict|backup).легаси (tun.segments пуст)
// — "" (ключ omit: гарда нет по декларации, выдумывать факт нечего).
// Формы (словарь, C1 F-3 — unknown ВЫДЕЛЕН из drift):
//   - «unknown (первый tun-тик не был)»
//   - «present (сверка Ns назад)»
//   - «KILLSWITCH4=absent KILLSWITCH6=present — снос/дрейф Ns, сверка Ms назад»
//     (drift(bits)/missing[...] — цепочка цела, джуп/INPUT/kill-REJECT/контент
//     съехали; возраст — от момента ЧИТАЕМОГО перехода в bad)
//   - «KILLSWITCH4=present KILLSWITCH6=unreadable — unknown (проба не
//     читается, последний факт Ms назад)» — нечитаемая семья, входящая в
//     обязанности (KN без ip6tables при декларированном v6 tunnel /
//     транзиент): это НЕ снос и НЕ дрейф, badSince не двигается; «последний
//     факт» — возраст последней свёрки, давшей хоть одну читаемую семью
//     («не читалась ни разу», если её не было).
//   - «present (v4; v6 off/undeclared, сверка Ns назад)» — C4/design F-7,
//     аддитивная scope-форма: v6 нечитаема, но НЕ применима (ipv6.mode
//     block/undeclared + отсутствующие ip6tables) — семья вне объязанности,
//     «unknown» врал бы дырой там, где гард зелёный в применимой области.
//     Словарь в docs/api (docs-синхрон — подсрез C4c).
func (d *Daemon) killSwitchObservedField(now time.Time) string {
	if len(d.cfg.Tun.Segments) == 0 {
		return ""
	}
	v := d.ksObs.Load()
	if v == nil {
		return "unknown (первый tun-тик не был)"
	}
	s, _ := v.(ksObsSnap)
	if !s.seen {
		return "unknown (первый tun-тик не был)"
	}
	checked := int(now.Sub(s.at).Seconds())
	if checked < 0 {
		checked = 0
	}
	if s.allGood {
		return "present (сверка " + strconv.Itoa(checked) + "s назад)"
	}
	if !s.anyBad {
		if s.scopeV4Only {
			// KN-норма (design F-7): нечитаема только v6, и она вне
			// применимости по декларации — present со scope вместо
			// вечного unknown (не читаемая семья ≠ снос; не применимая
			// семья ≠ unknown).
			return "present (v4; v6 off/undeclared, сверка " + strconv.Itoa(checked) + "s назад)"
		}
		// F-3: неизвестная проба больше не подаётся как «снос/дрейф Ns» —
		// разрушающих решений по неизвестному не бывает, и возраст врать
		// не должен
		fact := "не читалась ни разу"
		if !s.factAt.IsZero() {
			a := int(now.Sub(s.factAt).Seconds())
			if a < 0 {
				a = 0
			}
			fact = strconv.Itoa(a) + "s назад"
		}
		return s.v4 + " " + s.v6 + " — unknown (проба не читается, последний факт " + fact + ")"
	}
	drift := "—"
	if !s.badSince.IsZero() {
		a := int(now.Sub(s.badSince).Seconds())
		if a < 0 {
			a = 0
		}
		drift = strconv.Itoa(a) + "s"
	}
	return s.v4 + " " + s.v6 + " — снос/дрейф " + drift + ", сверка " + strconv.Itoa(checked) + "s назад"
}

type Status struct {
	Version  string `json:"version"` // версия РАБОТАЮЩЕГО демона (build.Version, вшита ldflags) — инцидент 16.11: старый код крутился 4 дня после апгрейда бинарника
	SingBox  string `json:"singbox"`
	Relay    string `json:"relay"`
	FDLimit  string `json:"fd_limit"`
	Proxy0   string `json:"proxy0"`
	Stack    string `json:"stack"` // proxy0 | fallback (fallback = ndm Proxy0 недоступен)
	Pins     string `json:"pins"`
	DNSRules string `json:"dns_rules"`
	AAAA     string `json:"aaaa"` // dns.aaaa-режим: allow | deny (filter running|DEAD) | deny (auto: probe down) — ADR-0002 п. 4
	Mode     string `json:"mode"`
	Uptime   string `json:"uptime"`
	Debug    string `json:"debug"`
	// Новые поля (kgate-010) — ТОЛЬКО в конец структуры: панель/mTLS-клиенты
	// читают JSON как есть, порядок ключей = порядок полей (совместимость).
	Tun string `json:"tun"` // ADR-0002 п. 5: up|down|absent — интерфейс utkg; absent = tun-секция пуста (спящая семантика kgate-007)
	// KillSwitch — ADR-0002 п. 6: strict|backup из tun.kill_switch; «—» = секции
	// нет в конфиге (fillDefaults ставит strict — ратифицированный fail-closed,
	// поэтому «—» виден только у сырой/легаси-структуры без прогонки Load).
	KillSwitch string `json:"kill_switch"`
	// DNS — kgate-015: healthy | degraded (<proto> <server> <latency|dead>) |
	// degraded (ndnproxy <lat>) | dead (all upstreams) | unmanaged (секция
	// dns.upstreams пуста) | starting (проб не было). ТОЛЬКО в конце
	// структуры: панель/mTLS-клиенты читают JSON как есть (совместимость).
	DNS string `json:"dns"`
	// Failover — тикет 4697e8f6 (ночной инцидент 20.12): состояние фейловера
	// hy2-входа видно в статусе, не только в логе. Словарь (волна-Е E5 —
	// ОДИН источник: заметка резолвера, entry_failover.go failoverStatusField
	// / docs/api/endpoints-status-verify.md): off (tun.entry_failover пуст) |
	// off: single (один вход — инертно: свитч сам в себя вырожден) | pending:
	// … (резолвер ещё не выполнялся — рестарт/первый тик; раньше здесь лгался
	// хардкод «hy2-out», отсюда мигание blocked↔hy2-out поля 28.12) | hy2-out
	// (канонический тег ДОКАЗАН резолвером) | remap: <тег> (канонический
	// outbound переименован merge-ом; с E5 выбор детеминирован: owned-фильтр
	// reality-out/ru-exit, путь route.final/селектора, единственный
	// не-служебный кандидат, tie-break типом hysteria2 — фейловер работает по
	// фактическому) | blocked:
	// <причина> (фейловер остановлен громко — ноль/неразличимые кандидаты/
	// только служебные/конфиг нечитаем; в причине — список кандидатов и
	// remedy-команда kgate subscribe update). Префиксная совместимость:
	// «off: single» читается клиентом словаря как off-класс. ТОЛЬКО в конце
	// структуры (совместимость, как DNS выше).
	Failover string `json:"failover"`
	// RUMode — bookkeeping RU-оси (ru_failover.go, словарь ruModeStatusField):
	// direct | ru-node | failover-tunnel | «—» — отражает РЕАЛЬНУЮ
	// effective-конфигурацию (declaration + живой монитор), v1.18.10 семья
	// b83f0d40. Эпизод re-деривится пробами (без файла). ТОЛЬКО в конце
	// структуры (совместимость, как Failover выше).
	RUMode string `json:"ru_mode"`
	// MemoryLimit — capacity v1.18.8 (кнопка памяти): софт-лимит кучи НА
	// ПРОЦЕСС из limits.memory_mb, «NMiB» или «off» (число или off —
	// продуктовый контракт kgate status).
	MemoryLimit string `json:"memory_limit"`
	// AutoUp — v1.19.0-батч п.6 (acf5144d, приёмка AL 6900aa43 M6.2: без
	// reason-поля «отказ autoup» и «ручной тумблер» в поле неразличимы):
	// pending (подъём идёт/лестница жива) | ok (up наблюдался) |
	// failed(<reason>,<RFC3339 ts>) (лестница ≤38м исчерпана, туннель не
	// поднят); ключ omission'ом, когда autoup не запускался (скип:
	// boot_autoup=false / intent=down / шаблон) или оператор взял off.
	// ТОЛЬКО в конце структуры (совместимость, как MemoryLimit выше:
	// клиенты ≤1.18.11 новый ключ игнорируют, прежние поля не тронуты).
	AutoUp string `json:"autoup,omitempty"`
	// DNSState — ПЕРВИЧНОЕ поле dns state-машины (archcom 23.12 п.5,
	// task:dns-dwell-v1190): одна когерентная строка
	// healthy | degraded(since ts) | dead(all,since ts) |
	// failover-ON(since ts[, n/10 to OFF]) (+ суффикс failover-pending) |
	// unmanaged | starting. Дериват dns (прежний словарь kgate-015 п.4) и
	// failover остаются байт-совместимы для клиентов ≤1.18.11; первичное
	// поле собрано из ТОГО ЖЕ кэшированного состояния — рассинхрон двух
	// полей (3bd9fe18) убивается как класс. ТОЛЬКО в конце структуры.
	DNSState string `json:"dns_state"`
	// DNSChain — chain-view вишлиста №4 (68a885ef): dns-in :5354,
	// per-upstream {state,since,last_probe,p50,loss ring}, ndn, detour,
	// failover {on,since,pending «2/3 to ON»} — СВОИМ кодом только из
	// кэшированного валидированного tick-состояния со staleness-маркером
	// (никаких iptables/ndm в момент status — класс b83f0d40). nil при
	// unmanaged (omit). ТОЛЬКО в конце структуры.
	DNSChain *dnsChainView `json:"dns_chain,omitempty"`
	// Conntrack — observability-строка таблицы conntrack (батч v1.19.0 п.2,
	// conntrack_obs.go): «count=525/max=32768 (1%) recyc=3» [+ суффикс
	// «TRIG>10000≥30m» при активном триггере], «n/a» — модуль выключен или
	// тик ещё не был. Только счётчики, дамп таблицы (PII потоков) запрещён
	// позицией Security. ТОЛЬКО в конце структуры (совместимость, как
	// MemoryLimit выше).
	Conntrack string `json:"conntrack"`
	// HeapMB — HeapInuse в MiB по последнему замеру anti-thrash guard'а
	// (v1.19.0 leg-4, memguard.go, п.4a): 0 = кап выключен либо замер ещё
	// не случился (первый тик не пришёл). ТОЛЬКО в конце структуры.
	HeapMB int64 `json:"heap_mb"`
	// Mem — словарь guard-статуса (п.4a, карточки acf5144d/5ead0d7f):
	// ok (куча ниже границы давления) | pressure (HeapInuse > 90% лимита —
	// GOMEMLIMIT ниже живой кучи, GC-thrash; WARN log-once в логе) |
	// n/a (limits.memory_mb off — сравнивать не с чем; та же дисциплина
	// «n/a», что модуль conntrack, п.2). ТОЛЬКО в конце структуры.
	Mem string `json:"mem"`
	// RelayStats — блок instrument-first по архкому 23.12 п.1 (батч v1.19.0
	// relay-ka): gauge живых TCP-pipe сессий + счётчик причин закрытия за
	// жизнь демона (close_idle = ka-dead, close_eof, close_reset); с leg
	// obs-cli-v119x — та же пара метрик для UDP-ассоциаций (udp_active,
	// close_udp_{idle,timeout,eof}; board 81a8ce16). Без него приёмка
	// half-open reap не наблюдаета в поле (требование AL M1.4).
	// ТОЛЬКО в конце структуры (совместимость, как MemoryLimit выше).
	RelayStats RelayStatus `json:"relay_stats"`
	// RouteGuard — loud-счётчик anti-loop guard'а последнего рендера (нога
	// route-loop v1.19.x, петли 866b7a56/81a8ce16): «throw=<N пулов>
	// pin=<M uplink-нод> iface=<живой не-VPN интерфейс>» (iface=none —
	// живой интерфейс не разрешён, пин не едет) | «off» — guard спит или
	// первый тик не был. Приёмка поля: спад conntrack/fd против базы
	// 866b7a56 + reject-строки sing-box. ТОЛЬКО в конце структуры (как
	// RelayStats выше; панель поле не рендерит — /api/v1/status JSON).
	RouteGuard string `json:"route_guard"`
	// Osc — состояние последнего OSC-круга toggle (фаза-1 К2, TL §8.1
	// «вердикт асинхронным полем»; К5-hardening п.4 design F4): "running" —
	// круг ИДЁТ (от guard'а мутации до замены вердиктом; оператор с
	// CLI-таймаутом видит именно это, а не предыдущий вердикт — весь круг
	// длится до ~12 мин); green | rolled_back | rollback_failed | kept —
	// вердикт последнего ЗАВЕРШЁННОГО круга (словарь osc.Verdict; kept =
	// громкий keep OSC-6, причина не в мутации — К5-hardening п.5); "" =
	// кругов не было. Прерванный круг (pre-flight отказ / ndmc отклонил /
	// файл-ошибки) восстанавливает прежнее значение — «running» не залипает.
	// Полный рендер конверта — в логе демона и osc_report ответа toggle.
	// ТОЛЬКО в конце структуры (совместимость, как RouteGuard выше).
	Osc string `json:"osc"`
	// OscTakenAt — момент последней смены Osc (RFC3339 UTC): для "running" —
	// когда круг начался (оператор отличает свежий круг от залипшего), для
	// вердикта — когда круг завершился; "" = Osc пуст.
	// ТОЛЬКО в конце структуры.
	OscTakenAt string `json:"osc_taken_at"`
	// StackSince — момент вступления в ТЕКУЩИЙ режим stack (RFC3339 UTC,
	// К7-A лег A-1: fallback-вступление громко — эпизод 25.12 09:44-12:00,
	// деградация 2ч16м без «since»); пары с полем stack: «fallback +
	// stack_since» = живая деградация с известным моментом; "" = режим ещё
	// не замерялся (до первой пробы Proxy0). ТОЛЬКО в конце структуры
	// (совместимость, как OscTakenAt выше).
	StackSince string `json:"stack_since"`
	// OscBudget — честный бюджет OSC-круга toggle до вердикта (К7-A лег
	// A-2в, полевой rc=143: протокол убивал клиента на 120s при круге
	// 120-130s): сумма двух PV × осей × PVWindow + запас на вербы отката;
	// клиент/протокол ждут budget+запас и при истечении ведут в поле osc
	// (вердикт доедет по завершении круга). ТОЛЬКО в конце структуры
	// (совместимость, как StackSince выше).
	OscBudget string `json:"osc_budget"`
	// ExitIP — текущий публичный egress-IP туннеля (v1.19.4 нога k8-B,
	// P3-7): client.FetchExitIP через cfg.Daemon.RelayUpstream (socks5),
	// общий с панелью кэш exitIPCache (60s) — один путь пробы на процесс.
	// Пусто (ключ omit, omitempty) = проба ещё не удалась или RelayUpstream
	// не декларирован: отсутствие честнее выдуманного значения. Проба
	// синхронная в status() — потолок 5s раз в 60s на опрос (класс
	// панельной пробы; кэш гасит частоту). ТОЛЬКО в конце структуры
	// (совместимость, как OscBudget выше).
	ExitIP string `json:"exit_ip,omitempty"`
	// RelayGuard — сводка wave-B guard'ов релея (волна C C4b, вишлист №9,
	// relayguard.go): «rebirth: N tracked / M в backoff; quiet: K ключей с
	// событиями» или «quiet (нет активных эпизодов)» — полевой шторм 25.12
	// (16 730 ретраев мёртвого SNX) был невидим в статусе: rebirth-эпизоды
	// и тихо-агрегированный шум живут только в логе. Под мьютексами guard'ов
	// (ин-мемори кэш, b83f0d40-совместимо); чтение не материализует guard
	// (nil = нет состояния). ТОЛЬКО в конце структуры (совместимость).
	RelayGuard string `json:"relay_guard"`
	// KillSwitchObserved — наблюдаемый ФАКТ kill-гарда (волна-Е E1, поле
	// 28.12: kill_switch=strict годами значил намерение конфига, пока
	// KILLSWITCH4 сносился ndm-штормом молча). Словарь: «unknown (первый
	// tun-тик не был)» | «present (сверка Ns назад)» |
	// «KILLSWITCH4=absent KILLSWITCH6=present — снос/дрейф Ns, сверка Ms
	// назад» (drift(bits)/missing[...] — цепочка цела, джуп/INPUT/kill-REJECT/
	// контент съехали) | «…— unknown (проба не читается, последний факт Ms
	// назад)» (C1: нечитаемая семья — KN без ip6tables, не снос).
	// Источник — кэш тиковой свёрки (killProbeScript), ноль iptables-проб в
	// status() (дисциплина b83f0d40/TestStatus_DNSChain_NoLiveProbes).
	// Легаси (tun.segments пуст) — "" (ключ omit): гарда нет по декларации.
	// ТОЛЬКО в конце структуры (совместимость, как RelayGuard выше).
	KillSwitchObserved string `json:"kill_switch_observed,omitempty"`
}

// RelayStatus — relay-блок статуса (словарь причин — константы relayClose*
// в relay.go). Панельный payload поля не несёт (UI-карточки не рендерят);
// источник — /api/v1/status JSON как есть.
type RelayStatus struct {
	Active     int64 `json:"active"`      // TCP-pipe сессий сейчас
	CloseIdle  int64 `json:"close_idle"`  // закрыто по смерти транспортного keepalive
	CloseEOF   int64 `json:"close_eof"`   // закрыто после чистого FIN/EOF
	CloseReset int64 `json:"close_reset"` // закрыто по ошибке (RST/EPIPE/прочее)
	// UDP-ассоциации (board 81a8ce16: закрыть UDP-слепоту relay_stats; новые
	// поля — только в конце блока, byte-compat-пины статуса обновлены):
	UDPActive       int64 `json:"udp_active"`        // UDP-ассоциаций сейчас
	CloseUDPIdle    int64 `json:"close_udp_idle"`    // reap: тишина udpIdleTimeout при живой control-ноге
	CloseUDPTimeout int64 `json:"close_udp_timeout"` // grace после ошибки control-ноги / принудительное закрытие сокета
	CloseUDPEOF     int64 `json:"close_udp_eof"`     // grace после чистого EOF control-ноги (штатное сворачивание)
}

// fetchExitIPFn — test seam for the egress probe (prod = client.FetchExitIP;
// tests swap it for a fake — no network, deterministic caching semantics).
var fetchExitIPFn = client.FetchExitIP

// exitIPCached returns the tunnel's current public egress IP, probing through
// cfg.Daemon.RelayUpstream (socks5) at most once per exitIPCache (60s) — the
// same mechanism the web panel used; the panel now reads THIS cache (P3-7,
// one probe path per process). Semantics:
//   - RelayUpstream undeclared → no probe at all, "" (honest: nothing to ask);
//   - probe error → keep the previous value (stale IP beats flapping "");
//   - success → cache + return.
//
// status() is polled (HTTP goroutines) — exitIPMu, never tickMu.
func (d *Daemon) exitIPCached() string {
	if d.cfg.Daemon.RelayUpstream == "" {
		return ""
	}
	d.exitIPMu.Lock()
	defer d.exitIPMu.Unlock()
	if d.exitIP != "" && time.Since(d.exitIPAt) <= exitIPCache {
		return d.exitIP
	}
	if ip, err := fetchExitIPFn(d.cfg.Daemon.RelayUpstream); err == nil {
		d.exitIP = ip
		d.exitIPAt = time.Now()
	}
	return d.exitIP
}

// uptimeStatusField — поле uptime статуса из рендера `cat /proc/uptime`
// (фикс-волна 4A, quality P3, паника): прежний `strings.Fields(up)[0]+"s"`
// падал index-out-of-range на пустом рендере — sh()/seam возвращает "" по
// таймауту/отколу (тот же источник, что уже защищён для pins через «err»),
// а status() живёт в HTTP-хендлерах /api/v1/status и /api/v1/verify:
// паника здесь = смерть опроса стека (production-требование «статус не
// должен умирать»). Пустой/нечитаемый (не-числовой) рендер = честное
// «err» (стиль pins-поверхности выше), валидный — прежнее «<секунды>s»
// (байт-пин daemon_test.go:929).
func uptimeStatusField(raw string) string {
	f := strings.Fields(raw)
	if len(f) == 0 {
		return "err"
	}
	if _, err := strconv.ParseFloat(f[0], 64); err != nil {
		return "err"
	}
	return f[0] + "s"
}

func (d *Daemon) status() Status {
	// pins/debugRaw — через ndm-seam, НЕ через sh с вложенным /bin/ndmc:
	// wedged core вешал CombinedOutput навсегда (у sh() таймаута не было) и
	// копил pipe-fd на каждый status-опрос — полевой механизм пайп-утечки
	// 20.12 (8420 pipe у пика). ndm-seam = PTY-потолок 30s + breaker
	// (sentinel в µs при открытом окне). Отказ ndm — громкая err-поверхность
	// в статусе (честнее прежнего «pins: 0», маскировавшего клин нулём).
	routeRender := d.ndm("show ip route")
	// Волна-13: отказ ndm приходит PTY-рендером (ANSI/CR возможны) — в
	// Status идёт зачищенная первая строка в %q, а не сырой эскейп-мусор
	// (sibling debugRaw — pre-existing, сознательно не тронут).
	pin := "pins: err: " + strconv.Quote(firstLine(policy.StripANSI(routeRender)))
	if !ndmExecFailed(routeRender) {
		pin = fmt.Sprintf("pins: %d", countISPPins(routeRender))
	}
	// счётчик dpt:53 — универсальный для обеих форм цепочки (deny-форма
	// REDIRECT'ит на локальный фильтр, direct-форма DNAT'ит на
	// динамический dnsRedirectIP()); grep по upstream-IP/цели давал бы 0
	// в deny-режиме (поле 15.12: 131 реставрация при живых запросах)
	dns := d.shp(`echo "dns rules: $(/opt/sbin/iptables -t nat -L SBREDIRECT -n 2>/dev/null | grep -c "dpt:53")"`)
	fd := d.shp(`grep "open files" /proc/$(pidof sing-box)/limits`)
	up := d.shp(`cat /proc/uptime`)
	// Proxy0/Stack/Debug — из ОДНОГО рендера show interface Proxy0 (семья
	// b83f0d40: прежние 3 независимых ndm-вызова «show interface Proxy0»
	// жгли общий per-tick бюджет ndm_budget.go и могли разойтись ВНУТРИ одного
	// ответа — breaker_cutoff посреди status давал Proxy0=up при Stack=fallback.
	// Один рендер = когерентная тройка + 1 вызов вместо 3).
	// task:pty-robust-v119x: строгое чтение с классом качества — garbage/
	// пусто получают bounded-ретрай свежей PTY, а честный «не прочитали»
	// виден в read=/pty_* полях Debug, не маскируется первым «state:»-
	// подстрочником битого рендера.
	proxyRead := d.ndmInterfaceRead("Proxy0")
	proxyRender := proxyRead.Render
	proxyStateStr := proxyRead.proxyLine()
	debugRaw := truncateRender(strings.TrimSpace(proxyRender), 200)
	aaaaMode := "allow"
	if d.cfg.DNS.AAAA == "deny" {
		aaaaMode = "deny (filter " + boolStr(d.dnsFilterLoad().alive()) + ")"
	} else if d.cfg.DNS.AAAA == "auto" {
		// ADR-0002 п. 4: auto = allow только при зелёном v6-пробнике сквозь
		// туннель (резолв + TCP-connect ≥3 тика) с авто-откатом в deny.
		// Пробник — деливерабл kgate-009/011; до него честный placeholder
		// по СЛОВАРЮ СТАТУСОВ ADR-0002 п. 4 (каскад P2), fail-closed: auto
		// ведёт себя как deny (окна с живым AAAA нет).
		aaaaMode = "deny (auto: probe down)"
	}
	// Tun (ADR-0002 п. 5): секция пуста = utkg не заводится вовсе (спящая
	// семантика kgate-007) — absent. Секция есть, интерфейса нет = data-path
	// мёртв (down) — самый полезный сигнал панели при смерти туннеля.
	tunState := "absent"
	if len(d.cfg.Tun.Segments) > 0 {
		tunState = "down"
		if d.ifaceStateFn("utkg") == "up" {
			tunState = "up"
		}
	}
	killSwitch := d.cfg.Tun.KillSwitch
	if killSwitch == "" {
		killSwitch = "—" // секции нет в конфиге
	}
	// chain-view (dnschain.go): ПЕРВИЧНОЕ dns_state + структура dns_chain —
	// только из кэша мониторов, ноль iptables/ndm сверх уже сделанных проб
	// выше (класс b83f0d40; счёт shFn/ndmcFn в status() не меняется — пинен
	// тестом TestStatus_DNSChain_NoLiveProbes).
	dnsState, dnsChain := d.dnsStateAndChain(time.Now())
	st := Status{
		Version:     build.Version,
		SingBox:     boolStr(d.mgr.aliveRead(d.mgr.procs[0])), // не-мутирующая: status() зовётся из HTTP-горутин без tickMu (волна 4 P3)
		Relay:       boolStr(d.relayAlive()),
		FDLimit:     strings.TrimSpace(fd),
		Proxy0:      proxyStateStr,
		Stack:       map[bool]string{true: "fallback", false: "proxy0"}[proxyStateStr == "state: unknown"],
		Pins:        strings.TrimSpace(pin),
		DNSRules:    strings.TrimSpace(dns),
		AAAA:        aaaaMode,
		Mode:        d.clashState(),
		Uptime:      uptimeStatusField(up),
		Debug:       d.debugStatusField(debugRaw, proxyRead),
		Tun:         tunState,
		KillSwitch:  killSwitch,
		DNS:         d.dnsStatusField(),
		Failover:    d.failoverStatusField(),
		RUMode:      d.ruModeStatusField(),
		MemoryLimit: d.cfg.MemoryLimitField(),
		AutoUp:      d.autoupStatusField(), // п.6: pending|ok|failed(reason,ts), omitempty
		DNSState:    dnsState,
		DNSChain:    dnsChain,
		Conntrack:   d.conntrackStatus(),
		HeapMB:      int64(d.memHeapMB.Load()),
		Mem:         d.memStatusField(),
		RelayStats: RelayStatus{
			Active:          d.relaySessions.Load(),
			CloseIdle:       d.relayCloseIdle.Load(),
			CloseEOF:        d.relayCloseEOF.Load(),
			CloseReset:      d.relayCloseReset.Load(),
			UDPActive:       d.relayUDPSessions.Load(),
			CloseUDPIdle:    d.relayUDPCloseIdle.Load(),
			CloseUDPTimeout: d.relayUDPCloseTimeout.Load(),
			CloseUDPEOF:     d.relayUDPCloseEOF.Load(),
		},
		RouteGuard: d.routeGuardStatus(),
	}
	st.Osc, st.OscTakenAt = d.lastOscStatus()
	st.StackSince = d.stackModeSince()
	st.OscBudget = toggleOSCBudget().String()
	// P3-7: egress IP last (struct-tail discipline); "" omits the key —
	// probe never succeeded / RelayUpstream undeclared.
	st.ExitIP = d.exitIPCached()
	// C4b: сводка rebirth/quiet guard'ов — после ExitIP (struct-tail discipline).
	st.RelayGuard = d.relayGuardSummary()
	// волна-Е E1: наблюдаемый факт kill-гарда — из кэша тиковой свёрки,
	// ноль iptables-вызовов на status() (struct-tail discipline)
	st.KillSwitchObserved = d.killSwitchObservedField(time.Now())
	return st
}

// routeGuardStatus — поле Status.RouteGuard: summary anti-loop guard'а
// последнего рендера (route-loop leg); до первого тика — честный «off»
// (guard не заявлял ни одной ноги), не пустая строка-загадка.
func (d *Daemon) routeGuardStatus() string {
	if v, ok := d.routeGuard.Load().(string); ok && v != "" {
		return v
	}
	return "off"
}

// oscRoundMark — маркер OSC-поля статуса (К5-hardening п.4): состояние
// ("running" или вердикт словаря osc.Verdict) + момент смены; prev —
// прежнее (последний ЗАВЕРШЁННЫЙ) значение для восстановления при
// прерванном круге.
type oscRoundMark struct {
	osc     string
	takenAt string
	prev    string
	prevAt  string
}

// setOscRunning — «круг идёт»: ставится ПОСЛЕ guard'а мутации (до pre-flight
// и любых записей) — оператор с CLI-таймаутом видит running, а не предыдущий
// вердикт (design F4: весь круг до ~12 мин). Прежнее значение запоминается.
func (d *Daemon) setOscRunning() {
	m := oscRoundMark{osc: "running", takenAt: time.Now().UTC().Format(time.RFC3339)}
	if cur, ok := d.lastOscVerdict.Load().(oscRoundMark); ok && cur.osc != "running" {
		m.prev, m.prevAt = cur.osc, cur.takenAt
	}
	d.lastOscVerdict.Store(m)
}

// setLastOsc — запись вердикта завершённого OSC-круга (toggleHandler);
// restoreLastOsc — возврат прежнего значения при ПРЕРВАННОМ круге (pre-flight
// отказ / ndmc отклонил / файл-ошибки): «running» не залипает, поле честно
// возвращается к последнему завершённому вердикту (или "" — его не было).
// Чтение — lastOscStatus для Status.Osc/OscTakenAt (atomic, паттерн routeGuard).
func (d *Daemon) setLastOsc(v osc.Verdict) {
	d.lastOscVerdict.Store(oscRoundMark{osc: v.String(), takenAt: time.Now().UTC().Format(time.RFC3339)})
}

func (d *Daemon) restoreLastOsc() {
	if m, ok := d.lastOscVerdict.Load().(oscRoundMark); ok && m.osc == "running" {
		d.lastOscVerdict.Store(oscRoundMark{osc: m.prev, takenAt: m.prevAt})
	}
}

func (d *Daemon) lastOscStatus() (string, string) {
	if m, ok := d.lastOscVerdict.Load().(oscRoundMark); ok {
		return m.osc, m.takenAt
	}
	return "", ""
}

// snapshotHealth — health-снапшот OSC по осям §1.1 спеки docs/spec-osc-v1.md
// (срез К1 фазы-1): источник (а) pre-flight инвариантов (OSC-1), (б)
// сравнения post-verify «биндинги = HS» и (в) отката. РЯДОМ с status() и по
// его дисциплине: ТОЛЬКО кэш мониторов и существующие поверхности — ноль
// живых DNS-проб (класс b83f0d40):
//   - proxy0+класс чтения — ndmInterfaceRead (ndmread.go, task:pty-robust);
//   - dns_in+ndn+upstreams — кэш мониторов (dnsStateAndChain, dnschain.go);
//   - ndnproxy canary — ndn-плечо того же кэша (dnshealth.go, ndnProbeBudget);
//   - ndm/breaker sentinel — ERR-поверхность того же чтения Proxy0 (через
//     d.ndm: breaker-сентинел ndm_budget.go попадает сюда без доп. вызова);
//   - биндинги живые — policy.CaptureRideThrough (формат ride-through-стейта
//     = источник отката (в) «re-bind из HS-захвата», §2);
//   - intent, sha256 живого config.json, route_guard apply-маркер (нога F1:
//     apply=* зелёным НЕ заметается — Snapshot.ApplyMarker).
//
// now — часы вызова (staleness кэша мониторов; API-нога зовёт с time.Now()).
// Read-only: ни одного верба, ни одного файла не пишет (артефакт osc-state —
// writeOscState, osc_state.go, по решению мутации).
func (d *Daemon) snapshotHealth(cmd string, now time.Time) osc.Snapshot {
	s := osc.Snapshot{Schema: osc.SnapshotSchema, Cmd: cmd, TakenAt: now.UTC().Format(time.RFC3339)}

	// proxy0 + ndm: ОДНО строгое чтение (семья b83f0d40 — когерентная пара,
	// класс чтения и sentinel из одного рендера).
	read := d.ndmInterfaceRead("Proxy0")
	if read.Class == readExecErr {
		cause := firstLine(policy.StripANSI(read.Render))
		s.Proxy0 = osc.Axis{Detail: "ndm не ответил: " + cause}
		s.NDM = osc.Axis{Detail: "sentinel: " + cause}
	} else {
		s.Proxy0 = osc.Axis{OK: read.State == "up",
			Detail: fmt.Sprintf("%s (read=%s, attempts=%d)", read.proxyLine(), read.Class, read.Attempts)}
		s.NDM = osc.Axis{OK: true,
			Detail: fmt.Sprintf("ndm отвечает (sentinel: show interface Proxy0, read=%s, attempts=%d)", read.Class, read.Attempts)}
	}

	// dns_in + ndn + upstreams: кэш мониторов, ноль живых проб (пинен
	// TestStatus_DNSChain_NoLiveProbes — snapshotHealth расширяет тот же класс).
	state, chain := d.dnsStateAndChain(now)
	if chain == nil {
		s.DNSIn = osc.Axis{OK: true, Detail: "unmanaged: dns.upstreams пуст (dns-in не заведён)"}
		s.NdnProxy = osc.Axis{OK: true, Detail: "unmanaged: canary ndnproxy не заведён"}
	} else {
		s.Upstreams = make([]osc.UpstreamAxis, 0, len(chain.Upstreams))
		for _, up := range chain.Upstreams {
			s.Upstreams = append(s.Upstreams, osc.UpstreamAxis{ID: up.ID, State: up.State})
		}
		if chain.DnsIn.Mode == "absent" {
			s.DNSIn = osc.Axis{OK: true, Detail: fmt.Sprintf("dns-in: absent (детур не заведён), state=%s", state)}
		} else {
			ok := chain.DnsIn.Answers == "yes" && chain.Stale == "ok"
			s.DNSIn = osc.Axis{OK: ok, Detail: fmt.Sprintf("dns-in %s: answers=%s, tick=%s, state=%s",
				chain.DnsIn.Addr, chain.DnsIn.Answers, chain.Stale, state)}
		}
		ndnOK := chain.Ndn.State == "healthy" && chain.Stale == "ok"
		s.NdnProxy = osc.Axis{OK: ndnOK, Detail: fmt.Sprintf("ndnproxy canary: %s (p50=%dms, fails=%d, tick=%s)",
			chain.Ndn.State, chain.Ndn.P50Ms, chain.Ndn.Fails, chain.Stale)}
	}

	// биндинги живые: захват ride-through (тот же набор чтений, что у окна
	// рестарта — единый формат источника отката). Ошибка чтения честно в
	// BindingsError: consumer pre-flight решает отказ/эскейп (TL §8.4).
	// K7-B: захват идёт через гейт полноты БЕЗ ретраев (per-API сон — latency
	// статуса); неполнота — честная note в снапшоте, не немые 2/6 (улика Т-3).
	hosts, binds, segBinds, hsNote, err := d.rideThroughLiveChecked(nil, 0)
	if err != nil {
		s.BindingsError = err.Error()
	} else {
		s.Bindings = policy.CaptureRideThrough(hosts, binds, segBinds)
		s.BindingsNote = hsNote
	}

	// intent: файл может отсутствовать (deploy-intent up) — "" честен.
	if b, err := os.ReadFile(d.intentFile()); err == nil {
		s.Intent = strings.TrimSpace(string(b))
	}

	// sha256 живого config.json: "" = не посчитан (не «совпадает»).
	if sha, err := fileSHA256(d.cfg.Daemon.SingBoxConfig); err == nil {
		s.ConfigSHA256 = sha
	}

	// route_guard: apply-маркер (F1) — зелёным не заметается.
	s.RouteGuard = d.routeGuardStatus()
	s.ApplyMarker = strings.Contains(s.RouteGuard, " apply=")
	return s
}

// dnsStatusField — словарь Status.DNS (kgate-015 п. 4). nil-монитор = секция
// dns.upstreams пуста = unmanaged (легаси — честно, а не «healthy»).
func (d *Daemon) dnsStatusField() string {
	// Совмещённая форма (MERGE-NOTE v1.18.8 п.2): суффикс blocklist=N
	// добавляется ПОСЛЕ выбора базовой строки — failover-строка его
	// НЕ съедает (ранний return до append'а — дефект auto-merge).
	var field string
	// DNS-FAILOVER ON: показания dns-health относятся к декларации на
	// мёртвом транспорте — «dead» вводил бы в заблуждение; честный
	// индикатор — фейловер («dns: dead» уходит).
	if d.dnsFOStatusActive() {
		field = dnsFOStatusField
	} else if d.dnsH == nil {
		// nil-монитор = секция dns.upstreams пуста = unmanaged (легаси —
		// честно, а не «healthy»); blocklist без upstream невозможен
		// (fail-loud в Validate) — суффикс здесь не достижим по смыслу.
		return "unmanaged"
	} else {
		field = d.dnsH.statusString()
	}
	// DNS-BLOCKLIST счётчик: «blocklist=N» хвостом ПОСЛЕ базовой строки.
	if n := d.dnsBlocklistCount(); n > 0 {
		field += fmt.Sprintf(" blocklist=%d", n)
	}
	return field
}

// pinsISPRe — прежний grep -cE "/32 .*ISP" пробы pins: строки ISP-пинов в
// живом рендере show ip route.
var pinsISPRe = regexp.MustCompile(`/32 .*ISP`)

// countISPPins — эквивалент прежнего `grep -cE "/32 .*ISP"` построчно
// (проба pins статуса; вызов из ndm-рендера, см. status()).
func countISPPins(render string) int {
	n := 0
	for _, ln := range strings.Split(render, "\n") {
		if pinsISPRe.MatchString(ln) {
			n++
		}
	}
	return n
}

// truncateRender — прежний `head -c 200` пробы debugRaw: обрезка ПО БАЙТАМ
// с границей руны (не рвать многобайтовый символ серединой).
func truncateRender(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// healthyDNSUpstreams — здоровые апстримы для генератора sing-box (nil =
// не управляем или здоровых нет — dns-блок скелета не трогается,
// fail-current).
//
// DNS-TUN (детур-режим, тикет 0a756639): генератор кормится ДЕКЛАРАЦИЕЙ, а
// не probe-gated healthy-списком. Причина — bootstrap-deadlock: dns-in
// слушает только в сгенерённом конфиге, а единственная честная проба
// detour-апстрима (по заявленному пути) идёт через dns-in — probe-gating не
// даст блоку родиться (та же red→red петля, что у subscribe-bootstrap), и
// прямой пробой detour-сервер в поле всё равно мёртв (ТСПУ) — детур ради
// того и заводится. Здоровье цепи живёт в мониторинге: проба detour-апстримов
// = цепь dns-in→туннель→апстрим (status degraded/dead), кэш sing-box
// optimistic/serve-stale переживает смерть цепи до 3d. Декларация статична —
// dns-блок не дышит вслед за пробами (компромисс kgate-015 только крепче).
func (d *Daemon) healthyDNSUpstreams() []model.DNSUpstream {
	if d.dnsH == nil {
		return nil
	}
	if d.cfg.DNS.DetourMode() {
		// hotfix4: фид — огороженное при state-load рабочее множество
		// монитора (d.dnsH.ups): poison вычеркнут при загрузке
		// (poisonFreeUpstreams) и в dns-блок движка не попадает (второй
		// источник шторма — raw d.cfg.DNS.Upstreams вёз яд мимо всех
		// гвардов hotfix3). В чистом доме множество равно декларации —
		// контракт «детур кормится декларацией» (bootstrap-deadlock) цел.
		return model.OrderedUpstreams(d.dnsH.ups)
	}
	return d.dnsH.healthyList()
}

// dnsHealthStart — старт DNS health monitor (kgate-015): только при
// непустой секции dns.upstreams; первый раунд в фоне (данные появляются к
// следующим тикам tunTick, до того — fail-current в генераторе).
func (d *Daemon) dnsHealthStart(logger func(string)) {
	if !d.cfg.DNS.Managed() {
		return
	}
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, logger)
	// фикс-волна 4A security F9 (+ аддендум quality): prod-wiring зонда окна
	// — КАТАЛОГ ШТАМПОВ ДЕМОНА (dir(intentFile())), не каталог конфига;
	// конструкторный cfg-фолбэк здесь перезаписывается явно (шапка
	// dnsHealthStateDir в dnshealth.go).
	d.dnsH.windowOwnsFn = d.dnsHealthWindowProbe()
	go d.dnsH.run()
	// волна-15: обе цифры — декларация vs рабочий набор: при сработавшем
	// state-load гварде (poisonFreeUpstreams) числа расходятся, и старт-строка
	// честно показывает деградацию (N=M на чистом доме).
	logger(fmt.Sprintf("dns-health: монитор стартовал (%d в декларации, %d в работе, интервал %v, timeout %v, порог degraded %dms)",
		len(d.cfg.DNS.Upstreams), len(d.dnsH.ups), d.dnsH.probeInterval, d.dnsH.probeTimeout, d.dnsH.degradedMs))
}

// interfaceState — административный статус интерфейса: "up" | "down" |
// "" (интерфейса нет). utkg заводится только слайсом tun data-path
// (kgate-008/009), поэтому сейчас на роутере честно вернёт "".
func interfaceState(name string) string {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	if ifc.Flags&net.FlagUp != 0 {
		return "up"
	}
	return "down"
}

func boolStr(b bool) string {
	if b {
		return "running"
	}
	return "DEAD"
}

func (d *Daemon) clashEndpoints() []string {
	return []string{"http://127.0.0.1:9090", "http://192.168.1.1:9090"}
}

func (d *Daemon) clashMode() string {
	for _, ep := range d.clashEndpoints() {
		resp, err := http.Get(ep + "/configs")
		if err != nil {
			continue
		}
		var m struct {
			Mode string `json:"mode"`
		}
		if json.NewDecoder(resp.Body).Decode(&m) == nil {
			return m.Mode
		}
	}
	return "unknown"
}

func (d *Daemon) setClashMode(mode string) error {
	body := `{"mode":"` + mode + `"}`
	var lastErr error
	for _, ep := range d.clashEndpoints() {
		req, _ := http.NewRequest("PATCH", ep+"/configs", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if _, err := http.DefaultClient.Do(req); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

// ---- main loop ----

func (d *Daemon) Run() error {
	if tz := d.cfg.Daemon.LogTZ; tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			time.Local = loc
		} else if m := tzOffsetRE.FindStringSubmatch(tz); m != nil {
			h, _ := strconv.Atoi(m[3])
			// POSIX sign convention: "MSK-3" is UTC+3 (offset subtracts),
			// "MSK+3" would be UTC-3. FixedZone takes the east-positive
			// offset, so the sign flips here.
			if m[2] == "+" {
				h = -h
			}
			time.Local = time.FixedZone(m[1], h*3600)
		}
	}
	fmt.Println("kgate daemon: старт, тик", d.cfg.Daemon.Interval)

	// FD limit on the daemon itself: children inherit it. Two steps: hard first, then soft.
	lim := unix.Rlimit{Cur: d.cfg.Daemon.RlimitNofile * 2, Max: d.cfg.Daemon.RlimitNofile * 2}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		fmt.Println("setrlimit hard:", err)
	}
	lim.Cur = d.cfg.Daemon.RlimitNofile
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		fmt.Println("setrlimit soft:", err)
	}
	f, _ := os.OpenFile(d.cfg.Daemon.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	logger := func(s string) {
		line := time.Now().Format("Jan 02 15:04:05") + " kgate: " + s + "\n"
		fmt.Print(line)
		if f != nil {
			f.WriteString(line)
		}
	}

	// ENGINE-ГАРД (k8-план v1.19.4 P1-2, инцидент 25.12: ipk 1.19.3 подменил
	// полевой движок 1.14.11 на 1.14.10): sha/версия /opt/sbin/sing-box против
	// объявленного пина engine.pin. Расхождение = ГРОМКИЙ WARN (stdout →
	// boot.log через S99 + kgate.log через logger — оба канала одним вызовом;
	// v1.19.5 B3: log-once per state — повтор того же mismatch пишет одну
	// строку-повтор, не полный блок) + restore-подсказка; туннель НЕ глушим
	// (гард — наблюдаемость, не kill-switch). Бэкап refresh-ится при
	// совпадении с пином (restore-источник).
	d.engineGuardBoot(logger)

	// capacity (v1.18.8): мягкий лимит кучи САМОГО демона — debug.SetMemoryLimit
	// из limits.memory_mb. Это точка «демон стартует себя»: работает при любом
	// старте `kgate serve` (S99, ручной запуск, Entware-обёртка без экспорта
	// env), GOMEMLIMIT-переменная при этом не обязательна. 0 = off — вызова
	// нет, поведение легаси (internal/model/limits.go).
	if b := d.cfg.MemoryLimitBytes(); b > 0 {
		debug.SetMemoryLimit(b)
		logger(fmt.Sprintf("memory limit: %dMiB (debug.SetMemoryLimit; движку — GOMEMLIMIT в cmd.Env, limits.memory_mb)", d.cfg.Limits.MemoryMB))
	}
	// anti-thrash guard (v1.19.0 leg-4, memguard.go): boot-замер — status
	// mem/heap_mb честен с первого опроса; дальше тик обновляет (п.4a).
	d.memGuardTick(logger)

	// once at startup: clear foreign processes and take ownership of the stack
	d.mgr.killAll()
	// сироты sh-деревьев прошлого процесса (рестарт посреди wedged вызова):
	// валидированный групповой kill по журналу — ДО первого тика (sh_ledger.go)
	shLedgerSweep(logger)
	// E6-F1 (KN-1810): boot-capture штампа self-stop — окно S99kgate stop
	// закрывается стартом этого демона (штамп снимается), свежесть помнит
	// bootAutoup для ГРОМКОЙ remedy-строки при уведенном intent=down. До
	// первого supervisor-тика и до спавна autoup-горутины.
	d.consumeSelfStopAtBoot(logger)
	d.warnPlaceholders(logger)
	logger("supervisor: принял стек (sing-box)")
	// DNS health monitor (kgate-015) стартует ДО tunTick: первый раунд идёт в
	// фоне, к следующим тикам генератор уже видит healthy-подмножество
	d.dnsHealthStart(logger)
	// tun data-path (ADR-0002 п.5/6/14): пересборка конфига и цепочек ДО
	// старта движка (первый тик не рестартует свежеподнятый sing-box).
	// Легаси (tun-секции нет) — no-op, поведение байт-в-байт как сегодня.
	// v1.18.5: до первого рендера найти живой не-VPN интерфейс. Проба вне tickMu.
	d.ruLog = logger
	d.ruDirectArm()
	d.refreshRUDirect(logger)
	d.tunTick(logger)
	d.mgr.ensure()
	// dns.aaaa: deny (1.11.0): фильтр стартует ДО iptablesApply — REDIRECT-цель
	// обязана уже слушать, иначе окно с DNS-чёрной дырой на LAN.
	// auto держит deny-форму спящим режимом (aaaaDenyForm — ADR-0002 п.4).
	d.dnsFilterStart(logger)
	dnsOut := d.iptablesApply()
	if iptablesApplyFailed(dnsOut) {
		// ADR-0002 п.8 + каскад P1: отказ iptables-вербов громкий, не глушится
		// (ERR-префикс sh ИЛИ маркер KGATE_FAIL мутирующего верба)
		logger("supervisor: dns-rules ОШИБКА применения: " + firstLine(dnsOut))
	}
	if err := d.relayListen(d.cfg.Daemon.RelayListen, d.cfg.Daemon.RelayUpstream); err != nil {
		logger("relay: ОШИБКА " + err.Error())
	} else {
		logger("relay: слушаю " + d.cfg.Daemon.RelayListen + " -> " + d.cfg.Daemon.RelayUpstream + " (толерантный socks: замена xray)")
	}
	if iptablesApplyFailed(dnsOut) {
		logger("supervisor: dns-rules НЕ применены (см. ОШИБКУ выше)")
	} else {
		logger("supervisor: dns-rules применены")
	}

	// ADR-0002 п.5-6 (kgate-008): route-engine tun data-path — apply при
	// старте + пересборка (тик + netlink NEWADDR); tun.segments пуст =
	// downgrade-режим (снятие артефактов, каскад P1).
	d.routesStart(logger, model.Dur(d.cfg.Daemon.Interval, 15*time.Second))

	// boot-drift привязок (K7-B, улика Т-3: биндинги, не пережившие ребут,
	// молчали до первого деплоя): read-only доклад дрейфа через ЕДИНУЮ
	// матрицу авторазрешения с deploy (bindings.DefaultResolutions) —
	// U4 виден сразу в логе загрузки, решения НЕ применяются здесь
	// (restore-вербы — домен deploy с таблицей и оператором).
	d.bootPolicyDrift(logger)

	if d.proxyUnavailable() {
		logger("stack: Proxy0 недоступен (ndm-компонент «Клиент прокси» не установлен?) — режим FALLBACK: tcp выбранных устройств → REDIRECT :1081 (kgate policy set device … VPN)")
		d.stackModeEnter(true, logger) // К7-A: ДЕГРАДАЦИЯ громко + поле stack_since (эпизод 25.12: fallback-вступление жило молча)
		d.fallbackApply(logger)
	} else {
		d.stackModeEnter(false, logger) // база режима: поле stack_since честно с бута
	}

	// graceful shutdown (1.11.0 + каскад P2, Code-F3): SIGTERM/SIGINT
	// (S99kgate stop, deploy) — вернуть SBREDIRECT к direct-DNAT ДО выхода,
	// чтобы LAN DNS не умер вместе с демоном (второй рубеж — shell-фолбэк в
	// S99kgate на kill -9). Proxy0 глушит сам S99kgate до kill — здесь не
	// дублируем. stopping+tickMu: тик не мутирует iptables после сигнала —
	// restore идёт ПОСЛЕ останова тика.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		s := <-sigCh
		logger("supervisor: сигнал " + s.String() + " — восстанавливаю direct-DNAT и выхожу")
		d.gracefulRestore(logger)
		os.Exit(0)
	}()

	// Веб-панель: тот же процесс, только TLS-листенер (никаких дочерних
	// процессов/pty). Включена ТОЛЬКО при заданном panel.password — fail-safe.
	if d.cfg.Panel.Password == "" {
		logger("panel: выключен (panel.password не задан)")
	} else {
		go func() {
			if err := d.servePanel(logger); err != nil {
				logger("panel: ОШИБКА " + err.Error())
			}
		}()
	}

	// AUTOUP-ГЭП (v1.18.10): стартовый подъём Proxy0 — intent-драйвен, а не
	// flag-драйвен (вынесено из Run() в метод: рестарт-цикл тестируем,
	// boot_autoup_test.go). Поле 23.12 ×2 за историю: после рестарта демона
	// Proxy0 не поднимался сам — undeclared boot_autoup молча гасил горутин.
	go d.bootAutoup(logger)

	// автообновление подписки (v1.17.0): стартирует ДО тикера — первый
	// плановый цикл на первом тике; выключено декларацией = одна строка лога
	d.subscribeRefreshStart(logger)

	// RU-FAILOVER (v1.18.4): старт ПОСЛЕ стартового tunTick и запуска тикера —
	// флип-ререндер всегда сериализуется tickMu против живого reconciler-цикла
	// (легаси tun-секции нет = не стартует, поведение байт-в-байт).
	d.ruFailoverStart(logger)

	// DNS-FAILOVER (dns_failover.go): та же дисциплина — старт после
	// dnsHealthStart и движка; детур-DNS не заведён = не стартует.
	d.dnsFailoverStart(logger)

	// KGATE/P33 (ks_watch.go): лёгкий контур presence-вотчера KILLSWITCH —
	// после стартового tunTick (baseline строится на уже применённых цепях);
	// легаси (tun-секции нет) = не стартует, поведение байт-в-байт.
	d.ksWatchStart(logger)

	interval := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
	tick := time.NewTicker(interval)
	go func() {
		d.syncServerPin(logger) // pin мог устареть за время простоя
		for range tick.C {
			d.supervisorTick(logger)
		}
	}()

	err := d.serveAPI(logger)
	tick.Stop()
	return err
}

// dnsFilterStart — старт DNS-фильтра при старте демона (до iptablesApply —
// REDIRECT-цель обязана уже слушать, иначе окно с DNS-чёрной дырой на LAN).
// auto держит deny-форму спящим режимом (aaaaDenyForm — ADR-0002 п.4).
func (d *Daemon) dnsFilterStart(logger func(string)) {
	if !d.aaaaDenyForm() {
		return
	}
	f, err := startDNSFilter(d.cfg.Daemon.DNSFilterListen, dnsUpstreamAddr)
	if err != nil {
		d.dnsFilterStore(nil)
		if !d.dnsFWarned {
			logger("dnsfilter: ОШИБКА bind " + d.cfg.Daemon.DNSFilterListen + ": " + err.Error() + " — REDIRECT не включаю, LAN DNS идёт напрямую (direct-DNAT, fail-open)")
			d.dnsFWarned = true
		}
		return
	}
	d.dnsFilterStore(f)
	d.dnsFWarned = false
	logger("dnsfilter: слушаю " + d.cfg.Daemon.DNSFilterListen + " -> " + dnsUpstreamAddr + " (dns.aaaa: deny — AAAA отдаётся пустым NOERROR, LAN+loopback)")
}

// dnsFilterTick — тик-ветка dns.aaaa: deny (1.11.0): фильтр умер
// (accept/bind fatal) — поднять заново и переприменить цепочку. Тихий лог
// между сменами состояния. Отказ apply — громкий (каскад P3: ERR-лог ветки
// восстановления; раньше вывод apply игнорировался молча).
func (d *Daemon) dnsFilterTick(logger func(string)) {
	if !d.aaaaDenyForm() {
		return
	}
	if f := d.dnsFilterLoad(); f.alive() {
		return
	}
	if f, err := startDNSFilter(d.cfg.Daemon.DNSFilterListen, dnsUpstreamAddr); err == nil {
		d.dnsFilterStore(f)
		if d.dnsFWarned {
			logger("dnsfilter: восстановлен на " + d.cfg.Daemon.DNSFilterListen)
			d.dnsFWarned = false
		}
		if out := d.iptablesApply(); iptablesApplyFailed(out) {
			logger("dnsfilter: apply цепочки после восстановления ОШИБКА: " + firstLine(out))
		}
	} else if !d.dnsFWarned {
		logger("dnsfilter: перезапуск не удался: " + err.Error() + " — chain в direct-DNAT")
		d.dnsFWarned = true
		if out := d.iptablesApplyDirect(); iptablesApplyFailed(out) {
			logger("dnsfilter: direct-форма цепочки ОШИБКА: " + firstLine(out))
		}
	}
}

// supervisorTick — тело супервизорного тика (извлечено из горутины Run,
// каскад P2 Code-F3): под tickMu и только при stopping=false — сигнал
// завершения гарантирует, что ПОСЛЕ gracefulRestore тик мутаций не делает.
func (d *Daemon) supervisorTick(logger func(string)) {
	d.tickMu.Lock()
	defer d.tickMu.Unlock()
	if d.stopping.Load() {
		return // сигнал завершения получен: тик мутаций больше не делает
	}
	d.ndmBr.rearmTick() // новое окно бюджета ndm-вызовов (ndm_budget.go)
	// Штамп живости тика — fact для nil-safe проекции «supervisor» в
	// /api/v1/verify (G5-3, волна G нога D). Пишется под tickMu, там же
	// читается — отдельного лока нет.
	d.lastSupTick = time.Now()
	for _, l := range d.mgr.ensure() {
		logger("supervisor: " + l)
	}
	d.flapSelfHeal(logger)
	d.rideThroughTick(logger)       // ride-through (v1.18.9 б1): гарантия закрытия окна рестарта (файл + Proxy0 up + egress-green гейт H4 v1.19.8)
	d.deadEgressTick(logger)        // H3 (v1.19.8): dead-egress детект/деградация/возврат — только main/Proxy0 (intent+toggle), привязки/цепи не трогаются
	d.reinstallSurvivorTick(logger) // survivor-гард окна reinstall (ADR-0005 P3): TTL-истечение штампа → локальный откат к blue (single-shot, detached)
	d.syncServerPin(logger)
	if d.proxyUnavailable() {
		d.fallbackApply(logger)        // DHCP-смены IP устройств — пересборка цепочки
		d.stackModeEnter(true, logger) // К7-A: вступление в FALLBACK громко, один раз на переход
	} else {
		d.stackModeLeave(logger) // К7-A: автоповышение из FALLBACK после поднятия туннеля (громко; легаси — снятие KGATE_FB)
	}
	if !d.iptablesOK() {
		logger("supervisor: dns-rules снесены — восстанавливаю")
		if out := d.iptablesApply(); iptablesApplyFailed(out) {
			logger("supervisor: dns-rules ОШИБКА восстановления: " + firstLine(out))
		}
	}
	d.relayAssertTick(logger) // loopback-ассерт релея каждый тик (ADR-0002 п.8)
	d.relayHealthTick(logger) // живость relay-слушателя: смерть → переподнятие (тикет 358c19ff)
	d.rotateLogTick(logger)   // гигиена лога: порог размера → цепь .1/.2 (v1.19.0 leg-4; поле 16.12)
	d.memGuardTick(logger)    // anti-thrash guard: HeapInuse против лимита (п.4a, memguard.go)
	d.conntrackTick(logger)   // conntrack-observability: read-only count/max + пороги (v1.19.0 п.2, conntrack_obs.go)
	d.gcOscStateTick(logger)  // OSC: GC просроченных osc-state-артефактов (TL §8.7 — ручного osc gc нет)
	// коалесинг reconfig-рестартов (v1.19.0 leg-1, п.3c): ДО tunTick —
	// флуш закрывает накопленное окно, тик ниже может заявить новый pending.
	d.reconfigRecycleTick(logger)
	d.tunTick(logger) // reconciler tun data-path (легаси — downgrade-путь route-engine)
	d.dnsFilterTick(logger)
	d.subscribeRefreshTick(logger) // автообновление подписки (v1.17.0) — последним: apply видит конфиг после reconciler'ов
}

// logRotateKeepBytes — хвост лога, пережидающий ротацию (поле 16.12: порог
// 50MB → последние 10MB; повышенный порог доли не несёт — хвост нужен для
// диагноза инцидента, не для архива).
const logRotateKeepBytes int64 = 10 << 20

// logRotateCopies — глубина цепи поколений .1/.2 (v1.19.0 leg-4, п.4d;
// значения в протоколе не было — фиксировано ногой, TL сверит): при
// дефолтном пороге log_max_mb=50 потолок одного лога = 50 + 2×10 = 70МБ вместо
// неограниченного роста (поле: singbox.log 751МБ). Два поколения перекрывают
// два инцидентных окна подряд; нижняя граница knobs (12МБ) даёт 32МБ. Новый
// knob не вводим — архком: обязательных новых knobs в батче нет (acf5144d,
// п.4/semver-обоснование 1.18.12).
const logRotateCopies = 2

// rotateLogTick — bounded-ротация СОБСТВЕННЫХ логов продукта на ТИКАХ
// супервизора (не отдельная горутина — тот же цикл, что и весь self-heal):
// порог log_max_mb → сдвиг цепи поколений .1/.2 (logRotateCopies), текущий
// файл усекается до нуля, его хвост (keep байт) уезжает в .1.
//
// Контур — ВСЕ продуктовые sinks (v1.19.0 leg-4, протокол п.4d): kgate.log
// (писатели — O_APPEND-фд демона: logger и построчные открытия релея) И лог
// движка singbox.log из procManager (писатель — sing-box, унаследовавший
// O_APPEND-fd при spawn: поле 23.12 — singbox.log разросся до 751МБ именно
// потому, что ротация знала только про kgate.log; карточка c1b97885).
// rename текущего файла недопустим — оторвал бы держателей fd (паттерн
// 16.12), поэтому copy(хвост)+truncate(0): inode текущего файла сохранён,
// O_APPEND пишет от нового конца.
//
// Рестарт-совместимость: состояние цепи — имена файлов на диске (.1/.2),
// НЕ память: ротация продолжает работать после рестарта демона. Легаси
// singbox.log.old (ручная полевая гигиена) продуктом не трогается —
// имена цепи с ним не пересекаются; удаление/сжатие .old — линия деплоя/SRE
// (решение архкома acf5144d, п.4).
func (d *Daemon) rotateLogTick(logger func(string)) {
	if d.cfg.Daemon.LogMaxMB <= 0 {
		return // log_max_mb < 0 — ротация сознательно выключена владельцем
	}
	keep := d.logRotateKeep
	if keep <= 0 {
		keep = logRotateKeepBytes
	}
	threshold := int64(d.cfg.Daemon.LogMaxMB) << 20
	for _, path := range d.productLogPaths() {
		st, err := os.Stat(path)
		if err != nil {
			continue // лог ещё не создан — нечего ротировать (тихо, как прежде)
		}
		// size <= keep: поколения создавать нечего (весь файл — уже хвост).
		// При заниженном пороге (< keep) файл ограничивается сверху keep'ом,
		// а не порогом — honesty прежде точности маленьких порогов.
		if st.Size() < threshold || st.Size() <= keep {
			continue
		}
		if err := rotateLogCopies(path, keep); err != nil {
			logger("logrotate: ОШИБКА " + path + ": " + err.Error())
			continue // следующий sink ротируем: ошибка одного лога не глушит гигиену остальных
		}
		logger(fmt.Sprintf("logrotate: %s %.0fMB → хвост %dMB в .1, цепь сдвинута (.1→.2, %d поколений; порог %dMB превышен, inode писателя сохранён)",
			path, float64(st.Size())/(1<<20), keep>>20, logRotateCopies, d.cfg.Daemon.LogMaxMB))
	}
}

// productLogPaths — sinks собственных логов продукта, подлежащие капу:
// лог демона + логи управляемых процессов (singbox.log). nil-safe: тестовые
// демоны без New() (mgr == nil) дают только лог демона; пустые пути
// отфильтрованы (легаси-конфиг без секции daemon не плодит Stat по "").
func (d *Daemon) productLogPaths() []string {
	procs := 0
	if d.mgr != nil {
		procs = len(d.mgr.procs)
	}
	paths := make([]string, 0, 1+procs)
	if d.cfg.Daemon.Log != "" {
		paths = append(paths, d.cfg.Daemon.Log)
	}
	if d.mgr != nil {
		for _, p := range d.mgr.procs {
			if p.logfile != "" && p.logfile != d.cfg.Daemon.Log {
				paths = append(paths, p.logfile)
			}
		}
	}
	return paths
}

// rotateLogCopies — один сдвиг цепи поколений path.1/path.2 (logRotateCopies
// слотов): старое .2 сносится, .1 переезжает в .2, хвост текущего файла
// (keep байт) пишется в .1, текущий усекается до нуля. Окно между копией
// и truncate может съесть строку (O_APPEND-писатель влез в хвост копии) —
// приемлемая цена против 751МБ/мес; события ротации редки (раз на порог).
// Отказ чтения хвоста — truncate НЕ выполняется (полушагом историю не
// теряем); отказ записи .1 — цепь уже сдвинута, текущий цел, следующий тик
// повторит (logrotate: ОШИБКА громкая).
func rotateLogCopies(path string, keep int64) error {
	tail, err := readLogTail(path, keep)
	if err != nil {
		return err
	}
	if err := os.Remove(path + ".2"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(path+".1", path+".2"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(path+".1", tail, 0644); err != nil {
		return err
	}
	return os.Truncate(path, 0)
}

// readLogTail — последние keep байт файла (весь файл, если короче keep).
func readLogTail(path string, keep int64) ([]byte, error) {
	f, err := os.Open(path) // файл существует — см. Stat в rotateLogTick
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size > keep {
		if _, err := f.Seek(size-keep, io.SeekStart); err != nil {
			return nil, err
		}
		size = keep
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, err
	}
	return b, nil
}

// verifySupervisor — ensure() для /api/v1/verify. ensure мутирует proc-поля
// (deferLoggedFor, backoff, fastDeaths, nextRetryAt), которыми одновременно
// крутит supervisorTick под tickMu — HTTP-горутина с голым ensure() = data
// race на параллельных verify+тик (волна 3 P3). Тот же tickMu, тот же
// сериализованный кузов, что у тика.
//
// G5-3 (волна G, нога D; ночная находка v1.19.6): при здоровом стеке
// ensure даёт пустой отчёт → JSON «"supervisor": null» → клиентский
// pretty() печатал поле как «supervisor: <nil>» — нечитаемая проекция при
// живых тиках. Отчёт теперь ВСЕГДА непустой: факты ensure + nil-safe
// вердикт по фактическому состоянию тика (штамп lastSupTick пишется/читается
// под тем же tickMu — волна 4 P3 дискредитации «статус без lock» не
// открываем). Формы строк ensure не тронуты.
func (d *Daemon) verifySupervisor() []string {
	d.tickMu.Lock()
	defer d.tickMu.Unlock()
	var rep []string
	if d.mgr != nil { // nil-safe: тестовые Daemon'ы без менеджера процессов
		rep = d.mgr.ensure()
	}
	return supervisorVerdict(rep, d.lastSupTick, d.tickInterval())
}

// tickInterval — фактический ритм супервизора (тот же model.Dur-дефолт, что
// у Run-тиккера); nil-cfg (тестовые Daemon'ы без конфига) — прод-дефолт.
func (d *Daemon) tickInterval() time.Duration {
	if d.cfg == nil {
		return supervisorTickDefault
	}
	return model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
}

// supervisorVerdict — чистая функция проекции (шов таблицчных тестов G5-3):
// пустой ensure-отчёт ≠ тишина: « ticking» подтверждается штампом тика.
// lastSupTick stale (> 3× интервала) — громкая строка: пустой отчёт тогда
// следствие мёртвого тик-лупа, а не здоровья стека.
func supervisorVerdict(rep []string, lastTick time.Time, interval time.Duration) []string {
	if len(rep) > 0 {
		return rep
	}
	if lastTick.IsZero() {
		return []string{"ok: ensure — нечего докладывать (первый тик супервизора с бута ещё не был; старт/autoup-окно)"}
	}
	age := time.Since(lastTick).Round(time.Second)
	if interval > 0 && age > 3*interval {
		return []string{"ГРОМКО: тики супервизора не обновлялись " + age.String() +
			" (интервал " + interval.String() + ") — пустой отчёт ensure не от здоровья, а от мёртвого тик-лупа; S99kgate restart, разбор: kgate logs"}
	}
	return []string{"ok: все процессы живы, ensure нечего докладывать (тик " + age.String() + " назад; интервал " + interval.String() + ")"}
}

// gracefulRestore — единый путь SIGTERM/SIGINT (1.11.0 + каскад P2 Code-F3):
// stopping останавливает МУТАЦИИ тика (текущий тик дожидается под tickMu),
// затем восстановление direct-формы — финальное состояние iptables после
// сигнала = direct-DNAT, независимо от того, где застал сигнал тик.
func (d *Daemon) gracefulRestore(logger func(string)) {
	d.stopping.Store(true)
	d.tickMu.Lock() // дождаться завершения текущего тика; новые тики выходят по stopping
	d.tickMu.Unlock()
	// C8 (W4q-2): таймер отложенной сверки quiet-skip снимается ЯВНО (тот же
	// шов, что у вооружения — под quietRecheckMu): выстрел в зазоре сигнала и
	// os.Exit печатал remedy-строку внутри gracefulRestore; инвэйл-выстрел
	// гасит stopping-гейт quietRecheckFire.
	// C9 (design P3-1в): возврат = «pending-таймер был и снят» — озвучивается
	// в shutdown-логе; false здесь также означает «выстрел в полёте», печать
	// гасит re-check stopping в quietRecheckFire/замыкании (P3-1а), не этот вызов.
	if d.quietRecheckHalt() {
		logger("autoup: при остановке снят таймер отложенной сверки quiet-skip")
	}
	// route-engine: stopping-гейт + mu-wait (волна 2 P3) — in-flight rebuild
	// отменяется/завершается ДО restore; после Stop новые apply невозможны,
	// SIGTERM посреди rebuild не укладывает правила 7850/7900/8000 после
	// restore.
	if e := d.routeEng; e != nil {
		e.Stop()
	}
	// kgate-015: монитор останавливаем; идущий раунд доезжает естественно.
	// name-servers НЕ откатываем: последний healthy-набор продолжает
	// резолвить, health-свертки runtime-only (flash не сохраняется) —
	// после ребута роутер возвращается к deploy-базе (ndm-commands.sh).
	if d.dnsH != nil {
		d.dnsH.stop()
	}
	// RU-FAILOVER (v1.18.4): монитор останавливаем; ререндер после stopping
	// отсечён гейтом ruRerender (состояние re-деривится пробами — откат не
	// нужен, RU-ось рендерится из живого стейта при следующем старте).
	if d.ruFO != nil {
		d.ruFO.stop()
		d.dnsFO.stop() // nil-safe: DNS-FAILOVER не заведён — no-op
	}
	if f := d.dnsFilterLoad(); f != nil {
		f.stop()
	}
	// KGATE/P33: контур вотчера гасится ДО снятия цепочек (stopping-гейт +
	// tickMu-wait выше уже отсекают его мутирующие ветки; close(done)
	// выводит петлю из ожидания) — свип после сигнала не воюет с restore.
	d.ksWatchStop()
	// tun-эпоха: снять KILLSWITCH-цепочки вместе с остальным хозяйством
	// (цепочки переживают смерть демона в iptables — явная уборка обязательна).
	// Волна-Е E1: вердикт — пост-проверкой листингами, не rc скрипта
	// (killswitchRemoveScript идемпотентен, echo в конце всегда rc0;
	// «Directory not empty» при чужом джупе раньше озвучивался успехом —
	// класс «отказ не должен съедаться»). Остаток громкий: он переживёт
	// рестарт, в легаси его снимет подтверждённый downgrade, в tun-режиме
	// перезаложит тик.
	if len(d.cfg.Tun.Segments) > 0 {
		if out := d.shRun(killswitchRemoveScript()); iptablesApplyFailed(out) {
			logger("tun: снятие KILLSWITCH-цепочек не удалось: " + firstLine(out))
		}
		// C1 F-1: вердикт post-проверки — по ЧИТАЕМЫМ семьям (KN без
		// ip6tables не даёт ложного «не подтверждено» из-за мёртвой v6-пробы;
		// полностью нечитаемая проба — молчание, не вердикт)
		if r4, r6, ok4, ok6 := killProbeFamilies(d.shRun(killProbeScript())); ok4 || ok6 {
			if left := killGhostClasses(r4, r6, ok4, ok6); len(left) > 0 {
				logger("tun: снятие KILLSWITCH НЕ подтверждено (остались: " + strings.Join(left, ", ") +
					") — переживут рестарт; downgrade-путь в легаси снимет их подтверждённо, tun-тик перезаложит")
			}
		}
	}
	if out := d.iptablesApplyDirect(); iptablesApplyFailed(out) {
		logger("supervisor: restore direct-DNAT ОШИБКА: " + firstLine(out))
	}
}

// toggleHandler is the /api/v1/toggle endpoint (extracted for tests, wave-1 A3).
// OSC полный круг (фаза-1 К2, osc_toggle.go): PRE (HS + ndm-предполёт, OSC-1)
// → MUT (intent → ride-through → верб) → POST-PV (оси §2, boot-tolerant окно)
// с авто-откатом при регрессии (OSC-3) и громким конвертом (OSC-4). Ответ
// несёт osc (вердикт-строка) + osc_report (рендер конверта; CLI маппит
// ExitCode в rc, TL §8.1 «вердикт асинхронным полем»).
func (d *Daemon) toggleHandler() http.HandlerFunc {
	return postOnly(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			State string `json:"state"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.State != "on" && in.State != "off" {
			http.Error(w, "state: on|off", 400)
			return
		}
		verb := map[string]string{"on": "up", "off": "down"}[in.State]
		oscLog := func(s string) { fmt.Println("kgate: " + s) }
		// GUARD (каскад-ревью, спека §4): вторая мутация при открытом круге
		// (deploy-окно / другой toggle/ policy set) = отказ ДО мутаций —
		// ноль вербов, ноль записей intent/osc-state.
		if !d.beginMutationCircle() {
			logger := oscLog
			logger("toggle: ОТКАЗАН — открыт другой круг мутации (deploy-окно или предыдущий круг не завершён)")
			http.Error(w, "toggle отложен: открыт другой круг мутации (deploy на роутере или предыдущий toggle/policy set ещё идёт) — вторая мутация при открытом окне запрещена (§4); повтори после завершения", http.StatusConflict)
			return
		}
		defer d.endMutationCircle()
		// RUNNING-МАРКЕР (К5-hardening п.4, design F4): круг идёт — ставится
		// сразу после guard'а, ДО pre-flight/мутаций; CLI-таймаут оператора
		// видит osc="running", а не предыдущий вердикт.
		d.setOscRunning()
		// OSC PRE (OSC-1): HS + ndm-предполёт ДО любой записи окна (intent —
		// тоже запись). Отказ = «toggle отложен», ноль мутаций.
		pre, preEgress, perr := d.togglePreflight(oscLog)
		if perr != nil {
			d.restoreLastOsc()
			http.Error(w, perr.Error(), http.StatusInternalServerError)
			return
		}
		// артефакт osc-state — источник отката: пишется ДО мутации
		// (crash-safety, паттерн rideThroughOpen); отказ = отмена до изменений
		if err := d.writeOscState(pre, oscLog); err != nil {
			d.restoreLastOsc()
			http.Error(w, "toggle отложен: osc-state не записан ("+err.Error()+") — откат-источника нет, вслепую не мутациирую (OSC-1)", http.StatusInternalServerError)
			return
		}
		// operator intent file: the ONLY off-switch the self-heal respects
		// (kgate-1.4.6). /opt/etc/kgate survives reboots without ndm save.
		// Written BEFORE d.toggle: flapSelfHeal (15s tick) reads this file —
		// writing after the toggle raced the tick (a "down" click could be
		// re-raised before the intent landed). Readers expect the literal
		// verb ("up"/"down"), not the API state word (kgate.init, ndmc-shim,
		// intentDown all compare against "down").
		if err := os.WriteFile(d.intentFile(), []byte(verb+"\n"), 0644); err != nil {
			// wave-2 F4: the off-switch contract requires the intent to land
			// BEFORE the mutation — a failed write must abort the toggle
			// entirely (no ndmc call, no 200): an unrecorded "down" would be
			// re-raised by flapSelfHeal while the client saw success.
			d.clearOscState("toggle", oscLog)
			d.restoreLastOsc()
			fmt.Printf("kgate: intent write FAILED (%s): %v — toggle прерван\n", d.intentFile(), err)
			http.Error(w, fmt.Sprintf("запись intent (%s) не удалась: %v — toggle НЕ выполнен (off-switch не удержится)", d.intentFile(), err), http.StatusInternalServerError)
			return
		}
		// RIDE-THROUGH (v1.18.9 б1): окно открывается ДО опускания интерфейса —
		// VPN-устройства переживают выключение/рестарт на direct. Ошибка окна
		// НЕ блокирует toggle (окно — оптимизация отказоустойчивости). Если
		// сам toggle вниз отклонит ndm (Proxy0 останется up) — открытые зря
		// привязки вернёт rideThroughTick за один тик (Proxy0 up +
		// egress-green → close; H4 v1.19.8).
		if in.State == "off" {
			// v1.19.0 п.6: явный kgate toggle off — оператор забирает туннель:
			// маркер autoup-failed снимается сразу (PA: маркер живёт до
			// явного toggle off), статусное поле гасится, если up не был
			// достигнут. intent=down уже приземлён выше — лестница/тик
			// уважают его на ближайшем re-check.
			d.autoupOperatorOff(func(s string) { fmt.Println("kgate: " + s) })
			rtLog := func(s string) { fmt.Println("kgate: " + s) }
			if err := d.rideThroughOpen(rtLog); err != nil {
				fmt.Printf("kgate: ride-through НЕ ОТКРЫТ (%v) — toggle продолжается (VPN-устройства в окне останутся без пути)\n", err)
			}
		}
		out := d.toggle(verb)
		d.markSelfToggle()
		if ndmcFailed(out) {
			// intent is already persisted (the off-switch holds); the response
			// must surface the ndmc rejection, not fake success (wave-1 C4).
			// Круг завершён без PV (верб отклонён — состояние не тронуто):
			// артефакт снят, вердикт osc не выставляется (500 несёт причину).
			d.clearOscState("toggle", oscLog)
			d.restoreLastOsc()
			http.Error(w, "ndmc отклонил toggle: "+strings.TrimSpace(out), http.StatusInternalServerError)
			return
		}
		// RIDE-THROUGH: туннель поднялся — захваченные привязки возвращаются
		// сразу; при провале (ndmc-клин) файл остаётся, тик повторит.
		// H4 (v1.19.8, инцидент 30.12): возврат — по egress-green, НЕ по
		// admin-up: красная проба = мёртвый туннель, устройства честно
		// остаются на direct (окно живёт, rideThroughTick закроет зелёной
		// пробой). Вердикта нет (seam nil/адрес пуст) — легаси-закрытие.
		if in.State == "on" {
			rtLog := func(s string) { fmt.Println("kgate: " + s) }
			if d.egressConfirmedRed() {
				fmt.Printf("kgate: ride-through: Proxy0 up, но egress-проба красная — возврат привязок ОТЛОЖЕН зелёной пробе (окно живёт, устройства на direct; H4 v1.19.8)\n")
			} else if err := d.rideThroughClose(rtLog); err != nil {
				fmt.Printf("kgate: ride-through закрытие не завершено (%v) — тик повторит при Proxy0 up + egress-green\n", err)
			}
		}
		// OSC POST-PV (оси §2) вместо «sleep 1 + save + sleep 5 + proxyState»:
		// save теперь только после подтверждённой стабильности (урок 24.12),
		// proxy0-поле ответа — из PV-чтения (когерентно с вердиктом).
		env, res := d.togglePostVerify(in.State, verb == "up", pre, preEgress, oscLog)
		d.setLastOsc(env.Verdict)
		d.clearOscState("toggle", oscLog)
		proxyField := d.proxyState()
		for _, ax := range res.Axes {
			if ax.Name == osc.AxisProxy0 {
				proxyField = ax.Detail
			}
		}
		json.NewEncoder(w).Encode(map[string]string{
			"ndmc":       out,
			"proxy0":     proxyField,
			"osc":        env.Verdict.String(),
			"osc_report": env.Render(),
			// К7-A (лег A-2в): честный бюджет круга — клиент ждёт budget+запас,
			// полевой протокол больше не убивает toggle на 120s (rc=143) вслепую
			"osc_budget": toggleOSCBudget().String(),
		})
	})
}

// postOnly enforces the mutate method discipline (wave-2 F10): non-POST gets
// 405 + Allow before the handler body runs, so a GET (link-preview/crawler)
// can never fire a mutation. Mirrors the policy mutate() wrapper.
func postOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "метод "+r.Method+" запрещён: endpoint мутирует — используй POST", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

// HealthSnapshotResponse — ответ GET /api/v1/health-snapshot (OSC срез К1):
// версия схемы + снапшот §1.1. Порядок полей — часть контракта.
type HealthSnapshotResponse struct {
	Schema   string       `json:"schema"`
	Snapshot osc.Snapshot `json:"snapshot"`
}

// healthSnapshotHandler is the /api/v1/health-snapshot endpoint (extracted
// for tests, паттерн toggleHandler). Read-only: гвард только методный —
// не-GET получает 405 + Allow (прецедент postOnly); снапшот держит дисциплину
// status() — кэш мониторов, ноль живых DNS-проб.
func (d *Daemon) healthSnapshotHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "метод "+r.Method+" запрещён: endpoint read-only — используй GET", http.StatusMethodNotAllowed)
			return
		}
		json.NewEncoder(w).Encode(HealthSnapshotResponse{
			Schema:   osc.SnapshotSchema,
			Snapshot: d.snapshotHealth("api", time.Now()),
		})
	}
}

// ---- mTLS API ----

func (d *Daemon) serveAPI(logger func(string)) error {
	ca, err := os.ReadFile(d.cfg.Daemon.WebRoot + "/ca.crt")
	if err != nil {
		return fmt.Errorf("ca.crt: %w (сначала kgate apply — он разложит сертификаты)", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	cert, err := tls.LoadX509KeyPair(d.cfg.Daemon.WebRoot+"/server.crt", d.cfg.Daemon.WebRoot+"/server.key")
	if err != nil {
		return fmt.Errorf("server cert: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(d.status())
	})
	// OSC фаза-1 (срез К1): health-снапшот §1.1 — read-only, без мутаций и
	// без артефакта (cmd="api" отличает снапшоты наблюдения от командных).
	mux.HandleFunc("/api/v1/health-snapshot", d.healthSnapshotHandler())
	mux.Handle("/api/v1/toggle", postOnly(d.toggleHandler()))
	mux.HandleFunc("/api/v1/ru", func(w http.ResponseWriter, r *http.Request) {
		d.handleRU(w, r, logger)
	})
	mux.HandleFunc("/api/v1/ruexit", postOnly(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Mode string `json:"mode"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Mode != "global" && in.Mode != "rule" {
			http.Error(w, "mode: global|rule", 400)
			return
		}
		if err := d.setClashMode(in.Mode); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"mode": d.clashMode()})
	}))
	mux.HandleFunc("/api/v1/verify", func(w http.ResponseWriter, r *http.Request) {
		rep := d.verifySupervisor() // под tickMu (волна 3 P3): ensure мутирует proc-поля тика
		json.NewEncoder(w).Encode(map[string]any{"status": d.status(), "supervisor": rep})
	})
	mux.HandleFunc("/api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		// follow-протокол (C4b): размер файла в заголовке ДО тела — клиент
		// ведёт byte-offset следующего опроса (динамическая ротация .log
		// исключена на лету: X-Kgate-Log-Size приходит с каждым ответом).
		body := d.logsAPI(r.URL.Query(), w.Header())
		fmt.Fprint(w, body)
	})
	// C4b (вишлист №9): ручной цикл релея — рестарт accept-листенера БЕЗ
	// рестарта демона; сессии не рвутся (relay_api.go).
	mux.Handle("/api/v1/relay/restart", postOnly(func(w http.ResponseWriter, r *http.Request) {
		rep, err := d.relayRestart(func(s string) { fmt.Println("kgate: " + s) })
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(rep)
	}))
	d.registerDNSHandlers(mux, logger) // C4b (вишлист №4/№7): dns view/probe/hosts — dnsapi.go
	mux.HandleFunc("/api/v1/reboot", postOnly(func(w http.ResponseWriter, r *http.Request) {
		// СОЗНАТЕЛЬНО мимо шлюза d.ndm() (breaker/budget, ndm_budget.go):
		// перезагрузка не должна откладываться брейкером — при открытом окне
		// backoff или исчерпанном бюджете операторский reboot обязан
		// исполниться. НЕ «унифицировать» через d.ndm(): sentinel брейкера
		// съест вызов, а handler всё равно дойдёт до os.Exit(0) — демон
		// перезапустится, роутер НЕТ (тихий restart-loop без ребута). Форма
		// вызова запинена: TestAPIReboot_NdmcBypassPin (source-scan).
		out := d.ndmc("system reboot")
		if ndmcFailed(out) {
			// Аудит контрактов 1.19.6 P2: ndmc отклонил reboot («system
			// failed»/ERR) — роутер НЕ ребутается, и os.Exit здесь уронил бы
			// демон без перезагрузки роутера (тихий рестарт-loop на ровном
			// месте). 500 уходит ДО sleep/exit: клиент честно видит отказ
			// (apiAssertOK → rc≠0), демон остаётся жив; прецедент — wave-1 C4
			// toggle-500. Форма запинена TestAPIReboot_NdmcFail500Pin.
			http.Error(w, "ndmc отклонил reboot: "+strings.TrimSpace(out), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"ndmc": out})
		time.Sleep(time.Second)
		os.Exit(0)
	}))
	d.registerPolicyHandlers(mux, logger)

	srv := &http.Server{Addr: d.cfg.Daemon.APIListen, Handler: mux, TLSConfig: tlsCfg,
		ReadHeaderTimeout: 5 * time.Second}
	logger("api: mTLS listener " + d.cfg.Daemon.APIListen)
	return srv.ListenAndServeTLS(d.cfg.Daemon.WebRoot+"/server.crt", d.cfg.Daemon.WebRoot+"/server.key")
}
