// Route-engine супервизора для tun data-path (ADR-0002 п. 5–6, kgate-008).
//
// Управляет ip-rule/таблицами per-семейство per-сегмент ЧЕРЕЗ ТРАНСПОРТ
// (kgate-017: interface routeTransport, routes_transport.go; дефолт — netlink,
// netlinkTransport — github.com/vishvananda/netlink, чистый Go без ip-бинаря;
// легаси sh-вербы /opt/sbin/ip — shTransport, лаба с mock-ip):
//
//	7850: from <subnet> to <subnet> lookup main   — LAN↔LAN, роутер, ndnproxy
//	7900: from <subnet> lookup 5401 (v4) / 5403 (v6) — TUN: default dev utkg
//	8000: from <subnet> lookup 5402 (v4) / 5404 (v6) — fail-closed unreachable
//	      (kill_switch: backup → ndm-таблица 16387 ISP вместо unreachable)
//
// Таблицы 5401–5404 — собственность kgate; ndm их не трогает. Приоритеты
// ниже ndm-mark 100–105 → per-device NO-VPN работает без изменений. v6-нога
// (таблица 5403) ставится только при EffectiveIPv6(segment) == tunnel —
// дефолтный глобальный block оставляет спящую семантику ADR-0002 п. 12
// («до активации v6-нога не ставится»), v6 при этом fail-closed unreachable.
//
// Дисциплина пересборки: desired-state вычисляется из ТЕКУЩЕГО состояния
// (подсети сегментов читаются живьём — PD ротируется), свёрка с live-правилами
// идемпотентна: повторный apply = 0 вербов. Триггеры: apply при старте, тик
// супервизора (drift-backstop), netlink NEWADDR/DELADDR (PD-ротация — до ≤5 с).
//
// Деградация: tun-интерфейс utkg создаёт sing-box (kgate-009 config-gen);
// пока его нет — правила не ставятся, громкий log-once, статус демона чистый
// (не crash). Легаси-конфиг (tun.segments пуст) — полный zero-op.
//
// Discovery для kill-слоя (b) (kgate-014, ADR-0002 п.6b): discoverNdmMarks
// (fwmark-правила ndm-политик 100–105, оба семейства) и discoverWanIface
// (main default route) поставляют на каждый тик данные для kill-REJECT
// WAN-egress в security_chains.go — правила ndm и ISP-интерфейс статически
// неизвестны, читается живое состояние через netlink (kgate-017; поле-факт:
// fwmark 0xffffaaa/0xffffaab/0xffffaac → таблицы ndm 4096/4098/4100) —
// fail-closed: пустой результат → пустое исключение + WARN, не догадка.
//
// Выход из tun data-path — двухчастный откат (kgate-017): маршруты/таблицы
// снимает движковая netlink-очистка (RouteRollback, CLI `kgate routes
// rollback`), sh-скрипт-генератор (rollbackScript) ведёт только не-netlink
// хвост (kill-цепочки iptables, sing-box swap, ndmc, DNS); на SIGTERM правила
// НЕ снимаются (рестарт демона не должен рвать маршрутизацию).
package daemon

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"kgate/internal/model"
	"kgate/internal/policy"
)

const (
	// tunIface — tun-интерфейс sing-box (kgate-009 config-gen, ADR-0002 п. 5).
	tunIface = "utkg"
	// envIPBin — конфигурируемый путь ip (sh-транспорт: лаба с mock-ndmc/
	// mock-ip; ADR-0002 фактура: прод-путь /opt/sbin/ip из Entware).
	envIPBin     = "KGATE_DAEMON_IP_BIN"
	ipBinDefault = "/opt/sbin/ip"
	// envTransport — выбор транспорта route-engine (kgate-017): "sh" —
	// легаси-вербы /opt/sbin/ip (лаба с mock-ip), дефолт (пусто/прочее) —
	// netlinkTransport: поле 16.12 показало, что Entware busybox ip не умеет
	// table-семантику вовсе.
	envTransport = "KGATE_DAEMON_TRANSPORT"
)

// Приоритеты и таблицы kgate (ADR-0002 п. 5, «к п. 5»). Приоритеты НИЖЕ
// ndm-mark 100–105 и выше main (32766); диапазон 7850/7900/8000 — эксклюзивная
// собственность kgate: sweep снимает с этих приоритетов всё чужое/устаревшее.
// 96/97 (v1.18.9, routes_exit.go) — НАД ndm-марками (живое поле 22.12: ndm
// на 100/101/1150–1153; диапазон 1–99 пуст) — единственный способ провести
// exit-устройство в tun-in мимо ndm-политики; тоже собственность kgate.
const (
	prefLAN   = 7850 // from S to S → main
	prefTun   = 7900 // from S → 5401/5403
	prefBlock = 8000 // from S → 5402/5404 (strict) | 16387 (backup)

	prefExitLAN = 96 // exit-устройство: from IP/32 to subnet → main (LAN мимо tun)
	prefExitTun = 97 // exit-устройство: from IP/32 → 5401 (tun-in, src сохраняется)

	tblMain = "main"

	// Таблицы kgate: 5401 TUN v4, 5402 BLOCK v4 (unreachable), 5403 TUN v6,
	// 5404 BLOCK v6. 16387 — ndm-таблица ISP (kill_switch: backup).
	tblTunV4     = "5401"
	tblBlockV4   = "5402"
	tblTunV6     = "5403"
	tblBlockV6   = "5404"
	tblISPBackup = "16387"
)

// ourPrefs — приоритеты, которые engine считает своими и свипает.
var ourPrefs = map[int]bool{prefLAN: true, prefTun: true, prefBlock: true, prefExitLAN: true, prefExitTun: true}

// routeFamily — семейство правил/маршрутов; v6 вербы несут флаг -6.
type routeFamily int

const (
	famV4 routeFamily = iota
	famV6
)

func (f routeFamily) flag() string {
	if f == famV6 {
		return " -6"
	}
	return ""
}

// routeRule — desired-правило ip-rule. tail() рендерит каноническую форму
// селекторов — ту же, в которую транспорт канонизирует живые правила
// (canonicalRuleTail/canonRouteShow), чтобы идентичность
// (семейство|приоритет|tail) сравнивалась строкой в diffOps.
type routeRule struct {
	fam   routeFamily
	pref  int
	from  string // CIDR подсети сегмента
	to    string // "" = селектора to нет
	table string // tblMain | 5401/5402/5403/5404 | 16387
}

func (r routeRule) tail() string {
	if r.to != "" {
		return "from " + r.from + " to " + r.to + " lookup " + r.table
	}
	return "from " + r.from + " lookup " + r.table
}

func (r routeRule) id() string {
	return strconv.Itoa(int(r.fam)) + "|" + strconv.Itoa(r.pref) + "|" + r.tail()
}

// liveRule — правило из живого состояния (транспорт канонизирует): приоритет +
// селекторный хвост. payload — структурная идентичность для del (netlink:
// *netlink.Rule — чужое правило с fwmark/iif удаляется точной структурой,
// эквивалент дословного повтора хвоста sh-пути).
type liveRule struct {
	fam     routeFamily
	pref    int
	tail    string
	payload any
}

func (l liveRule) id() string {
	return strconv.Itoa(int(l.fam)) + "|" + strconv.Itoa(l.pref) + "|" + l.tail
}

// tableKind — содержимое таблицы kgate: TUN-дефолт через utkg либо BLOCK
// (unreachable — терминальный маршрут, fail-closed ADR-0002 п. 6a).
type tableKind int

const (
	kindTun tableKind = iota
	kindBlock
)

type tableRoute struct {
	fam   routeFamily
	table string
	kind  tableKind
}

// signature — ожидаемая каноническая сигнатура содержимого таблицы (валюта
// свёрки таблиц в diffOps; live-строну канонизирует транспорт).
func (t tableRoute) signature() string {
	if t.kind == kindBlock {
		return blockSignature
	}
	return tunSignature
}

// routePlan — желаемое состояние одного прохода: таблицы, правила, резолв
// сегментов (для лога).
type routePlan struct {
	tables []tableRoute
	rules  []routeRule
	segs   []string
}

// tableOK канонизирован в валюту свёрки таблиц (live-сигнатуры транспорта против
// tableRoute.signature() в diffOps) — прежняя морфология `ip route show`-поля
// сохранена 1:1 в canonRouteShow (routes_sh.go).

// routeSegment — резолв ndm-имени сегмента (verb-токен tun.segments) в
// linux-интерфейс (Bridge0…), источник — живой `show ip hotspot`.
type routeSegment struct {
	Name string
	Id   string
}

// routeEngine — супервизорный движок правил. Поля transport/hotspot/watchFn —
// seams для тестов (паттерн ndmcFn: прод-конструктор newRouteEngine ставит
// реалы, тесты подменяют).
type routeEngine struct {
	cfg       *model.Config
	transport routeTransport                 // живое состояние + мутации (kgate-017)
	run       func(string) string            // sh — только iptables-листинг downgrade-пути
	hotspot   func() ([]routeSegment, error) // сегмент → iface (прод: show ip hotspot)
	// hosts — host-таблица для exit-правил (v1.18.9, routes_exit.go): прод —
	// тот же show ip hotspot; зовётся ТОЛЬКО при непустом списке exit_devices
	// и включённом режиме (типичный ландшафт = ноль ndmc-вызовов). Тесты —
	// фейки над policy.ParseHotspot.
	hosts   func() (policy.Table, error)
	watchFn func(chan<- struct{}) (func(), error) // netlink NEWADDR/DELADDR (прод: netlinkWatch)

	warned map[string]bool // log-once per состояние (паттерн pinWarned)
	// loud — щеколда тик-повторов с окном/свёрткой (loudroll.go, волна G нога
	// D G5-1): тот же механизм, что у Daemon.loudRoll, свой носитель на
	// движок (жизненный цикл/литералы независимы). Писатель — rebuild/plan
	// под e.mu (тот же сериализатор, что у warned).
	loud      loudTracker
	stopCh    chan struct{}
	stopOnce  sync.Once
	eventCh   chan struct{}
	watchStop func()
	// stopping + mu — SIGTERM × rebuild (волна 2 P3): stopping отсекает apply,
	// mu сериализует rebuild с Stop() — gracefulRestore зовёт Stop ДО
	// iptables-restore, и ни один apply не уложит правила ПОСЛЕ restore.
	stopping atomic.Bool
	mu       sync.Mutex
	// ghostStreak — подряд подтверждённые тики с kill-призраками в
	// downgrade-пути (волна-Е E1: разрушающий снос только после
	// ksGhostConfirmTicks; нечитаемость пробы обнуляет). Пишет только
	// тиковая горутина движка (rebuild под e.mu).
	ghostStreak int
}

// execFailed — поверхность отказа sh-раннера (префикс "ERR(...)" из sh());
// только префикс — содержимое вывода ip может содержать что угодно.
func execFailed(out string) bool {
	return strings.HasPrefix(out, "ERR(")
}

// newRouteEngine — прод-конструктор: seams по умолчанию. Транспорт — netlink
// (kgate-017); KGATE_DAEMON_TRANSPORT=sh возвращает легаси-путь ip-вербов
// (лаба с mock-ip, путь ip из KGATE_DAEMON_IP_BIN).
func newRouteEngine(cfg *model.Config, ndm func(string) string) *routeEngine {
	e := &routeEngine{
		cfg:       cfg,
		run:       sh,
		warned:    map[string]bool{},
		watchFn:   netlinkWatch,
		transport: transportForEnv(),
	}
	e.hotspot = func() ([]routeSegment, error) { return hotspotSegments(ndm) }
	// exit-правила (v1.18.9, routes_exit.go): та же ndmc-команда + оверлей
	// привязок running-config — host-таблица нужна целиком
	// (имя→IP/MAC/сегмент), а не только сегменты; зовётся лениво — только
	// при непустом opt-in списке. v1.19.8 H8: оверлей обязан (живой гард
	// ru-exit читает ЖИВУЮ политику; ассоциационный рендер — display-only:
	// пуст на 11.11, эффективен на 13.11 — без overlay NO-VPN-дрейф класса
	// core-51 на правил-поверхности незаметен). Нечитаемый running-config =
	// ошибка сеама: fail-closed правил (тот же контракт, что у самой
	// host-таблицы, TestRouteExitRules_HostsSeamFailure).
	e.hosts = func() (policy.Table, error) {
		tbl, _, _, err := hotspotTableOverlay(ndm)
		if err != nil {
			return policy.Table{}, err
		}
		return tbl, nil
	}
	return e
}

// transportForEnv — транспорт по env (дефолт/мусор — netlink; ровно "sh" —
// легаси). Транспорт — цельный выбор, полумер вида «netlink, а ip из env»
// не существует: sh-путь жив целиком для лабы.
func transportForEnv() routeTransport {
	if os.Getenv(envTransport) == "sh" {
		return newShTransport(ipBinFor(), sh)
	}
	return newNetlinkTransport()
}

// routesStart — ЕДИНСТВЕННАЯ точка вызова route-engine из жизненного цикла
// демона (ADR-0002 п. 5–6): apply при старте + цикл пересборки (тик
// супервизора + netlink-события). Легаси-конфиг — zero-op внутри Start.
// Движок сохраняется в d.routeEng (волна 2 P3): gracefulRestore зовёт
// e.Stop() ДО iptables-restore. Вызывается до установки signal-handler —
// запись видна сигнальной горутине без гонки.
func (d *Daemon) routesStart(logger func(string), interval time.Duration) {
	e := newRouteEngine(d.cfg, d.ndm)
	d.routeEng = e
	e.Start(logger, interval)
}

// hotspotSegments — резолв сегментов через живой `show ip hotspot` (одна
// ndmc-запроска; binding-оверлей из running-config движку не нужен). Сегменты
// без iface-id (legacy-рендер) возвращаются с Id="" — caller ругается.
func hotspotSegments(ndm func(string) string) ([]routeSegment, error) {
	out := ndm(policy.ShowHotspotCmd)
	if ndmExecFailed(out) {
		return nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowHotspotCmd, strings.TrimSpace(out))
	}
	tbl := policy.ParseHotspot(out)
	segs := make([]routeSegment, 0, len(tbl.Segments))
	for _, s := range tbl.Segments {
		segs = append(segs, routeSegment{Name: s.Name, Id: s.Id})
	}
	return segs, nil
}

// warnOnce / clearWarn — log-once дисциплина (паттерн pinWarned/dnsFWarned):
// аномальное состояние шумит один раз, восстановление молчит (или логирует
// содержательный путь apply).
func (e *routeEngine) warnOnce(logger func(string), key, msg string) {
	if e.warned[key] {
		return
	}
	e.warned[key] = true
	logger("routes: " + msg)
}

func (e *routeEngine) clearWarn(key string) {
	delete(e.warned, key)
}

// Start — единственная точка входа из жизненного цикла демона: начальный
// apply + цикл пересборки (тик + netlink-события). Легаси-конфиг
// (tun.segments пуст) — downgrade-режим (каскад P1): движок СНИМАЕТ свои
// артефакты (правила 7850/7900/8000 v4+v6 + flush 5401-5404), оставшиеся от
// tun-режима; без артефактов это zero-op (идемпотентная свёрка).
func (e *routeEngine) Start(logger func(string), interval time.Duration) {
	if len(e.cfg.Tun.Segments) == 0 {
		e.warnOnce(logger, "off", "tun.segments пуст — route-engine в downgrade-режиме: снимает артефакты tun-правил/таблиц при их наличии (легаси zero-op без артефактов)")
	}
	if e.stopCh != nil {
		return // повторный Start — защита от двойного цикла
	}
	e.eventCh = make(chan struct{}, 16)
	e.stopCh = make(chan struct{})
	if e.watchFn == nil {
		// движок без прод-конструктора (тесты) — пересборка только по тику
		e.warnOnce(logger, "watch", "netlink-watch не задан — пересборка только по тику супервизора")
	} else if stop, err := e.watchFn(e.eventCh); err != nil {
		e.warnOnce(logger, "watch", "netlink-watch недоступен: "+err.Error()+" — пересборка только по тику супервизора")
	} else {
		e.watchStop = stop
	}
	go e.loop(logger, interval)
}

// Stop — остановка цикла + stopping-гейт (волна 2 P3, SIGTERM × rebuild):
// stopping запрещает НОВЫЕ apply, mu-ожидание дожидается in-flight rebuild
// (он выйдет по гейту в applyPlan либо завершится до Stop) — после возврата
// Stop ни один apply не может уложить правила ПОСЛЕ iptables-restore
// gracefulRestore (restore идёт СТРОГО после Stop). Идемпотентен.
func (e *routeEngine) Stop() {
	e.stopping.Store(true)
	e.stopOnce.Do(func() {
		if e.stopCh != nil {
			close(e.stopCh)
		}
	})
	e.mu.Lock()
	e.mu.Unlock()
}

func (e *routeEngine) loop(logger func(string), interval time.Duration) {
	defer func() {
		if e.watchStop != nil {
			e.watchStop()
		}
	}()
	e.rebuild(logger) // apply при старте
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C: // drift-backstop: ndm снёс таблицы/правила → восстанавливаем
			e.rebuild(logger)
		case <-e.eventCh: // netlink NEWADDR/DELADDR: PD-ротация — пересборка ≤5 с
			e.rebuild(logger)
			// коалесинг: события, пришедшие ВО ВРЕМЯ пересборки, уже покрыты
			// свежим состоянием — повторять не нужно
		drain:
			for {
				select {
				case <-e.eventCh:
				default:
					break drain
				}
			}
		}
	}
}

// rebuild — один цикл свёрки: desired-state из текущей конфигурации и живых
// подсетей → идемпотентный apply (таблицы → правила → sweep чужого/старого).
// Легаси (tun.segments пуст) — downgrade-путь (каскад P1): та же свёрка С
// ПУСТЫМ desired-state — движок снимает СВОИ префиксы (7850/7900/8000, v4+v6)
// и flush'ит свои таблицы 5401-5404 (симметрично applyPlan; до каскада путь
// был zero-op и артефакты tun-режима после перехода конфига в легаси жили
// вечно).
func (e *routeEngine) rebuild(logger func(string)) {
	if e.stopping.Load() {
		return // сигнал завершения получен: rebuild/apply больше не делаем (волна 2 P3)
	}
	e.mu.Lock() // сериализация с Stop(): in-flight rebuild дожидается gracefulRestore
	defer e.mu.Unlock()
	if len(e.cfg.Tun.Segments) == 0 {
		n, fail := e.applyPlan(routePlan{}, logger)
		if fail {
			e.warnOnce(logger, "downgrade", "routes: downgrade: часть вербов отклонена — повтор на следующем тике")
		} else if n > 0 {
			e.clearWarn("downgrade")
			logger(fmt.Sprintf("routes: downgrade: снято артефактов tun-режима: %d (конфиг легаси — правила/таблицы 7850/7900/8000/5401-5404)", n))
		}
		// волна 2 P2: после sweep'а правил — призраки KILLSWITCH4/6 (цепочки
		// переживают kill -9 в iptables и tunTick легаси-путь их не трогает).
		e.downgradeKillChains(logger)
		return
	}
	// Деградация без tun (utkg создаёт sing-box, kgate-009): правила не
	// ставим — правила стоят только при живом data-path.
	if !e.transport.TunPresent() {
		e.warnOnce(logger, "notun",
			"tun-интерфейс "+tunIface+" отсутствует (sing-box ещё не поднял tun) — правила не ставлю (деградация, не crash; восстановлю при появлении)")
		return
	}
	e.clearWarn("notun")

	plan, err := e.plan(logger)
	if err != nil {
		e.warnOnce(logger, "plan", "desired-state недоступен: "+err.Error()+" — повторю на следующем тике")
		return
	}
	e.clearWarn("plan")

	n, fail := e.applyPlan(plan, logger)
	if fail {
		e.warnOnce(logger, "fail", "часть вербов отклонена ядром/ip — повтор на следующем тике (состояние не доверяется до зелёного apply)")
		return
	}
	if n > 0 {
		e.clearWarn("fail")
		logger(fmt.Sprintf("routes: применено изменений: %d (сегменты: %s; kill_switch=%s, v6=%s)",
			n, strings.Join(plan.segs, ", "), e.killSwitch(), e.v6Mode()))
		return
	}
	e.clearWarn("fail") // 0 изменений — тихо (идемпотентность не логируется каждый тик)
}

func (e *routeEngine) killSwitch() string {
	if e.cfg.Tun.KillSwitch == model.KillSwitchBackup {
		return model.KillSwitchBackup
	}
	return model.KillSwitchStrict
}

// ksGhostConfirmTicks — число ПОДРЯД подтверждённых тиков перед сносом
// kill-призраков (волна-Е E1, поле 28.12 «применяется, потом тихо сносится»):
// разрушающие вербы (-D/-F/-X) — только при уверенном отрицательном. Один
// показавшийся тик ≠ факт: iptables/ndm под штормом флапает, а живой
// tun-контур (applies тиком) с призраком путать нельзя. Транзиентная
// нечитаемость пробы сбрасывает подтверждение (latч-канон 48c03179 —
// неизвестное состояние никогда не легитимизирует разрушение).
const ksGhostConfirmTicks = 3

// downgradeKillChains — призраки KILLSWITCH4/6, INPUT-accept и KGEXITNAT в
// downgrade-режиме (волна 2 P2 + поле 16.12 + волна-Е E1): kill -9 в
// tun-режиме оставляет supervisor-цепочки, INPUT-accept tun data-path и
// no-masquerade исключение (exit_nat.go) в iptables (все переживают смерть
// демона по построению, kgate-009), владелец перевёл конфиг в легаси —
// демон в downgrade-пути обязан их снять. Контракт E1 (переопределяет
// wave-2 «один прогон + log-once»):
//   - детект — комбинированной read-only пробой filter-таблиц
//     (killProbeScript, per-family rc — C1 F-1) + nat-пробой: классы
//     призраков по фактическим листингам читаемых семей, НЕ по rc
//     remove-скрипта;
//   - снос — только после ksGhostConfirmTicks подряд подтверждённых тиков;
//     ПОЛНОСТЬЮ нечитаемая проба = unknown (не «пусто») и сбрасывает
//     streak (латч); нечитаемость ОДНОЙ семьи streak живой семьи НЕ сбрасывает
//     (KN без ip6tables — норма, не транзиент: регресс «призраки вечно»
//     закрыт фиксом C1), вердикт пост-проверки — в границах читаемого;
//   - КЖДЫЙ прогон сноса даёт строку лога (no silent teardown — класс
//     латч-гейта; прежнее warnOnce «ksghost-done» никогда не снимался и
//     глушил повторные сносы: корень «тихо сносится» в легаси-ветке);
//   - вердикт «снято» — только по пост-проверке листингами: rc0 чистого
//     echo в конце remove-скрипта отказ не доказывает (поле 46: «Directory
//     not empty» при живом чужом джупе — прежний код рапортовал успех);
//   - отказ/неполный снос — громкая строка КАЖДЫЙ тик до подтверждения и
//     повтор removal (без лестницы ретраев: один цикл на тик).
//     Все листинги чисты (легаси-хост / iptables не на хосте) — zero-op,
//     тишина.
func (e *routeEngine) downgradeKillChains(logger func(string)) {
	f4, f6, ok4, ok6 := killProbeFamilies(e.run(killProbeScript()))
	// призрак no-masquerade исключения (exit_nat.go): nat-цепочка переживает
	// kill -9 так же, как filter-цепочки — положительное свидетельство жизни
	// (имя в листинге), не «не ERR» (чужой вывод раннера не призрак)
	natGhost := exitNatChainPresent(strings.TrimSpace(e.run(exitNatProbe)))
	if !ok4 && !ok6 {
		// unknown ЦЕЛИКОМ (транспорт/обе семьи): ни сноса, ни подтверждения
		// (transient не двигает разрушающий счётчик вперёд — латч-канон
		// 48c03179: неизвестное не легитимизирует разрушение)
		e.ghostStreak = 0
		e.clearWarn("ksghost-see")
		return
	}
	// C1 F-1: нечитаемость ОДНОЙ семьи больше не обнуляет streak каждой
	// прочитанной — KN-хост без ip6tables вечно держал в4-призраков
	// (РЕГРЕСС против поведения до волны-Е). Нечитаемая семья в детект/
	// вердикт не входит и озвучена отдельно.
	ghosts := killGhostClasses(f4, f6, ok4, ok6)
	if natGhost {
		ghosts = append(ghosts, exitNatChain)
	}
	if len(ghosts) == 0 {
		e.ghostStreak = 0
		e.clearWarn("ksghost-see")
		return // призраков нет: легаси-хост или артефакты уже сняты — молча
	}
	ghostsStr := strings.Join(ghosts, ", ")
	e.ghostStreak++
	if e.ghostStreak < ksGhostConfirmTicks {
		e.warnOnce(logger, "ksghost-see",
			"routes: downgrade: видны kill-призраки tun-эпохи ("+ghostsStr+") — подтверждаю перед сносом "+
				strconv.Itoa(e.ghostStreak)+"/"+strconv.Itoa(ksGhostConfirmTicks)+" тик(ов); разрушающих вербов на транзиенте не будет")
		return
	}
	// подтверждено N подряд — снос. Строка лога обязательна на КАЖДЫЙ прогон.
	out := strings.TrimSpace(e.run(killswitchRemoveScript()))
	if execFailed(out) {
		logger("routes: downgrade: снос kill-призраков (" + ghostsStr + ") не исполнен: " + firstLine(out) + " — повтор на следующем тике")
		return // streak жив: повтор без нового подтверждения (оно уже дано)
	}
	// пост-проверка фактом: rc0 remove-скрипта ничего не утверждает.
	// C1 F-1: вердикт в границах читаемого — семья, нечитаемая ДО сноса, не
	// блокирует его вечно (KN без ip6tables); семья, ставшая нечитаемой
	// МЕЖДУ детектом и пост-проверкой, блокирует вердикт (факт не доказан).
	r4, r6, rok4, rok6 := killProbeFamilies(e.run(killProbeScript()))
	left := killGhostClasses(r4, r6, rok4, rok6)
	if !rok4 && ok4 {
		left = append(left, "v4-пост-проба не читается")
	}
	if !rok6 && ok6 {
		left = append(left, "v6-пост-проба не читается")
	}
	if exitNatChainPresent(strings.TrimSpace(e.run(exitNatProbe))) {
		left = append(left, exitNatChain)
	}
	if len(left) > 0 {
		logger("routes: downgrade: призраки НЕ сняты (остались: " + strings.Join(left, ", ") + "; iptables: " + firstLine(out) +
			") — вердикт «снято» не выдаю, повтор на следующем тике")
		return
	}
	e.ghostStreak = 0
	e.clearWarn("ksghost-see")
	unchecked := ""
	if !ok4 && ok6 {
		unchecked = "; KILLSWITCH4-семья нечитаема на пробе (iptables отсутствует?) — её призраки не проверяемы"
	} else if !ok6 && ok4 {
		unchecked = "; KILLSWITCH6-семья нечитаема на пробе (ip6tables отсутствует?) — её призраки не проверяемы"
	}
	logger("routes: downgrade: сняты подтверждённые kill-призраки tun-эпохи (" + ghostsStr +
		"): KILLSWITCH4/6, INPUT -i utkg и KGEXITNAT пережили kill -9 tun-режима; снос озвучен, пост-проверка зелёная" + unchecked)
}

func (e *routeEngine) v6Mode() string { return e.cfg.Policies.IPv6.Mode }

// plan — desired-state: правила и таблицы из tun.segments × живых подсетей
// интерфейсов сегментов. Ошибки источника (ndmc/ip) — наверх; частичные
// проблемы (сегмент не найден, iface без подсетей) — warnOnce и пропуск.
func (e *routeEngine) plan(logger func(string)) (routePlan, error) {
	segs, err := e.hotspot()
	if err != nil {
		return routePlan{}, err
	}
	byName := make(map[string]routeSegment, len(segs))
	for _, s := range segs {
		byName[s.Name] = s
	}
	strict := e.killSwitch() != model.KillSwitchBackup
	blockV4, blockV6 := tblBlockV4, tblBlockV6 // strict: fail-closed unreachable
	if !strict {
		blockV4 = tblISPBackup // backup: ndm-таблица ISP (п. 6b)
		if e.transport.TableNonEmpty(famV6, tblISPBackup) {
			blockV6 = tblISPBackup // v6-маршрут ISP в 16387 подтверждён discovery
			e.clearWarn("isp6")
		} else {
			e.warnOnce(logger, "isp6",
				"kill_switch=backup: v6-маршрут в ndm-таблице 16387 не подтверждён (ip -6 route show table 16387 пуст) — v6-блок остаётся fail-closed unreachable 5404 (подтверждение таблицы на флоте — проба M1)")
		}
		// коммент M1 (каскад P2): backup-v6 — ndm-таблица 16387 v4-нога по
		// построению; v6-маршрут в ней появляется только при делегировании v6
		// от ISP — до ПОДТВЕРЖДЁННОГО discovery таблица пуста и lookup 16387
		// падал бы в main (тихая полусломанная v6-нога). Fail-closed
		// unreachable честнее; подтверждение живой таблицы — проба M1
		// (kgate-011/014).
	}

	var rules []routeRule
	var resolved []string
	// per-device RU-EXIT src-fix v1.18.9 (routes_exit.go): резолв opt-in
	// списка один на план (пустой список/off — ноль работы); правила
	// кладутся в цикле сегментов — только для сегментов с резолвнутыми
	// подсетями (device в сегменте без подсетей правил не получит — громко
	// и в другом месте: сегмент и так пропущен с warnOnce iface:).
	exitHosts := e.exitDeviceHosts(logger)
	exitBySeg := map[string][]exitDeviceHost{}
	for _, h := range exitHosts {
		exitBySeg[h.Segment] = append(exitBySeg[h.Segment], h)
	}
	for _, want := range e.cfg.Tun.Segments {
		seg, ok := byName[want]
		if !ok {
			e.warnOnce(logger, "seg:"+want, "сегмент "+want+" не найден в show ip hotspot — правил для него не ставлю")
			continue
		}
		if seg.Id == "" {
			e.warnOnce(logger, "seg:"+want, "сегмент "+want+" без iface-id (Bridge0) в show ip hotspot (legacy-рендер) — подсети не резолвятся")
			continue
		}
		e.clearWarn("seg:" + want)
		v4, v6, err := e.transport.Subnets(seg.Id)
		if err != nil {
			e.warnOnce(logger, "iface:"+seg.Id, "подсети "+seg.Id+" ("+want+") не читаются: "+err.Error()+" — повторю на следующем тике")
			continue
		}
		if len(v4)+len(v6) == 0 {
			e.warnOnce(logger, "iface:"+seg.Id, "у интерфейса "+seg.Id+" ("+want+") нет активных подсетей — правил не ставлю")
			continue
		}
		e.clearWarn("iface:" + seg.Id)
		resolved = append(resolved, want)

		// v4-нога — основа tun data-path (ADR-0002 п. 5).
		for _, s := range v4 {
			rules = append(rules,
				routeRule{famV4, prefLAN, s, s, tblMain},
				routeRule{famV4, prefTun, s, "", tblTunV4},
				routeRule{famV4, prefBlock, s, "", blockV4},
			)
		}
		// v6-нога — по EffectiveIPv6 (ADR-0002 п. 1, 12): tunnel → TUN-правила;
		// block (дефолт/спящая семантика) → только LAN-и-роутер carve-out
		// (7850) и fail-closed unreachable (8000): AAAA-зависимый класс
		// умирает fail-fast, исходящее v6 не уходит в полусломанный t2s0.
		tunnel6 := e.cfg.Policies.EffectiveIPv6(want) == model.IPv6Tunnel
		for _, s := range v6 {
			rules = append(rules, routeRule{famV6, prefLAN, s, s, tblMain})
			if tunnel6 {
				rules = append(rules, routeRule{famV6, prefTun, s, "", tblTunV6})
			}
			rules = append(rules, routeRule{famV6, prefBlock, s, "", blockV6})
		}
		// per-device RU-EXIT src-fix v1.18.9 (routes_exit.go): exit-устройства
		// этого сегмента — пара 96/97 ВЫШЕ ndm-марок: VPN-политика перестаёт
		// уводить трафик в релей (Proxy0→hev→mixed-in, src=127.0.0.1), tun-in
		// видит реальный src, /32-гранулы матчатся. v4-хосты только
		// (/32-форма v4-only); не-v4 — громкая строка, правил нет.
		for _, h := range exitBySeg[want] {
			if ip := net.ParseIP(h.IP); ip == nil || ip.To4() == nil {
				logger("routes: exit-правила: устройство " + strconv.Quote(h.Name) + ": IP " + h.IP + " не v4 — /32-форма v4-only, правила не ставлю (громко, не молча)")
				continue
			}
			rules = append(rules, exitRouteRules(h, v4)...)
		}
	}
	// Таблицы — производные от правил: ставится только используемое; unused
	// (смена kill_switch, отключение v6-ноги) вычищается sweep'ом в applyPlan.
	var tables []tableRoute
	hasBlock4, hasBlock6, hasTun6 := false, false, false
	for _, r := range rules {
		switch {
		case r.fam == famV4 && r.table == tblBlockV4:
			hasBlock4 = true
		case r.fam == famV6 && r.table == tblBlockV6:
			hasBlock6 = true
		case r.fam == famV6 && r.table == tblTunV6:
			hasTun6 = true
		}
	}
	if len(rules) > 0 {
		tables = append(tables, tableRoute{famV4, tblTunV4, kindTun})
		if hasTun6 {
			tables = append(tables, tableRoute{famV6, tblTunV6, kindTun})
		}
		if hasBlock4 {
			tables = append(tables, tableRoute{famV4, tblBlockV4, kindBlock})
		}
		if hasBlock6 {
			tables = append(tables, tableRoute{famV6, tblBlockV6, kindBlock})
		}
	}
	return routePlan{tables: tables, rules: rules, segs: resolved}, nil
}

// ndmSegTokenOK — ndm-безопасный токен сегмента для rollback-вербов.
// Каскад волна-3 (дрейф-класс): тело было байт-идентично deploy.ndmVerbTokenOK
// (класс model.ndmUnsafeName) — мигрировано на каноническую model.NdmVerbTokenOK;
// имя-обёртка оставлено (семантика сегмента rollback-вербов читается на месте).
func ndmSegTokenOK(s string) bool {
	return model.NdmVerbTokenOK(s)
}

// ifaceTokenOK — защита-in-depth: iface-id приходит из вывода ndmc
// (внешние данные) и попадает в sh-вербы; допустим только консервативный
// токен (тот же дух, что ndmUnsafeName).
func ifaceTokenOK(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// readSubnets снят (kgate-017): подсети читает transport.Subnets (netlink
// AddrList либо readIfaceSubnets sh-пути); единый источник с генератором
// конфига/цепочек сохранён — configgen.go продолжает readIfaceSubnets.

// ndmBridgeKernelName — Keenetic-конвенция имён бриджей: ndm-ID BridgeN
// соответствует kernel-интерфейсу brN (поле проверено 16.12 на Ultra:
// `ip addr show dev Bridge0` = not found, подсети ndm-сегмента Home отдаёт
// `ip addr show dev br0`). Имена без бридж-формы (eth3, t2s0, …) маппинга
// не имеют — "". Хвост строго цифровой: BridgeAbc, Bridge — не бриджи.
func ndmBridgeKernelName(iface string) string {
	const prefix = "Bridge"
	if !strings.HasPrefix(iface, prefix) {
		return ""
	}
	n := strings.TrimPrefix(iface, prefix)
	if n == "" {
		return ""
	}
	for _, r := range n {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "br" + n
}

// readIfaceSubnets — живые подсети интерфейса (`ip addr show dev X`): v4 — все
// CIDR; v6 — глобальные (GUA/ULA), link-local отсеивается. Мультиадресность
// сохраняется: PD может делегировать несколько /64 на сегмент. ЕДИНЫЙ источник
// подсетей route-engine И генератора конфига/kill-цепочек (каскад P2).
// run — seam (прод: sh; лаба/тесты: mock-ip).
func readIfaceSubnets(run func(string) string, ipBin, iface string) (v4, v6 []string, err error) {
	if !ifaceTokenOK(iface) {
		return nil, nil, fmt.Errorf("iface %q не похож на linux-токен — верб не строю", iface)
	}
	out := run(ipBin + " addr show dev " + iface)
	if execFailed(out) {
		// ndm-ID сегмента ≠ kernel-имя для бриджей: ndm BridgeN = kernel brN
		// (конвенция в ndmBridgeKernelName, поле 16.12). Фолбэк на kernel-имя
		// ДО ошибки — без него подсети бридж-сегмента не резолвятся вовсе
		// (M1-окно: fail-loud отработал честно, план правил не собирался).
		if br := ndmBridgeKernelName(iface); br != "" {
			if brOut := run(ipBin + " addr show dev " + br); !execFailed(brOut) {
				out = brOut
			} else {
				return nil, nil, fmt.Errorf("ip addr show dev %s и %s: %s",
					iface, br, strings.TrimSpace(out))
			}
		} else {
			return nil, nil, fmt.Errorf("ip addr show dev %s: %s", iface, strings.TrimSpace(out))
		}
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		var fam6 bool
		switch f[0] {
		case "inet":
		case "inet6":
			fam6 = true
		default:
			continue
		}
		cidr := f[1]
		// Правило from-селектора смотрит в СЕТЬ (192.168.1.0/24), а не в
		// host-форму адреса интерфейса (192.168.1.1/24) — ipnet из ParseCIDR.
		_, ipnet, perr := net.ParseCIDR(cidr)
		if perr != nil || ipnet == nil {
			continue // служебные/кривые строки не фейлят чтение
		}
		if ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.IsLoopback() {
			continue
		}
		cidr = ipnet.String()
		if fam6 {
			v6 = append(v6, cidr)
		} else {
			v4 = append(v4, cidr)
		}
	}
	return v4, v6, nil
}

// showRules снят (kgate-017): листинг правил читает transport.ReadLive
// (netlink RuleListFiltered либо sh-листинг), engine видит канонические
// liveRule поверх снапшота.

// ---- discovery живого состояния для kill-слоя (b) (kgate-014, ADR-0002 п.6b) ----
//
// kill-REJECT WAN-egress в security_chains.go строится на живых данных: марки
// ndm-политик (per-device NO-VPN) и физический WAN-интерфейс статически
// неизвестны — оба читаются на каждый тик. Контракт fail-closed (kgate-014):
// пустой/нечитаемый результат НЕ компенсируется догадкой — вызывающий
// (tun_apply.killInput) логирует WARN и уходит в честную деградацию.

// ipBinFor — активный путь ip: env KGATE_DAEMON_IP_BIN (лаба с mock-ip),
// дефолт /opt/sbin/ip. Один источник для sh-транспорта route-engine
// (KGATE_DAEMON_TRANSPORT=sh) и readIfaceSubnets (генератор конфига).
func ipBinFor() string {
	if v := os.Getenv(envIPBin); v != "" {
		return v
	}
	return ipBinDefault
}

// Границы приоритетов ndm-политик (ADR-0002 «к п. 5»: fwmark-правила
// per-device NO-VPN живут в 100–105). Discovery читает ТОЛЬКО этот диапазон:
// правила вне его — не ndm-политики, их марки в kill-исключение не попадают.
const (
	ndmMarkPrefLo = 100
	ndmMarkPrefHi = 105
)

// markTokenOK — консервативный charset fwmark-значения перед sh-вербом
// iptables (внешние kernel-данные → верб): 0x-hex или decimal, опционально
// /mask. Всё прочее в верб не проходит — значение пропускается (тот же дух,
// что ifaceTokenOK).
func markTokenOK(s string) bool {
	part := func(t string) bool {
		if t == "" {
			return false
		}
		hex := false
		if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
			hex, t = true, t[2:]
		}
		for _, r := range t {
			switch {
			case r >= '0' && r <= '9':
			case hex && (r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'):
			default:
				return false
			}
		}
		return t != ""
	}
	v, mask, hasMask := strings.Cut(s, "/")
	if !part(v) {
		return false
	}
	return !hasMask || part(mask)
}

// routeDiscovery — seam живого route-состояния для kill-discovery (kgate-014
// → kgate-017: discovery переехал с листинга `ip rule` на netlink-структуры).
// Прод — netlinkDiscovery(); тесты — фейки над netlink.Rule/Route.
type routeDiscovery struct {
	rules func(routeFamily) ([]netlink.Rule, error) // листинг правил семейства
	main  func() ([]netlink.Route, error)           // main-таблица (default → WAN)
	name  func(index int) string                    // ifindex → имя линка ("" не опознан)
}

// netlinkDiscovery — прод-discovery: RuleListFiltered / RouteListFiltered
// (main) / LinkByIndex.
func netlinkDiscovery() routeDiscovery {
	return routeDiscovery{
		rules: func(fam routeFamily) ([]netlink.Rule, error) {
			return netlink.RuleListFiltered(famNetlink(fam), &netlink.Rule{}, 0)
		},
		main: func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		},
		name: linkNameByIndex,
	}
}

// discoverNdmMarks — set ndm-fwmark для kill-исключения: union по обоим
// семействам живого rule-листинга (netlink, kgate-017), приоритеты ndm-политик
// 100–105, dedupe + сортировка (детерминизм сгенерённого исключения). Значение
// рендерится из структурных полей Mark[/Mask] детерминированным 0x-hex-токеном
// (netlinkMarkToken; десятичная форма прежнего ip-листинга канонизирована к
// hex — iptables -m mark принимает обе). Семейство с ошибкой пропускается —
// живой листинг хоть одного семейства даёт валидный набор; оба мертвы →
// пустой набор (fail-closed: исключение пустое + WARN у вызывающего).
func discoverNdmMarks(d routeDiscovery) []string {
	var marks []string
	seen := map[string]bool{}
	for _, fam := range []routeFamily{famV4, famV6} {
		rs, err := d.rules(fam)
		if err != nil {
			continue // семейство мертво — пропускаем (fail-closed, без догадок)
		}
		for _, r := range rs {
			if r.Priority < ndmMarkPrefLo || r.Priority > ndmMarkPrefHi {
				continue
			}
			m := netlinkMarkToken(r)
			if !markTokenOK(m) || seen[m] {
				continue
			}
			seen[m] = true
			marks = append(marks, m)
		}
	}
	sort.Strings(marks)
	return marks
}

// discoverWanIface — физический WAN-интерфейс из main default route (netlink:
// RouteListFiltered table main → default → LinkByIndex): ndm держит default в
// main на ISP-интерфейсе (eth3/ppp0/…), tun-правила kgate main не меняют.
// Первый default с валидным dev-токеном; "" = не опознан — caller
// fail-closed: REJECT-вербы слоя (b) не генерятся.
func discoverWanIface(d routeDiscovery) string {
	rs, err := d.main()
	if err != nil {
		return ""
	}
	for _, r := range rs {
		if r.Dst != nil {
			continue // ищем default
		}
		if n := d.name(r.LinkIndex); ifaceTokenOK(n) {
			return n
		}
	}
	return ""
}

// ruleTailOK — charset-барьер хвоста live-правила (каскад P2): хвост приходит
// из внешнего вывода `ip rule` и воспроизводится ДОСЛОВНО в del-вербе — в
// sh-батч попадает только консервативный токен (буквы/цифры, '.', '/', ':',
// '-', '_' и пробелы-разделители). Всё прочее — правило пропускается со
// WARN: sweep его не снимает, тик повторит (fail-closed: не-токен в верб не
// проходит).
func ruleTailOK(tail string) bool {
	if tail == "" {
		return false
	}
	for _, r := range tail {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '/', r == ':', r == '-', r == '_', r == ' ':
		default:
			return false
		}
	}
	return true
}

// applyPlan — идемпотентная свёрка (kgate-017): живое состояние читает
// транспорт (ReadLive), диф desired×live считает engine (diffOps — чистая
// функция над снапшотом), мутации исполняет транспорт (Apply). Пустой plan
// (легаси/rollback) = downgrade-путь: свёрка снимает всё наше и flush'ит
// таблицы (каскад P1). Возврат: (исполнено операций, был ли отказ).
func (e *routeEngine) applyPlan(plan routePlan, logger func(string)) (int, bool) {
	live, err := e.transport.ReadLive()
	if err != nil {
		// состояние не доверяется вслепую: ни replace, ни del не строятся по
		// неверному снапшоту — проход пропущен, повтор на следующем тике
		e.warnOnce(logger, "readlive", "routes: живое состояние не читается ("+err.Error()+") — проход пропущен, повтор на следующем тике")
		return 0, true
	}
	e.clearWarn("readlive")
	ops := e.diffOps(plan, live, logger)
	if len(ops) == 0 {
		return 0, false
	}
	// stopping-гейт (волна 2 P3, SIGTERM × rebuild): сигнал пришёл ПОСЛЕ
	// discovery/diff — мутирующий батч не укладываем (правила поверх restore
	// запрещены). gracefulRestore зовёт Stop() (stopping + mu-wait) ДО
	// iptables-restore, поэтому apply, УЖЕ начавшийся до Stop, завершается
	// до restore; здесь отсекается только ещё-не-начавшийся.
	if e.stopping.Load() {
		e.warnOnce(logger, "stopping", "routes: сигнал завершения посреди rebuild — apply отменён (правила после restore не укладываются)")
		return 0, false
	}
	return e.transport.Apply(ops, logger)
}

// diffOps — диф desired×live по канонической идентичности (fam|pref|tail):
// таблицы (replace по сигнатуре; unused owned-таблицы с содержимым — flush),
// правила (adds перед dels — свёрка не оставляет окно без правил; sweep
// снимает с 7850/7900/8000 всё чужое/устаревшее, чужие приоритеты — ndm и
// прочие — неприкосновенны). Порядок операций 1:1 с прежним applyPlan
// (kgate-008): таблицы → flush unused → adds → dels.
func (e *routeEngine) diffOps(plan routePlan, live liveSnapshot, logger func(string)) []routeOp {
	var ops []routeOp
	// 1. таблицы: недостающее содержимое — replace (таблицы первыми: правила
	// не должны смотреть в пустую таблицу дольше одного прохода)
	used := map[string]bool{}
	for _, t := range plan.tables {
		key := tableKey(t.fam, t.table)
		used[key] = true
		if live.tables[key] != t.signature() {
			ops = append(ops, routeOp{kind: opTableReplace, table: t})
		}
	}
	// 2. sweep unused owned-таблиц (смена kill_switch/оси v6): непустые — flush
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			if used[tableKey(fam, tbl)] {
				continue
			}
			if live.tables[tableKey(fam, tbl)] != "" {
				ops = append(ops, routeOp{kind: opTableFlush, table: tableRoute{fam: fam, table: tbl, kind: kindBlock}})
			}
		}
	}
	// 3. правила
	desired := make(map[string]routeRule, len(plan.rules))
	for _, r := range plan.rules {
		desired[r.id()] = r
	}
	liveSet := make(map[string]bool, len(live.rules))
	var stale []liveRule
	for _, l := range live.rules {
		if !ourPrefs[l.pref] {
			continue // ndm 100–105, main, local — не наши: не трогаем
		}
		liveSet[l.id()] = true
		stale = append(stale, l)
	}
	ids := make([]string, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if !liveSet[id] {
			ops = append(ops, routeOp{kind: opRuleAdd, rule: desired[id]})
		}
	}
	sort.Slice(stale, func(i, j int) bool {
		if stale[i].fam != stale[j].fam {
			return stale[i].fam < stale[j].fam
		}
		if stale[i].pref != stale[j].pref {
			return stale[i].pref < stale[j].pref
		}
		return stale[i].tail < stale[j].tail
	})
	for _, l := range stale {
		if _, ok := desired[l.id()]; !ok {
			if !ruleTailOK(l.tail) {
				// charset-барьер (каскад P2): не-токен из внешних данных в
				// del не проходит — правило пропущено со WARN, тик повторит
				e.warnOnce(logger, "tail:"+l.id(), "routes: sweep: хвост правила pref "+strconv.Itoa(l.pref)+" не похож на ip-токен — del не строю (правило пропущено): "+strconv.Quote(l.tail))
				continue
			}
			ops = append(ops, routeOp{kind: opRuleDel, live: l, payload: l.payload})
		}
	}
	return ops
}

// rollbackRoutes — движковая netlink-очистка маршрутов tun data-path
// (kgate-017): снять правила ourPrefs = 96/97/7850/7900/8000 (v4+v6 —
// exit-правила 96/97 входят с v1.18.9, покрытие pinned тестом; полный
// kernel-снаряд purge с non-default остатками таблиц/линками/default —
// routes_purgekernel.go, v1.19.8 H5), flush таблиц 5401-5404 —
// тот же diffOps с пустым desired, что downgrade-путь rebuild. Идемпотентен:
// без артефактов — 0 операций. Отказ транспорта — error наверх: CLI громко
// прервётся ДО sh-хвоста (повтор идемпотентен), нет частичного отката, где
// цепочки переставлены, а правила живы.
func (e *routeEngine) rollbackRoutes(logger func(string)) (int, error) {
	live, err := e.transport.ReadLive()
	if err != nil {
		return 0, fmt.Errorf("живое состояние не читается: %w", err)
	}
	ops := e.diffOps(routePlan{}, live, logger)
	if len(ops) == 0 {
		return 0, nil
	}
	n, fail := e.transport.Apply(ops, logger)
	if fail {
		return n, fmt.Errorf("очистка с отказами (%d операций, есть отклонённые) — повтори rollback (идемпотентен)", n)
	}
	return n, nil
}

// RouteRollback — экспортированная движковая очистка маршрутов для CLI
// `kgate routes rollback` (kgate-017): CLI вызывает ту же движковую очистку
// вместо sh-вербов в скрипте. Транспорт выбирается env как у демона
// (KGATE_DAEMON_TRANSPORT; дефолт — netlink).
func RouteRollback(cfg *model.Config, logger func(string)) (int, error) {
	e := newRouteEngine(cfg, func(string) string { return "" })
	return e.rollbackRoutes(logger)
}

// RoutesRollbackCoordinationRefusal — координационный гейт ВХОДА
// `kgate routes rollback` (фикс-волна 5C quality P10, needs-verification →
// gate). Поверхность мутирующая и широкая: netlink-снос правил/таблиц,
// iptables KILLSWITCH-цепочки, перезапись sing-box конфига (tun→redirect),
// Proxy0 up через ndmc, re-bind сегментов, DNS-цепочка — те же файлы стека
// и тот же ndm-скоуп, которыми владеют живое reinstall-окно (ADR-0005) и
// живой круг деплоя (deploy.epoch). lease неприменим (локальный CLI на
// роутере, вне ssh-сессий) — решают durable-штампы, тот же набор, что на
// входах deploy/apply/rollback/purge.
//
// Политика вердиктов — зеркало windowGate (мутирующий вход):
//   - живой reinstall.window (strict/legacy, возраст < TTL) → отказ;
//   - протухший strict с ЖИВЫМ материалом в blue-асайде → отказ (сторож ещё
//     должен откатить, ADR-0005 §3 — вход посреди неразвёрнутого окна);
//   - протухший strict с НЕЧИТАЕМЫМ асайдом (stat-ошибка ≠ ENOENT) → отказ
//     (колесо 6 design P3-2: «материала нет» обязан быть доказан; паритет
//     CLI-side windowGate);
//   - протухший с доказанно пустым асайдом / LEGACY → громкий WARN, пропуск;
//   - непарсируемый/нечитаемый/будущий штамп — ОБЩИЙ readWindowStamp-примитив
//     (C4, security N4): живой mtime (<TTL) → отказ (fail-closed: «окно не
//     доказано как отсутствующее»), протухший mtime → ГРОМКО снятие и пропуск
//     (паритет MtimeBounded reinstall/self-stop: вечный отказ rollback по
//     неликвидному штампу запрещён);
//   - живой deploy.epoch → отказ; мусор/протухший/нет → пропуск (паритет
//     deployInFlight: мусорное тело = не окно).
//
// Вызывается ДО первой мутации (rollback-вход internal/deployer/deployer.go —
// re-пин F2, до F2 — main.go: до netlink-очистки и sh-хвоста);
// `--print` не гейтится — read-only вывод для оператора, НО с предупреждением
// в stderr о том, что исполняемый по пайпу хвост идёт мимо этого гейта
// (колесо 6 security P3-2).
func (d *Daemon) RoutesRollbackCoordinationRefusal(logger func(string)) error {
	v := readReinstallWindow(d.reinstallWindowStampPath())
	switch v.State {
	case winAbsent:
		// окна нет — штатно
	case winBodyLive:
		if v.Legacy {
			return fmt.Errorf("routes rollback: на роутере ЖИВОЕ окно reinstall (LEGACY-штамп без blue=, возраст %s из TTL %s) — откат tun data-path отказан ДО первой мутации", v.Age.Round(time.Second), reinstallSurvivorTTL)
		}
		return fmt.Errorf("routes rollback: на роутере ЖИВОЕ окно reinstall (штамп %s, возраст %s из TTL %s) — окно владеет файлами стека и ndm, откат tun data-path отказан ДО первой мутации: дождись закрытия окна или поглощения штампа сторожем", d.reinstallWindowStampPath(), v.Age.Round(time.Second), reinstallSurvivorTTL)
	case winBodyStale:
		if v.Legacy {
			logger("routes: LEGACY-штамп окна reinstall протух (без пути материала) — окно не живое по часам тела; продолжаю с проверкой survivor.log")
			break
		}
		// Доверенное протухшее strict-тело: зонд асайда с различением
		// «нет»/«не прочитано» (колесо 6 design P3-2, паритет CLI-side
		// windowGate 5A F2 / 5C security P3): stat-ошибка, не равная ENOENT
		// (EACCES/ENOTDIR/IO), раньше сливалась в «членов нет» и давала
		// WARN-pass поверх potentially живого материала отката.
		// Примитив не хранит blue — перечитываем тело (ok-мгновенный снимок;
		// гонка на перечитывании = fail-closed отказ в той же форме).
		raw, rerr := os.ReadFile(d.reinstallWindowStampPath())
		if rerr != nil {
			return fmt.Errorf("routes rollback: тело reinstall.window перечитано с ошибкой (%v) после доверенного разбора — отсутствие окна НЕ доказано, мутирующий откат отказан (fail-closed)", rerr)
		}
		st, perr := parseReinstallWindowStamp(raw)
		if perr != nil {
			return fmt.Errorf("routes rollback: тело reinstall.window сменилось на нечитаемое между сверткой и перечитыванием (%v) — материал отката не доказан, отказ (fail-closed)", perr)
		}
		members, merr := survivorAsideMembersProbe(st.blue)
		if merr != nil {
			return fmt.Errorf("routes rollback: штамп окна reinstall протух, но blue-асайд %s НЕ читается (%v) — наличие материала отката не доказано, мутирующий откат отказан (fail-closed, форма нечитаемого штампа этой же функции; паритет CLI-side windowGate): разбери права/ФС на %s и повтори", st.blue, merr, st.blue)
		}
		if len(members) > 0 {
			return fmt.Errorf("routes rollback: штамп окна reinstall протух, но blue-асайд %s ЖИВОЙ — своп начинался, материал отката на диске, сторож обязан его развернуть (ADR-0005 §3 «тайм-аут ВСЕГДА откат»): откат tun data-path отказан ДО первой мутации; дождись вердикта гарда (survivor.log)", st.blue)
		}
		logger("routes: штамп окна reinstall ПРОТУХШИЙ и blue-асайд пуст — окно не живое, материала отката нет; продолжаю (если reinstall всё ещё идёт — останови его руками)")
	case winUntrustedLive:
		// Классы недоверия — три отказных формулировки (пин-строки
		// оператора сохранены: НЕПАРСИРУЕМЫЙ / не прочитан / ЖИВОЕ).
		// C5 (design-3): развилка по ЭНАМУ класса (windowStampRead.Class),
		// не по снюбфоду Why: тексты принадлежат windowTexts-читателю,
		// их рассинхрон с подстроками тихо перекладывал класс отказа
		// в default-ветку.
		switch v.Class {
		case winWhyFuture:
			return fmt.Errorf("routes rollback: на роутере ЖИВОЕ окно reinstall (%s; mtime штампа живой < TTL %s) — откат tun data-path отказан ДО первой мутации (fail-closed)", v.Why, reinstallSurvivorTTL)
		case winWhyBadForm:
			return fmt.Errorf("routes rollback: на роутере лежит НЕПАРСИРУЕМЫЙ штамп окна reinstall (%s) — %s; mtime живой (< TTL %s): окно может владеть машиной, откат отказан (fail-closed); разбери и сними штамп осознанно (survivor.log)", d.reinstallWindowStampPath(), v.Why, reinstallSurvivorTTL)
		default:
			return fmt.Errorf("routes rollback: штамп окна reinstall не прочитан — %s; mtime живой (< TTL %s): отсутствие окна НЕ доказано, мутирующий откат отказан (fail-closed, форма purgeWindowRefusal); разбери права/ФС на %s", v.Why, reinstallSurvivorTTL, d.reinstallWindowStampPath())
		}
	case winUntrustedDead:
		who, _ := v.owns(reinstallSurvivorTTL, windowTextsReinstall(reinstallSurvivorTTL))
		logger("routes: " + who + "; окно reinstall не живое, продолжаю откат (паритет MtimeBounded читателей окна — если reinstall всё ещё идёт, штамп будет перезаписан им заново)")
	}
	if d.deployInFlight() {
		return fmt.Errorf("routes rollback: на роутере ЖИВОЙ штамп deploy.epoch (окно деплоя/мутирующего круга, TTL ≤%s) — деплой владеет файлами стека и ndm, откат tun data-path отказан; дождись снятия маркера (clear-on-done) или истечения TTL", deployInFlightWindow)
	}
	return nil
}

// rollbackScript — хвост отката из tun data-path (ADR-0002 п. 5–6,
// обязательная часть контракта M1): снять KILLSWITCH-цепочки (каскад P1:
// цепочки переживают смерть демона — явная уборка обязательна), вернуть
// легаси-конфиг sing-box (redirect-in, ре-генерация легаси-пути configgen),
// Proxy0 up, re-bind VPN-сегментов, dns.aaaa=deny. Маршрутная часть
// (правила 7850/7900/8000 v4+v6, flush 5401-5404) — НЕ в скрипте с kgate-017:
// её выполняет движковая netlink-очистка (rollbackRoutes) до запуска скрипта
// (поле 16.12: Entware busybox ip table-семантики не имеет — ip-вербы из
// скрипта убраны вовсе). Защита Proxy0-down НЕ здесь (kgate-009/011) —
// intent-механика уважается: скрипт объявляет своё действие как intent=up,
// чтобы живой демон не принял подъём за внешний тумблер и не перевернул
// намерение владельца.
func (e *routeEngine) rollbackScript() (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# kgate rollback: выход из tun data-path (ADR-0002 п.5-6, kgate-008).\n")
	b.WriteString("# Хвост отката: снять KILLSWITCH-цепочки iptables и INPUT-accept tun\n")
	b.WriteString("# интерфейса (system-stack local listener, поле 16.12), вернуть легаси\n")
	b.WriteString("# sing-box конфиг (redirect-in), Proxy0 up, re-bind VPN-сегментов,\n")
	b.WriteString("# dns.aaaa=deny.\n")
	b.WriteString("# Маршруты/таблицы (правила 7850/7900/8000, flush 5401-5404) сняты ДО\n")
	b.WriteString("# запуска скрипта движковой netlink-очисткой (kgate-017).\n")
	// KILLSWITCH-цепочки и INPUT-accept (kgate-014 + поле 16.12): снять вместе
	// с остальным tun-хозяйством — переживают смерть демона в iptables.
	b.WriteString(killswitchRemoveScript())
	// легаси sing-box конфиг: tun-инбаунд → redirect-in (ре-генерация
	// легаси-пути configgen), правила-матрицы вычищены. Нечитаемый роутерный
	// путь на ГЕНЕРАЦИИ — громкий отказ (волна 2 P2), не молчаливый пропуск.
	if err := rollbackSingBoxSwap(&b, e.cfg.Daemon.SingBoxBin, e.cfg.Daemon.SingBoxConfig); err != nil {
		return "", err
	}
	// intent-механика: объявляем действие (восстановление) как intent=up —
	// flapSelfHeal живого демона не должен переписать подъём на down.
	b.WriteString("echo up > /opt/etc/kgate/intent\n")
	b.WriteString(`/bin/ndmc -c "interface Proxy0 up"` + "\n")
	// re-bind: сегменты, декларированные как VPN (источник — конфиг;
	// сортировка для детерминированного скрипта)
	var vpnSegs []string
	for seg, pol := range e.cfg.Policies.Segments {
		if pol == policy.PolicyVPN && ndmSegTokenOK(seg) {
			vpnSegs = append(vpnSegs, seg)
		}
	}
	sort.Strings(vpnSegs)
	for _, seg := range vpnSegs {
		fmt.Fprintf(&b, "/bin/ndmc -c \"policy %s %s\"\n", seg, policy.PolicyVPN)
	}
	// dns.aaaa=deny (волна 2 P2, rollback-хвост): deny-REDIRECT правилен
	// ТОЛЬКО при живом демоне — фильтр обязан СЛУШАТЬ, иначе REDIRECT в
	// пустоту = чёрная дыра LAN DNS. Демон жив — REDIRECT-форма (демон
	// поднимет и держит фильтр); мёртв (rollback после kill -9) —
	// direct-DNAT S99-стиля: host/dns_filter_listen парсит САМ СКРИПТ
	// (исполняется на роутере, yaml там есть).
	// Волна 3 P2: проба `pgrep -f` — голое `pgrep -x kgate` / `pidof kgate`
	// матчило и САМ CLI-процесс, исполняющий rollback (cmdline «kgate routes
	// rollback», то же имя бинарника) → мёртвый демон классифицировался
	// живым → deny-REDIRECT в пустоту. -f матчит полный cmdline; волна 4 P3:
	// якорь ^ + канонический путь демона — незаякоренный substring «kgate
	// serve» матчит и ЧУЖИЕ cmdline (эмпирически подтверждённая ложная
	// «живость»). Путь каноничен: deploy ставит бинарник в /opt/sbin/kgate
	// (S99kgate:3 DAEMON).
	b.WriteString("if pgrep -f \"^/opt/sbin/kgate serve\" >/dev/null 2>&1; then\n")
	b.WriteString(dnsFilterIptablesScript(portOfListen(e.cfg.Daemon.DNSFilterListen), dnsUpstreamPort))
	b.WriteString("\nelse\n")
	b.WriteString(rollbackDirectDNSScript())
	b.WriteString("\nfi\n")
	b.WriteString("\n")
	b.WriteString("echo rollback-done\n")
	return b.String(), nil
}

// routerYamlPath — путь рендера конфига на роутере (S99kgate serve -c);
// rollback-скрипт исполняется на роутере и парсит его сам (CLI-двойник —
// main.routerCfgPath; держать синхронно).
const routerYamlPath = "/opt/etc/kgate/kgate.yaml"

// rollbackDirectDNSScript — direct-DNAT-форма DNS-цепочки для rollback-скрипта
// при мёртвом демоне (волна 2 P2): цель — собственный DNS-прокси роутера
// (host из kgate.yaml при IP-форме, фолбэк wanDNS), listen-порт —
// dns_filter_listen (фолбэк 5399). sed-морфология парсинга — та же, что в
// S99kgate stop-ветке (порты дублируются shell-ом по необходимости). Мутирующие
// вербы с маркерами KGATE_FAIL, идемпотентные пробы 2>/dev/null — та же
// дисциплина, что dnsDirectIptablesScript (каскад P1).
func rollbackDirectDNSScript() string {
	return "ROUTER_IP=$(sed -n 's/^[[:space:]]*host:[[:space:]]*\"\\{0,1\\}\\([0-9][0-9.]*\\)\"\\{0,1\\}[[:space:]]*$/\\1/p' " + routerYamlPath + " 2>/dev/null | head -n 1)\n" +
		`case "$ROUTER_IP" in ''|*[!0-9.]*) ROUTER_IP="` + wanDNS + `" ;; esac
LISTEN_PORT=$(sed -n 's/^[[:space:]]*dns_filter_listen:[[:space:]]*"\{0,1\}\([^":]*\):\([0-9][0-9]*\)"\{0,1\}[[:space:]]*$/\2/p' ` + routerYamlPath + ` 2>/dev/null | head -n 1)
case "$LISTEN_PORT" in ''|*[!0-9]*) LISTEN_PORT="5399" ;; esac
` + dnsDirectIptablesBody("${ROUTER_IP}", "${LISTEN_PORT}", dnsUpstreamPort)
}

// RollbackScript — экспортированная точка генерации rollback-скрипта (CLI
// `kgate routes rollback`; одна точка отката M1, ADR-0002 п.5-6). С kgate-017
// скрипт — только не-netlink хвост (kill-цепочки/ndmc/sing-box/DNS);
// маршрутную часть снимает RouteRollback до запуска скрипта. Скрипт
// исполняется НА РОУТЕРЕ (ndmc/iptables/sing-box) — CLI печатает его и
// запускает локальным /bin/sh. Генерация при нечитаемом роутерном конфиге —
// громкий отказ (волна 2 P2): скрипт с молчаливо пропущенным шагом
// восстановления sing-box опаснее отказа генерации.
func RollbackScript(cfg *model.Config) (string, error) {
	e := &routeEngine{cfg: cfg, warned: map[string]bool{}}
	return e.rollbackScript()
}

// rollbackSingBoxSwap — шаг rollback-скрипта: восстановление легаси-конфига
// sing-box (tun-инбаунд снят, redirect-in :1081 возвращён, правила-матрицы
// вычищены — legacySingBoxConfig, каскад P1). Текущий конфиг читается на
// ГЕНЕРАЦИИ скрипта и встраивается quoted-heredoc'ом (JSON — sh-безопасный
// контент); check до подмены, отказ check мусор не оставляет.
//
// Волна 2 P2: конфиг пуст/нечитаем НА ГЕНЕРАЦИИ — error наверх (CLI отвалится
// громко с подсказкой), не молчаливый echo в скрипте: молча-пропущенный шаг
// оставил бы роутер в tun-форме под видом отката. Легаси-форма не собирается
// из ЧИТАЕМОГО конфига — честный echo в скрипте (файл может измениться на
// роутере между генерацией и исполнением; rollback правил/цепочек всё равно
// полон — трафик идёт напрямую). Волна 2 P2 (rollback-хвост): killall -9
// sing-box ТОЛЬКО после успешных check+mv — отказ swap не убивает движок;
// финальные echo честные (статус каждого шага).
func rollbackSingBoxSwap(b *strings.Builder, singBoxBin, configPath string) error {
	if configPath == "" {
		return fmt.Errorf("singbox_config не задан в конфиге — легаси-конфиг sing-box не восстановить (поправь конфиг: секция daemon)")
	}
	cur, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("роутерный конфиг %s не читается на хосте генерации (%v) — скрипт молча пропустил бы шаг восстановления; запускать на роутере либо использовать --print с живым роутерным путём", configPath, err)
	}
	legacy, err := legacySingBoxConfig(cur)
	if err != nil {
		fmt.Fprintf(b, "echo \"KGATE_ROLLBACK: легаси-конфиг не собирается (%v) — шаг пропущен\"\n", err)
		return nil
	}
	newPath := configPath + ".rollback"
	fmt.Fprintf(b, "cat > %s <<'KGATE_ROLLBACK_EOF'\n", shQuote(newPath))
	b.Write(legacy)
	b.WriteString("KGATE_ROLLBACK_EOF\n")
	fmt.Fprintf(b, "if %s check -c %s >/dev/null 2>&1; then\n", shQuote(singBoxBin), shQuote(newPath))
	fmt.Fprintf(b, "  if mv %s %s; then\n", shQuote(newPath), shQuote(configPath))
	b.WriteString("    echo \"KGATE_ROLLBACK: легаси-конфиг восстановлен\"\n")
	// перезапуск движка ТОЛЬКО после успешной подмены (волна 2 P2): отказ
	// swap не убивает живой tun-движок. При живом демоне supervisor сам
	// поднимет sing-box с новым конфигом; при остановленном — S99kgate start.
	b.WriteString("    killall -9 sing-box 2>/dev/null\n")
	b.WriteString("    echo \"KGATE_ROLLBACK: движок перезапущен с легаси-конфигом (или поднимет S99kgate)\"\n")
	b.WriteString("  else\n")
	fmt.Fprintf(b, "    rm -f %s\n", shQuote(newPath))
	b.WriteString("    echo \"KGATE_ROLLBACK: mv не удался — файл не заменён, движок НЕ убит (tun-инбаунд сохранён; правила/цепочки уже сняты — трафик напрямую)\"\n")
	b.WriteString("  fi\n")
	b.WriteString("else\n")
	fmt.Fprintf(b, "  rm -f %s\n", shQuote(newPath))
	b.WriteString("  echo \"KGATE_ROLLBACK: sing-box check отверг легаси-конфиг — файл не заменён, движок НЕ убит (текущий tun-конфиг работает дальше)\"\n")
	b.WriteString("fi\n")
	return nil
}

// netlinkWatch — подписка на RTM_NEWADDR/RTM_DELADDR (IPv4+IPv6 ifaddr
// группы): PD-ротация/флап дают событие → событие в канал → пересборка в
// loop'е (≤5 с контракт ADR-0002 п. 5 / kgate-012). Буферизированный канал +
// non-blocking send: события не блокируют ядро уведомлений, потери
// компенсируются тиком супервизора.
func netlinkWatch(events chan<- struct{}) (func(), error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	// Recvfrom с таймаутом: close() из другой горутины не будит blocked-recv —
	// выход из цикла по done проверяется каждые ≤2 с.
	tv := unix.Timeval{Sec: 2}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("netlink rcvtimeo: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer unix.Close(fd)
		buf := make([]byte, 8192)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue // EAGAIN (таймаут чтения) / EINTR
				}
			}
			select {
			case <-done:
				return
			default:
			}
			scanNetlinkAddrs(buf[:n], events)
		}
	}()
	stop := func() { close(done) } // fd закрывает горутина чтения на выходе
	return stop, nil
}

// scanNetlinkAddrs — проходит серию nlmsghdr в datagram'е и на каждый
// RTM_NEWADDR/RTM_DELADDR шлёт сигнал в events. nlmsghdr в host byte order
// (little-endian arm64/x86_64 — целевые платформы демона).
//
// Границы каскад 16.12 P2 (security leg): длина сообщения — int64 с верхней
// границей; на 32-битных сборках (mipsle, int32) кривой/усечённый unicast от
// локального процесса (portid виден в /proc/net/netlink, CAP_NET_ADMIN не
// нужен) переполнял off в отрицательное → паника демона.
func scanNetlinkAddrs(buf []byte, events chan<- struct{}) {
	const nlmsgHdrLen = 16 // unix.NLMSG_HDRLEN
	for off := 0; off+nlmsgHdrLen <= len(buf); {
		l := int64(binary.LittleEndian.Uint32(buf[off:]))
		t := binary.LittleEndian.Uint16(buf[off+4:])
		if l < nlmsgHdrLen || int64(off)+l > int64(len(buf)) {
			return
		}
		if t == unix.NLMSG_ERROR || t == unix.NLMSG_DONE {
			return
		}
		if t == unix.RTM_NEWADDR || t == unix.RTM_DELADDR {
			select {
			case events <- struct{}{}:
			default: // канал полон: тик компенсирует
			}
		}
		off += int((l + 3) &^ 3) // NLMSG_ALIGN
	}
}
