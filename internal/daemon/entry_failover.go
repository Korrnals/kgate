package daemon

// entry_failover — автоматический фейловер hy2-ВХОДА туннеля (поле 15.12 и
// 16.12: первый вход cdn.srwx.app=203.0.113.20, vm-cloud, ПОВТОРНО флапал по
// UDP; ручное переключение на резерв 198.51.100.10 — beget, SNI/сертификат те
// же, route-pin'ы на месте — работало оба раза; IP здесь — плейсхолдеры
// RFC5737). Владелец запросил ПОСТОЯННОЕ
// количественное решение в демоне.
//
// Механика (согласована с владельцем):
//
//	probe    — HTTP GET на clash API sing-box …/proxies/hy2-out/delay
//	           ({"delay":N} = жив; {"message":…}/таймаут/ошибка = мёртв);
//	           bind'ы — из clashEndpoints() (локальный + LAN, живой конфиг
//	           может слушать любой; рабочий кешируется, при его смерти —
//	           перебор заново). Отказ КАНАЛА наблюдения (ни один bind не
//	           отвечает / не-200) — НЕ смерть входа: счётчик заморожен;
//	порог    — 3 неудачные пробы ПОДРЯД (интервал проб ~30s) = деградация
//	           подтверждена количественно, не по единичному флапу;
//	свитч    — точечная правка живого конфига: "server": "<old>" → "<next>"
//	           (next = следующий по кругу из tun.entry_failover, порядок =
//	           приоритет) + рестарт sing-box (паттерн applyGeneratedConfig:
//	           mgr.restart, supervisor подхватит);
//	cooldown — 60s между свитчами (гейт от дребезга);
//	stick    — пробуется ТОЛЬКО текущий вход; авто-возврата на первый НЕТ
//	           (осознано: вход с хвостом отказов не подхватывается молча;
//	           возврат — владельцем вручную или при следующем деплое:
//	           конфигген переносит server из живого конфига, свитч переживает
//	           регенерацию — cur-preserve, тест configgen preservation).
//
// Границы ответственности (задокументировано в отчёте среза): проба идёт
// через живой clash-порт движка — если sing-box мёртв ЦЕЛИКОМ, фейловер
// молчит: это зона супервизора (mgr.ensure), не фейловера. Пины endpoint'ов
// ведёт syncServerPin (динамическая сверка по живому конфигу — после свитча
// новый вход сам попадает в want на ближайшем тике); здесь — только WARN,
// если пина на вход нет (петля-окно ≤1 тик).
//
// Карта advisory-ключей (волна-5 P3; дополнена и выправлена волной-6/7 P3):
// жизненный цикл × чем гасится. Истина — пер-сайт комментарии (ссылки
// ниже), эта сводка — карта против дрейфа; дрейф ловит механический
// coverage-тест (TestLifecycleMap_CoversAllWarnKeys: множество ключей
// warnOnce/ksWarnOnce/ksWarnRoll ↔ строки карты; гейт micro_w6 волной-G
// расширен на ksWarnRoll). Семейства: entryFO = entryFOState.warned
// (warnOnce/clearWarn(Prefix), этот файл), killswitch = ksKillWarned
// (ksWarnOnce/ksWarnRoll G5-1 + ksClear*, 3 файла). «эпизод» = повторное нарушение
// логируется заново; «lifetime» = один WARN на жизнь процесса; «value-key»
// = ключ несёт значение причины («prefix:<значение>») — смена значения
// внутри семейства логируется заново, повтор той же причины молчит.
//
//	ключ                      семейство  цикл              чем гасится
//	cfg-read                  entryFO    эпизод            успешное чтение живого конфига — до ветвления (волна-4)
//	blocked:<причина>         entryFO    эпизод/value-key  clearWarnPrefix("blocked") на обоих success-выходах entryResolveOutbound (волна-5 P3)
//	remap-ring                entryFO    эпизод            возврат канона hy2-out (canonical-ветка entryResolveOutbound; re-arm от возврата — микро-волна-2)
//	notinlist:<cur>           entryFO    эпизод/value-key  clearWarnPrefix("notinlist") при возврате cur в список (волна-5 P3: всё семейство, не только cur)
//	single                    entryFO    lifetime          не гасится (один вход — состояние персистентно)
//	infra                     entryFO    эпизод            зелёная проба (канал наблюдения восстановился)
//	degraded, cooldown        entryFO    эпизод            зелёная проба / успешный свитч
//	pinresolve:<entry>        entryFO    lifetime          не гасится (DNS-резолв входа не удался; сверку держит syncServerPin)
//	pinnov4:<entry>           entryFO    lifetime          не гасится (v4-пин появится из нового живого конфига)
//	pin:<entry>               entryFO    эпизод            clearWarn("pin:"+entry) при найденном пине (syncServerPin)
//	reality-active, fb-off-desync, reality-infra, fbdead, fb-infra   entryFO  эпизод  возврат reality/hy2-канала (entry_failover.go:379-521 — карта волны-5 ошибочно звала entry_fallback.go; пересчёт по пин-дереву волна-Е E5: +2 строки карты E1 и +константы/owned-блок E5 над тиком сдвинули сайт; фикс-подсрез C1: +1 строка sig-unknown над семействами сдвинул конец 517→518)
//	fbfail                    entryFO    lifetime          не гасится (отказ fb-свитча — один WARN на процесс)
//	sig, sig2                 killswitch эпизод            зелёная сигнатура kill-цепочек (tun_apply.go)
//	sig-unknown               killswitch эпизод            обе семьи читаемы (per-family rc-проба, C1 F-1: KN без ip6tables — unknown, не снос; steady read-only жив) (tun_apply.go)
//	genfail:<причина>         killswitch эпизод/value-key  ksClearWarnPrefix("genfail") при успешной генерации
//	bridge-host:<причина>     killswitch эпизод/value-key  ksClearWarnPrefix("bridge-host") при успешном резолве моста
//	dns-defer                 killswitch эпизод            дефер разрешён (полная перегенерация / конфиг сошёлся)
//	routeguard:<summary>      killswitch эпизод/value-key  ksClearWarnPrefix("routeguard") при guard off (шум на СМЕНУ состояния guard'а — iface/пулы/pending; route-loop leg v1.19.x, tun_apply.go)
//	apply:<chain>             killswitch эпизод            ksClearWarn("apply:"+chain) после чистого apply цепочки (tun_apply.go)
//	wan                       killswitch эпизод            живой WAN-интерфейс (tun_apply.go)
//	marks                     killswitch эпизод            ndm-fwmark обнаружены (tun_apply.go)
//	ks-stale                  killswitch эпизод            fresh-резолв сегментов доехал (снос при недоступной host-таблице обслуживается по снимку сегментов — волна-Е E1, tun_apply.go)
//	ks-nosnap                 killswitch эпизод            fresh-резолв сегментов доехал (снимка ещё нет — только read-only свёрка, мутирующих вербов ноль — волна-Е E1, tun_apply.go)
//	sysctl:read               killswitch эпизод            sysctl-буферы прочитаны (sysctls.go)
//	sysctl                    killswitch эпизод            применение sysctl сошлось (sysctls.go)
//	ru-exit:noselect          killswitch lifetime          не гасится (режим включён, фронт/outbound не выбран — не NL)
//	ru-direct:dead-uri        killswitch lifetime          не гасится (off, прямой путь мёртв при задекларированном URI — reject, не молча ru-exit)
//	ru-direct:none            killswitch lifetime          не гасится (нет живого не-VPN интерфейса)
//	tick:hosttbl              killswitch эпизод            ksClearWarn("tick:hosttbl") при читанной host-таблице (loudRoll-щеколда с окном/свёрткой, волна G нога D G5-1, tun_apply.go)
//	tick:resolve              killswitch эпизод            ksClearWarn("tick:resolve") при успешном резолве сегментов (G5-1, tun_apply.go)
//	tick:cfgread              killswitch эпизод            ksClearWarn("tick:cfgread") при читаемом sing-box конфиге (G5-1, tun_apply.go)
//
// Атрибуция и чистка (волна-6/7; формат range-цитат — микро-раунд-7:
// файл+семейство без границ ЛИБО точный диапазон 379-521): reality/fb-
// семейство живёт в ЭТОМ файле (entry_failover.go:379-521 — правка
// микро-раунда-7 остановилась за 9 строк: прежние сайты 474/478; пересчёт
// по пин-дереву — микро-раунд-9 W11-QA: прежние 280-454 считали по дереву
// ДО вставки +13 строк шапки раунда-8; волна-Е E5 — ещё сдвиг (константы
// инференции и owned-блок над тиком; C1 sig-unknown +1 строка карты — fb-infra:517, fbdead:521 (волна G нога D G5-1: +3 строки карты tick:* над семействами сдвинули сайты 514/518→517/521)); якорь
// бракетится механически — уехавший красит тест), не в
// entry_fallback.go; фантомный ключ «remap» снят с карты и из кода
// (мёртвый fo.clearWarn("remap") гасил никогда не armed ключ — warnOnce
// на «remap» нет ни в одном файле; remap-адвизори — это setFoNote-строка
// статуса, см. абзац ниже). Clear-сторона карты тоже под механическим
// тестом (микро-раунд-7; семантика прод — микро-раунд-8): каждый
// clearWarn/clearWarnPrefix/ksClearWarn/ksClearWarnPrefix обязан бить по
// armed-ключу — ПОЛНЫЕ литералы clearWarn/ksClearWarn матчатся ТОЧНО
// (прод удаляет точный ключ: типографский clearWarn("pin") мимо armed
// «pin:<entry>» красит), префикс семейства — только для *Prefix-методов и
// конкатенаций («pin:"+entry»: статически виден лишь литеральный префикс) —
// дефект класса «remap» (clear по никогда не armed) краснит тест.
//
// Вне карты — соседние log-once семейства со СВОИМИ receiver'ами и своей
// жизненной дисциплиной (карта покрывает только entryFO и killswitch;
// перечень полный, микро-раунд-7; анкеры/объём — микро-раунд-8):
// dnsHealthMonitor.warnOnce/clearWarn (dnshealth.go:404/:412, 21 вызов
// warnOnce), routeEngine.warnOnce/clearWarn (routes.go:278/:286, 17
// вызовов), subRefreshState.warnOnce/clearWarn (subscribe_refresh.go),
// pinWarned (daemon.go — семейство сверок пинов). Контракт семейного
// guard'а (TestLifecycleMap_CoversAllWarnKeys) — ДВЕ механические ноги
// (микро-раунд-8): (1) warn-методы канонических имён warnOnce/ksWarnOnce/
// clearWarn/clearWarnPrefix/ksClearWarn/ksClearWarnPrefix — НОВОЕ имя
// метода не считается семейством (сначала расширь guard и этот список);
// (2) состояние семейства — поле struct'а map[string]bool с warn в ИМЕНИ
// ПОЛЯ (warned/ksKillWarned/pinWarned — naming-конвенция): детекция по
// состоянию не зависит от имён методов, новое семейство не ускользает
// переименованием; warn ищется во ВСЕХ именах поля (multi-name —
// микро-раунд-9, W11-QA/design). Честная строка пределов детекции
// (микро-раунд-9): принимается ТОЛЬКО литеральный map[string]bool —
// named-type/alias-поле (type warnSet map[string]bool), embedded-структура
// и var-уровень (ValueSpec) НЕ детектируются (в пакете таких нет;
// намеренно — резолв *ast.Ident в TypeSpec дал бы непрокрытую векторами
// механику): конверсия поля существующего семейства красит ОБРАТНУЮ ногу
// guard'а (тип registry перестаёт быть в states), новое семейство ловит
// нога методов (1). Тип с warn-методом или warn-состоянием вне этого
// списка краснит guard.
//
// Отдельно от warn-ключей: заметка в Status.Failover (setFoNote) —
// статус-поверхность, ОДИН источник (волна-Е E5): каждый выход резолвера
// перезаписывает её фактом — canonical «hy2-out» (прежде писало «», а поле на
// пустой заметке печатало хардкод-канон: после рестарта демона статус ~до
// первого резолва лгал «hy2-out» — мигание blocked↔hy2-out поля 28.12);
// детеминированный ремап — remap-строка (волна-5 P3: в т.ч. при
// same-tag-восстановлении, прежде оставался blocked-остаток); blocked —
// причина + кандидаты + remedy-команда; пустая заметка теперь означает ровно
// «резолвер ещё не выполнялся» → поле печатает pending.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"kgate/internal/model"
	"kgate/internal/policy"
	"kgate/internal/subscribe"
)

// Ратифицированные параметры фейловера (согласованы с владельцем, поле
// 15.12/16.12). Меняются только через владельца — тесты завязаны на значения.
const (
	// entryProbeOutbound — outbound-тег туннеля в sing-box конфиге (статичный
	// скелет deploy; подписочный merge переименовывает — тогда WARN, см.
	// entryCurrentServer).
	entryProbeOutbound = "hy2-out"
	// entryProbeQueryTimeoutMS — query-параметр timeout (мс) самой пробы
	// sing-box'а: движение Generate 204 через hy2-out с этим потолком.
	entryProbeQueryTimeoutMS = 5000
	// entryProbeTimeout — HTTP-таймаут клиента демона: чуть больше query
	// timeout, чтобы ответ {"message":…} (отказ пробы) успел приехать и
	// трактоваться как «мёртв» ДАННЫМИ ответа, а не голым сетевым таймаутом.
	entryProbeTimeout = 6 * time.Second
	// entryProbeEveryTicks — проба каждые 2 супервизорных тика (~30s при
	// дефолтном тике 15s). Единый тик-цикл с остальным self-heal — никакой
	// своей горутины и своей гонки с tickMu.
	entryProbeEveryTicks = 2
	// entryFailThreshold — деградация подтверждена после 3 неудачных проб
	// ПОДРЯД (~90s устойчивого отказа): единичный флап UDP фейловер не трогает.
	entryFailThreshold = 3
	// entrySwitchCooldown — минимальная пауза между свитчами: гейт от дребезга
	// (деградация обоих входов не должна молотить рестартами каждую минуту).
	entrySwitchCooldown = 60 * time.Second
	// entryExpectedTunnelType — ожидаемый тип туннельного ВХОДА (волна-Е E5):
	// статичный контракт фичи, а не догадка — скелет
	// examples/etc/sing-box/config.json объявляет hy2-out type hysteria2,
	// декларация tun.entry_failover — «список hy2-входов» (model/config.go),
	// проба/правка заточены под hy2-вход. Используется ТОЛЬКО как tie-break
	// при неоднозначности (несколько туннельных кандидатов с server): если
	// совпадений по типу ноль или больше одного — угадывание запрещено,
	// вердикт blocked. На mipsel-боксах с vless-only фидом путь туннеля
	// (route.final/селектор) различает кандидатов и без типа.
	entryExpectedTunnelType = "hysteria2"
)

// entryNonTunnelTag — true для служебных owned-тегов outbounds, которые НЕ могут быть
// кандидатом туннельного входа (волна-Е E5, улика поля 28.12: hy2-вход
// sub-cdn.srwx.app, транспортный фолбэк reality-out и выход ru-exit живут
// на ОДНОМ IP и различаются структурой владения, а не server'ом):
//   - subscribe.RuntimeTagFallback («reality-out») — операторский reality-
//     транспорт (entry_fallback.go перепинтит ПРАВИЛА, не является туннелем);
//   - subscribe.RuntimeTagRUExit   («ru-exit»)     — kgate-рендер из
//     subscription.ru_exit (ru_failover.go augmentRUExitOutbound).
//
// Правка server кольцом и так идёт по ВСЕМ outbound'ам с тем же токеном
// (entryRewriteServer), а проба/владение тегом — нет: ремап на служебный
// outbound бил бы по чужой фиче. Единственный источник строк — константы
// subscribe (расхождение = красная сюита, прецедент ruExitTag-пина).
func entryNonTunnelTag(tag string) bool {
	return tag == subscribe.RuntimeTagFallback || tag == subscribe.RuntimeTagRUExit
}

// entryFOState — состояние фейловера (одна на жизнь процесса; обращения —
// только из tunTick, т.е. сериализованы tickMu / стартовой фазой Run).
type entryFOState struct {
	tickCount  int             // тик-счётчик: проба на каждом entryProbeEveryTicks-м тике
	fails      int             // подряд неудачных проб ТЕКУЩЕГО входа
	lastSwitch time.Time       // момент последнего свитча (cooldown-гейт)
	awaitGreen bool            // свитч был: ждём первую зелёную пробу нового входа («поднялся, hy2 OK»)
	started    bool            // стартовая проверка пинов выполнена (один раз)
	probeEP    string          // закешированный отвечающий bind clash API ("" = нет — перебор с начала списка)
	effTag     string          // фактический тег туннельного outbound живого конфига ("" = ещё не резолвился; канон entryProbeOutbound, ремап — entryResolveOutbound)
	warned     map[string]bool // log-once per состояние (паттерн pinWarned)
	// Fallback-слой (entry_fallback.go): активный транспорт правил + возврат.
	fallbackMode      string // hy2 | reality — куда указывают правила (детект на бут)
	fallbackUsable    bool   // reality-out настроен (false после первого 404 пробы; re-arm — re-probe)
	hy2Green          int    // зелёных проб hy2 подряд в reality-режиме (возврат по streak)
	realityRed        int    // красных проб reality подряд в reality-режиме (смерть фолбэка → возврат)
	fallbackLatchTick bool   // latch-режим: reality-out не настроен (периодический re-probe)
	latchDead         int    // счётчик мёртвых проб в latch-режиме (окно re-probe = 3)
}

func (s *entryFOState) warnOnce(logger func(string), key, msg string) {
	if s.warned == nil {
		s.warned = map[string]bool{}
	}
	if s.warned[key] {
		return
	}
	s.warned[key] = true
	logger(msg)
}

func (s *entryFOState) clearWarn(key string) { delete(s.warned, key) }

// clearWarnPrefix — очистка всего семейства cause-class-ключей «prefix:<…>»
// (образец — ksClearWarnPrefix, tun_apply.go): успех гасит ВСЕ причины
// семейства, не только последнюю — ручное перечисление ключей дрейфует
// (третья причина = молчаливый остаток, волна-5 P3).
func (s *entryFOState) clearWarnPrefix(prefix string) {
	for k := range s.warned {
		if strings.HasPrefix(k, prefix+":") {
			delete(s.warned, k)
		}
	}
}

// ---- сеамы (nil = прод; тестам нужны детерминированные проба/время/рестарт) ----

// entryProbeGetFn — HTTP GET пробы (HTTP-status + тело); nil = прод net/http.
type entryProbeGetFn func(url string, timeout time.Duration) (int, []byte, error)

// entryProbeVerdict — класс исхода пробы (review P2): отказ КАНАЛА наблюдения
// (ни один clash-bind не отвечает / API отвечает не-200) не должен имитировать
// смерть ЗДОРОВОГО входа — в порог деградации считаются только probe-protocol
// отказы (данные из 200-ответа).
type entryProbeVerdict int

const (
	entryProbeAlive entryProbeVerdict = iota // 200 + {"delay":N} — вход жив
	entryProbeDead                           // 200-тело с отказом, не-JSON, пусто — И не-200 503/504 (отказ delay-теста, поле 17.12) — считается в порог
	entryProbeInfra                          // транспортный отказ всех bind'ов, 401/404 — аномалия канала, счётчик ЗАМОРОЖЕН
)

// entryFailoverTick — вызов из tunTick КАЖДЫЙ супервизорный тик (до легаси-
// early-return: hy2-вход общий для tun- и fallback-режимов). Внутри — тик-
// счётчик, гейты и state machine. Пустой список = ноль активности
// (байт-в-байт совместимость: ни пробы, ни лога, ни IO).
func (d *Daemon) entryFailoverTick(logger func(string)) {
	entries := d.cfg.Tun.EntryFailover
	if len(entries) == 0 {
		return // фича выключена декларацией — поведение как до среза
	}
	fo := d.entryFOState()
	// Fallback-режим сверяется с живым конфигом КАЖДЫЙ тик (security-ревью
	// 0ceb40b P1-в): регенератор/деплой могут откатить final — sticky-детект
	// на бут залипал бы mode против фактических правил.
	if m := d.fallbackDetectMode(); m != fo.fallbackMode {
		logger("entry-failover: режим fallback-слоя " + fo.fallbackMode + " → " + m + " (по живому конфигу)")
		fo.fallbackMode = m
		fo.hy2Green = 0
		fo.realityRed = 0
	}
	fo.tickCount++
	if len(entries) < 2 {
		// один вход в списке: круговое переключение вырождено (свитч сам в себя
		// = рестарт на каждого деградацию) — фича инертна, владелец предупреждён
		fo.warnOnce(logger, "single", "entry-failover: в tun.entry_failover один вход — переключаться некуда, фича не активна (перечисли оба входа)")
		return
	}
	if fo.tickCount < entryProbeEveryTicks {
		return // проба не на каждый тик (~30s, тик ~15s)
	}
	fo.tickCount = 0
	if d.cfgWarn {
		return // конфиг-шаблон с плейсхолдерами — нечего пробовать
	}
	if d.intentDown() {
		fo.fails = 0 // владелец выключил туннель: мониторинг спит, счётчик в ноль
		return
	}
	if d.deployInFlight() {
		fo.fails = 0 // деплой-окно: рестарты движка легитимны — пробы лгут, счётчик в ноль
		return
	}
	if !d.entryEngineAlive() {
		// движок мёртв ЦЕЛИКОМ — зона супервизора (mgr.ensure с backoff);
		// фейловер пробует через clash-порт мёртвого движка и только надёргал бы
		// деградаций и свитчей на живом-собственной-спасалке процессе
		return
	}
	cur, ok := d.entryResolveOutbound(fo, logger)
	if !ok {
		return // громкий WARN уже отлогирован (blocked-состояние, не молчаливая деградация)
	}
	pos := -1
	for i, e := range entries {
		if e == cur {
			pos = i
			break
		}
	}
	if pos < 0 {
		fo.warnOnce(logger, "notinlist:"+cur, "entry-failover: текущий server "+cur+" вне tun.entry_failover — приоритет не определён, переключение не делаю (перечисли текущий вход в списке)")
		return
	}
	// cur вернулся в список — advisory СЕМЕЙСТВА notinlist пере-вооружается
	// (каскад волна-4: повторный эпизод того же server без clearWarn молчал;
	// волна-5 P3: гасится префиксом, не только текущим cur — иначе цепочка
	// «A вне → B в списке → A вне» оставляла ключ A и второй эпизод молчал)
	fo.clearWarnPrefix("notinlist")
	if !fo.started {
		fo.started = true
		d.entryPinCoverage(logger, cur) // стартовая проверка: пин на текущий вход есть? (WARN если нет)
	}

	verdict, why := d.entryProbe()
	if verdict == entryProbeInfra {
		// Инфра-аномалия КАНАЛА наблюдения (review P2): ни один clash-bind не
		// отвечает (движок уже отфильтрован гейтом выше — значит сеть/bind) или
		// API отвечает не-200 (401 — на clash_api добавили secret, 404 —
		// выключили). Данных о входе НЕТ: счётчик ЗАМОРОЖЕН (не reset — не
		// теряем накопленную деградацию; не ++ — отказ нашего канала не
		// имитирует смерть входа и не должен свитчить ЗДОРОВЫЙ вход).
		fo.warnOnce(logger, "infra", "entry-failover: clash API недостижим/не-200 ("+why+") — счётчик деградации заморожен, вход не трогаю (отказ канала наблюдения ≠ смерть входа)")
		fo.hy2Green = 0 // streak «3 подряд» рвётся любой не-зелёной пробой
		return
	}
	if verdict == entryProbeAlive {
		if fo.fails > 0 {
			fo.fails = 0 // зелёная проба обнуляет счётчик: порог только ПОДРЯД
			fo.clearWarn("degraded")
		}
		fo.clearWarn("cooldown")
		fo.clearWarn("infra") // канал наблюдения восстановился — инфра-WARN пере-вооружается
		if fo.awaitGreen {
			fo.awaitGreen = false
			logger("entry-failover: вход " + cur + " поднялся, hy2 OK (" + why + ")")
		}
		// Fallback-возврат (поле 17.12): в reality-режиме зелёная проба hy2
		// подтверждает выздоровление UDP-пути — после стаба возвращаем транспорт.
		if fo.fallbackMode == fallbackModeReality {
			fo.hy2Green++
			if fo.hy2Green >= fallbackRecoverStreak {
				if err := d.fallbackTransportSwitch(logger, fallbackModeHy2); err != nil {
					fo.hy2Green = 0                          // повтор на следующих зелёных
					fo.fallbackMode = d.fallbackDetectMode() // десинхрон-гвард
				} else {
					d.markEngineStart(d.entryNow())
					d.markSelfToggle()
					fo.lastSwitch = d.entryNow() // транспортный переход тоже под cooldown (P3 17.12)
					fo.hy2Green = 0
					fo.fallbackMode = fallbackModeHy2
					fo.clearWarn("reality-active")
					logger("entry-failover: hy2 восстановлен (" + why + ") — возврат с reality-fallback на основной транспорт")
				}
			}
		}
		return
	}
	fo.fails++ // entryProbeDead: отказ delay-теста — считается в порог
	// 404-latch re-probe (devil's advocate P2, волн-2 P2): счётчик ЛОКАЛЬНЫЙ
	// лача — кольцевой fails сбрасывается свитчами, триггер на нём недостижим.
	// Окно: каждые 3 мёртвые пробы hy2 (~90s) — оператор армировал
	// reality-out → un-latch громко, рестарт демона не требуется.
	if !fo.fallbackUsable && fo.fallbackLatchTick {
		fo.latchDead++
		if fo.latchDead >= 3 {
			fo.latchDead = 0
			if fv, _ := d.fallbackProbe(fo); fv == fallbackAlive {
				fo.fallbackUsable = true
				logger("entry-failover: reality-out появился в конфиге и жив — fallback-слой перевооружён")
			}
		}
	}
	if fo.fails < entryFailThreshold {
		return // количественный порог не набран — единичные флапы молчат
	}
	fo.warnOnce(logger, "degraded", "entry-failover: вход "+cur+" деградировал ("+fmt.Sprint(fo.fails)+" таймаутов подряд: "+why+")")
	if since := d.entryNow().Sub(fo.lastSwitch); !fo.lastSwitch.IsZero() && since < entrySwitchCooldown {
		fo.warnOnce(logger, "cooldown", "entry-failover: деградация на "+cur+", но cooldown "+entrySwitchCooldown.String()+" не истёк (прошло "+since.Round(time.Second).String()+") — свитч отложен")
		return
	}
	// Fallback-уровень (поле 17.12): полный UDP-блок делает кольцо впустую —
	// сначала reality-TCP; кольцо — только если и он мёртв.
	if fo.fallbackMode == fallbackModeReality {
		// Кольцо приостановлено, но САМ reality под наблюдением: его смерть
		// (3 подряд) возвращает hy2-кольцо к жизни (возврат с reality —
		// поле-решение: без этого система замирает на мёртвом TCP навсегда).
		fv, fwhy := d.fallbackProbe(fo)
		switch fv {
		case fallbackAlive:
			fo.realityRed = 0
			fo.warnOnce(logger, "reality-active", "entry-failover: hy2-вход деградировал при активном reality-fallback — кольцо приостановлено (возврат по "+fmt.Sprint(fallbackRecoverStreak)+" зелёным пробам hy2 ПОДРЯД или "+fmt.Sprint(entryFailThreshold)+" красным reality)")
			fo.clearWarn("reality-infra") // канал наблюдения ответил — инфра-WARN пере-вооружается
			fo.fails = 0
			fo.hy2Green = 0
		case fallbackOff:
			// P2 (ревью 17.12, QA+Quality независимо): правила перепонтированы
			// на reality-out, но outbound из живого конфига исчез (десинхрон:
			// упали рестарт+откат, либо subscribe update заменил конфиг целиком).
			// Молча обнулять счётчики = мёртвое зависание без единого WARN.
			// Громко репортим и репоинтимся назад на hy2-кольцо.
			fo.warnOnce(logger, "fb-off-desync", "entry-failover: правила указывают на reality-out, но reality-out в живом конфиге не найден (десинхрон) — возврат на hy2-кольцо")
			serr := d.fallbackTransportSwitch(logger, fallbackModeHy2)
			if serr == nil {
				d.markEngineStart(d.entryNow())
				d.markSelfToggle()
				fo.lastSwitch = d.entryNow()
				fo.fallbackMode = fallbackModeHy2
				fo.realityRed = 0
				fo.fails = 0
				fo.hy2Green = 0
				fo.clearWarn("reality-active")
				fo.clearWarn("fb-off-desync") // P3 quality-ревью: повторный десинк в жизни процесса молчать не должен
				logger("entry-failover: десинхрон устранён — транспорт возвращён на hy2-кольцо")
				return
			}
			// возврат не удался: повтор на следующем тике; repointOutbound
			// ошибку не логирует сам — выводим здесь, иначе цикл ретраев
			// безлогов (security-ревью 17.12 P3)
			logger("entry-failover: возврат на hy2 при десинхроне не удался: " + serr.Error())
			fo.realityRed = 0
			fo.fails = 0
			fo.hy2Green = 0
			return
		case fallbackInfra:
			// P2 (ревью 17.12, Design+Quality независимо): отказ канала
			// наблюдения ≠ смерть reality — та же доктрина, что на hy2-стороне
			// (entryProbeInfra → заморозка). НИ ОДИН счётчик не тикает и не
			// сбрасывается: realityRed и fails сохраняют накопленное (P3
			// quality-ревью: сброс fails = ~90 с повторного набора порога на
			// каждый инфра-эпизод), порог двигает только Dead.
			fo.warnOnce(logger, "reality-infra", "entry-failover: канал наблюдения не ответил ("+fwhy+") — счётчики заморожены")
			fo.hy2Green = 0
		case fallbackDead:
			fo.realityRed++
			if fo.realityRed >= entryFailThreshold {
				logger("entry-failover: reality-fallback умер (" + fwhy + ", " + fmt.Sprint(fo.realityRed) + " подряд) → возврат на hy2-кольцо (входы перепробуются заново)")
				fo.realityRed = 0
				if err := d.fallbackTransportSwitch(logger, fallbackModeHy2); err == nil {
					d.markEngineStart(d.entryNow())
					d.markSelfToggle()
					fo.lastSwitch = d.entryNow() // транспортный переход тоже под cooldown (P3 17.12)
					fo.fallbackMode = fallbackModeHy2
					fo.hy2Green = 0
					fo.clearWarn("reality-active")
					return
				}
				logger("entry-failover: возврат на hy2 не удался — повтор на следующем тике")
				return
			}
			fo.fails = 0
			fo.hy2Green = 0
		}
		return
	}
	if fo.fallbackUsable {
		if fv, fwhy := d.fallbackProbe(fo); fv == fallbackAlive {
			fo.clearWarn("fbdead") // ре-вооружение: следующая смерть reality логируется заново
			switchErr := d.fallbackTransportSwitch(logger, fallbackModeReality)
			if switchErr == nil {
				// Контракт кольца (поле-приёмка 11.11): свежий startedAt +
				// 30s markSelfToggle — иначе flapSelfHeal в окне прогрева
				// примет Proxy0-вниз за «веб-тумблер» и заглушит туннель.
				d.markEngineStart(d.entryNow())
				d.markSelfToggle()
				fo.lastSwitch = d.entryNow() // транспортный переход тоже под cooldown (P3 17.12)
				fo.clearWarn("fb-infra")     // P3 quality-ревью: инфра-канал восстановился — WARN пере-вооружается
				fo.fallbackMode = fallbackModeReality
				fo.fails = 0
				fo.clearWarn("degraded")
				fo.awaitGreen = false
				logger("entry-failover: hy2-вход деградировал (" + why + ") → reality-TCP жив (" + fwhy + ") — правила перепонтированы, транспорт переключён")
				return
			}
			fo.warnOnce(logger, "fbfail", "entry-failover: переключение на reality не удалось ("+switchErr.Error()+") — обычный кольцевой свитч")
			// Десинхрон-гвард (state-machine ревью): рестарт упал + откат упал
			// → mode может не соответствовать правилам; сверяем с живым конфигом
			fo.fallbackMode = d.fallbackDetectMode()
			fo.hy2Green = 0
		} else if fv == fallbackOff {
			// latch: фича off (re-arm — локальный счётчик, рестарт не нужен)
			fo.fallbackUsable = false
			fo.fallbackLatchTick = true
			fo.latchDead = 0
		} else if fv == fallbackInfra {
			// P3 (ревью 17.12, QA): инфра-отказ канала наблюдения ≠ смерть
			// reality — кольцевой свитч не расходуем (порог уже набран:
			// fails СОХРАНЯЕТСЯ — перепроба на следующем тике, P3 quality-ревью)
			fo.warnOnce(logger, "fb-infra", "entry-failover: канал наблюдения не ответил ("+fwhy+") — свитч отложен до следующего тика")
			fo.hy2Green = 0
			return
		} else {
			fo.warnOnce(logger, "fbdead", "entry-failover: reality-fallback не проходим ("+fwhy+") — обычный кольцевой свитч")
		}
	}
	next := entries[(pos+1)%len(entries)]
	logger("entry-failover: вход " + cur + " деградировал (" + fmt.Sprint(fo.fails) + " таймаутов) → переключаю на " + next)
	n, err := d.entryRewriteServer(cur, next)
	if err != nil {
		// fail-loud: живой конфиг не тронут, счётчик держит порог — повтор
		// попытки на следующей пробе (lastSwitch не выставлен, cooldown не пахнет)
		logger("entry-failover: ОШИБКА правки конфига — свитч не выполнен, повтор на следующей пробе: " + err.Error())
		return
	}
	if err := d.entryRestartEngine(logger); err != nil {
		// честный вердикт «НЕ ПОДТВЕРЖДЁН» уже залогирован entryRestartEngine;
		// свитч НЕ фиксируется: lastSwitch/fails/awaitGreen не тронуты —
		// cooldown не израсходован на несостоявшийся свитч, проба повторится
		// по своему циклу
		return
	}
	// recycle подтверждён: свежий движок + Proxy0 вниз в окне прогрева =
	// flap-ветка flapSelfHeal (ПОДНЯТЬ), а не adoption «веб-тумблера»
	// (поле-приёмка 2026-11-11: старый startedAt прижал бы туннель вниз после
	// нашего свитча); markSelfToggle — 30s grace от adoption на время рестарта
	d.markEngineStart(d.entryNow())
	d.markSelfToggle()
	fo.lastSwitch = d.entryNow()
	fo.fails = 0
	fo.awaitGreen = true
	fo.clearWarn("degraded")
	fo.clearWarn("cooldown")
	d.entryPinCoverage(logger, next) // WARN если пина на новый вход нет (syncServerPin запинит на ближайшем тике)
	logger("entry-failover: переключено на " + next + " (server в конфиге, замен: " + fmt.Sprint(n) + "); движок перезапущен (recycle подтверждён), зелёная проба нового входа — ожидаемо через ~" + fmt.Sprint(d.entryProbeETASeconds()) + "s")
	d.conntrackRecycle(logger) // строка на recycle (v1.19.0 п.2, conntrack_obs.go)
}

// entryTunnelDegraded — сигнал fast-path автообновления подписки
// (subscribe_refresh.go): количественный порог деградации ТЕКУЩЕГО входа
// набран (3 подряд). Читается только из тика (сериализовано tickMu —
// те же горутины, что мутируют fo). Нюанс fallback-слоя осознан: пока
// reality спасает трафик, fo.fails держится у порога только на деградации
// обоих транспортов — т.е. fast-path срабатывает на ПОДЛИННОЙ смерти
// туннеля, а не на рабочем фолбэке.
func (d *Daemon) entryTunnelDegraded() bool {
	fo := d.entryFO
	if fo == nil {
		return false // фейловер не активен (нет tun.entry_failover) — сигнала нет
	}
	return fo.fails >= entryFailThreshold
}

// entryFOState — ленивая инициализация состояния (без локов: обращения
// сериализованы — tunTick идёт под tickMu и из стартовой фазы Run).
func (d *Daemon) entryFOState() *entryFOState {
	if d.entryFO == nil {
		d.entryFO = &entryFOState{
			fallbackMode:   d.fallbackDetectMode(),
			fallbackUsable: true, // оптимистично: первый 404 пробы = фича off навсегда
		}
	}
	return d.entryFO
}

// entryNow — время через seam (cooldown-тесты: nil = time.Now).
func (d *Daemon) entryNow() time.Time {
	if d.entryNowFn != nil {
		return d.entryNowFn()
	}
	return time.Now()
}

// entryEngineAlive — гейт «движок жив»: живой sing-box обязателен и для
// пробы (clash-порт), и для смысла свитча. Собственный seam (не
// singboxAliveFn — у того другой контракт: proc-скан для adoption).
func (d *Daemon) entryEngineAlive() bool {
	if d.entryAliveFn != nil {
		return d.entryAliveFn()
	}
	return d.mgr.aliveRead(d.mgr.procs[0]) // не-мутирующая: safe под tickMu
}

// entryProbeEndpointList — упорядоченный список баз clash API для пробы.
// Прод: общий d.clashEndpoints() — те же два bind'а, что у clashMode/
// setClashMode (локальный 127.0.0.1:9090 + LAN 192.168.1.1:9090: живой конфиг
// может слушать любой — хардкод одного bind'а на LAN-конфиге давал бы вечный
// «переключай-рестарт» на ЗДОРОВОМ входе, review P1). Тесты подменяют списком
// httptest-серверов через сеам entryProbeBases.
func (d *Daemon) entryProbeEndpointList() []string {
	if len(d.entryProbeBases) > 0 {
		return d.entryProbeBases
	}
	return d.clashEndpoints()
}

// probeDelayURL — ОБЩИЙ билдер target-URL delay-пробы clash API для обоих
// домов проб (entryProbe и subscribeProbe — механика одна, каскад волна-2
// P2: subscribeProbe собирала путь без экранирования). Форма:
// {ep}/proxies/{PathEscape(tag)}/delay?timeout=N&url=gstatic-204.
// Барьер dot-сегментов fail-closed: PathEscape НЕ экранирует точки («.» и
// «..» — unreserved), и Go-клиент шлёт путь ненормализованным — нормализующий
// посредник резолвит /proxies/../delay → /delay (чужой роут). Чистый
// dot-сегмент образует только сам тег «..»/«.» — такой тег — локальный
// infra-отказ без HTTP-вызова; возвращает ("" , причина). Второй барьер
// (волна-3) — теги, чья %-декодированная форма «.»/«..» («%2e»/«%2e%2e»):
// однократное декодирование сегмента нормализующим посредником вернёт
// dot-сегмент. Третий барьер (волна-4; инверсия в полный fail-closed —
// волна-5 P3; backslash- и контроль-байтовый классы — волна-6/7 P3 W6-sec) —
// слэш/обратный слэш в ЛЮБОЙ форме и контроль-байты: сыр «/» или «\» в теге,
// «/»/«\» в %-декодированной форме («..%2Fx» → «../x»; «..%5Cx» → «..\x» —
// посредник с нормализацией \→/ собирает тот же traversal) и невалидная
// %-escape-форма (декодер посредника на ней ведёт себя не определённо);
// контроль-байты (<0x20 кроме пробела, 0x7f) в raw или decoded форме — класс
// %0d%0a request-splitting через декодирующего посредника. Механика в
// traversal-барьере ниже; такие теги до HTTP не доходят, узлы подписки с
// «/»/«\»/управляющими символами в имени переименовывать.
// Дважды-экранированный литерал «%252e%252e» (декодируется в «%2e%2e», не в
// точку) остаётся легитимным — пин волны-3.
func probeDelayURL(ep, tag string) (string, string) {
	// Пустой тег — явный отказ (пин решения волны-6/7: из call-site
	// недостижимо — cur и кандидаты фильтруются на непустой Tag; пин
	// фиксирует форму на случай ре-инлайна билдера в новый call-site).
	if tag == "" {
		return "", "probe: пустой тег outbound — проба не отправляется (fail-closed; недостижимо из call-site — пин решения)"
	}
	esc := url.PathEscape(tag)
	if esc == ".." || esc == "." {
		return "", "probe: тег outbound " + truncateForLog(tag) +
			" — dot-сегмент пути, проба не отправляется (fail-closed)"
	}
	// %-decode харден (каскад волна-3 quality): тег, чья %-декодированная
	// форма — «.»/«..» (буквально «%2e»/«%2e%2e»: PathEscape экранирует % в
	// %25, но однократное декодирование сегмента нормализующим посредником
	// возвращает dot-сегмент — тот же класс, что выше). Fail-closed так же —
	// локальный infra-отказ без HTTP-вызова.
	if u, err := url.PathUnescape(tag); err == nil && (u == "." || u == "..") {
		return "", "probe: тег outbound " + truncateForLog(tag) +
			" декодируется в dot-сегмент пути (%2e-форма), проба не отправляется (fail-closed)"
	}
	// traversal-барьер (каскад волна-4; инверсия в fail-closed — волна-5 P3;
	// backslash + контроль-байты — волна-6/7 P3 W6-sec; overlong-UTF-8 декод —
	// микро-раунд-7 W9-sec): отказ на (а) слэше или обратном слэше в
	// %-декодированной форме («..%2Fx» → «../x», «..%5Cx» → «..\x»:
	// декодирующий посредник расщепляет ОДИН сегмент в набор — traversal ИЗ
	// /proxies на чужой роут; нормализация \→/ у посредника собирает
	// traversal и из backslash-формы), (б) слэше/обратном слэше в сыром теге,
	// (в) невалидной %-escape-форме («x%zz», «a%2»: декодер посредника на ней
	// не определён — сегмент-форма не доказуема), (г) контроль-байтах
	// (<0x20 кроме пробела — легитимен в `sub%20name`-, 0x7f) в raw или
	// decoded форме и (д) декоде, НЕ являющемся валидным UTF-8
	// («%c0%af» — валидные %-escape, декод C0 AF: не слэш и не контроль, но
	// overlong-форма «/»; посредник с C0AF-нормализацией собирает traversal —
	// класс Trojan Source/overlong-обходов). Прежняя форма `err == nil && …`
	// на невалидном escape проходила мимо (u пустая → условие ложно).
	// Причина наблюдаема (микро-раунд-7 W8-design): в сообщение входит
	// перечень СРАБОТАВШИХ классов (traversalClasses). Атрибуция честна на
	// всех классах (микро-раунд-8 W10-design): «декодируется со слэшем ИЛИ
	// попадает под traversal-барьер (сработавшие классы: …)» — для
	// slash-free классов (%0d%0aEvil, x%zz, %c0%af — слэша нет ни в raw,
	// ни в декоде) утверждение о декоде со слэшем не прозвучит как факт,
	// при этом пин-подстрока «декодируется со слэшем» живёт ДОСЛОВНО в
	// каждой причине (волна-4/5 тесты). Локальный infra-отказ без
	// HTTP-вызова.
	u, uerr := url.PathUnescape(tag)
	if uerr != nil ||
		strings.ContainsAny(u, "/\\") || strings.ContainsAny(tag, "/\\") ||
		hasControlBytes(tag) || hasControlBytes(u) ||
		(uerr == nil && !utf8.ValidString(u)) {
		// «декодируется со слэшем» — пин волны-4/5 (entry_failover_test,
		// micro_w2) — подстрока сохранена ДОСЛОВНО при расширении класса
		return "", "probe: тег outbound " + truncateForLog(tag) +
			" декодируется со слэшем ИЛИ попадает под traversal-барьер (сработавшие классы: " +
			traversalClasses(tag, u, uerr) + "), проба не отправляется (fail-closed)"
	}
	return ep + "/proxies/" + esc + "/delay?timeout=" +
		fmt.Sprint(entryProbeQueryTimeoutMS) + "&" + probeURLQueryEscaped, ""
}

// hasControlBytes — контроль-байтовая нога traversal-барьера (волна-6/7
// W6-sec): любой байт <0x20 (кроме пробела 0x20 — легитимен в
// %-экранированных именах) и 0x7f (DEL). decoded-форма проверяется той же
// функцией: `%0d%0aEvil` декодируется в CR/LF уже В ТЕГЕ.
func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// traversalClasses — наблюдаемость причины отказа traversal-барьера
// (микро-раунд-7 W8-design): перечень СРАБОТАВШИХ классов. Порядок в
// перечне: слэш/обратный слэш → контроль-байты → невалидная %-escape →
// не-UTF-8 декод. НЕ «в порядке условий барьера» (микро-раунд-8:
// формулировка синхронизирована с фактом — прежде коммент лжал): в условии
// барьера invalid-escape-нога (uerr) проверяется ПЕРВОЙ, а в перечне стоит
// предпоследней; перечень наблюдательный, не приоритетный. Подстрока-пин
// «декодируется со слэшем» живёт в базовой фразе (волна-4/5 тесты) и от
// перечня классов не зависит.
func traversalClasses(tag, decoded string, decodeErr error) string {
	var c []string
	if strings.Contains(decoded, "/") {
		c = append(c, "слэш в декоде")
	}
	if strings.Contains(decoded, "\\") {
		c = append(c, "обратный слэш в декоде")
	}
	if strings.Contains(tag, "/") {
		c = append(c, "сырой слэш")
	}
	if strings.Contains(tag, "\\") {
		c = append(c, "сырой обратный слэш")
	}
	if hasControlBytes(tag) || hasControlBytes(decoded) {
		c = append(c, "контроль-байты")
	}
	if decodeErr != nil {
		c = append(c, "невалидная %-escape-форма")
	} else if !utf8.ValidString(decoded) {
		c = append(c, "не-UTF-8 декод (overlong)")
	}
	return strings.Join(c, ", ")
}

// probeURLQueryEscaped — цель delay-теста (generate 204 через outbound);
// переведена за билдером (микро-волна-2: одна форма URL для обоих домов проб).
const probeURLQueryEscaped = "url=" + "http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"

// entryProbe — одна проба текущего входа через clash API:
// GET {base}/proxies/hy2-out/delay?timeout=5000&url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204.
// Базы перебираются из entryProbeEndpointList(): первым пробуется
// закешированный отвечающий bind (fo.probeEP), первый ОТВЕТИВШИЙ кешируется;
// если кеш перестал отвечать — перебор продолжается по списку (re-fallback),
// при смерти всех bind'ов кеш сбрасывается (review P1). Ответ 200:
// {"delay":N} = жив (entryProbeAlive); {"message":…}/не-JSON/пустой =
// probe-protocol отказ (entryProbeDead — считается в порог). Транспортный
// отказ ВСЕХ bind'ов (транспорт), 401 (secret на clash_api) / 404 (выключена)
// = инфра-аномалия канала (entryProbeInfra — счётчик заморожен). 503/504 от
// ответившего канала = отказ delay-теста = СМЕРТЬ ВХОДА (entryProbeDead):
// поле 2026-12-17 (полный блэкаут VPN) — sing-box отвечает 503 «error in the
// delay test» / 504 «Timeout» на мёртвом входе, прежняя классификация «не-200
// = инфра» замораживала failover навсегда (review P2 отменён полевыми
// доказательствами: tcpdump показал смерть входа при живом канале).
// Возвращает (вердикт, «почему» для лога — delay или причина отказа).
func (d *Daemon) entryProbe() (entryProbeVerdict, string) {
	eps := d.entryProbeEndpointList()
	fo := d.entryFOState()
	timeout := entryProbeTimeout
	if d.entryProbeTimeout > 0 {
		timeout = d.entryProbeTimeout // тесты: короткий таймаут
	}
	if len(eps) == 0 {
		return entryProbeInfra, "probe: список clash-endpoint'ов пуст"
	}
	get := d.entryProbeGet
	if get == nil {
		get = func(u string, t time.Duration) (int, []byte, error) {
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
	}
	// Порядок перебора: закешированный рабочий bind первым, остальные — в
	// базовом порядке (cache-hit не дёргает мёртвый bind на каждом тике).
	order := make([]string, 0, len(eps))
	if fo.probeEP != "" {
		order = append(order, fo.probeEP)
	}
	for _, ep := range eps {
		if ep != fo.probeEP {
			order = append(order, ep)
		}
	}
	var lastErr error
	// тег пробы = фактический тег живого конфига (entryResolveOutbound:
	// ремап при переименовании merge-ом); "" = канон (прямые вызовы entryProbe
	// в тестах без предшествующего резолва). Тег из ЖИВОГО конфига — при
	// ремапе произвольный тег подписки: PathEscape обязателен (каскад
	// DevWave-20.12 P2: пробел/слэш/? в теге ломали URL-путь пробы).
	tag := fo.effTag
	if tag == "" {
		tag = entryProbeOutbound
	}
	for _, ep := range order {
		target, barrier := probeDelayURL(ep, tag)
		if barrier != "" {
			// dot-сегментный тег — не отправляем вовсе (probeDelayURL)
			return entryProbeInfra, barrier
		}
		status, b, err := get(target, timeout)
		if err != nil {
			lastErr = err
			continue // этот bind недостижим — пробуем следующий (re-fallback)
		}
		fo.probeEP = ep // bind ответил — кешируем (даже при не-200: канал жив, не-200 решается WARN'ом)
		if status == http.StatusUnauthorized || status == http.StatusNotFound {
			// 401 — на clash_api добавили secret, 404 — выключили: канал
			// сконфигурирован против нас — данных о входе нет (review P2).
			return entryProbeInfra, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		if status == http.StatusGatewayTimeout || status == http.StatusServiceUnavailable {
			// 504 («Timeout») / 503 («error in the delay test») — задокументиро-
			// ванные отказы delay-теста sing-box: тест дозвонился до правила и
			// не дождался входа — канал жив, смерть входа доказана (поле
			// 2026-12-17 — счётчик тикает, порог 3 + кольцо, как для 200-тела).
			return entryProbeDead, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		if status != http.StatusOK {
			// неизвестные не-200 — консервативная заморозка (семантика
			// неизвестна; известные случаи: 502-класс инфры, см. HTTPShapes)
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
	// Все bind'ы недостижимы: канал наблюдения умер — о входе данных НЕТ.
	// Кеш сбрасываем: следующий тик начнёт перебор с начала списка.
	fo.probeEP = ""
	if lastErr == nil {
		lastErr = fmt.Errorf("нет endpoint'ов для пробы")
	}
	return entryProbeInfra, "probe: " + lastErr.Error()
}

// readAllLimited — тело ответа пробы: потолок 4KB (clash отвечает строкой
// {"delay":N} или {"message":"…"}); ограничение — чужой порт не утащит память.
func readAllLimited(rc io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(rc, limit))
}

// truncateForLog — хвост чужого ответа для лога (одна строка, ≤120 рун).
// Волна-6/7 W7-sec: ANSI-формы снимаются policy.StripANSI (ESC-хвост чужого
// ответа прежде проезжал в лог; StripANSI с волны-6/7 — несущий и для
// NS35-концевого якоря, см. policy.go), остаточные контроль-байты
// (<0x20 — в т.ч. \r из CRLF — и 0x7f) и bidi/zero-width руны
// (микро-раунд-7 W9-sec, класс Trojan Source log-spoofing: U+202A–202E —
// вложения/переопределения направления, U+2066–2069 — изоляты,
// U+200B–200F — zero-width и маркеры направления, U+FEFF — BOM/ZWNBSP —
// выкидываются: чужой ответ не должен визуально переворачивать или
// склеивать лог-строку); обрезка по РУНАМ — прежняя s[:117] рвала UTF-8
// посередине мультибайт-руны.
func truncateForLog(s string) string {
	s = policy.StripANSI(s)
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f ||
			(r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) ||
			r == 0xfeff {
			return -1
		}
		return r
	}, s)
	if runes := utf8.RuneCountInString(s); runes > 120 {
		s = string([]rune(s)[:117]) + "..."
	}
	return s
}

// entryLiveOutbound — один outbound живого конфига (для резолвера тега).
// E5: тип и члены селектора добавлены для детеминированной инференции —
// «кандидаты с server» различаются путём туннеля (route.final/участие в
// селекторе) и владением тегом (owned-служебные), а не только тегом/server.
type entryLiveOutbound struct {
	Tag     string
	Server  string
	Type    string
	Members []string // type selector: теги-участники (пусто у не-селекторов)
}

// entryLiveConfig — все outbound'ы живого конфига (тег + server + тип +
// члены селектора) и route.final. Нечитаемый/нераспознаваемый конфиг =
// ошибка (фейловер на нём блокируется громко, не молча: молчаливая
// деградация — корень тикета 4697e8f6).
func (d *Daemon) entryLiveConfig() ([]entryLiveOutbound, string, error) {
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		return nil, "", err
	}
	var sb struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Type      string   `json:"type"`
			Server    string   `json:"server"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
		Route struct {
			Final string `json:"final"`
		} `json:"route"`
	}
	if json.Unmarshal(b, &sb) != nil {
		return nil, "", fmt.Errorf("живой конфиг %s не распознан как JSON с outbounds", d.cfg.Daemon.SingBoxConfig)
	}
	out := make([]entryLiveOutbound, 0, len(sb.Outbounds))
	for _, ob := range sb.Outbounds {
		out = append(out, entryLiveOutbound{Tag: ob.Tag, Server: ob.Server, Type: ob.Type, Members: ob.Outbounds})
	}
	return out, sb.Route.Final, nil
}

// entryTunnelRemap — детеминированная инференция туннельного outbound при
// отсутствующем каноне (волна-Е E5; порядок — от сильнейшего структурного
// признака к слабейшему, угадывание запрещено):
//
//  1. owned-фильтр пула: reality-out/ru-exit — служебные outbounds других
//     фич, туннельным входом быть не могут (улика 28.12: все три
//     «кандидата» живут на одном IP — server ничего не различает);
//  2. путь туннеля route.final (тот же источник, что у configgen:245-251 и
//     prodDNSFailoverProbe): final сам указывает на outbound с server — он
//     туннель; final — селектор, единственный кандидат-участник — он туннель;
//  3. единственный не-служебный кандидат с server — он туннель;
//  4. tie-break ожидаемым типом входа (hysteria2 — контракт фичи, см.
//     entryExpectedTunnelType): ровно одно совпадение — выбор; ноль или
//     больше одного — НЕ угадываем;
//  5. иначе — nil + список_pool для стабильного blocked-вердикта.
//
// Возвращает (pick, основание, pool): pick != nil ⇔ детеминированный выбор;
// pool — список кандидатов для blocked-сообщения (пуст = только служебные).
func entryTunnelRemap(obs []entryLiveOutbound, final string, cands []entryLiveOutbound) (*entryLiveOutbound, string, []entryLiveOutbound) {
	if len(cands) == 0 {
		return nil, "", nil
	}
	byTag := make(map[string]*entryLiveOutbound, len(obs))
	for i := range obs {
		if obs[i].Tag != "" {
			byTag[obs[i].Tag] = &obs[i]
		}
	}
	var tun []entryLiveOutbound
	var svc []string
	for i := range cands {
		ob := &cands[i]
		if entryNonTunnelTag(ob.Tag) {
			svc = append(svc, ob.Tag)
			continue
		}
		tun = append(tun, *ob)
	}
	if len(tun) == 0 {
		// кандидаты с server есть, но ВСЕ служебные — туннельного входа нет
		// (подписка не применена/слетела). Ремап на них — проба/правка чужой
		// фичи, поэтому честный blocked (прежний код на одиночном ru-exit
		// молча ремапился бы).
		return nil, "", nil
	}
	// 2) путь туннеля: route.final. Носители-кандидаты — только из tun
	// (owned-фильтр сильнее членства: битый merge не протащит ru-exit как
	// «туннель» через member-список).
	if f := byTag[final]; f != nil && !entryNonTunnelTag(f.Tag) {
		if f.Server != "" && f.Type != "selector" {
			// final — сам туннельный outbound с server (скелетная форма и
			// подписочная с прямым тегом): путь доказан.
			return f, "route.final указывает на него (путь туннеля)", tun
		}
		if f.Type == "selector" {
			var members []entryLiveOutbound
			for _, mb := range f.Members {
				if cand := byTag[mb]; cand != nil && cand.Server != "" && !entryNonTunnelTag(cand.Tag) {
					members = append(members, *cand)
				}
			}
			if len(members) == 1 {
				return &members[0], "единственный участник селектора route.final (путь туннеля)", tun
			}
			if len(members) > 1 {
				if hy := entryTypeTiebreak(members); len(hy) == 1 {
					return &hy[0], "совпадение с ожидаемым типом входа " + entryExpectedTunnelType + " (контракт фичи)", tun
				}
				return nil, "", members // неоднозначно среди участников — список в blocked
			}
			// участники селектора без server (пустой/битый) — путь не доказан,
			// дальше общий owned-набор
		}
	}
	// 3) единственный не-служебный кандидат с server
	if len(tun) == 1 {
		basis := "единственный кандидат с server"
		if len(svc) > 0 {
			basis = "единственный не-служебный кандидат (служебные " + strings.Join(svc, ", ") + " отсеяны структурно)"
		}
		return &tun[0], basis, tun
	}
	// 4) tie-break типом
	if hy := entryTypeTiebreak(tun); len(hy) == 1 {
		return &hy[0], "совпадение с ожидаемым типом входа " + entryExpectedTunnelType + " (контракт фичи)", tun
	}
	// 5) честно: несколько неразличимых — не угадываем
	return nil, "", tun
}

// entryTypeTiebreak — подмножество кандидатов ожидаемого типа входа (i) E5.
// Возвращает только совпадения: 1 → детеминированный выбор; 0/≥2 → tie-break
// НЕ решает (тип различает кандидатов не всегда, угадывать запрещено).
func entryTypeTiebreak(cands []entryLiveOutbound) []entryLiveOutbound {
	var out []entryLiveOutbound
	for _, ob := range cands {
		if ob.Type == entryExpectedTunnelType {
			out = append(out, ob)
		}
	}
	return out
}

// entryResolveOutbound — тег и server туннельного outbound для фейловера;
// фактический тег пишется в fo.effTag (проба бьёт по НЕМУ, не по канону).
// Канон — entryProbeOutbound. Его нет (подписочный merge переименовал тег —
// ночной инцидент 20.12, тикет 4697e8f6: фейловер молчал вечно) — fail-loud
// + честный ремап. Волна-Е E5: несколько «кандидатов с server» — НЕ автоматический
// blocked: выбор детеминирован по структуре (entryTunnelRemap: owned-фильтр →
// путь route.final/селектора → tie-break типом входа). Ноль кандидатов, только
// служебные теги или неразличимый пул = фейловер ЗАБЛОКИРОВАН громко — со
// СПИСКОМ кандидатов и remedy-командой в логе и в Status.Failover (один
// источник), молча деградировать запрещено правилом продукта. Вердикт стабилен
// между ре-деривами (log-once на эпизод; заметка держится до успеха резолва).
func (d *Daemon) entryResolveOutbound(fo *entryFOState, logger func(string)) (string, bool) {
	obs, final, err := d.entryLiveConfig()
	if err != nil {
		fo.warnOnce(logger, "cfg-read", "entry-failover: ЗАБЛОКИРОВАН — живой конфиг нечитаем ("+err.Error()+")")
		d.setFoNote("blocked: живой конфиг нечитаем")
		return "", false
	}
	// cfg-read пере-вооружается КАЖДЫМ успешным чтением живого конфига —
	// ДО ветвления (каскад волна-4): гашение только на success-return сайтах
	// пропускало цепочку «нечитаем → читаем, но blocked (ноль/несколько
	// кандидатов) → снова нечитаем» — второй эпизод нечитаемости молчал,
	// хотя чтение между ними уже восстановилось.
	fo.clearWarn("cfg-read")
	// 1) канонический тег с сервером
	for _, ob := range obs {
		if ob.Tag == entryProbeOutbound && ob.Server != "" {
			if fo.effTag != "" && fo.effTag != entryProbeOutbound {
				logger("entry-failover: тег " + entryProbeOutbound + " вернулся в живой конфиг — ремап на " + fo.effTag + " снят")
			}
			fo.effTag = entryProbeOutbound
			// (мёртвый fo.clearWarn("remap") удалён волной-6/7: ключ «remap»
			// никогда не armed — warnOnce на него нет ни в одном файле,
			// remap-адвизори живёт как setFoNote-строка статуса; фантомная
			// строка снята и с карты advisory-ключей в шапке)
			// blocked ключуется по ПРИЧИНЕ (каскад волна-4): переход
			// zero-cands → multi-cands без успешного резолва между ними —
			// два разных эпизода, каждый логируется заново. Гасится СЕМЕЙСТВО
			// префиксом (волна-5 P3): ручное перечисление причин дрейфует
			fo.clearWarnPrefix("blocked")
			// remap-ring пере-вооружается вместе с remap (микро-волна-2 п.6:
			// совет был log-once НА ЖИЗНЬ ПРОЦЕССА — второй ремап-эпизод после
			// возврата канона уходил без advisory; семантика выровнена с
			// blocked/remap: log-once per эпизод)
			fo.clearWarn("remap-ring")
			// E5: канон тоже ПИШЕТ заметку — Status.Failover имеет один
			// источник (заметка резолвера); пустая заметка = «резолвер ещё не
			// выполнялся», а не ложный канон (корень мигания blocked↔hy2-out
			// после рестарта демона, поле 28.12).
			d.setFoNote(entryProbeOutbound)
			return ob.Server, true
		}
	}
	// 2) кандидаты: outbound'ы с непустым server (direct не несёт server и
	// не попадает; туннельных узлов в подписочном доме может быть сколько
	// угодно — путь туннеля и владение тегом решают, а не догадка).
	var cands []entryLiveOutbound
	for _, ob := range obs {
		if ob.Server != "" && ob.Tag != "" {
			cands = append(cands, ob)
		}
	}
	if len(cands) == 0 {
		fo.warnOnce(logger, "blocked:no-cands", "entry-failover: ЗАБЛОКИРОВАН — в живом конфиге нет ни outbound "+entryProbeOutbound+", ни одного outbound с server (тег переименован или туннельный outbound исчез) — конфиг/подписку проверить; молча деградировать фейловер не будет")
		d.setFoNote("blocked: нет outbound с server (канон " + entryProbeOutbound + " отсутствует) — remedy: kgate subscribe update")
		return "", false
	}
	pick, basis, pool := entryTunnelRemap(obs, final, cands)
	if pick != nil {
		if fo.effTag != pick.Tag {
			logger("entry-failover: outbound " + entryProbeOutbound + " в живом конфиге НЕТ (подписочный merge переименовал тег?) — РЕМАП на единственный туннельный outbound: тег " + pick.Tag + " (server " + pick.Server + "); основание: " + basis + "; проба и правка server продолжают работать")
			fo.warnOnce(logger, "remap-ring", "entry-failover: при ремапе проверь tun.entry_failover — если текущий server "+pick.Server+" вне списка, кольцо инертно (WARN «вне tun.entry_failover») и работает fast-path автообновления подписки")
		}
		fo.effTag = pick.Tag
		// заметка remap ставится БЕЗУСЛОВНО (волна-5 P3): same-tag-возврат
		// (effTag == pick.Tag) прежде оставлял blocked-заметку, а гашение в
		// пустоту лгало бы каноном «hy2-out» при отсутствующем каноне
		d.setFoNote("remap: " + pick.Tag + " (" + entryProbeOutbound + " отсутствует)")
		// blocked гасится на БЕЗУСЛОВНОМ success-выходе (волна-5 P3):
		// гашение внутри if-ремапа пропускало восстановление С ТЕМ ЖЕ тегом
		// (effTag == pick.Tag): zero-cands WARN → X вернулся (single, тег
		// совпал) → clear пропущен → X снова исчез → второй эпизод молчал.
		// НЕ паттерн cfg-read «до ветвления»: там re-arm на каждом успешном
		// чтении, здесь префикс-гашение только на успехе резолва — иначе
		// персистентный blocked спамил бы WARN на каждом тике
		fo.clearWarnPrefix("blocked")
		return pick.Server, true
	}
	if len(pool) == 0 {
		// кандидаты с server есть, но все — служебные owned-теги (reality-out/
		// ru-exit): туннельного входа в живом конфиге нет. Прежний код на
		// ОДИНОКОМ служебном кандидате молча ремапился бы на чужую фичу.
		var svc []string
		for _, ob := range cands {
			svc = append(svc, ob.Tag)
		}
		fo.warnOnce(logger, "blocked:tunnel-missing", "entry-failover: ЗАБЛОКИРОВАН — outbound "+entryProbeOutbound+" отсутствует, а единственный вид outbound'ов с server служит ДРУГИМ фичам: "+strings.Join(svc, ", ")+" (транспортный фолбэк / ru-выход) — туннельного входа нет (подписка не применена или слетела); remedy: kgate subscribe update (вернёт туннельный узел) либо поправь outbounds в /opt/etc/sing-box/config.json")
		d.setFoNote("blocked: только служебные кандидаты (" + strings.Join(svc, ", ") + ") — туннельного входа нет; remedy: kgate subscribe update")
		return "", false
	}
	names := make([]string, 0, len(pool))
	tags := make([]string, 0, len(pool))
	for _, ob := range pool {
		names = append(names, ob.Tag+" ("+ob.Server+", "+ob.Type+")")
		tags = append(tags, ob.Tag)
	}
	if len(tags) > 5 {
		tags = append(tags[:5], "…")
	}
	fo.warnOnce(logger, "blocked:multi-cands", "entry-failover: ЗАБЛОКИРОВАН — outbound "+entryProbeOutbound+" отсутствует, а кандидатов с server несколько: "+strings.Join(names, ", ")+" — путь туннеля (route.final/селектор), владение тегом и тип входа их не различают; однозначного ремапа нет, молча выбирать нельзя; remedy: kgate subscribe update с единым туннельным узлом либо поправь route.final/участников селектора в /opt/etc/sing-box/config.json")
	d.setFoNote("blocked: " + fmt.Sprint(len(pool)) + " неразличимых кандидатов (" + strings.Join(tags, ", ") + ") — remedy: kgate subscribe update")
	return "", false
}

// ---- статусная поверхность (Status.Failover, тикет 4697e8f6: деградация
// фейловера должна быть видима в /api/v1/status, не только в логе) ----
// Отдельный мьютекс: status() зовётся из HTTP-горутин БЕЗ tickMu, а пишет
// заметку только тиковая горутина (entryResolveOutbound из tunTick).

func (d *Daemon) setFoNote(note string) {
	d.foNoteMu.Lock()
	d.foNote = note
	d.foNoteMu.Unlock()
}

func (d *Daemon) foNoteSnapshot() string {
	d.foNoteMu.Lock()
	defer d.foNoteMu.Unlock()
	return d.foNote
}

// failoverStatusField — словарь Status.Failover (с волной-Е E5 — ОДИН
// источник: заметка резолвера, никаких канон-дефолтов «на глаз»):
// off (фича выключена декларацией) | off: single (один вход — фича инертна:
// свитч сам в себя вырожден, тик выходит на WARN «single» до резолва; канон
// «hy2-out» лгал бы о здоровье) | pending: … (резолвер ещё не выполнялся —
// рестарт демона/первый тик: прежде поле здесь лгало «hy2-out» ~до первого
// резолва, отсюда мигание blocked↔hy2-out после purge→deploy→subscribe
// update на поле 28.12) | hy2-out (канон ДОКАЗАН резолвером — canonical-
// ветка теперь тоже пишет заметку) | remap: <тег> (детеминированный ремап
// E5) | blocked: <причина> (стабильный; в причине — кандидаты и remedy).
// Префиксная совместимость словаря: «off: single» читается клиентом
// словаря как off-класс; «blocked:»/«remap:» без изменений.
func (d *Daemon) failoverStatusField() string {
	if d.cfg == nil || len(d.cfg.Tun.EntryFailover) == 0 {
		return "off"
	}
	if len(d.cfg.Tun.EntryFailover) == 1 {
		return "off: single"
	}
	if note := d.foNoteSnapshot(); note != "" {
		return note
	}
	return "pending: резолвер туннельного outbound ещё не выполнялся (первый пробный тик ~" + fmt.Sprint(d.entryProbeETASeconds()) + "s)"
}

// entryProbeETASeconds — секунд до первой пробы entry-кольца: каждые
// entryProbeEveryTicks супервизорных тиков. C4 (security N5, design F-5):
// метод демона, тик-база — ЭФФЕКТИВНЫЙ интервал cfg.Daemon.Interval (тот же
// model.Dur с фолбэком supervisorTickDefault, что у Run-тиккера в daemon.go),
// а не константное произведение ×15: правка интервала в конфиге оставляла
// статусную строку врать (при interval=60s ETA печаталось 30s). Nil-safe cfg
// (прямые сборки Daemon{cfg: nil} в тестах/статусе).
func (d *Daemon) entryProbeETASeconds() int {
	tick := supervisorTickDefault
	if d != nil && d.cfg != nil {
		tick = model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
	}
	return entryProbeEveryTicks * int(tick/time.Second)
}

// entryRewriteServer — точечная правка живого конфига: token "server": "<old>"
// → "<next>" (SED-семантика ПО ТОКЕНУ, не перегенерация: пароли/порядок/формат
// байт-в-байт остаются). JSON-безопасность: оба значения — из списка
// tun.entry_failover / живого конфига, charset-барьер model.ValidEntryToken
// ПЕРЕД любым IO (defense-in-depth: список мог прийти мимо Load→Validate);
// форма токена с ключом и кавычками не матчит server_port/server_name.
// Запись атомарна: .new (0600, каскад P3) + rename — пол-записи в живом
// конфиге недостижимо. Возвращает число замен (включая подписочные outbounds
// с тем же server — они указывают на тот же мёртвый вход и переключаются с ним).
func (d *Daemon) entryRewriteServer(old, next string) (int, error) {
	if !model.ValidEntryToken(old) || !model.ValidEntryToken(next) {
		return 0, fmt.Errorf("charset-барьер: server %q/%q — не IP/hostname-токен, правка живого конфига отменена", old, next)
	}
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		return 0, fmt.Errorf("живой конфиг %s: %w", d.cfg.Daemon.SingBoxConfig, err)
	}
	re, err := regexp.Compile(`"server"\s*:\s*"` + regexp.QuoteMeta(old) + `"`)
	if err != nil {
		return 0, err // недостижимо при валидном токене (QuoteMeta), но не молчим
	}
	n := len(re.FindAll(b, -1))
	if n == 0 {
		return 0, fmt.Errorf("в живом конфиге нет токена \"server\": %q — форма конфига не распознана, правка отменена (fail-loud)", old)
	}
	nb := re.ReplaceAll(b, []byte(`"server": "`+next+`"`))
	// security-ревью 17.12: тот же харденинг записи, что и repointOutbound —
	// общий writeConfigAtomic (O_EXCL|O_NOFOLLOW + чистка обломков)
	if err := d.writeConfigAtomic(nb); err != nil {
		return 0, err
	}
	return n, nil
}

// entryRestartEngine — рестарт движка с новым server (паттерн
// applyGeneratedConfig: mgr.restart — SIGKILL по pidfile, чистка, спавн;
// BUG-S99 wave-2: recycle верифицируется внутри restart — старый pid →
// новый живой pid, 1 ретрай; неуспех = error вызывающему + громкий лог
// ЗДЕСЬ, а не молчаливый расчёт на ensure() следующего тика).
// singboxStartedAt/markSelfToggle обновляет ВЫЗЫВАЮЩИЙ и только при успехе
// (cascade wave-2 P2: при провале startedAt остаётся от предыдущего спавна).
// Хрупкость контракта startedAt при отложенном ensure (каскад P3-заметка):
// если рестарт провалился, ensure() следующего тика поднимает движок ПОЗЖЕ —
// до того тика startedAt ссылается на старый (уже мёртвый) спавн, и
// flapSelfHeal может увидеть «старый startedAt + Proxy0 вниз» и поднять
// Proxy0 раньше реального движка. markSelfToggle на провале НАМЕРЕННО не
// ставится: свитча не было — чужие тумблер-перевороты в это окно адоптить
// нельзя (grace 30s существует только вокруг реального рестарта).
func (d *Daemon) entryRestartEngine(logger func(string)) error {
	if d.entryRestartFn != nil {
		return d.entryRestartFn() // тесты: spy без реального спавна (nil = успех)
	}
	if err := d.mgr.restart(d.mgr.procs[0]); err != nil {
		logger("entry-failover: сервер переключён в конфиге, но ПЕРЕЗАПУСК ДВИЖКА НЕ ПОДТВЕРЖДЁН: " + err.Error() + " — свитч не фиксируется, проба повторится")
		return err
	}
	return nil
}

// entryPinCoverage — WARN, если на вход нет route-pin (не трогая пины — их
// ведёт syncServerPin). Динамическая сверка syncServerPin ставит пины только
// endpoint'ам ЖИВОГО конфига: вход из списка failover'а до свитча пина не
// имеет (норма); ПОСЛЕ свитча он попадает в конфиг и запинивается на ближайшем
// тике (≤15s) — окно без пина, где петля теоретически возможна, держится на
// WARN + следующем тике. Домен резолвится тем же resolveFn (DNS-over-TCP),
// что и сверке пинов — единый взгляд на «какие v4 у входа».
func (d *Daemon) entryPinCoverage(logger func(string), entry string) {
	fo := d.entryFOState()
	if d.pins == nil {
		return // сверка пинов ещё не начиналась — «нет пина» было бы ложным WARN
	}
	var v4s []string
	if ip := net.ParseIP(entry); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			v4s = []string{v4.String()}
		}
	} else {
		ips, err := d.resolveFn(entry)
		if err != nil {
			fo.warnOnce(logger, "pinresolve:"+entry, "entry-failover: пин входа "+entry+" не проверяется (DNS: "+err.Error()+") — syncServerPin держит сверку сам")
			return
		}
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				v4s = append(v4s, v4.String())
			}
		}
	}
	if len(v4s) == 0 {
		fo.warnOnce(logger, "pinnov4:"+entry, "entry-failover: у входа "+entry+" нет v4 — пин не проверяется")
		return
	}
	for _, v4 := range v4s {
		if _, ok := d.pins[v4]; !ok {
			fo.warnOnce(logger, "pin:"+entry, "entry-failover: WARN на вход "+entry+" ("+v4+") нет route-pin — syncServerPin запинит на ближайшем тике (до 15s); до петли-окна следит он же")
			return
		}
	}
	fo.clearWarn("pin:" + entry)
}
