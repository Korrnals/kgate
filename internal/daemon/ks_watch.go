package daemon

// ks_watch — KGATE/P33 (волна G, нога B): sub-second presence-вотчер
// структуры KILLSWITCH + принудительный guard-sweep на закрытии
// деплой-окна. Design-note (краткий; поле v1.19.6 Netcraze):
//
// РАЗРУШИТЕЛЬ. ndm KeeneticOS пересобирает IPv4-фильтр по конфигурационным
// событиям (WAN DHCP ACK ~300с, STA-roam/hotspot, CGI lockout, собственные
// ndmc-записи kgate — «бумеранг»): v4 FORWARD/INPUT-rewrite с обнулением
// счётчиков, GC цепочек (-X); v6/nat/чужие целы. iptables на роутере
// v1.4.21 LEGACY (nf_tables нет), kernel 3.10. Тиковый ремонт детектирует
// снос, но с задержкой до тика (15с) → замеренный duty-cycle
// 44%/56% absent на 24-сек сетке.
//
// СОБЫТИЙНЫЕ ИСТОЧНИКИ — исследование 2026-12-30:
//
//	(а) netfilter netlink — НЕВОЗМОЖЕН на этой платформе. Legacy x_tables
//	    коммитит таблицы setsockopt(IPT_SO_SET_REPLACE) — широковещания о
//	    смене конфига ядро не шлёт НИКОМУ; NETLINK_NETFILTER-подсистемы
//	    (log/queue/ct) дают packet/conntrack-события и требуют живых
//	    NFLOG/NFQUEUE-правил — т.е. событийный канал сидит внутри самой
//	    сносимой цепи (цикличность); netlink(7) (man7, сверено 2026-12-30)
//	    не перечисляет multicast-групп NETLINK_NETFILTER вообще. RTMGRP_*
//	    (rtnetlink) — адреса/маршруты, не netfilter-конфиг. Фиксируется
//	    как факт: источника событий о пересборке фильтра в ядре 3.10 +
//	    legacy iptables нет.
//	(б) ndm-события — KeeneticOS даёт пользователейскому демону только
//	    request/response `ndmc -c` / `ndmc show log` (собственные потребители
//	    репо: ndmread.go, examples/ndm-commands.sh, docs/admin/operations.md;
//	    публичного API подписки на события без root-интегратора не
//	    зарегистрировано; guide.keenetic.ru из среды сборки недоступен —
//	    ограничение проверки зафиксировано, ночная форензика тоже
//	    коррелировала сносы ТОЛЬКО постфактум по логам). «Хвост-лог-вотчер»
//	    = тик-опрос тем же ndm-бюджетом (ndm_budget.go) — отвергнуто.
//	    Установка platform-owned event-hook в install-payload — продуктовая
//	    поверхность уровня P36, вне брифа (роутится лидеру, не здесь).
//	(в) ВЫБРАННЫЙ ПУТЬ — практичный гибрид (бриф п.1в):
//	    отдельный лёгкий контур-вотчер: ОДИН read-only killProbeScript за
//	    цикл (тот же sh-вызов, что у тика — новый транспорт не вводится),
//	    sha256 структурного digest-среза листингов (строки KILLSWITCH*/utkg
//	    + per-family бит читаемости) против baseline последней сверки →
//	    дельта = немедленный полный maintainKillChains под tickMu
//	    (канонический ремонт: per-family вердикты, loud sig/sig2, apply,
//	    пост-сверка, refresh kill_switch_observed). Дельты нет — ноль
//	    мутирующих вербов, ноль строк лога. Адаптивный ритм: лестница
//	    [400ms,1s,2s,4s] → деградация к тик-ритму (daemon.interval) после
//	    N спокойных циклов на ступени; любое событие — возврат на быструю.
//	    Транспортный unknown (обе семьи нечитаемы) — латч-канон 48c03179:
//	    неизвестное не легитимизирует ремонт; быстрые циклы до потолка,
//	    затем backoff (поле с мёртвым iptables не должно спавн-штормить).
//	    Цель приёмки: детект+ремонт plant-сноса ≤1с (интервал 400мс +
//	    ремонт тем же циклом; wall-time-тест мерит фактическую задержку).
//	    Ложные срабатывания (чужие utkg-строки в листинге) безопасны по
//	    построению: свёрка авторитетна, steady-путь read-only. Позиция
//	    FORWARD-джупа «1 vs не-1» в digest не входит (чужой hotspot-churn
//	    штормил бы вотчер) — её по-прежнему закрывает тик (≤15с), вотчер
//	    закрывает снос (absent/drift-контент/джуп-пропажу).
//
//	2) ПРИНУДИТЕЛЬНАЯ ПОСТ-ДЕПЛОЙ СВЕРКА (бриф п.2): переход живое
//	   deploy.epoch → закрыто (CLI clear-on-done, истечение TTL, конец
//	   собственного mutation-круга демона — тот же шов решения, что у
//	   deployInFlight/operationWindowOwns) = немедленный полный guard-sweep
//	   + ГРОМКИЙ вердикт в логе, НЕЗАВИСИМО от digest-дельты (слепое пятно
//	   закрывается всегда, и в hybrid-режиме тоже) и отражение в статусе
//	   (kill_switch_observed пересверяется свипом — «сверка 0s назад»).
//	   Внутри окна вотчер нем: пробы/ремонт запрещены (окно владеет машиной
//	   — замысел полевого артефакта v1.19.6 сохранён); факт окна помнится
//	   через skip-циклы. «Бумеранг» собственных ndmc-записей (ndm пересборка
//	   сразу после круга) попадает в этот же свип — закрытие круга =
//	   принудительная сверка.
//
// DISCIPLINE. Тик-контур супервизора НЕ изменён (ограничение брифа):
// вотчер — отдельная горутинa с собственным lifecycle (паттерн
// ruFailoverMonitor: stopCh+stopOnce), старт в Run() только при
// tun.segments>0 (легаси — байт-в-байт: вотчера нет), останов в
// gracefulRestore (stopping-гейт + tickMu-wait отсекают вербы после
// сигнала, снятие цепочек рестора не конкурирует со свипом). Новые
// зависимости: ноль (stdlib crypto/sha256, уже в дереве). Формат
// существующих loud-строк не тронут; новые строки — та же семья
// словаря вердиктов («KILLSWITCHn=present|absent|drift…»).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"kgate/internal/model"
)

// Интервальные константы вотчера — var (шов тестов), прод-значения из
// design-note: быстрый режим ≤1с приёмка; ступени вверх к тик-ритму;
// спокойных циклов на ступени до подъёма; потолок unknown-подряд до
// деградации при нечитаемом транспорте.
var (
	ksWatchLadder      = []time.Duration{400 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}
	ksWatchCalmCycles  = 8
	ksWatchUnknownCap  = 4
	ksWatchStructFrag4 = "KILLSWITCH4"
	ksWatchStructFrag6 = "KILLSWITCH6"
	ksWatchStructIface = "utkg"
)

// ksWatchOutcome — исход цикла (тесты ассертят ветки напрямую, без
// wall-time; прод-петля исходом не управляет, кроме ритма).
type ksWatchOutcome int

const (
	ksWatchSkipStopped  ksWatchOutcome = iota // stopping: после сигнала мутаций нет
	ksWatchSkipLegacy                         // tun-секции нет (вотчер не стартует)
	ksWatchSkipWindow                         // живое операционное окно: нем
	ksWatchUnknown                            // проба не читается целиком: латч
	ksWatchBaseline                           // первый цикл: baseline без свипа
	ksWatchSteady                             // дельты нет: ноль вербов, ноль строк
	ksWatchFire                               // digest-дельта: внеочередной ремонт
	ksWatchWindowClosed                       // закрытие окна: принудительный свип
)

func (o ksWatchOutcome) String() string {
	switch o {
	case ksWatchSkipStopped:
		return "skip-stopped"
	case ksWatchSkipLegacy:
		return "skip-legacy"
	case ksWatchSkipWindow:
		return "skip-window"
	case ksWatchUnknown:
		return "unknown"
	case ksWatchBaseline:
		return "baseline"
	case ksWatchSteady:
		return "steady"
	case ksWatchFire:
		return "fire"
	default:
		return "window-closed"
	}
}

// ksWatchStructural — структурный срез листинга семьи: строки, относящиеся к
// гарду (цепочки KILLSWITCH4/6, их правила, джупы FORWARD на них, INPUT с
// utkg). Порядок строк листинга сохраняется (джуп-пропажа/смена состава
// цепочки видны), чужие правила (без utkg/KILLSWITCH) в digest не входят —
// hotspot-шторм роутера не легитимизирует ложные fires. Позиция-в-FORWARD
// сознательно НЕ в digest (см. design-note (в)).
func ksWatchStructural(listing string) []string {
	var keep []string
	for _, ln := range strings.Split(listing, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if strings.Contains(t, ksWatchStructFrag4) || strings.Contains(t, ksWatchStructFrag6) ||
			strings.Contains(t, ksWatchStructIface) {
			keep = append(keep, t)
		}
	}
	return keep
}

// ksStructuralDigest — digest обеих семей: per-family бит читаемости
// (появление/смерть ip6tables — структурное событие, не снос) + структурные
// строки в порядке листинга. Пустой читаемый листинг (rc=0, «пусто») —
// digest exists (absent-структура), не unknown.
func ksStructuralDigest(f4 string, ok4 bool, f6 string, ok6 bool) string {
	h := sha256.New()
	fmt.Fprintf(h, "4|%v\n", ok4)
	for _, ln := range ksWatchStructural(f4) {
		h.Write([]byte(ln))
		h.Write([]byte{'\n'})
	}
	fmt.Fprintf(h, "6|%v\n", ok6)
	for _, ln := range ksWatchStructural(f6) {
		h.Write([]byte(ln))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ksWatchStart — старт лёгкого контура (Run(), после стартового tunTick и
// запуска тикера; только tun-режим — легаси байт-в-байт без вотчера).
func (d *Daemon) ksWatchStart(logger func(string)) {
	if len(d.cfg.Tun.Segments) == 0 {
		return
	}
	if d.stopping.Load() {
		return // сигнал уже принят: контур не заводим
	}
	d.ksWatchArmOnStart()
	d.ksWatchDone = make(chan struct{})
	go d.ksWatchLoop(logger)
	logger(fmt.Sprintf("tun: P33-вотчер: структурная сверка KILLSWITCH вне тика запущена (быстро %v, лестница %v → тик-ритм; принудительный guard-sweep на закрытии деплой-окна)",
		ksWatchLadder[0], ksWatchLadder[1:]))
}

// ksWatchArmOnStart — форс-свип на закрытие окна для рестарта ВНУТРИ живого
// деплой-окна (follow-up лидер-подписи ноги B, 2026-12-30; бриф G5 п.4):
// вотчер заводится в Run() после стартового tunTick, а штамп deploy.epoch
// CLI снимает по завершении деплоя — цикл вотчера мог впервые посмотреть на
// окно уже ПОСЛЕ снятия штампа, и тогда переход живое→закрыто не наблюдался
// бы: форс-свип терялся, бэкстопом оставался только тик супервизора (≤15с).
// Здесь факт окна считывается тем же решением, что и в цикле
// (deployInFlight), и ложится в ksWatchWinLive ДО первого цикла — закрытие
// окна обязательно даст свип + loud-вердикт (бриф п.2 семантика).
// Идемпотентен, мутаций ядру не делает (read-only штамп), nil-safe к cfg.
func (d *Daemon) ksWatchArmOnStart() {
	if d.deployInFlight() {
		d.ksWatchWinLive = true
		d.ksWatchStep = 0 // закрытие встречаем на быстром шаге (как в цикле)
	}
}

// ksWatchStop — останов контура (gracefulRestore; идемпотентен, nil-safe:
// в легаси/до старта канала нет). Идущий цикл доезжает естественно —
// мутирующие ветки отсекаются stopping-гейтом и tickMu-wait рестора.
func (d *Daemon) ksWatchStop() {
	d.ksWatchStopOnce.Do(func() {
		if d.ksWatchDone != nil {
			close(d.ksWatchDone)
		}
	})
}

// ksWatchDoneNow — был ли контур остановлен между пробуждением и циклом.
func (d *Daemon) ksWatchDoneNow() bool {
	select {
	case <-d.ksWatchDone:
		return true
	default:
		return false
	}
}

func (d *Daemon) ksWatchLoop(logger func(string)) {
	for {
		if d.ksWatchDoneNow() {
			return
		}
		base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
		d.ksWatchCycle(logger, base)
		delay := d.ksWatchDelay(base)
		select {
		case <-d.ksWatchDone:
			return
		case <-time.After(delay):
		}
	}
}

// ksWatchDelay — текущий шаг лестницы; после лестницы — штатный тик-ритм
// (деградация вотчера к базовому контуру в спокойном поле).
func (d *Daemon) ksWatchDelay(base time.Duration) time.Duration {
	if d.ksWatchStep >= len(ksWatchLadder) {
		return base
	}
	return ksWatchLadder[d.ksWatchStep]
}

// ksWatchCycle — один цикл вотчера под tickMu (тот же сериализатор, что у
// тика и рестора — паттерн supervisorTick/verifySupervisor). Последователь-
// ность и исходы — в design-note шапки; возврат — исход для тестов.
func (d *Daemon) ksWatchCycle(logger func(string), base time.Duration) ksWatchOutcome {
	if d.stopping.Load() || d.ksWatchDoneNow() {
		return ksWatchSkipStopped
	}
	d.tickMu.Lock()
	defer d.tickMu.Unlock()
	if d.stopping.Load() { // SIGTERM дождался нас на lock — мутаций после сигнала нет
		return ksWatchSkipStopped
	}
	if len(d.cfg.Tun.Segments) == 0 {
		return ksWatchSkipLegacy
	}
	// Живое окно (CLI-deploy / reinstall-хвост / собственный mutation-круг):
	// вотчер нем — пробы/ремонт в окне запрещены (окно владеет машиной),
	// но факт окна помнится: переход живое→закрыто обязан дать свип.
	if d.deployInFlight() {
		d.ksWatchWinLive = true
		d.ksWatchStep = 0 // закрытие должно наступить на быстром шаге
		return ksWatchSkipWindow
	}
	closed := d.ksWatchWinLive
	d.ksWatchWinLive = false

	out := d.shRun(killProbeScript())
	f4, f6, ok4, ok6 := killProbeFamilies(out)
	if !ok4 && !ok6 {
		// Латч 48c03179: unknown — не факт сноса, мутирующих вербов ноль,
		// baseline не теряетcя; транзиент держим быстрым, персистентный
		// unknown деградирует (поле с мёртвым sh/iptables не штормит).
		d.ksWatchUnknown++
		if d.ksWatchUnknown >= ksWatchUnknownCap {
			d.ksWatchStep++
		} else {
			d.ksWatchStep = 0
		}
		return ksWatchUnknown
	}
	d.ksWatchUnknown = 0
	want := ksStructuralDigest(f4, ok4, f6, ok6)
	if d.ksWatchWant == "" && !closed {
		// baseline: первый непустой факт после старта (стартовый тик уже
		// применил и сверил цепи — дублировать свип нечем). НА ЗАКРЫТИИ ЖЕ
		// ОКНА свип обязано быть и без baseline («независимо от обнаружения»,
		// бриф п.2): слепое пятно закрывается всегда.
		d.ksWatchWant = want
		return ksWatchBaseline
	}
	if !closed && want == d.ksWatchWant {
		// steady: ноль мутаций, ноль строк, деградация ритма по calm-счётчику
		d.ksWatchCalm++
		if d.ksWatchCalm >= ksWatchCalmCycles {
			d.ksWatchCalm = 0
			d.ksWatchStep++
		}
		d.ksClearWarn("watch") // эпизод закрыт — следующий снос обязан зазвучать снова
		return ksWatchSteady
	}
	// Событие: закрытие окна (всегда) или digest-дельта (вне тика).
	if d.ksWatchWant != "" && d.ksWatchWant != want {
		d.ksWarnOnce(logger, "watch", "tun: P33-вотчер: структура KILLSWITCH изменилась вне тика — внеочередная сверка/ремонт (не дожидаясь тика; быстрый режим включён)")
	}
	d.ksWatchStep = 0
	d.ksWatchCalm = 0
	d.ksWatchSweep(logger)
	if closed {
		// ГРОМКИЙ пост-деплой вердикт — независимо от того, была дельта или
		// нет; словарь вердиктов — тот же, что kill_switch_observed.
		verdict := "проба не читается — слепого пятна не закрываю честно: unknown"
		if v := d.ksObs.Load(); v != nil {
			if s, ok := v.(ksObsSnap); ok && s.seen {
				switch {
				case s.allGood:
					verdict = s.v4 + " " + s.v6 + " — зелёные, сверка только что (слепое пятно окна закрыто)"
				case s.anyBad:
					verdict = s.v4 + " " + s.v6 + " — НЕ сошлись после свипа: повтор вотчером на быстром шаге (и тиком)"
				default:
					verdict = s.v4 + " " + s.v6 + " — unknown (проба не читается), мутирующих вербов по неизвестному нет"
				}
			}
		}
		logger("guard: деплой-окно закрыто — принудительная пост-деплой сверка KILLSWITCH: " + verdict)
	}
	// Обновить baseline пост-свипом: без этого снесённая дельта резала бы
	// fire каждый быстрый цикл (ремонт уже исполнен/подтверждён свипом).
	// Post-проба целиком unknown — baseline НЕ трогается (латч: unknown не
	// переписывает факт), следующий цикл честно увидит дельту/unknown.
	g4, g6, gok4, gok6 := killProbeFamilies(d.shRun(killProbeScript()))
	if gok4 || gok6 {
		d.ksWatchWant = ksStructuralDigest(g4, gok4, g6, gok6)
	}
	if closed {
		return ksWatchWindowClosed
	}
	return ksWatchFire
}

// ksWatchSweep — полный канонический ремонтный цикл из снимка сегментов
// (той же дорогой идёт тик: maintainKillChains — per-family свёрка, loud
// sig/sig2, apply, пост-проверка, storeKsObserved → статус). Снимка нет
// (первые циклы при мёртвом ndm) — только read-only свёрка в факт статуса,
// мутирующих вербов ноль (дисциплина ks-nosnap).
func (d *Daemon) ksWatchSweep(logger func(string)) {
	kill := d.killInput(logger, d.discFor())
	if d.tunKsSegs == nil {
		b4, b6, ok4, ok6 := d.killProbe(kill, "", "")
		d.storeKsObserved(b4, b6, ok4, ok6, kill)
		d.ksWarnOnce(logger, "watch-nosnap", "tun: P33-вотчер: снимка сегментов ещё нет — свёрка в факт статуса, мутирующих вербов ноль (следующий тик заложит цепи)")
		return
	}
	d.ksClearWarn("watch-nosnap")
	d.maintainKillChains(logger, d.tunKsSegs, kill)
}
