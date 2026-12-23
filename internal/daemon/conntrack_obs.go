package daemon

// conntrack_obs — conntrack-observability (батч v1.19.0, п.2 протокола
// архкома acf5144d; позиции Security 5ead0d7f / SRE c1b97885). Инвариант
// ADR-0002.8 «M1-manual» сохранён целиком: файл НИКОГДА не мутирует ядро —
// ни правок ядерных ручек, ни флашей таблицы; два proc-файла читать —
// единственная операция (unconditional flush запрещён навсегда, протокол
// п.2). Тест-пин TestConntrackObs_MutationGrepPin режет регресс этого
// инварианта по исходникам механически.
//
// Полевая рамка (c1b97885, 23.12): steady-state count=525/max=32768;
// инцидентный пик 14810 = 45% max, «table full, dropping» 4×/сутки;
// осадок — мёртвые relay-сессии (корень в п.1, здесь — ранний венч).
// Триггер >10000 держится ≥30 мин = тот самый инцидентный профиль;
// короткая вспышка (деплой-окно) тревогой не считается.
//
// Структура состояния: писатель — тело тика (tickMu уже сериализует все
// вызовы), читатель — status() из HTTP-горутин БЕЗ tickMu (паттерн
// aliveRead, волна 4 P3) → свой mutex. Нулевое значение работает (швы
// nil = прод-дефолты) — демоны, собранные в тестах вне New(), не режутся.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// conntrackSysfsDir — каталог read-only proc-файлов таблицы conntrack.
// Единственный источник чисел; мутирующие операции с этим путём запрещены
// инвариантом (см. шапку) — здесь только os.ReadFile.
const conntrackSysfsDir = "/proc/sys/net/netfilter"

// conntrackFullThreshold — абсолютный порог-триггер по записям таблицы:
// ниже инцидентного пика 14810, существенно выше steady-state 525
// (полевые данные SRE c1b97885; протокол acf5144d п.2 «>10000»).
const conntrackFullThreshold = 10000

// conntrackFullWindow — «держится», а не «мелькнуло»: инцидентный осадок
// жил часами (затух 14810→525 за ~2ч на ядровых таймаутах Keenetic),
// 30-минутное окно отличает его от транзиента деплой-окна.
const conntrackFullWindow = 30 * time.Minute

// conntrackBandHysteresis — ширина гистерезиса пер-армирования warn-once,
// процентных пунктов: порог стреляет один раз на вход и молчит, пока % не
// опустится ниже порога на 5 п.п. Реальный спад после эскалации ≥5 п.п. —
// уже смена режима, следующая вспышка будет услышана.
const conntrackBandHysteresis = 5

// conntrackBand — один порог верба (acf5144d п.2: ≥50% info / ≥70% WARN
// log-once / ≥90% CRITICAL). fired-индекс параллелен срезу.
type conntrackBand struct {
	pct  int
	verb func(pct, count, max int) string
}

var conntrackBands = []conntrackBand{
	{50, func(p, c, m int) string {
		return fmt.Sprintf("conntrack: заполнение %d%% (count=%d/max=%d) — наблюдательный порог 50%%", p, c, m)
	}},
	{70, func(p, c, m int) string {
		return fmt.Sprintf("WARN: conntrack %d%% (count=%d/max=%d) — порог 70%%: осадок мёртвых relay-сессий близок к table-full; по п.2 протокола это условие пересмотра автоприменения (M1-проба только через владельца, ядро сам не правим)", p, c, m)
	}},
	{90, func(p, c, m int) string {
		return fmt.Sprintf("CRITICAL: conntrack %d%% (count=%d/max=%d) — ядро вот-вот дропает пакеты (table full); кап/флаш из продукта запрещены (ADR-0002.8 M1-manual), разбирательство — ручная правка владельца", p, c, m)
	}},
}

// conntrackObs — наблюдаемое состояние таблицы (read-only снапшот тика).
type conntrackObs struct {
	// швы тестов: procRoot — каталог fake-sysfs ("" = conntrackSysfsDir);
	// nowFn — часы («30 мин» двигается детерминированно, паттерн nowFn
	// ndm_budget.go). Прод не выставляет ни того, ни другого.
	procRoot string
	nowFn    func() time.Time

	mu        sync.Mutex
	live      bool      // файлы читались в последнем тике; false = честный «n/a»
	count     int       // nf_conntrack_count последнего живого тика
	max       int       // nf_conntrack_max последнего живого тика
	fired     [3]bool   // warn-once по срезам conntrackBands, сброс гистерезисом
	overSince time.Time // нулевое = count не выше conntrackFullThreshold
	fullFired bool      // loud-триггер >10000≥30м уже выстрелен до сброса
	recycles  int       // счётчик сработавших recycle-снапшотов (строка на recycle)
}

func (o *conntrackObs) root() string {
	if o.procRoot != "" {
		return o.procRoot
	}
	return conntrackSysfsDir
}

func (o *conntrackObs) now() time.Time {
	if o.nowFn != nil {
		return o.nowFn()
	}
	return time.Now()
}

// readCount/readMax — os.ReadFile единственной разрешённой операцией;
// любая неудача (нет файла — модуль выключен, мусор, обрыв чтения) —
// честное «не читается», не паника и НЕ запись вслепую.
func (o *conntrackObs) read(name string) (int, bool) {
	b, err := os.ReadFile(filepath.Join(o.root(), name))
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// tick — одна наблюдающая нога супервизорного тика: прочитать count/max,
// обновить пороги/триггер, сохранить снапшот для статуса. Порог вербится
// log-once с гистерезисным пер-армированием; при выключенном модуле —
// состояние живёт только в «n/a» (строк в лог не льём: отсутствие модуля
// — штатная конфигурация, не событие).
func (o *conntrackObs) tick(logger func(string)) {
	count, okC := o.read("nf_conntrack_count")
	max, okM := o.read("nf_conntrack_max")
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if !okC || !okM || max <= 0 {
		o.live = false
		for i := range o.fired {
			o.fired[i] = false
		}
		o.overSince = time.Time{}
		o.fullFired = false
		return
	}
	o.live, o.count, o.max = true, count, max
	pct := count * 100 / max
	for i, b := range conntrackBands {
		switch {
		case pct >= b.pct && !o.fired[i]:
			o.fired[i] = true
			logger(b.verb(pct, count, max))
		case pct < b.pct-conntrackBandHysteresis:
			o.fired[i] = false
		}
	}
	if count > conntrackFullThreshold {
		if o.overSince.IsZero() {
			o.overSince = now
		}
		if !o.fullFired && now.Sub(o.overSince) >= conntrackFullWindow {
			o.fullFired = true
			logger(fmt.Sprintf("CRITICAL: conntrack count=%d выше %d держится ≥%v — профиль осадка мёртвых relay-сессий (инцидент 23.12: table full, dropping); флаш из продукта запрещён навсегда (acf5144d п.2), кап — ручная правка владельца (ADR-0002.8 M1-manual)", count, conntrackFullThreshold, conntrackFullWindow))
		}
	} else {
		o.overSince = time.Time{}
		o.fullFired = false
	}
}

// statusField — словарь Status.Conntrack: «count=525/max=32768 (1%)
// recyc=3», суффикс «TRIG>10000≥30m» при активном триггере, «n/a» при
// выключенном модуле (или до первого тика). Числа счётчиков — никаких
// дампов таблицы (PII потоков, позиция Security 5ead0d7f).
func (o *conntrackObs) statusField() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.live {
		return "n/a"
	}
	line := fmt.Sprintf("count=%d/max=%d (%d%%) recyc=%d", o.count, o.max, o.count*100/o.max, o.recycles)
	if o.fullFired {
		line += fmt.Sprintf(" TRIG>%d≥%dm", conntrackFullThreshold, int(conntrackFullWindow/time.Minute))
	}
	return line
}

// recycleSnapshot — «строка на recycle» (acf5144d п.2, формулировка SRE):
// на КАЖДЫЙ подтверждённый рестарт движка — свежий read-only снапшот +
// инкремент счётчика; это полевое доказательство приёмки
// «nf_conntrack_count в деплой-окне <3000» и коррелят churn'а.
func (o *conntrackObs) recycleSnapshot(logger func(string)) {
	count, okC := o.read("nf_conntrack_count")
	max, okM := o.read("nf_conntrack_max")
	o.mu.Lock()
	o.recycles++
	n := o.recycles
	o.mu.Unlock()
	if !okC || !okM || max <= 0 {
		logger(fmt.Sprintf("conntrack@recycle #%d: n/a (модуль выключен — файлы не читаются)", n))
		return
	}
	logger(fmt.Sprintf("conntrack@recycle #%d: count=%d/max=%d (%d%%)", n, count, max, count*100/max))
}

// conntrackTick — нога тика супервизора (read-only, мутаций ядра нет).
func (d *Daemon) conntrackTick(logger func(string)) {
	d.ctObs.tick(logger)
}

// conntrackRecycle — вызывается на каждом подтверждённом recycle движка
// (tun-пересборка, entry-failover/fallback, subscribe-apply).
func (d *Daemon) conntrackRecycle(logger func(string)) {
	d.ctObs.recycleSnapshot(logger)
}

// conntrackStatus — поле Status.Conntrack (см. словарь statusField).
func (d *Daemon) conntrackStatus() string {
	return d.ctObs.statusField()
}
