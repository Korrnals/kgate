package daemon

// memguard.go — anti-thrash guard (v1.19.0 батч, leg-4, протокол п.4a;
// решения архкома acf5144d, позиция Security 5ead0d7f).
//
// КОРРЕКТНАЯ постановка вопроса (полевые данные SRE c1b97885): GOMEMLIMIT=256
// уже стоит на обеих сторонах стека, память бьётся churn-ом рестартов, а не
// капами. Guard чинит ДРУГОЙ риск: конфигурация будет испорчена ещё — если
// limits.memory_mb окажется НИЖЕ живой кучи, GOMEMLIMIT превращается в
// постоянный GC-thrash (zram swap-шторм на 1ГБ-коробке, load 7.5-7.9, board
// 91257701). Продукт обязан сам громить это состояние, а не ждать поля.
//
// Граница ожиданий (Security, 5ead0d7f п.4): GOMEMLIMIT — НЕ защита от
// истощения и не security-контроль: off-heap/conntrack/zram он не возвращает;
// guard только детектирует misconfig «кап ниже живой кучи». Никаких
// мутаций: guard читает runtime и пишет строку/статус-поля — лимит, GC и
// процессы не трогает (адаптив GOMEMLIMIT отвергнут архкомом).
//
// ДИСЦИПЛИНА ВЕРБОВ (карточка 5ead0d7f: «раз в тик сравнить… >90% =
// WARN log-once»): WARN пишется ОДИН раз на переход в давление; тики внутри
// состояния молчат (паттерн poisonLogged/deferLoggedFor, волна 2 P3); сброс
// latch — только ниже 70% (гистерезис: plateau у границы не моргает), при
// сбросе — одна строка восстановления (обе границы наблюдаемы на soak).
//
// ЦЕНА: runtime.ReadMemStats делает кратковременную STW-паузу (~десятки мкс) —
// приемлема на тике 15с и платится ТОЛЬКО при включённом лимите; при
// memory_mb=0 (дефолт, обратимость doctrine limits.go:28) memstats не
// читается вообще — поведение легаси байт-в-байт.

import (
	"fmt"
	"runtime"
)

// MemStatsFn — шов тестов (протокол 4a: «fake-шимы для HeapInuse через seam»):
// возвращает HeapInuse в байтах. Прод-реализация = runtime.ReadMemStats.
// Глобальная (не поле Daemon): статический runtime-факт, конкурентной мутации
// нет; подмена только в тестах до тиков (паттерн spawnHook).
var MemStatsFn = func() uint64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}

const (
	// memPressureTripPct — вход в давление: HeapInuse строго больше 90%
	// установленного лимита (порог Security 5ead0d7f).
	memPressureTripPct = 90
	// memPressureReleasePct — сброс latch строго ниже 70% лимита: между
	// полосами состояние держится, вербов нет (анти-спам требование 4a).
	memPressureReleasePct = 70
)

// memGuardTick — ветка супервизорного тика (supervisorTick, под tickMu) +
// boot-вызов Run до старта горутин. Писатель memPress/memHeapMB — только эта
// функция (тик сериализован, boot однопоточен); читатели status()/HTTP —
// атомики memPress/memHeapMB (гонка-класс aliveRead, волна 4 P3).
func (d *Daemon) memGuardTick(logger func(string)) {
	limit := d.cfg.MemoryLimitBytes()
	if limit <= 0 {
		// Кап выключен: сравнивать не с чем — честный ноль состояния
		// (после live-лимит → off рестарта статус не врет «pressure»).
		d.memPress.Store(false)
		d.memHeapMB.Store(0)
		return
	}
	heap := MemStatsFn()
	d.memHeapMB.Store(heap >> 20)
	// Строгое сравнение без floor-деления: trip — heap > 90% лимита точно
	// (heap*100 > limit*90), иначе целочисленный процент задерживал бы вход
	// до фактических 91%.
	switch {
	case !d.memPress.Load() && heap*100 > uint64(limit)*memPressureTripPct:
		d.memPress.Store(true)
		logger(fmt.Sprintf("memory: WARN — HeapInuse %dMiB > %d%% лимита %dMiB — GOMEMLIMIT ниже живой кучи, режим GC-thrash (limits.memory_mb; статус mem=pressure до сброса ниже %d%%)",
			heap>>20, memPressureTripPct, limit>>20, memPressureReleasePct))
	case d.memPress.Load() && heap*100 < uint64(limit)*memPressureReleasePct:
		d.memPress.Store(false)
		logger(fmt.Sprintf("memory: давление снято — HeapInuse %dMiB < %d%% лимита %dMiB",
			heap>>20, memPressureReleasePct, limit>>20))
	}
}

// memStatusField — словарь Status.Mem (п.4a): n/a — лимит выключен (модуль
// нечем мерить; та же дисциплина «n/a», что conntrack-observability п.2);
// pressure — latch guard'a активен; ok — ниже границы/замера не было
// (первый тик ещё не пришёл — heap_mb=0 различает «не мерено»).
func (d *Daemon) memStatusField() string {
	if d.cfg.MemoryLimitBytes() <= 0 {
		return "n/a"
	}
	if d.memPress.Load() {
		return "pressure"
	}
	return "ok"
}
