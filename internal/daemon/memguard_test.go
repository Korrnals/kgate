package daemon

// memguard_test.go — приёмка п.4a (карточки acf5144d/5ead0d7f): границы
// 90/70 (строгие), WARN log-once внутри состояния (не пер-тик), сброс latch
// только ниже 70%, повторный trip после сбума — снова ровно один WARN; при
// выключенном лимите memstats не читается вообще (обратимость doctrine
// limits.go) и статус честный «n/a». Fake HeapInuse — через шов MemStatsFn.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// fakeMemStats ставит шов на фиксированный HeapInuse; возвращает счётчик
// обращений (off-ветка обязана его не дёргать). t.Cleanup восстанавливает прод.
func fakeMemStats(t *testing.T, heap uint64) *int {
	t.Helper()
	old := MemStatsFn
	calls := 0
	MemStatsFn = func() uint64 {
		calls++
		return heap
	}
	t.Cleanup(func() { MemStatsFn = old })
	return &calls
}

// const для читаемости границ (лимит в тестах — 256MiB, Ultra-класс поля).
const testMiB = 1 << 20

func guardedDaemon(t *testing.T) *Daemon {
	t.Helper()
	cfg := &model.Config{}
	cfg.Limits.MemoryMB = 256 // GOMEMLIMIT-класс Ultra из поля (c1b97885)
	return &Daemon{cfg: cfg}
}

// последовательность тиков с известными HeapInuse (MiB)
func tickHeaps(t *testing.T, d *Daemon, logs *fakeLogger, heapsMiB ...uint64) {
	t.Helper()
	for _, h := range heapsMiB {
		heap := h
		old := MemStatsFn
		MemStatsFn = func() uint64 { return heap * testMiB }
		d.memGuardTick(logs.log)
		MemStatsFn = old
	}
}

// TestMemGuard_Hysteresis — полный цикл полос (лимит 256MiB): 89.8% — не
// трип; >90% — трип + один WARN; плато выше и середина полосы 70–90 —
// молчание, состояние держится; 70.3% — ещё не сброс (строго <70); ниже 70%
// — сброс + одна recovery-строка; повторный >90% — новый WARN (latch взведён
// снова). Статусные поля — memStatusField/memHeapMB напрямую: голый &Daemon
// без ndm-seam через status() гонял бы живые ndm-пробы (класс e68b7aea).
func TestMemGuard_Hysteresis(t *testing.T) {
	d := guardedDaemon(t)
	var logs fakeLogger

	// 230/256 = 89.84% — ниже границы входа
	tickHeaps(t, d, &logs, 230)
	if d.memStatusField() != "ok" || logs.count("memory:") != 0 {
		t.Fatalf("89.8%%: mem=%q logs=%v, want ok/без вербов", d.memStatusField(), logs)
	}
	tickHeaps(t, d, &logs, 233) // 91.02% — трип
	if !d.memPress.Load() || logs.count("WARN") != 1 {
		t.Fatalf("после >90%%: press=%v logs=%v", d.memPress.Load(), logs)
	}
	if d.memStatusField() != "pressure" || d.memHeapMB.Load() != 233 {
		t.Fatalf("status: mem=%q heap=%d, want pressure/233", d.memStatusField(), d.memHeapMB.Load())
	}
	// плато выше границы и середина полосы — состояние держится, вербов нет
	tickHeaps(t, d, &logs, 250, 180)
	if logs.count("WARN") != 1 || logs.count("снято") != 0 {
		t.Fatalf("log-once нарушен (тики внутри состояния): %v", logs)
	}
	if d.memStatusField() != "pressure" {
		t.Fatal("75% после трипа сбросило состояние — гистерезис не держит")
	}
	// 70.3% (180MiB) — ровно на границе строгого <: сброса ещё нет
	tickHeaps(t, d, &logs, 180)
	if !d.memPress.Load() || logs.count("снято") != 0 {
		t.Fatalf("сброс на 70.3%% (нужно строго <70): press=%v logs=%v", d.memPress.Load(), logs)
	}
	// 69.1% — сброс + одна recovery-строка
	tickHeaps(t, d, &logs, 177)
	if d.memPress.Load() || logs.count("снято") != 1 {
		t.Fatalf("сброс ниже 70%% не отработал: press=%v logs=%v", d.memPress.Load(), logs)
	}
	if d.memStatusField() != "ok" {
		t.Fatalf("mem=%q после сброса, want ok", d.memStatusField())
	}
	// новый эпизод — WARN повторно (latch разбужен)
	tickHeaps(t, d, &logs, 240)
	if logs.count("WARN") != 2 {
		t.Fatalf("после сброса повторный trip не залогирован: %v", logs)
	}
}

// TestMemGuard_StrictBoundaries — байт-точные границы: ровно 90% лимита — НЕ
// трип (строгое >), +1 байт — трип; ровно 70% — НЕ сброс (строгое <),
// −1 байт — сброс. Это пин формулы heap*100 vs limit*percent (без
// floor-деления, иначе трип уехал бы к 91%).
func TestMemGuard_StrictBoundaries(t *testing.T) {
	cfg := &model.Config{}
	cfg.Limits.MemoryMB = 256
	d := &Daemon{cfg: cfg}
	limit := cfg.MemoryLimitBytes()
	var logs fakeLogger

	old := MemStatsFn
	t.Cleanup(func() { MemStatsFn = old })
	at := func(h uint64) {
		MemStatsFn = func() uint64 { return h }
		d.memGuardTick(logs.log)
	}

	// 256MiB*90% = 241591910.4 байт: floor — ещё не трип, +1 байт — трип.
	tripFloor := uint64(limit) * 90 / 100
	at(tripFloor)
	if d.memPress.Load() {
		t.Fatalf("трип на heap=floor(90%% лимита) (%d) — сравнение не строгое", tripFloor)
	}
	at(tripFloor + 1)
	if !d.memPress.Load() || logs.count("WARN") != 1 {
		t.Fatalf("heap=90%%+1байт не затрипил: press=%v logs=%v", d.memPress.Load(), logs)
	}
	// 70% = 187904819.2: ceil — ещё давление (не строго <), −1 байт — сброс.
	relCeil := (uint64(limit)*70 + 99) / 100
	at(relCeil)
	if !d.memPress.Load() || logs.count("снято") != 0 {
		t.Fatalf("сброс на heap=ceil(70%% лимита) — сравнение не строгое")
	}
	at(relCeil - 1)
	if d.memPress.Load() || logs.count("снято") != 1 {
		t.Fatalf("heap=70%%−1байт не сбросил: press=%v", d.memPress.Load())
	}
}

// TestMemGuard_WarnMessage — верба содержит оба числа (heap/limit MiB) и
// диагноз (карточка 5ead0d7f: «GOMEMLIMIT ниже живой кучи — режим GC-thrash»).
func TestMemGuard_WarnMessage(t *testing.T) {
	d := guardedDaemon(t)
	var logs fakeLogger
	tickHeaps(t, d, &logs, 250)
	if len(logs) != 1 {
		t.Fatalf("вербов = %d, want 1: %v", len(logs), logs)
	}
	for _, want := range []string{"250MiB", "256MiB", "GC-thrash", "90%"} {
		if !strings.Contains(logs[0], want) {
			t.Fatalf("верба не содержит %q: %s", want, logs[0])
		}
	}
}

// TestMemGuard_LimitOff — дефолт 0 = off: memstats НЕ читается (STW-цена не
// платится зря), статус «n/a», heap 0; принудительный сброс live-давления при
// переходе лимита в off (рестарт с отключённой кнопкой) — без вранья в статусе.
func TestMemGuard_LimitOff(t *testing.T) {
	cfg := &model.Config{} // Limits.MemoryMB == 0 — легаси
	d := &Daemon{cfg: cfg}
	calls := fakeMemStats(t, 1000*testMiB)
	var logs fakeLogger
	d.memGuardTick(logs.log)
	if *calls != 0 {
		t.Fatalf("при лимите off MemStatsFn дёрнут %d раз(а) — STW-цена зазря", *calls)
	}
	if len(logs) != 0 {
		t.Fatalf("тик при off написал: %v", logs)
	}
	if d.memStatusField() != "n/a" || d.memHeapMB.Load() != 0 {
		t.Fatalf("off-статус: mem=%q heap=%d, want n/a/0", d.memStatusField(), d.memHeapMB.Load())
	}

	// live-давление → рестарт с off: состояние обнуляется честно
	d.cfg.Limits.MemoryMB = 256
	tickHeaps(t, d, &logs, 250)
	if d.memStatusField() != "pressure" {
		t.Fatal("фиксатура: trip не отработал")
	}
	d.cfg.Limits.MemoryMB = 0
	d.memGuardTick(logs.log)
	if d.memPress.Load() || d.memStatusField() != "n/a" || d.memHeapMB.Load() != 0 {
		t.Fatalf("после лимит→off состояние осталось: press=%v mem=%q", d.memPress.Load(), d.memStatusField())
	}
}

// TestMemGuard_NilMgrAndBootPath — nil-seam регресс (класс e68b7aea):
// memGuardTick работает на демоне, собранном без New() (cfg есть, горутин
// нет) — boot-вызов Run легален до старта горутин.
func TestMemGuard_NilMgrAndBootPath(t *testing.T) {
	d := guardedDaemon(t)
	var logs fakeLogger
	tickHeaps(t, d, &logs, 233) // не паникует, трипает
	if logs.count("WARN") != 1 {
		t.Fatalf("boot-путь не вербанул: %v", logs)
	}
}
