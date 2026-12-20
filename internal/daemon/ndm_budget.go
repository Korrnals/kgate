// ndm_budget.go — budget/circuit-breaker на ndm-вызовы демона (слайс
// ndm-budget по карте 86666d63; поле 20.12, деплой №3, зонд 21.12).
//
// ПОЛЕВОЙ КОНТЕКСТ: fd-таблица демона — пила 15323 → 10254 за 20с; у пика
// 8420 pipe / 6661 socket / 3 /dev. Пайпы — exec-спавны sh(): wedged ndm
// core вешал вложенный /bin/ndmc внутри sh-скриптов status(), CombinedOutput
// висел навсегда (sh() таймаута не имел), каждый вешавшийся вызов держал
// pipe-концы до смерти дерева, release en masse при распускании клина = пила.
// PTY-дисциплина прямых ndmc-вызовов чиста (поле: /dev = 3 fd — максимум
// три pty в полёте; 30s потолок + SIGKILL-реквизиция в ptyRun) — дыра была
// в sh-ноге. Сериализация тика (tickMu) превращала клин в stall: ~5 wedged
// ndm-вызовов тика × 33s ≈ «клин каждые 2.7 мин», зонд 21:52:55/21:55:38.
//
// ДВЕ РУЧКИ ЭТОГО ФАЙЛА:
//  1. budget на окно тика: тело тика не может сделать бесконечность
//     ndm-вызовов — сверх лимита вызовы откладываются (reconciler-дисциплина
//     «состояние не тронуто, повтор на следующем тике» сохранена);
//  2. backoff при недоступности core: ERR-поверхность вызова = клин —
//     окно молчания 1мин → ×2 за подряд клин → потолок 15мин. Один клин
//     (30s) на окно вместо клина на каждом тике; стабильно wedged core =
//     одна проба раз в 15 минут.
//
// КОНТРАКТ СЕНТИНЕЛА: зарезанный вызов возвращает ERR(…)-строку —
// ndmcFailed/ndmExecFailed парсят её как отказ (совместимость поверхностей),
// верб не выполнялся, состояние не тронуто. fail-loud: громкая строка
// открытия окна + sentinel на каждом зарезанном вызове. Сигнатура клина —
// ТОЛЬКО exec-поверхность «ERR(»-префикс: отказ ВЕРБА («[C] … system
// failed») — живой core, отвечающий отказом, окно не открывает; собственный
// отказ фильтра верба (cmd rejected) — баг вызывающего, не клин.
package daemon

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// ndmBudgetPerTick — лимит ndm-вызовов демона на окно тика. Легитимный
	// худший тик: route-pin добавления/снятия по endpoint'ам + flapSelfHeal
	// (show + up) + proxyState + dns-health раунд между тиками (show + вербы
	// по апстримам) ≈ 15 вызовов; 32 — запас без права бесконечности.
	ndmBudgetPerTick = 32

	// ndmBackoffBase / ndmBackoffMax — окно молчания breaker'а после клина:
	// 1 минута, ×2 за каждый подряд клин, потолок 15 минут.
	ndmBackoffBase = time.Minute
	ndmBackoffMax  = 15 * time.Minute
)

// ndmBreaker — budget/backoff-дверь на ndm-вызовы демона. Нулевое значение
// (armed=false) — проход без ограничений: барометр тестов, конструирующих
// демон напрямую (&Daemon{...}), и гарантия, что демон без New() не режет
// вызовы молча.
type ndmBreaker struct {
	mu   sync.Mutex
	left int // бюджет оставшихся вызовов окна тика

	// Окно backoff: до openUntil вызовы короткозамкнуты sentinel'ом.
	openUntil  time.Time
	level      int  // подряд клинов (уровень backoff ×2)
	loggedOpen bool // громкая строка открытия окна — log-once на окно

	// armed — рубильник прод-режима: New() ставит true; нулевой демон —
	// passthrough.
	armed bool

	// nowFn — шов времени: тесты двигают окно детерминированно.
	nowFn func() time.Time
}

func (b *ndmBreaker) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

// rearmTick — новое окно тика: бюджет восстановлен. Окно backoff не
// трогается — оно привязано к времени, не к тикам.
func (b *ndmBreaker) rearmTick() {
	b.mu.Lock()
	b.left = ndmBudgetPerTick
	b.mu.Unlock()
}

// gate — пропуск/зарез вызова ДО спавна. blocked=true: вызов НЕ выполнялся,
// sentinel — ERR-поверхность для вызывающего (ndmcFailed/ndmExecFailed
// совместимы).
func (b *ndmBreaker) gate() (sentinel string, blocked bool) {
	b.mu.Lock()
	if !b.armed {
		b.mu.Unlock()
		return "", false
	}
	if now := b.now(); now.Before(b.openUntil) {
		s := fmt.Sprintf("ERR(ndm core недоступен: circuit-breaker открыт до %s — вызов не выполнялся)",
			b.openUntil.Format("15:04:05"))
		b.mu.Unlock()
		return s, true
	}
	if b.left <= 0 {
		// Формулировка честная по ОБЕИМ аудиториям (волна-13): reconcile-пути
		// (тик/health) действительно повторят на следующем тике, HTTP-звонок —
		// НЕТ (никто его не повторит за оператора) — потому «повтори вручную».
		s := fmt.Sprintf("ERR(ndm budget исчерпан (%d вызовов на тик) — вызов не выполнялся; reconcile-пути повторят на следующем тике, интерактивные пробы повтори вручную)", ndmBudgetPerTick)
		b.mu.Unlock()
		return s, true
	}
	b.left--
	b.mu.Unlock()
	return "", false
}

// observe — результат РЕАЛЬНОГО вызова (sentinel'ы сюда не доходят — они
// возвращаются gate'ом до спавна). ERR-поверхность = клин: окно открывается,
// уровень ×2. Любой другой ответ (включая отказ верба — core жив и
// отвечает) — серия клинов сброшена, окно закрыто.
func (b *ndmBreaker) observe(out string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.armed {
		return
	}
	if !ndmCoreUnavailable(out) {
		b.level = 0
		b.openUntil = time.Time{}
		b.loggedOpen = false
		return
	}
	b.level++
	base := ndmBackoffBase << uint(b.level-1)
	if base <= 0 || base > ndmBackoffMax {
		base = ndmBackoffMax
	}
	b.openUntil = b.now().Add(base)
	if !b.loggedOpen {
		b.loggedOpen = true
		// Громкая строка вне logger-замыкания (ndm зовут и из HTTP-горутин,
		// где logger'а нет): stdout демона идёт в boot-лог S99kgate; каждая
		// жертва-вызов дополнительно несёт sentinel в свой лог-канал
		// (route-pin/dns-health/статус).
		fmt.Println("kgate: ndm circuit-breaker ОТКРЫТ: core недоступен (ERR-поверхность), окно до " +
			b.openUntil.Format("15:04:05") + " (уровень " + fmt.Sprint(b.level) + ")")
	}
}

// ndmCoreUnavailable — сигнатура «core недоступен»: exec-поверхность
// «ERR(»-префикс (таймаут PTY/реквизиция/отказ fork). Отказ верба
// («[C] … system failed») и собственный отказ фильтра верба (cmd rejected)
// клином не считаются.
func ndmCoreUnavailable(out string) bool {
	if !strings.HasPrefix(out, "ERR(") {
		return false
	}
	return !strings.Contains(out, "cmd rejected")
}
