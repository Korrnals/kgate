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
//  2. backoff при недоступности core: окно открывается ТОЛЬКО на PTY-таймаут
//     («не завершился за 30s» — сигнатура клина) ИЛИ на K=3 подряд
//     exec-отказов (P0-2, клин 24.12: прежний код открывал окно на ЛЮБУЮ
//     ERR-поверхность — систематически отклоняемый верб, например кривой
//     `ip route <ip> 0.0.0.0`, давал шторм окон). Verb-уровень (exit-статус
//     получен) и ресурсный отказ спавна (EMFILE/pipe2 — отдельный счётчик)
//     окно не открывают: 1мин → ×2 → потолок 15мин; стабильно wedged core =
//     одна проба раз в 15 минут.
//
// КОНТРАКТ СЕНТИНЕЛА: зарезанный вызов возвращает ERR(…)-строку —
// ndmcFailed/ndmExecFailed парсят её как отказ (совместимость поверхностей),
// верб не выполнялся, состояние не тронуто. fail-loud: громкая строка
// открытия окна + sentinel на каждом зарезанном вызове. Отказ ВЕРБА
// («[C] … system failed») — живой core, отвечающий отказом, окно не
// открывает; verb-уровень ERR-поверхности (exit 123) и cmd rejected —
// exec-путь здоров, окно не открывают; ресурсный отказ спавна — отдельный
// канал наблюдаемости, окно core не открывает.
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

	// Классификация отказов (P0-2): series — подряд идущие exec-отказы
	// (ресурсные + непарсируемые; verb-уровень не растит), K=3 → окно;
	// resourceFails/resourceLogged — отдельный канал локальных ресурсных
	// отказов спавна (EMFILE-класс): окно core не открывает.
	series         int
	resourceFails  int
	resourceLogged bool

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
// возвращаются gate'ом до спавна). Классификация (P0-2, клин 24.12):
//   - verb-уровень (exit-статус/аргумент-парс/cmd rejected) — exec-путь
//     ПОЛНЫЙ круг-трип прошёл, core жив и ответил: серия и уровень сброшены,
//     окно не открывается никогда (прежний код открывал окно на ЛЮБУЮ
//     ERR-поверхность — систематически отклоняемый верб давал шторм окон);
//   - ресурсный отказ спавна (fork/exec EMFILE/pipe2/…) — отдельный
//     счётчик b.resourceFails (канал наблюдаемости), окно core не открывает,
//     но серию растит;
//   - PTY-таймаут (сигнатура клина) — окно открывается НЕМЕДЛЕННО (уровень ×2);
//   - K=ndmFailSeriesLimit подряд exec-отказов (resource+unknown) — окно.
//     Verb-уровень серию НЕ растит: он доказывает exec-путь здоровым.
//
// Любой живой ответ (включая отказ верба «[C] … system failed») — серия и
// уровень сброшены.
func (b *ndmBreaker) observe(out string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.armed {
		return
	}
	kind := ndmFailClass(out)
	switch kind {
	case ndmFailNone, ndmFailVerb:
		b.level = 0
		b.series = 0
		b.openUntil = time.Time{}
		b.loggedOpen = false
		b.resourceLogged = false
		return
	case ndmFailResource:
		b.resourceFails++
		if !b.resourceLogged {
			b.resourceLogged = true
			// Громкая строка первого ресурсного отказа на эпизод (log-once,
			// сброс успехом): EMFILE-шторм не должен ни открывать окно core
			// (маскировка причины), ни шумить на каждый вызов.
			fmt.Println("kgate: ndm exec: ЛОКАЛЬНЫЙ ресурсный отказ спавна (" + ndmFailHead(out) + ") — счётчик " +
				fmt.Sprint(b.resourceFails) + "; окно core не открывается (не «core недоступен»)")
		}
	}
	b.series++
	if kind != ndmFailCore && b.series < ndmFailSeriesLimit {
		return
	}
	b.level++
	base := ndmBackoffBase << uint(b.level-1)
	if base <= 0 || base > ndmBackoffMax {
		base = ndmBackoffMax
	}
	b.openUntil = b.now().Add(base)
	b.series = 0
	if !b.loggedOpen {
		b.loggedOpen = true
		// Громкая строка вне logger-замыкания (ndm зовут и из HTTP-горутин,
		// где logger'а нет): stdout демона идёт в boot-лог S99kgate; каждая
		// жертва-вызов дополнительно несёт sentinel в свой лог-канал
		// (route-pin/dns-health/статус).
		reason := "exec-отказы " + fmt.Sprint(ndmFailSeriesLimit) + " подряд"
		if kind == ndmFailCore {
			reason = "core недоступен (PTY-таймаут)"
		}
		fmt.Println("kgate: ndm circuit-breaker ОТКРЫТ: " + reason + ", окно до " +
			b.openUntil.Format("15:04:05") + " (уровень " + fmt.Sprint(b.level) + ")")
	}
}

// ndmFailSeriesLimit — K: подряд идущие exec-отказы (ресурсные и
// непарсируемые ERR-поверхности), после которых окно открывается. PTY-таймаут
// окну не ждёт серии. var — test seam.
var ndmFailSeriesLimit = 3

// ndmFailKind — класс отказа ndm-вызова по ERR-поверхности (P0-2).
//
//	ndmFailNone     — не ERR-поверхность: живой ответ core, включая отказ
//	                  верба «[C] … system failed» (core жив и отвечает);
//	ndmFailVerb     — verb-уровень: полный круг-трип exec-пути (exit-статус
//	                  получен — argparse/exit 123/отказ верба) либо отказ
//	                  СВОЕГО фильтра верба (cmd rejected — спавна не было);
//	ndmFailResource — локальный ресурсный отказ спавна (fork/exec:
//	                  EMFILE/ENOENT/pipe2/pty-инициализация);
//	ndmFailCore     — PTY-таймаут ptyRun («не завершился за …») — сигнатура
//	                  клина, окно немедленно;
//	ndmFailUnknown  — прочая ERR-поверхность: окно не открывает, серию
//	                  растит (K=3 catch-all против неизвестных клинов).
type ndmFailKind int

const (
	ndmFailNone ndmFailKind = iota
	ndmFailVerb
	ndmFailResource
	ndmFailCore
	ndmFailUnknown
)

// ndmFailKind классифицирует поверхность. ПОРЯДОК ВАЖЕН: PTY-таймаут
// проверяется ПЕРЕД verb-классом — хвост таймаут-поверхности может нести
// wait-ошибку («реквизирован по PTY hangup: exit status 2»).
func ndmFailClass(out string) ndmFailKind {
	if !strings.HasPrefix(out, "ERR(") {
		return ndmFailNone
	}
	l := strings.ToLower(out)
	switch {
	case strings.Contains(l, "cmd rejected"):
		return ndmFailVerb
	case strings.Contains(l, "не завершился за"), strings.Contains(l, "sh timeout"):
		return ndmFailCore
	case strings.Contains(l, "exit status"), strings.Contains(l, "signal: "):
		// К5-hardening п.10 (quality F8): exit/сигнал с ПУСТЫМ payload =
		// мгновенная смерть спавна — crash-loopящий ndmc умер, не сказав ни
		// одного байта («валидного разговора не было»). unknown-класс: серия
		// растит, окно открывается на K=3 — прежний verb-класс СБРАСЫВАЛ
		// серию (полный круг-трип доказан только РАЗГОВОРОМ) и crash-loop
		// окна не получал вовсе.
		if ndmErrPayload(out) == "" {
			return ndmFailUnknown
		}
		return ndmFailVerb
	case strings.Contains(l, "fork/exec"), strings.Contains(l, "too many open files"),
		strings.Contains(l, "resource temporarily unavailable"), strings.Contains(l, "pipe2"),
		strings.Contains(l, "pty nonblock"), strings.Contains(l, "no such file"):
		return ndmFailResource
	default:
		return ndmFailUnknown
	}
}

// ndmErrPayload — payload ERR-поверхности («ERR(<err>): <out>»): текст после
// первого «): », обрезанный; разделителя/текста нет = пусто (звонок не
// произвёл вывода).
func ndmErrPayload(out string) string {
	const sep = "): "
	i := strings.Index(out, sep)
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(out[i+len(sep):])
}

// ndmFailHead — компактная первая строка поверхности для громких логов.
func ndmFailHead(out string) string {
	s := strings.TrimSpace(out)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
