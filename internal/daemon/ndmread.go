// ndmread.go — строгое чтение ndm-состояния («show interface …») с классом
// качества рендера и bounded-ретраем свежей PTY-сессией (task:pty-robust-v119x).
//
// ПОЛЕВОЙ КОНТЕКСТ (деплой v1.19.0, 23.12): гейт получил повреждённый
// PTY-рендер `show interface Proxy0` — строка из нулевых байт + обрывок
// «priority: 1200» при живом туннеле; нулевой байт проходил сквозь
// StripANSI, обрывок не матчился ни одним парсером — чтение
// неотличимо от реального ответа. Прежний путь: garbage → «state: unknown»
// → «неубедительно» в одну корзину с реальным состоянием, ретрай получал
// ту же повреждённую поверхность. Здесь: класс (ok / empty / garbage /
// exec-отказ), строгая структура ответа и при garbage/пустоте — до
// ndmReadRetries ПОВТОРОВ, каждый через новую PTY-сессию (d.ndm →
// ndmc → ptyRun спавнит свой /bin/ndmc). Ретрай — только для read-only
// вербов: мутации (interface up/down, ip route) сюда не ходят и
// автоматически не повторяются — сайд-эффект не ретраится вслепую.
//
// exec/breaker-поверхность (ERR-префикс) НЕ ретраится: клин ndm-core уже
// ведёт лестница breaker'а (ndm_budget.go), ретрай свежей сессией добавил
// бы только 30s вешания на каждый тик.
package daemon

import (
	"fmt"
	"strconv"

	"kgate/internal/policy"
)

// ndmReadRetries — потолок ПОВТОРОВ чтения (не сессий всего: всего сессий
// ≤ 1+ndmReadRetries). 2 — полевая статистика флака одиночна/короткая:
// третья свежая PTY подряд с тем же мусором = не транспорт, а содержательный
// отказ — дальше решает вызывающий (fallback/лом), а не читалка.
var ndmReadRetries = 2

// Классы качества ndm-рендеров живут в internal/policy (quality.go) —
// общий лист для демона и деплойера (setup читает ndm поверх ssh-PTY,
// ADR-0004 п.5): единый источник вместо второй копии. Здесь — алиасы,
// чтобы все call-сайты демона остались без изменений.
type ndmReadClass = policy.ReadClass

const (
	readOK      = policy.ReadOK
	readEmpty   = policy.ReadEmpty
	readGarbage = policy.ReadGarbage
	readExecErr = policy.ReadExecErr
)

func hasControlGarbage(s string) bool { return policy.HasControlGarbage(s) }

func classifyInterfaceRender(out string) (state string, cls ndmReadClass) {
	return policy.ClassifyInterfaceRender(out)
}

// ifaceRead — результат строгого чтения интерфейса: последний рендер,
// состояние, класс, число потребованных PTY-сессий.
type ifaceRead struct {
	Render   string
	State    string // "up" | "down" | "missing" | "" (не распознано)
	Class    ndmReadClass
	Attempts int
}

// proxyLine — строка-контракт состояний вызывающих (супервизор/статус):
// прежние значения без изменений; "missing" остаётся "state: unknown"
// (fallback-семантика proxyUnavailable не переопределяется этим слайсом).
func (r ifaceRead) proxyLine() string {
	switch r.State {
	case "up":
		return "state: up"
	case "down":
		return "state: down"
	default:
		return "state: unknown"
	}
}

// ndmReadAttempts — всего PTY-сессий на одно строгое чтение (первая + ретраи).
func ndmReadAttempts() int { return 1 + ndmReadRetries }

// ndmInterfaceRead — read-only «show interface <name>» через ndm-seam
// (breaker respected на каждой попытке) со строгой классификацией и
// bounded-ретраем свежей PTY-сессией на empty/garbage. Вызывающий получает
// честный класс последнего чтения — «не сумели прочитать» больше не
// притворяется «прочитали состояние».
func (d *Daemon) ndmInterfaceRead(name string) ifaceRead {
	last := ifaceRead{State: "", Class: readEmpty}
	for attempt := range ndmReadAttempts() {
		out := d.ndm("show interface " + name)
		if ndmExecFailed(out) || ndmcFailed(out) {
			// exec/breaker: свежая PTY ничего не добавит (вызов не
			// выполнялся или вешал) — лестница breaker'а уже ведёт.
			return ifaceRead{Render: out, Class: readExecErr, Attempts: attempt + 1}
		}
		state, cls := classifyInterfaceRender(out)
		last = ifaceRead{Render: out, State: state, Class: cls, Attempts: attempt + 1}
		if cls == readOK {
			return last
		}
	}
	return last
}

// debugStatusField — Status.Debug: прежний raw= плюс честный класс
// последнего чтения и PTY-счётчики (gauge живых сессий / накопленный
// total / пик). «Прочитали мусор» теперь различим в самом статусе — поле
// 23.12 лечилось вслепую, потому что статус этого не показывал.
func (d *Daemon) debugStatusField(debugRaw string, pr ifaceRead) string {
	open, total, peak := PtyCounters()
	return fmt.Sprintf("raw=%s read=%s attempts=%d pty_open=%d pty_total=%d pty_peak=%d",
		strconv.Quote(debugRaw), pr.Class, pr.Attempts, open, total, peak)
}
