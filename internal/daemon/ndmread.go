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
	"strings"

	"kgate/internal/policy"
)

// ndmReadRetries — потолок ПОВТОРОВ чтения (не сессий всего: всего сессий
// ≤ 1+ndmReadRetries). 2 — полевая статистика флака одиночна/короткая:
// третья свежая PTY подряд с тем же мусором = не транспорт, а содержательный
// отказ — дальше решает вызывающий (fallback/лом), а не читалка.
var ndmReadRetries = 2

// ndmReadClass — класс качества одного ndm-чтения.
type ndmReadClass int

const (
	// readOK — полный, парсируемый рендер (up/down/missing — легитимные ответы).
	readOK ndmReadClass = iota
	// readEmpty — ноль значимых байт при нулевом exit (обрыв рендера).
	readEmpty
	// readGarbage — повреждённый рендер: control-байты, или текст без
	// recognizable структуры show-interface (обрывок «priority: 1200»).
	readGarbage
	// readExecErr — ERR-поверхность: exec-отказ/таймаут/breaker-sentinel.
	// Это НЕ garbage: вызов не выполнялся или был реквизирован.
	readExecErr
)

func (c ndmReadClass) String() string {
	switch c {
	case readOK:
		return "ok"
	case readEmpty:
		return "empty"
	case readGarbage:
		return "garbage"
	case readExecErr:
		return "err"
	}
	return "?"
}

// hasControlGarbage — C0/control-байты кроме \t и \n (ANSI уже снят
// StripANSI). Нулевой байт из полевого инцидента проходит сюда; легитимный
// ndm-рендер control-символов не содержит вовсе.
func hasControlGarbage(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 && b != '\t' && b != '\n' {
			return true
		}
		if b == 0x7f {
			return true
		}
	}
	return false
}

// classifyInterfaceRender — строгий парсер рендера «show interface <name>»:
// полный ответ обязан нести ЛИБО маркер состояния («state: up|down»), ЛИБО
// легитимный presence-отказ («unable to find Proxy0» / «unsupported
// interface type» — зеркало deploy-ного proxy0Missing, полевой KN-1810).
// Пусто → readEmpty; control-мусор или структура без обоих маркеров →
// readGarbage. Возвращает состояние "up"|"down"|"missing"|"" + класс.
func classifyInterfaceRender(out string) (state string, cls ndmReadClass) {
	cleaned := policy.StripANSI(out)
	if hasControlGarbage(cleaned) {
		return "", readGarbage
	}
	lower := strings.ToLower(cleaned)
	if strings.TrimSpace(lower) == "" {
		return "", readEmpty
	}
	if strings.Contains(lower, "unable to find proxy0") ||
		strings.Contains(lower, "unsupported interface type") {
		return "missing", readOK
	}
	if strings.Contains(lower, "state: up") {
		return "up", readOK
	}
	if strings.Contains(lower, "state: down") {
		return "down", readOK
	}
	// Текст есть, структуры нет: обрывок чужого рендера, «err(…)» верба,
	// таймаутный огрызок — чем угодно. Это garbage, не состояние.
	return "", readGarbage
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
