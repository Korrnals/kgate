// quality.go — классы качества ndm-рендеров (строгое чтение «show …»).
// Переехало из internal/daemon/ndmread.go (task:pty-robust-v119x) в общий
// лист policy: классификация — чистая логика ТЕКСТА ndm-рендера, она нужна
// и демону (локальные ndmc-чтения), и деплойеру (setup читает ndm поверх
// ssh-PTY, ADR-0004 п.5) — единый источник вместо второй копии.
//
// ПОЛЕВОЙ КОНТЕКСТ (деплой v1.19.0, 23.12): гейт получил повреждённый
// PTY-рендер `show interface Proxy0` — строка из нулевых байт + обрывок
// «priority: 1200» при живом туннеле; нулевой байт проходил сквозь StripANSI,
// обрывок не матчился ни одним парсером — чтение было неотличимо от
// реального ответа. Классы (ok / empty / garbage / exec-отказ) делают
// «прочитали мусор» отличимым от «прочитали состояние».
package policy

import "strings"

// ReadClass — класс качества одного ndm-чтения.
type ReadClass int

const (
	// ReadOK — полный, парсируемый рендер (up/down/missing — легитимные ответы).
	ReadOK ReadClass = iota
	// ReadEmpty — ноль значимых байт при нулевом exit (обрыв рендера).
	ReadEmpty
	// ReadGarbage — повреждённый рендер: control-байты, или текст без
	// recognizable структуры show-interface (обрывок «priority: 1200»).
	ReadGarbage
	// ReadExecErr — ERR-поверхность: exec-отказ/таймаут/breaker-sentinel.
	// Это НЕ garbage: вызов не выполнялся или был реквизирован.
	ReadExecErr
)

func (c ReadClass) String() string {
	switch c {
	case ReadOK:
		return "ok"
	case ReadEmpty:
		return "empty"
	case ReadGarbage:
		return "garbage"
	case ReadExecErr:
		return "err"
	}
	return "?"
}

// HasControlGarbage — C0/control-байты кроме \t и \n (ANSI уже снят
// StripANSI). Нулевой байт из полевого инцидента проходит сюда; легитимный
// ndm-рендер control-символов не содержит вовсе.
func HasControlGarbage(s string) bool {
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

// ClassifyInterfaceRender — строгий парсер рендера «show interface <name>»:
// полный ответ обязан нести ЛИБО маркер состояния («state: up|down»), ЛИБО
// легитимный presence-отказ («unable to find Proxy0» / «unsupported
// interface type» — зеркало deploy-ного proxy0Missing, полевой KN-1810).
// Пусто → ReadEmpty; control-мусор или структура без обоих маркеров →
// ReadGarbage. Возвращает состояние "up"|"down"|"missing"|"" + класс.
func ClassifyInterfaceRender(out string) (state string, cls ReadClass) {
	cleaned := StripANSI(out)
	if HasControlGarbage(cleaned) {
		return "", ReadGarbage
	}
	lower := strings.ToLower(cleaned)
	if strings.TrimSpace(lower) == "" {
		return "", ReadEmpty
	}
	if strings.Contains(lower, "unable to find proxy0") ||
		strings.Contains(lower, "unsupported interface type") {
		return "missing", ReadOK
	}
	if strings.Contains(lower, "state: up") {
		return "up", ReadOK
	}
	if strings.Contains(lower, "state: down") {
		return "down", ReadOK
	}
	// Текст есть, структуры нет: обрывок чужого рендера, «err(…)» верба,
	// таймаутный огрызок — чем угодно. Это garbage, не состояние.
	return "", ReadGarbage
}
