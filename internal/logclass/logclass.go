// Package logclass — классификация строк логов управляемых процессов для
// проекций kgate (волна G, нога D, G5-2; поле v1.19.6: singbox.log 43 МБ,
// ~0.5 строки/мин вида `ERROR ... direct-ru 93.158.177.1:443 timeout` —
// ожидаемый шум провайдерских блокировок прямого RU-пути, в котором реальные
// сбои тонут).
//
// ДИСЦИПЛИНА: сырой лог не вычищается и не переписывается — Sing-box пишет
// что пишет (это его артефакт, не наш). Классификация живёт на НАШЕЙ
// проекции: `kgate logs` (daemon /api/v1/logs + панель), `kgate doctor`.
// Критерии документированы в docs/admin/operations.md (секция
// «Гигиена логов») — код и документ меняются синхронно.
package logclass

import (
	"fmt"
	"strings"
)

// Class — класс ERROR-строки sing-box.
type Class int

const (
	// NotError — строка не ERROR-уровня: классификации не подлежит.
	NotError Class = iota
	// ExpectedBlocked — ожидаемый шум: таймаут dial'а outbound direct-ru
	// (прямой RU-путь через провайдера; DPI-блокировка цели). Не сбой kgate.
	ExpectedBlocked
	// Actionable — прочая ERROR-строка: кандидат на разбор (сбой движка,
	// конфиг, сеть — всё, что не попало в узкий expected-класс).
	Actionable
)

func (c Class) String() string {
	switch c {
	case ExpectedBlocked:
		return "expected-blocked"
	case Actionable:
		return "actionable"
	default:
		return "not-error"
	}
}

// singboxTagDirectRU — тег outbound, рендеряемый kgate (internal/daemon
// ru_bind.go ruDirectTag): RU-класс напрямую через живой не-VPN интерфейс.
// Таймауты к нему — провайдерские блокировки конкретных RU-ресурсов (поле:
// 93.158.177.1:443 и другие фронты ya.ru/lenta-класса), а не слом стека.
const singboxTagDirectRU = "direct-ru"

// errorMarkers — маркеры ERROR-уровня: канонический капс-уровень sing-box на
// этой платформе + slog-форма (задел на форматы версий движка).
var errorMarkers = []string{"ERROR", "level=error"}

// timeoutMarkers — маркеры «время вышло»: дедлайн/таймаут dial'а. Прочие
// ошибки direct-ru (bind/no route/refused) НЕ expected-класс — это сбой
// привязки/интерфейса, он обязан звучать actionable.
var timeoutMarkers = []string{"timeout", "deadline exceeded"}

// IsErrorLine — ERROR-уровень строки (см. errorMarkers).
func IsErrorLine(line string) bool {
	for _, m := range errorMarkers {
		if strings.Contains(line, m) {
			return true
		}
	}
	return false
}

// ClassifySingbox — класс ERROR-строки singbox.log. Критерии (ровно те же в
// docs/admin/operations.md):
//   - ExpectedBlocked ⟺ ERROR + содержит тег direct-ru + содержит
//     timeout/deadline-маркер;
//   - Actionable — прочие ERROR;
//   - NotError — не ERROR.
//
// Класс намеренно УЗКИЙ: ложный expected глушит реальный сбой, ложный
// actionable только шумит; эволюция критериев — через документ + тесты, не
// молча в коде.
func ClassifySingbox(line string) Class {
	if !IsErrorLine(line) {
		return NotError
	}
	if strings.Contains(line, singboxTagDirectRU) {
		for _, m := range timeoutMarkers {
			if strings.Contains(line, m) {
				return ExpectedBlocked
			}
		}
	}
	return Actionable
}

// Summary — счётчики ERROR-классов по набору строк (хвост лога).
type Summary struct {
	Expected   int
	Actionable int
	Errors     int // всего ERROR-строк (Expected+Actionable — инвариант)
}

// ScanSingbox — свёрка хвоста singbox.log (ANSI/CR-мусор поля не мешает:
// маркеры ищутся подстрокой).
func ScanSingbox(lines []string) Summary {
	var s Summary
	for _, ln := range lines {
		switch ClassifySingbox(ln) {
		case ExpectedBlocked:
			s.Expected++
			s.Errors++
		case Actionable:
			s.Actionable++
			s.Errors++
		}
	}
	return s
}

// Line — каноническая строка-сводка проекций (бриф G5-2):
// «singbox: N expected-blocked timeout, M actionable».
func (s Summary) Line() string {
	return fmt.Sprintf("singbox: %d expected-blocked timeout, %d actionable", s.Expected, s.Actionable)
}
