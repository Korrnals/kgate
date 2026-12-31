// render.go — слой оформления консольного вывода (v1.19.8 нога L8/H7).
// Жалоба владельца: «сплошная простыня» — стадии deploy/purge сливались с
// предупреждениями, списки устройств шли comma-join в одну строку, длинные
// WARN не читались. Здесь ТОЛЬКО формат: смысл стадий, тексты-ядра маркеров
// ( loudroll/щеколды, КОНФИГ НЕ НАСТРОЕН, ДЕГРАДАЦИЯ, повторено ×M, бэкап:)
// и семантика статусов не меняются — обрамление добавляется вокруг них.
//
// Рамки (общая дисциплина с internal/client/status_render.go):
//
//	─── фаза ───────  заголовок стадии (r.phase) — пустая строка перед ним;
//	═══ итог ═══════  финальный вердикт/отчёт (r.summary) — та же ширина.
package deploy

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// renderRuleWidth — фиксированная ширина линейки. Терминал не измеряем
// (вывод идёт и в pipe/лог): константа вместо COLUMNS-магии, рамки
// предсказуемы и в tee, и в less.
const renderRuleWidth = 72

// ruleLine — "lead title fill" до renderRuleWidth: «── фаза ────…»,
// «══ итог ════…». Если title длиннее ширины — линейка только сзади,
// строка не обрезается (факт важнее косметики).
func ruleLine(lead, title string) string {
	// двойная черта в начале («── фаза ──…», «══ итог ══…») — заголовок
	// читается как граница даже при беглом просмотре лога
	head := lead + lead + " " + title + " "
	fill := renderRuleWidth - utf8.RuneCountInString(head)
	if fill < 3 {
		fill = 3
	}
	return head + strings.Repeat(lead, fill)
}

// phaseRule — линейка стадии; phase — печать с пустой строкой перед ней
// (стадии перестают сливаться в простыню).
func phaseRule(title string) string { return ruleLine("─", title) }

func (r *Runner) phase(title string) {
	fmt.Printf("\n%s\n", phaseRule(title))
}

// summaryRule — линейка финального вердикта/отчёта; summary — печать с
// пустой строкой перед ней.
func summaryRule(title string) string { return ruleLine("═", title) }

func (r *Runner) summary(title string) {
	fmt.Printf("\n%s\n", summaryRule(title))
}

// SummaryRule — экспортируемая итоговая рамка для CLI-слоя (stages.go):
// тот же вид «══ итог ══…», что и у Runner.summary (единообразие рамок,
// спека H7 п.5).
func SummaryRule(title string) string { return summaryRule(title) }

// objectRow — ОДИН объект = ОДНА строка формата
// «объект | имя | политика | источник» (спека H7 п.2): списки устройств
// (adopted, osc-сносы, ride-through, сводки политик) больше не склеиваются
// через запятую в нечитаемую строку. Пустые поля — честный «—», не тишина.
func objectRow(obj, name, policy, source string) string {
	dash := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "—"
		}
		return s
	}
	return fmt.Sprintf("      %s | %s | %s | %s", dash(obj), dash(name), dash(policy), dash(source))
}

// warnWrapLimit — порог «длинного» WARN (спека H7 п.4, ~100 знаков):
// ниже — строка печатается как прежде, выше — разбивка на факт/действие.
const warnWrapLimit = 100

// warnContIndent — отступ-стрелка строки продолжения (зеркало 6-пробельных
// ремедиаций гейтов Ф0/Ф2, сложившийся ритм «действие под фактом»).
const warnContIndent = "      → "

// warnSeparators — границы фраз, по которым разрешён разрез. Ядро строки
// (маркер, grep-фрагменты) между ними не разрывается: склейка сегментов
// побайтно воспроизводит исходник (инвариант пин-теста).
var warnSeparators = []string{" — ", " · ", "; ", ". "}

// wrapLongWarn — разбивка длинной строки предупреждения БЕЗ изменения
// смысла и маркеров: первая строка остаётся фактом с исходным префиксом
// (маркер r.mark/r.warnMark ядром цел), продолжение уходит с отступом и
// стрелкой «→». Короткая строка возвращается нетронутой.
func wrapLongWarn(prefix, text string) string {
	if utf8.RuneCountInString(prefix)+utf8.RuneCountInString(text) <= warnWrapLimit {
		return prefix + text
	}
	segs := splitWarnSegments(utf8.RuneCountInString(prefix), text)
	var sb strings.Builder
	sb.WriteString(prefix)
	sb.WriteString(segs[0])
	for _, s := range segs[1:] {
		sb.WriteString("\n")
		sb.WriteString(warnContIndent)
		sb.WriteString(s)
	}
	return sb.String()
}

// splitWarnSegments — режет text на фразы: не более avail(префикс) знаков
// первой строки, далее — по ширине продолжения; не меньше minCut знаков во
// «факте» (иначе первая строка — обрывок мысли). Разделители остаются в
// конце предыдущего фрагмента. Позиции — руны (русский текст).
func splitWarnSegments(prefixLen int, text string) []string {
	const maxSegs = 6
	const minCut = 40
	s := []rune(text)
	var segs []string
	avail := warnWrapLimit - prefixLen
	if avail < minCut {
		avail = minCut
	}
	for {
		if len(s) <= avail || len(segs) >= maxSegs {
			return append(segs, string(s))
		}
		i := pickWarnCut(text, avail, minCut)
		if i < 0 {
			return append(segs, string(s))
		}
		segs = append(segs, string(s[:i]))
		s = s[i:]
		text = string(s)
		avail = warnWrapLimit - utf8.RuneCountInString(warnContIndent)
	}
}

// pickWarnCut — rune-позиция разреза (сразу после разделителя): самое
// дальнее вхождение разделителя, укладывающееся в avail; если все вхождения
// раньше minCut — берётся первое за minCut (перенос важнее идеальной
// ширины). -1 = границ нет вообще.
func pickWarnCut(text string, avail, minCut int) int {
	best, firstAfterMin := -1, -1
	for _, sep := range warnSeparators {
		for start := 0; ; {
			i := strings.Index(text[start:], sep)
			if i < 0 {
				break
			}
			endByte := start + i + len(sep)
			runePos := utf8.RuneCountInString(text[:endByte])
			if runePos >= minCut {
				if firstAfterMin < 0 || runePos < firstAfterMin {
					firstAfterMin = runePos
				}
				if runePos <= avail && (best < 0 || runePos > best) {
					best = runePos
				}
			}
			start = endByte
		}
	}
	if best >= 0 {
		return best
	}
	return firstAfterMin
}
