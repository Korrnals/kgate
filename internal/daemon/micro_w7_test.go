package daemon

// Микро-раунд-7 каскада волн-8/9: prefix-семантика clearWarnPrefix("blocked")
// (пин против дрейфа к ручному перечислению причин), boundary-векторы и
// bidi/zero-width руны truncateForLog (класс Trojan Source log-spoofing),
// overlong-UTF-8 нога traversal-барьера (%c0%af) и наблюдаемость причины
// (сработавшие классы; порядок перечня ≠ порядок условий — синхронизировано
// с фактом микро-раундом-8, см. traversalClasses).

import (
	"strings"
	"testing"
)

// ---- P3 W6-QA→W8-QA carry-over: prefix-семантика clearWarnPrefix("blocked") ----

// TestEntryFailover_BlockedPrefixClearsThirdCause — clearWarnPrefix("blocked")
// гасит ЛЮБУЮ причину семейства, включая синтетическую третью, которой нет
// ни в одном warnOnce сайта: замена префикс-гашения на ручное перечисление
// (clearWarn("blocked:no-cands") + clearWarn("blocked:multi-cands")) сюиту
// НЕ краснит — этот тест краснит. Через настоящий success-выход
// entryResolveOutbound (канон-ветка — clearWarnPrefix на :830-эквиваленте).
func TestEntryFailover_BlockedPrefixClearsThirdCause(t *testing.T) {
	const singleSub = `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	d, _ := entryFODriverConfig(t, singleSub)

	fo := &entryFOState{}
	var logged int
	fo.warnOnce(func(string) { logged++ }, "blocked:третья-причина", "blocked advisory (синтетический класс, в коде warnOnce на него нет)")

	srv, ok := d.entryResolveOutbound(fo, func(string) {})
	if !ok || srv != "203.0.113.20" {
		t.Fatalf("канон-ветка обязана вернуть канон: srv=%q ok=%v", srv, ok)
	}
	if _, alive := fo.warned["blocked:третья-причина"]; alive {
		t.Fatalf("clearWarnPrefix(\"blocked\") не погасил синтетическую третью причину — префикс-семантика подменена ручным перечислением")
	}
	// эпизод-семантика сохраняется: та же причина после гашения логируется ЗАНОВО
	fo.warnOnce(func(string) { logged++ }, "blocked:третья-причина", "повторный эпизод")
	if logged != 2 {
		t.Fatalf("повторное нарушение после гашения обязано логироваться (logged=%d)", logged)
	}
}

// ---- P3 W9-sec: truncateForLog — bidi/zero-width руны + границы 120/121 ----

// TestTruncateForLog_BidiZeroWidthAndBoundaries — невидимые руны (U+202A–202E,
// U+2066–2069, U+200B–200F, U+FEFF) выкидываются: чужой ответ не должен
// визуально переворачивать/склеивать лог-строку (Trojan Source log-spoofing).
// Границы: ровно 120 рун — без «...», 121 — обрезка до 117+«...» (=120).
func TestTruncateForLog_BidiZeroWidthAndBoundaries(t *testing.T) {
	if got := truncateForLog("if\u202A(x)\u202E{evil};\u200Bend\uFEFF"); got != "if(x){evil};end" {
		t.Fatalf("bidi/zero-width руны не вычищены: %q", got)
	}
	if got := truncateForLog("a\u2066b\u2069c\u200fd"); got != "abcd" {
		t.Fatalf("изоляты/маркеры направления не вычищены: %q", got)
	}
	exact120 := strings.Repeat("ы", 120)
	if got := truncateForLog(exact120); got != exact120 {
		t.Fatalf("ровно 120 рун обязан пройти без «...»: %d рун", utf8Count(got))
	}
	if got := truncateForLog(strings.Repeat("ы", 121)); utf8Count(got) != 120 || !strings.HasSuffix(got, "...") {
		t.Fatalf("121 руна обязана обрезаться до 117+«...»: %d рун (%q)", utf8Count(got), got)
	}
	// невидимая руна не съедает видимый бюджет: 119+1 невидимая+1 = 120
	// видимых — без «...» (до фикса руна считалась в лимит → ложная обрезка)
	vis119 := strings.Repeat("ы", 119)
	if got := truncateForLog(vis119 + "\u202E" + "ы"); got != vis119+"ы" {
		t.Fatalf("невидимая руна съела видимый бюджет: %d рун (%q)", utf8Count(got), got)
	}
}

func utf8Count(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

// ---- P3 W9-sec + W8-design: overlong-UTF-8 нога и наблюдаемость причины ----

// TestProbeDelayURL_OverlongUTF8AndReasonClasses — «%c0%af» несёт валидные
// %-escape, декод C0 AF — не слэш и не контроль-байт, но НЕ валидный UTF-8
// (overlong «/»): посредник с C0AF-нормализацией собирает traversal —
// fail-closed. Причина наблюдаема: перечислены сработавшие классы (порядок
// перечня ≠ порядок условий — invalid-escape проверяется первой, в перечне
// стоит предпоследней; см. traversalClasses); пин-подстрока «декодируется
// со слэшем» живёт во ВСЕХ причинах дословно (волна-4/5 тесты; формулировка
// «…ИЛИ попадает под traversal-барьер» — микро-раунд-8: атрибуция не лжёт
// на slash-free классах). Вектор %c0%af — в общем класс-цикле причин
// (микро-раунд-8 W10-QA: overlong-причина тоже несёт пин-подстроку).
func TestProbeDelayURL_OverlongUTF8AndReasonClasses(t *testing.T) {
	const ep = "http://127.0.0.1:9090"

	u, reason := probeDelayURL(ep, "%c0%af")
	if u != "" || reason == "" {
		t.Fatalf("overlong-декод %q прошёл барьер: url=%q reason=%q", "%c0%af", u, reason)
	}
	if !strings.Contains(reason, "не-UTF-8 декод") {
		t.Fatalf("класс overlong-декода не назван в причине: %q", reason)
	}

	cases := []struct{ tag, wantClass string }{
		{"a/b", "сырой слэш"},
		{"a\\b", "сырой обратный слэш"},
		{"..%2Fx", "слэш в декоде"},
		{"..%5Cx", "обратный слэш в декоде"},
		{"%0d%0aEvil", "контроль-байты"},
		{"../x%zz", "невалидная %-escape-форма"},
		{"%c0%af", "не-UTF-8 декод (overlong)"}, // микро-раунд-8: overlong в класс-цикле
	}
	for _, tc := range cases {
		_, reason := probeDelayURL(ep, tc.tag)
		if reason == "" {
			t.Fatalf("тег %q прошёл барьер", tc.tag)
		}
		if !strings.Contains(reason, tc.wantClass) {
			t.Fatalf("тег %q: в причине нет класса %q: %q", tc.tag, tc.wantClass, reason)
		}
		// пин волны-4/5: подстрока дословно во ВСЕХ причинах барьера
		if !strings.Contains(reason, "декодируется со слэшем") {
			t.Fatalf("пин-подстрока «декодируется со слэшем» потеряна (тег %q): %q", tc.tag, reason)
		}
	}

	// легитимный тег не матчится барьером и не несёт классов
	if _, reason := probeDelayURL(ep, "sub%20name"); reason != "" {
		t.Fatalf("легитимный тег получил причину барьера: %q", reason)
	}
}
