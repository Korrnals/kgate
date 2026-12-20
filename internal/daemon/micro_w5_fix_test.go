package daemon

// Каскад волна-5, микро-раунд: traversal-барьер probeDelayURL в ПОЛНОЙ
// fail-closed форме (невалидные %-escape и сырые слэши — тоже отказ),
// blocked-гашение на безусловном success-выходе single-cands
// (same-tag-восстановление), notinlist-семейство гасится префиксом
// (кросс-server re-arm).

import (
	"os"
	"strings"
	"testing"
	"time"
)

// ---- волна-5 P3 security: traversal-барьер в полной fail-closed форме ----

// TestProbeDelayURL_TraversalFailClosed — барьер волны-4 инвертирован:
// невалидная %-escape-форма (PathUnescape err) и сыр «/» в теге теперь ТОЖЕ
// отказ без HTTP-вызова (прежде `err == nil && …` пропускала ../x%zz:
// u пустая → условие ложно). Векторы пина: `../x%zz`, `a/b%zz`, `a/b%2`
// (инвалид-escape-класс волны-5), `a%2fb` (lowercase-escape декодируется в
// слэш), `%2e%2e%2fx`, `..%2F` (хвостовая), `a/b` (сырой слэш).
// Волна-6/7 W6-sec: backslash-класс (`..%5Cx` — декод в «..\x», посредник с
// нормализацией \→/ собирает тот же traversal; сырой `..\x`; `a%5cb`) и
// контроль-байтовый класс (`%0d%0aEvil` — request-splitting через
// декодирующего посредника; `a%0db`; сырой CRLF; 0x7f-формы). Легитимные
// слэш-free %-теги едут: `sub%20name` (пробел — легитимен), `100%25`
// (декод в «100%»), `a-b_c.d`.
func TestProbeDelayURL_TraversalFailClosed(t *testing.T) {
	const ep = "http://127.0.0.1:9090"
	for _, tag := range []string{
		"x%zz", "a%2", // slash-free инвалид-escape — микро-раунд-7 (заявка брифа микро-6)
		"../x%zz", "a/b%zz", "a/b%2", // невалидный %-escape — класс находки волны-5
		"a%2fb", "%2e%2e%2fx", "..%2F", // декод-в-слэш: lowercase / встроенный / хвостовой
		"a/b", "/", // сырой слэш
		"..%5Cx", "a%5cb", `..\x`, `a\b`, // backslash-класс — волна-6/7 W6-sec
		"%0d%0aEvil", "a%0db", "a\r\nb", "a%7fb", "\x7ftag", // контроль-байты / request-splitting
	} {
		u, reason := probeDelayURL(ep, tag)
		if u != "" || reason == "" {
			t.Fatalf("тег %q прошёл traversal-барьер: url=%q reason=%q", tag, u, reason)
		}
	}
	for _, tag := range []string{"sub%20name", "100%25", "a-b_c.d"} {
		u, reason := probeDelayURL(ep, tag)
		if u == "" || reason != "" {
			t.Fatalf("легитимный слэш-free %%-тег отвергнут: tag=%q url=%q reason=%q", tag, u, reason)
		}
	}
}

// ---- волна-5 P3 quality: blocked-гашение на безусловном success-выходе ----

// TestEntryFailover_BlockedClearedOnSameTagRecovery — восстановление через
// single-cands С ТЕМ ЖЕ тегом (effTag == ob.Tag) прежде пропускало clearWarn
// (он стоял внутри if-ремапа): zero-cands WARN → X вернулся (single, тег
// совпал) → X снова исчез → второй эпизод молчал. Теперь префикс-гашение на
// безусловном success-выходе: второй эпизод логируется (счётчик 2), а
// заметка статуса после восстановления — remap-строка (не blocked-остаток
// и не ложный канон «hy2-out» при отсутствующем каноне).
func TestEntryFailover_BlockedClearedOnSameTagRecovery(t *testing.T) {
	const singleSub = `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-a"}}`
	const zero = `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	d, h := entryFODriverConfig(t, singleSub, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })

	// посадка ремапа: effTag = sub-a (тот самый тег для same-tag-ветки ниже)
	h.step(d)
	if !h.logs.has("РЕМАП") {
		t.Fatalf("нет ремапа на единственный туннельный outbound: %v", h.logs.lines)
	}

	// эпизод 1: zero-cands — blocked:no-cands
	if err := os.WriteFile(h.cfgPath, []byte(zero), 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("нет ни outbound"); c != 1 {
		t.Fatalf("blocked:no-cands %d, хочу 1: %v", c, h.logs.lines)
	}

	// same-tag восстановление: sub-a вернулся, effTag уже sub-a — ветка
	// ремапа молчит, но blocked обязан погаситься и заметка — remap-строка
	if err := os.WriteFile(h.cfgPath, []byte(singleSub), 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("нет ни outbound"); c != 1 {
		t.Fatalf("восстановление не должно логировать blocked (%d): %v", c, h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "remap: sub-a") {
		t.Fatalf("статус после same-tag-восстановления = %q, хочу remap-строку", st)
	}

	// эпизод 2: X снова исчез — WARN ЗАНОВО (до фикса: ключ оставался → счётчик 1)
	if err := os.WriteFile(h.cfgPath, []byte(zero), 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("нет ни outbound"); c != 2 {
		t.Fatalf("повторный blocked:no-cands %d, хочу 2 (ключ погашен same-tag-восстановлением): %v", c, h.logs.lines)
	}
}

// ---- волна-5 P3 quality: notinlist-семейство гасится префиксом ----

// TestEntryFailover_NotInListCrossServerReArm — не-in-list advisory гасится
// ПРЕФИКСОМ, не только текущим cur: прежде цепочка «A вне → B в списке →
// A вне» оставляла ключ notinlist:A (гасился только notinlist:B) и второй
// эпизод A молчал. Теперь возврат cur в список гасит всё семейство —
// повторный эпизод A логируется (счётчик 2).
func TestEntryFailover_NotInListCrossServerReArm(t *testing.T) {
	const srvA = `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-a"}}`
	const srvB = `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"198.51.100.10","server_port":443}],"route":{"final":"sub-a"}}`
	d, h := entryFODriverConfig(t, srvA, "cdn.srwx.app", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })

	// эпизод 1: cur=203.0.113.20 (A) вне списка
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover — приоритет"); c != 1 {
		t.Fatalf("notinlist-WARN %d, хочу 1: %v", c, h.logs.lines)
	}

	// смена cur на B (в списке): семейство гасится, WARN нет
	if err := os.WriteFile(h.cfgPath, []byte(srvB), 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover — приоритет"); c != 1 {
		t.Fatalf("возврат cur в список не должен логировать notinlist (%d): %v", c, h.logs.lines)
	}

	// эпизод 2: cur=A снова — WARN ЗАНОВО (до фикса молчал бы)
	if err := os.WriteFile(h.cfgPath, []byte(srvA), 0o600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover — приоритет"); c != 2 {
		t.Fatalf("повторный notinlist-WARN %d, хочу 2 (семейство погашено возвратом cur в список): %v", c, h.logs.lines)
	}
}
