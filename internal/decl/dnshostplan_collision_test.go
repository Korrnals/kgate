package decl

// dnshostplan_collision_test.go — поведенческий пин контракта коллизий
// ParseHostRecords (круг 11 quality Q11-P2-2 / design F-7; контракт —
// комментарий над ParseHostRecords в dnshostplan.go). Читательский
// случай (exact-match приоритет и case-fold по минимальному ключу в
// dnsHostCurrent) запинен на ноге daemon:
// TestDNSHostCurrentCollisionContract_C15.

import "testing"

// TestParseHostRecordsCollisionContract_C15 — дубль точного fqdn:
// предсказуемый cur = ПОСЛЕДНЯЯ запись документа (last-wins, позиция в
// running-config), а не первая и не «случайная» по map-обходу. Регистровая
// пара: ключи сосуществуют раздельно (fqdn case-sensitive) — никакая из
// записей не теряется и не склеивается.
func TestParseHostRecordsCollisionContract_C15(t *testing.T) {
	runCfg := "ip host X.kgate.example 1.1.1.1\n" +
		"ip host X.kgate.example 2.2.2.2\n" +
		"ip host a.kgate.example 3.3.3.3\n" +
		"ip host A.kgate.example 4.4.4.4\n"
	got := ParseHostRecords(runCfg)

	// дубль точного fqdn — last-wins: 2.2.2.2 (вторая строка документа).
	if ip := got["X.kgate.example"]; ip != "2.2.2.2" {
		t.Errorf("дубль fqdn: cur=%q, want 2.2.2.2 (контракт: последняя запись документа — см. комментарий ParseHostRecords)", ip)
	}
	// регистровая пара — отдельные ключи, обе живы.
	if ip := got["a.kgate.example"]; ip != "3.3.3.3" {
		t.Errorf("строчный ключ a.kgate.example: cur=%q, want 3.3.3.3 (case-fold-склейка недопустима на уровне парсера)", ip)
	}
	if ip := got["A.kgate.example"]; ip != "4.4.4.4" {
		t.Errorf("верхний ключ A.kgate.example: cur=%q, want 4.4.4.4", ip)
	}
	if len(got) != 3 {
		t.Errorf("ожидалось ровно 3 ключа (X дубль схлопнут, a/A — раздельно), got %d: %v", len(got), got)
	}

	// Делта-следствие: DNSHostsPlan при дубле сверяется с last-wins-базой —
	// уже сходящаяся (по последней записи) пара вербов не порождает.
	plan := DNSHostsPlan(runCfg, map[string]string{"X.kgate.example": "2.2.2.2"})
	if len(plan) != 0 {
		t.Errorf("X уже = 2.2.2.2 (last-wins): план должен быть пуст, got %+v", plan)
	}
	// А расхождение с первой записью (1.1.1.1) — план с bind-вербом: дубль
	// трактуется как «живое значение — последнее».
	plan = DNSHostsPlan(runCfg, map[string]string{"X.kgate.example": "1.1.1.1"})
	if len(plan) != 1 || plan[0].Cmd != "ip host X.kgate.example 1.1.1.1" {
		t.Errorf("расхождение с last-wins-базой обязано порождать re-bind: %+v", plan)
	}

	// Регистровая пара на ПИСАТЕЛЕ (круг 12 design C16 A10): want строчный
	// ключ при живом в running-config только верхнего (Тот же ip) — сверка
	// exact-only, дельта НЕ сходится, план порождает bind-верб. Это
	// зафиксированная семантика «вечный re-bind mixed-case» (декларация
	// lower-case через decl-адопт; mixed-case keys = рукописный конфиг),
	// а не дыра: тихий переход на EqualFold здесь изменил бы поведение
	// deploy без ревизии — тот же класс находки, что first↔last.
	plan = DNSHostsPlan("ip host A.casepair.example 3.3.3.3\n",
		map[string]string{"a.casepair.example": "3.3.3.3"})
	if len(plan) != 1 || plan[0].Cmd != "ip host a.casepair.example 3.3.3.3" {
		t.Errorf("регистровая пара: писатель обязан сверять ТОЛЬКО exact-ключ (want строчный при живом верхнем = bind-верб), got %+v", plan)
	}
	// Зеркальный вектор: want верхний при живом строчном — тоже bind.
	plan = DNSHostsPlan("ip host a.casepair.example 3.3.3.3\n",
		map[string]string{"A.casepair.example": "3.3.3.3"})
	if len(plan) != 1 || plan[0].Cmd != "ip host A.casepair.example 3.3.3.3" {
		t.Errorf("зеркальная регистровая пара: exact-only сверка нарушена, got %+v", plan)
	}
}
