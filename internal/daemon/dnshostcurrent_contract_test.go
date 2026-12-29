package daemon

// dnshostcurrent_contract_test.go — поведенческий пин читательского конца
// контракта коллизий dns.hosts (круг 11 quality Q11-P2-2 / design F-7):
// dnsHostCurrent обязан разрешать пару «exact vs case-fold» и регистровую
// дубль-запись детерминированно. Источник парсинга — единый дом
// decl.ParseHostRecords (exact-дубль = last-wins); правила readers'-слоя:
// exact-match приоритет, иначе EqualFold по наименьшему (byte-lexicographic)
// ключу. Контракт-комментарий: internal/decl/dnshostplan.go.

import "testing"

func TestDNSHostCurrentCollisionContract_C15(t *testing.T) {
	// дубль точного fqdn → cur = последняя запись документа (last-wins).
	dup := "ip host X.kgate.example 1.1.1.1\nip host X.kgate.example 2.2.2.2\n"
	if cur := dnsHostCurrent(dup, "X.kgate.example"); cur != "2.2.2.2" {
		t.Errorf("дубль fqdn: cur=%q, want 2.2.2.2 (последняя запись документа; контракт decl.ParseHostRecords)", cur)
	}

	// регистровая пара: exact-match приоритет над case-fold.
	reg := "ip host a.kgate.example 3.3.3.3\nip host A.kgate.example 4.4.4.4\n"
	if cur := dnsHostCurrent(reg, "a.kgate.example"); cur != "3.3.3.3" {
		t.Errorf("exact-запрос a.kgate.example: cur=%q, want 3.3.3.3 (exact обязан иметь приоритет над case-fold)", cur)
	}
	if cur := dnsHostCurrent(reg, "A.kgate.example"); cur != "4.4.4.4" {
		t.Errorf("exact-запрос A.kgate.example: cur=%q, want 4.4.4.4", cur)
	}

	// case-fold без exact: детерминизм = НАИМЕНЬШИЙ byte-lexicographic ключ
	// (обход sort.Strings), не «первая встречная» и не порядок документа.
	// 'A'(0x41) < 'a'(0x61) → A.kgate.example выигрывает у строчного близнеца.
	if cur := dnsHostCurrent(reg, "a.KGATE.example"); cur != "4.4.4.4" {
		t.Errorf("case-fold без exact: cur=%q, want 4.4.4.4 (минимальный ключ A.kgate.example — пин детерминизма)", cur)
	}

	// отсутствие записи — пустая строка (unpin-ветка опирается на "").
	if cur := dnsHostCurrent(reg, "missing.kgate.example"); cur != "" {
		t.Errorf("нет записи: cur=%q, want пустая строка", cur)
	}
}
