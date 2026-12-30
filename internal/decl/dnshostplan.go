package decl

// dnshostplan.go — контракт дельты dns.hosts (шов F1, ADR-0006 Phase 1):
// hostRecordRE/parseHostRecords/DNSHostsPlan перенесены из
// internal/deploy/dnshosts.go:28-73 без изменения логики. Клиентский doctor
// считает dry-дельту только по len() — тип глаголов здесь экспортирован
// (DNSHostVerb), deploy конвертирует план в свой внутренний dnsVerb
// (общий эксекьютор с DNSUpstreamsPlan — он в шов не входит).
//
// Truth table 12.11 (живой роутер, KeeneticOS 4.x):
//   - BIND:   `ip host <fqdn> <ip>` — работает молча, запись появляется в
//     running-config top-level строкой `ip host <fqdn> <ip>`;
//   - UNBIND: `no ip host <fqdn>` — работает молча (форма со значением не нужна);
//   - running-config: строки top-level (без отступа) `ip host <fqdn> <ip4>`;
//     indented `host <mac> policy` внутри блока ip hotspot — ДРУГОЙ парсер
//     (policy.ParseHotspotBindings), не путать;
//   - вывод ndmc несёт ANSI \x1b[K и \r (PTY): парсить только после
//     policy.StripANSI.

import (
	"fmt"
	"regexp"
	"sort"
)

// hostRecordRE выцепляет статические host-записи из running-config.
// Якорь ^ без отступа: только top-level строки; indented `host <mac> policy`
// внутри `ip hotspot` сюда не попадает по определению.
var hostRecordRE = regexp.MustCompile(`(?m)^ip host ([^ \t]+) ([0-9.]+)$`)

// ParseHostRecords парсит running-config в map(fqdn → ip). Вызывается
// ТОЛЬКО на вычищенном (policy.StripANSI) тексте — ANSI-мусор ломает regex.
//
// Контракт коллизий (круг 11 quality Q11-P2-2 / design F-7 — ЗАПИНЕН
// тестами TestParseHostRecordsCollisionContract_C15 (decl) и
// TestDNSHostCurrentCollisionContract_C15 (daemon)). Допущение дублей
// `ip host <fqdn>` ndm-доками НЕ подтверждено (design: needs verification),
// поэтому разрешение коллизий — внутреннее детерминированное правило, а не
// зеркало поведения ndm:
//   - дубль ТОЧНОГО fqdn: побеждает ПОСЛЕДНЯЯ запись документа —
//     map-присваивание идёт в порядке FindAll (позиция в running-config),
//     поздняя строка перезатирает раннюю (last-wins);
//   - регистр: ключи map РАЗЛИЧАЮТ регистр — fqdn, отличающиеся только
//     регистром, сосуществуют отдельными записями; разбор такой пары —
//     обязанность читателя (daemon.dnsHostCurrent): exact-match приоритет,
//     иначе EqualFold по НАИМЕНЬШЕМУ (byte-lexicographic) ключу;
//   - писатель (DNSHostsPlan) сверяется ТОЛЬКО exact-ключом: want «a.example»
//     при живом в running-config только «A.example» (тот же ip) НЕ сходится
//     и порождает bind-верб на каждом прогоне — вечный re-bind регистровой
//     пары есть осознанное следствие case-sensitive keys, а не дефект сверки
//     (сеансовое поведение ndm на дублях не верифицировано — KGATE/P20;
//     декларация dns.hosts проходит через decl-адопт с принудительным
//     lower-case, так что mixed-case keys в want — только рукописный конфиг);
//   - смена любого из этих правил = ревизия обоих пинов в том же акте,
//     молчаливый переворот порядка (first↔last) — класс этого находки.
func ParseHostRecords(runCfg string) map[string]string {
	out := map[string]string{}
	for _, m := range hostRecordRE.FindAllStringSubmatch(runCfg, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// DNSHostVerb — один ndmc-верб дельты с человеческой подписью для консоли.
type DNSHostVerb struct {
	Label string
	Cmd   string
}

// DNSHostsPlan возвращает дельту: только недостающие/расходящиеся bind-вербы.
// fqdn есть, ip другой → re-bind той же формой (ndm перезапишет запись).
// Ключи обходятся по отсортированным fqdn — план детерминирован (одинаковый
// конфиг = одинаковый план, тестируемость и честный diff в логе). Уже
// сходящиеся записи вербов не порождают (no-op при повторном apply).
func DNSHostsPlan(runCfg string, want map[string]string) []DNSHostVerb {
	var plan []DNSHostVerb
	fqdns := make([]string, 0, len(want))
	for f := range want {
		fqdns = append(fqdns, f)
	}
	sort.Strings(fqdns)
	current := ParseHostRecords(runCfg)
	for _, f := range fqdns {
		ip := want[f]
		if current[f] == ip {
			continue // уже сходится — ndmc-записи не будет
		}
		plan = append(plan, DNSHostVerb{
			Label: fmt.Sprintf("dns-запись %s → %s", f, ip),
			Cmd:   fmt.Sprintf("ip host %s %s", f, ip), // truth table 12.11
		})
	}
	return plan
}
