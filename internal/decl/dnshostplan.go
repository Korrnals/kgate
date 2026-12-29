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
// ТОЛЬКО на вычищенном (policy.StripANSI) тексте — ANSI-муусор ломает regex.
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
