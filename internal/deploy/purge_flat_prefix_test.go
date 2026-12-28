package deploy

// purge_flat_prefix_test.go — E4-F3 (KN-1810 28.12): находка «purge.go
// хранит СВОИ inline flat-префиксы dns-proxy tls/https upstream, на
// 5.01.C-блочном рендере недо-считает остатки» по ТЕКУЩЕМУ дереву
// ОПРОВЕРГНУТА: счётчики/дифф уже идут через общий сканер
// dnsProxyUpstreamScan (D7 F4, 0f56dae; тройка-канон и общий вход
// dnsfixture.Mixed пинятся TestPurge_*51C/TestDnsFixture*). Живой остаток
// находки — ТРЕТЬЯ копия flat-класса в fallback isKgateRCLine: не общий
// парсер, а отдельный HasPrefix с дрейфом формы (двойной пробел flat-строки
// сканер ловит через Fields, fallback — нет; канон «близнецы в одном
// коммите»). Фикс — классификатор dnsProxyFlatUpstream как единственный
// источник flat-класса для fallback и сканера.

import (
	"strings"
	"testing"

	"kgate/internal/dnsfixture"
)

// fallback = сканер на flat-классе: та же атрибуция, включая форму с
// двойным пробелом (Fields-нормализация), и та же граница «не member».
func TestIsKgateRCLine_FlatFallback_ParityWithScanner(t *testing.T) {
	st := declState(dnsfixture.ServerIP, nil, dnsfixture.Declared())
	cases := []struct {
		name string
		line string
		want bool
	}{
		// dnsfixture.Mixed flat-класс (старые прошивки) — декларированные
		{"flat dot", "dns-proxy tls upstream 5.5.5.5 8853", true},
		{"flat doh", "dns-proxy https upstream https://1.1.1.1/dns-query", true},
		// тот же класс с мусорным разделителем — сканер (Fields) ловит,
		// прежний HasPrefix-фолбэк терял (дрейф двух копий одного класса)
		{"flat dot, двойной пробел", "dns-proxy tls upstream  5.5.5.5 8853", true},
		{"flat dot, табы", "dns-proxy\ttls upstream\t5.5.5.5\t8853", true},
		// вне множества — не атрибутируется ни сканером, ни fallback
		{"flat dot, чужой сервер", "dns-proxy tls upstream 9.9.9.9 853", false},
		{"flat без payload", "dns-proxy tls upstream", false},
		// блочный член БЕЗ секционного контекста — не flat-класс (сканер
		// атрибутирует его через dnsRest на своих call-sites)
		{"bare block member", "tls upstream 1.1.1.1 853", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := isKgateRCLine(tc.line, st, "")
			// эталон — тот же класс через сканер на изолированной строке:
			// для flat-стрек оба пути обязаны совпасть с ожиданием
			scan := &dnsProxyUpstreamScan{}
			rest, member := scan.next(tc.line)
			if member != (rest != "") {
				t.Fatalf("сканер вернул member без payload: %q", tc.line)
			}
			if member {
				if got := upstreamAttr(rest, st); got != tc.want {
					t.Fatalf("сканер-путь: got %v want %v (line %q)", got, tc.want, tc.line)
				}
			}
			if f != tc.want {
				t.Fatalf("fallback isKgateRCLine: got %v want %v (line %q) — fallback разошёлся со сканером", f, tc.want, tc.line)
			}
		})
	}
}

// блочный рендер 5.01.C: атрибуция членов — через dnsRest сканера; прямой
// вызов без контекста секции остаётся неатрибутируемым (discipline pin:
// fallback НЕ обязан знать блочную форму — иначе «мост в чужой секции»
// начал бы атрибутироваться вне dns-proxy).
func TestIsKgateRCLine_BlockMembers_ViaScannerOnly(t *testing.T) {
	st := declState(dnsfixture.ServerIP, nil, dnsfixture.Declared())
	scan := &dnsProxyUpstreamScan{}
	seen := 0
	for _, raw := range strings.Split(dnsfixture.Mixed, "\n") {
		rest, member := scan.next(raw)
		if !member {
			continue
		}
		seen++
		// каждый upstream-член Mixed декларирован (Declared поэлементно
		// соответствует входу) — сканерный путь атрибутирует его всегда,
		// прямой вызов без dnsRest для БЛОЧНЫХ строк — никогда (discipline)
		if !isKgateRCLine(raw, st, rest) {
			t.Fatalf("член Mixed не атрибутирован через сканер: %q", raw)
		}
		if strings.HasPrefix(strings.TrimSpace(raw), "tls upstream") || strings.HasPrefix(strings.TrimSpace(raw), "https upstream") {
			if isKgateRCLine(raw, st, "") {
				t.Fatalf("fallback атрибутирует блочную строку без контекста секции: %q", raw)
			}
		}
	}
	if want := 6; seen != want { // 4 tls/https-члена блока + 2 flat (5.5.5.5, doh 1.1.1.1)
		t.Fatalf("сканер на Mixed нашёл %d upstream-членов, want %d", seen, want)
	}
}
