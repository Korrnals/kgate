package daemon

// dnshealth_ndm51c_test — баг A (поле 27.12, KN-1810, KeeneticOS 5.01.C):
// health-монитор не верифицировал собственные добавления, потому что
// running-config рендерит dns-proxy-апстримы БЛОЧНОЙ секцией (заголовок
// `dns-proxy`, внутри индентированные `tls/https upstream …`, блок до `!`),
// а парсер знал только плоскую форму. Consequences: вечный churn add-вербов
// каждые 30 с и мёртвая дрейф-реконсилиация (снятие незадекларированных
// плеч). Парсер обязан принимать ОБЕ формы; плоские фикстуры каскада-2
// (cascade2_*_test.go) — регрессия, обязана продолжаться.
//
// Фикс-волна 4A (QA P2): вход — КАНОН internal/dnsfixture.Mixed (тот же
// байт идёт в deploy.parseUpstreamIDs и purge-сканеры; прежний локальный
// «verbatim-дубль» разъехался с близнецами — это и был находка P2).
// Равенство twin-разборов на общем входе пинится здесь же (test-only
// импорт deploy; прецедент парити-пинов survivor-семьи).

import (
	"strings"
	"testing"
	"time"

	"kgate/internal/dnsfixture"
	"kgate/internal/model"
)

func healthyProbe(model.DNSUpstream, time.Duration) (time.Duration, error) {
	return 20 * time.Millisecond, nil
}

func okNdn(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }

// Блочная форма 5.01.C на КАНОНЕ: канонический id-список фикстуры.
// Twin-паритет (QA P2 «три парсера = один вход») — ТРАНЗИТИВЕН через
// общий вход: этот тест и TestParseUpstreamIDs_Ndm51cBlock (deploy)
// сверяются с ОДНИМ dnsfixture.WantIDs на ОДНОМ dnsfixture.Mixed (оба
// — одна байтовая константа пакета, sha-пин в dnsupstreams_ndm51c_test.go
// запрещает молчаливую правку тела).
func TestParseDNSUpstreamIDs_Ndm51cBlock(t *testing.T) {
	ids := parseDNSUpstreamIDs(dnsfixture.Mixed)
	if strings.Join(ids, ",") != strings.Join(dnsfixture.WantIDs, ",") {
		t.Fatalf("блочная форма 5.01.C (канон dnsfixture.Mixed): ids=%v, want %v", ids, dnsfixture.WantIDs)
	}
}

// Смешанная конфигурация: плоские строки (старые прошивки/фикстуры) и блочная
// секция в одном running-config — обе матчатся, порядок строк сохраняется.
func TestParseDNSUpstreamIDs_MixedFlatAndBlock(t *testing.T) {
	rc := "ip name-server 77.88.8.8\n" +
		"dns-proxy\n" +
		"    tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki <pin-b64>\n" +
		"    https upstream https://dns.google/dns-query dnsm spki <pin-b64>\n" +
		"!\n" +
		"dns-proxy tls upstream 8.8.8.8 8853\n"
	ids := parseDNSUpstreamIDs(rc)
	want := []string{
		"udp:77.88.8.8",
		"dot:1.1.1.1:853",
		"doh:https://dns.google/dns-query",
		"dot:8.8.8.8:8853",
	}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("смешанные формы: ids=%v, want %v", ids, want)
	}
}

// Блочный dot-рендер без порта — дефолт RFC 7858 (853), как у плоской формы.
func TestParseDNSUpstreamIDs_BlockNoPortDefaults853(t *testing.T) {
	rc := "dns-proxy\n    tls upstream 1.1.1.1\n    tls upstream 9.9.9.9 553\n!"
	ids := parseDNSUpstreamIDs(rc)
	if strings.Join(ids, ",") != "dot:1.1.1.1:853,dot:9.9.9.9:553" {
		t.Fatalf("блочный рендер без порта: ids=%v", ids)
	}
	if v := removeVerbFor(ids[0]); v != "no dns-proxy tls upstream 1.1.1.1 853" {
		t.Fatalf("remove-верб для блочного безпорта: %q", v)
	}
}

// Мусорный порт в рендере — тот же дефолт (канон-вектор несёт форму
// «tls upstream 4.4.4.4 abc …»; пин в составе WantIDs + здесь отдельно,
// чтобы класс не потерялся при правке канона).
func TestParseDNSUpstreamIDs_GarbagePortDefaults853(t *testing.T) {
	rc := "dns-proxy\n    tls upstream 4.4.4.4 abc sni junk\n!"
	ids := parseDNSUpstreamIDs(rc)
	if strings.Join(ids, ",") != "dot:4.4.4.4:853" {
		t.Fatalf("мусорный порт не схлопнут в дефолт: ids=%v", ids)
	}
}

// Дисциплина секции: индентированные `tls/https upstream` значимы ТОЛЬКО
// внутри dns-proxy. Тот же токен в чужой секции не должен матчиться —
// эквивалент старого ^-ядра. На каноне — отдельная строка interface eth3
// (9.9.9.9 отсутствует в WantIDs); здесь — изолированный пин класса.
func TestParseDNSUpstreamIDs_BlockScopedToDnsProxy(t *testing.T) {
	rc := "interface eth3\n    ip address dhcp\n" +
		"    tls upstream 9.9.9.9 853\n" + // чужая секция — не dns-proxy
		"    https upstream https://evil/dns-query\n" +
		"!\n" +
		"dns-proxy\n    tls upstream 1.1.1.1 853\n!"
	ids := parseDNSUpstreamIDs(rc)
	if strings.Join(ids, ",") != "dot:1.1.1.1:853" {
		t.Fatalf("bare-токены из чужой секции протекли: ids=%v", ids)
	}
}

// Плоская форма обязана продолжаться (регрессия каскад-2: эти же строки
// живут в cascade2_fix_test.go / dnshealth_test.go).
func TestParseDNSUpstreamIDs_FlatRegressionStillWorks(t *testing.T) {
	rc := "dns-proxy tls upstream 1.1.1.1 853 sni cloudflare-dns.com on eth3\n" +
		"dns-proxy https upstream https://dns.google/dns-query\n"
	ids := parseDNSUpstreamIDs(rc)
	if strings.Join(ids, ",") != "dot:1.1.1.1:853,doh:https://dns.google/dns-query" {
		t.Fatalf("плоская форма сломана: ids=%v", ids)
	}
}

// End-to-end последствия бага A на мониторе (вход — канон dnsfixture.Mixed).
//
//	(1) churn: блочный running-config УЖЕ содержит декларированные плечи
//	    → раунд НЕ должен перевыставлять add-вербы (прежде: current=[] →
//	    перевыставление каждые 30 с вечно).
//	(2) дрейф: незадекларированное плечо в блоке → снимается (прежде: removes=[]
//	    навсегда из-за current=[]).
func TestDNSRemediation_Ndm51cBlock_ChurnAndDrift(t *testing.T) {
	pin := testSPKIPin()
	t.Run("сошедшийся блок — no-op без churn", func(t *testing.T) {
		ups := dnsfixture.Declared()
		for i := range ups {
			if ups[i].Proto == model.DNSProtoDOT && ups[i].SPKI == "" {
				ups[i].SPKI = pin
			}
		}
		ndm := newHealthNDM(dnsfixture.Mixed)
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m := newDNSHealthMonitor(cfg, func(cmd string) string {
			if strings.Contains(cmd, "show running-config") {
				return ndm.show()
			}
			return ndm.verb(cmd)
		}, func(string) {})
		m.probeFn = healthyProbe
		m.ndnFn = okNdn
		m.round()
		for _, v := range ndm.verbs {
			if strings.HasPrefix(v, "dns-proxy tls upstream") || strings.HasPrefix(v, "dns-proxy https upstream") {
				t.Fatalf("churn: add-верб на сошедшемся канон-блоке: %v", ndm.verbs)
			}
		}
	})

	t.Run("незадекларированное плечо в блоке снимается", func(t *testing.T) {
		// декларация = канон МИНУС dot 4.4.4.4 (мусорный порт остаётся
		// неатрибуцированным членом блока) — дрейф обязан сниматься
		full := dnsfixture.Declared()
		ups := append([]model.DNSUpstream{}, full[:2]...)
		ups = append(ups, full[3:]...)
		rc := dnsfixture.Mixed
		ndm := newHealthNDM(rc)
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m := newDNSHealthMonitor(cfg, func(cmd string) string {
			if strings.Contains(cmd, "show running-config") {
				return ndm.show()
			}
			return ndm.verb(cmd)
		}, func(string) {})
		m.probeFn = healthyProbe
		m.ndnFn = okNdn
		m.round()
		if !containsID(ndm.verbs, "no dns-proxy tls upstream 4.4.4.4 853") {
			t.Fatalf("дрейф-снятие на канон-блоке мертво: verbs=%v", ndm.verbs)
		}
	})
}

// F6 (волна D7): bare `name-server <addr>` внутри блока (interface-форма) —
// udp-класс, паритет с deploy-близнецом (TestParseUpstreamIDs_BareNameServerInBlock)
// и purge-сканерами, которые форму знали всегда. Запись участвует и в
// дрейф-реконсиляции (снятие — плоская no-форма, прецедент блочных членов
// dns-proxy выше), и в мост-свипе (форма host:5354). На каноне — класс
// покрыт строкой «name-server 192.0.2.7:5354» внутри блока (WantIDs #5);
// изолированный пин ниже сохранён (форма в ЧУЖОМ interface).
func TestParseDNSUpstreamIDs_BareNameServerInBlock(t *testing.T) {
	rc := "interface Home\n" +
		"    name-server 77.88.8.8\n" +
		"    ip address dhcp\n!\n" +
		"interface eth3\n" +
		"    name-server 192.0.2.1:5354\n!\n" + // мост-форма в блоке — udp-класс с портом
		"ip name-server 8.8.8.8\n"
	ids := parseDNSUpstreamIDs(rc)
	want := []string{"udp:77.88.8.8", "udp:192.0.2.1:5354", "udp:8.8.8.8"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("bare name-server в блоке не найден: ids=%v, want %v", ids, want)
	}
	// канон тоже несёт класс (4A QA P2): тот же вход через twin-паритет.
	if !strings.Contains(strings.Join(dnsfixture.WantIDs, ","), "udp:192.0.2.7:5354") {
		t.Fatal("канон-вектор потерял класс name-server-в-блоке")
	}
}
