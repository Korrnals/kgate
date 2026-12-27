package deploy

// dnsupstreams_ndm51c_test — deploy-близнец парсера (truth table едина,
// шапка dnsupstreams.go): блочная секция dns-proxy в running-config ndm
// 5.01.C (поле 27.12, KN-1810) обязана читаться и в bind-дельте стадии —
// иначе каждый deploy перевыставляет весь набор add-вербов.
//
// Фикс-волна 4A (QA P2): вход — канон internal/dnsfixture.Mixed (тот же
// байт кормится daemon-близнецу и purge-сканерам; прежняя inline-форма
// этого файла была ТРЕТЬЕЙ разъехавшейся копией). Здесь же — пин
// равенства входов: sha256 канона заморожен, молчаливая правка тела
// фикстуры без обновления трёх семейств не проходит.

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"kgate/internal/dnsfixture"
)

// TestDnsFixture_BodySHA — канонический вход заморожен побайтово (4A QA P2;
// «три парсера = один вход» держится постольку, поскольку «один вход» —
// это реально одни байты). Правка = только вместе с обновлением ожиданий
// всех трёх семейств и этого пина в одном коммите.
func TestDnsFixture_BodySHA(t *testing.T) {
	const want = "41f5ff54995e326b95d3274510e8e528195cad5ce5a290d0ee9e83c185de7bb5"
	sum := sha256.Sum256([]byte(dnsfixture.Mixed))
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("тело канона dnsfixture.Mixed изменилось (%s) — сверь все три семейства и обнови пин осознанно", got)
	}
}

// Twin-разбор на каноне: ТОТ ЖЕ список и ТОМ ЖЕ порядке, что ожидает
// daemon-близнец (dnsfixture.WantIDs — единая таблица; транзитивное
// равенство двух тестов на одном входе = пин паритета).
func TestParseUpstreamIDs_Ndm51cBlock(t *testing.T) {
	ids := parseUpstreamIDs(dnsfixture.Mixed)
	if !slices.Equal(ids, dnsfixture.WantIDs) {
		t.Fatalf("блочная форма (deploy, канон): ids=%v, want %v", ids, dnsfixture.WantIDs)
	}
	// мост-класс на каноне: scanBridgeHosts обязан атрибутировать 192.0.2.7
	hosts, skipped := scanBridgeHosts(dnsfixture.Mixed)
	if !slices.Equal(hosts, []string{dnsfixture.BridgeHost}) || skipped != 0 {
		t.Fatalf("bridge-свип на каноне: hosts=%v skipped=%d, want [%s] 0", hosts, skipped, dnsfixture.BridgeHost)
	}
}

// Bind-дельта на сошедшемся канон-блоке — пуста (прежде: весь набор вербов
// на каждый apply).
func TestDNSUpstreamsPlan_Ndm51cBlockConverged(t *testing.T) {
	if plan := DNSUpstreamsPlan(dnsfixture.Mixed, dnsfixture.Declared(), ""); len(plan) != 0 {
		t.Fatalf("ожидался no-op на канон-рендере, получили: %v", dnsVerbsCmds(plan))
	}
}

// F6 (волна D7): bare `name-server <addr>` внутри блока (interface-форма) —
// тот же udp-класс, что `ip name-server`: purge-сканеры знали форму всегда,
// парсеры-близнецы (этот и parseDNSUpstreamIDs) обязаны ловить её здесь же,
// иначе bind-дельта и attribution расходятся с формой рендера. На каноне
// класс покрыт строкой блока (WantIDs «udp:192.0.2.7:5354»); изолированный
// пин ниже сохранён (несколько секций, без dns-proxy-вовсе).
func TestParseUpstreamIDs_BareNameServerInBlock(t *testing.T) {
	rc := "interface Home\n" +
		"    name-server 77.88.8.8\n" +
		"    ip address dhcp\n!\n" +
		"interface eth3\n" +
		"    name-server 192.0.2.7\n!\n" +
		"ip name-server 8.8.8.8\n"
	ids := parseUpstreamIDs(rc)
	want := []string{"udp:77.88.8.8", "udp:192.0.2.7", "udp:8.8.8.8"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("bare name-server в блоке не найден (deploy-близнец): ids=%v, want %v", ids, want)
	}
}
