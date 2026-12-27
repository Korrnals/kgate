// Package dnsfixture — КАНОНическая running-config фикстура dns-поверхности
// (поле KN-1810, KeeneticOS 5.01.C) для ТРОИКИ парсеров:
//
//	daemon.parseDNSUpstreamIDs (internal/daemon/dnshealth.go)
//	deploy.parseUpstreamIDs (internal/deploy/dnsupstreams.go)
//	deploy purge-сканеры (internal/deploy/purge.go: ndmLeftoverCount,
//	checkPurgeCleanliness, attributeRemovedLines, dnsProxyKgateHeads)
//
// Волна-3 QA P2 (фикс-волна 4A): прежние «verbatim-дубли» фикстуры в трёх
// тестовых файлах УЖЕ разъехались (daemon нёс quad9-член, purge — doh
// dns.google без sni-хвоста, dnsupstreams — третью inline-форму), а
// близнец-паритет требует ОДНОГО входа на троих. Здесь — единственный
// вход (Mixed) плюс задокументированные ожидания каждого парсера.
//
// TEST-ONLY: пакет импортируется ТОЛЬКО из *_test.go (бинарь демона/CLI не
// растёт; прецедент парити-пинов с test-only импортом deploy в демоне).
// Правка тела вектора обязана проходить через sha-пин
// (TestDnsFixture_BodySHA, dnsupstreams_ndm51c_test.go) и ОБНОВЛЕНИЕ всех
// трёх семейств в одном коммите — канон «близнецы в одном коммите».
//
// Вектор покрывает ВСЕ классы форм рендера: блочная секция dns-proxy
// (_members с индентом), плоская форма (старые прошивки — регрессия
// каскад-2), ЧУЖАЯ секция с теми же bare-токенами (дисциплина секции),
// close-строка «!», пустая строка, bare `name-server` в блоке (D7 F6,
// мост-форма :5354), мусорный порт (не-число → дефолт 853), служебные
// строки блока (rebind-protect/filter engine).
package dnsfixture

import "kgate/internal/model"

// Mixed — канонический running-config вход (spki — плейсхолдер: парсеры от
// значения пина не зависят; форма «<pin-b64>» осознанно не-токен
// декларации). Порядок строк = порядок ожидания WantIDs.
const Mixed = `service dns-proxy
dns-proxy

    rebind-protect auto
    tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki <pin-b64>
    tls upstream 8.8.8.8 sni dns.google spki <pin-b64>
    tls upstream 4.4.4.4 abc sni junk
    https upstream https://dns.google/dns-query dnsm spki <pin-b64>
    name-server 192.0.2.7:5354
    filter engine public
!
interface eth3
    tls upstream 9.9.9.9 853
!

dns-proxy tls upstream 5.5.5.5 8853
dns-proxy https upstream https://1.1.1.1/dns-query
ip name-server 77.88.8.8`

// WantIDs — канонический разбор Mixed ОБИМИ twin-парсерами (truth table
// едина, шапка dnsupstreams.go): равны parseDNSUpstreamIDs(Mixed) ==
// parseUpstreamIDs(Mixed) == WantIDs (парити-пин в dnsupstreams_ndm51c_test.go
// и переводные тесты семейств). Классы строк:
//   - безпорта → 853 (RFC 7858), мусорный порт «abc» → 853 (тот же дефолт);
//   - indented bare «name-server 192.0.2.7:5354» — мост-форма, udp-класс в
//     ЛЮБОЙ секции (D7 F6); здесь стоит внутри dns-proxy-блока;
//   - bare «tls upstream 9.9.9.9 853» в interface eth3 — ЧУЖАЯ секция,
//     в ids не попадает (дисциплина секции);
//   - https-член → doh по URL-токену (токена sni у https-верба нет).
var WantIDs = []string{
	"dot:1.1.1.1:853",
	"dot:8.8.8.8:853",
	"dot:4.4.4.4:853",
	"doh:https://dns.google/dns-query",
	"udp:192.0.2.7:5354",
	"dot:5.5.5.5:8853",
	"doh:https://1.1.1.1/dns-query",
	"udp:77.88.8.8",
}

// ServerIP — сервер декларации (declState-аргумент purge-тестов).
const ServerIP = "203.0.113.77"

// BridgeHost — хост моста dns-in в Mixed (форма host:5354).
const BridgeHost = "192.0.2.7"

// Declared — декларация, СООТВЕТСТВУЮЩАЯ Mixed поэлементно (сходившийся
// блок): оба twin-парсера на (Mixed, Declared) обязаны давать пустую
// дельту (DNSUpstreamsPlan no-op, churn-раунд монитора без add-вербов),
// а purge-сканеры — счётчики ниже.
func Declared() []model.DNSUpstream {
	return []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT},
		{Server: "8.8.8.8", Proto: model.DNSProtoDOT},
		{Server: "4.4.4.4", Proto: model.DNSProtoDOT},
		{Server: "https://dns.google/dns-query", Proto: model.DNSProtoDOH},
		{Server: "192.0.2.7:5354", Proto: model.DNSProtoUDP}, // мост dns-in
		{Server: "5.5.5.5", Proto: model.DNSProtoDOT, Port: 8853},
		{Server: "https://1.1.1.1/dns-query", Proto: model.DNSProtoDOH},
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP},
	}
}

// Ожидания purge-сканеров на (Mixed, declState(ServerIP, nil, Declared())):
const (
	// WantLeftovers — ndmLeftoverCount: 8 (tls/https-члены блока 4 +
	// мост-строка :5354 1 + плоские 2 + ip name-server 1; чужая секция
	// и служебные строки не считаются).
	WantLeftovers = 8
	// WantNsLeft — len(checkPurgeCleanliness().nsLeft): 8 (каждый
	// декларированный сервер оставлен в рендере; ключи уникальны).
	WantNsLeft = 8
	// WantBridge35 — bridge35: мост-строка :5354 одна.
	WantBridge35 = 1
	// WantPolicyLeft — Proxy0/VPN-строк в векторе нет (dns-поверхность
	// изолированно; владелец-сквозные формы пиняются отдельными fixed-тестами).
	WantPolicyLeft = 0
)

// AfterPurgeOwnerBody — рендер ПОСЛЕ легитимного purge: kgate-члены сняты,
// секция осталась с владельческим служебным телом, чужая секция цела.
// attributeRemovedLines(Mixed, AfterPurgeOwnerBody, st) обязан быть пуст:
// заголовок kgate-секции и его служебное тело — не «владельческое исчезло»
// (урок D2; kgate-секция attributed через dnsProxyKgateHeads).
const AfterPurgeOwnerBody = `service dns-proxy
dns-proxy
    rebind-protect auto
    filter engine public
!
interface eth3
    tls upstream 9.9.9.9 853
!`
