// DNS-poison инвариант движкового конфига (hotfix3, полевой инцидент 20.12).
//
// ПОЛЕВОЙ ФАКТ (два деплоя подтвердили): движковый конфиг после деплоя несёт
// DoT-апстрим {server 77.88.8.8, port 853, tls.server_name "dns.yandex.ru"}
// как dns.servers[0] при dns.final на него же. Сертификат сервера
// (*.dot.dns.yandex.net) НЕ покрывает имя dns.yandex.ru → x509
// hostname-mismatch КАЖДОГО обмена → шторм health-проб демона (load 25.61).
// Секция dns едет в движковый конфиг ИЗ мердж-скелета/подписки МИМО
// yaml-декларации (subscribe.Merge сохраняет dns скелета as-is), поэтому яд
// возвращается при каждом apply — регенерация и ребут не лечат.
//
// КОНТРАКТ (аддендум-4 TL hotfix3): инвариант САНТИЗИРУЕТ, а не только
// fail-loud — поле должно УМЕРЕТЬ шторм этим бинарем:
//   - poison-апстрим вырезается из dns.servers;
//   - если dns.final (или route.default_domain_resolver, или dns.rules)
//     указывал на вырезанный тег — переназначается на ПЕРВЫЙ ЧИСТЫЙ
//     апстрим (в инцидентном конфиге это kgate-up-1, 1.1.1.1 DoT, физически
//     второй);
//   - fail-loud ТОЛЬКО если чистого альтернативного апстрима НЕТ (вся
//     dns-секция ядо): шипить все-ядо = шторм без изменений.
//
// «Чистый» = не матчит ни один маркер registry PoisonUpstreams. Гuard стоит
// на всех поверхностях сборки/пуша движкового конфига — КАРТА ПОВЕРХНОСТЕЙ
// (агрегатный source-scan пин волны-15 сверяет дерево с этой картой):
//  1. рендер-выход configgen (daemon, configgen.go);
//  2. deploy Files перед pushSubscriptionConfig (deploy/deploy.go — с F3
//     пакет в модуле kgate/deployer, call-site живёт там же);
//  3. PushConfig (CLI apply, deploy/deploy.go);
//  4. subscribe-refresh демона (daemon/subscribe_refresh.go);
//  5. state-load dns-health монитора (hotfix4, daemon/dnshealth.go —
//     poisonFreeUpstreams; механизм другой: отказ при загрузке монитором,
//     не вырез перед записью).
//
// Новый путь записи движкового конфига обязан идти через гвард-поверхности
// карты: новый прямой call-site (или потеря/перенос существующего) меняет
// состав и красит пин; путь, обходящий гвард целиком, ловит ревью/каскад —
// карта якорит состав для diff-only ревью.
package policy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// PoisonMarker — одна инцидентная подпись ядовитого dns-сервера движкового
// конфига sing-box. Пустое поле = нога выключена.
type PoisonMarker struct {
	Name      string // подпись маркера для диагностики
	Server    string // точный server (пусто = любой)
	Port      int    // точный server_port (0 = любой; absent у tls-сервера трактуется как 853 — дефолт DoT sing-box)
	SNIExact  string // tls.server_name равен этой строке БЕЗ РЕГИСТРА (RFC 4343: DNS-имена case-insensitive)
	SNISuffix string // tls.server_name (lower) оканчивается на этот суффикс
}

// PoisonUpstreams — registry инцидентных подписей (hotfix3, поле 20.12;
// волна-13: +bare-IP маркер). Класс один: предъявленный SNI не покрыт
// сертификатом *.dot.dns.yandex.net → x509 hostname-mismatch каждого
// обмена → шторм health-проб. Граница реестра — «SNI-подписи + ОДИН
// точечный bare-IP»: маркеры 1-2 матчат по SNI-подписи (класс mismatch
// определим только по предъявленному имени), маркер 3 — единственное
// осознанное исключение БЕЗ SNI-требования: полевой факт 21.12 — голая
// форма 77.88.8.8:853 tls/dot без server_name кормит dial-флуд (sing-box
// дефолтит SNI в адрес сервера → тот же cert-mismatch), а feed-производный
// yandex-DoT на этом эндпоинте не имеет чистой SNI-формы вовсе —
// cert-валидная *.dot.dns.yandex.net не штормит, но остаётся unauthorized
// feed-DNS в dns-секции, куда ядам места нет. Поэтому маркер 3 точен на
// IP+порт (порт 853 — явно или дефолт tls/dot; тип не проверяется, как и
// у маркера 2). Порядок 1→2→3 сохраняет диагностическую гранулярность
// (3 поглощает 1-2 на этом IP — имя маркера в отчёте грубее, вырезание то
// же). Прочие адреса (1.1.1.1/cloudflare, ...) и {77.88.8.8:53 udp} не
// задеваются: без server_port у не-tls/dot сервера порт остаётся 0 —
// детектор не гадает.
var PoisonUpstreams = []PoisonMarker{
	// маркер 1 — ТОЧНАЯ полевая подпись: SNI dns.yandex.ru (сервер любой —
	// само имя не покрыто сертом яндекс-DoT-конечки в любом сочетании).
	// Сравнение БЕЗ РЕГИСТРА: RFC 4343 — фид-вариант DNS.YANDEX.RU не
	// обходит маркер (волна-13).
	{Name: "yandex-sni-dns.yandex.ru", SNIExact: "dns.yandex.ru"},
	// маркер 2 — семейство неверного SNI на яндекс-DoT-конечке: сервер
	// 77.88.8.8:853 с SNI вида *.dot.dns.yandex.ru (верный домен серта —
	// *.dot.dns.yandex.NET; любое .ru-семейство = тот же mismatch).
	{Name: "yandex-dot-853-wrong-sni", Server: "77.88.8.8", Port: 853, SNISuffix: ".dot.dns.yandex.ru"},
	// маркер 3 (волна-13) — bare-IP 77.88.8.8:853, SNI любой/отсутствует:
	// см. границу реестра выше.
	{Name: "yandex-dot-853-bare-ip", Server: "77.88.8.8", Port: 853},
}

// poisonDNSHit — матчит ОДИН dns-сервер движкового конфига (map-форма из
// json.Unmarshal) против registry. Возвращает первый сработавший маркер или
// nil (чистый сервер). Unknown/чужие формы полей трактоваются как «ноги
// выключены» — детектор не гадает, он матчит точные подписи.
func poisonDNSHit(entry map[string]any) *PoisonMarker {
	server, _ := entry["server"].(string)
	port := 0
	switch p := entry["server_port"].(type) {
	case float64:
		port = int(p)
	}
	typ, _ := entry["type"].(string)
	if port == 0 && (typ == "tls" || typ == "dot") {
		port = 853 // дефолт DoT sing-box: server_port может отсутствовать
	}
	var sni string
	if tls, ok := entry["tls"].(map[string]any); ok {
		sni, _ = tls["server_name"].(string)
	}
	if sni == "" { // плоская легаси-форма записи tls-опций
		sni, _ = entry["tls_server_name"].(string)
	}
	for i := range PoisonUpstreams {
		mk := &PoisonUpstreams[i]
		if mk.Server != "" && server != mk.Server {
			continue
		}
		if mk.Port != 0 && port != mk.Port {
			continue
		}
		// SNIExact без регистра (RFC 4343): dns.Yandex.Ru == dns.yandex.ru
		if mk.SNIExact != "" && !strings.EqualFold(sni, mk.SNIExact) {
			continue
		}
		if mk.SNISuffix != "" {
			lo := strings.ToLower(sni)
			// суффикс-форма (*.dot.dns.yandex.ru-семейство) ИЛИ голое имя
			// домена без субдомена (dot.dns.yandex.ru)
			if !strings.HasSuffix(lo, mk.SNISuffix) && lo != strings.TrimPrefix(mk.SNISuffix, ".") {
				continue
			}
		}
		return mk
	}
	return nil
}

// IsPoisonUpstream — публичный шов реестра PoisonUpstreams для потребителей
// вне policy (hotfix4: гвард state-load dns-health демона — апстримы,
// загружаемые демоном из своего стейта для health/probe/резолва, не должны
// нести инцидентные подписи; санитизация hotfix3 огородила рендер/пуш/
// подписку, но не собственный стейт демона). Семантика матчинга ТА ЖЕ, что
// у poisonDNSHit (единый источник правды — registry PoisonUpstreams, без
// перекодирования), форма — декларативный апстрим: server — адрес; port —
// фактический порт проб/резолва (dot-вызывающий передаёт EffPort(): 853 при
// незаданном — та же семантика DoT-дефолта; udp — 53; doh — 0, решают
// SNI-маркеры); sni — предъявленное TLS-имя ("" у udp). Возврат: (имя
// маркера, true) при попадании, ("", false) — чистый. Реестр не мутирует.
//
// Граница шва, честно (волна-15): doh-декларации — порт гварда = 0
// (URL-производный порт dial'а не восстанавливается) — маркеры с порт-ногой
// (2/3) doh-форму не видят, SNI-маркер 1 ловит. doh-формы (type https /
// proto doh) НЕ закрыты ни одним эшелоном — осознанный остаток за границей
// реестра (bare-IP точен на 853; ни санитайзер поверхностей записи, ни этот
// шов doh-форму на яд-IP без SNI не матчат). Закрывается осознанным
// расширением реестра (URL-форма в маркере) при полевом кейсе. Контракт
// шва (design F1):
// маркеры реестра выражаются тройкой server/port/sni — шов видит только эти
// ноги; новое поле PoisonMarker вне тройки красит пин состава
// TestPoisonRegistry_MarkersPinned и требует осознанного обновления шва
// (иначе новая нога молча не матчится через state-load гвард).
func IsPoisonUpstream(server string, port int, sni string) (string, bool) {
	// server_port строго float64: poisonDNSHit парсит JSON-форму (float64),
	// целочисленная форма порт не читает — шов обязан говорить на том же
	// языке, что движковый конфиг.
	entry := map[string]any{"server": server, "server_port": float64(port)}
	if sni != "" {
		entry["tls"] = map[string]any{"server_name": sni}
	}
	if mk := poisonDNSHit(entry); mk != nil {
		return mk.Name, true
	}
	return "", false
}

// DNSPoisonReport — отчёт санитизации: что вырезано и куда переназначено.
// Нулевой report = конфиг чист (байт-в-байт no-op санитайзера).
type DNSPoisonReport struct {
	Removed   []string // теги вырезанных poison-серверов
	FinalFrom string   // прежний dns.final (непуст = переназначался)
	FinalTo   string   // новый dns.final (первый чистый)
	DDR       bool     // route.default_domain_resolver переназначался
	Rules     bool     // dns.rules[].server переназначались
}

// Poisoned — был ли в конфиге poison (санитизация выполнялась или отказ).
func (r DNSPoisonReport) Poisoned() bool { return len(r.Removed) > 0 }

// LoudLines — громкие строки санитизации (формат аддендума-4 TL hotfix3).
func (r DNSPoisonReport) LoudLines() []string {
	var out []string
	for _, tg := range r.Removed {
		if tg != "" && tg == r.FinalFrom {
			out = append(out, fmt.Sprintf("poison upstream %q вырезан из dns-секции, dns.final → %q (шторм-профиль x509-mismatch)", tg, r.FinalTo))
			continue
		}
		out = append(out, fmt.Sprintf("poison upstream %q вырезан из dns-секции (шторм-профиль x509-mismatch)", tg))
	}
	if r.DDR {
		out = append(out, fmt.Sprintf("route.default_domain_resolver → %q (ссылка на вырезанный poison-тег)", r.FinalTo))
	}
	if r.Rules {
		out = append(out, fmt.Sprintf("dns.rules: server-ссылки на вырезанный poison-тег переназначены на %q", r.FinalTo))
	}
	return out
}

// SanitizeDNSPoison — инвариант над движковым конфигом sing-box (байты).
// Чистый конфиг возвращается БАЙТ-В-БАЙТ (санитайзер — no-op: гвард не смеет
// перекодировать чужой/операторский JSON без повода). Конфиг с poison
// перенормализуется (MarshalIndent 2 пробела — форма рендера kgate; пуш
// всё равно проходит sing-box check).
// Ошибка = dns-секция ЦЕЛИКОМ poisoned (чистого апстрима нет): шипить все-
// ядо = шторм без изменений — вызывающий обязан отменить пуш/рендер громко.
func SanitizeDNSPoison(b []byte) ([]byte, DNSPoisonReport, error) {
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		return b, DNSPoisonReport{}, fmt.Errorf("dns-инвариант: конфиг не парсится как JSON-объект: %w", err)
	}
	rep, err := sanitizeDNSPoisonMap(cfg)
	if err != nil {
		return b, rep, err
	}
	if !rep.Poisoned() {
		return b, rep, nil
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return b, rep, fmt.Errorf("dns-инвариант: перенормализация конфига: %w", err)
	}
	return append(out, '\n'), rep, nil
}

// sanitizeDNSPoisonMap — мутации инварианта над распарсенным конфигом
// (dns.servers/final, route.default_domain_resolver, dns.rules[].server).
// Конфиг без dns-секции/серверов — чистый no-op (инвариант не гадает).
func sanitizeDNSPoisonMap(cfg map[string]any) (DNSPoisonReport, error) {
	dns, _ := cfg["dns"].(map[string]any)
	if dns == nil {
		return DNSPoisonReport{}, nil
	}
	servers, _ := dns["servers"].([]any)
	if len(servers) == 0 {
		return DNSPoisonReport{}, nil
	}
	kept := make([]any, 0, len(servers))
	var removed []string
	removedSet := map[string]bool{}
	firstCleanTag := ""
	for _, sv := range servers {
		m, _ := sv.(map[string]any)
		tag, _ := m["tag"].(string)
		if poisonDNSHit(m) != nil {
			removed = append(removed, tag)
			if tag != "" {
				removedSet[tag] = true
			}
			continue
		}
		if firstCleanTag == "" && tag != "" {
			firstCleanTag = tag // ПЕРВЫЙ чистый по порядку декларации
		}
		kept = append(kept, sv)
	}
	rep := DNSPoisonReport{Removed: removed}
	if len(removed) == 0 {
		return rep, nil
	}
	if firstCleanTag == "" {
		return rep, fmt.Errorf("DNS-секция целиком poisoned (%s) — деплой отменён, движок не тронут (требуется ручная чистка yaml)", strings.Join(removed, ", "))
	}
	dns["servers"] = kept
	// dns.final на вырезанный тег → первый чистый
	if f, _ := dns["final"].(string); f != "" && removedSet[f] {
		rep.FinalFrom, rep.FinalTo = f, firstCleanTag
		dns["final"] = firstCleanTag
	}
	// route.default_domain_resolver: map{server} или строка-тег (форма
	// рендера rebuildDNSBlock) — ссылка на вырезанный тег недопустима
	// (sing-box check отвергает dangling dns-тег)
	if route, ok := cfg["route"].(map[string]any); ok {
		switch ddr := route["default_domain_resolver"].(type) {
		case map[string]any:
			if s, _ := ddr["server"].(string); removedSet[s] {
				ddr["server"] = firstCleanTag
				rep.DDR = true
			}
		case string:
			if removedSet[ddr] {
				route["default_domain_resolver"] = map[string]any{"server": firstCleanTag}
				rep.DDR = true
			}
		}
	}
	// dns.rules[].server — серверные ссылки правил (форма скелетов с
	// dns-правилами): висячая ссылка валит check
	if rules, ok := dns["rules"].([]any); ok {
		fixed := false
		for _, ru := range rules {
			rm, _ := ru.(map[string]any)
			if s, _ := rm["server"].(string); removedSet[s] {
				rm["server"] = firstCleanTag
				fixed = true
			}
		}
		rep.Rules = fixed
	}
	return rep, nil
}
