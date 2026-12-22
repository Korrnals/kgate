package daemon

// dns_blocklist — DNS-BLOCKLIST рекламных/трекер-доменов (v1.18.7, фича
// a9efe4be: Яндекс ТВ Станция — эфирная реклама, advid, счётчики).
//
// МЕХАНИКА (движок sing-box 1.14.10): dns-правило `action: predefined`
// с `rcode: 3` (NXDOMAIN) по `domain_suffix` из декларации dns.blocklist —
// резолв блок-домена движок отвечает NXDOMAIN, до апстримов запрос не доходит.
// Правило ставится ПЕРВЫМ в dns.rules — блок не зависит ни от failover
// (dns_failover.go меняет только servers), ни от выбора апстрима.
//
// РЕНДЕР — ПАТТЕРН SKEL-АУГМЕНТАЦИИ (как ru-exit outbound/pin, верхняя
// поверхность tunTick, без ряби сигнатур configgen): augmentDNSBlocklist
// вычищает свои прошлые артефакты (правила action: predefined — единственный
// эмиттер kgate), затем при непустом списке ставит свежее правило; идемпотентно
// по контенту. OFF/пусто — чистый рендер без списка (roundtrip-класс: снятие
// = ререндер без правила). Файл читается на КАЖДЫЙ рендер — правка include-
// файла доезжает следующим тиком без рестарта.
//
// ВАЛИДАЦИЯ: форма домена — модель (Config.Validate, fail-loud на старте);
// мусор из include-файла — вычёркивается при рендере с громкой строкой
// (fail-closed по классу «молча не рендерим неверное»: отказ одного домена
// не валит весь рендер, но и не проходит молча).
//
// ГРОМКИЕ СТРОКИ: «DNS-BLOCKLIST: применён (N доменов)» при первом
// включении/смене списка, «DNS-BLOCKLIST: снят» при выключении. Состояние
// счётчика — в памяти демона (dnsBL), в статус уходит «blocklist=N».
//
// Секретов нет: домены — не секрет (публичные формы рекламы/счётчиков).

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
)

// dnsBLRuleAction — маркер-класс правила блок-листа в dns.rules движка
// (единственный эмиттер — augmentDNSBlocklist; по нему же чистка при снятии).
const dnsBLRuleAction = "predefined"

// dnsBLMaxDomains — защитный потолок размера списка (include-файл на
// сотни тысяч строк не должен рвать тик); разумный блок-лист рекламы —
// тысячи записей.
const dnsBLMaxDomains = 50000

// dnsBL — состояние громких строк/счётчика статуса (в памяти, без файла).
// Писатель — dnsBlocklistTick (под tickMu через tunTick), читатель — статус.
type dnsBLState struct {
	mu        sync.Mutex
	announced bool // «применён» уже громко сказан (и для какого счётчика)
	lastN     int
}

// dnsBlocklistTokenRE — дубль формы модели (регэксп живёт там же; здесь —
// только рантайм-проверка include-строк, чтобы не тянуть модель в логику).
var dnsBLTokenRE = regexp.MustCompile(`^(\+\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// dnsBlocklistDomains — декларация + include-файл → валидные домены для
// рендера (nil = блок-лист выключен или пуст). Мусор из файла вычёркивается
// с громкой строкой (fail-closed по домену, не по всему рендеру).
func (d *Daemon) dnsBlocklistDomains(logger func(string)) []string {
	bl := d.cfg.DNS.Blocklist
	if !bl.Enabled {
		return nil
	}
	doms := make([]string, 0, len(bl.Domains)+16)
	for _, dm := range bl.Domains {
		if dnsBLTokenRE.MatchString(strings.ToLower(strings.TrimSpace(dm))) {
			doms = append(doms, strings.ToLower(strings.TrimSpace(dm)))
		} else {
			d.ksWarnOnce(logger, "dns-bl:token:"+dm, "DNS-BLOCKLIST: FAIL-LOUD: домен "+fmt.Sprintf("%q", dm)+" не похож на домен — вычеркнут (форма: буквы/цифры/точки/дефисы, опционально \"+.\")")
		}
	}
	if f := strings.TrimSpace(bl.File); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			d.ksWarnOnce(logger, "dns-bl:file", "DNS-BLOCKLIST: FAIL-LOUD: include-файл не читается ("+err.Error()+") — блок-лист рендерится без него; файл доедет следующим тиком после появления")
		} else {
			for _, ln := range strings.Split(string(b), "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" || strings.HasPrefix(ln, "#") {
					continue
				}
				ln = strings.ToLower(ln)
				if !dnsBLTokenRE.MatchString(ln) {
					d.ksWarnOnce(logger, "dns-bl:file-line:"+ln, "DNS-BLOCKLIST: FAIL-LOUD: строка include-файла "+fmt.Sprintf("%q", ln)+" не похожа на домен — вычеркнута")
					continue
				}
				doms = append(doms, ln)
			}
		}
	}
	if len(doms) > dnsBLMaxDomains {
		d.ksWarnOnce(logger, "dns-bl:cap", fmt.Sprintf("DNS-BLOCKLIST: FAIL-LOUD: %d доменов сверх потолка %d — отрезаны (защита тика)", len(doms)-dnsBLMaxDomains, dnsBLMaxDomains))
		doms = doms[:dnsBLMaxDomains]
	}
	return doms
}

// dnsBlocklistTick — громкие строки применён/снят по факту состояния
// (вызывается из tunTick рядом с рендером dns-блока). Возвращает факт
// смены состояния: включение/выключение/смена списка — СОДЕРЖАТЕЛЬНОЕ
// изменение (владельческое намерение), dns-only-дефер тика его не гасит
// (контракт «выкл — ререндер без списка», класс roundtrip-рендера).
func (d *Daemon) dnsBlocklistTick(domains []string, logger func(string)) bool {
	if d.dnsBL == nil {
		d.dnsBL = &dnsBLState{} // ленивая инициализация (тик может быть первым)
	}
	enabled := d.cfg.DNS.Blocklist.Enabled
	n := len(domains)
	d.dnsBL.mu.Lock()
	defer d.dnsBL.mu.Unlock()
	changed := false
	switch {
	case !enabled:
		if d.dnsBL.announced {
			d.dnsBL.announced = false
			d.dnsBL.lastN = 0
			changed = true
			if logger != nil {
				logger("DNS-BLOCKLIST: снят")
			}
		}
	case n > 0 && (!d.dnsBL.announced || d.dnsBL.lastN != n):
		d.dnsBL.announced = true
		d.dnsBL.lastN = n
		changed = true
		if logger != nil {
			logger(fmt.Sprintf("DNS-BLOCKLIST: применён (%d %s)", n, dnsBLDomainPlural(n)))
		}
	}
	return changed
}

// dnsBlocklistCount — счётчик для статуса (последний применённый список;
// 0 = выключен/пуст).
func (d *Daemon) dnsBlocklistCount() int {
	if d.dnsBL == nil || !d.cfg.DNS.Blocklist.Enabled {
		return 0
	}
	d.dnsBL.mu.Lock()
	defer d.dnsBL.mu.Unlock()
	if !d.dnsBL.announced {
		return 0
	}
	return d.dnsBL.lastN
}

// dnsBLDomainPlural — русская plural-форма «домен» (1 домен / 2-4 домена /
// 5+ доменов, исключения 11-14 — как ruProbePlural).
func dnsBLDomainPlural(n int) string {
	n10, n100 := n%10, n%100
	switch {
	case n10 == 1 && n100 != 11:
		return "домен"
	case n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14):
		return "домена"
	default:
		return "доменов"
	}
}

// augmentDNSBlocklist — injection NXDOMAIN-правила в dns.rules живого
// скелета (см. шапку). cur без dns — секция создаётся. Отказ разбора —
// fail-current: исходные байты + громкая строка.
func (d *Daemon) augmentDNSBlocklist(cur []byte, domains []string, logger func(string)) []byte {
	return augmentDNSBlocklistBytes(cur, domains, d.cfg.DNS.Blocklist.Declared(), logger)
}

// augmentDNSBlocklistBytes — ядро аугмента без демона (config lint, тикет
// 68a885ef п.3: lint рендерит ТОТ ЖЕ конвейер, что тик демона, офлайн).
func augmentDNSBlocklistBytes(cur []byte, domains []string, declared bool, logger func(string)) []byte {
	if len(domains) == 0 && !declared {
		return cur
	}
	var cfg map[string]any
	if err := json.Unmarshal(cur, &cfg); err != nil {
		if logger != nil {
			logger("DNS-BLOCKLIST: FAIL-LOUD: живой конфиг не разбирается (" + err.Error() + ") — правило блок-листа не рендерится")
		}
		return cur
	}
	dns, _ := cfg["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
	}
	rules, _ := dns["rules"].([]any)
	cleaned := make([]any, 0, len(rules)+1)
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if act, _ := m["action"].(string); act == dnsBLRuleAction {
			continue // артефакт прошлого рендера kgate — чистится всегда
		}
		cleaned = append(cleaned, r)
	}
	if len(domains) > 0 {
		rule := map[string]any{
			"domain_suffix": domains,
			"action":        dnsBLRuleAction,
			"rcode":         3, // NXDOMAIN
		}
		rules := make([]any, 0, len(cleaned)+1)
		rules = append(rules, rule)
		rules = append(rules, cleaned...)
		dns["rules"] = rules
	} else {
		dns["rules"] = cleaned // снятие: чистый рендер без нашего правила
		if len(dns["rules"].([]any)) == 0 {
			delete(dns, "rules")
		}
	}
	cfg["dns"] = dns
	return remarshalRU(cfg, cur, logger)
}
