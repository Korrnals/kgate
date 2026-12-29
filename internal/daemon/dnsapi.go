package daemon

// dnsapi.go — DNS-наблюдаемость и dns-hosts-пин поверх mTLS API (волна C C4b,
// вишлист №4/№7, карточка 68a885ef: ночные DNS-операции = правки yaml +
// deploy + ssh-nslookup). Три verb'а:
//
//   GET  /api/v1/dns        — chain-view + listen + кэш + пины декларации.
//                             Наблюдение: ВСЁ из кэша мониторов/декларации —
//                             контракт b83f0d40 (ноль живых iptables/ndm/
//                             socket-проб в момент вызова; протухший кэш
//                             честно помечен stale-маркером, не ретушируется).
//   GET  /api/v1/dns/probe  — операторская проба РЕАЛЬНОГО домена через
//                             текущую цепь: ndnproxy 127.0.0.1:53 (весь LAN-
//                             путь: фильтр→апстримы) всегда; dns-in
//                             bridge:5354 (туннельное плечо DNS-TUN) в
//                             detour-режиме. ЯВНАЯ проба по запросу —
//                             прецедент doctor dnsChecks (kgate-015);
//                             контракт b83f0d40 связывает status(), не
//                             пробные команды.
//   POST /api/v1/dns/hosts  — pin/unpin статической A-записи: ndmc
//                             `ip host <fqdn> <ip4>` / `no ip host <fqdn>`
//                             (truth table 12.11, deploy/dnshosts.go) через
//                             ndm-seam (PTY-класс + breaker) + policySave +
//                             фиксация в декларации (decl.AdoptDNSHostLine —
//                             единый дом K7-B) + in-memory зеркало (память
//                             после диска, дисциплина ru-cred-sync). Тот же
//                             mutation-circle guard, что у toggle/policy set.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"kgate/internal/decl"
	"kgate/internal/dnsprobe"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// dnsProbeQueryFn — сеам пробы (прод = dnsprobe.ProbeUDPQuery; тесты
// подменяют — ноль сокетов, детерминированные ноги; прецедент fetchExitIPFn).
var dnsProbeQueryFn = dnsprobe.ProbeUDPQuery

// registerDNSHandlers — монтажная поверхность dnsapi (паттерн registerPolicyHandlers).
func (d *Daemon) registerDNSHandlers(mux *http.ServeMux, logger func(string)) {
	mux.HandleFunc("/api/v1/dns", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(d.dnsView(time.Now()))
	})
	mux.HandleFunc("/api/v1/dns/probe", func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		if !model.ValidEntryToken(domain) {
			http.Error(w, fmt.Sprintf("domain: пусто или вне hostname-токен-барьера (буквы/цифры/./-, ≤253): %q", domain), 400)
			return
		}
		json.NewEncoder(w).Encode(d.dnsProbe(domain))
	})
	mux.Handle("/api/v1/dns/hosts", postOnly(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Host   string `json:"host"`
			IP     string `json:"ip"` // "" = unpin
			Remove bool   `json:"remove"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "тело: json {host, ip | remove:true}", 400)
			return
		}
		host := strings.ToLower(strings.TrimSpace(in.Host))
		if !model.ValidEntryToken(host) {
			http.Error(w, "host: пусто или вне hostname-токен-барьера: "+host, 400)
			return
		}
		ip := strings.TrimSpace(in.IP)
		remove := in.Remove || ip == ""
		if remove {
			// A29 (круг 13): снятие нормализует ip — иначе {remove:true,
			// ip:"…"} (прямый API-контур; клиент DNSUnpin пустоту шлёт
			// всегда) проходил в decl-адопт с значением и ВОСКРЕШАЛ запись
			// в декларации после ndm-снятия (тихий re-bind на след.
			// деплое). Память/диск/ndm сходятся на «пусто = removal».
			ip = ""
		}
		// C16 A11 (круг 12, security F-3-класс): граница единого барьера
		// dns.hosts — pin требует dnsFqdnOK (точку), как Config.Validate и
		// dnsUnbindScript; dotless-pin писал бы осиротевший redirect,
		// который destroy не снимает, а следующий deploy краснеет на
		// Validate. Унификация на месте 400 (до мутационного круга), твин —
		// decl.AdoptDNSHostLine (writer) + TestDNSHostWriterValidatorTwin_C16.
		// Снятие (remove/unpin) dotless-наследия остаётся легальным —
		// cleanup пре-фиксных записей той же ручкой.
		if !remove && !model.DNSFqdnOK(host) {
			http.Error(w, "host: dns.hosts требует fqdn с точкой (тот же барьер, что валидация и destroy-unbind; снятие dotless-наследия — remove/unpin — легально): "+host, 400)
			return
		}
		if !remove {
			p := net.ParseIP(ip)
			if p == nil || p.To4() == nil {
				http.Error(w, "ip: не IPv4-литерал — dns.hosts несёт IPv4 (ndm `ip host`)", 400)
				return
			}
			ip = p.To4().String()
		}
		rep, err := d.dnsHostsSet(logger, host, ip, remove)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(rep)
	}))
}

// dnsViewReply — ответ GET /api/v1/dns: те же ключи dns_state/dns_chain, что
// у /api/v1/status (клиентский formatDNSChain читает оба без ветвления),
// плюс hosts — статические A-записи из декларации (сортировка ключей —
// детерминизм, дисциплина deploy/dnshosts.go).
type dnsViewReply struct {
	DNSState string            `json:"dns_state"`
	DNSChain *dnsChainView     `json:"dns_chain,omitempty"`
	Hosts    map[string]string `json:"hosts"`
}

// dnsView — сборка ответа наблюдения. Кэш мониторов + декларация; ноль
// живых проб (b83f0d40).
func (d *Daemon) dnsView(now time.Time) dnsViewReply {
	state, chain := d.dnsStateAndChain(now)
	hosts := make(map[string]string, len(d.cfg.DNS.Hosts))
	for k, v := range d.cfg.DNS.Hosts {
		hosts[k] = v
	}
	return dnsViewReply{DNSState: state, DNSChain: chain, Hosts: hosts}
}

// dnsProbeLeg — результат одной ноги пробы (ok=false при любой ошибке;
// Err — поверхность для оператора, IPs — разобранные A-ответы).
type dnsProbeLeg struct {
	Ok  bool     `json:"ok"`
	Ms  int64    `json:"ms"`
	IPs []string `json:"ips"`
	Err string   `json:"err,omitempty"`
}

// dnsProbeReply — ответ GET /api/v1/dns/probe. Обе ноги независимы: частичный
// отказ ноги = 200 с Err (это и есть диагноз), не 500. DnsIn nil = detour-режима
// нет (плеча не существует — omit, не пустышка).
type dnsProbeReply struct {
	Domain     string       `json:"domain"`
	DetourMode bool         `json:"detour_mode"`
	Ndn        dnsProbeLeg  `json:"ndn"`
	DnsIn      *dnsProbeLeg `json:"dns_in,omitempty"`
}

// dnsProbeTimeout — потолок одной ноги пробы: декларированный health.timeout,
// но не выше 5s (две ноги идут подряд; клиентский HTTP-бюджет 30s — полевой
// протокол не должен висеть дольше минуты на мёртвой цепи).
func (d *Daemon) dnsProbeTimeout() time.Duration {
	_, timeout, _ := d.cfg.DNS.Health.Params()
	if timeout <= 0 || timeout > 5*time.Second {
		return 5 * time.Second
	}
	return timeout
}

// dnsProbe — операторская проба домена через текущую цепь. UDP-датаграмма
// с РЕАЛЬНЫМ именем (не canary: интересует сам ответ), ID/QR-сверка ответа
// (dnsprobe.ProbeUDPQuery), A-записи разбираются честным парсером.
func (d *Daemon) dnsProbe(domain string) dnsProbeReply {
	rep := dnsProbeReply{Domain: domain, DetourMode: d.cfg.DNS.DetourMode()}
	timeout := d.dnsProbeTimeout()
	// Нога ndnproxy 127.0.0.1:53 — весь LAN-путь (перехват → фильтр →
	// апстримы). Прямо из процесса демона — та же анти-петля, что у
	// health-монитора (OUTPUT SBREDIRECT матчит только 127.0.0.1 dport 53
	// с OUR source-port исключением; внешний dst не матчится — dnsprobe.go).
	ms, ips, err := dnsProbeQueryFn("127.0.0.1:53", domain, timeout)
	rep.Ndn = legOf(ms, ips, err)
	if !rep.DetourMode {
		return rep
	}
	// Нога dns-in bridge:5354 — туннельное плечо DNS-TUN. Мост не разрешён
	// из декларации — честная Err-нога (не omit: detour заявлен, плечо
	// обязано быть измерено).
	leg := &dnsProbeLeg{}
	bridge, berr := d.cfg.DNSBridgeHost()
	if berr != nil {
		leg.Err = "мост ndnproxy→dns-in не разрешён из декларации: " + berr.Error()
		rep.DnsIn = leg
		return rep
	}
	ms, ips, err = dnsProbeQueryFn(model.DNSInboundAddr(bridge), domain, timeout)
	*leg = legOf(ms, ips, err)
	rep.DnsIn = leg
	return rep
}

// legOf — проекция исхода пробы в dnsProbeLeg.
func legOf(ms time.Duration, ips []string, err error) dnsProbeLeg {
	leg := dnsProbeLeg{Ms: ms.Milliseconds(), IPs: ips}
	if err != nil {
		leg.Err = err.Error()
		return leg
	}
	leg.Ok = true
	return leg
}

// dnsHostCurrent — живое значение статической host-записи из running-config.
// Грамматика — единый дом decl.ParseHostRecords (шов F1, ADR-0006 Phase 1):
// локальная копия regex здесь была третьей в репо (после deploy-алиаса и
// decl-источника) и называла пин-тест против дрейфа, которого не
// существовало — убрана фиксом W10 quality П2-1; decl уже в графе импортов
// демона (policy_persist/policy_osc), нулевой рост зависимостей. Топ-level
// `ip host <fqdn> <ip4>`; indented `host <mac> policy` внутри ip hotspot —
// ДРУГОЙ парсер (policy.ParseHotspotBindings), якорь ^ его не берёт.
func dnsHostCurrent(runCfg, host string) string {
	records := decl.ParseHostRecords(runCfg)
	if ip, ok := records[host]; ok {
		return ip
	}
	// case-fold-ветка — поведение прежнего EqualFold-цикла по regex-матчам;
	// обход по отсортированным ключам — детерминизм (map-порядок в
	// потенциально дупличном по регистру конфиге не рондерит вердикт):
	// exact-match приоритет, иначе EqualFold по наименьшему ключу. Полный
	// контракт коллизий (last-wins дублей в decl, byte-lexicographic
	// минимальный ключ здесь) запинен кругом 11 (quality Q11-P2-2/design
	// F-7): TestDNSHostCurrentCollisionContract_C15 + комментарий
	// ParseHostRecords, internal/decl/dnshostplan.go.
	names := make([]string, 0, len(records))
	for fqdn := range records {
		names = append(names, fqdn)
	}
	sort.Strings(names)
	for _, fqdn := range names {
		if strings.EqualFold(fqdn, host) {
			return records[fqdn]
		}
	}
	return ""
}

// dnsHostsSet — pin/unpin статической A-записи. Порядок: live-чтение
// running-config (ndm-seam: PTY-класс + breaker — операторский verb, живой
// show здесь легален, прецедент policy set hotspotTable) → идемпотентность
// (уже та же запись — ноль вербов) → verb → save → фиксация декларации
// (диск до памяти). Провал фиксации НЕ откатывает применённый верб — живая
// запись уже работает; persist_error громко (дисциплина policy_persist).
func (d *Daemon) dnsHostsSet(logger func(string), host, ip string, remove bool) (map[string]any, error) {
	op := "pin"
	if remove {
		op = "unpin"
	}
	// mutation-circle guard (§4): pin — мутация ndm; вторая мутация при
	// открытом круге (deploy/toggle/policy set) = отказ до мутаций.
	if !d.beginMutationCircle() {
		logger("dns hosts: ОТКАЗАН — открыт другой круг мутации (deploy-окно или предыдущий круг не завершён)")
		return nil, fmt.Errorf("dns hosts отложен: открыт другой круг мутации (deploy на роутере или предыдущий toggle/policy set ещё идёт); повтори после завершения")
	}
	defer d.endMutationCircle()

	out := map[string]any{"host": host, "op": op}
	if !remove {
		out["ip"] = ip
	}
	// live-состояние записи для идемпотентности
	runCfg := policy.StripANSI(d.ndm("show running-config"))
	if ndmExecFailed(runCfg) {
		return nil, fmt.Errorf("ndmc не ответил на show running-config — живое состояние записи не проверить, verb не посылается (breaker/budget): %s", firstLine(runCfg))
	}
	cur := dnsHostCurrent(runCfg, host)
	if remove && cur == "" {
		// C18 P2-1 (product-edge, круг 14): записи может не быть в
		// running-config, но она ещё живёт в декларации (kgate.yaml) —
		// ручной `no ip host` на роутере, сброс ndm, оборванный деплой.
		// Ранний return ДО adopt оставлял декларацию нетронутой: unpin
		// отвечал already:true, а следующий деплой ТИХО re-bind-ил снятый
		// redirect. Легально пропускать только ndm-верб и policySave;
		// декларация+память сходятся обычным путём (writer
		// decl.AdoptDNSHostLine честно no-опит на отсутствующей записи).
		out["ndmc"] = "(записи нет в running-config — ndmc-вербов не было; декларация и память сверяются)"
		out["already"] = true
		out["save"] = ""
	} else if !remove && cur == ip {
		out["ndmc"] = "(уже та же A-запись — ndmc-вербов не было)"
		out["already"] = true
	} else {
		verb := fmt.Sprintf("ip host %s %s", host, ip)
		if remove {
			verb = fmt.Sprintf("no ip host %s", host)
		}
		if err := d.policyBind(verb); err != nil {
			logger("dns hosts: " + err.Error())
			return nil, err // ndmc отклонил — HTTP 500 с ndm-поверхностью (wave-2 F7)
		}
		out["verb"] = verb
		out["ndmc"] = "принят"
		out["save"] = d.policySave()
		logger(fmt.Sprintf("dns hosts: %s — verb %q исполнен", op, out["verb"]))
	}
	// фиксация в декларацию (единый дом K7-B) + in-memory зеркало.
	// Отказ — persist_error, не откат верба (живая запись уже работает).
	out["declaration"] = d.adoptDNSHostIntoYaml(host, ip, remove)
	if s := out["declaration"].(string); strings.HasPrefix(s, "ОШИБКА") {
		out["persist_error"] = "фиксация декларации не удалась — " + strings.TrimPrefix(s, "ОШИБКА: ")
	}
	return out, nil
}

// adoptDNSHostIntoYaml — фиксация пина в роутерный kgate.yaml (SourcePath
// демона) + память после диска. ip == "" = снятие строки.
func (d *Daemon) adoptDNSHostIntoYaml(host, ip string, remove bool) string {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return "пропущено: локальный yaml не задан (SourcePath пуст)"
	}
	changed, err := decl.AdoptDNSHostLine(d.cfg.SourcePath, host, ip)
	if err != nil {
		return "ОШИБКА: " + err.Error()
	}
	if remove {
		delete(d.cfg.DNS.Hosts, host) // память после диска
		if !changed {
			return "kgate.yaml: записи не было (без записи)"
		}
		return "kgate.yaml: строка " + host + " снята"
	}
	if d.cfg.DNS.Hosts == nil {
		d.cfg.DNS.Hosts = map[string]string{}
	}
	d.cfg.DNS.Hosts[host] = ip
	if !changed {
		return "kgate.yaml: уже задекларировано (без записи)"
	}
	return "kgate.yaml: dns.hosts " + host + " → " + ip
}

// sortedDNSHosts не нужен: encoding/json сортирует ключи map при маршале —
// детерминизм ответа /api/v1/dns держится без сортировки на нашей стороне.
