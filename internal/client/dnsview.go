package client

// dnsview.go — DNS-поверхности C4b (вишлист №4/№7, карточка 68a885ef):
//
//   kgate status dns     — dedicated chain-view (dns-in/слушает/detour/
//                          per-upstream/ndn/кэш/serve-stale + пины) из
//                          GET /api/v1/dns;
//   kgate dns list       — компактная таблица апстримов+пинов+health;
//   kgate dns probe X    — проба РЕАЛЬНОГО домена через текущую цепь
//                          (ndn-плечо всегда, dns-in туннельное — в detour);
//   kgate dns pin/unpin  — статическая A-запись через POST /api/v1/dns/hosts
//                          + фиксация в НОУТБУЧНУЮ декларацию (K7-B: тот же
//                          decl-дом, которым читают drift/deploy — иначе
//                          класс C1 «применилось тихо, deploy снесёт»).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"kgate/internal/decl"
	"kgate/internal/model"
)

// dnsViewReply — зеркало ответа GET /api/v1/dns (dns_state/dns_chain читает
// formatDNSChain как есть — те же ключи, что у /api/v1/status).
type dnsViewReply struct {
	DNSState string            `json:"dns_state"`
	DNSChain *cliDnsChain      `json:"dns_chain,omitempty"`
	Hosts    map[string]string `json:"hosts"`
}

// dnsFetch — GET /api/v1/dns без fatal-обёртки на транспорте: ошибка
// возвращается вызывающему (паттерн apiRaw), assert кода — на месте.
func dnsFetch(c *model.Config) (dnsViewReply, []byte, error) {
	b, code := api(c, "GET", "/api/v1/dns", nil)
	b = apiAssertOK(code, b)
	var rep dnsViewReply
	if err := json.Unmarshal(b, &rep); err != nil {
		return rep, b, fmt.Errorf("ответ /api/v1/dns не разобран (демон старше клиента?): %w", err)
	}
	return rep, b, nil
}

// DNSStatus — kgate status dns (позиция 1): только dns-блок, без общего
// статуса. rc всегда 0: наблюдение не вердикт (deepest-диагноз смотрит
// грамматикой dns_state сам).
func DNSStatus(c *model.Config) {
	rep, b, err := dnsFetch(c)
	if err != nil {
		fatal("status dns: %v", err)
	}
	fmt.Printf("=== dns (mTLS 200) ===\n")
	if blk := formatDNSChain(b); blk != "" {
		fmt.Println(blk)
	} else {
		fmt.Println("машина:   " + dash(rep.DNSState))
	}
	printDNSHosts(rep.Hosts)
}

// DNSList — kgate dns list (позиция 3): таблица апстримов+health, ndn-плечо,
// пины. Тот же GET /api/v1/dns — данные те же, рендер табличный.
func DNSList(c *model.Config) {
	rep, _, err := dnsFetch(c)
	if err != nil {
		fatal("dns list: %v", err)
	}
	fmt.Println("=== dns list ===")
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "АПСТРИМ\tПУТЬ\tСОСТОЯНИЕ\tP50\tКОЛЬЦО\tБЭКОФФ")
	if ch := rep.DNSChain; ch != nil {
		for _, u := range ch.Upstreams {
			p50 := "—"
			if u.P50Ms > 0 {
				p50 = fmt.Sprintf("%dms", u.P50Ms)
			}
			backoff := ""
			if u.Backoff > 0 {
				backoff = fmt.Sprintf("%dр", u.Backoff)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", u.ID, u.Detour, u.State, p50, dash(u.Loss), backoff)
		}
		if ch.Ndn.State == "degraded" {
			fmt.Fprintf(w, "ndn 127.0.0.1:53\t—\tdegraded\t%dms\t—\t—\n", ch.Ndn.P50Ms)
		}
	}
	w.Flush()
	if rep.DNSChain == nil {
		fmt.Println("машина:   " + dash(rep.DNSState) + " (chain-view нет — unmanaged/старый демон)")
	}
	printDNSHosts(rep.Hosts)
}

// printDNSHosts — пины декларации (static A-записи). Пусто = констатация,
// не аларм (по умолчанию статических записей нет).
func printDNSHosts(hosts map[string]string) {
	if len(hosts) == 0 {
		fmt.Println("пины:     нет (dns.hosts пусты — статических A-записей не задекларировано)")
		return
	}
	fmt.Printf("пины (dns.hosts, %d):\n", len(hosts))
	for _, k := range sortedKeys(hosts) {
		fmt.Printf("  %s → %s\n", k, hosts[k])
	}
}

// sortedKeys — детерминированный порядок ключей map-пинов (рендер в stdout).
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- probe (позиция 3: probe <домен> через текущую цепь) ----

// dnsProbeReplyCLI — зеркало dnsProbeReply демона.
type dnsProbeReplyCLI struct {
	Domain     string          `json:"domain"`
	DetourMode bool            `json:"detour_mode"`
	Ndn        dnsProbeLegCLI  `json:"ndn"`
	DnsIn      *dnsProbeLegCLI `json:"dns_in,omitempty"`
}

type dnsProbeLegCLI struct {
	Ok  bool     `json:"ok"`
	Ms  int64    `json:"ms"`
	IPs []string `json:"ips"`
	Err string   `json:"err,omitempty"`
}

// DNSProbe — kgate dns probe <домен>: обе ноги через цепь роутера, вердикт
// в stdout, rc = 0 пока живо ХОТЬ одно плечо (частичный отказ — диагноз,
// не авария; мёртвая вся цепь = rc 1 для скриптов/noc).
func DNSProbe(c *model.Config, domain string) int {
	q := url.QueryEscape(strings.TrimSpace(domain))
	b, code := api(c, "GET", "/api/v1/dns/probe?domain="+q, nil)
	b = apiAssertOK(code, b)
	var rep dnsProbeReplyCLI
	if err := json.Unmarshal(b, &rep); err != nil {
		fatal("dns probe: ответ не разобран (демон старше клиента?): %v", err)
	}
	fmt.Printf("=== dns probe %s ===\n", rep.Domain)
	printProbeLeg("ndn (LAN-цепь 127.0.0.1:53)", rep.Ndn)
	if rep.DnsIn != nil {
		printProbeLeg("dns-in (туннельное плечо DNS-TUN)", *rep.DnsIn)
	}
	if !rep.Ndn.Ok && (rep.DnsIn == nil || !rep.DnsIn.Ok) {
		fmt.Println("ИТОГ: цепь мертва — ни одно плечо не ответило")
		return 1
	}
	fmt.Println("ИТОГ: цепь отвечает")
	return 0
}

// printProbeLeg — одна нога пробы: ответившие A-записи или честная ошибка.
func printProbeLeg(name string, l dnsProbeLegCLI) {
	if !l.Ok {
		fmt.Printf("  %-34s FAIL %s\n", name+":", l.Err)
		return
	}
	ips := strings.Join(l.IPs, ", ")
	if ips == "" {
		ips = "(ответ без A-записей — NXDOMAIN/другой тип; transport жив)"
	}
	fmt.Printf("  %-34s %dms  %s\n", name+":", l.Ms, ips)
}

// ---- pin/unpin (позиция 3: pin host IP = static_a) ----

// DNSPin — kgate dns pin <host> <ip>: мутация ndm на роутере + фиксация в
// обе декларации (роутерную пишет демон, ноутбучную — этот adopt). rc 0.
func DNSPin(c *model.Config, host, ip string) int {
	return dnsHostsCall(c, host, ip, false)
}

// DNSUnpin — kgate dns unpin <host>: снятие статической записи (symmetries:
// тот же API, ip пуст = remove).
func DNSUnpin(c *model.Config, host string) int {
	return dnsHostsCall(c, host, "", true)
}

func dnsHostsCall(c *model.Config, host, ip string, remove bool) int {
	op := "pin"
	if remove {
		op = "unpin"
	}
	body, _ := json.Marshal(map[string]string{"host": host, "ip": ip})
	b, code := api(c, "POST", "/api/v1/dns/hosts", bytes.NewReader(body))
	b = apiAssertOK(code, b)
	fmt.Printf("=== dns %s %s ===\n", op, host)
	fmt.Println(pretty(b))
	// K7-B: ноутбучная декларация усыновляет то же значение (единый decl-дом).
	// Живая запись уже работает — отказ adopt НЕ роняет команду (дисциплина
	// persist_error), но громкий WARN в stderr.
	adoptDNSHostDecl(c, host, ip, remove, os.Stderr)
	return 0
}

// adoptDNSHostDecl — зеркальный setDeclAdopt для dns.hosts: adopt ТОЛЬКО на
// успешном ответе демона (тело уже прошло apiAssertOK), SourcePath пуст /
// decl-отказ = громкий WARN, drift будет показывать расхождение до правки.
func adoptDNSHostDecl(c *model.Config, host, ip string, remove bool, wErr io.Writer) {
	if c.SourcePath == "" {
		fmt.Fprintln(wErr, "[WARN] конфиг загружен не из файла (SourcePath пуст) — ноутбучную декларацию усыновить некуда; drift будет показывать расхождение, пока не перепишешь kgate.yaml руками")
		return
	}
	changed, err := decl.AdoptDNSHostLine(c.SourcePath, host, ip)
	if err != nil {
		fmt.Fprintf(wErr, "[WARN] ноутбучная декларация (%s) НЕ усыновлена: %v — живая запись уже стоит; правь %s руками или повтори после починки\n",
			c.SourcePath, err, c.SourcePath)
		return
	}
	if !changed {
		fmt.Printf("  декларация ноутбука (%s): уже задекларировано (без записи)\n", c.SourcePath)
		return
	}
	if remove {
		fmt.Printf("  декларация ноутбука (%s): dns.hosts %s снят — set/drift/deploy видят одно состояние\n", c.SourcePath, host)
		return
	}
	fmt.Printf("  декларация ноутбука (%s): dns.hosts %s → %s — set/drift/deploy видят одно значение\n", c.SourcePath, host, ip)
}
