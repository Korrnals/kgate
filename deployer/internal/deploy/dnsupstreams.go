// Declarative dns upstreams (kgate-015, bind-stage каскад-2): секция
// dns.upstreams применяется стадией DNSUpstreams() — полный структурный
// близнец dns.hosts (dnshosts.go): дельта в Go по живому running-config,
// исполнение только недостающих вербов, один save, детерминизм
// (model.OrderedUpstreams).
//
// Семейства вербов (truth table kgate-015; синтаксис ndm подтверждён полем
// 27.12 и CLI-мануалом KeeneticOS 3.8 NDM-2040 / Command Reference 4.1):
//   - udp: `ip name-server <ip>`;
//   - dot: `dns-proxy tls upstream <addr> [port] [sni …] [spki …]`;
//   - doh: `dns-proxy https upstream <url> [dnsm|json] [spki …]` (format —
//     позиционный токен, токена sni у https-верба нет).
//
// Ключ `on <iface>` в глобальные tls/https upstream НЕ рендерится: ndm
// 5.01.C отвергает форму (argument parse error[7405602], поле 16.12);
// поле On декларации парсится как probe-hint (см. model.DNSUpstream). Для
// doh sni в верб тоже не идёт (у https-верба нет токена sni — поле 27.12).
//
// Стадия ставит декларацию ДО первого раунда монитора (daemon стартует в
// стадии services): декларативная база в ndm раньше autonomous remediation.
// Syntax-отказ верба (error[7405602]-класс: argument parse error / system
// failed) — fail-loud: failures++ и честная строка консоли (ndmc отдаёт rc=0
// даже на invalid-вербах — verbal-поверхность ndmcVerbFailed).
package deploy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// parseUpstreamIDs — записи DNS-апстримов running-config в канонические ID
// (форма model.DNSUpstream.ID). Поле-парсер deploy-стадии; демоновский близнец
// — parseDNSUpstreamIDs (internal/daemon/dnshealth.go): при расхождении чинить
// ОБА в одном коммите (truth table едина). С волны D7 (F4) близнецы — на ТРОИХ:
// третий — purge-сканеры остатков/атрибуции (ndmLeftoverCount,
// checkPurgeCleanliness, isKgateRCLine через dnsProxyUpstreamScan); канон
// «близнецы в одном коммите» распространяется на всю тройку. Вызывается
// ТОЛЬКО на вычищенном от ANSI тексте (readState → StripANSI на стороне
// стадии). Принимает ОБЕ формы рендера dns-proxy (поле 27.12, KN-1810,
// 5.01.C): плоскую (старые прошивки/фикстуры) и блочную секцию dns-proxy;
// bare-паттерны tls/https матчатся только внутри секции dns-proxy,
// indented-строки чужих секций не ловятся. Bare `name-server <addr>` внутри
// блока (interface-форма, D7 F6) ловится индентированно в любой секции —
// тот же udp-класс, что `ip name-server` (purge знал форму всегда).
func parseUpstreamIDs(runCfg string) []string {
	var ids []string
	inDNSProxy := false
	for _, l := range strings.Split(runCfg, "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if t == "!" {
			inDNSProxy = false
			continue
		}
		f := strings.Fields(t)
		indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		if !indented {
			inDNSProxy = t == "dns-proxy"
			if inDNSProxy {
				continue
			}
		}
		// flat-паттерны (команда целиком) — на любой строке, как прежде
		// (волна-3: indented/trailing-comment ручные записи моста обязаны
		// находиться свипом); bare-токены блока — только в dns-proxy.
		switch {
		case len(f) >= 3 && f[0] == "ip" && f[1] == "name-server":
			ids = append(ids, "udp:"+f[2])
		case len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "tls" && f[2] == "upstream":
			port := "853" // undocumented-рендер без порта — дефолт RFC 7858
			if len(f) >= 5 {
				if _, err := strconv.Atoi(f[4]); err == nil {
					port = f[4]
				}
			}
			ids = append(ids, "dot:"+f[3]+":"+port)
		case len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "https" && f[2] == "upstream":
			ids = append(ids, "doh:"+f[3])
		case indented && len(f) >= 2 && f[0] == "name-server":
			// D7 F6: interface-форма `name-server <addr>` внутри блока —
			// udp-класс, паритет с purge-сканерами и daemon-близнецом
			ids = append(ids, "udp:"+f[1])
		case indented && inDNSProxy && len(f) >= 3 && f[0] == "tls" && f[1] == "upstream":
			port := "853"
			if len(f) >= 4 {
				if _, err := strconv.Atoi(f[3]); err == nil {
					port = f[3]
				}
			}
			ids = append(ids, "dot:"+f[2]+":"+port)
		case indented && inDNSProxy && len(f) >= 3 && f[0] == "https" && f[1] == "upstream":
			ids = append(ids, "doh:"+f[2])
		}
	}
	return ids
}

// scanBridgeHosts — hosts записей-мостов dns-in в running-config: parseUpstreamIDs
// (канонический парсер стадии) + гейт формы `udp:<host>:<DNSInboundPort>`.
// Структурное снятие осиротевшего моста (каскад волна-2 P3): host, валидный
// на apply и испорченный в декларации позже, декларационным вербом не
// снимается (dnsUpstreamsUnbindScript его пропускает) — свип находит ВСЕ
// :5354-записи независимо от декларации. Легаси-апстрим коллизии не имеет:
// его udp-server — голый IPv4 без порта (порт-форма у udp только у моста,
// порт 5354 зарезервирован стеком; чужая РУЧНАЯ name-server-запись на :5354
// будет снята — порт принадлежит мосту). Токен из running-config в sh-верб
// рендерится только после model.NdmVerbTokenOK и без двоеточий в host-части —
// defense-in-depth поверх доверия к рендеру ndm. Порядок — сортированный,
// дубликаты схлопнуты (детерминизм destroy-скрипта).
//
// Возврат: (hosts, skipped). Кандидаты :5354 (последний `:` — порт-сплит)
// считаются ДО барьера; skipped = кандидаты, ушедшие в skip из-за барьера,
// дедуплицированные ТОЙ ЖЕ seen-мапой, что и hosts (каскад волна-4: одна
// сломанная форма в N строках — один кандидат, счётчик советует ровно N
// рукопроверок). IPv6-форма хоста (двоеточие в host-части) skip-ается
// МОЛЧА — ndm-форма достижимости v6-записи не подтверждена
// ([unverified-hypothesis]), свип v4-формы не меняется; чтобы это не стало
// немым окном, destroy-стадия при skipped>0 кричит громкой строкой —
// НЕЗАВИСИМО от hosts (mixed-случай «часть снята, часть не свипается» тоже
// слышен) — и cleanliness-гейт :5354 внизу всё равно красит остаток.
func scanBridgeHosts(runCfg string) ([]string, int) {
	var hosts []string
	seen := map[string]bool{}
	skipped := 0
	for _, id := range parseUpstreamIDs(runCfg) {
		rest := strings.TrimPrefix(id, "udp:")
		if rest == id {
			continue // не udp-запись
		}
		i := strings.LastIndex(rest, ":")
		if i < 0 {
			continue // голый IPv4 — легаси-апстрим, не мост
		}
		host, port := rest[:i], rest[i+1:]
		if port != strconv.Itoa(model.DNSInboundPort) {
			continue
		}
		if !model.NdmVerbTokenOK(host) || strings.Contains(host, ":") {
			// барьер: токен с sh-живыми символами/двоеточиями не рендерится;
			// дедуп той же seen-мапой (без неё v6-дубль считался дважды)
			if !seen[host] {
				seen[host] = true
				skipped++
			}
			continue
		}
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	return hosts, skipped
}

// dnsBridgeSweepScript — destroy-скрипт структурного снятия мостов:
// `no ip name-server <host>:5354` на каждый найденный свипом host (no-форма
// идемпотентна); hosts приходят из scanBridgeHosts — уже за барьером.
func dnsBridgeSweepScript(hosts []string) string {
	var b strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&b, "ndmc -c '%s'\n", model.DNSInboundRemoveVerb(h))
	}
	b.WriteString("echo \"structural dns-in bridge sweep done\"\n")
	return b.String()
}

// DNSUpstreamsPlan — дельта: только недостающие bind-вербы. Сходимость — по
// каноническому ID в running-config (udp-форма не несёт хвоста, dot/doh-верб
// заменяет запись целиком — «расходящихся» форм нет, re-apply идемпотентен).
// Порядок — приоритет desc + порядок декларации (model.OrderedUpstreams):
// детерминированный план = честный diff в консоли.
//
// bridgeHost — адрес моста ndnproxy→dns-in (Config.DNSBridgeHost); обязателен
// в детур-режиме (ndm отвергает loopback-класс — см. model.DNSBridgeHost).
//
// DNS-TUN (детур-режим, тикет 0a756639): апстримы в ndm НЕ ставятся (их
// поверхность — dns-блок sing-box), plan = единственный верб-мост
// ndnproxy→dns-in; снятие легаси-записей — runtime remediation демона
// (dnshealth.remediateDetourLocked), destroy — unbind-скрипт.
func DNSUpstreamsPlan(runCfg string, ups []model.DNSUpstream, bridgeHost string) []dnsVerb {
	var plan []dnsVerb
	current := map[string]bool{}
	for _, id := range parseUpstreamIDs(runCfg) {
		current[id] = true
	}
	if model.DetourModeOf(ups) {
		bridge := model.DNSInboundID(bridgeHost)
		if current[bridge] {
			return nil // мост стоит — сходится
		}
		return []dnsVerb{{
			label: "dns-мост ndnproxy → sing-box dns-in (" + bridge + ")",
			cmd:   model.DNSInboundAddVerb(bridgeHost),
		}}
	}
	for _, up := range model.OrderedUpstreams(ups) {
		if current[up.ID()] {
			continue // уже сходится — ndmc-записи не будет
		}
		plan = append(plan, dnsVerb{
			label: fmt.Sprintf("dns-апстрим %s", up.ID()),
			cmd:   up.AddVerb(), // truth table kgate-015
		})
	}
	return plan
}

// DNSUpstreams — декларативная стадия dns.upstreams: дельта по живому
// running-config, только недостающие bind-вербы, один save (если было что
// писать). Вызывается сразу после DNSHosts() (структурный близнец).
func (r *Runner) DNSUpstreams() {
	fmt.Println("→ deploy: dns upstreams (declarative)")
	if err := r.c.DNS.Validate(); err != nil {
		r.fatal("конфиг dns: " + err.Error())
	}
	if !r.c.DNS.Managed() {
		fmt.Printf("  %s секция dns.upstreams пуста — апстримы ndnproxy не декларированы\n", r.mark(true))
		return
	}
	if r.dry {
		fmt.Printf("  %s dns.upstreams (dry-run: %d апстримов декларировано — план не считается, роутер не трогается)\n",
			r.mark(true), len(r.c.DNS.Upstreams))
		return
	}
	// адрес моста: обязателен в детур-режиме (fail-loud ДО чтения ndm —
	// невалидный host это класс-ошибка декларации, не поле)
	bridgeHost := ""
	if model.DetourModeOf(r.c.DNS.Upstreams) {
		h, err := r.c.DNSBridgeHost()
		if err != nil {
			r.fatal("конфиг dns: " + err.Error())
		}
		bridgeHost = h
	}
	out, ok := r.readStateValidated(`ndmc -c "show running-config"`)
	if !ok {
		r.failures++
		fmt.Printf("  %s чтение живого состояния (show running-config) не удалось за 3 попытки (2 ретрая, бэкофф 2s/4s; контент-гвард: маркер NDMC_RC, rc=0, сигнатура ошибки, конфиг-форма) — план на нечитаемом состоянии запрещён (полный дельта-apply на клине = ложный зелёный), транспорт или ndmc перегружены\n", r.mark(false))
		return
	}
	plan := DNSUpstreamsPlan(policy.StripANSI(out), r.c.DNS.Upstreams, bridgeHost)
	if len(plan) == 0 {
		fmt.Printf("  %s состояние сходится — ndmc-записей не было (no-op, flash не тронут)\n", r.mark(true))
		return
	}
	applied := 0
	for _, v := range plan {
		vo, err := r.ssh.run(`ndmc -c '` + v.cmd + `'`)
		if err != nil || ndmcVerbFailed(vo) {
			r.failures++
			fmt.Printf("  %s %s: верб отклонён ndm (rc/verbal; parse error[7405602]-класс = форма не принята устройством): %v %q\n", r.mark(false), v.label, err, strings.TrimSpace(vo))
			continue
		}
		applied++
		fmt.Printf("  %s %s\n", r.mark(true), v.label)
	}
	if applied == 0 {
		return // все вербы провалились — save бессмысленен
	}
	if so, err := r.ssh.run(`ndmc -c "system configuration save"`); err != nil || ndmcSaveFailed(so) {
		r.failures++
		fmt.Printf("  %s system configuration save — dns-апстримы НЕ зафиксированы (воскреснут при ребуте)\n", r.mark(false))
	}
}
