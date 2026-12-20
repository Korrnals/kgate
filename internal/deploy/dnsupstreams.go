// Declarative dns upstreams (kgate-015, bind-stage каскад-2): секция
// dns.upstreams применяется стадией DNSUpstreams() — полный структурный
// близнец dns.hosts (dnshosts.go): дельта в Go по живому running-config,
// исполнение только недостающих вербов, один save, детерминизм
// (model.OrderedUpstreams).
//
// Семейства вербов (truth table kgate-015, CLI 5.0 Ultra разд. 3.23.9–3.23.13):
//   - udp: `ip name-server <ip>`;
//   - dot: `dns-proxy tls upstream <addr> <port> [sni …] [spki …]`;
//   - doh: `dns-proxy https upstream <url> [format …] …`.
//
// Ключ `on <iface>` в глобальные tls/https upstream НЕ рендерится: ndm
// 5.01.C отвергает форму (argument parse error[7405602], поле 16.12);
// поле On декларации парсится как probe-hint (см. model.DNSUpstream).
//
// Стадия ставит декларацию ДО первого раунда монитора (daemon стартует в
// стадии services): декларативная база в ndm раньше autonomous remediation.
// Syntax-отказ верба (error[7405602]-класс: argument parse error / system
// failed) — fail-loud: failures++ и честная строка консоли (ndmc отдаёт rc=0
// даже на invalid-вербах — verbal-поверхность ndmcVerbFailed).
package deploy

import (
	"fmt"
	"strconv"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// parseUpstreamIDs — записи DNS-апстримов running-config в канонические ID
// (форма model.DNSUpstream.ID). Поле-парсер deploy-стадии; демоновский близнец
// — parseDNSUpstreamIDs (internal/daemon/dnshealth.go): при расхождении чинить
// ОБА в одном коммите (truth table единa). Вызывается ТОЛЬКО на вычищенном от
// ANSI тексте (readState → StripANSI на стороне стадии); якорение — Fields по
// строке, indented строки других секций отфильтрованы точным сравнением f[0].
func parseUpstreamIDs(runCfg string) []string {
	var ids []string
	for _, l := range strings.Split(runCfg, "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) < 3 {
			continue
		}
		switch {
		case f[0] == "ip" && f[1] == "name-server":
			ids = append(ids, "udp:"+f[2])
		case f[0] == "dns-proxy" && f[1] == "tls" && f[2] == "upstream" && len(f) >= 4:
			port := "853" // undocumented-рендер без порта — дефолт RFC 7858
			if len(f) >= 5 {
				if _, err := strconv.Atoi(f[4]); err == nil {
					port = f[4]
				}
			}
			ids = append(ids, "dot:"+f[3]+":"+port)
		case f[0] == "dns-proxy" && f[1] == "https" && f[2] == "upstream" && len(f) >= 4:
			ids = append(ids, "doh:"+f[3])
		}
	}
	return ids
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
	out, ok := r.readState(`ndmc -c "show running-config"`)
	if !ok {
		r.failures++
		fmt.Printf("  %s чтение живого состояния (show running-config): не удалось за 3 попытки — транспорт или ndmc перегружены\n", r.mark(false))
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
