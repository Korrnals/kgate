package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
)

// CONFIG LINT — roundtrip-гарантия рендера (wishlist №3, тикет 68a885ef п.3).
//
// КЛАСС БАГА: yaml-декларации дважды не доехали до роутерного конфига
// движка МОЛЧА (detour — DNS-апстримы рендерились direct вместо туннеля;
// mtu — tun-инбаунд откатывался на дефолт). Рендер — это цепочка
// rebuild-степов над скелетом (rebuildInbounds/rebuildDNSBlock/
// rebuildRouteRules/augmentDNSBlocklist): каждый шаг пересобирает свою
// секцию и молчаливая потеря поля в любом из них не ловится ничем —
// до момента «а почему у меня DNS мимо туннеля» в поле.
//
// LING ВТОРОЙ РАЗ ЭТОТ КЛАСС НЕ ПРОПУСТИТ: тот же конвейер, что у тика
// демона (augmentDNSBlocklistBytes → buildTunSingBoxConfigFull →
// finishRenderedConfig), исполняется офлайн над скелетом, и ДВЕ проверки
// сверяют результат:
//
//  1. ДЕКЛАРАЦИОННОЕ ПОКРЫТИЕ — каждое поле yaml-декларации, за которое
//     отвечает рендер (tun.mtu; dns.upstreams[]: server/port/sni/spki/
//     detour; dns.blocklist.domains), ищется в отрендеренном конфиге по
//     своему месту: нет = ПОТЕРЯНО, значение другое = ИЗМЕНЕНО.
//  2. ОБХОД СКЕЛЕТА — каждый лист скелета вне зон собственности рендера
//     (allow-list ниже) обязан дожить до выхода: нет = ПОТЕРЯНО, значение
//     другое = ИЗМЕНЕНО. Ловит будущие потери в секциях, которые рендер
//     «просто должен пронести» (outbounds, experimental, …).
//
// Матрица tun для рендера — СИНТЕТИЧЕСКИЙ lint-сегмент (split:off — без
// geo rule_set-требований к скелету): она нужна чтобы rebuildInbounds/
// rebuildRouteRules исполнялись ровно как в проде; политики устройств/
// сегментов требуют живой таблицы ndm и вне scope lint (их целостность
// держит демон на роутере). Скелет — живой config.json с роутера
// (--skeleton или daemon.singbox_config): рендер честно проверяется
// против реального входа, не против идеального шаблона.

// lintSyntheticCIDR4 — подсеть синтетического lint-сегмента. Не пересекается
// с tunInetAddress4 (10.54.1.1/30) — cross-check рендера проходит.
const lintSyntheticCIDR4 = "192.168.207.0/24"

// LintFinding — одна находка lint.
type LintFinding struct {
	Kind   string `json:"kind"`   // "lost" | "changed"
	Path   string `json:"path"`   // json-путь в конфиге движка (dot-нотация, массивы [i])
	Detail string `json:"detail"` // человекочитаемое: что задекларировано/было → что стало
}

// LintReport — итог lint-прогона.
type LintReport struct {
	Skeleton string        `json:"skeleton"` // источник скелета (для отчёта)
	Note     string        `json:"note"`     // что проверялось синтетически
	Checked  int           `json:"checked"`  // деклараций-проекций проверено
	Leaves   int           `json:"leaves"`   // листьев скелета сверено
	Findings []LintFinding `json:"findings,omitempty"`
}

// LintInput — вход lint: скелет + декларации yaml как есть, без
// health-фильтрации (lint проверяет, что ЗАДЕКЛАРИРОВАННОЕ рендерится);
// Upstreams — эффективное множество (декларация + ноги dns.fallback), как
// его подаёт CLI (носитель глаголов — internal/cli + internal/deployer, волна
// F Phase 2; до F2 — main.go) и как рендерит демон при живом туннеле.
type LintInput struct {
	Skeleton []byte
	// Upstreams — ЭФФЕКТИВНОЕ множество апстримов (декларация + синтетические
	// ноги dns.fallback, DNS.EffectiveUpstreams): тот же вход, из которого
	// демон рендерит dns-блок (healthyDNSUpstreams при живом туннеле).
	Upstreams         []model.DNSUpstream
	MTU               int
	BlocklistDomains  []string
	BlocklistDeclared bool
	BridgeHost        string // Config.DNSBridgeHost() — как отдаёт демон
	// PrivateThrows — декларация tun.private_throws (route-loop leg):
	// покрытие проверяется по рендеру; iface пина берётся НЕ от проб
	// (офлайн), а из самого скелета — round-trip живых bind_interface
	// артефактов, см. lintPipeline.
	PrivateThrows []string
}

// lintOwnedPaths — зоны собственности рендера (пересобираются by design):
// их содержимое сверяется декларационным покрытием, а не обходом скелета.
var lintOwnedPaths = []string{
	"inbounds",                 // rebuildInbounds: redirect-in снят by design, tun добавлен
	"dns.servers", "dns.final", // rebuildDNSBlock (kgate владеет dns-блоком)
	"dns.rules",                     // augmentDNSBlocklist (NXDOMAIN-правило)
	"route.rules",                   // rebuildRouteRules (гранулы матрицы)
	"route.default_domain_resolver", // rebuildDNSBlock: перенос на итоговый final
}

func lintPathOwned(path string) bool {
	for _, p := range lintOwnedPaths {
		if path == p || (len(path) > len(p) && path[:len(p)] == p && path[len(p)] == '.') {
			return true
		}
	}
	return false
}

// LintRender — parse→render→diff: исполняет прод-конвейер рендера над
// скелетом и возвращает репорт потерянных/изменённых полей. Ошибка = сам
// рендер отказал (fail-closed прод-семантики: детур без моста, коллизия
// подсетей, …) — это НЕ находка, это громкий отказ.
func LintRender(in LintInput) (*LintReport, error) {
	skel, out, note, err := lintPipeline(in)
	if err != nil {
		return nil, err
	}
	rep := lintDiff(in, skel, out)
	rep.Note = note
	return rep, nil
}

// lintPipeline — прод-конвейер рендера (блоклист-аугмент → генерация →
// poison-санитайзер) над скелетом; возвращает скелет и выход как json-деревья.
func lintPipeline(in LintInput) (map[string]any, map[string]any, string, error) {
	note := "матрица tun — синтетический lint-сегмент (" + lintSyntheticCIDR4 + ", split:off): существует чтобы rebuild-степы исполнялись как в проде"
	var skel map[string]any
	if err := json.Unmarshal(in.Skeleton, &skel); err != nil {
		return nil, nil, "", fmt.Errorf("скелет sing-box конфига: %w", err)
	}
	segs := []tunSegmentInput{{
		Name:      "lint",
		Iface:     "Bridge0",
		CIDR4s:    []string{lintSyntheticCIDR4},
		IPv6:      model.IPv6Block,
		Protocols: model.ProtocolsAll,
		Split:     model.SplitOff,
		RU:        model.RUTunnel,
	}}
	cur := augmentDNSBlocklistBytes(in.Skeleton, in.BlocklistDomains, in.BlocklistDeclared, nil)
	// anti-loop guard (route-loop leg): офлайн-проб нет — iface берётся из
	// самого скелета (живой bind_interface предыдущего рендера = round-trip
	// тождество; чистый скелет → "" → uplink-нога инертна, throw-нога
	// работает по декларации).
	gen, err := buildTunSingBoxConfigGuarded(cur, segs, in.Upstreams, in.MTU, in.BridgeHost, tunGuardInput{
		PrivateThrows: in.PrivateThrows,
		UplinkIface:   firstBoundIface(skel),
	})
	if err != nil {
		return nil, nil, "", err
	}
	var out map[string]any
	if err := json.Unmarshal(gen, &out); err != nil {
		return nil, nil, "", fmt.Errorf("рендер lint: выход не разбирается: %w", err)
	}
	return skel, out, note, nil
}

// firstBoundIface — подсказка iface из скелета: первый non-nil
// bind_interface на outbound'е (живой артефакт direct-ru/uplink-pins
// предыдущего рендера). lint офлайн пробы не делает — round-trip
// тождество по скелету честнее выдуманного дефолта; пусто = uplink-нога
// инертна.
func firstBoundIface(skel map[string]any) string {
	obs, _ := skel["outbounds"].([]any)
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if m == nil {
			continue
		}
		if ifc, _ := m["bind_interface"].(string); ifc != "" {
			return ifc
		}
	}
	return ""
}

// lintDiff — две проверки рендера против входа: декларационное покрытие
// (yaml → конфиг движка) и обход листьев скелета. Отдельная от пайплайна
// для отрицательных тестов класса (мутация выхода = модель регрессии
// rebuild-степа).
func lintDiff(in LintInput, skel, out map[string]any) *LintReport {
	rep := &LintReport{}
	covered := lintCoverMTU(in.MTU, out, rep)
	covered += lintCoverUpstreams(in.Upstreams, skel, out, rep)
	covered += lintCoverBlocklist(in.BlocklistDomains, out, rep)
	covered += lintCoverPrivateThrows(in.PrivateThrows, skel, out, rep)
	lintNoDirectDetour(out, rep) // жёсткий инвариант, не декларация — в Checked не входит
	rep.Checked = covered
	rep.Leaves = lintWalkSkeleton(skel, out, rep)
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].Kind != rep.Findings[j].Kind {
			return rep.Findings[i].Kind < rep.Findings[j].Kind
		}
		return rep.Findings[i].Path < rep.Findings[j].Path
	})
	return rep
}

// lintCoverMTU — декларация tun.mtu (≤0 = дефолт tunMTU, как рендер) должна
// оказаться в mtu tun-инбаунда выхода. Исторический класс №2 (поле 16.12:
// MTU 9000 откатывался на 1500 молча).
func lintCoverMTU(mtu int, out map[string]any, rep *LintReport) int {
	if mtu <= 0 {
		mtu = tunMTU
	}
	v := lookupPath(out, "inbounds")
	arr, _ := v.([]any)
	for i, inb := range arr {
		m, _ := inb.(map[string]any)
		if t, _ := m["type"].(string); t == "tun" {
			path := fmt.Sprintf("inbounds[%d].mtu", i)
			got, ok := m["mtu"]
			if !ok || got == nil {
				rep.Findings = append(rep.Findings, LintFinding{"lost", path,
					fmt.Sprintf("декларация tun.mtu=%d не доехала: mtu в tun-инбаунде отсутствует", mtu)})
				return 1
			}
			if num(got) != float64(mtu) {
				rep.Findings = append(rep.Findings, LintFinding{"changed", path,
					fmt.Sprintf("декларация tun.mtu=%d, в рендере %s", mtu, fmtScalar(got))})
			}
			return 1
		}
	}
	rep.Findings = append(rep.Findings, LintFinding{"lost", "inbounds[tun]",
		fmt.Sprintf("декларация tun.mtu=%d: tun-инбаунд в рендере отсутствует вовсе", mtu)})
	return 1
}

// lintCoverUpstreams — каждая декларация dns.upstreams[] должна
// отрендериться в dns.servers[k] со СВОИМИ полями (server/server_port/
// tls.server_name/tls.certificate_public_key_sha256/detour). Исторический
// класс №1 (detour рендерился direct — DNS уходил мимо туннеля).
func lintCoverUpstreams(ups []model.DNSUpstream, skel, out map[string]any, rep *LintReport) int {
	if len(ups) == 0 {
		return 0
	}
	// туннельный тег рендер читает из route.final скелета (не хардкодит) —
	// ожидание detour считается по тому же правилу.
	tunnelTag := "hy2-out"
	if route, _ := skel["route"].(map[string]any); route != nil {
		if f, ok := route["final"].(string); ok && f != "" {
			tunnelTag = f
		}
	}
	servers, _ := lookupPath(out, "dns.servers").([]any)
	used := make([]bool, len(servers)) // одна декларация потребляет одну запись
	for ui, up := range ups {
		decl := fmt.Sprintf("dns.upstreams[%d]", ui)
		if up.IsFallbackLeg() {
			decl = "dns.fallback (синтетическая нога)"
		}
		typ := singboxDNSType(up.Proto)
		want := expectedUpstreamEntry(up, tunnelTag)
		idx := lintMatchServer(servers, used, typ, want, true)
		if idx < 0 {
			// lenient-проход: класс пути не совпал (рендер-регресс добавил/
			// уронил detour-ключ) — матчим по (type, server), чтобы находка
			// была ТОЧНОЙ (stray/lost detour), а не «запись не найдена».
			idx = lintMatchServer(servers, used, typ, want, false)
		}
		if idx < 0 {
			rep.Findings = append(rep.Findings, LintFinding{"lost", decl,
				fmt.Sprintf("апстрим %s (proto %s) не найден в dns.servers по (type=%s, server=%s)", up.Server, up.Proto, typ, want["server"])})
			continue
		}
		used[idx] = true
		m, _ := servers[idx].(map[string]any)
		// сверка поля-в-поле: ожидание = то, что rebuildDNSBlock обязан написать
		for _, k := range []string{"server", "server_port", "path", "detour"} {
			exp, decl2 := want[k]
			if !decl2 {
				continue
			}
			checkEntryField(rep, fmt.Sprintf("dns.servers[%d].%s", idx, k), decl, exp, m[k])
		}
		// stray-detour на нетуннельном апстриме: want ключа не несёт — любой
		// живой ключ = регресс рендера (класс поля 23.12: detour:"direct" на
		// direct-ноге = FATAL старта движка, см. lintNoDirectDetour).
		if _, wantDetour := want["detour"]; !wantDetour {
			if live, has := m["detour"]; has {
				rep.Findings = append(rep.Findings, LintFinding{"changed",
					fmt.Sprintf("dns.servers[%d].%s", idx, "detour"),
					decl + ": direct-апстрим обязан рендериться БЕЗ ключа detour (в рендере " + fmtScalar(live) + ")"})
			}
		}
		// tls-поддерево (dot/doh): server_name и SPKI-пин
		if up.Proto == model.DNSProtoDOT || up.Proto == model.DNSProtoDOH {
			tlsExp := dnsTLSBlock(up, hostOf(up))
			tls, _ := m["tls"].(map[string]any)
			if tls == nil {
				rep.Findings = append(rep.Findings, LintFinding{"lost", fmt.Sprintf("dns.servers[%d].tls", idx), decl + ": tls-блок отсутствует"})
				continue
			}
			for _, k := range []string{"server_name", "certificate_public_key_sha256"} {
				exp, ok := tlsExp[k]
				if !ok {
					continue
				}
				checkEntryField(rep, fmt.Sprintf("dns.servers[%d].tls.%s", idx, k), decl, exp, tls[k])
			}
		}
	}
	return len(ups)
}

// lintMatchServer — поиск записи dns.servers для декларации: (type, server)
// + неиспользованность; strict добавляет сверку КЛАССА пути (присутствие
// ключа detour: туннельная запись несёт ключ, direct-запись — нет). Класс —
// часть идентичности (полевой случай P1: декларация 1.1.1.1 через туннель +
// нога dns.fallback 1.1.1.1 direct — ОДИН сервер, ДВА пути; без класса нога
// сматчила бы туннельную запись декларации). used потребляет записи
// по одной на декларацию (двухпроходный матч strict→lenient не даёт
// lenient-проходу украсть запись, уже отданную strict'ом).
func lintMatchServer(servers []any, used []bool, typ string, want map[string]any, strict bool) int {
	_, wantDetour := want["detour"]
	for si, sv := range servers {
		if used[si] {
			continue
		}
		m, _ := sv.(map[string]any)
		if t, _ := m["type"].(string); t != typ {
			continue
		}
		if s, _ := m["server"].(string); s != want["server"] {
			continue
		}
		if strict {
			if _, liveDetour := m["detour"]; liveDetour != wantDetour {
				continue
			}
		}
		return si
	}
	return -1
}

// lintNoDirectDetour — жёсткий инвариант dns-блока (класс полевого дефекта
// 23.12, фикс v1.18.10): НИ ОДНА запись dns.servers не может нести detour на
// встроенный пустой direct-outbound — sing-box 1.14 отвергает его НА СТАРТЕ
// (transport Start → InitializeDetour → «detour to an empty direct outbound
// makes no sense», common/dialer/detour.go), а `sing-box check` класс не
// ловит (конструирует box без Start): check→swap→restart проходит гейт и
// убивает движок. Корректная direct-форма = ОТСУТСТВИЕ ключа detour (plain
// dialer движка; dnsDetourOf). Скан независим от декларационного покрытия:
// ловит регресс рендера на любой записи, включая синтетические ноги
// dns.fallback, у которых нет пары в dns.upstreams.
func lintNoDirectDetour(out map[string]any, rep *LintReport) {
	servers, _ := lookupPath(out, "dns.servers").([]any)
	for i, sv := range servers {
		m, _ := sv.(map[string]any)
		if d, _ := m["detour"].(string); d == directOutbound {
			rep.Findings = append(rep.Findings, LintFinding{"changed",
				fmt.Sprintf("dns.servers[%d].detour", i),
				fmt.Sprintf("detour %q на dns-сервере = FATAL старта sing-box 1.14 («detour to an empty direct outbound makes no sense»): direct-апстрим рендерится БЕЗ ключа detour", d)})
		}
	}
}

// expectedUpstreamEntry — ожидаемая форма dns-server-а для декларации
// (правила из rebuildDNSBlock: doh — host из URL + path + порт; detour —
// dnsDetourOf: ключ присутствует ТОЛЬКО на туннельной ноге, нетуннельная
// рендерится без detour — plain dialer движка). dec=false = поле в выход не
// пишется, сверке не подлежит.
func expectedUpstreamEntry(up model.DNSUpstream, tunnelTag string) map[string]any {
	out := map[string]any{"server": up.Server}
	if det := dnsDetourOf(up, tunnelTag); det != "" {
		out["detour"] = det
	}
	switch up.Proto {
	case model.DNSProtoDOT:
		out["server_port"] = float64(up.EffPort())
	case model.DNSProtoDOH:
		host := up.Server
		if u, err := url.Parse(up.Server); err == nil {
			host = u.Hostname()
			if p := u.Path; p != "" && p != "/" {
				out["path"] = p
			}
			if ps := u.Port(); ps != "" {
				if n, err := strconv.Atoi(ps); err == nil {
					out["server_port"] = float64(n)
				}
			}
		}
		out["server"] = host
	}
	return out
}

// hostOf — host для tls.server_name при пустом sni (rebuildDNSBlock: dot —
// server, doh — hostname из URL).
func hostOf(up model.DNSUpstream) string {
	if up.Proto == model.DNSProtoDOH {
		if u, err := url.Parse(up.Server); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return up.Server
}

// lintCoverBlocklist — домены блок-листа должны оказаться в NXDOMAIN-правиле
// dns.rules (augmentDNSBlocklist: правило СТРОГО первым, action=predefined,
// rcode 3).
func lintCoverBlocklist(domains []string, out map[string]any, rep *LintReport) int {
	if len(domains) == 0 {
		return 0
	}
	rules, _ := lookupPath(out, "dns.rules").([]any)
	for ri, r := range rules {
		m, _ := r.(map[string]any)
		if a, _ := m["action"].(string); a != dnsBLRuleAction {
			continue
		}
		got, _ := m["domain_suffix"].([]any)
		gotSet := map[string]bool{}
		for _, d := range got {
			if s, _ := d.(string); s != "" {
				gotSet[s] = true
			}
		}
		missing, extra := []string{}, []string{}
		for _, d := range domains {
			if !gotSet[d] {
				missing = append(missing, d)
			}
		}
		declSet := map[string]bool{}
		for _, d := range domains {
			declSet[d] = true
		}
		for d := range gotSet {
			if !declSet[d] {
				extra = append(extra, d)
			}
		}
		if len(missing) > 0 || len(extra) > 0 {
			rep.Findings = append(rep.Findings, LintFinding{"changed", fmt.Sprintf("dns.rules[%d].domain_suffix", ri),
				"декларация dns.blocklist не совпала с рендером" + fmtSuffixes("; не хватает", missing) + fmtSuffixes("; лишние", extra)})
		}
		if rc, ok := m["rcode"]; !ok || num(rc) != 3 {
			rep.Findings = append(rep.Findings, LintFinding{"changed", fmt.Sprintf("dns.rules[%d].rcode", ri),
				"декларация блок-листа требует NXDOMAIN (rcode 3), в рендере " + fmtScalar(rc)})
		}
		return 1
	}
	rep.Findings = append(rep.Findings, LintFinding{"lost", "dns.rules[predefined]",
		fmt.Sprintf("домены блок-листа (%d шт) не доехали: NXDOMAIN-правило в dns.rules отсутствует", len(domains))})
	return 1
}

// lintCoverPrivateThrows — декларация tun.private_throws (route-loop leg):
// каждый пул обязан оказаться в throw-правле рендера (action:reject) и
// СТОЯТЬ РАНЬШЕ catch-all ip_is_private — иначе правило мертво по
// first-match-wins, а декларация применена молча (тот самый класс потерь,
// ради которого lint существует). Нет catch-all в скелете — находка с
// причиной, не ноль.
func lintCoverPrivateThrows(pools []string, skel, out map[string]any, rep *LintReport) int {
	if len(pools) == 0 {
		return 0
	}
	rules, _ := lookupPath(out, "route.rules").([]any)
	catchIdx := -1
	for i, r := range rules {
		m, _ := r.(map[string]any)
		if p, _ := m["ip_is_private"].(bool); p {
			catchIdx = i
			break
		}
	}
	for ui, p := range pools {
		decl := fmt.Sprintf("tun.private_throws[%d]", ui)
		_, netp, err := net.ParseCIDR(strings.TrimSpace(p))
		if err != nil {
			rep.Findings = append(rep.Findings, LintFinding{"lost", decl,
				"кривой CIDR — до рендера не дошло (model.Validate обязан отклонять такую декларацию)"})
			continue
		}
		key := netp.String()
		found := -1
		for i, r := range rules {
			m, _ := r.(map[string]any)
			if a, _ := m["action"].(string); a != "reject" {
				continue
			}
			// K6 24.12: throw-форма генератора несёт назначение в ip_cidr
			// (dest_ip не существует upstream — шапка sbcaps.go)
			dst, _ := m["ip_cidr"].([]any)
			for _, d := range dst {
				if s, _ := d.(string); s == key {
					found = i
					break
				}
			}
		}
		switch {
		case found < 0:
			detail := "throw-правила для пула " + key + " в рендере нет"
			if catchIdx < 0 {
				detail += " (в скелете нет catch-all ip_is_private — перекрывать нечего, декларация неприменима)"
			}
			rep.Findings = append(rep.Findings, LintFinding{"lost", decl, detail})
		case catchIdx >= 0 && found > catchIdx:
			rep.Findings = append(rep.Findings, LintFinding{"changed", decl,
				fmt.Sprintf("throw-правило стоит ПОСЛЕ catch-all (rules[%d] > rules[%d]) — first-match его не увидит", found, catchIdx)})
		}
	}
	return len(pools)
}

// lintWalkSkeleton — обход листьев скелета вне зон собственности рендера:
// каждый лист обязан дожить до выхода байт-в-байт по значению. Автоловушка
// класса «рендер-степ снёс чужое» (сегодня — outbounds/experimental/log,
// завтра — что угодно ещё).
func lintWalkSkeleton(skel, out map[string]any, rep *LintReport) int {
	n := 0
	var walk func(prefix string, a, b any)
	walk = func(prefix string, a, b any) {
		switch av := a.(type) {
		case map[string]any:
			keys := make([]string, 0, len(av))
			for k := range av {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				if lintPathOwned(p) {
					continue // зона собственности: сверяется декларационным покрытием
				}
				walk(p, av[k], lookupPath(out, p))
			}
		case []any:
			bm, _ := b.([]any)
			for i, item := range av {
				if i >= len(bm) {
					rep.Findings = append(rep.Findings, LintFinding{"lost", fmt.Sprintf("%s[%d]", prefix, i),
						"лист скелета потерян: в рендере массива нет элемента"})
					continue
				}
				walk(fmt.Sprintf("%s[%d]", prefix, i), item, bm[i])
			}
		default:
			n++
			if a == nil {
				return // json-null скелета неинформативен: сверять нечего
			}
			if b == nil {
				rep.Findings = append(rep.Findings, LintFinding{"lost", prefix, "лист скелета потерян в рендере"})
				return
			}
			if !reflect.DeepEqual(a, b) {
				rep.Findings = append(rep.Findings, LintFinding{"changed", prefix,
					"было (скелет) " + fmtScalar(a) + " → стало (рендер) " + fmtScalar(b)})
			}
		}
	}
	walk("", skel, any(out))
	return n
}

// checkEntryField — сравнение декларации с отрендеренным полем.
func checkEntryField(rep *LintReport, path, decl string, exp, got any) {
	if got == nil {
		rep.Findings = append(rep.Findings, LintFinding{"lost", path,
			decl + ": поле задекларировано (" + fmtScalar(exp) + "), в рендере отсутствует"})
		return
	}
	if num(got) != num(exp) || fmtScalar(got) != fmtScalar(exp) {
		rep.Findings = append(rep.Findings, LintFinding{"changed", path,
			decl + ": задекларировано " + fmtScalar(exp) + ", в рендере " + fmtScalar(got)})
	}
}

// lookupPath — чтение json-пути (dot-нотация, [i] для массивов); nil = нет.
func lookupPath(v any, path string) any {
	if path == "" {
		return v
	}
	seg, rest := path, ""
	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			seg, rest = path[:i], path[i+1:]
			break
		}
	}
	if i := strings.Index(seg, "["); i >= 0 {
		base, idx := seg[:i], seg[i+1:len(seg)-1]
		n, err := strconv.Atoi(idx)
		if err != nil {
			return nil
		}
		arr, _ := v.(map[string]any)[base].([]any)
		if n < 0 || n >= len(arr) {
			return nil
		}
		return lookupPath(arr[n], rest)
	}
	m, _ := v.(map[string]any)
	if m == nil {
		return nil
	}
	return lookupPath(m[seg], rest)
}

// num — число как float64 (обе стороны после json.Unmarshal); нечисловое = NaN-подобный маркер.
func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// fmtScalar — печать скаляра для находки (без шума типов float64).
func fmtScalar(v any) string {
	switch t := v.(type) {
	case nil:
		return "<нет>"
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case string:
		return t
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func fmtSuffixes(prefix string, list []string) string {
	if len(list) == 0 {
		return ""
	}
	return prefix + ": " + strconv.Itoa(len(list)) + " (" + joinShort(list, 5) + ")"
}

func joinShort(list []string, max int) string {
	sort.Strings(list)
	out := ""
	for i, s := range list {
		if i == max {
			out += fmt.Sprintf(" …(+%d)", len(list)-max)
			break
		}
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
