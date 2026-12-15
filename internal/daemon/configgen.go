package daemon

// configgen — генератор sing-box конфига tun-режима (kgate-009, ADR-0002
// п.2/5/14). Скелетом служит ТЕКУЩИЙ конфиг на роутере (шаблон deploy или
// подписочный merge): генератор правит только inbounds и route.rules, всё
// остальное (outbounds, dns, rule_set, experimental/cache_file) сохраняется
// как есть — sniff/cache_file остаются, mixed :1080 остаётся (rollback-хвост
// до фазы L), redirect-in (:1081) в tun-режиме не генерится — tun data-path
// несёт форвард сам (ADR-0002 п.5/7).
//
// Идемпотентность пересборки: артефакты прошлого прогона опознаются по форме
// (tun-инбаунд по type, redirect по type, правила-матрицы по source_ip_cidr)
// и вычищаются перед пересборкой — скелетом может быть и сгенерированный
// ранее конфиг. Все source-constrained правила маршрутизации принадлежат
// генератору; рукописные source_ip_cidr-правила в скелете не поддерживаются.
//
// Route-матрица — 5-осевая (ADR-0002 п.14): policy×ipv6×protocols×split×ru.
// Ядро заводит подсеть VPN-сегмента в tun целиком (route-engine kgate-008),
// протокольная и гео-дифференциация — правилами sing-box: source_ip_cidr
// (сегмент-подсеть; устройство — MAC→IP по ndm host-таблице) × network
// (tcp/udp; не-завёрнутый протокол → direct) × geoip/geosite (ось split;
// ru-ось — direct|tunnel). ICMP правил не имеет: sing-box не маршрутизирует
// ICMP per-outbound, ICMP следует за осью all на уровне ядра.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// Ратифицированные параметры tun data-path (ADR-0002 п.2/5).
const (
	// tunIfaceName — имя tun-интерфейса: ip-rule prio 7900 → таблица 5401
	// → default dev utkg (ADR-0002 п.5, таблица приоритетов).
	tunIfaceName = "utkg"
	// tunInboundTag — маркер tun-инбаунда: пересборка опознаёт свой артефакт
	// по type (см. buildTunSingBoxConfig), тег — для логов/диагностики.
	tunInboundTag = "tun-in"
	// tunInetAddress6 — ULA v6-нога tun, ратифицировано (ADR-0002 п.2/5).
	tunInetAddress6 = "fd5a:1f:5401::1/126"
	// tunInetAddress4 — v4-нога tun: форма /30 вне LAN-диапазонов. ADR-0002
	// ратифицировал только v6-ULA; точное v4-значение — проба M1 (kgate-011):
	// смена = один констант, тесты завязаны на поле.
	tunInetAddress4 = "10.54.1.1/30"
	tunMTU          = 1500

	// directOutbound — тег direct-outbound скелета (kgate-константа).
	directOutbound = "direct"
	// redirectInboundType — redirect-инбаунд (:1081): в tun-режиме не
	// генерится (ADR-0002 п.5/7); mixed :1080 остаётся до фазы L.
	redirectInboundType = "redirect"

	// RU-класс целей: rule_set-теги скелета (ADR-0002 п.14, ось ru).
	geositeRURuleSet = "geosite-category-ru"
	geoipRURuleSet   = "geoip-ru"
)

// tunDeviceInput — резолвнутый per-узловый оверрайд (ADR-0002 п.14): MAC
// устройства решён в IP по ndm host-таблице; оси — EFFECTIVE-значения
// (оверрайд-цепочка устройство → сегмент → дефолт через model.Policies).
type tunDeviceInput struct {
	MAC       string
	IP        string
	Protocols string // all|tcp|udp
	Split     string // geo|off
	RU        string // direct|tunnel
}

// tunSegmentInput — сегмент tun-матрицы с резолвнутыми подсетями.
type tunSegmentInput struct {
	Name      string // ndm-имя (Home) — вербальный токен политики
	Iface     string // мост сегмента (Bridge0) — ключ fail-fast v6-блока
	CIDR4     string // v4-подсеть (192.168.1.0/24); "" = не резолвился
	CIDR6     string // v6-префикс (fd72:…/64); "" = не резолвился
	IPv6      string // effective: tunnel|block (ADR-0002 п.1)
	Protocols string // all|tcp|udp
	Split     string // geo|off
	RU        string // direct|tunnel (применяется при split: geo)
	Devices   []tunDeviceInput
}

// buildTunSingBoxConfig строит конфиг tun-режима из скелета. skel — текущий
// конфиг на роутере (источник истины по outbounds/dns/rule_set). Без
// сегментов матрицы (легаси) — skel байт-в-байт, без перекодирования JSON.
func buildTunSingBoxConfig(skel []byte, segs []tunSegmentInput) ([]byte, error) {
	if len(segs) == 0 {
		return skel, nil // легаси-гарантия: вывод байт-в-байт как сегодня
	}
	// fail-closed по гранулам: конфиг с пустой подсетью/мостом сегмента
	// маршрутизировал бы молча — отказ до записи
	for _, s := range segs {
		if s.CIDR4 == "" {
			return nil, fmt.Errorf("tun: сегмент %q без v4-подсети — матрица не собирается (fail-closed)", s.Name)
		}
		if s.Iface == "" {
			return nil, fmt.Errorf("tun: сегмент %q без ndm-id моста — v6 fail-fast и лимиты не строятся", s.Name)
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal(skel, &cfg); err != nil {
		return nil, fmt.Errorf("скелет sing-box конфига: %w", err)
	}
	// путь туннеля — route.final скелета (hy2-out статично; sub-proxy в
	// подписочном merge): генератор не хардкодит тег туннеля
	tunnelTag := "hy2-out"
	route, _ := cfg["route"].(map[string]any)
	if route != nil {
		if f, ok := route["final"].(string); ok && f != "" {
			tunnelTag = f
		}
	}
	if err := verifyRuleSets(route, []string{geositeRURuleSet, geoipRURuleSet}); err != nil {
		return nil, err
	}

	cfg["inbounds"] = rebuildInbounds(cfg["inbounds"])
	rules, err := rebuildRouteRules(route, segs, tunnelTag)
	if err != nil {
		return nil, err
	}
	if route == nil {
		route = map[string]any{}
	}
	route["rules"] = rules
	cfg["route"] = route

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("рендер конфига: %w", err)
	}
	return append(out, '\n'), nil
}

// rebuildInbounds — inbounds tun-режима: убираются redirect-in (:1081) и
// артефакт прошлого прогона (tun-инбаунд по type); mixed :1080 и прочие
// инбаунды сохраняются, tun добавляется хвостом.
func rebuildInbounds(v any) []any {
	var out []any
	if arr, ok := v.([]any); ok {
		for _, in := range arr {
			m, _ := in.(map[string]any)
			t, _ := m["type"].(string)
			if t == redirectInboundType || t == "tun" {
				continue
			}
			out = append(out, in)
		}
	}
	return append(out, map[string]any{
		"type":           "tun",
		"tag":            tunInboundTag,
		"interface_name": tunIfaceName,
		"inet4_address":  []string{tunInetAddress4},
		"inet6_address":  []string{tunInetAddress6},
		"mtu":            tunMTU,
		"auto_route":     false, // ратифицировано: маршрутизацию v4+v6 ведёт супервизор (ADR-0002 п.5)
	})
}

// verifyRuleSets — geo-правила матрицы ссылаются на rule_set-теги скелета;
// недостающий тег валит sing-box на старте — отказ до записи конфига.
func verifyRuleSets(route map[string]any, need []string) error {
	if route == nil {
		return fmt.Errorf("скелет без секции route — geo-матрица не собирается")
	}
	arr, _ := route["rule_set"].([]any)
	have := map[string]bool{}
	for _, rs := range arr {
		m, _ := rs.(map[string]any)
		tag, _ := m["tag"].(string)
		have[tag] = true
	}
	for _, n := range need {
		if !have[n] {
			return fmt.Errorf("в скелете нет rule_set %q — geo-правила матрицы не собираются (нужны %v)", n, need)
		}
	}
	return nil
}

// rebuildRouteRules — правила route: базовые правила скелета (порядок не
// ломать) + блок матрицы. Блок вставляется между ДО-гео базовыми правилами
// (sniff/clash_mode/private — исходный порядок) и гео-суффиксом скелета
// (RU-blocked-media → category-ru → geoip-ru — исходный порядок), т.е. ru-ось
// стоит ДО общего category-ru→direct (ADR-0002 п.14). Матрица обязана стоять
// раньше гео-суффикса: catch-alls split:off / ru:tunnel и правило
// не-завёрнутого протокола (udp→direct) должны бить глобальные гео-правила по
// всем осям (TCP-only сегмент не должен заворачивать UDP-медиа в tun).
// Пересборка идемпотентна: прошлые правила-матрицы (source_ip_cidr) вычищены.
func rebuildRouteRules(route map[string]any, segs []tunSegmentInput, tunnelTag string) ([]any, error) {
	var base []any
	if route != nil {
		base, _ = route["rules"].([]any)
	}
	// артефакты прошлой генерации: только правила с source_ip_cidr
	var cleaned []any
	for _, r := range base {
		m, _ := r.(map[string]any)
		if _, ok := m["source_ip_cidr"]; ok {
			continue
		}
		cleaned = append(cleaned, r)
	}
	// split: до первого гео-правила скелета (rule_set-правила — суффикс)
	split := len(cleaned)
	for i, r := range cleaned {
		m, _ := r.(map[string]any)
		if _, ok := m["rule_set"]; ok {
			split = i
			break
		}
	}
	var rules []any
	rules = append(rules, cleaned[:split]...)
	for _, r := range tunMatrixRules(segs, tunnelTag) {
		rules = append(rules, r)
	}
	rules = append(rules, cleaned[split:]...)
	return rules, nil
}

// tunMatrixRules — правила матрицы: сначала per-узловые оверрайды (/32 —
// СТРОЖЕ сегментных, выше по порядку: sing-box — first match wins), затем
// сегментные. Порядок внутри групп детерминирован (IP/MASC — дрейф DHCP не
// меняет форму конфига без изменения гранул).
func tunMatrixRules(segs []tunSegmentInput, tunnelTag string) []map[string]any {
	var rules []map[string]any
	for _, seg := range sortSegments(segs) {
		for _, dev := range sortDevices(seg.Devices) {
			rules = append(rules, tunGranuleRules(dev.IP+"/32", dev.Protocols, dev.Split, dev.RU, tunnelTag)...)
		}
	}
	for _, seg := range sortSegments(segs) {
		rules = append(rules, tunGranuleRules(seg.CIDR4, seg.Protocols, seg.Split, seg.RU, tunnelTag)...)
	}
	return rules
}

// tunGranuleRules — правила одной гранулы (узел /32 или сегмент-подсеть),
// ADR-0002 п.14:
//   - ось protocols: завернутый протокол идёт по split/ru; не-завёрнутый →
//     direct (отдельное network-правило);
//   - ось split=off: гео-правил гранулы нет — всё в tun (в т.ч. RU-класс);
//   - ось split=geo + ru=tunnel: гео-правил гранулы нет — RU-класс идёт
//     обычным hy2-out вместе с foreign;
//   - ось split=geo + ru=direct: geosite-category-ru / geoip-ru → direct;
//   - ICMP: правил не генерится — следует за осью all на уровне ядра
//     (sing-box не маршрутизирует ICMP per-outbound).
func tunGranuleRules(src, protocols, split, ru, tunnelTag string) []map[string]any {
	wrapped := func(network string) map[string]any {
		r := map[string]any{"source_ip_cidr": []string{src}}
		if protocols != model.ProtocolsAll {
			r["network"] = []string{network}
		}
		r["outbound"] = tunnelTag // split:off и ru:tunnel — всё в tun
		return r
	}
	direct := func(network string) map[string]any {
		return map[string]any{
			"source_ip_cidr": []string{src},
			"network":        []string{network},
			"outbound":       directOutbound,
		}
	}
	geo := func(rs string) map[string]any {
		r := map[string]any{"source_ip_cidr": []string{src}, "rule_set": []string{rs}}
		if protocols != model.ProtocolsAll {
			r["network"] = []string{protocols}
		}
		r["outbound"] = directOutbound
		return r
	}
	geoPair := func() []map[string]any {
		return []map[string]any{geo(geositeRURuleSet), geo(geoipRURuleSet)}
	}
	switch {
	case split == model.SplitOff || ru == model.RUTunnel:
		// гео-правил нет (всё в tun / RU-класс вместе с foreign);
		// не-завёрнутый протокол → direct
		switch protocols {
		case model.ProtocolsTCP:
			return []map[string]any{wrapped("tcp"), direct("udp")}
		case model.ProtocolsUDP:
			return []map[string]any{wrapped("udp"), direct("tcp")}
		default:
			return []map[string]any{wrapped("tcp")} // без network — tcp+udp
		}
	default: // split:geo + ru:direct — ru-ось → direct
		switch protocols {
		case model.ProtocolsTCP:
			return append(geoPair(), direct("udp"))
		case model.ProtocolsUDP:
			return append(geoPair(), direct("tcp"))
		default:
			return geoPair()
		}
	}
}

// ---- резолверы (daemon-глюк генератора; тесты подменяют ndmcFn) ----

// resolveTunSegments собирает резолвнутый вход матрицы: ndm-сегменты,
// подсети (show interface <bridge>), MAC→IP оверрайдов по live host-таблице.
// Возвращает также предупреждения (offline-устройства). Ошибка = fail-closed:
// вызывающий не пишет конфиг и не закладывает цепочки.
func (d *Daemon) resolveTunSegments(tbl policy.Table) ([]tunSegmentInput, []string, error) {
	var segs []tunSegmentInput
	var warns []string
	for _, name := range d.cfg.Tun.Segments {
		sp, ok := d.cfg.Policies.SegmentBindings[name]
		if !ok {
			return nil, warns, fmt.Errorf("tun: сегмент %q отсутствует в policies.segments", name)
		}
		if sp.Policy != policy.PolicyVPN {
			return nil, warns, fmt.Errorf("tun: сегмент %q с политикой %q не может жить в tun.segments — только VPN (ADR-0002 п.14)", name, sp.Policy)
		}
		seg, serr := policy.ResolveSegment(tbl, name)
		if serr != nil {
			return nil, warns, fmt.Errorf("tun: %v", serr)
		}
		if seg.Id == "" {
			return nil, warns, fmt.Errorf("tun: у сегмента %q не резолвится ndm-id моста — v6 fail-fast и подсети не строятся", name)
		}
		c4, c6 := d.ndmIfaceSubnets(seg.Id)
		if c4 == "" {
			return nil, warns, fmt.Errorf("tun: у сегмента %q (%s) не резолвится v4-подсеть (show interface %s) — конфиг и цепочки не применяются", name, seg.Id, seg.Id)
		}
		s := tunSegmentInput{
			Name:      name,
			Iface:     seg.Id,
			CIDR4:     c4,
			CIDR6:     c6,
			IPv6:      d.cfg.Policies.EffectiveIPv6(name),
			Protocols: axisOr(sp.Protocols, model.ProtocolsAll),
			Split:     axisOr(sp.Split, model.SplitGeo),
			RU:        axisOr(sp.RU, model.RUDirect),
		}
		seenIP := map[string]bool{}
		for _, dev := range d.cfg.Policies.Devices {
			if dev.Protocols == "" && dev.Split == "" && dev.RU == "" {
				continue // без оверрайда узел покрыт сегментной гранулой
			}
			if dev.Policy == policy.PolicyNoVPN || dev.Policy == policy.PolicyNone {
				continue // исключён из туннеля (ndm fwmark prio 100–105) — правил не нужно
			}
			h := hostByMAC(tbl, dev.MAC)
			if h == nil || h.IP == "" || net.ParseIP(h.IP) == nil {
				warns = append(warns, "tun: устройство "+dev.MAC+" не резолвится в IP (offline/аренда ушла) — /32-оверрайд соберётся при появлении в host-таблице")
				continue
			}
			if h.Segment != name {
				continue // устройство живёт в другом сегменте
			}
			if seenIP[h.IP] {
				continue // два MAC на один IP: первое правило приоритетно
			}
			seenIP[h.IP] = true
			s.Devices = append(s.Devices, tunDeviceInput{
				MAC:       h.MAC,
				IP:        h.IP,
				Protocols: d.cfg.Policies.EffectiveProtocols(dev.MAC, name),
				Split:     d.cfg.Policies.EffectiveSplit(dev.MAC, name),
				RU:        d.cfg.Policies.EffectiveRU(dev.MAC, name),
			})
		}
		segs = append(segs, s)
	}
	return segs, warns, nil
}

// ndmIfaceSubnets резолвит v4/v6 подсеть моста из `show interface <id>`
// (снимок для генератора и цепочек; netlink-watch NEWADDR/пересборку в тике
// ведёт route-engine kgate-008). Ключи v4: "ip address"/"address", v6:
// "ipv6 address"; значение addr/len (суффиксы типа "(auto)" отбрасываются).
// Рендер прошивки верифицируется пробой TC-0 в M1 (kgate-011).
func (d *Daemon) ndmIfaceSubnets(iface string) (cidr4, cidr6 string) {
	if iface == "" {
		return "", ""
	}
	out := policy.StripANSI(d.ndm("show interface " + iface))
	if ndmExecFailed(out) {
		return "", "" // exec-сбой ndmc: резолв не удался — fail-closed у вызывающего
	}
	for _, raw := range strings.Split(out, "\n") {
		i := strings.Index(raw, ":")
		if i < 0 {
			continue
		}
		key := strings.TrimSpace(raw[:i])
		val := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw[i+1:]), `"`))
		if j := strings.IndexAny(val, " \t("); j >= 0 {
			val = val[:j] // "(auto)" и прочие суффиксы рендера
		}
		ip, ipnet, err := net.ParseCIDR(val)
		if err != nil {
			continue
		}
		switch key {
		case "ip address", "address":
			if cidr4 == "" && ip.To4() != nil {
				cidr4 = ipnet.String() // сетевая форма (192.168.1.0/24), не хостовая
			}
		case "ipv6 address":
			if cidr6 == "" && ip.To4() == nil && !ip.IsLinkLocalUnicast() {
				cidr6 = ipnet.String()
			}
		}
	}
	return cidr4, cidr6
}

func axisOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func hostByMAC(tbl policy.Table, mac string) *policy.Host {
	mac = strings.ToLower(strings.TrimSpace(mac))
	for i := range tbl.Hosts {
		if tbl.Hosts[i].MAC == mac {
			return &tbl.Hosts[i]
		}
	}
	return nil
}

// sortSegments/sortDevices — детерминированный порядок гранул (имя сегмента /
// числовой IP): одинаковый вход = одинаковый конфиг (тестируемость, честный
// diff при пересборке на тике).
func sortSegments(segs []tunSegmentInput) []tunSegmentInput {
	out := append([]tunSegmentInput(nil), segs...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sortDevices(devs []tunDeviceInput) []tunDeviceInput {
	out := append([]tunDeviceInput(nil), devs...)
	sort.Slice(out, func(i, j int) bool { return compareIP(out[i].IP, out[j].IP) < 0 })
	return out
}

func compareIP(a, b string) int {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return strings.Compare(a, b)
	}
	return bytes.Compare(ia.To16(), ib.To16())
}
