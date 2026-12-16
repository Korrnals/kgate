package daemon

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// netlinkTransport — прод-транспорт route-engine (kgate-017):
// github.com/vishvananda/netlink напрямую — pure Go, CGO_ENABLED=0, полная
// table/rule поддержка. Повод миграции — поле 16.12 (Ultra, kgate-017):
// Entware busybox ip НЕ поддерживает table-семантику вовсе (`rule add …
// lookup 5401` → invalid argument '5401' to 'table ID'; `route add … table
// 5401` → invalid argument; ip6/unreachable то же; iproute2 в фиде нет), при
// этом rule `lookup main` применялся и ndm-таблицы (16387, 4096–4100) живут
// kernel-side. netlink идёт таблицами ЧИСЛАМИ (rt_tables не нужен); мипсле
// KN-1810 получает тот же нативный путь, что arm64.
//
// Идентичность правил — канонический хвост (canonicalRuleTail), эквивалентный
// форме `ip rule show`; del чужого правила — точной структурой (payload),
// эквивалент дословного повтора хвоста в sh-пути.
type netlinkTransport struct{}

func newNetlinkTransport() *netlinkTransport { return &netlinkTransport{} }

// famNetlink — семейство routeFamily → netlink FAMILY_*.
func famNetlink(fam routeFamily) int {
	if fam == famV6 {
		return netlink.FAMILY_V6
	}
	return netlink.FAMILY_V4
}

// ownedTables — таблицы-собственность kgate по семейству (сweep flush'ит
// unused в diffOps; sh- и netlink-транспорты читают одни и те же).
func ownedTables(fam routeFamily) []string {
	if fam == famV6 {
		return []string{tblTunV6, tblBlockV6}
	}
	return []string{tblTunV4, tblBlockV4}
}

// tableNum — численный идентификатор таблицы (netlink идёт числами,
// rt_tables не нужен): "main" → 254 (unix.RT_TABLE_MAIN), остальное — число.
func tableNum(table string) (int, error) {
	if table == tblMain {
		return unix.RT_TABLE_MAIN, nil
	}
	n, err := strconv.Atoi(table)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("таблица %q не положительное число", table)
	}
	return n, nil
}

// tableName — каноническое имя таблицы для хвоста (main остаётся main,
// остальное — число; как печатает `ip rule show`).
func tableName(table int) string {
	if table == unix.RT_TABLE_MAIN {
		return tblMain
	}
	return strconv.Itoa(table)
}

func (t *netlinkTransport) ruleList(fam routeFamily) ([]netlink.Rule, error) {
	return netlink.RuleListFiltered(famNetlink(fam), &netlink.Rule{}, 0)
}

// ReadLive — снапшот из kernel-состояния: RuleListFiltered обоих семейств +
// канонические сигнатуры owned-таблиц (RouteListFiltered по числу таблицы).
func (t *netlinkTransport) ReadLive() (liveSnapshot, error) {
	snap := liveSnapshot{tables: map[string]string{}}
	for _, fam := range []routeFamily{famV4, famV6} {
		rs, err := t.ruleList(fam)
		if err != nil {
			return liveSnapshot{}, fmt.Errorf("листинг правил (%s): %w", strings.TrimSpace(fam.flag()), err)
		}
		for i := range rs {
			r := rs[i] // копия под payload: del обязан воспроизвести правило дословно
			snap.rules = append(snap.rules, liveRule{
				fam:     fam,
				pref:    r.Priority,
				tail:    canonicalRuleTail(r),
				payload: &r,
			})
		}
	}
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			sig, err := t.tableSignature(fam, tbl)
			if err != nil {
				return liveSnapshot{}, err
			}
			snap.tables[tableKey(fam, tbl)] = sig
		}
	}
	return snap, nil
}

// tableSignature — каноническая сигнатура содержимого таблицы (первый
// default-маршрут; валюта свёрки — routes_transport.go). Имя девайса — по
// LinkByIndex: та же морфология, что у `ip route show`, печатающего имена
// (parity с sh-путью; устаревший ifindex под тем же именем выглядит так же,
// как и в sh-листинге — drift чинится рестартом sing-box/тиком движка).
func (t *netlinkTransport) tableSignature(fam routeFamily, table string) (string, error) {
	num, err := tableNum(table)
	if err != nil {
		return "", err
	}
	rs, err := netlink.RouteListFiltered(famNetlink(fam), &netlink.Route{Table: num}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return "", fmt.Errorf("листинг таблицы %d (%s): %w", num, strings.TrimSpace(fam.flag()), err)
	}
	for _, r := range rs {
		if r.Dst != nil && !isZeroNet(r.Dst) {
			continue // ищем default; явный zero-dst — тоже default (наш верб)
		}
		switch r.Type {
		case unix.RTN_UNREACHABLE:
			return blockSignature, nil
		case int(unix.RTN_UNSPEC), int(unix.RTN_UNICAST):
			return "default dev " + linkNameByIndex(r.LinkIndex), nil
		default:
			return "default", nil // чужой тип default — не наша сигнатура
		}
	}
	return "", nil
}

// Apply — мутации netlink-вызовами: отказ одной операции адресен и громок
// (аналог маркера KGATE_FAIL в sh-батче), остальные доезжают до конца.
// Возврат: (исполнено операций, был ли отказ).
func (t *netlinkTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	if len(ops) == 0 {
		return 0, false
	}
	fail := false
	for _, op := range ops {
		if err := t.applyOne(op); err != nil {
			fail = true
			logger("routes: netlink: отказ операции: " + err.Error())
		}
	}
	if fail {
		return len(ops), true
	}
	return len(ops), false
}

func (t *netlinkTransport) applyOne(op routeOp) error {
	switch op.kind {
	case opTableReplace:
		num, err := tableNum(op.table.table)
		if err != nil {
			return err
		}
		if op.table.kind == kindBlock {
			return netlink.RouteReplace(blockReplaceRoute(num, op.table.fam))
		}
		// Interface lookup на каждый apply: tun может быть пересоздан sing-box
		// (новый ifindex); отсутствие utkg — отказ операции (правила не стоят
		// без живого data-path — деградация ловится в rebuild до диффа).
		link, err := netlink.LinkByName(tunIface)
		if err != nil {
			return fmt.Errorf("tun %s: %w", tunIface, err)
		}
		return netlink.RouteReplace(tunReplaceRoute(link.Attrs().Index, num, op.table.fam))
	case opTableFlush:
		num, err := tableNum(op.table.table)
		if err != nil {
			return err
		}
		rs, err := netlink.RouteListFiltered(famNetlink(op.table.fam), &netlink.Route{Table: num}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return fmt.Errorf("листинг таблицы %d на flush: %w", num, err)
		}
		for i := len(rs) - 1; i >= 0; i-- { // с хвоста: как `ip route flush table`
			if err := netlink.RouteDel(&rs[i]); err != nil {
				return err
			}
		}
		return nil
	case opRuleAdd:
		nr, err := netlinkRuleFor(op.rule)
		if err != nil {
			return err
		}
		return netlink.RuleAdd(nr)
	case opRuleDel:
		if nr, ok := op.payload.(*netlink.Rule); ok && nr != nil {
			return netlink.RuleDel(nr) // дословный структурный повтор
		}
		nr, err := netlinkRuleFromLive(op.live)
		if err != nil {
			return err
		}
		return netlink.RuleDel(nr)
	}
	return fmt.Errorf("неизвестная операция %d", op.kind)
}

// tunReplaceRoute — Route-верб "default dev utkg table N" (tun-таблицы
// 5401/5403). Dst — ЯВНЫЙ zero-префикс: vishvananda/netlink отклоняет маршрут
// без Dst/Src/Gw ("either Dst.IP, Src.IP or Gw must be set" — поле 16.12,
// live), default через dev без шлюза обязан нести 0.0.0.0/0 (v6: ::/0).
func tunReplaceRoute(index, table int, fam routeFamily) *netlink.Route {
	return &netlink.Route{
		LinkIndex: index,
		Table:     table,
		Type:      unix.RTN_UNICAST,
		Dst:       zeroRouteDst(fam),
	}
}

// blockReplaceRoute — Route-верб "unreachable default table N" (block-таблицы
// kill-switch 5402/5404): RTN_UNREACHABLE на весь префикс нулевой длины —
// тот же zero-dst-контракт, что и у tun-верба.
func blockReplaceRoute(table int, fam routeFamily) *netlink.Route {
	return &netlink.Route{
		Table: table,
		Type:  unix.RTN_UNREACHABLE,
		Dst:   zeroRouteDst(fam),
	}
}

// zeroRouteDst — zero-префикс default-маршрута по семейству (0.0.0.0/0 | ::/0).
func zeroRouteDst(fam routeFamily) *net.IPNet {
	if fam == famV6 {
		return &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	return &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
}

// isZeroNet — dst покрывает всё адресное пространство семейства (default:
// nil — dump без RTA_DST — либо явный 0.0.0.0/0 | ::/0). Свёрка таблиц
// (tableSignature) обязана узнавать default в ОБЕИХ формах: наш верб теперь
// несёт явный zero-dst.
func isZeroNet(n *net.IPNet) bool {
	if n == nil {
		return true
	}
	ones, _ := n.Mask.Size()
	return n.IP.IsUnspecified() && ones == 0
}

// TunPresent — LinkByName("utkg"); ретрай появления tun — цикл пересборки
// engine (тик супервизора, ≤5 с контракт ADR-0002 п. 5).
func (t *netlinkTransport) TunPresent() bool {
	_, err := netlink.LinkByName(tunIface)
	return err == nil
}

// Subnets — живые подсети интерфейса (netlink.AddrList): v4 — все CIDR,
// v6 — глобальные (GUA/ULA), link-local/loopback отсеиваются; мультиадресность
// сохраняется (PD может делегировать несколько /64). Фолбэк ndm-ID → kernel-имя
// для бриджей ДО ошибки (ndmBridgeKernelName, поле 16.12).
func (t *netlinkTransport) Subnets(iface string) (v4, v6 []string, err error) {
	link, lerr := netlink.LinkByName(iface)
	if lerr != nil {
		br := ndmBridgeKernelName(iface)
		if br == "" {
			return nil, nil, fmt.Errorf("link %s: %w", iface, lerr)
		}
		link, lerr = netlink.LinkByName(br)
		if lerr != nil {
			return nil, nil, fmt.Errorf("link %s и %s: %w", iface, br, lerr)
		}
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil, nil, fmt.Errorf("addr list %s: %w", iface, err)
	}
	for _, a := range addrs {
		if a.IPNet == nil || a.IPNet.IP == nil {
			continue
		}
		// Правило from-селектора смотрит в СЕТЬ (192.168.1.0/24), а не в
		// host-форму адреса интерфейса (192.168.1.1/24).
		ipnet := &net.IPNet{IP: a.IPNet.IP.Mask(a.IPNet.Mask), Mask: a.IPNet.Mask}
		if ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.IsLoopback() {
			continue
		}
		if ipnet.IP.To4() != nil {
			v4 = append(v4, ipnet.String())
		} else {
			v6 = append(v6, ipnet.String())
		}
	}
	return v4, v6, nil
}

// TableNonEmpty — есть ли в таблице хоть один маршрут (подтверждение v6-ноги
// в ndm-таблице 16387 для kill_switch=backup; ошибка чтения = непустоты нет —
// fail-closed, как execFailed-поверхность sh-пути).
func (t *netlinkTransport) TableNonEmpty(fam routeFamily, table string) bool {
	num, err := tableNum(table)
	if err != nil {
		return false
	}
	rs, err := netlink.RouteListFiltered(famNetlink(fam), &netlink.Route{Table: num}, netlink.RT_FILTER_TABLE)
	return err == nil && len(rs) > 0
}

// linkNameByIndex — ifindex → имя линка; неопознанный — "" (caller решает:
// сигнатура по имени — parity с sh-листингом).
func linkNameByIndex(index int) string {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return ""
	}
	return l.Attrs().Name
}

// canonicalRuleTail — канонический хвост живого правила (валюта identity
// fam|pref|tail). Форма — морфология `ip rule show`:
// from X [to Y] [fwmark M[/mask]] [iif I] [oif O] lookup T. For to_tbl-правил
// kernel отдаёт RTN_UNSPEC (netlink v1.3.1 action не декодирует) → lookup;
// именованные действия (blackhole/unreachable/…) рендерятся именем — свёрка
// identity и charset-барьер ruleTailOK работают на той же форме, что и в sh.
func canonicalRuleTail(r netlink.Rule) string {
	parts := []string{"from " + netIPNetOrAll(r.Src)}
	if r.Dst != nil {
		parts = append(parts, "to "+r.Dst.String())
	}
	if m := netlinkMarkToken(r); m != "" {
		parts = append(parts, "fwmark "+m)
	}
	if r.IifName != "" {
		parts = append(parts, "iif "+r.IifName)
	}
	if r.OifName != "" {
		parts = append(parts, "oif "+r.OifName)
	}
	switch r.Type {
	case unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT, unix.RTN_THROW:
		parts = append(parts, ruleTypeName(r.Type))
	default:
		parts = append(parts, "lookup "+tableName(r.Table))
	}
	return strings.Join(parts, " ")
}

func netIPNetOrAll(n *net.IPNet) string {
	if n == nil {
		return "all"
	}
	return n.String()
}

func ruleTypeName(t uint8) string {
	switch t {
	case unix.RTN_BLACKHOLE:
		return "blackhole"
	case unix.RTN_UNREACHABLE:
		return "unreachable"
	case unix.RTN_PROHIBIT:
		return "prohibit"
	case unix.RTN_THROW:
		return "throw"
	}
	return strconv.Itoa(int(t))
}

// netlinkMarkToken — fwmark-токен правила для iptables-верба (-m mark
// --mark value[/mask]): детерминированный 0x-hex рендер из структурных полей
// (десятичная форма ip-листинга канонизирована к hex). Маска — только
// ненулевая: семантика mark&mask == value зеркалится в kill-исключении.
// Поле-факт (16.12): fwmark 0xffffaaa/0xffffaab/0xffffaac → таблицы
// 4096/4098/4100.
func netlinkMarkToken(r netlink.Rule) string {
	if r.Mark == 0 && r.Mask == nil {
		return ""
	}
	m := fmt.Sprintf("0x%x", r.Mark)
	if r.Mask != nil && *r.Mask != 0 {
		m += fmt.Sprintf("/0x%x", *r.Mask)
	}
	return m
}

// netlinkRuleFor — Rule для opRuleAdd из канонического desired-правила
// (NewRule-база: отрицательные дефолты Suppress*/Goto/Flow не энкодятся;
// Family явно — v6-нога не зависит от адресной эвристики).
func netlinkRuleFor(r routeRule) (*netlink.Rule, error) {
	src, err := parsePlanCIDR(r.from)
	if err != nil {
		return nil, err
	}
	nr := netlink.NewRule()
	nr.Priority = r.pref
	nr.Family = famNetlink(r.fam)
	nr.Src = src
	if r.to != "" {
		dst, err := parsePlanCIDR(r.to)
		if err != nil {
			return nil, err
		}
		nr.Dst = dst
	}
	tbl, err := tableNum(r.table)
	if err != nil {
		return nil, err
	}
	nr.Table = tbl
	return nr, nil
}

// parsePlanCIDR — CIDR валюты плана (источник — живые подсети интерфейса,
// валидированные ParseCIDR при чтении); повторная валидация — граница
// netlink-вызова, отказ громкий.
func parsePlanCIDR(cidr string) (*net.IPNet, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet == nil {
		return nil, fmt.Errorf("%q не CIDR", cidr)
	}
	return ipnet, nil
}

// netlinkRuleFromLive — структурная реконструкция правила из канонического
// хвоста для del (фолбэк, когда payload-идентичности нет: фейк-транспорт,
// собственные правила). Строгий парсер: неизвестный селектор — отказ (del не
// строится, тик повторит — fail-closed, как ruleTailOK в sh-пути).
func netlinkRuleFromLive(l liveRule) (*netlink.Rule, error) {
	nr := netlink.NewRule()
	nr.Priority = l.pref
	nr.Family = famNetlink(l.fam)
	toks := strings.Fields(l.tail)
	for i := 0; i < len(toks); i++ {
		switch toks[i] {
		case "from":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: from без значения", l.tail)
			}
			i++
			if toks[i] != "all" {
				ipnet, err := parsePlanCIDR(toks[i])
				if err != nil {
					return nil, fmt.Errorf("хвост %q: %v", l.tail, err)
				}
				nr.Src = ipnet
			}
		case "to":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: to без значения", l.tail)
			}
			i++
			ipnet, err := parsePlanCIDR(toks[i])
			if err != nil {
				return nil, fmt.Errorf("хвост %q: %v", l.tail, err)
			}
			nr.Dst = ipnet
		case "fwmark":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: fwmark без значения", l.tail)
			}
			i++
			mark, mask, err := parseMarkToken(toks[i])
			if err != nil {
				return nil, fmt.Errorf("хвост %q: %v", l.tail, err)
			}
			nr.Mark = mark
			if mask != 0 {
				nr.Mask = &mask
			}
		case "iif":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: iif без значения", l.tail)
			}
			i++
			nr.IifName = toks[i]
		case "oif":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: oif без значения", l.tail)
			}
			i++
			nr.OifName = toks[i]
		case "lookup":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("хвост %q: lookup без таблицы", l.tail)
			}
			i++
			tbl, err := tableNum(toks[i])
			if err != nil {
				return nil, fmt.Errorf("хвост %q: %v", l.tail, err)
			}
			nr.Table = tbl
		case "blackhole":
			nr.Type = unix.RTN_BLACKHOLE
		case "unreachable":
			nr.Type = unix.RTN_UNREACHABLE
		case "prohibit":
			nr.Type = unix.RTN_PROHIBIT
		case "throw":
			nr.Type = unix.RTN_THROW
		default:
			return nil, fmt.Errorf("хвост %q: неизвестный селектор %q", l.tail, toks[i])
		}
	}
	return nr, nil
}

// parseMarkToken — fwmark-значение из канонического токена (0x-hex/decimal,
// опционально /mask; charset уже проверен ruleTailOK/netlinkMarkToken).
func parseMarkToken(tok string) (mark, mask uint32, err error) {
	part := func(s string) (uint32, error) {
		base := 10
		if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
			base, s = 16, s[2:]
		}
		v, e := strconv.ParseUint(s, base, 32)
		if e != nil {
			return 0, fmt.Errorf("fwmark %q: %v", tok, e)
		}
		return uint32(v), nil
	}
	v, m, hasMask := strings.Cut(tok, "/")
	mark, err = part(v)
	if err != nil {
		return 0, 0, err
	}
	if !hasMask {
		return mark, 0, nil
	}
	mask, err = part(m)
	if err != nil {
		return 0, 0, err
	}
	return mark, mask, nil
}
