package subscribe

// resolve.go — bootstrap-резолв hostname-узлов подписки (слайс
// subscribe-bootstrap 19.12, закрывает блокер HYST-058 «нулевая ротация»).
//
// TL-дизайн (ратифицирован, не пересматривается): роутеру НЕ нужен рабочий
// резолвер. CLI apply/update исполняется на ноутбуке — при кризисе ротации у
// него есть интернет через телефон/hotspot, system-резолвер отвечает: CLI
// резолвит hostname → пинует IP в Outbound["server"] и ЗАПИСЫВАЕТ
// hostname→IP в роутерный state (RouterState.Resolved). Daemon при refresh
// получает новый фид (тот же hostname, новые креды) → пинует IP из state →
// своп с новыми кредами работает. Ноль резолва на роутере; bootstrap_dns —
// опциональный конфиговый резерв, не обязательный путь.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// resolveLookupTimeout — потолок ОДНОГО резолва одного hostname (system-
// резолвер или конкретный bootstrap-сервер). Демон зовёт резолв из
// apply-цикла под tickMu: окно обязано оставаться кратким — один hostname
// за 5s, не «фетч-таймаут × N узлов».
const resolveLookupTimeout = 5 * time.Second

// ResolveHostFn — сеам резолва: оба пути (system и bootstrap-серверы)
// подменяются одним var'ом — сетевой DNS I/O в юнит-тесты не тащим
// (демон-тесты подменяют тоже: cross-package — var экспортный).
// Прод-значение — resolveLookup.
var ResolveHostFn = resolveLookup

// ResolveNodeHosts резолвит уникальные hostname-узлы фида (Node.ServerHost;
// IP-литералы и пустые — мимо: резолвить нечего). resolvers пустой —
// system-резолвер (ctx-обрезанный net.LookupHost); задан — DNS-серверы по
// порядку до первого непустого ответа. Возвращает host→первый IPv4: AAAA
// игнорируется — Outbound["server"] одно-семейное строковое поле, полевой
// пин = IPv4-фронт (cdn-сервер). failed — hostname'ы, на которые ответа нет
// (ошибка резолва ИЛИ только AAAA). resolveLookupTimeout на попытку.
func ResolveNodeHosts(nodes []Node, resolvers []string) (resolved map[string]string, failed []string) {
	resolved = map[string]string{}
	seen := map[string]bool{}
	for _, n := range nodes {
		h := n.ServerHost
		if h == "" || seen[h] || net.ParseIP(h) != nil {
			continue // exported API: гард от IP-литерала/дубля сверх serverHostFor
		}
		seen[h] = true
		ips, err := ResolveHostFn(h, resolvers)
		if err != nil {
			failed = append(failed, h)
			continue
		}
		ip := firstIPv4(ips)
		if ip == "" {
			failed = append(failed, h)
			continue
		}
		resolved[h] = ip
	}
	return resolved, failed
}

// PinResolvedServers подставляет резолвнутые IP в аутбаунды узлов:
// Outbound["server"] = IP, ServerHost остаётся hostname (источник
// пере-резолва). Хосты вне resolved не трогаются; nil-карта — no-op (пин
// «резолва никогда не было» = hostname остаётся как есть, деградация).
// НЕ-IP значение пина (root-подмена state.Resolved — defense-in-depth,
// P3 ре-ревью d28ee5d2) НЕ пинуется: хост возвращается в rejected, вызывающий
// трактует его как unresolved (WARN) и в state не пере-persistит. Возвращает
// число запиненных узлов и список hostname'ов с отброшенными пинами.
func PinResolvedServers(nodes []Node, resolved map[string]string) (pinned int, rejected []string) {
	if resolved == nil {
		return 0, nil
	}
	for i := range nodes {
		h := nodes[i].ServerHost
		if h == "" {
			continue
		}
		ip, ok := resolved[h]
		if !ok || ip == "" {
			continue
		}
		if net.ParseIP(ip) == nil {
			rejected = append(rejected, h) // содержимое пина НЕ эхоим (root-контроль)
			continue
		}
		if nodes[i].Outbound == nil {
			nodes[i].Outbound = map[string]any{}
		}
		nodes[i].Outbound["server"] = ip
		pinned++
	}
	return pinned, rejected
}

// MergeResolvedPins — итоговая карта пинов CLI apply (чистая функция):
// свежий system-резолв приоритетен, state-пины достраивают незарешолвленное
// (главный ротационный кейс: ноутбучный DNS тоже под фильтром, последний
// известный IP живёт в роутерном state → пин из state, конфиг поднимается
// без единого резолва). unresolved — hostname'ы без свежего резолва И без
// state-пина: остаются hostname в конфиге (деградация как есть — демона
// защитит health-gate/rollback; повторный apply с рабочим DNS починит).
func MergeResolvedPins(fresh map[string]string, failed []string, stateResolved map[string]string) (pins map[string]string, unresolved []string) {
	pins = map[string]string{}
	for h, ip := range fresh {
		pins[h] = ip
	}
	for _, h := range failed {
		if ip, ok := stateResolved[h]; ok && ip != "" {
			pins[h] = ip // carry-over: пин из state — тоже факт для следующего refresh
			continue
		}
		unresolved = append(unresolved, h)
	}
	return pins, unresolved
}

// resolveLookup — прод-реализация ResolveHostFn: resolvers пустой →
// system-резолвер (DefaultResolver, тот же путь, что net.LookupHost, но
// с ctx-потолком resolveLookupTimeout); заданы — по порядку до первого
// непустого ответа (net.Resolver с PreferGo и Dial на указанный сервер —
// запрос идёт ИМЕННО туда, мимо resolv.conf роутера/ноутбука).
func resolveLookup(host string, resolvers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), resolveLookupTimeout)
	defer cancel()
	if len(resolvers) == 0 {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
	var lastErr error
	for _, r := range resolvers {
		server := strings.TrimSpace(r)
		if server == "" {
			continue
		}
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, dialAddr(server))
			},
		}
		ips, err := res.LookupHost(ctx, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("%s: пустой ответ", server)
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("список bootstrap-резолверов пуст")
	}
	return nil, lastErr
}

// dialAddr — адрес DNS-сервера для Dial резолвера: голый IP → IP:53;
// IPv6-литерал → [v6]:53 (Dial требует скобки); уже с портом (10.0.0.1:5353,
// [v6]:53) — как есть (нестандартный порт, model.Validate пропускает
// только IP-литералы — форма с портом сюда попадает лишь из resolveLookup
// будущих расширений, гард без ослабления валидации).
func dialAddr(server string) string {
	if strings.Contains(server, ":") {
		if net.ParseIP(server) != nil {
			return "[" + server + "]:53"
		}
		return server
	}
	return server + ":53"
}

// firstIPv4 — первый IPv4 из ответа резолва (AAAA игнор: одно-семейное
// поле server — см. ResolveNodeHosts). Порядок ответа сохраняется.
func firstIPv4(ips []string) string {
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}
