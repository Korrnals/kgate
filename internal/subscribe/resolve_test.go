package subscribe

// resolve_test — bootstrap-резолв hostname-узлов подписки (слайс
// subscribe-bootstrap 19.12, HYST-058). Сетевой DNS I/O подменяется сеамом
// ResolveHostFn (мок-резолвер); пинуются: разбор ServerHost во ВСЕХ парсерах,
// byte-стабильность фид-хэша IP-фидов (omitempty) и одноразовая смена хэша
// hostname-фидов, агрегация ResolveNodeHosts (дедуп, первый IPv4, AAAA-игнор,
// failed), пины PinResolvedServers (ServerHost переживает пин), MergeResolvedPins
// (fresh > state > unresolved), round-trip RouterState.Resolved с легаси-state.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestServerHostFor(t *testing.T) {
	cases := []struct{ in, want string }{
		{"203.0.113.10", ""}, // IPv4-литерал — резолвить нечего
		{"2001:db8::1", ""},  // IPv6-литерал (без скобок — Hostname() уже снял)
		{"", ""},             // пусто
		{"cdn.example.net", "cdn.example.net"},
	}
	for _, c := range cases {
		if got := serverHostFor(c.in); got != c.want {
			t.Fatalf("serverHostFor(%q) = %q, хочу %q", c.in, got, c.want)
		}
	}
}

// ServerHost заполняется во ВСЕХ парсерах: hostname остаётся целью резолва,
// IP-литерал даёт "" (omitempty).
func TestParseServerHost_AllParsers(t *testing.T) {
	// URI-парсеры: hostname + IP рядом
	list := strings.Join([]string{
		"vless://uuid-1@cdn.example.net:443?sni=a#V1",
		"vless://uuid-2@203.0.113.21:443?sni=a#V2",
		"hysteria2://p1@cdn2.example.net:443,20000-50000/?sni=a#H1",
		"hysteria2://p2@203.0.113.22:443/?sni=a#H2",
		"trojan://pw@cdn3.example.net:443?sni=a#T1",
		"trojan://pw@203.0.113.23:443?sni=a#T2",
		"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:pw1")) + "@cdn4.example.net:443#S1",
		"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:pw2")) + "@203.0.113.24:443#S2",
	}, "\n")
	nodes, err := Parse([]byte(list))
	if err != nil {
		t.Fatalf("список не парсится: %v", err)
	}
	want := map[string]string{
		"sub-V1": "cdn.example.net", "sub-V2": "",
		"sub-H1": "cdn2.example.net", "sub-H2": "", // порт-хоппинг не теряет hostname
		"sub-T1": "cdn3.example.net", "sub-T2": "",
		"sub-S1": "cdn4.example.net", "sub-S2": "",
	}
	for _, n := range nodes {
		if n.ServerHost != want[n.Tag] {
			t.Fatalf("узел %s: ServerHost=%q, хочу %q", n.Tag, n.ServerHost, want[n.Tag])
		}
		if want[n.Tag] != "" && n.Outbound["server"] != want[n.Tag] {
			t.Fatalf("узел %s: до пина server должен быть hostname: %v", n.Tag, n.Outbound["server"])
		}
	}
	if len(nodes) != len(want) {
		t.Fatalf("распарсилось %d узлов, хочу %d", len(nodes), len(want))
	}

	// sing-box JSON: hostname-сервер
	jn, err := Parse([]byte(`{"outbounds":[{"type":"vless","tag":"j1","server":"cdn5.example.net","server_port":443,"uuid":"u"}]}`))
	if err != nil {
		t.Fatalf("JSON не парсится: %v", err)
	}
	if jn[0].ServerHost != "cdn5.example.net" {
		t.Fatalf("sing-box JSON: ServerHost=%q, хочу cdn5.example.net", jn[0].ServerHost)
	}
}

// ГЛАВНЫЙ хэш-пин subscribe-bootstrap: IP-фиды байт-в-байт прежние
// (server_host не появляется в JSON — omitempty), hostname-фиды меняют
// канонический JSON — одноразовая пере-применка (задокументирована).
func TestNodesFeedHash_ServerHostStability(t *testing.T) {
	ipNodes, err := Parse([]byte("hysteria2://p@203.0.113.21:443/?sni=a#A\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(ipNodes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "server_host") {
		t.Fatalf("IP-узел несёт server_host — фид-хэш старых IP-фидов сдвинулся (ломает no-change без повода):\n%s", b)
	}
	// хэш IP-узла = хэш узла в форме ДО слайса (поля tag/type/outbound/raw_server)
	oldShape := []Node{{Tag: ipNodes[0].Tag, Type: ipNodes[0].Type, Outbound: ipNodes[0].Outbound, RawServer: ipNodes[0].RawServer}}
	hNew, err := NodesFeedHash(ipNodes)
	if err != nil {
		t.Fatal(err)
	}
	hOld, err := NodesFeedHash(oldShape)
	if err != nil {
		t.Fatal(err)
	}
	if hNew != hOld {
		t.Fatal("хэш IP-узла разошёлся со старой формой узла — byte-стабильность сломана")
	}

	hostNodes, err := Parse([]byte("hysteria2://p@cdn.example.net:443/?sni=a#A\n"))
	if err != nil {
		t.Fatal(err)
	}
	bh, err := json.Marshal(hostNodes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bh), `"server_host":"cdn.example.net"`) {
		t.Fatalf("hostname-узел потерял server_host (цель резолва):\n%s", bh)
	}
	// канонический JSON ИЗМЕНИЛСЯ против прежней формы — осознанный
	// одноразовый re-apply hostname-фидов (см. Node.ServerHost)
	hHost, err := NodesFeedHash(hostNodes)
	if err != nil {
		t.Fatal(err)
	}
	hHostOld, err := NodesFeedHash([]Node{{Tag: hostNodes[0].Tag, Type: hostNodes[0].Type, Outbound: hostNodes[0].Outbound, RawServer: hostNodes[0].RawServer}})
	if err != nil {
		t.Fatal(err)
	}
	if hHost == hHostOld {
		t.Fatal("hostname-узел НЕ сменил хэш — против мандата (one-time re-apply не произойдёт, демон не увидит фид)")
	}
}

func TestRouterState_ResolvedRoundTripAndLegacy(t *testing.T) {
	// round-trip: поле пишет CLI/демон, читают оба
	st := &RouterState{URL: "https://sub.example.net/sub/x", Nodes: []string{"sub-a"},
		Resolved: map[string]string{"cdn.example.net": "203.0.113.10"}, LastResult: "applied-cli"}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRouterState(b)
	if err != nil {
		t.Fatalf("ParseRouterState: %v", err)
	}
	if back.Resolved["cdn.example.net"] != "203.0.113.10" {
		t.Fatalf("resolved не пережил round-trip: %+v", back)
	}
	// легаси: старые state без resolved = nil-карта (обратная совместимость)
	legacy, err := ParseRouterState([]byte(`{"url":"https://sub.example.net/sub/x","nodes":["sub-a"]}`))
	if err != nil {
		t.Fatalf("легаси-state не читается: %v", err)
	}
	if legacy.Resolved != nil {
		t.Fatalf("легаси-state должен давать nil Resolved, есть %+v", legacy.Resolved)
	}
	// битый JSON — ошибка (тихая трактовка «не настроена» искажает владение)
	if _, err := ParseRouterState([]byte("{битый")); err == nil {
		t.Fatal("битый JSON состояния обязан ошибаться")
	}
}

// мок-резолвер: подмена ResolveHostFn — агрегация без сети.
func TestResolveNodeHosts_MockResolver(t *testing.T) {
	orig := ResolveHostFn
	t.Cleanup(func() { ResolveHostFn = orig })

	calls := []string{}
	ResolveHostFn = func(host string, resolvers []string) ([]string, error) {
		calls = append(calls, host+"|"+strings.Join(resolvers, ","))
		switch host {
		case "cdn.example.net":
			return []string{"2001:db8::1", "203.0.113.10", "203.0.113.11"}, nil // AAAA первая — игнор
		case "cdn2.example.net":
			return []string{"2001:db8::2"}, nil // только AAAA = failed
		case "dead.example.net":
			return nil, errResolveMock
		}
		return nil, errResolveMock
	}
	nodes := []Node{
		{Tag: "sub-a", Type: "hysteria2", ServerHost: "cdn.example.net"},
		{Tag: "sub-a2", Type: "vless", ServerHost: "cdn.example.net"},        // дубль hostname — один резолв
		{Tag: "sub-ip", Type: "vless", ServerHost: ""},                       // IP-узел — мимо
		{Tag: "sub-aaaa", Type: "trojan", ServerHost: "cdn2.example.net"},    // AAAA-only
		{Tag: "sub-dead", Type: "hysteria2", ServerHost: "dead.example.net"}, // ошибка резолва
	}
	resolved, failed := ResolveNodeHosts(nodes, []string{"10.0.0.1", "10.0.0.2"})
	if resolved["cdn.example.net"] != "203.0.113.10" {
		t.Fatalf("первый IPv4 не выбран (AAAA должен игнорироваться): %v", resolved)
	}
	if len(resolved) != 1 {
		t.Fatalf("resolved лишний: %v", resolved)
	}
	if strings.Join(failed, ",") != "cdn2.example.net,dead.example.net" {
		t.Fatalf("failed неверен: %v", failed)
	}
	if len(calls) != 3 {
		t.Fatalf("резолвов %d, хочу 3 (дедуп hostname; IP-узел мимо): %v", len(calls), calls)
	}
	for _, c := range calls {
		if !strings.HasSuffix(c, "|10.0.0.1,10.0.0.2") {
			t.Fatalf("список резолверов не доехал в lookup: %q", c)
		}
	}

	// system-путь: пустой список резолверов доходит как есть
	calls = nil
	_, _ = ResolveNodeHosts(nodes, nil)
	if !strings.HasSuffix(calls[0], "|") {
		t.Fatalf("system-путь должен звать lookup с пустым списком: %q", calls[0])
	}
}

var errResolveMock = errMockResolve{}

type errMockResolve struct{}

func (errMockResolve) Error() string { return "mock: resolve refused" }

// Пины маршрутизации пинов: ServerHost переживает пин (источник пере-резолва),
// nil-карта — no-op, хосты вне карты не трогаются; НЕ-IP пин (root-подмена
// state) — rejected, узел не пинуется (P3 ре-ревью d28ee5d2).
func TestPinResolvedServers(t *testing.T) {
	nodes := []Node{
		{Tag: "sub-a", Type: "hysteria2", ServerHost: "cdn.example.net",
			Outbound: map[string]any{"type": "hysteria2", "server": "cdn.example.net", "server_port": 443, "password": "p"}},
		{Tag: "sub-b", Type: "vless", ServerHost: "other.example.net",
			Outbound: map[string]any{"type": "vless", "server": "other.example.net", "server_port": 443, "uuid": "u"}},
		{Tag: "sub-ip", Type: "vless", ServerHost: "",
			Outbound: map[string]any{"type": "vless", "server": "203.0.113.99", "server_port": 443, "uuid": "u"}},
		{Tag: "sub-poison", Type: "vless", ServerHost: "evil.example.net",
			Outbound: map[string]any{"type": "vless", "server": "evil.example.net", "server_port": 443, "uuid": "u"}},
	}
	pinned, rejected := PinResolvedServers(nodes, map[string]string{
		"cdn.example.net":  "203.0.113.10",
		"evil.example.net": "rm -rf / || not-an-ip", // root-подмена state
	})
	if pinned != 1 {
		t.Fatalf("запинено %d, хочу 1", pinned)
	}
	if len(rejected) != 1 || rejected[0] != "evil.example.net" {
		t.Fatalf("НЕ-IP пин обязан попасть в rejected: %v", rejected)
	}
	if nodes[0].Outbound["server"] != "203.0.113.10" {
		t.Fatalf("пин не лёг в server: %v", nodes[0].Outbound["server"])
	}
	if nodes[0].ServerHost != "cdn.example.net" {
		t.Fatalf("пин затёр ServerHost (%q) — источник пере-резолва потерян", nodes[0].ServerHost)
	}
	if nodes[1].Outbound["server"] != "other.example.net" {
		t.Fatalf("хост вне карты тронут: %v", nodes[1].Outbound["server"])
	}
	if nodes[2].Outbound["server"] != "203.0.113.99" {
		t.Fatalf("IP-узел (ServerHost='') тронут: %v", nodes[2].Outbound["server"])
	}
	if nodes[3].Outbound["server"] != "evil.example.net" {
		t.Fatalf("НЕ-IP пин просочился в outbound (root-подмена): %v", nodes[3].Outbound["server"])
	}
	pinned, rejected = PinResolvedServers(nodes, nil)
	if pinned != 0 || rejected != nil {
		t.Fatalf("nil-карта обязана быть no-op: pinned=%d rejected=%v", pinned, rejected)
	}
}

// MergeResolvedPins: свежий system-резолв приоритетен, state достраивает
// незарешолвленное (главный ротационный путь), ни то ни другое = unresolved.
func TestMergeResolvedPins(t *testing.T) {
	fresh := map[string]string{"fresh.example.net": "203.0.113.40"}
	state := map[string]string{
		"stale-but-resolvable.example.net": "203.0.113.41", // fresh сильнее
		"state-only.example.net":           "203.0.113.42", // главный ротационный кейс
	}
	pins, unresolved := MergeResolvedPins(fresh, []string{"stale-but-resolvable.example.net", "state-only.example.net", "never.example.net"}, state)
	if pins["fresh.example.net"] != "203.0.113.40" || pins["stale-but-resolvable.example.net"] != "203.0.113.41" {
		t.Fatalf("свежий резолв обязан приоритетнее state: %v", pins)
	}
	if pins["state-only.example.net"] != "203.0.113.42" {
		t.Fatalf("state-пин не достроен (ротация при мёртвом DNS ноутбука сломана): %v", pins)
	}
	if strings.Join(unresolved, ",") != "never.example.net" {
		t.Fatalf("unresolved неверен: %v", unresolved)
	}
	// без state: все failed уходят в unresolved
	pins, unresolved = MergeResolvedPins(map[string]string{}, []string{"a.example.net", "b.example.net"}, nil)
	if len(pins) != 0 || strings.Join(unresolved, ",") != "a.example.net,b.example.net" {
		t.Fatalf("bootstrap без state: pins=%v unresolved=%v", pins, unresolved)
	}
}

func TestDialAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.0.1", "10.0.0.1:53"},
		{"10.0.0.1:5353", "10.0.0.1:5353"},  // нестандартный порт
		{"2001:db8::1", "[2001:db8::1]:53"}, // IPv6-литерал — Dial требует скобки
		{"[2001:db8::1]:53", "[2001:db8::1]:53"},
	}
	for _, c := range cases {
		if got := dialAddr(c.in); got != c.want {
			t.Fatalf("dialAddr(%q) = %q, хочу %q", c.in, got, c.want)
		}
	}
}

func TestFirstIPv4(t *testing.T) {
	if got := firstIPv4([]string{"2001:db8::1", "203.0.113.10", "203.0.113.11"}); got != "203.0.113.10" {
		t.Fatalf("firstIPv4 = %q", got)
	}
	if got := firstIPv4([]string{"2001:db8::1"}); got != "" {
		t.Fatalf("AAAA-only обязан давать пусто: %q", got)
	}
	if got := firstIPv4(nil); got != "" {
		t.Fatalf("пустой ответ обязан давать пусто: %q", got)
	}
}
