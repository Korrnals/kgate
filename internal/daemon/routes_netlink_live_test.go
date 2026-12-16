package daemon

// routes_netlink_live_test — интеграционные тесты netlinkTransport на ЖИВОМ
// ядре (kgate-017). Гейты: env KGATE_NETLINK_LIVE=1 + root (netlink-мутации
// требуют CAP_NET_ADMIN; в CI/локале без рута тесты SKIP-ятся с пометкой).
// Мутации surgical: тестовая таблица 5401 (собственность kgate, на dev-хостах
// не используется) и TEST-NET-3 203.0.113.0/24 (RFC 5737, не маршрутизируется);
// cleanup идемпотентен в defer.
//
// Прогон: sudo KGATE_NETLINK_LIVE=1 go test ./internal/daemon/ -run Live -v

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// liveGate — общий гейт живых netlink-тестов: env + root.
func liveGate(t *testing.T) {
	t.Helper()
	if os.Getenv("KGATE_NETLINK_LIVE") != "1" {
		t.Skip("live netlink-тест: требует root и KGATE_NETLINK_LIVE=1 (мутит правила/таблицы на хосте); прогон: sudo KGATE_NETLINK_LIVE=1 go test ./internal/daemon/ -run Live -v")
	}
	if os.Geteuid() != 0 {
		t.Skip("live netlink-тест: только root (netlink-мутации требуют CAP_NET_ADMIN)")
	}
}

const liveTestSubnet = "203.0.113.0/24" // TEST-NET-3 (RFC 5737)

// cleanupLiveRule — идемпотентная уборка тестового правила.
func cleanupLiveRule(t *testing.T, pref int) {
	t.Helper()
	r := netlink.NewRule()
	r.Priority = pref
	r.Family = netlink.FAMILY_V4
	if err := netlink.RuleDel(r); err != nil {
		t.Logf("cleanup: rule del pref %d: %v (не ошибка, если правила уже нет)", pref, err)
	}
}

// TestLiveNetlinkTransportRuleLifecycle — полный цикл правила: add → ReadLive
// видит канонический хвост → del по payload-идентичности → пропало.
func TestLiveNetlinkTransportRuleLifecycle(t *testing.T) {
	liveGate(t)
	ttr := newNetlinkTransport()
	const pref = prefLAN // 7850 — собственность kgate; на dev-хосте пуст
	defer cleanupLiveRule(t, pref)

	_, ipnet, err := net.ParseCIDR(liveTestSubnet)
	if err != nil {
		t.Fatalf("CIDR: %v", err)
	}
	r := netlink.NewRule()
	r.Priority = pref
	r.Family = netlink.FAMILY_V4
	r.Src, r.Dst = ipnet, ipnet
	r.Table = unix.RT_TABLE_MAIN
	if err := netlink.RuleAdd(r); err != nil {
		t.Fatalf("RuleAdd: %v (не root?)", err)
	}

	live, err := ttr.ReadLive()
	if err != nil {
		t.Fatalf("ReadLive: %v", err)
	}
	var found *liveRule
	for i := range live.rules {
		if l := live.rules[i]; l.fam == famV4 && l.pref == pref {
			found = &live.rules[i]
		}
	}
	if found == nil {
		t.Fatalf("ReadLive не увидел правило pref %d после add (правил: %d v4)", pref, len(live.rules))
	}
	wantTail := "from " + liveTestSubnet + " to " + liveTestSubnet + " lookup main"
	if found.tail != wantTail {
		t.Errorf("канонический хвост %q, хочу %q", found.tail, wantTail)
	}
	if found.payload == nil {
		t.Error("payload-идентичность пуста — del не сможет повторить структуру")
	}

	// del через движковую операцию (payload — дословный структурный повтор)
	n, fail := ttr.Apply([]routeOp{{kind: opRuleDel, live: *found, payload: found.payload}}, func(string) {})
	if fail || n != 1 {
		t.Fatalf("Apply del: n=%d fail=%v", n, fail)
	}
	live, err = ttr.ReadLive()
	if err != nil {
		t.Fatalf("ReadLive (повтор): %v", err)
	}
	for _, l := range live.rules {
		if l.fam == famV4 && l.pref == pref {
			t.Errorf("правило pref %d осталось после del", pref)
		}
	}
}

// TestLiveNetlinkTransportUnreachableTable — unreachable default в тестовой
// таблице: replace-операция → сигнатура blockSignature → flush → пусто.
func TestLiveNetlinkTransportUnreachableTable(t *testing.T) {
	liveGate(t)
	ttr := newNetlinkTransport()
	const tbl = tblTunV4 // 5401 — собственность kgate
	defer func() {
		if _, fail := ttr.Apply([]routeOp{{kind: opTableFlush, table: tableRoute{fam: famV4, table: tbl, kind: kindBlock}}}, func(string) {}); fail {
			t.Logf("cleanup: flush таблицы %s с отказом", tbl)
		}
	}()

	n, fail := ttr.Apply([]routeOp{{kind: opTableReplace, table: tableRoute{fam: famV4, table: tbl, kind: kindBlock}}}, func(string) {})
	if fail || n != 1 {
		t.Fatalf("Apply replace (unreachable): n=%d fail=%v (не root?)", n, fail)
	}
	live, err := ttr.ReadLive()
	if err != nil {
		t.Fatalf("ReadLive: %v", err)
	}
	if got := live.tables[tableKey(famV4, tbl)]; got != blockSignature {
		t.Errorf("сигнатура таблицы %s: %q, хочу %q", tbl, got, blockSignature)
	}
	// TableNonEmpty согласен со снапшотом
	if !ttr.TableNonEmpty(famV4, tbl) {
		t.Error("TableNonEmpty = false при живом unreachable default")
	}
	n, fail = ttr.Apply([]routeOp{{kind: opTableFlush, table: tableRoute{fam: famV4, table: tbl, kind: kindBlock}}}, func(string) {})
	if fail || n != 1 {
		t.Fatalf("Apply flush: n=%d fail=%v", n, fail)
	}
	live, err = ttr.ReadLive()
	if err != nil {
		t.Fatalf("ReadLive (после flush): %v", err)
	}
	if got := live.tables[tableKey(famV4, tbl)]; got != "" {
		t.Errorf("таблица %s не пуста после flush: %q", tbl, got)
	}
}

// TestLiveNetlinkTransportSubnetsLoopback — Subnets(lo): loopback отсеивается
// (127.0.0.0/8 не попадает в валюту подсетей), ошибок нет.
func TestLiveNetlinkTransportSubnetsLoopback(t *testing.T) {
	liveGate(t)
	ttr := newNetlinkTransport()
	v4, v6, err := ttr.Subnets("lo")
	if err != nil {
		t.Fatalf("Subnets(lo): %v", err)
	}
	if len(v4)+len(v6) != 0 {
		t.Errorf("Subnets(lo) вернул %v / %v — loopback должен отсеиваться", v4, v6)
	}
}

// TestLiveNetlinkTransportDiscovery — прод-discovery читает живой rule-листинг
// и main без ошибок (на пустом dev-хосте: 0 марок, WAN "" — fail-closed
// контракт, не падение).
func TestLiveNetlinkTransportDiscovery(t *testing.T) {
	liveGate(t)
	d := netlinkDiscovery()
	if _, err := d.rules(famV4); err != nil {
		t.Errorf("rules(v4): %v (не root?)", err)
	}
	if _, err := d.rules(famV6); err != nil {
		t.Errorf("rules(v6): %v", err)
	}
	if _, err := d.main(); err != nil {
		t.Errorf("main: %v", err)
	}
}
