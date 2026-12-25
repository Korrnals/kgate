// routepin_gateway_test.go — P0-1 (on-link/туннельные дефолты не становятся
// целью верба; без валидного next-hop вербов нет) + P1-3 (TTL-кэш шлюза).
package daemon

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestRoutePinNextHop(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		table string
		gw    string
		iface string
		ok    bool
	}{
		{
			// Клин 24.12: on-link-плечо туннеля первым, физика вторым —
			// берётся ВТОРАЯ запись.
			name:  "onlink-tun-first-physical-second",
			table: "0.0.0.0/0 0.0.0.0 Proxy0\n0.0.0.0/0 10.0.4.1 UsbLte0\n",
			gw:    "10.0.4.1", iface: "UsbLte0", ok: true,
		},
		{
			// Физика до on-link: первая подходящая побеждает.
			name:  "physical-first",
			table: "0.0.0.0/0 192.168.1.1 Eth0\n0.0.0.0/0 0.0.0.0 Proxy0\n",
			gw:    "192.168.1.1", iface: "Eth0", ok: true,
		},
		{
			// Только on-link/туннельные дефолты (NAT-дом с поднятым туннелем,
			// аплинк-плечо отсутствует) — валидного next-hop НЕТ.
			name:  "only-onlink-and-tun",
			table: "0.0.0.0/0 0.0.0.0 Proxy0\n0.0.0.0/0 10.9.9.1 utkg0\n",
			ok:    false,
		},
		{
			// Пустой/мусорный рендер (sentinel breaker'а, отказ show).
			name:  "sentinel-and-empty",
			table: "ERR(ndm core недоступен: circuit-breaker открыт)\n\n",
			ok:    false,
		},
		{
			name:  "empty-table",
			table: "",
			ok:    false,
		},
		{
			// Нечисловые шлюзы и не-дефолтные записи игнорируются.
			name:  "non-default-and-bad-gw",
			table: "192.168.1.0/24 0.0.0.0 Bridge0\n0.0.0.0/0 UsbLte0\n0.0.0.0/0 10.0.0.1 PPPoE0\n",
			gw:    "10.0.0.1", iface: "PPPoE0", ok: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw, iface, ok := routePinNextHop(c.table)
			if ok != c.ok || gw != c.gw || iface != c.iface {
				t.Fatalf("routePinNextHop(%q) = (%q,%q,%v), want (%q,%q,%v)", c.table, gw, iface, ok, c.gw, c.iface, c.ok)
			}
		})
	}
}

// Тест клина 24.12: фейковый show ip route с on-link-дефолтом — syncServerPin
// НЕ возвращает 0.0.0.0 и НЕ строит верб (skip + warn-once).
func TestSyncPin_OnLinkDefault_NoVerbs(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	d.resolveFn = func(string) ([]net.IP, error) { return ips("2.2.2.2"), nil }
	// Только on-link-плечо туннеля — физического дефолта нет.
	fake.responses["show ip route"] = "0.0.0.0/0 0.0.0.0 Proxy0\n"

	var logs []string
	d.syncServerPin(func(s string) { logs = append(logs, s) })

	if got := fake.adds(); len(got) != 0 {
		t.Fatalf("adds при on-link-дефолте = %v, want none (верб 0.0.0.0 не строится)", got)
	}
	if got := fake.dels(); len(got) != 0 {
		t.Fatalf("dels при on-link-дефолте = %v, want none", got)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "физического next-hop") {
		t.Fatalf("нет громкого skip-warn: %s", joined)
	}
	// warn-once: второй тик в том же состоянии молчит.
	n := 0
	d.syncServerPin(func(s string) {
		if strings.Contains(s, "физического next-hop") {
			n++
		}
	})
	if n != 0 {
		t.Fatalf("skip-warn повторился (%d раз) — нарушен log-once", n)
	}
	// Seed-пин остаётся в карте (состояние не тронуто — reconciler-дисциплина).
	if _, ok := d.pins["1.1.1.1"]; !ok {
		t.Fatalf("seed-пин потерян при skip: %v", d.pins)
	}
}

// Возврат физического дефолта возобновляет пины после skip-эпизода.
func TestSyncPin_PhysicalDefaultReturns_PinsResume(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	d.resolveFn = func(string) ([]net.IP, error) { return ips("2.2.2.2"), nil }
	fake.responses["show ip route"] = "0.0.0.0/0 0.0.0.0 Proxy0\n"
	d.syncServerPin(func(string) {})
	if got := fake.adds(); len(got) != 0 {
		t.Fatalf("adds при on-link-дефолте = %v, want none", got)
	}

	fake.responses["show ip route"] = "0.0.0.0/0 0.0.0.0 Proxy0\n0.0.0.0/0 10.0.4.1 UsbLte0\n"
	d.syncServerPin(func(string) {})
	if got := fake.adds(); len(got) != 1 || got[0] != "2.2.2.2" {
		t.Fatalf("adds после возврата физики = %v, want [2.2.2.2]", got)
	}
}

// P1-3: TTL-кэш — один show ip route на окно, повторные тики не перечитывают.
func TestRoutePinGateway_TTLCache(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	d.resolveFn = func(string) ([]net.IP, error) { return ips("2.2.2.2"), nil }

	clock := time.Unix(1700000000, 0)
	calls := 0
	d.entryNowFn = func() time.Time { return clock }
	d.ndmcFn = func(cmd string) string {
		if cmd == "show ip route" {
			calls++
		}
		return fake.run(cmd)
	}

	gw, iface, ok := d.routePinTarget()
	if !ok || gw != "10.0.4.1" || iface != "UsbLte0" {
		t.Fatalf("routePinTarget = (%q,%q,%v), want (10.0.4.1, UsbLte0, true)", gw, iface, ok)
	}
	d.routePinTarget()
	d.routePinTarget()
	if calls != 1 {
		t.Fatalf("show ip route вызван %d раз за окно TTL, want 1", calls)
	}

	// TTL истёк — перечитка.
	clock = clock.Add(10 * time.Minute)
	d.routePinTarget()
	if calls != 2 {
		t.Fatalf("после истечения TTL show ip route вызван %d раз, want 2", calls)
	}

	// Инвалидация при отказе верба: до истечения TTL следующий тик перечитает.
	d.routePinTarget()
	if calls != 2 {
		t.Fatalf("кэш внутри TTL не должен перечитывать (%d)", calls)
	}
	d.rpGWInvalidate()
	d.routePinTarget()
	if calls != 3 {
		t.Fatalf("после инвалидации show ip route вызван %d раз, want 3", calls)
	}
}

// Miss (валидного next-hop нет) НЕ кэшируется: физический дефолт может
// вернуться в любой тик — каждый тик обязан перечитать таблицу.
func TestRoutePinGateway_MissNotCached(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	clock := time.Unix(1700000000, 0)
	d.entryNowFn = func() time.Time { return clock }
	fake.responses["show ip route"] = "0.0.0.0/0 0.0.0.0 Proxy0\n"

	if _, _, ok := d.routePinTarget(); ok {
		t.Fatal("on-link-only таблица не должна давать next-hop")
	}
	clock = clock.Add(time.Minute) // TTL далеко не истёк
	if _, _, ok := d.routePinTarget(); ok {
		t.Fatal("miss вернул валидный next-hop из ниоткуда")
	}
	// Докажем перечитку: у фейка вызовов show ip route больше одного.
	n := 0
	for _, c := range fake.cmds {
		if c == "show ip route" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("miss кэширован: show ip route вызван %d раз, want 2 (перечитка каждый тик)", n)
	}
}

// Отказ верба пина инвалидирует кэш в syncServerPin: сменившийся шлюз
// (DHCP-renew) перечитывается на следующем тике.
func TestSyncPin_VerbFailure_InvalidatesGatewayCache(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	d.resolveFn = func(string) ([]net.IP, error) { return ips("2.2.2.2"), nil }

	// Внутри TTL: сбой добавления пина — кэш обязан сброситься.
	fake.failOn = map[string]bool{"ip route 2.2.2.2 10.0.4.1": true}
	d.syncServerPin(func(string) {})
	if _, ok := d.pins["2.2.2.2"]; ok {
		t.Fatal("pin подтверждён при отказе ndmc")
	}
	d.rpGW.mu.Lock()
	stale := d.rpGW.ok
	d.rpGW.mu.Unlock()
	if stale {
		t.Fatal("кэш next-hop жив после отказа верба — инвалидация не сработала")
	}
}

// К5-hardening п.9 (security F5): HIT основного TTL-кэша старше
// routePinVerifyTTL перепроверяется живым show ip route — смена шлюза
// (DHCP-renew) между кэш-попаданиями больше не уводит пин-вербы в мёртвый
// next-hop дольше verify-окна (1 мин); повтор внутри verify-окна не перечитывает.
func TestRoutePinGateway_VerifyLayer_CatchesGatewayChange(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	clock := time.Unix(1700000000, 0)
	d.entryNowFn = func() time.Time { return clock }
	fake.responses["show ip route"] = "0.0.0.0/0 10.0.4.1 UsbLte0\n"

	gw, _, ok := d.routePinTarget()
	if !ok || gw != "10.0.4.1" {
		t.Fatalf("база кэша: (%q,%v), хочу 10.0.4.1/true", gw, ok)
	}

	// +2 мин: основной TTL (10м) жив, verify-слой (1м) истёк, шлюз сменился
	clock = clock.Add(2 * time.Minute)
	fake.responses["show ip route"] = "0.0.0.0/0 10.0.9.1 Eth3\n"
	gw, iface, ok := d.routePinTarget()
	if !ok || gw != "10.0.9.1" || iface != "Eth3" {
		t.Fatalf("verify-слой обязан поймать смену шлюза: (%q,%q,%v), хочу 10.0.9.1/Eth3/true", gw, iface, ok)
	}

	// повтор внутри verify-окна — без перечитки (цена: 1 show/мин, не 1/тик)
	n := 0
	for _, c := range fake.cmds {
		if c == "show ip route" {
			n++
		}
	}
	d.routePinTarget()
	m := 0
	for _, c := range fake.cmds {
		if c == "show ip route" {
			m++
		}
	}
	if m != n {
		t.Fatalf("повтор внутри verify-окна перечитал таблицу (%d → %d)", n, m)
	}
}
