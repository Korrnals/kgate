// routepin_gateway.go — next-hop для route-pin вербов (P0-1 + P1-3, спека
// OSC v1 ростер): дефолтный маршрут через ФИЗИЧЕСКИЙ интерфейс.
//
// ПОЛЕВОЙ КОНТЕКСТ (24.12, корень трёх клинов): при поднятом туннеле рендер
// `show ip route` несёт on-link-плечо `0.0.0.0/0 0.0.0.0 Proxy0` (t2s0) и
// прежний парсер брал ПЕРВУЮ дефолт-запись: ParseIP("0.0.0.0") валиден —
// цель становилась "0.0.0.0", верб `ip route <ip> 0.0.0.0` ndm отклонял
// (exit 123), каждый тик снова и снова → шторм отказов.
//
// ДИСЦИПЛИНА: (а) on-link-записи (шлюз 0.0.0.0) отбрасываются — верб
// `ip route <ip> 0.0.0.0` невалиден, а on-link форма `ip route <ip> ISP`
// ломает НАТ-дома (поле 2026-12-05); (б) дефолт через туннельное плечо
// (Proxy0/utkg*) отбрасывается — пин через туннель = самопетля; (в) валидного
// next-hop нет — верб НЕ строится вовсе (skip + warn-once в syncServerPin,
// stale-пин = прямой маршрут — безопасно), вместо слепого ISP-фолбэка.
//
// КЭШ (P1-3): прежний код звал `show ip route` на КАЖДЫЙ пин-верб —
// N endpoint'ов × 2 (add/remove) жгли per-tick бюджет ndmBudgetPerTick.
// TTL-кэш 10 минут: один show на окно; miss (валидного next-hop нет) НЕ
// кэшируется — физический дефолт может вернуться в любой тик (uplink
// поднялся), а miss-path и так безвербный. Инвалидация при отказе верба
// пина (ndmcFailed) — шлюз сменился под нами (DHCP-renew) → следующая
// свёртка перечитает таблицу.
//
// СВЕЖЕСТЬ ШЛЮЗА НА HIT (К5-hardening п.9, security F5): 10-минутный TTL
// при DHCP-renew уводил пин-вербы в мёртвый next-hop до 10 минут. Второй
// КОРОТКИЙ слой (выбран по цене вызова, против «TTL ≤ 60s»): HIT старше
// routePinVerifyTTL перепроверяется ОДНИМ свежим show ip route и обновляет
// кэш — 1 чтение/минуту вместо 1/тик (routePinTarget зовётся на каждую
// свёртку пинов; чтения делят бюджет 32/тик с мутациями). Смена шлюза под
// кэшем логируется громко: старые пины на мёртвом next-hop пересоберёт
// следующая свёртка.
package daemon

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// routePinCacheTTL — срок жизни кэша next-hop. var — test seam (тесты
// двигают окно детерминированно).
var routePinCacheTTL = 10 * time.Minute

// routePinVerifyTTL — окно второго слоя свежести: HIT старше него
// перепроверяется живым show ip route (К5-hardening п.9). var — test seam.
var routePinVerifyTTL = time.Minute

// rpGWCache — TTL-кэш результата routePinNextHop. Нулевое значение —
// кэш пуст (at.IsZero) → первый вызов читает таблицу.
type rpGWCache struct {
	mu    sync.Mutex
	gw    string
	iface string
	ok    bool
	at    time.Time
}

// isTunnelIface — плечо туннеля в ndm-ландшафте: Proxy0 (ndm-интерфейс
// sing-box, t2s0-плечо) и utkg* (дата-плейн tun'а). Пин через них —
// самопетля.
func isTunnelIface(name string) bool {
	return name == "Proxy0" || strings.HasPrefix(name, "utkg")
}

// routePinNextHop — чистый парсер рендера `show ip route`: шлюз дефолтной
// записи через физический интерфейс. Первая подходящая запись побеждает
// (ndm рендерит записи в порядке приоритета; все кандидаты-физика
// эквивалентны для /32 пина). ok=false — валидного next-hop нет: верб
// строить нельзя.
func routePinNextHop(table string) (gw, iface string, ok bool) {
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) < 3 || f[0] != "0.0.0.0/0" {
			continue
		}
		ip := net.ParseIP(f[1])
		if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
			// on-link-плечо (0.0.0.0) и мусор — не next-hop: верб
			// `ip route <ip> 0.0.0.0` ndm отклоняет (exit 123, клин 24.12).
			continue
		}
		if isTunnelIface(f[2]) {
			// дефолт через туннель — пин не строим (петля).
			continue
		}
		return f[1], f[2], true
	}
	return "", "", false
}

// routePinTarget — шлюз для route-pin вербов из TTL-кэша (miss — один
// живой show ip route; HIT старше routePinVerifyTTL — перепроверка живой
// таблицей, К5-hardening п.9). ok=false: валидного физического next-hop нет —
// вызывающий пропускает вербы (warn-once), повтор на следующем тике.
func (d *Daemon) routePinTarget() (gw string, iface string, ok bool) {
	c := &d.rpGW
	c.mu.Lock()
	defer c.mu.Unlock()
	now := d.entryNow()
	if c.ok && !c.at.IsZero() && now.Sub(c.at) < routePinCacheTTL {
		if now.Sub(c.at) >= routePinVerifyTTL {
			// второй слой свежести: HIT старше минуты — сверка с живой таблицей
			g, i, okv := routePinNextHop(d.ndm("show ip route"))
			if okv {
				if g != c.gw {
					fmt.Println("kgate: route-pin: шлюз сменился под кэшем (" + c.gw + " → " + g + ") — пины на старом next-hop пересоберёт следующая свёртка (DHCP-renew)")
				}
				c.gw, c.iface, c.at = g, i, now
				return g, i, true
			}
			// валидного next-hop больше нет — кэш инвалидируется честно
			c.ok, c.at = false, time.Time{}
			return "", "", false
		}
		return c.gw, c.iface, true
	}
	g, i, okv := routePinNextHop(d.ndm("show ip route"))
	if okv {
		c.gw, c.iface, c.ok, c.at = g, i, true, now
	} else {
		// miss не кэшируем: через тик физический дефолт может появиться.
		c.ok = false
		c.at = time.Time{}
	}
	return g, i, okv
}

// rpGWInvalidate — сброс кэша next-hop: верб пина отклонён (ndmcFailed) —
// вероятен сменённый шлюз (DHCP-renew) или упавший аплинк; следующая
// свёртка перечитает show ip route.
func (d *Daemon) rpGWInvalidate() {
	c := &d.rpGW
	c.mu.Lock()
	c.ok = false
	c.at = time.Time{}
	c.mu.Unlock()
}
