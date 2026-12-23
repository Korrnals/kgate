package daemon

// exit_nat — NO-MASQUERADE исключение для LAN-src exit-устройств на utkg
// (v1.18.10, волна L2; полевое доказательство M1 деплоя v1.18.9, 23.12).
//
// Дефект поля: нога C (per-device RU-exit, routes_exit.go v1.18.9) проложена
// верно — ip-rule 96/97 заводят exit-устройство в tun-in с реальным src,
// /32-гранулы отрендерены, — НО ndm (KeeneticOS) маскарадит LAN-src,
// уходящий через utkg, в адрес самого интерфейса (10.54.1.1 =
// tunInetAddress4): clash-connections несут src 10.54.1.1/127.0.0.1 вместо
// 192.168.1.x, гранулы src не матчатся, живой RU-egress ноутбука = NL
// вместо cloud.ru (сценарий владельца «обход провайдера через RU-узел» не
// работает). Рендера MASQUERADE в kgate нет вовсе (поиск по репо: ноль
// вербов) — это собственный nat-рендер платформенного ndm на появившемся
// tun-интерфейсе; снять его «из ndm» продуктовой поверхностью kgate не
// может. Фикс — исключение ДО маскарада: собственный jump в цепочку
// KGEXITNAT на ПОЗИЦИИ 1 nat POSTROUTING (выше правил ndm, -D+-I дисциплина
// SBREDIRECT/KILLSWITCH4), внутри — per-device
// `-s <IP>/32 -o utkg -j ACCEPT` (ACCEPT в nat = src не переписывается);
// прочий LAN-трафик RETURN'ом проходит дальше в правила ndm — маскарад
// остальных устройств не тронут.
//
// ИНВАРИАНТ ноги C: армирование исключения = армирование /32-гранулы =
// армирование правил 96/97 — ЕДИНЫЙ резолв resolveExitDeviceHosts: набор
// берётся из segs[].Devices[].RUExit (флаг ставит resolveTunSegments тем же
// резолвом, что рендер гранул configgen и kernel-правила route-engine).
// Off / пустой список / нерезолв → RUExit нет ни у кого → исключения нет
// (типичный ландшафт — ноль вербов). Не-v4 IP — громкая строка (log-once),
// исключения нет: нога C v4-only (симметрично правилам 96/97 и /32-форме
// гранул); v6-нога tun спящая (ADR-0002 п.12).
//
// Дисциплина обслуживания (паттерн kill-цепочек, гейт G2): перезакладка
// КАЖДЫЙ тик (ndm затирает nat — прецедент SBREDIRECT «ndm likes to wipe
// it»), мутирующие вербы с маркерами KGATE_FAIL (scriptEmitter, каскад P1),
// сигнатурная сверка `-t nat -S` + один пере-apply + громкий log-once;
// снятие при опустошении списка — идемпотентный remove-скрипт с
// пост-проверкой (цепочка переживает смерть демона в iptables — как
// KILLSWITCH4/6, уборка обязательна: rollbackScript/downgradeKillChains
// несут те же вербы, призрак после рестарта демона снимает одноразовая
// проба). `-o utkg`-скоуп обязателен: без него LAN/прямой трафик
// exit-устройства (правило 96 → main → ISP) потерял бы ISP-маскарад и ушёл
// к провайдеру с приватным src = чёрная дыра.

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// exitNatChain — собственная nat-цепочка исключения (имя — собственность
// kgate, префикс KG отличает её от цепочек ndm/_NDM_* и kill-цепочек).
const exitNatChain = "KGEXITNAT"

// exitNatProbe — листинг цепочки (сигнатура/присутствие): rc 0 = цепочка
// жива, ERR-префикс sh() = её нет (iptables для несуществующей цепочки
// выходит ненулем). Форма -S — та же, что у killChainsOK/downgradeKillChains
// (прод-прецедент filter-таблицы, поле 16.12).
const exitNatProbe = "/opt/sbin/iptables -t nat -S " + exitNatChain + " 2>/dev/null"

// exitNatIPs — v4-src исключения из ТОГО ЖЕ резолва, что и /32-гранулы:
// Devices[].RUExit (resolveExitDeviceHosts → resolveTunSegments; off/пустой
// список → флаг не стоит ни у кого → пусто). Дедуп по IP (алиасы ndm уже
// отсечены резолвом,guard — дешёвая страховка), порядок — compareIP
// (детерминизм скрипта независимо от порядка сегментов/устройств).
func (d *Daemon) exitNatIPs(logger func(string), segs []tunSegmentInput) []string {
	seen := map[string]bool{}
	var ips []string
	for _, seg := range segs {
		for _, dev := range seg.Devices {
			if !dev.RUExit || seen[dev.IP] {
				continue
			}
			ip := net.ParseIP(dev.IP)
			if ip == nil || ip.To4() == nil {
				// громко, не молча (дисциплина ноги C: plan() route-engine
				// шумит о том же классе для правил 96/97); log-once per IP —
				// состояние переоценится каждым тиком, шторма нет
				d.ksWarnOnce(logger, "exitnat:v6:"+dev.IP,
					"tun: no-masquerade: IP "+dev.IP+" устройства exit_devices не v4 — nat-исключение v4-only (как /32-правила 96/97)")
				continue
			}
			seen[dev.IP] = true
			ips = append(ips, dev.IP)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return compareIP(ips[i], ips[j]) < 0 })
	return ips
}

// exitNatScript — перезакладка исключения (идемпотентна: -F + -A каждый
// тик, jump -D+-I на позицию 1 — выше маскарада ndm, детерминированно;
// паттерн killswitchScript4). ips непуст по построению вызывающего.
func exitNatScript(ips []string) string {
	var e scriptEmitter
	e.raw(`# KGEXITNAT (v1.18.10, поле M1 23.12): no-masquerade LAN-src exit-устройств
# на utkg — ndm маскарадит src в 10.54.1.1, /32-гранулы ноги C не матчатся.
# ACCEPT в nat = src не переписывается; остальной LAN — RETURN в правила ndm.`)
	e.probe("/opt/sbin/iptables -t nat -N " + exitNatChain + " 2>/dev/null")
	e.mut("/opt/sbin/iptables -t nat -F " + exitNatChain)
	for _, ip := range ips {
		e.raw("# exit-device src " + ip)
		e.mut("/opt/sbin/iptables -t nat -A " + exitNatChain + " -s " + ip + "/32 -o " + tunIfaceName + " -j ACCEPT")
	}
	e.probe("/opt/sbin/iptables -t nat -D POSTROUTING -j " + exitNatChain + " 2>/dev/null")
	e.mut("/opt/sbin/iptables -t nat -I POSTROUTING 1 -j " + exitNatChain)
	e.raw(`echo "exitnat-applied ips=` + strconv.Itoa(len(ips)) + `"`)
	return e.String()
}

// exitNatRemoveScript — снятие исключения (off/пустой список/легаси):
// идемпотентные пробы, вербов с маркерами нет — снятие возможно-отсутствующих
// артефактов (форма killswitchRemoveScript).
func exitNatRemoveScript() string {
	return `/opt/sbin/iptables -t nat -D POSTROUTING -j ` + exitNatChain + ` 2>/dev/null
/opt/sbin/iptables -t nat -F ` + exitNatChain + ` 2>/dev/null
/opt/sbin/iptables -t nat -X ` + exitNatChain + ` 2>/dev/null
echo exitnat-removed
`
}

// exitNatChainOK — сигнатурная сверка (паттерн killChainSignatureOK): живой
// листинг -S обязан нести ACCEPT-верб каждого exit-src на tun-интерфейсе.
// Пустой набор не бывает «в порядке» — вызывающий не сверяет при пустых ips.
func exitNatChainOK(out string, ips []string) bool {
	if !exitNatChainPresent(out) {
		return false
	}
	for _, ip := range ips {
		if !strings.Contains(out, "-s "+ip+"/32 -o "+tunIfaceName+" -j ACCEPT") {
			return false
		}
	}
	return true
}

// exitNatChainPresent — ПОЛОЖИТЕЛЬНОЕ свидетельство жизни цепочки: листинг
// `-S <chain>` несёт её имя (iptables печатает минимум «-N <chain>»). Только
// «не ERR» недостаточно: чужой/мусорный вывод раннера не должен выдаваться
// за живую цепочку (призрачное снятие) или мёртвую (пропущенный teardown).
func exitNatChainPresent(out string) bool {
	return !execFailed(out) && strings.Contains(out, exitNatChain)
}

// applyExitNat — обслуживание исключения на тик (tunTick, рядом с
// kill-цепочками: та же независимость от исхода генерации конфига — правила
// 96/97 и маскарад живут в ядре независимо от того, доехал ли новый конфиг).
// Пустой набор: типичный ландшафт (никогда не вооружали) — ноль вербов;
// вооружали/призрак после рестарта — снятие с пост-проверкой (не снялось —
// громко, armed остаётся, повтор на следующем тике). Непустой: перезакладка
// КАЖДЫЙ тик + сигнатурная сверка + один пере-apply (ndm затирает nat).
// Состояние цепочки известно процессу после ЛЮБОГО собственного верба
// (вооружение/верифицированное снятие) — призрачная проба нужна ровно один
// раз: на старте жизни процесса (цепочка переживает kill -9, in-memory
// состояние — нет). exitNatArmed/exitNatGhostChecked пишет только тиковая
// горутина (tickMu).
func (d *Daemon) applyExitNat(logger func(string), ips []string) {
	if len(ips) == 0 {
		if !d.exitNatArmed && !d.exitNatGhostChecked {
			// одноразовая проба призрака после рестарта демона: есть цепочка
			// — снимаем (armed взводится, fallthrough в снятие), нет —
			// типичный ландшафт, ноль вербов до конца жизни процесса
			d.exitNatGhostChecked = true
			if exitNatChainPresent(d.shRun(exitNatProbe)) {
				d.exitNatArmed = true
			}
		}
		if !d.exitNatArmed {
			return
		}
		d.shRun(exitNatRemoveScript())
		if exitNatChainPresent(d.shRun(exitNatProbe)) {
			d.ksWarnOnce(logger, "exitnat:rm",
				"tun: цепочка "+exitNatChain+" не снялась (exit-список пуст/off) — повтор на следующем тике")
			return // armed остаётся: снятие повторится
		}
		d.ksClearWarn("exitnat:rm")
		d.exitNatArmed = false
		d.exitNatGhostChecked = true // снятие верифицировано — состояние известно
		logger("tun: no-masquerade исключение снято (exit-список пуст/off)")
		return
	}
	script := exitNatScript(ips)
	d.applyKillChain(logger, exitNatChain, script)
	// armed — ДО исхода сверки: даже отказавший apply мог создать цепочку
	// (-N/-F прошли, -A отвалился) — снятие при опустошении списка обязательно
	d.exitNatArmed = true
	d.exitNatGhostChecked = true // цепочкой владеет этот процесс — призрак исключён
	if !exitNatChainOK(d.shRun(exitNatProbe), ips) {
		d.ksWarnOnce(logger, "exitnat:sig", "tun: сигнатура "+exitNatChain+" не совпала (снесена/неполна — ndm затёр nat?) — пере-apply")
		d.applyKillChain(logger, exitNatChain, script)
		if !exitNatChainOK(d.shRun(exitNatProbe), ips) {
			d.ksWarnOnce(logger, "exitnat:sig2", "tun: сигнатура "+exitNatChain+" НЕ сошлась после пере-apply — повтор на следующем тике (src exit-устройств маскарадится, /32-гранулы не матчатся)")
			return
		}
		d.ksClearWarn("exitnat:sig2")
	} else {
		d.ksClearWarn("exitnat:sig")
	}
}
