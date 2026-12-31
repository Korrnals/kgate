package daemon

// routes_exit — per-device RU-EXIT src-fix v1.18.9 (тики 3560b9ca + 1c5b33c5).
//
// Проблема (поле v1.18.8): устройство VPN-политики входит в sing-box по
// релейному пути ndm-policy → Proxy0 → hev-socks5-tunnel → sing-box mixed-in
// с source 127.0.0.1 — SOCKS5 несёт только назначение, устройство
// не атрибуцируется, /32-гранулы exit_devices не матчатся, ру-класс
// перехватывает loopback-гранула первого сегмента (direct-ru). Рендер был
// корректен (192.168.1.86/32 → ru-exit в живом конфиге), путь — нет:
// evidence clash connections src=127.0.0.1 ×1021, chains direct-ru ×5 /
// ru-exit ×0.
//
// Фикс (вариант «tun-in стек»): трафик exit-устройств заводится в СУЩЕСТВУЮЩИЙ
// tun-in sing-box (utkg, таблица 5401) парой ip-rule ВЫШЕ ndm-марок per-device
// политик — ndm-политика устройства (VPN → Proxy0) перестаёт быть путём:
//
//	96: from <IP/32> to <subnet> lookup main — LAN/роутер мимо tun (паттерн 7850)
//	97: from <IP/32> lookup 5401 — всё остальное в tun-in, src сохраняется
//
// sing-box видит реальный src, /32-гранулы match'атся: RU-класс → ru-exit,
// зарубежное → route.final. Остальные VPN-устройства остаются на релейном
// пути без изменений (loopback-гранула). ndm/hev не трогаются — маршрутизацию
// ведёт собственность kgate (route-engine, ADR-0002 п.5).
//
// Альтернативы отклонены: (б) передавать src через hev-socks5 — SOCKS5 и
// mixed-in sing-box 1.14 не несут src клиента (proxyprotocol на inbound нет),
// патч сторонних движков вне продукта; (в) целить loopback-гранулу по факту
// непустого exit_devices — теряет per-device точность: на loopback все
// VPN-устройства неразличимы, RU-класс ВСЕХ переворачивался бы на ru-exit,
// что нарушает ратифицированную матрицу владельца («ТОЛЬКО abyss через
// RU-узел, остальные RU напрямую»).
//
// Условие армирования правил = условие рендера /32-гранулы (ЕДИНЫЙ резолв —
// resolveExitDeviceHosts, v1.18.9): имя в host-таблице, политика VPN,
// сегмент в tun.segments. Гранулы нет — правил нет (и наоборот); off-режим
// снимает и то и другое. v4-нога только: /32-гранулы v4-формы, v6-хост
// списка — громкая строка, правила не ставятся (молчаливый пропуск запрещён).
//
// Третья поверхность того же резолва (v1.18.10, exit_nat.go): ip-rule 96/97
// заводят src в tun-in живым, НО ndm маскарадит LAN-src на utkg в 10.54.1.1
// (собственный nat-рендер платформенного ndm, не kgate) — реальный src не
// доживает до /32-гранул, RU-egress остаётся NL (полевое доказательство M1
// 23.12). No-masquerade исключение KGEXITNAT (nat POSTROUTING позиция 1,
// per-device `-s <IP>/32 -o utkg -j ACCEPT`) снимает маскарад ровно для
// устройств списка; вооружается тем же resolveExitDeviceHosts через
// Devices[].RUExit (exitNatIPs) — исключение ⟺ гранула ⟺ ip-rule по
// построению, off/пустой список/нерезолв снимают все три поверхности.
//
// Приоритеты 96/97: выше ndm-марок (ADR: 100–105; живое поле 22.12 читает
// 100/101/1150–1153 — читаемая проба `ip rule`), ниже local (0); диапазон
// 1–99 свободен на поле. Приоритеты — собственность kgate: sweep снимает
// с них всё чужое/устаревшее (ourPrefs), вывод устройства из списка
// подчищает правила автоматом (diffOps).
//
// ЖИВОЙ ГАРД v1.19.8 (H8, инцидент core-51 31.12): декларация kgate.yaml
// может дрейфовать от живой ndm-политики (deployed-зеркало отметило core-51
// VPN при намерении оператора NO-VPN), и правило 97 — приоритетом ВЫШЕ
// ndm-марок 1150–1153 — перебивало живую политику: весь трафик устройства
// форсился в utkg, где sing-box терминирует те же сервера, к которым
// стучится клиент устройства → самопетля/блэкхол (имитация ISP-блока).
// Guard v1.18.9 смотрел только декларацию — дрейф её обходил. Теперь
// ЕДИНЫЙ резолв проверяет и ЖИВОЙ источник (tbl с overlay running-config):
// живая эффективная политика NO-VPN (явная host-привязка > сегментная) —
// гранула/правила/exit-nat-исключение НЕ рендерятся, одна loud-строка
// через щеколду семейства (loudTracker/ksLoudPass). Приоритеты не
// переставлялись (решение Product Architect: ru-exit не перебивает
// политику — вариант (в) + config-гигиена на входах). Честно-VPN-устройства
// (декларация ∩ live) рендерятся как прежде; live нечитаем = fail-closed
// на гранульно-правовой surface (конвейер тика пересоберёт, когда ndm
// ответит). Дрейф виден оператору: ru status/devices list и policy drift
// (exit_devices_drift) — exitDevicesDrift.

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// exitDeviceHost — резолвнутая запись opt-in списка exit_devices (общий
// пре-пас рендера гранул configgen и kernel exit-правил route-engine).
type exitDeviceHost struct {
	Name    string // имя из декларации — токен владельца для громких строк
	IP      string
	MAC     string
	Segment string // сегмент host-таблицы (точка доступа ndm)
}

// resolveExitDeviceHosts — общий пре-пас резолва opt-in списка (выделен из
// resolveTunSegments, v1.18.9): имя → host → политика → сегмент. Не
// резолвится в host-таблицу/IP или политика не VPN — громкая строка с именем,
// резолв не валится (offline/аренда ушла — транзиент; молчаливый пропуск
// запрещён, решение владельца, инцидент 2e7193f4). Живая эффективная
// политика NO-VPN (overlay running-config в tbl, v1.19.8 H8) — тоже отказ с
// loud-строкой: ru-exit не перебивает живую политику (инцидент core-51).
// Сегмент вне tun.segments —
// громко (гранулы не будет НИГДЕ). Эффективные оси без гео-ветки
// (split=off / ru=tunnel — оверрайды владельца) — громко, opt-in неприменим
// по форме гранулы; запись при этом резолвится (гранула/правила существуют —
// их форма следует оверрайду). Режим off резолвом не гейтится — гигиена
// декларации (warns идут, армирование решают потребители). Возврат: hosts в
// порядке декларации, macs — множество списка (первая запись решает на
// алиасах ndm), warns.
func resolveExitDeviceHosts(cfg *model.Config, tbl policy.Table) (hosts []exitDeviceHost, macs map[string]bool, warns []string) {
	macs = map[string]bool{}
	for _, devName := range cfg.Subscription.RUExit.ExitDevices {
		h := hostByName(tbl, devName)
		if h == nil || h.IP == "" || net.ParseIP(h.IP) == nil {
			warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(devName)+" не резолвится в host-таблицу/IP — ru-exit-гранула не рендерится (offline/аренда ушла/опечатка; громкая строка вместо молчаливого пропуска)")
			continue
		}
		pol := exitDevicePolicy(cfg.Policies, h.MAC, h.Segment)
		if pol != policy.PolicyVPN {
			shown := pol
			if shown == "" {
				shown = "не задана"
			}
			warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(devName)+" — политика "+strconv.Quote(shown)+", ru-exit рендерится только для VPN-устройств (громкая строка вместо молчаливого пропуска)")
			continue
		}
		// Живой гард (v1.19.8 H8, И3): декларация VPN не даёт право перебивать
		// живую ndm-политику NO-VPN — гранула/97/exit-nat не рендерятся,
		// дрейф звучит одной loud-строкой (щеколда семейства — у потребителей).
		if live := exitLivePolicy(tbl, h.MAC, h.Segment); live == policy.PolicyNoVPN {
			warns = append(warns, exitLiveDriftLine(devName))
			continue
		}
		inTun := false
		for _, sn := range cfg.Tun.Segments {
			if sn == h.Segment {
				inTun = true
				break
			}
		}
		if !inTun {
			// host живёт в сегменте вне tun.segments: гранулы не будет НИГДЕ
			// (сегмент не маршрутизируется туннелем) — opt-in остался бы
			// неприменённым молча
			warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(devName)+" живёт в сегменте "+strconv.Quote(h.Segment)+" вне tun.segments — ru-exit-гранулы не будет")
			continue
		}
		// effective-оси без гео-ветки (оверарайды владельца): opt-in
		// неприменим по форме гранулы — громко, не молча
		if sp := cfg.Policies.EffectiveSplit(h.MAC, h.Segment); sp == model.SplitOff {
			warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(devName)+": ось split=off — гео-ветки у /32-гранулы нет, ru-exit для устройства не рендерится")
		} else if ru := cfg.Policies.EffectiveRU(h.MAC, h.Segment); ru == model.RUTunnel {
			warns = append(warns, "tun: exit_devices: устройство "+strconv.Quote(devName)+": ось ru=tunnel — RU-класс идёт в туннель по оверрайду владельца, ru-exit для устройства не рендерится")
		}
		if macs[normMAC(h.MAC)] {
			continue // два имени на один host (алиасы ndm) — первая запись решает
		}
		macs[normMAC(h.MAC)] = true
		hosts = append(hosts, exitDeviceHost{Name: devName, IP: h.IP, MAC: h.MAC, Segment: h.Segment})
	}
	return hosts, macs, warns
}

// exitLivePolicy — ЖИВАЯ эффективная политика устройства по ndm-источнику
// (tbl с overlay привязок running-config — hotspotTable/hotspotTableFull/
// hosts seam route-engine): явная host-привязка > сегментная привязка >
// "" (unbound — претензии NO-VPN нет; честный дефолт ISP наследует main).
// Доктрина та же, что на декларации (карточка 9092bdce «явное > сегмент >
// дефолт»), но источник — LIVE, а не kgate.yaml: источник правды —
// живая политика ∩ декларация, конфликт loud (И3, инцидент core-51 31.12).
// Первое непустое хост-значение решает (алиасы ассоциаций ndm).
func exitLivePolicy(tbl policy.Table, mac, segment string) string {
	m := normMAC(mac)
	for i := range tbl.Hosts {
		if normMAC(tbl.Hosts[i].MAC) == m && tbl.Hosts[i].Policy != "" {
			return tbl.Hosts[i].Policy
		}
	}
	for i := range tbl.Segments {
		if tbl.Segments[i].Name == segment {
			return tbl.Segments[i].Policy
		}
	}
	return ""
}

// exitLiveDriftLine — loud-строка живого гарда (один текст на resolve и на
// статусные поверхности — семья ключей щеколды стабильна).
func exitLiveDriftLine(devName string) string {
	return "ru-exit: устройство " + strconv.Quote(devName) + " исключено из рендера — живая политика " +
		policy.PolicyNoVPN + ", правило 97 перебило бы её (декларация: " + policy.PolicyVPN +
		"); согласуй kgate policy set device " + devName + " none или пересмотри exit_devices"
}

// exitDevicesDrift — дрейф opt-in списка против живого ndm: имена из
// exit_devices, у которых декларация резолвится в VPN, а ЖИВАЯ политика
// NO-VPN (гранула/правила подавлены живым гардом — запись в списке мертва
// до починки декларации/живого). Нерезолвленное имя (offline) — НЕ дрейф:
// транзиент, его кричит resolve. Порядок — порядок декларации.
func exitDevicesDrift(cfg *model.Config, tbl policy.Table) []string {
	var out []string
	for _, devName := range cfg.Subscription.RUExit.ExitDevices {
		h := hostByName(tbl, devName)
		if h == nil || h.IP == "" {
			continue
		}
		if exitDevicePolicy(cfg.Policies, h.MAC, h.Segment) != policy.PolicyVPN {
			continue // не-VPN декларация — отказ и так слышен из resolve
		}
		if exitLivePolicy(tbl, h.MAC, h.Segment) == policy.PolicyNoVPN {
			out = append(out, exitLiveDriftLine(devName))
		}
	}
	return out
}

// exitRouteRules — пара ip-rule одного exit-устройства (routes_exit, шапка):
// LAN-carve-out по каждой подсети сегмента (паттерн 7850 — LAN/роутер не
// ходит через tun) + lookup 5401 на всё остальное. Порядок пары даёт
// приоритеты 96 < 97: LAN-селектор оценивается раньше tun-catch-all.
func exitRouteRules(h exitDeviceHost, v4subnets []string) []routeRule {
	ip := h.IP + "/32"
	rules := make([]routeRule, 0, 1+len(v4subnets))
	for _, sub := range v4subnets {
		rules = append(rules, routeRule{fam: famV4, pref: prefExitLAN, from: ip, to: sub, table: tblMain})
	}
	rules = append(rules, routeRule{fam: famV4, pref: prefExitTun, from: ip, to: "", table: tblTunV4})
	return rules
}

// exitDeviceHosts — резолв opt-in списка для plan() route-engine. Список
// пуст или режим off — ноль вызовов ndmc и ноль правил (типичный ландшафт).
// Warns резолва проходят через щеколду тик-повторов с окном/свёрткой
// (loudTracker, волна G нога D G5-1): прежде «повтор на каждую пересборку»
// (дисциплина v1.18.9 — «опечатка шумит на каждом тике») на поле v1.19.6
// дала 1479 строк/~400 КБ за окно дрейфа; молчаливый пропуск запрещён
// (инцидент 2e7193f4) — состояние по-прежнему наблюдаемо, но первым полным
// рендером + свёрткой «повторено ×M» на окно, смена/пропажа состояния —
// звучит/ре-армится сразу.
func (e *routeEngine) exitDeviceHosts(logger func(string)) []exitDeviceHost {
	rx := e.cfg.Subscription.RUExit
	if !rx.Enabled || len(rx.ExitDevices) == 0 {
		return nil
	}
	if e.hosts == nil {
		logger("routes: exit-правила: seam host-таблицы не задан — правила не ставлю (конструктор без прод-seam)")
		return nil
	}
	tbl, err := e.hosts()
	if err != nil {
		e.loud.roll(logger, "exithosts:tbl", "routes: exit-правила: host-таблица не читается ("+err.Error()+") — exit-правила не ставлю, повтор на следующей пересборке")
		return nil
	}
	e.loud.clear("exithosts:tbl")
	hosts, _, warns := resolveExitDeviceHosts(e.cfg, tbl)
	lines := make([]string, 0, len(warns))
	for _, w := range warns {
		lines = append(lines, "routes: "+w)
	}
	// Второй живой источник (архком H8-2, netlink-проба): ядро обязано быть
	// услышано даже когда running-config слеп (панельная запись без
	// host-строки, протухший рендер ассоциаций). Подавление ЯДРОМ — строго
	// в безопасную сторону (меньше захвата); гранула/exit-nat при этом
	// живут (они без правил не вредят: без 97 трафик NO-VPN-устройства
	// вообще не входит в utkg) — ЕДИНЫЙ резолв не расходится в
	// опасную сторону «правило без декларации/живого-ndm» по построению.
	// ReadLive-сбой = гард молчит (apply всё равно не состоится без
	// живого снапшота — тот же транспорт).
	if e.transport != nil {
		if live, lerr := e.transport.ReadLive(); lerr == nil {
			hosts = filterKernelNovpn(hosts, exitKernelNovpnIPs(live.rules), &lines)
		}
	}
	e.loud.pass(logger, lines)
	// детерминизм плана: порядок декларации → порядок IP (дрейф декларации
	// не меняет форму свёрки; diffOps дополнительно сортирует операции)
	sort.SliceStable(hosts, func(i, j int) bool { return compareIP(hosts[i].IP, hosts[j].IP) < 0 })
	return hosts
}

// exitNdmMarkBands — полосы ndm-префиксов, читаемые на поле (design-note
// routes.go:79-80; проба 22.12: 100/101/1150–1153). Полоса exit-правил
// kgate (96/97) в неё не входит — own-правила на гард не смотрятся.
func exitNdmMarkBand(pref int) bool {
	return (pref >= 100 && pref <= 105) || (pref >= 1150 && pref <= 1153)
}

// exitKernelNovpnIPs — ЖИВОЙ источник №2 (netlink-проба transport.ReadLive,
// архком H8-2): ip→ndm-префикс для per-IP правил ndm-полосы с
// `lookup main`. lookup main в ndm-полосе = эскейп устройства на
// провайдерский маршрут = семантика NO-VPN («permit ISP», policy.go);
// VPN-форма несёт lookup туннельной таблицы, в множество не попадает.
// «from all»/fwmark-формы без IP-атрибуции устройствам не приписываются
// (mark→device маппинг — поле-проба, KGATE/P39) — гард по ядру conservatism
// only: доказанный эскейп глушит, недоказанное не глушит и не включает.
// Возврат: ip → pref первого совпадения (детерминизм: обход снапшота
// транспорт-порядком, первое вхождение решает).
func exitKernelNovpnIPs(rules []liveRule) map[string]int {
	out := map[string]int{}
	for _, r := range rules {
		if r.fam != famV4 || !exitNdmMarkBand(r.pref) {
			continue
		}
		if !ruleHasLookupMain(r.tail) {
			continue
		}
		if ip, ok := ruleFromIP(r.tail); ok && ip != "" {
			if _, seen := out[ip]; !seen {
				out[ip] = r.pref
			}
		}
	}
	return out
}

// ruleHasLookupMain / ruleFromIP — морфология хвоста `ip rule show`
// (routes_netlink.go:319-320: "from X [to Y] [fwmark M[/mask]] [iif I]
// [oif O] lookup T"): токен-парсинг, не подстрока — «main» внутри
// hostname-подобного хвоста матчиться не должен.
func ruleHasLookupMain(tail string) bool {
	f := strings.Fields(tail)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "lookup" && f[i+1] == tblMain {
			return true
		}
		if f[i] == "lookup" { // lookup <таблица> — единственный смысл токена
			return false
		}
	}
	return false
}

func ruleFromIP(tail string) (string, bool) {
	f := strings.Fields(tail)
	if len(f) < 2 || f[0] != "from" || f[1] == "all" {
		return "", false
	}
	tok := f[1]
	if i := strings.IndexByte(tok, '/'); i >= 0 {
		tok = tok[:i]
	}
	if net.ParseIP(tok) == nil || strings.ContainsRune(tok, ':') {
		return "", false // v6-хосты списка не рендерятся (v4-нога, routes_exit шапка)
	}
	return tok, true
}

// filterKernelNovpn — носители: hosts без ядровых NO-VPN; строки loud —
// с ядровым доказательством в хвосте.
func filterKernelNovpn(hosts []exitDeviceHost, novpn map[string]int, lines *[]string) []exitDeviceHost {
	if len(novpn) == 0 {
		return hosts
	}
	out := make([]exitDeviceHost, 0, len(hosts))
	for _, h := range hosts {
		if pref, ok := novpn[h.IP]; ok {
			*lines = append(*lines, "routes: "+exitLiveDriftLine(h.Name)+
				" [ядро: правило "+strconv.Itoa(pref)+" from "+h.IP+" lookup main]")
			continue
		}
		out = append(out, h)
	}
	return out
}

// Nudge — неблокирующий сигнал пересборки: смена декларации exit_devices
// (API ru devices add/remove, ru_bind.go) обязана доехать до ядра без
// ожидания тика. Coalescing тот же, что у netlink-событий: события ВО ВРЕМЯ
// пересборки покрыты свежим состоянием. nil-безопасно (тесты конструируют
// демон без движка; eventCh живёт с Start).
func (e *routeEngine) Nudge() {
	if e == nil || e.eventCh == nil {
		return
	}
	select {
	case e.eventCh <- struct{}{}:
	default:
	}
}
