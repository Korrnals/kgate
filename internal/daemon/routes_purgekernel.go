// routes_purgekernel.go — v1.19.8 H5 (волна-H, uninstall-safety, И1/И2/И3):
// роутерный kernel-движок purge (`kgate routes purge-kernel`).
//
// Корень ГЭП-3 (задокументирован живьём 31.12): Entware busybox ip НЕ имеет
// table-семантики (поле 16.12/kgate-017), а purge-счётчик глотал отказ под
// `2>/dev/null || true` — ложный ноль остатков, переживавшие правила/таблицы.
// Директива архкома: единственный busybox-safe механизм чистки/счёта
// routing-поверхностей (правила, таблицы, main-default, tun-линки) — NETLINK
// на роутере (routes_netlink.go, прецедент kgate-017); sh-транспорт
// (routes_sh.go) остаётся lab-only швом: через KGATE_DAEMON_TRANSPORT=sh +
// KGATE_DAEMON_IP_BIN unit-тесты эмулируют busybox-отказ (rc=1 в stderr) и
// проверяют, что отказ превращается в «НЕ ИЗМЕРЕНО», а не в чистоту.
//
// Вердикт-доктрина (фикс 3): «не измерено» = FAIL. Ложный ноль при подавленной
// ошибке запрещён конструкцией: каждый read rc-проверен, ошибка чтения
// поверхности даёт unreadable-маркер и KGPK=unverified, никогда «ok».
// Смешанные пары (мутация заявлена, поверхность жива/нечитаема) — тоже FAIL:
// пост-факты перечитываются ПОСЛЕ всех мутаций, вердикт считается по ним.
//
// Координация (фикс 4): purge-режим гейта — живой lease purge
// (/opt/var/run/kgate-purge.lock с живым pid) авторизует мутации; окна
// reinstall/deploy при этом принадлежат самому purge-прогону (он гейтится
// ими на своей стороне ДО вызова глагола — purgeWindowRefusal/
// purgeDeployEpochRefusal в deployer).
package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ---- контракт глагола ----

// PurgeKernelOpts — режим `kgate routes purge-kernel`. Мутации исполняются
// ТОЛЬКО при Sweep==true (иначе — read-only дамп фактов); PostNDM включает
// поверхность Proxy0-данных (t2s0/hev): до ndm-ревербов она легитимна.
type PurgeKernelOpts struct {
	Sweep      bool // снять kgate-артефакты (rules/tables/линки + default-ремонт)
	FixDefault bool // ТОЛЬКО ремонт main-default (снос kgate-строк + restore) —
	// G-ISP-D preflight: до стопа стека движок жив, полный свип чинил бы
	// правила против его воли; main-table ops не затронуты table-дефектом.
	PostNDM    bool     // Proxy0 уже снесён: t2s0-линк и hev — остатки
	DelLinks   []string // точные имена линков (беллист utkg/t2s0)
	KillHev    bool     // TERM→KILL hev-socks5-tunnel (только при PostNDM)
	DelDefault []string // канонические default-строки на снос (round-trip из фактов)
	DefaultVia string   // IPv4 — восстановление ISP-дефолта «default via <gw>»
	DefaultDev string   // point-to-point dev-форма (ppp*/wg* без next-hop)
	// BadVia — дополнительные next-hop, которые считать kgate-собственностью
	// (множество deployer'а: server_ip + Resolved + dns-пин); пустой = только
	// dev-класс utkg/t2s0.
	BadVia []string
}

// purgeKernelDevs — имена tun-линков: дефолт через них = kgate-флип (И1).
// t2s0 — data-path ndm-интерфейса Proxy0 (доктрина имён: Proxy0 kgate'овский).
var purgeKernelDevs = map[string]bool{"utkg": true, "t2s0": true}

// purgeKernelHevName — процесс-владелец Proxy0 data-path (ndm spawns).
const purgeKernelHevName = "hev-socks5-tunnel"

// purgeKernelOwnedLinks — беллист сноса линков глаголом: utkg (tun демона) и
// t2s0 (data-path Proxy0). Чужое имя — отказ (do-not-touch).
var purgeKernelOwnedLinks = map[string]bool{tunIface: true, "t2s0": true}

// purgeKernelTransport — расширенный seam (netlink — прод; sh — лаба/mock-ip).
// routeTransport (ReadLive/Apply) покрывает правила и default-сигнатуры
// таблиц; здесь — main-дефолты, линки и поштучный подсчёт таблиц
// (tableSignature default-центрична и НЕ доказывает пустоту таблицы с
// NON-default маршрутами — H5 ГЭП-6).
type purgeKernelTransport interface {
	// DefaultRoutes — канонические main-default строки: "default via <gw> dev
	// <iface>" | "default dev <iface>". Ошибка транспорта ≠ пустой список
	// (ложного нуля нет).
	DefaultRoutes() ([]string, error)
	// DelDefault — снос exact-строки default-маршрута (round-trip из
	// DefaultRoutes) до пустого; (число удалённых, err); 0 = уже нет —
	// идемпотентно.
	DelDefault(route string) (int, error)
	// AddDefault — восстановление main-дефолта: via (Ethernet-пути) ИЛИ dev
	// (point-to-point); RouteReplace-семантика (повтор не создаёт дубль).
	AddDefault(via, dev string) error
	// LinkState — существование линка; error = НЕЧИТАЕМО (не «отсутствует»).
	LinkState(name string) (present bool, err error)
	// DelLink — снос линка; (true, nil) удалён, (false, nil) не было.
	DelLink(name string) (bool, error)
	// TableCount — число маршрутов в таблице (в т.ч. без default); error =
	// нечитаемо (busybox-путь честно ошибается на числовых id).
	TableCount(fam routeFamily, table string) (int, error)
}

// supportsPurgeKernel — проверка seam'а (тестовые фейки старых поколений не
// обязаны реализовать расширение; прод-транспорты реализуют).
func supportsPurgeKernel(t routeTransport) (purgeKernelTransport, bool) {
	p, ok := t.(purgeKernelTransport)
	return p, ok
}

// ---- netlink-реализация (прод) ----

// canonicalDefaultLine — каноническая форма main-default (валюта round-trip
// DelDefault); имена линков по LinkIndex, как печатает `ip route show`.
func canonicalDefaultLine(r netlink.Route) string {
	dev := linkNameByIndex(r.LinkIndex)
	if r.Gw != nil && !r.Gw.IsUnspecified() {
		if dev != "" {
			return "default via " + r.Gw.String() + " dev " + dev
		}
		return "default via " + r.Gw.String()
	}
	return "default dev " + dev
}

func (t *netlinkTransport) DefaultRoutes() ([]string, error) {
	rs, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("чтение main-таблицы (netlink): %w", err)
	}
	out := []string{}
	for _, r := range rs {
		if !isZeroNet(r.Dst) {
			continue
		}
		out = append(out, canonicalDefaultLine(r))
	}
	return out, nil
}

// findDefaultRoute — точная идентичность default-маршрута для del: чужая
// форма строки не цель (удаляем ровно то, что сами же напечатали).
func findDefaultRoute(want string) (*netlink.Route, error) {
	rs, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if !isZeroNet(r.Dst) {
			continue
		}
		if canonicalDefaultLine(r) == want {
			rr := r
			return &rr, nil
		}
	}
	return nil, nil
}

func (t *netlinkTransport) DelDefault(route string) (int, error) {
	del := 0
	for {
		if del > 16 { // страховка: 16 дублей default — дефект среды, не purge
			return del, fmt.Errorf("default-маршрут %q: >16 повторов удаления", route)
		}
		r, err := findDefaultRoute(route)
		if err != nil {
			return del, fmt.Errorf("листинг main (netlink): %w", err)
		}
		if r == nil {
			return del, nil // идемпотентный ноль
		}
		if err := netlink.RouteDel(r); err != nil {
			return del, fmt.Errorf("route del %q: %w", route, err)
		}
		del++
	}
}

func (t *netlinkTransport) AddDefault(via, dev string) error {
	if via == "" && dev == "" {
		return errors.New("AddDefault: ни via, ни dev")
	}
	r := netlink.Route{
		Table: unix.RT_TABLE_MAIN,
		Type:  unix.RTN_UNICAST,
		Dst:   zeroRouteDst(famV4),
	}
	if via != "" {
		ip := net.ParseIP(via)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("gateway %q не IPv4", via)
		}
		r.Gw = ip.To4()
	}
	if dev != "" {
		l, err := netlink.LinkByName(dev)
		if err != nil {
			return fmt.Errorf("линк %s: %w", dev, err)
		}
		r.LinkIndex = l.Attrs().Index
	}
	return netlink.RouteReplace(&r)
}

func (t *netlinkTransport) LinkState(name string) (bool, error) {
	_, err := netlink.LinkByName(name)
	if err == nil {
		return true, nil
	}
	var nfe netlink.LinkNotFoundError
	if errors.As(err, &nfe) {
		return false, nil
	}
	return false, fmt.Errorf("link %s: %w", name, err)
}

func (t *netlinkTransport) DelLink(name string) (bool, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		var nfe netlink.LinkNotFoundError
		if errors.As(err, &nfe) {
			return false, nil
		}
		return false, fmt.Errorf("link %s: %w", name, err)
	}
	if err := netlink.LinkDel(l); err != nil {
		return false, fmt.Errorf("link del %s: %w", name, err)
	}
	return true, nil
}

func (t *netlinkTransport) TableCount(fam routeFamily, table string) (int, error) {
	num, err := tableNum(table)
	if err != nil {
		return 0, err
	}
	rs, err := netlink.RouteListFiltered(famNetlink(fam), &netlink.Route{Table: num}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, fmt.Errorf("листинг таблицы %d (%s): %w", num, strings.TrimSpace(fam.flag()), err)
	}
	return len(rs), nil
}

// ---- sh-реализация (ЛАБА mock-ip, KGATE_DAEMON_TRANSPORT=sh) ----
//
// Прод-путь на sh НЕ переключается (transportForEnv по умолчанию netlink);
// методы существуют для busybox-фикстур: mock-ip обязывает sh-путь ошибаться
// ровно там, где ошибается Entware busybox (`route show table 5401` →
// invalid argument rc=1), а слой фактов обязан превращать отказ в unreadable,
// НЕ в ноль (plant-тест «ложный ноль при подавленной ошибке busybox»).

func (t *shTransport) DefaultRoutes() ([]string, error) {
	out := t.run(t.ipBin + " route show")
	if execFailed(out) {
		return nil, fmt.Errorf("ip route show: %s", strings.TrimSpace(out))
	}
	lines := []string{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "default") {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func (t *shTransport) DelDefault(route string) (int, error) {
	// голая «default» не цель — round-trip канонической строки из
	// DefaultRoutes обязателен (иначе del мог бы снести не тот маршрут)
	if route != "default via 0.0.0.0" && !strings.HasPrefix(route, "default via ") && !strings.HasPrefix(route, "default dev ") {
		return 0, fmt.Errorf("del default: некорректная форма %q", route)
	}
	del := 0
	for {
		lines, err := t.DefaultRoutes()
		if err != nil {
			return del, err
		}
		found := false
		for _, l := range lines {
			if l == route {
				found = true
				break
			}
		}
		if !found {
			return del, nil
		}
		out := t.run(t.ipBin + " route del " + route)
		if execFailed(out) {
			return del, fmt.Errorf("ip route del %s: %s", route, strings.TrimSpace(out))
		}
		del++
		if del > 16 {
			return del, fmt.Errorf("ip route del %s: >16 повторов", route)
		}
	}
}

func (t *shTransport) AddDefault(via, dev string) error {
	if via == "" && dev == "" {
		return errors.New("AddDefault: ни via, ни dev")
	}
	verb := t.ipBin + " route replace default"
	if via != "" {
		if ip := net.ParseIP(via); ip == nil || ip.To4() == nil {
			return fmt.Errorf("gateway %q не IPv4", via)
		}
		verb += " via " + via
	}
	if dev != "" {
		if !routeDevTokenOK(dev) {
			return fmt.Errorf("dev %q не токен интерфейса", dev)
		}
		verb += " dev " + dev
	}
	if out := t.run(verb); execFailed(out) {
		return fmt.Errorf("%s: %s", verb, strings.TrimSpace(out))
	}
	return nil
}

func (t *shTransport) LinkState(name string) (bool, error) {
	if !routeDevTokenOK(name) {
		return false, fmt.Errorf("link %q не токен интерфейса", name)
	}
	out := t.run(t.ipBin + " link show " + name)
	if execFailed(out) {
		// «отсутствует» и «ip сломан» различаются текстом отказа:
		// не-«does not exist»-класс = нечитаемо (fail-closed, ложного нуля нет)
		if strings.Contains(out, "does not exist") || strings.Contains(out, "Cannot find") || strings.Contains(out, "No such") {
			return false, nil
		}
		return false, fmt.Errorf("ip link show %s: %s", name, strings.TrimSpace(out))
	}
	return true, nil
}

func (t *shTransport) DelLink(name string) (bool, error) {
	present, err := t.LinkState(name)
	if err != nil || !present {
		return false, err
	}
	if out := t.run(t.ipBin + " link del " + name); execFailed(out) {
		return false, fmt.Errorf("ip link del %s: %s", name, strings.TrimSpace(out))
	}
	return true, nil
}

func (t *shTransport) TableCount(fam routeFamily, table string) (int, error) {
	out := t.run(t.ipBin + fam.flag() + " route show table " + table)
	if execFailed(out) {
		return 0, fmt.Errorf("route show table %s (%s): %s", table, strings.TrimSpace(fam.flag()), strings.TrimSpace(out))
	}
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n, nil
}

// routeDevTokenOK — литерал имени интерфейса для sh-интерполяции: только
// [A-Za-z0-9._-] (charset routeIfaceFamilies-семейства).
func routeDevTokenOK(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// ---- факты и оркестрация ----

// purgeKernelFacts — снимок routing-поверхностей (post-мутационный — валюта
// вердикта; «не измерено» фиксируется per-surface, не сваливается в ноль).
type purgeKernelFacts struct {
	defState   string            // isp | kgate | none | unreadable
	defLines   []string          // канонические main-default строки
	ruleLeft   int               // правила ourPrefs (96/97/7850/7900/8000, v4+v6)
	rulesOK    bool              // ReadLive правил прочитан
	tabCounts  map[string]string // id → "empty"|"left=N"|"unreadable"
	tabLeft    int               // просуммированные измеренные остатки
	tabsOK     bool              // все таблицы измерены
	linkStates map[string]string // utkg/t2s0 → present|absent|unreadable
	hevRunning int               // живых hev-socks5-tunnel
	hevKnown   bool              // /proc прочитан
	unverified []string          // поверхности «не измерено» (fail-loud)
}

// collectPurgeKernelFacts — read-only снимок (pre/post один и тот же код —
// смешанные пары ловятся сверкой POST, а не намерением).
func collectPurgeKernelFacts(t routeTransport, p purgeKernelTransport, opts PurgeKernelOpts) purgeKernelFacts {
	f := purgeKernelFacts{tabCounts: map[string]string{}, linkStates: map[string]string{}}
	// main-default
	lines, err := p.DefaultRoutes()
	if err != nil {
		f.defState = "unreadable"
		f.unverified = append(f.unverified, "main-default: "+err.Error())
	} else {
		f.defLines = lines
		badVia := map[string]bool{}
		for _, v := range opts.BadVia {
			badVia[v] = true
		}
		kgate, total := 0, 0
		for _, l := range lines {
			total++
			if defaultLineIsKgate(l, badVia) {
				kgate++
			}
		}
		switch {
		case kgate > 0:
			f.defState = "kgate"
		case total == 0:
			f.defState = "none"
		default:
			f.defState = "isp"
		}
	}
	// правила (ReadLive) — ошибка = unreadable, не ноль
	snap, err := t.ReadLive()
	if err != nil {
		f.rulesOK = false
		f.unverified = append(f.unverified, "rules: "+err.Error())
	} else {
		f.rulesOK = true
		for _, r := range snap.rules {
			if ourPrefs[r.pref] {
				f.ruleLeft++
			}
		}
	}
	// таблицы — поштучный подсчёт (default-центричная сигнатура не годится)
	tabsOK := true
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			if _, dup := f.tabCounts[tbl]; dup {
				continue // v4/v6 таблицы не пересекаются по id — страховка
			}
			n, terr := p.TableCount(fam, tbl)
			if terr != nil {
				tabsOK = false
				f.tabCounts[tbl] = "unreadable"
				f.unverified = append(f.unverified, "таблица "+tbl+": "+terr.Error())
				continue
			}
			if n == 0 {
				f.tabCounts[tbl] = "empty"
			} else {
				f.tabCounts[tbl] = fmt.Sprintf("left=%d", n)
				f.tabLeft += n
			}
		}
	}
	f.tabsOK = f.rulesOK && tabsOK
	// линки
	for _, ln := range []string{tunIface, "t2s0"} {
		present, lerr := p.LinkState(ln)
		switch {
		case lerr != nil:
			f.linkStates[ln] = "unreadable"
			f.unverified = append(f.unverified, "линк "+ln+": "+lerr.Error())
		case present:
			f.linkStates[ln] = "present"
		default:
			f.linkStates[ln] = "absent"
		}
	}
	// hev-процессы (/proc)
	pids, known := purgeHevPids()
	f.hevKnown = known
	if !known {
		f.unverified = append(f.unverified, "hev: /proc не читается")
	}
	f.hevRunning = len(pids)
	return f
}

// defaultLineIsKgate — классификация main-default (И1): dev ∈ {utkg, t2s0}
// либо via ∈ BadVia (множество kgate-IP вызывающего).
func defaultLineIsKgate(line string, badVia map[string]bool) bool {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "dev":
			if purgeKernelDevs[f[i+1]] {
				return true
			}
		case "via":
			if badVia[f[i+1]] {
				return true
			}
		}
	}
	return false
}

// purgeHevPids — живые hev-socks5-tunnel через /proc/*/cmdline (NUL-списки).
// known=false = /proc не читается (НЕ «процессов нет» — fail-closed).
// Seam для тестов (прецедент purgeTCPAlive).
var purgeHevPids = func() (pids []string, known bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, perr := strconv.Atoi(e.Name()); perr != nil {
			continue
		}
		raw, rerr := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if rerr != nil {
			continue // процесс мог уйти между readdir и read — это не потеря данных
		}
		cmd := strings.ReplaceAll(string(raw), "\x00", " ")
		if strings.Contains(cmd, purgeKernelHevName) {
			pids = append(pids, e.Name())
		}
	}
	return pids, true
}

// hevTermGrace/hevKillGrace — паузы между сигналом и перечитыванием (полю
// достаточно штатного TERM; KILL — гарантированная смерть). Seam для тестов.
var (
	hevTermGrace = 2 * time.Second
	hevKillGrace = time.Second
)

// purgeHevKill — TERM, grace, перечитать, KILL выживших, перечитать. Только
// штатные сигналы, только cmdline-совпадение (чужие pid не трогаем —
// прецедент kill-by-cmdline P3-20). (allDead, detail).
func purgeHevKill(logger func(string)) (bool, string) {
	pids, known := purgeHevPids()
	if !known {
		return false, "hev: /proc не читается — смерть недоказуема"
	}
	if len(pids) == 0 {
		return true, "hev: процессов нет"
	}
	for _, pid := range pids {
		if n, err := strconv.Atoi(pid); err == nil {
			_ = syscall.Kill(n, syscall.SIGTERM)
			logger(fmt.Sprintf("purge-kernel: TERM %s (%s)", pid, purgeKernelHevName))
		}
	}
	time.Sleep(hevTermGrace)
	pids, known = purgeHevPids()
	if !known {
		return false, "hev: /proc перечитан с ошибкой — KILL-фаза не доказана"
	}
	for _, pid := range pids {
		if n, err := strconv.Atoi(pid); err == nil {
			_ = syscall.Kill(n, syscall.SIGKILL)
			logger(fmt.Sprintf("purge-kernel: KILL %s (%s пережил TERM)", pid, purgeKernelHevName))
		}
	}
	time.Sleep(hevKillGrace)
	pids, known = purgeHevPids()
	if !known {
		return false, "hev: финальный скан /proc не выполнился"
	}
	if len(pids) > 0 {
		return false, "hev живы: " + strings.Join(pids, ",")
	}
	return true, "hev сняты"
}

// emitFacts — machine-readable отчёт снимка (парсер — deployer purge.go).
func emitFacts(tag string, f purgeKernelFacts) []string {
	out := []string{"KGPK-" + tag + "-DEF=" + f.defState}
	for _, l := range f.defLines {
		out = append(out, "KGPK-"+tag+"-KDEFLINE="+l)
	}
	if f.rulesOK {
		out = append(out, fmt.Sprintf("KGPK-%s-RULES=%d", tag, f.ruleLeft))
	} else {
		out = append(out, "KGPK-"+tag+"-RULES=unreadable")
	}
	for _, id := range []string{tblTunV4, tblBlockV4, tblTunV6, tblBlockV6} {
		if st, ok := f.tabCounts[id]; ok {
			out = append(out, "KGPK-"+tag+"-KTABT="+id+"="+st)
		}
	}
	if !f.tabsOK && f.rulesOK {
		out = append(out, "KGPK-"+tag+"-TABLES=unreadable")
	}
	for _, ln := range []string{tunIface, "t2s0"} {
		if st, ok := f.linkStates[ln]; ok {
			out = append(out, "KGPK-"+tag+"-KLINK="+ln+"="+st)
		}
	}
	switch {
	case !f.hevKnown:
		out = append(out, "KGPK-"+tag+"-HEV=unreadable")
	case f.hevRunning > 0:
		out = append(out, fmt.Sprintf("KGPK-%s-HEV=running=%d", tag, f.hevRunning))
	default:
		out = append(out, "KGPK-"+tag+"-HEV=absent")
	}
	return out
}

// RunPurgeKernel — исполнение глагола: pre-факты → мутации (только Sweep) →
// post-факты → отчёт. Вердикт считается ТОЛЬКО по post-фактам: mixed-pair
// («мутация заявлена, поверхность жива/нечитаема») не проходит как ok.
func RunPurgeKernel(t routeTransport, opts PurgeKernelOpts, logger func(string)) (string, []string) {
	report := []string{"KGPK-REPORT v1"}
	p, ok := supportsPurgeKernel(t)
	if !ok {
		report = append(report, "KGPK-ERR=транспорт не поддерживает purge-kernel", "KGPK=unverified")
		return "unverified", report
	}
	provenance := "netlink"
	if _, isSh := t.(*shTransport); isSh {
		provenance = "sh-lab"
	}
	report = append(report, "KGPK-TRANSPORT="+provenance)

	pre := collectPurgeKernelFacts(t, p, opts)
	report = append(report, emitFacts("PRE", pre)...)

	if opts.Sweep {
		// 1) правила ourPrefs (96/97/7850/7900/8000, v4+v6) — каждое живое
		// правило своим payload (netlink-идентичность) = del-до-пустого
		// структурой (три правила pref 97 = три del-ops; ГЭП-4 без shell-
		// циклов). Таблицы 5401-5404 flush — ПО ВСЕМ ЧЕТЫРЕМ, а не только по
		// default-центричным сигнатурам diffOps: non-default остатки таблицы
		// (crash-era маршрут без default) rollbackRoutes пропускал — H5
		// требует «таблицы пусты» фактом (netlink opTableFlush листает и
		// снимает все маршруты таблицы, sh — route flush table).
		var ops []routeOp
		if pre.rulesOK {
			live, lerr := t.ReadLive()
			if lerr != nil {
				report = append(report, "KGPK-OP=rules=skip-readlive:"+lerr.Error())
			} else {
				skippedTail := 0
				for _, l := range live.rules {
					if !ourPrefs[l.pref] {
						continue // ndm 100–105 / main / local — не наши
					}
					if !ruleTailOK(l.tail) {
						skippedTail++ // charset-барьер diffOps наследуется
						continue
					}
					ops = append(ops, routeOp{kind: opRuleDel, live: l, payload: l.payload})
				}
				if skippedTail > 0 {
					report = append(report, fmt.Sprintf("KGPK-OP=rules-skipped-badtail=%d", skippedTail))
				}
			}
		} else {
			report = append(report, "KGPK-OP=rules=skipped-unreadable")
		}
		for _, fam := range []routeFamily{famV4, famV6} {
			for _, tbl := range ownedTables(fam) {
				ops = append(ops, routeOp{kind: opTableFlush, table: tableRoute{fam: fam, table: tbl, kind: kindBlock}})
			}
		}
		if len(ops) > 0 {
			n, fail := t.Apply(ops, logger)
			if fail {
				report = append(report, fmt.Sprintf("KGPK-OP=rules/tables=refused(%d)", n))
			} else {
				report = append(report, fmt.Sprintf("KGPK-OP=rules/tables=%d", n))
			}
		} else {
			report = append(report, "KGPK-OP=rules/tables=0")
		}
	}
	// main-default: снос kgate-класс строк + восстановление литерала. Вне
	// общего Sweep-блока: FixDefault — preflight-ремонт базы при живом
	// движке (G-ISP-D), Sweep — полная чистка после стопа.
	if opts.Sweep || opts.FixDefault {
		for _, dl := range opts.DelDefault {
			n, err := p.DelDefault(dl)
			if err != nil {
				report = append(report, "KGPK-OP=default-del=ERR:"+err.Error())
			} else {
				report = append(report, fmt.Sprintf("KGPK-OP=default-del=%d %q", n, dl))
			}
		}
		if opts.DefaultVia != "" || opts.DefaultDev != "" {
			if err := p.AddDefault(opts.DefaultVia, opts.DefaultDev); err != nil {
				report = append(report, "KGPK-OP=default-add=ERR:"+err.Error())
			} else {
				report = append(report, fmt.Sprintf("KGPK-OP=default-add via=%q dev=%q", opts.DefaultVia, opts.DefaultDev))
			}
		}
		// 3) линки: utkg — доктринально наш; t2s0 — только при PostNDM (до
		// сноса Proxy0 это штатный data-path ndm, не остаток).
		for _, ln := range opts.DelLinks {
			if !purgeKernelOwnedLinks[ln] {
				report = append(report, "KGPK-OP=linkdel:"+ln+"=refused(not-kgate)")
				continue
			}
			if ln == "t2s0" && !opts.PostNDM {
				report = append(report, "KGPK-OP=linkdel:t2s0=skipped(pre-ndm)")
				continue
			}
			gone, err := p.DelLink(ln)
			if err != nil {
				report = append(report, "KGPK-OP=linkdel:"+ln+"=ERR:"+err.Error())
			} else {
				report = append(report, fmt.Sprintf("KGPK-OP=linkdel:%s=%v", ln, gone))
			}
		}
		// 4) hev-процессы (Proxy0-владелец) — только post-ndm
		if opts.KillHev {
			if !opts.PostNDM {
				report = append(report, "KGPK-OP=kill-hev=skipped(pre-ndm)")
			} else {
				dead, detail := purgeHevKill(logger)
				if dead {
					report = append(report, "KGPK-OP=kill-hev=done:"+detail)
				} else {
					report = append(report, "KGPK-OP=kill-hev=left:"+detail)
				}
			}
		}
	}

	// пост-факты — единственная валюта вердикта
	post := collectPurgeKernelFacts(t, p, opts)
	report = append(report, emitFacts("POST", post)...)

	left := post.ruleLeft + post.tabLeft
	if post.defState == "kgate" {
		left++
	}
	if post.linkStates[tunIface] == "present" {
		left++
	}
	if opts.PostNDM {
		if post.linkStates["t2s0"] == "present" {
			left++
		}
		left += post.hevRunning
		// ГЭП-1: после сноса Proxy0 отсутствие ISP-дефолта — остаток базы, не
		// «норма»: нет ISP-дефолта → вердикт не ok (громкий FAIL наверху).
		if post.defState == "none" {
			left++
		}
	}
	var verdict string
	switch {
	case len(post.unverified) > 0:
		verdict = "unverified"
		for _, u := range post.unverified {
			report = append(report, "KGPK-UNVERIFIED="+u)
		}
	case left > 0:
		verdict = fmt.Sprintf("left=%d", left)
	default:
		verdict = "ok"
	}
	report = append(report, "KGPK="+verdict)
	return verdict, report
}

// PurgeKernel — точка входа CLI-глагола (конфиг не нужен: поверхности —
// kernel/proc; транспорт выбирается env как у демона — прод netlink,
// KGATE_DAEMON_TRANSPORT=sh — лаба mock-ip).
func PurgeKernel(opts PurgeKernelOpts, logger func(string)) (string, []string) {
	return RunPurgeKernel(transportForEnv(), opts, logger)
}

// ---- координационный гейт: purge-режим (фикс 4) ----

// purgeKernelLeasePath — lease purge на роутере (писатель — deployer
// purgeLeaseAcquireScript; путь-паритет пинится тестом реестра purge).
var purgeKernelLeasePath = "/opt/var/run/kgate-purge.lock"

// purgeKernelLeaseAlive — живой pid под локом (kill -0 семантика; мусорное
// тело/нет файла = false).
func purgeKernelLeaseAlive() bool {
	raw, err := os.ReadFile(purgeKernelLeasePath)
	if err != nil {
		return false
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if perr != nil || pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// RoutesPurgeKernelCoordinationRefusal — гейт мутаций `kgate routes
// purge-kernel` (purge-режим координационного гейта rollback, фикс 4): живой
// lease purge авторизует глагол — окна reinstall/deploy при этом принадлежат
// самому purge-прогону (он гейтится ими на своей стороне до вызова);
// lease отсутствует/мёртв — отказ (ручной путь отката данных путей —
// `kgate routes rollback` с прежним гейтом RoutesRollbackCoordinationRefusal).
func RoutesPurgeKernelCoordinationRefusal() error {
	if purgeKernelLeaseAlive() {
		return nil
	}
	return fmt.Errorf("routes purge-kernel: живого purge-lease (%s) нет — мутирующий режим отказан; глагол вызывает kgate purge (deployer-ядро), ручной путь — kgate routes rollback", purgeKernelLeasePath)
}
