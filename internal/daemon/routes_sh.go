package daemon

import (
	"fmt"
	"strconv"
	"strings"
)

// shTransport — легаси-транспорт route-engine: sh-вербы /opt/sbin/ip одним
// батч-скриптом с маркерами KGATE_FAIL (kgate-008). С kgate-017 — НЕ прод-путь
// (поле 16.12: Entware busybox ip не умеет table-семантику, lookup 5401 →
// invalid argument); жив для лабы с mock-ip: KGATE_DAEMON_TRANSPORT=sh +
// KGATE_DAEMON_IP_BIN=<путь>.
type shTransport struct {
	ipBin string              // прод-фактура /opt/sbin/ip; env KGATE_DAEMON_IP_BIN
	run   func(string) string // sh-раннер (прод: sh; лаба/тесты: mock)
}

func newShTransport(ipBin string, run func(string) string) *shTransport {
	return &shTransport{ipBin: ipBin, run: run}
}

// addVerb / delVerb / replaceVerb / flushVerb / showVerb — рендер sh-вербов;
// каноническая форма хвостов совпадает с той, что печатает `ip rule show`,
// поэтому идентичность (fam|pref|tail) сравнивается строкой в diffOps.

func (r routeRule) addVerb(ipBin string) string {
	return ipBin + r.fam.flag() + " rule add pref " + strconv.Itoa(r.pref) + " " + r.tail()
}

func (l liveRule) delVerb(ipBin string) string {
	return ipBin + l.fam.flag() + " rule del pref " + strconv.Itoa(l.pref) + " " + l.tail
}

func (t tableRoute) replaceVerb(ipBin string) string {
	if t.kind == kindBlock {
		return ipBin + t.fam.flag() + " route replace unreachable default table " + t.table
	}
	return ipBin + t.fam.flag() + " route replace default dev " + tunIface + " table " + t.table
}

func (t tableRoute) flushVerb(ipBin string) string {
	return ipBin + t.fam.flag() + " route flush table " + t.table
}

func (t tableRoute) showVerb(ipBin string) string {
	return ipBin + t.fam.flag() + " route show table " + t.table
}

// ReadLive — живой снапшот из листингов ip: правила (`ip rule`, голый листинг
// — дефолт и для iproute2, и для busybox-ip) в канонической форме VERBATIM
// (чужие правила могут нести fwmark/iif — del обязан воспроизвести дословно,
// charset-барьер ruleTailOK в diffOps), таблицы — canonRouteShow.
func (t *shTransport) ReadLive() (liveSnapshot, error) {
	snap := liveSnapshot{tables: map[string]string{}}
	for _, fam := range []routeFamily{famV4, famV6} {
		out := t.run(t.ipBin + fam.flag() + " rule")
		if execFailed(out) {
			return liveSnapshot{}, fmt.Errorf("листинг правил (%s): %s", strings.TrimSpace(fam.flag()), strings.TrimSpace(out))
		}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			i := strings.Index(line, ":")
			if i <= 0 {
				continue
			}
			pref, perr := strconv.Atoi(strings.TrimSpace(line[:i]))
			if perr != nil || pref < 0 {
				continue
			}
			tail := strings.TrimSpace(line[i+1:])
			if tail == "" {
				continue
			}
			snap.rules = append(snap.rules, liveRule{fam: fam, pref: pref, tail: tail})
		}
	}
	for _, fam := range []routeFamily{famV4, famV6} {
		for _, tbl := range ownedTables(fam) {
			out := strings.TrimSpace(t.run(t.ipBin + fam.flag() + " route show table " + tbl))
			if execFailed(out) {
				return liveSnapshot{}, fmt.Errorf("листинг таблицы %s (%s): %s", tbl, strings.TrimSpace(fam.flag()), out)
			}
			snap.tables[tableKey(fam, tbl)] = canonRouteShow(out)
		}
	}
	return snap, nil
}

// canonRouteShow — каноническая сигнатура первой строки содержимого таблицы
// (`ip route show table X`): default dev <iface> | unreachable <dst> | прочее
// как есть (сигнатура свёрки не сойдёт → replace). Морфология свёрки —
// эквивалент прежнего tableOK (kgate-008): сигнатура совпадает с ожидаемой
// тогда и только тогда, когда tableOK вернул бы true.
func canonRouteShow(out string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "default" && len(f) >= 3 && f[1] == "dev":
			return "default dev " + f[2]
		case f[0] == "default":
			return "default"
		case f[0] == "unreachable" && len(f) >= 2:
			return f[0] + " " + f[1]
		case f[0] == "unreachable":
			return f[0]
		default:
			return strings.Join(f, " ")
		}
	}
	return ""
}

// Apply — мутации батч-скриптом: вербы собираются в ОДИН sh-скрипт с маркерами
// KGATE_FAIL:<i> — отказ отдельного верба громок (маркер в выводе) и не
// глушится, скрипт доезжает до конца. Возврат: (исполнено операций, был ли
// отказ).
func (t *shTransport) Apply(ops []routeOp, logger func(string)) (int, bool) {
	if len(ops) == 0 {
		return 0, false
	}
	var b strings.Builder
	for i, op := range ops {
		var verb string
		switch op.kind {
		case opTableReplace:
			verb = op.table.replaceVerb(t.ipBin)
		case opTableFlush:
			verb = op.table.flushVerb(t.ipBin)
		case opRuleAdd:
			verb = op.rule.addVerb(t.ipBin)
		case opRuleDel:
			verb = op.live.delVerb(t.ipBin)
		default:
			return len(ops), true // неизвестная роду операция — честный отказ батча
		}
		b.WriteString(verb + ` || echo "KGATE_FAIL:` + strconv.Itoa(i) + `"` + "\n")
	}
	b.WriteString("echo routes-applied\n")
	out := strings.TrimSpace(t.run(b.String()))
	if execFailed(out) || strings.Contains(out, "KGATE_FAIL:") {
		return len(ops), true
	}
	return len(ops), false
}

// TunPresent — `ip link show utkg` без ERR-поверхности.
func (t *shTransport) TunPresent() bool {
	return !execFailed(t.run(t.ipBin + " link show " + tunIface))
}

// Subnets — живые подсети интерфейса; единый источник с генератором
// конфига/цепочек — readIfaceSubnets (мост-fallback ndm BridgeN → brN внутри).
func (t *shTransport) Subnets(iface string) (v4, v6 []string, err error) {
	return readIfaceSubnets(t.run, t.ipBin, iface)
}

// TableNonEmpty — `ip route show table X` непуст.
func (t *shTransport) TableNonEmpty(fam routeFamily, table string) bool {
	out := strings.TrimSpace(t.run(t.ipBin + fam.flag() + " route show table " + table))
	return !execFailed(out) && out != ""
}
