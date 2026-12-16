package daemon

// sysctls — персистентность ядерных сетевых буферов tun data-path (поле
// 16.12, Ultra arm64, подготовка 1G-тарифа): sysctl-бинаря на Entware НЕТ
// (проверено на поле) — вербы printf-стиля пишут напрямую в /proc/sys.
// Значения переживают reboot, пока демон жив: ручные правки владельца
// /proc/sys сбрасываются на reboot — декларация kgate их восстанавливает.
//
// Целевые значения — окна QUIC/hy2 на пути 76мс RTT: BDP гигабита на 76мс
// ≈ 9.5MB, 16MB — с запасом ×1.7. Согласованы с ручными правками владельца
// (rmem_max/wmem_max=16MB, tcp_rmem/tcp_wmem max=16MB), применёнными в поле.
//
// Дисциплина (поле задало явно):
//   - idempotent: read-before-write КАЖДЫЙ тик; запись только когда текущий
//     max-компонент ниже целевого;
//   - «не понижать»: значение УЖЕ ≥ целевого не трогается (ручные правки
//     владельца и других сервисов не откатываются вниз);
//   - fail-loud: мутирующие вербы несут KGATE_FAIL:<i> (паттерн
//     scriptEmitter, routes_sh) — отказ верба громкий, log-once, повтор на
//     следующем тике;
//   - чтение не удалось — запись вслепую НЕ начата (проверить «не понижать»
//     нечем), громкий log-once.

import (
	"strconv"
	"strings"
)

// sysctlTarget — один целевой sysctl data-path'а.
type sysctlTarget struct {
	key     string // короткое имя (read-протокол `key=value`, логи)
	path    string // /proc/sys-путь (константа, не из конфига)
	value   string // целевое значение — printf-литерал
	max     int    // целевой max-компонент (floor-guard «не понижать»)
	triplet bool   // value «min default max» — сравнивается 3-й токен
}

// sysctlBufTargets — буферы ≥16MB (см. шапку). Порядок фиксирован: одинаковый
// вход → одинаковый скрипт (KGATE_FAIL-индексы стабильны между тиками).
var sysctlBufTargets = []sysctlTarget{
	{key: "rmem_max", path: "/proc/sys/net/core/rmem_max", value: "16777216", max: 16777216},
	{key: "wmem_max", path: "/proc/sys/net/core/wmem_max", value: "16777216", max: 16777216},
	{key: "tcp_rmem", path: "/proc/sys/net/ipv4/tcp_rmem", value: "4096 87380 16777216", max: 16777216, triplet: true},
	{key: "tcp_wmem", path: "/proc/sys/net/ipv4/tcp_wmem", value: "4096 65536 16777216", max: 16777216, triplet: true},
}

// applySysctls — применение на тик. run — seam shell-раннера (прод —
// d.shRun, тесты — фейк). Вызывается рядом с applyKillChain (тун-тик,
// tun_apply.go): data-path жив → буферы под ним.
func (d *Daemon) applySysctls(logger func(string), run func(string) string) {
	cur := run(sysctlReadScript(sysctlBufTargets))
	if execFailed(cur) {
		// чтение не удалось — писать вслепую нельзя («не понижать» не
		// проверить): громко, log-once, повтор на следующем тике.
		d.ksWarnOnce(logger, "sysctl:read", "tun: sysctl-буферы: текущие значения не читаются ("+firstLine(cur)+") — запись не начата, повтор на следующем тике")
		return
	}
	d.ksClearWarn("sysctl:read")
	script, n := sysctlWriteScript(sysctlBufTargets, parseSysctlCurrent(cur))
	if n == 0 {
		d.ksClearWarn("sysctl") // steady state: всё ≥ целевых
		return
	}
	out := run(script)
	if iptablesApplyFailed(out) {
		d.ksWarnOnce(logger, "sysctl", "tun: sysctl-буферы применились С ОТКАЗАМИ ("+strconv.Itoa(n)+" верб; "+firstLine(out)+") — повтор на следующем тике")
		return
	}
	d.ksClearWarn("sysctl")
}

// sysctlReadScript — батч чтения текущих значений: по строке
// `key=$(cat path 2>/dev/null)` на таргет; нечитаемый путь = пустое значение
// (запись понадобится; мёртвый путь на записи шумит KGATE_FAIL).
func sysctlReadScript(targets []sysctlTarget) string {
	var sb strings.Builder
	for _, t := range targets {
		sb.WriteString(`echo "` + t.key + `=$(cat ` + t.path + ` 2>/dev/null)"` + "\n")
	}
	return sb.String()
}

// parseSysctlCurrent — строки read-протокола `key=value…` → map (первый '='
// — разделитель; в значениях triplet есть пробелы, остальное — мусор чужого
// вывода — строки без '=' пропускаются).
func parseSysctlCurrent(out string) map[string]string {
	cur := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || k == "" {
			continue
		}
		cur[k] = strings.TrimSpace(v)
	}
	return cur
}

// sysctlWriteScript — вербы записи ТОЛЬКО нижестоящих таргетов (см.
// sysctlNeedsWrite), в порядке декларации. Форма верба — printf-литерал в
// sh-одинарных кавычках (sysctl-бинаря нет; значения — цифровые константы
// кода, пути — константы: инъекции нечерез что). n — число вербов (0 =
// писать нечего).
func sysctlWriteScript(targets []sysctlTarget, cur map[string]string) (string, int) {
	var sb strings.Builder
	n := 0
	for _, t := range targets {
		if !sysctlNeedsWrite(t, cur[t.key]) {
			continue
		}
		sb.WriteString(`printf '` + t.value + `' > ` + t.path + ` || echo "KGATE_FAIL:` + strconv.Itoa(n) + `"` + "\n")
		n++
	}
	return sb.String(), n
}

// sysctlNeedsWrite — решение «не понижать» для одного таргета: текущее
// значение нечитаемо/непарсится → пишем (подтвердить «уже ≥» нечем);
// у triplet сравнивается max-компонент (3-й токен) — при достаточном max
// min/default не трогаются.
func sysctlNeedsWrite(t sysctlTarget, current string) bool {
	maxTok := current
	if t.triplet {
		f := strings.Fields(current)
		if len(f) < 3 {
			return true
		}
		maxTok = f[2]
	}
	n, err := strconv.Atoi(strings.TrimSpace(maxTok))
	if err != nil {
		return true
	}
	return n < t.max
}
