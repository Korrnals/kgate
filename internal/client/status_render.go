// status_render.go — секционный рендер `kgate status` (v1.19.8 нога L8/H7,
// п.7): вместо map-дампа `%-9s %v` — блоки «туннель / default / dns /
// политики / деградации» с видимыми границами и первой крупной строкой
// СОСТОЯНИЕ. Всё выводится из СУЩЕСТВУЮЩИХ полей /api/v1/status — новых
// API-полей не выдумываем; группировка — только формат (поле и значение
// печатаются дословно, label = имя поля JSON).
//
// Честность границ: СОСТОЯНИЕ: ✗ отказ — только доказанный отказ стека
// (движок мёртв); ! деградация — любой красный/неполный сигнал из
// существующих словарей (fallback, dns degraded/dead/starting,
// blocked/pending failover, pressure, autoup failed, osc-вердикт не
// зелёный, kill-гард снесён, conntrack-триггер; review P2: relay DEAD при
// поднятом туннеле, tun down при proxy0 up, нерасслабленный relay_guard,
// нечитаемые pins); ✓ норма — остальное. Туннель, выключенный тумблером
// (proxy0 down при живом движке), — НЕ отказ: строка честно перечисляет
// выключенные поверхности (intent в статусе не живёт — не додумываем).
//
// Легаси-демон (ответ без dns_state/tun/stack/proxy0) — секции не строим:
// вызывающий откатывается на прежний flat-render (деградация рендера
// допустима, паника — нет).
package client

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"
)

// statusRuleWidth — та же ширина линеек, что в deployer/internal/deploy/
// render.go: рамки единообразны по всему CLI (спека H7 п.5).
const statusRuleWidth = 72

func statusRule(lead, title string) string {
	// двойная черта в начале («── блок ──…») — та же форма, что
	// deployer/internal/deploy/render.go, единообразие по всему CLI
	head := lead + lead + " " + title + " "
	fill := statusRuleWidth - len([]rune(head))
	if fill < 3 {
		fill = 3
	}
	return head + strings.Repeat(lead, fill)
}

// statusSections — порядок и состав блоков; ключи, не попавшие ни в один
// список, печатаются в «прочее» (данные не теряются — свойство map-дампа
// сохраняется, меняется только группировка).
var statusSections = []struct {
	title string
	keys  []string
}{
	{"туннель", []string{"proxy0", "tun", "stack", "stack_since", "singbox", "mode", "exit_ip", "relay", "autoup", "failover"}},
	{"default (база=ISP)", []string{"pins", "route_guard"}},
	{"dns", []string{"dns", "dns_state", "dns_rules", "aaaa"}},
	{"политики (защита/режимы)", []string{"kill_switch", "kill_switch_observed", "ru_mode"}},
	{"демон", []string{"version", "uptime", "fd_limit", "memory_limit", "mem", "heap_mb", "conntrack", "relay_stats", "relay_guard", "osc", "osc_taken_at", "osc_budget", "debug"}},
}

// isModernStatusShape — триггер секционного рендера: поля поколения
// ≥1.19.x. Любое из четырёх — уже сигнал «демон новый, группировать есть
// что»; старый ответ идёт по flat-пути вызывающего.
func isModernStatusShape(m map[string]any) bool {
	for _, k := range []string{"dns_state", "tun", "stack", "proxy0"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// renderStatusSections — основной секционный рендер. ok=false — рендер
// неприменим (не JSON-объект / легаси-форма); вызывающий сохраняет прежний
// вывод байт-в-байт.
func renderStatusSections(b []byte) (string, bool) {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m == nil || !isModernStatusShape(m) {
		return "", false
	}
	known := map[string]bool{"dns_chain": true} // chain — свой блок (formatDNSChain)
	for _, s := range statusSections {
		for _, k := range s.keys {
			known[k] = true
		}
	}
	var out []string
	verdict, degs := statusVerdict(m)
	out = append(out, verdict)
	assigned := map[string]bool{}
	for _, sec := range statusSections {
		present := make([]string, 0, len(sec.keys))
		for _, k := range sec.keys {
			if v, ok := m[k]; ok && !statusBlank(v) {
				present = append(present, k)
				assigned[k] = true
			}
		}
		if len(present) == 0 {
			continue
		}
		out = append(out, "\n"+statusRule("─", sec.title))
		var sb strings.Builder
		tw := tabwriter.NewWriter(&sb, 2, 4, 2, ' ', 0)
		for _, k := range present {
			fmt.Fprintf(tw, "  %s:\t%s\n", k, statusValue(m[k]))
		}
		tw.Flush()
		out = append(out, strings.TrimRight(sb.String(), "\n"))
	}
	// неизвестные/новые поля — «прочее» (плоские строки, как в old dump)
	var rest []string
	for k := range m {
		if !known[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	if len(rest) > 0 {
		out = append(out, "\n"+statusRule("─", "прочее"))
		var sb strings.Builder
		tw := tabwriter.NewWriter(&sb, 2, 4, 2, ' ', 0)
		for _, k := range rest {
			fmt.Fprintf(tw, "  %s:\t%s\n", k, statusValue(m[k]))
		}
		tw.Flush()
		out = append(out, strings.TrimRight(sb.String(), "\n"))
	}
	if len(degs) > 0 {
		out = append(out, "\n"+statusRule("─", "деградации"))
		for _, d := range degs {
			out = append(out, "  ! "+d)
		}
	} else {
		out = append(out, "\n"+statusRule("─", "деградации"))
		out = append(out, "  ✓ нет красных полей в срезе статуса")
	}
	return strings.Join(out, "\n"), true
}

// statusBlank — пустая строка/пустой объект поля omission-семантики
// (autoup/exit_ip/kill_switch_observed omitempty): пустое не печатаем —
// не было значения, а не «пустое значение».
func statusBlank(v any) bool {
	switch t := v.(type) {
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case nil:
		return true
	}
	return false
}

// statusValue — скаляр как есть; вложенная структура (relay_stats) —
// детерминированный "k=v" список (порядок по ключам, байт-стабильно).
func statusValue(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, statusValue(t[k])))
		}
		return strings.Join(parts, " ")
	case string:
		return t
	default:
		return fmt.Sprintf("%v", t)
	}
}

// statusVerdict — первая крупная строка + список деградаций (обе собираются
// из ОДНОГО прохода по существующим полям; строки деградаций несут имя
// поля-источник — разбор «чем подтверждено» без доков).
func statusVerdict(m map[string]any) (string, []string) {
	str := func(k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		return ""
	}
	var degs []string
	fail := false
	if str("singbox") == "DEAD" {
		fail = true
		degs = append(degs, "singbox: DEAD — движок туннеля мёртв (supervisor не поднял)")
	}
	if str("stack") == "fallback" {
		s := ""
		if since := str("stack_since"); since != "" {
			s = " since " + since
		}
		degs = append(degs, "stack: fallback"+s+" — ndm Proxy0 недоступен (деградация К7-A)")
	}
	if strings.Contains(str("proxy0"), "state: unknown") {
		degs = append(degs, "proxy0: не прочитан достоверно (state: unknown)")
	}
	if d := str("dns"); d != "" &&
		(strings.HasPrefix(d, "degraded") || strings.HasPrefix(d, "dead") || d == "starting") {
		degs = append(degs, "dns: "+d)
	}
	if ds := str("dns_state"); strings.HasPrefix(ds, "degraded") || strings.HasPrefix(ds, "dead") || ds == "starting" {
		degs = append(degs, "dns_state: "+ds)
	}
	if f := str("failover"); strings.HasPrefix(f, "blocked") || strings.HasPrefix(f, "pending:") {
		degs = append(degs, "failover: "+f)
	}
	if str("mem") == "pressure" {
		degs = append(degs, "mem: pressure — куча выше границы давления (GOMEMLIMIT)")
	}
	if a := str("autoup"); strings.HasPrefix(a, "failed") {
		degs = append(degs, "autoup: "+a)
	}
	switch str("osc") {
	case "rolled_back", "rollback_failed", "kept":
		degs = append(degs, "osc: вердикт последнего круга "+str("osc"))
	case "running":
		degs = append(degs, "osc: круг OSC идёт (вердикт ещё не вынесен)")
	}
	if ks := str("kill_switch_observed"); ks != "" && !strings.HasPrefix(ks, "present") {
		degs = append(degs, "kill_switch_observed: "+ks)
	}
	if c := str("conntrack"); strings.Contains(c, "TRIG") {
		degs = append(degs, "conntrack: "+c)
	}
	// review P2 (лидер-вердикт по ноге, 31.12): красные поля, которые раньше
	// проходили под «✓ норма»: мёртвый relay-слушатель, уснувший utkg при
	// поднятом Proxy0, нерасслабленные rebirth-эпизоды, нечитаемые пины.
	// Философия b83f0d40: красим только доказанными значениями полей.
	off := strings.Contains(str("proxy0"), "state: down") // намеренный тумблер-выкл
	if r := str("relay"); r == "DEAD" && !off {
		degs = append(degs, "relay: DEAD — accept-слушатель не жив (смерть после accept-листенера; рестарт без демона: kgate relay restart)")
	}
	if str("tun") == "down" && strings.Contains(str("proxy0"), "state: up") {
		degs = append(degs, "tun: down при proxy0 state: up — data-path utkg мёртв (сегментный путь в туннель лежит)")
	}
	if rg := str("relay_guard"); strings.HasPrefix(rg, "rebirth:") {
		degs = append(degs, "relay_guard: эпизоды не расслаблены — "+rg)
	}
	if p := str("pins"); strings.Contains(p, "pins: err") {
		degs = append(degs, "pins: ndm-пины не читаются — "+p)
	}
	switch {
	case fail:
		head := fmt.Sprintf("СОСТОЯНИЕ: ✗ отказ (%d сигналов, из них критических: движок мёртв)", len(degs))
		return head, degs
	case len(degs) > 0:
		return fmt.Sprintf("СОСТОЯНИЕ: ! деградация (%d) — детали в блоке «деградации»", len(degs)), degs
	}
	if off {
		// Намеренный off — не отказ и не «вслепую норма»: честно
		// перечисляем выключенные поверхности (новых полей-источников
		// намерения в статусе нет — только факт-строки существующих).
		s := "СОСТОЯНИЕ: ✓ норма · выключено намеренно: туннель (proxy0 state: down)"
		if str("relay") == "DEAD" {
			s += ", relay-слушатель не поднят (relay DEAD)"
		}
		return s, degs
	}
	return "СОСТОЯНИЕ: ✓ норма", degs
}
