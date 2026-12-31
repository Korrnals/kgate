package deploy

// purge_stale_rules.go — H12 (волна H, поле 31.12, прямое слово владельца:
// «отвала от сети НЕ ПРИ КАКОМ раскладе» — CR-041 дефект-класс).
//
// Класс блэкхола 31.12: стек сносится, а policy-правила старого поколения
// (`from 192.168.1.0/24 lookup 5401/5402`) остаются в kernel-RAM — таблицы
// 5401–5404 пусты/исчезают, и ВЕСЬ трафик локалки уходит в несуществующую
// таблицу → «host unreachable» на каждом клиенте. У нового демона (≥1.19.8)
// снятие — netlink-верб `kgate routes purge-kernel`; у СТАРОГО (≤1.19.7)
// верба нет, прежний purge честно печатал «НЕ ПОДТВЕРЖДЕНО» — и продолжал
// разрушение. Полевой прогон 31.12 показал: этого мало.
//
// Контракт H12 (выполняется ДО стопа стека и любых ndm-ревербов, поверх
// G-ISP-D): прочитать /proc/net/fib_rules, найти правила со ссылками в
// 5401–5404, снять их sh-путём busybox-безопасным `ip rule del pref N`
// (Entware /opt/sbin/ip; del по pref — числовые table-id не нужны, ГЭП-3 их
// не касается), перечитать и доказать ноль. Снять не удалось/измерить не
// удалось — ABORT до разрушений (туннель ещё жив, роутер работает). Таблицы
// без ссылающихся правил не дают блэкхола, поэтому «правила=0» — достаточное
// условие безопасности класса; остатки таблиц (если верба нет) — недостижимые
// RAM-объекты, честно помечаются kernelUnver как и раньше.

import (
	"fmt"
	"strconv"
	"strings"
)

// purgeStaleTables — таблицы, ссылки на которые ищем (политика-v2 5401–5404).
var purgeStaleTables = []string{"5401", "5402", "5403", "5404"}

// purgeStaleRulesScanScript — read-only скан fib_rules: строки, чей lookup
// указывает в наши таблицы. Формат /proc/net/fib_rules: «<pref>:\t… lookup <t>».
// busybox-ash: case/while-read/${%%} поддержаны; /proc — чтение без прав.
func purgeStaleRulesScanScript(suffix string) string {
	var b strings.Builder
	b.WriteString(`SR=0
if [ -r /proc/net/fib_rules ]; then
  while IFS= read -r line; do
    case "$line" in
`)
	for _, t := range purgeStaleTables {
		fmt.Fprintf(&b, "      *lookup\\ %s*) echo \"KSTALE_LINE%s=${line%%:*}\"; SR=$((SR+1));;\n", t, suffix)
	}
	b.WriteString(`    esac
  done < /proc/net/fib_rules
  echo "KSTALE` + suffix + `=$SR"
else
  echo "KSTALE` + suffix + `=unreadable"
fi
`)
	return b.String()
}

// purgeStaleRulesDelScript — снятие перечисленных pref'ов busybox-безопасным
// `ip rule del pref N` (ГЭП-4: нескольких правил на pref — до 4 del'ов на
// проход; орхистратор повторяет проходы до нуля), затем inline re-scan.
func purgeStaleRulesDelScript(prefs []string, suffix string) string {
	var b strings.Builder
	b.WriteString(`IPB=""
for b in /opt/sbin/ip /usr/sbin/ip /sbin/ip /bin/ip; do
  if [ -x "$b" ]; then IPB="$b"; break; fi
done
if [ -z "$IPB" ]; then echo "IPB=none"; exit 0; fi
echo "IPB=$IPB"
`)
	seen := map[string]bool{}
	for _, p := range prefs {
		if seen[p] {
			continue
		}
		seen[p] = true
		fmt.Fprintf(&b, `i=0
while [ "$i" -lt 4 ]; do
  if "$IPB" rule del pref "%s" >/dev/null 2>&1; then i=$((i+1)); else break; fi
done
echo "KDEL%s=%s=done$i"
`, p, suffix, p)
	}
	b.WriteString(purgeStaleRulesScanScript(suffix))
	return b.String()
}

// purgeStaleScan — результат скана fib_rules (read-only или после del).
type purgeStaleScan struct {
	Count string // "0" | число | "unreadable"
	Prefs []string
}

// parsePurgeStaleScan — разбирает вывод scan/del-скрипта.
func parsePurgeStaleScan(out, suffix string) purgeStaleScan {
	sc := purgeStaleScan{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "KSTALE"+suffix+"="); ok {
			sc.Count = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(l, "KSTALE_LINE"+suffix+"="); ok {
			if p := strings.TrimSpace(strings.TrimSuffix(v, ":")); p != "" {
				sc.Prefs = append(sc.Prefs, p)
			}
		}
	}
	return sc
}

// clearStalePolicyRulesGate — H12-гейт «no-blackhole»: ДО стопа стека.
// st может быть nil (destroy); при успехе с факт-снятием ставит
// st.h12RulesCleared (апгрейд формулировок kernelUnver: класс правил закрыт).
//
// Семантика отказов: fib_rules нечитаем + верб недоступен = поверхность НЕ
// измерена → ABORT (не измерено = нельзя); del не свёл счётчик к нулю за 6
// проходов = ABORT. Оба отказа происходят, пока туннель ещё жив — роутер
// в рабочем состоянии (И2).
func (r *Runner) clearStalePolicyRulesGate(st *purgeState) error {
	r.phase("purge: stale-policy rules (no-blackhole pre-destroy) — H12")
	scan, err := r.scanStaleRules("")
	if err != nil {
		return fmt.Errorf("H12: скан fib_rules не выполнился: %w", err)
	}
	if scan.Count == "unreadable" {
		// авторитетный путь может быть жив даже без fib_rules-чтения:
		// тогда правила измеряет и снимает netlink-верб в kernel-фазе
		rep, vok := r.verbReport()
		if vok && !rep.Missing {
			fmt.Printf("  %s fib_rules нечитаем, но netlink-верб доступен — авторитет верба, sh-гейт пропущен\n", r.mark(true))
			return nil
		}
		return fmt.Errorf("H12: routing-правила НЕИЗМЕРИМЫ (/proc/net/fib_rules нечитаем, netlink-верб недоступен) — снос таблиц 5401-5404 при неизвестных ссылках = класс блэкхола 31.12; purge ПРЕРВАН до разрушений (И2); remedy: reboot (RAM очистится) и перепрогон purge, либо ip rule show/ip rule del руками")
	}
	if n, perr := strconv.Atoi(scan.Count); perr != nil || n < 0 {
		return fmt.Errorf("H12: счётчик stale-правил нечитаем (%q) — purge ПРЕРВАН до разрушений (И2: не измерено = нельзя)", scan.Count)
	}
	if scan.Count == "0" {
		fmt.Printf("  %s ссылок в таблицы 5401-5404 нет (fib_rules) — blackhole-класс не представлен\n", r.mark(true))
		return nil
	}
	fmt.Printf("  %s stale-правила в таблицы 5401-5404: %s шт (prefs %s) — sh-снятие до стопа (H12)\n", r.warnMark(), scan.Count, strings.Join(scan.Prefs, ","))
	for pass := 1; pass <= 6; pass++ {
		out, derr := r.ssh.run(purgeStaleRulesDelScript(scan.Prefs, "A"))
		if derr != nil {
			return fmt.Errorf("H12: del-проход %d не выполнился: %w — purge ПРЕРВАН до разрушений (И2)", pass, derr)
		}
		if strings.Contains(out, "IPB=none") {
			return fmt.Errorf("H12: ip-бинарь на роутере не найден (/opt/sbin|/usr/sbin|/sbin|/bin) — снять правила нечем; purge ПРЕРВАН до разрушений (И2); remedy: ip rule del pref N вручную, либо upgrade kgate ≥1.19.8 (netlink-верб)")
		}
		after := parsePurgeStaleScan(out, "A")
		if after.Count == "unreadable" {
			return fmt.Errorf("H12: re-scan после del-прохода %d нечитаем — состояние правил неизвестно; purge ПРЕРВАН до разрушений (И2)", pass)
		}
		if after.Count == "0" {
			if st != nil {
				st.h12RulesCleared = true
			}
			fmt.Printf("  %s stale-правила сняты (sh, %d проход(ов)), re-scan = 0 — таблицы 5401-5404 без ссылок, blackhole-класс устранён (H12)\n", r.mark(true), pass)
			return nil
		}
		scan = after
	}
	return fmt.Errorf("H12: stale-правила в таблицы 5401-5404 не сняты за 6 проходов (осталось %s, prefs %s) — purge ПРЕРВАН ДО разрушений (И2: снос при живых ссылках = блэкхол 31.12, туннель ещё жив); remedy: ip rule del pref N руками (busybox-safe: /opt/sbin/ip), upgrade kgate ≥1.19.8 (netlink-верб), либо reboot и перепрогон", scan.Count, strings.Join(scan.Prefs, ","))
}

// scanStaleRules — запуск scan-скрипта + разбор (suffix-гигиена против
// склейки логов между проходами).
func (r *Runner) scanStaleRules(suffix string) (purgeStaleScan, error) {
	out, err := r.ssh.run(purgeStaleRulesScanScript(suffix))
	if err != nil {
		return purgeStaleScan{}, err
	}
	return parsePurgeStaleScan(out, suffix), nil
}

// verbReport — быстрый опрос netlink-верба для H12-развилки (fib_rules
// нечитаем): возвращает отчёт и факт читаемости транспорта.
func (r *Runner) verbReport() (kgpkReport, bool) {
	st := &purgeState{}
	out, err := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
	if err != nil {
		return kgpkReport{Missing: true}, false
	}
	rep := parseKGPKReport(out)
	return rep, true
}
