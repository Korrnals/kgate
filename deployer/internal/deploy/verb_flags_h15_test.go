// verb_flags_h15_test.go — нога H15 (волна H, INC-релиз 31.12): контрактный
// парите-тест флагов netlink-верба `kgate routes purge-kernel`.
//
// Инцидент: деплойер волны H рендерил hidden-флаг --for-purge
// (purgeVerbSweepScript/purgeVerbFixDefaultScript), которого в роутерном
// вербе официального v1.19.8 нет (0 упоминаний в verb-коммите 212b356;
// strings релизного payload — 0, поле) → `Error: unknown flag: --for-purge`,
// KGPK_RC=1, purge abort mid-run (fail-loud, роутер цел, но удаление стека
// сломано). Юнит-тесты фейкали ВЫВОД верба и флагов не видели — класс
// «две стороны одного контракта в разных модулях» ловится только
// контрактным тестом.
//
// Механика: канонический набор — cli.RoutePurgeKernelFlagNames(), выведенный
// из ЖИВОГО парсера (cobra/pflag флагсет реально собранной команды; replace
// kgate => ../ делает общий пакет легальным — deployer/go.mod). Тест
// собирает ВСЕ ветки всех трёх рендеров (purgeVerbCheckScript — в т.ч.
// путь H12 stale-rules; purgeVerbSweepScript; purgeVerbFixDefaultScript —
// путь G-ISP-D preflight и H14-safetynet verbScript) и требует: каждый
// `--флаг` отрендеренного invocation'а ∈ набору, плюс структурные ожидания
// веток (postNDM→post-ndm, killHev→kill-hev, links→del-link, …). Синтетика
// повторения инцидента (отравленный --for-purge рендер) обязана НЕ проходить.
//
// red-before/green-after: вернуть "--for-purge" в оба рендера purge.go →
// парите-тест краснеет (shows-red-on-mutation; прецедент
// purge_v1198_h5_test.go, safetynet_h14_test.go).
package deploy

import (
	"sort"
	"strings"
	"testing"

	"kgate/internal/cli"
)

// verbFlagTokens — извлечение `--флаг`-токенов из invocation'а верба внутри
// отрендеренного sh-скрипта. Одинарные кавычки снимаются (форма
// shellSingleQuote `'v'\”v'`; значения — канон-литералы purgeCanonicalDefault
// «default via <ip> dev <iface>», валидированные ip/ifname-классы, и
// ограниченный набор del-link utkg|t2s0 — `--` внутри значений невозможен по
// построению), дальше Fields + префикс "--".
func verbFlagTokens(t *testing.T, script string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(script, "/opt/sbin/kgate routes purge-kernel ")
	if !ok {
		t.Fatalf("в скрипте нет invocation'а верба:\n%s", script)
	}
	args, _, _ := strings.Cut(rest, " 2>&1)")
	var out []string
	for _, tok := range strings.Fields(strings.ReplaceAll(args, "'", "")) {
		if strings.HasPrefix(tok, "--") {
			out = append(out, strings.TrimPrefix(tok, "--"))
		}
	}
	return out
}

func verbFlagNames(accepted map[string]struct{}) []string {
	names := make([]string, 0, len(accepted))
	for n := range accepted {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func hasFlag(toks []string, name string) bool {
	for _, f := range toks {
		if f == name {
			return true
		}
	}
	return false
}

// TestPurgeVerbFlags_Parity_H15 — контракт: каждый флаг каждого рендера
// (все ветки) ∈ живому флагсету роутерного верба; структурные ожидания
// веток соблюдены.
func TestPurgeVerbFlags_Parity_H15(t *testing.T) {
	accepted := cli.RoutePurgeKernelFlagNames()
	if len(accepted) == 0 {
		t.Fatal("cli.RoutePurgeKernelFlagNames() пуст/nil — routes purge-kernel не найден в собранном корне (структурный регресс)")
	}

	badVias := [][]string{nil, {"198.51.100.9", "203.0.113.7"}}
	delDefaults := [][]string{nil, {"default via 192.0.2.1 dev eth0"}}
	viaDev := [][2]string{{"", ""}, {"192.0.2.1", ""}, {"", "eth3"}, {"192.0.2.1", "eth3"}}
	delLinkSets := [][]string{nil, {"utkg"}, {"t2s0"}, {"utkg", "t2s0"}}

	type variant struct {
		kind     string // check | sweep | fix-default
		script   string
		mustHave []string
		mustNot  []string
	}
	variants := make([]variant, 0, 160)

	// check-only (read-only; путь H12 stale-rules: purge_stale_rules.go
	// вызывает purgeVerbCheckScript(st.verbBadVia()))
	for _, bv := range badVias {
		variants = append(variants, variant{
			kind:     "check",
			script:   purgeVerbCheckScript(bv),
			mustHave: []string{"check-only"},
			mustNot:  []string{"sweep", "fix-default"},
		})
	}
	// sweep — полный cross всех веток
	for _, postNDM := range []bool{false, true} {
		for _, killHev := range []bool{false, true} {
			for _, dl := range delLinkSets {
				for _, dd := range delDefaults {
					for _, vd := range viaDev {
						for _, bv := range badVias {
							must := []string{"sweep"}
							not := []string{"check-only", "fix-default"}
							if postNDM {
								must = append(must, "post-ndm")
							}
							if killHev {
								must = append(must, "kill-hev")
							}
							if len(dl) > 0 {
								must = append(must, "del-link")
							}
							if len(dd) > 0 {
								must = append(must, "del-default")
							}
							if vd[0] != "" {
								must = append(must, "default-via")
							}
							if vd[1] != "" {
								must = append(must, "default-dev")
							}
							if len(bv) > 0 {
								must = append(must, "bad-via")
							}
							variants = append(variants, variant{
								kind:     "sweep",
								script:   purgeVerbSweepScript(postNDM, dd, bv, vd[0], vd[1], dl, killHev),
								mustHave: must,
								mustNot:  not,
							})
						}
					}
				}
			}
		}
	}
	// fix-default — путь G-ISP-D preflight (purge.go) и H14-safetynet
	// verbScript (safetynet.go: revert-план purge-контекста)
	for _, dd := range delDefaults {
		for _, vd := range viaDev {
			for _, bv := range badVias {
				must := []string{"fix-default"}
				not := []string{"check-only", "sweep"}
				if len(dd) > 0 {
					must = append(must, "del-default")
				}
				if vd[0] != "" {
					must = append(must, "default-via")
				}
				if vd[1] != "" {
					must = append(must, "default-dev")
				}
				if len(bv) > 0 {
					must = append(must, "bad-via")
				}
				variants = append(variants, variant{
					kind:     "fix-default",
					script:   purgeVerbFixDefaultScript(dd, bv, vd[0], vd[1]),
					mustHave: must,
					mustNot:  not,
				})
			}
		}
	}

	// sanity матрицы: 2*2*4*2*4*2 sweep + 2 check + 2*4*2 fix = 274 рендера
	if len(variants) != 274 {
		t.Fatalf("матрица рендеров неполна: %d вариантов, ждали 274 — ветка потеряна", len(variants))
	}

	for i, v := range variants {
		toks := verbFlagTokens(t, v.script)
		if len(toks) == 0 {
			t.Fatalf("вариант %d (%s): ни одного флага не извлечено — extractor сломан", i, v.kind)
		}
		for _, f := range toks {
			if _, ok := accepted[f]; !ok {
				t.Errorf("вариант %d (%s): флаг --%s отсутствует в роутерном вербе (accepted: %v) — класс INC 31.12 (--for-purge): рендер и verb разъехались",
					i, v.kind, f, verbFlagNames(accepted))
			}
		}
		for _, want := range v.mustHave {
			if !hasFlag(toks, want) {
				t.Errorf("вариант %d (%s): ветка не отрендерила ожидаемый флаг --%s (got %v)", i, v.kind, want, toks)
			}
		}
		for _, no := range v.mustNot {
			if hasFlag(toks, no) {
				t.Errorf("вариант %d (%s): рендер чужого режима --%s (got %v)", i, v.kind, no, toks)
			}
		}
		// байтовый страж инцидента: строка for-purge не живёт ни в одном
		// рендере (комментарии purge.go тестом не проверяются — только
		// исходящие скрипты)
		if strings.Contains(v.script, "for-purge") {
			t.Errorf("вариант %d (%s): рендер содержит for-purge — инцидент 31.12 вернулся", i, v.kind)
		}
	}
}

// TestPurgeVerbFlags_PoisonedCanary_H15 — синтетика повторения инцидента:
// checker обязан иметь зубы — подмешанный в рендер флаг извлекается и
// отвергается набором верба.
func TestPurgeVerbFlags_PoisonedCanary_H15(t *testing.T) {
	accepted := cli.RoutePurgeKernelFlagNames()
	if len(accepted) == 0 {
		t.Fatal("accepted-набор пуст — verb не найден (структурный регресс)")
	}
	poisoned := strings.Replace(
		purgeVerbSweepScript(false, nil, nil, "", "", nil, false),
		"--sweep", "--sweep --for-purge", 1)
	toks := verbFlagTokens(t, poisoned)
	if !hasFlag(toks, "for-purge") {
		t.Fatalf("extractor не увидел подмешанный --for-purge (got %v) — checker слеп, контрактный тест не ловил бы инцидент", toks)
	}
	if _, ok := accepted["for-purge"]; ok {
		t.Fatal("--for-purge есть в accepted-наборе верба — инцидент легализован; verb v1.19.8 его не принимает")
	}
	if _, ok := accepted["totally-unknown-flag"]; ok {
		t.Fatal("произвольный неизвестный флаг есть в accepted-наборе — набор не из парсера")
	}
}
