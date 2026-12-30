// router_yaml_diff.go — E4-F4 (поле KN-1810 28.12): громкий diff-at-apply
// для УДАЛЯЕМЫХ блоков роутерного kgate.yaml.
//
// Дефект-класс: клиентский push (ConfigAndCerts) выкатывает рендер
// КЛИЕНТСКОЙ декларации поверх роутерного файла; merge знает ru_exit и
// policies (D1/D1b), но не произвольные владельца-блоки: dns.upstreams,
// внесённые руками на роутере, исчезали без единой строки, а демон затем
// ЧЕСТНО отдрейфовал ndm к пустой декларации (семантика заявлена —
// наблюдаемость нулевая). Фикс не отменяет перезапись (декларация =
// источник истины, доктрина drift), она её ГОВОРИТ: перед upload — таблица
// «путь: N → M» для каждого блока, который уменьшился или пропал.
//
// Граница диффа — только ПОТЕРИ (старый узел больше нового либо исчез);
// изменения значений и добавки молчат: иначе каждый плановый deploy кричит
// на api-пути и порядок узлов. Скаляр считается размером 1; пустой старый
// yaml (файла нет / не парсится) — без деликтов (нечего терять).

package deploy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// warnRouterYamlLosses — stdout-гейт перед выкатом: одна WARN-строка на
// каждый удаляемый блок. Не-деликт-пути молчат: dry-run (роутер по
// конвенции не трогается), нечитаемый/пустой старый yaml (о нечитаемости
// уже сказали merge/routerConfig), «новая установка» (терять нечего).
func (r *Runner) warnRouterYamlLosses(yml []byte) {
	if r.dry || !r.routerCfgRead || r.routerCfgErr != nil || len(r.routerCfgRaw) == 0 {
		return
	}
	for _, d := range removedRouterSections(r.routerCfgRaw, yml) {
		fmt.Printf("  %s deploy: yaml перезаписан, блок %s\n", r.warnMark(), d.notice())
	}
}

// yamlSectionDelta — один деликт: путь секции (dot-форма) и размеры блоков
// до/после выката.
type yamlSectionDelta struct {
	Path string
	Old  int
	New  int
}

func (d yamlSectionDelta) String() string {
	return fmt.Sprintf("%s: %d → %d", d.Path, d.Old, d.New)
}

// removedRouterSections — деликты между ТЕКУЩИМ роутерным yaml (old) и
// рендером, который едет на роутер (new). Порядок — сортированный по пути
// (детерминированный вывод для полевых протоколов).
func removedRouterSections(old, new []byte) []yamlSectionDelta {
	if len(strings.TrimSpace(string(old))) == 0 {
		return nil
	}
	var o, n map[string]any
	if err := yaml.Unmarshal(old, &o); err != nil || o == nil {
		return nil // старый не парсится/пуст — выдумывать деликт нельзя;
		// нечитаемость роутерного yaml уже громит routerConfig/merge
	}
	if err := yaml.Unmarshal(new, &n); err != nil {
		n = map[string]any{} // новый не парсится теоретически (маршалит Go);
		// страховка против пустого дерева → любые старые блоки «удалены»
	}
	var deltas []yamlSectionDelta
	diffLoss("", o, n, &deltas)
	sort.Slice(deltas, func(i, j int) bool { return deltas[i].Path < deltas[j].Path })
	return deltas
}

// diffLoss — рекурсия по маппингам: потеря/усохание дочернего узла —
// деликт на его пути, РЕКУРСИЯ В НИГО НЕ идёт (один блок = одна строка);
// живые маппинги разворачиваются глубже (dns.upstreams — не «dns»).
func diffLoss(path string, old, new map[string]any, out *[]yamlSectionDelta) {
	for k, ov := range old {
		p := k
		if path != "" {
			p = path + "." + k
		}
		nv, present := new[k]
		if !present {
			*out = append(*out, yamlSectionDelta{Path: p, Old: nodeSize(ov), New: 0})
			continue
		}
		om, oIsMap := ov.(map[string]any)
		nm, nIsMap := nv.(map[string]any)
		if oIsMap && nIsMap {
			// живой маппинг: сравниваем детей; общий shrink маппинга сам
			// по себе не деликт-строка (дети его опишут точнее)
			diffLoss(p, om, nm, out)
			continue
		}
		// последовательности/скаляры/смена формы — числовая потеря
		on, nn := nodeSize(ov), nodeSize(nv)
		if on > nn {
			*out = append(*out, yamlSectionDelta{Path: p, Old: on, New: nn})
		}
	}
}

// nodeSize — размер узла: map — число ключей, список — длина, скаляр — 1,
// null — 0.
func nodeSize(v any) int {
	switch x := v.(type) {
	case map[string]any:
		return len(x)
	case []any:
		return len(x)
	case nil:
		return 0
	default:
		return 1
	}
}

// removedSectionsNotice — loud-строки деликтов (формат единый: и в консоли,
// и в пинах тестов). F6 (security, каскад-Е): ПУТЬ ключа проходит
// strconv.Quote — роутерный yaml может нести контрольные символы в именах
// (ESC/BEL/BS), печатать их в терминал оператора сырыми нельзя (спуфинг
// строк/ANSI). String() остаётся чистой dot-формой — табличные пины.
func (d yamlSectionDelta) notice() string {
	return strconv.Quote(d.Path) + fmt.Sprintf(": %d → %d", d.Old, d.New) +
		" — правка владельца исчезнет с роутера; демон синхронизирует ndm с пустой декларацией"
}
