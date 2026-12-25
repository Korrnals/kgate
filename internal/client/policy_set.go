package client

// policy_set.go — клиентская нога ЕДИНОГО АВТОРИТЕТА ДЕКЛАРАЦИИ (K7-B,
// полевой факт Т-4: «set говорит уже-задекларировано, drift видит C1»).
//
// До К7-B `kgate policy set` фиксировал результат ТОЛЬКО на роутере
// (baseline + роутерный kgate.yaml через demon persistPolicySet), а
// `kgate policy drift` читал НОУТБУЧНЫЙ kgate.yaml — декларация ноутбука
// оставалась со старым значением, и drift показывал C1 «применится тихо» на
// только что сделанный верб (следующий deploy местами откатил бы снос
// владельца). Теперь set-клиент адоптирует то же значение в НОУТБУЧНЫЙ
// yaml через ТОТ ЖЕ дом правки декларации (internal/decl), которым пишут
// демон и deploy --adopt-user: set → декларация → drift согласны (одна
// поверхность, одно значение).
//
// Дисциплины:
//   - adopt только при ЗЕЛЁНОМ конверте (или легаси-демоне без osc-поля):
//     откаченный конверт (ROLLED BACK/keep) уже вернул роутерные слои к pre —
//     ноутбучная декларация обязана остаться прежней, иначе клиент сам
//     породил бы C1-расхождение;
//   - отказ adopt НЕ роняет команду: живая привязка уже работает (та же
//     дисциплина, что daemon persist_error) — но громко в stderr, с честной
//     констатацией, что drift будет показывать расхождение, пока файл не
//     записан;
//   - ключ берётся из ответа демона (resolved.mac / resolved.name — демон
//     резолвит hostname→MAC; клиент НЕ угадывает).

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"kgate/internal/bindings"
	"kgate/internal/decl"
	"kgate/internal/model"
)

// setDeclAdopt — adopt значения set-верба в декларацию НА НОУТБУКЕ
// (c.SourcePath) через единый дом decl. Вызывается ПОСЛЕ печати ответа
// демона; статус — в stdout, отказ — громкий WARN в wErr (stderr). rc
// команды не меняет: живая привязка уже стоит (дисциплина persist_error).
func setDeclAdopt(c *model.Config, kind string, body []byte, wErr io.Writer) {
	var rep struct {
		Osc      string `json:"osc"`
		Resolved struct {
			MAC  string `json:"mac"`
			Name string `json:"name"`
		} `json:"resolved"`
		Policy string `json:"policy"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		fmt.Fprintf(wErr, "[WARN] ответ policy set не разобран — декларация ноутбука не усыновлена (разбор: kgate policy drift): %v\n", err)
		return
	}
	// Откаченный конверт = роутерные слои уже при pre — ноутбучную
	// декларацию НЕ трогаем (иначе C1-расхождение породим сами).
	if rep.Osc != "" && rep.Osc != "green" {
		fmt.Fprintln(wErr, "[WARN] конверт не зелёный — декларация ноутбука не усыновлена (роутерные слои вернулись к прежнему состоянию)")
		return
	}
	if c.SourcePath == "" {
		fmt.Fprintln(wErr, "[WARN] конфиг загружен не из файла (SourcePath пуст) — декларацию ноутбука усыновить некуда; drift будет показывать расхождение, пока не перепишешь kgate.yaml руками")
		return
	}
	var key bindings.Key
	switch {
	case kind == "device" && rep.Resolved.MAC != "":
		key = bindings.DeviceKey(rep.Resolved.MAC)
	case kind == "segment" && rep.Resolved.Name != "":
		key = bindings.SegmentKey(rep.Resolved.Name)
	default:
		fmt.Fprintln(wErr, "[WARN] ответ policy set без resolved-ключа (демон старше клиента?) — декларация ноутбука не усыновлена; сверка: kgate policy drift")
		return
	}
	if rep.Policy == "" {
		fmt.Fprintln(wErr, "[WARN] ответ policy set без policy — декларация ноутбука не усыновлена")
		return
	}
	changed, err := decl.AdoptPolicyLine(c.SourcePath, key, rep.Policy)
	if err != nil {
		fmt.Fprintf(wErr, "[WARN] декларация ноутбука (%s) НЕ усыновлена: %v — drift будет показывать расхождение, пока строка не переписана (чинись правкой %s или kgate deploy --adopt-user)\n",
			c.SourcePath, err, c.SourcePath)
		return
	}
	if !changed {
		fmt.Printf("  декларация ноутбука (%s): уже задекларировано (без записи)\n", c.SourcePath)
		return
	}
	fmt.Printf("  декларация ноутбука (%s): %s %s → %s — set/drift/deploy видят одно значение\n",
		c.SourcePath, strings.ToLower(key.Type()), key.Raw(), rep.Policy)
}
