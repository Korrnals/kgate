// Разрешение дрейфа policy-привязок в deploy-стадии Policies (спека
// policy-drift-diff, срез S2): дифф-таблица U/K-строк, построчные вопросы
// [k]ивое/[r]евернуть/[a]оптим в tty, bulk-флаги --keep-user /
// --enforce-declaration / --adopt-user, adopt-правка kgate.yaml через
// yaml.Node. Принцип стадии: НИКОГДА не перезаписывать живое состояние
// молча — каждое расходящееся значение требует явного решения оператора.
package deploy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// PolicyResolution — bulk-решение по ВСЕМ дрейф-строкам сразу (спека:
// флаги взаимоисключающие). Нулевое значение = интерактивный режим (в tty
// построчные вопросы; вне tty — fail-safe keep-user + таблица + WARN).
type PolicyResolution int

const (
	ResolveInteractive        PolicyResolution = iota
	ResolveKeepUser                            // --keep-user: живое не трогать
	ResolveEnforceDeclaration                  // --enforce-declaration: вернуть декларацию
	ResolveAdoptUser                           // --adopt-user: усыновить живое в декларацию
)

// ParsePolicyResolution — совместимость bulk-флагов: два и более = ошибка
// (оператор не выразил ОДНО намерение; угадывать нельзя).
func ParsePolicyResolution(keep, enforce, adopt bool) (PolicyResolution, error) {
	given := 0
	for _, v := range []bool{keep, enforce, adopt} {
		if v {
			given++
		}
	}
	switch {
	case given == 0:
		return ResolveInteractive, nil
	case given > 1:
		return ResolveInteractive, fmt.Errorf("флаги --keep-user/--enforce-declaration/--adopt-user взаимоисключающие — выбери одно разрешение дрейфа")
	case keep:
		return ResolveKeepUser, nil
	case enforce:
		return ResolveEnforceDeclaration, nil
	default:
		return ResolveAdoptUser, nil
	}
}

// policyDecision — решение по одной дрейф-строке.
type policyDecision int

const (
	decisionKeep policyDecision = iota
	decisionRevert
	decisionAdopt
)

// adoptEdit — одно adopt-изменение декларации: ключ привязки и значение,
// уходящее в поле policy kgate.yaml (живая привязка; для U4 — сентинел
// "none" = unbind-интент).
type adoptEdit struct {
	Key       bindings.Key
	DeclValue string
}

// SetPolicyResolution — bulk-разрешение дрейфа из CLI-флагов.
func (r *Runner) SetPolicyResolution(res PolicyResolution) { r.resolution = res }

// SetAutoYes — --yes: деплой для скриптов, вопросы невозможны → keep-user
// (спека: НИКОГДА не перезаписывать молча — keep + таблица в выводе).
func (r *Runner) SetAutoYes(v bool) { r.autoYes = v }

// SetConfigPath — путь kgate.yaml на ноутбуке; обязателен для adopt.
func (r *Runner) SetConfigPath(p string) { r.cfgPath = p }

// SetPolicyStdin — тестовый шов: подмена stdin и флага «это терминал»
// (интерактивный режим в тестах со строковым reader'ом).
func (r *Runner) SetPolicyStdin(in io.Reader, tty bool) {
	r.stdin = in
	r.stdinTTY = tty
	r.stdinScanner = nil // новый источник — старый сканнер больше не валиден
}

// printDriftTable — дифф-таблица дрейфа перед ndmc-вербами: ключ (MAC/сегмент),
// род, декларация, baseline, живое, класс (+ примечание для K1/UB). Печатается
// ВСЕГДА, когда есть дрейф — и в tty, и при bulk-флагах, и в non-tty keep
// (оператор скрипта обязан видеть, что он preserve'ит). Колонка BASELINE —
// ключевое свидетельство для U1/U2 (ревью P3-5): «kgate это записало» против
// «писала рука человека» отличить по декларации и живому нельзя.
func printDriftTable(rows []bindings.Row) {
	fmt.Println("  обнаружен дрейф policy-привязок (решение до ndmc-вербов):")
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "    MAC/СЕГМЕНТ\tТИП\tДЕКЛАРАЦИЯ\tBASELINE\tЖИВОЕ\tКЛАСС\tПРИМЕЧАНИЕ")
	for _, row := range rows {
		note := ""
		switch {
		case row.Note != "":
			note = row.Note
		case row.Class == bindings.ClassUB:
			note = "baseline отсутствует/бит"
		}
		fmt.Fprintf(w, "    %s\t%s\t%s\t%s\t%s\t%s %s\t%s\n",
			row.Key.Raw(), row.Key.Type(), dashOrVal(row.D), dashOrVal(row.B), dashOrVal(row.L),
			row.Class.String(), row.Class.Human(), note)
	}
	w.Flush()
}

// dashOrVal — пустое значение снимка (Ø = привязки нет) печатается тире.
func dashOrVal(v string) string {
	if v == "" {
		return "—"
	}
	return v
}

// resolveDrift — раздача решений по всем дрейф-строкам (спека): tty и без
// bulk-флага → построчные вопросы; bulk-флаг → одно решение всем; non-tty
// или --yes → auto keep-user (таблица уже напечатана + WARN).
func (r *Runner) resolveDrift(drift []bindings.Row) map[bindings.Key]policyDecision {
	decisions := make(map[bindings.Key]policyDecision, len(drift))
	interactive := r.stdinTTY && !r.autoYes && r.resolution == ResolveInteractive
	if !interactive {
		def := decisionKeep
		switch r.resolution {
		case ResolveEnforceDeclaration:
			def = decisionRevert
		case ResolveAdoptUser:
			def = decisionAdopt
		}
		// binding-persist v1.19.2 (D3, аудит 7711424d, поле 23.12): дефолт
		// АВТОРАЗРЕШЕНИЯ (non-tty/--yes без bulk-флагов) для U4-строк —
		// реставрация, не keep. U4 = D≠Ø ∧ B≠Ø ∧ L=Ø: привязку писал kgate
		// (baseline — свидетельство), и живое исчезло без ведома утилиты;
		// типичный источник — не рука владельца, а ndm (реаквация компонента
		// «Клиент прокси», прошивка/сброс). Прежний keep-дефолт делал тезис
		// «следующий Policies-прогон восстановит из декларации» ЛОЖНЫМ:
		// стадия сохраняла снос. U1/U2 (живая правка, которая ВЕЗДЕ видна
		// как воля) и UB (B неизвестен — различать нечем) остаются keep;
		// явный --keep-user перекрывает реставрацию (воля оператора —
		// старше), bulk-флаги работают как прежде. В tty-диалоге дефолт
		// Enter=keep не меняется: там решение принимает человек построчно.
		autoU4 := def == decisionKeep && r.resolution == ResolveInteractive
		u4Restored := 0
		for _, row := range drift {
			if autoU4 && row.Class == bindings.ClassU4 {
				decisions[row.Key] = decisionRevert
				u4Restored++
				continue
			}
			decisions[row.Key] = def
		}
		switch def {
		case decisionKeep:
			if r.resolution == ResolveKeepUser {
				fmt.Printf("  %s --keep-user: дрейф сохранён как есть, живое состояние не трогается\n", r.mark(true))
			} else if kept := len(drift) - u4Restored; kept > 0 {
				fmt.Printf("  %s stdin — не терминал (или --yes): %d строк сохранено как есть (keep-user); таблица выше — для ручного разбора\n", r.warnMark(), kept)
			} else {
				fmt.Printf("  %s stdin — не терминал (или --yes): keep-строк не осталось после реставрации U4\n", r.warnMark())
			}
			if u4Restored > 0 {
				fmt.Printf("  %s U4: %d привязок снесено при известном baseline — по умолчанию реставрируются из декларации (восстановлено: снесено не владельцем); --keep-user отменяет\n", r.warnMark(), u4Restored)
			}
		case decisionRevert:
			fmt.Printf("  %s --enforce-declaration: %d строк будет возвращено к декларации\n", r.mark(true), len(drift))
		case decisionAdopt:
			fmt.Printf("  %s --adopt-user: %d строк будет усыновлено в %s\n", r.mark(true), len(drift), r.cfgPath)
		}
		return decisions
	}
	for _, row := range drift {
		decisions[row.Key] = r.promptDecision(row)
	}
	return decisions
}

// promptDecision — построчный вопрос оператору ([k]ивое/[r]евернуть/[a]оптим,
// Enter = keep — дефолт спеки). Три невалидных ответа → keep с WARN: опечатка
// не должна ронять деплой, но и не должна молча ревертировать.
func (r *Runner) promptDecision(row bindings.Row) policyDecision {
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Printf("  ? %s %s: декларация %q, живое %q — [k]ивое / [r]евернуть / [a]оптим (Enter = оставить как есть): ",
			row.Key.Type(), row.Key.Raw(), dashOrVal(row.D), dashOrVal(row.L))
		if r.stdinScanner == nil {
			r.stdinScanner = bufio.NewScanner(r.stdin)
		}
		if !r.stdinScanner.Scan() {
			fmt.Printf("\n    %s stdin закрыт — keep (fail-safe)\n", r.warnMark())
			return decisionKeep
		}
		switch strings.ToLower(strings.TrimSpace(r.stdinScanner.Text())) {
		case "", "k":
			return decisionKeep
		case "r":
			return decisionRevert
		case "a":
			return decisionAdopt
		}
		fmt.Printf("    %s не понял ответ — введи k (оставить), r (вернуть декларацию) или a (усыновить)\n", r.warnMark())
	}
	fmt.Printf("    %s три невалидных ответа — keep (fail-safe)\n", r.warnMark())
	return decisionKeep
}

// applyAdoptions — исполнение adopt-решений: точечная правка kgate.yaml
// (yaml.Node, меняется только поле policy; для U3 — добавление записи с
// дефолтами матрицы) + синхронная правка ин-мемори декларации, чтобы план
// пересчитался в том же прогоне. Отказ правки = отказ стадии (fail-loud):
// полусысновлённый yaml недопустим.
func (r *Runner) applyAdoptions(drift []bindings.Row, decisions map[bindings.Key]policyDecision, live bindings.Snapshot) (map[bindings.Key]string, error) {
	var edits []adoptEdit
	for _, row := range drift {
		if decisions[row.Key] != decisionAdopt {
			continue
		}
		if r.cfgPath == "" {
			return nil, fmt.Errorf("adopt требует путь kgate.yaml (SetConfigPath) — точечная правка невозможна")
		}
		edits = append(edits, adoptEdit{Key: row.Key, DeclValue: adoptDeclValue(row, live)})
	}
	if len(edits) == 0 {
		return nil, nil
	}
	if err := adoptIntoYaml(r.cfgPath, edits); err != nil {
		return nil, err
	}
	for _, e := range edits {
		applyAdoptToPolicies(&r.c.Policies, e)
	}
	fmt.Printf("  %s усыновлено строк: %d (%s: декларация := живое; план пересчитывается)\n", r.mark(true), len(edits), r.cfgPath)
	return adoptBaselineUpdates(edits, live), nil
}

// adoptDeclValue — значение для декларации: живая привязка; для U4 (живого
// нет) — сентинел "none" (unbind-интент в kgate.yaml).
func adoptDeclValue(row bindings.Row, live bindings.Snapshot) string {
	if v := live[row.Key]; v != "" {
		return v
	}
	return policy.PolicyNone
}

// adoptBaselineUpdates — B(k) := живое для усыновлённых ключей (baseline
// становится «kgate это записало» — на повторном деплое строка = C0, ноль
// вопросов). Возвращает точечные обновления; запись файла — стадия.
func adoptBaselineUpdates(edits []adoptEdit, live bindings.Snapshot) map[bindings.Key]string {
	updates := make(map[bindings.Key]string, len(edits))
	for _, e := range edits {
		updates[e.Key] = live[e.Key] // Ø для U4-adopt: ключ уйдёт из baseline
	}
	return updates
}

// applyAdoptToPolicies — ин-мемори зеркало adoptIntoYaml: тот же файл, та же
// семантика. Оси routing-матрицы при усыновлении ИСКЛЮЧАЮЩЕЙ политики
// (NO-VPN/none) очищаются: матрица осмысленна только в туннеле (ADR-0002
// п. 14), а невалидная комбинация «NO-VPN + оси» сломала бы СЛЕДУЮЩУЮ
// загрузку kgate.yaml (decodeSegmentPolicy/decodeDevice её отвергают).
func applyAdoptToPolicies(p *model.Policies, e adoptEdit) {
	if e.Key.IsDevice() {
		mac := e.Key.Raw()
		for i := range p.Devices {
			if strings.ToLower(strings.TrimSpace(p.Devices[i].MAC)) != mac {
				continue
			}
			p.Devices[i].Policy = e.DeclValue
			if e.DeclValue == policy.PolicyNoVPN || e.DeclValue == policy.PolicyNone {
				p.Devices[i].Protocols, p.Devices[i].Split, p.Devices[i].RU = "", "", ""
			}
			return
		}
		// U3: ручное добавление — запись с дефолтами матрицы (оси пусты = inherit)
		p.Devices = append(p.Devices, model.DevicePolicy{MAC: mac, Policy: e.DeclValue})
		return
	}
	seg := e.Key.Raw()
	if p.Segments == nil {
		p.Segments = map[string]string{}
	}
	p.Segments[seg] = e.DeclValue
	if p.SegmentBindings != nil {
		sp := p.SegmentBindings[seg]
		sp.Policy = e.DeclValue
		if e.DeclValue == policy.PolicyNoVPN || e.DeclValue == policy.PolicyNone {
			sp.IPv6, sp.Protocols, sp.Split, sp.RU = "", "", "", ""
		}
		p.SegmentBindings[seg] = sp
	}
}

// adoptIntoYaml — точечная правка kgate.yaml через yaml.Node: обход узлов
// сохраняет структуру и комментарии файла, меняется ТОЛЬКО поле policy
// существующей записи (или добавляется запись {mac|ключ, policy} для U3).
// При усыновлении исключающей политики (NO-VPN/none) оси записи удаляются —
// зеркало applyAdoptToPolicies (комментарий там).
func adoptIntoYaml(path string, edits []adoptEdit) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: корень yaml — не отображение", path)
	}
	polNode := mapValue(root.Content[0], "policies")
	if polNode == nil || polNode.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: секция policies не найдена или не отображение — adopt нечему править", path)
	}
	for _, e := range edits {
		if e.Key.IsDevice() {
			if err := adoptDeviceNode(polNode, e); err != nil {
				return fmt.Errorf("%s: устройство %s: %w", path, e.Key.Raw(), err)
			}
			continue
		}
		if err := adoptSegmentNode(polNode, e); err != nil {
			return fmt.Errorf("%s: сегмент %s: %w", path, e.Key.Raw(), err)
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2) // формат рендера kgate.yaml (yamlMarshal, пример конфига)
	if err := enc.Encode(&root); err != nil {
		return fmt.Errorf("%s: рендер: %w", path, err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("%s: закрытие рендера: %w", path, err)
	}
	// атомарная замена в том же каталоге: обрыв посреди записи не оставляет
	// полуконфига (тот же паттерн, что PushConfig на роутере)
	tmp := path + ".adopt-tmp"
	mode := os.FileMode(0o600)
	if st, serr := os.Stat(path); serr == nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(tmp, buf.Bytes(), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// adoptDeviceNode — правка/добавление записи устройства в policies.devices
// (последовательность отображений; строковая форма без mac невалидна и
// валидацию не проходит — по ней искать нечего).
func adoptDeviceNode(polNode *yaml.Node, e adoptEdit) error {
	seq := mapValue(polNode, "devices")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("секция policies.devices не найдена или не список")
	}
	mac := strings.ToLower(strings.TrimSpace(e.Key.Raw()))
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue // строковая форма невалидна — пропускаем
		}
		macNode := mapValue(item, "mac")
		if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
			continue
		}
		setDevicePolicyFields(item, e)
		return nil
	}
	// U3: записи нет — добавляем {mac, policy} (оси не задаются = дефолты)
	item := &yaml.Node{Kind: yaml.MappingNode}
	macPair := &yaml.Node{Kind: yaml.ScalarNode, Value: "mac", Tag: "!!str"}
	macVal := &yaml.Node{Kind: yaml.ScalarNode, Value: mac, Tag: "!!str"}
	polPair := &yaml.Node{Kind: yaml.ScalarNode, Value: "policy", Tag: "!!str"}
	polVal := &yaml.Node{Kind: yaml.ScalarNode, Value: e.DeclValue, Tag: "!!str"}
	item.Content = []*yaml.Node{macPair, macVal, polPair, polVal}
	seq.Content = append(seq.Content, item)
	return nil
}

// setDevicePolicyFields — замена policy (и осей при исключающей политике)
// у существующей записи устройства; узлы мутируются НА МЕСТЕ — комментарии
// строки и соседние поля сохраняются.
func setDevicePolicyFields(item *yaml.Node, e adoptEdit) {
	setScalarField(item, "policy", e.DeclValue)
	if e.DeclValue != policy.PolicyNoVPN && e.DeclValue != policy.PolicyNone {
		return
	}
	for _, axis := range []string{"protocols", "split", "ru"} {
		removeField(item, axis)
	}
}

// adoptSegmentNode — правка/добавление сегмента в policies.segments
// (отображение имя → политика/объект-матрица).
func adoptSegmentNode(polNode *yaml.Node, e adoptEdit) error {
	segs := mapValue(polNode, "segments")
	if segs == nil || segs.Kind != yaml.MappingNode {
		return fmt.Errorf("секция policies.segments не найдена или не отображение")
	}
	for i := 0; i+1 < len(segs.Content); i += 2 {
		if segs.Content[i].Value != e.Key.Raw() {
			continue
		}
		val := segs.Content[i+1]
		switch {
		case val.Kind == yaml.ScalarNode:
			// строковая форма: значение и есть политика
			val.Value = e.DeclValue
			val.Tag = "!!str"
		case val.Kind == yaml.MappingNode:
			setScalarField(val, "policy", e.DeclValue)
			if e.DeclValue == policy.PolicyNoVPN || e.DeclValue == policy.PolicyNone {
				for _, axis := range []string{"ipv6", "protocols", "split", "ru"} {
					removeField(val, axis)
				}
			}
		default:
			return fmt.Errorf("значение сегмента — не строка и не отображение (%s)", val.Tag)
		}
		return nil
	}
	// U3: ключа нет — добавляем скалярную запись «имя: политика»
	key := &yaml.Node{Kind: yaml.ScalarNode, Value: e.Key.Raw(), Tag: "!!str"}
	val := &yaml.Node{Kind: yaml.ScalarNode, Value: e.DeclValue, Tag: "!!str"}
	segs.Content = append(segs.Content, key, val)
	return nil
}

// mapValue — значение ключа в mapping-узле (nil, если узел не mapping или
// ключа нет).
func mapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setScalarField — замена значения поля в mapping-узле на месте; поля нет —
// пара добавляется в конец.
func setScalarField(m *yaml.Node, key, val string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			if v.Kind == yaml.ScalarNode {
				v.Value = val
				v.Tag = "!!str"
				return
			}
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"},
		&yaml.Node{Kind: yaml.ScalarNode, Value: val, Tag: "!!str"})
}

// removeField — удаление пары ключ-значение из mapping-узла (оси при
// усыновлении исключающей политики).
func removeField(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
		return
	}
}
