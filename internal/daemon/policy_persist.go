package daemon

// binding-persist v1.19.2 (D1): фиксация результата `kgate policy set
// device|segment` (демон) в ОБОИХ персистентных слоях сразу — «действие
// через утилиту = сразу в источнике истины + baseline» (правило владельца
// «все действия идемпотентны и фиксируются», аудит 7711424d):
//
//   - /opt/etc/kgate/policy-baseline.json — контракт baseline.go:5
//     («перезаписывается успешными policy set-* вызовами демона») был
//     заявлен и НЕ реализован: без записи baseline снос биндинга компонентом
//     (U4) нечем было доказать, и drift-стадия молча keep'ила потерю;
//   - секция policies роутерного kgate.yaml — точечный adopt строки
//     (прецеденты: persistRU ru_bind.go — писатель SourcePath демона;
//     adoptIntoYaml deploy/policies_drift.go — та же дисциплина yaml.Node:
//     структура и комментарии файла переживают правку, меняется ТОЛЬКО
//     поле policy; при исключающей политике NO-VPN/none routing-оси
//     удаляются — «NO-VPN + оси» отвергает следующая загрузка kgate.yaml).
//
// Идемпотентность: baseline пишется только при изменении содержимого
// (flash-износ — та же дисциплина, что writeBaselineIfChanged в deploy);
// adopt-правка yaml пропускается, когда строка уже несёт целевое значение
// (повтор команды = ноль записей). Провал записи — громкий (persist_error в
// ответе и в логе), но НЕ откатывает применённый ndm-верб: живая привязка
// уже работает; честнее вернуть правду с предупреждением, чем соврать
// ошибкой или молча потерять фиксацию.
//
// Граница (docs/admin/operations.md, «drift-diff»): фиксация — НАМЕРЕНИЕ
// утилиты по ОДНОМУ ключу; чистые web-действия, которые утилита ни разу не
// трогала (ключ не в baseline и не в декларации), невидимы классификатору
// («ничья привязка») и не защищаются ничем — это не волшебство.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// policyBaselineFilePath — путь baseline-файла: каталог исходника конфига
// демона (тот же приём, что persistRU → ruexit.WriteFile(SourcePath):
// на роутере SourcePath = /opt/etc/kgate/kgate.yaml → путь совпадает с
// deploy-константой bindings.BaselinePath БУКВАЛЬНО; тесты и dev-прогоны
// управляют им через SourcePath, отдельного seam-поля не заводим —
// pin-дисциплина daemon.go). SourcePath пуст (конфиг не из файла) —
// прод-путь как дефолт.
func (d *Daemon) policyBaselineFilePath() string {
	if d.cfg != nil && d.cfg.SourcePath != "" {
		return filepath.Join(filepath.Dir(d.cfg.SourcePath), filepath.Base(bindings.BaselinePath))
	}
	return bindings.BaselinePath
}

// persistPolicySet — фиксация успешного set-* в baseline + декларацию
// роутерного kgate.yaml + in-memory конфиг. k — нормализованный ключ
// привязки, bindVal — фактическая ndm-политика (VPN|NO-VPN|"" = unbind),
// polAPI — значение API (VPN|NO-VPN|none) для декларации. Статусы пишутся
// в ответ (baseline/declaration), отказ записи дополнительно в persist_error.
func (d *Daemon) persistPolicySet(out map[string]any, k bindings.Key, bindVal, polAPI string) {
	baseline := d.recordPolicyBinding(k, bindVal)
	declaration := d.adoptPolicyIntoYaml(k, polAPI)
	out["baseline"] = baseline
	out["declaration"] = declaration
	// отказ — громко: отдельным полем (mutate-лог тянет его в строку демона,
	// CLI печатает весь map)
	var errs []string
	if strings.HasPrefix(baseline, "ОШИБКА") {
		errs = append(errs, "baseline: "+strings.TrimPrefix(baseline, "ОШИБКА: "))
	}
	if strings.HasPrefix(declaration, "ОШИБКА") {
		errs = append(errs, "declaration: "+strings.TrimPrefix(declaration, "ОШИБКА: "))
	}
	if len(errs) > 0 {
		out["persist_error"] = "фиксация не полная — " + strings.Join(errs, "; ")
	}
}

// recordPolicyBinding — baseline := результат set (идемпотентно,
// change-only). Возвращает человекочитаемый статус; "ОШИБКА: ..."
// дублируется в out["persist_error"] вызывающим map.
func (d *Daemon) recordPolicyBinding(k bindings.Key, bindVal string) string {
	path := d.policyBaselineFilePath()
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "ОШИБКА: baseline не читается: " + err.Error()
	}
	b, perr := bindings.ParseBaseline(raw)
	if perr != nil {
		// битый baseline = «B неизвестен» (спека S1): НЕ перезаписывать —
		// частичная запись выдумала бы kgate-авторство за остальные ключи.
		return "ОШИБКА: baseline битый — не тронут (чинит kgate deploy): " + perr.Error()
	}
	b.Set(k, bindVal)
	data, jerr := b.JSON()
	if jerr != nil {
		return "ОШИБКА рендера baseline: " + jerr.Error()
	}
	if strings.TrimSpace(string(raw)) == strings.TrimSpace(string(data)) {
		return "без изменений (flash не тронут)"
	}
	if werr := os.WriteFile(path, data, 0o600); werr != nil {
		return "ОШИБКА записи baseline: " + werr.Error()
	}
	return "записан"
}

// adoptPolicyIntoYaml — adopt строки привязки в секцию policies роутерного
// kgate.yaml + in-memory зеркало. Возвращает статус для ответа.
func (d *Daemon) adoptPolicyIntoYaml(k bindings.Key, polAPI string) string {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return "пропущено: локальный yaml не задан (SourcePath пуст)"
	}
	changed, err := adoptPolicyLine(d.cfg.SourcePath, k, polAPI)
	if err != nil {
		return "ОШИБКА: " + err.Error()
	}
	d.applyPolicyToMemory(k, polAPI)
	if !changed {
		return "kgate.yaml: уже задекларировано (без записи)"
	}
	return "kgate.yaml: " + k.Type() + " " + k.Raw() + " → " + polAPI
}

// applyPolicyToMemory — in-memory зеркало adopt'а (диск — ДО памяти:
// прецедент ru-cred-sync «при отказе записи yaml память не должна
// расходиться с диском»). Влияет на следующий рендер матрицы (configgen).
func (d *Daemon) applyPolicyToMemory(k bindings.Key, pol string) {
	if d.cfg == nil {
		return
	}
	p := &d.cfg.Policies
	if p.Segments == nil {
		p.Segments = map[string]string{}
	}
	if k.IsDevice() {
		mac := k.Raw()
		for i := range p.Devices {
			if strings.ToLower(strings.TrimSpace(p.Devices[i].MAC)) == mac {
				p.Devices[i].Policy = pol
				if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
					p.Devices[i].Protocols, p.Devices[i].Split, p.Devices[i].RU = "", "", ""
				}
				return
			}
		}
		p.Devices = append(p.Devices, model.DevicePolicy{MAC: mac, Policy: pol})
		return
	}
	seg := k.Raw()
	p.Segments[seg] = pol
	if p.SegmentBindings != nil {
		sp := p.SegmentBindings[seg]
		sp.Policy = pol
		if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
			sp.IPv6, sp.Protocols, sp.Split, sp.RU = "", "", "", ""
		}
		p.SegmentBindings[seg] = sp
	}
}

// ---- revert фиксации (К3 sync-откат, спека §2 строка policy set) ----
// Отклонённый верб (перечитка не сошлась) обязан уносить с собой и фиксацию:
// baseline, понёсший отклонённое значение, на следующем deploy дал бы
// классификацию U4 «снесено не владельцем» и авто-RESTORE ОТКЛОНЁННОГО
// значения; декларация — re-apply его же. Возврат — к pre-состоянию,
// снятому ДО верба (policy_osc.go captureSetPre), включая «записи не было»
// (строка/файл, созданные командой, снимаются, а не остаются фантомами).

// revertPolicyBaseline — baseline к pre-состоянию ключа. Возвращает
// человекочитаемый шаг конверта и подтверждённость.
func (d *Daemon) revertPolicyBaseline(k bindings.Key, pre setPre) (string, bool) {
	if !pre.baselineKnown {
		return "baseline НЕ возвращён: pre-чтение не удалось/бит — не выдумываю («B неизвестен», §4)", false
	}
	path := d.policyBaselineFilePath()
	if !pre.baselineFileHad {
		// файла до команды не было — он создан persistPolicySet этой команды:
		// откат = снять файл целиком (пустой фантомbaseline не оставлять)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "baseline-файл, созданный командой, НЕ снят: " + err.Error(), false
		}
		return "baseline-файл, созданный командой, снят (записи до команды не было)", true
	}
	st := d.recordPolicyBinding(k, pre.baselineVal)
	if strings.HasPrefix(st, "ОШИБКА") {
		return "baseline НЕ возвращён к прежнему значению ключа (" + st + ")", false
	}
	return "baseline возвращён к прежнему значению ключа (" + st + ")", true
}

// revertPolicyDeclaration — строка декларации к pre-поддереву (или снята,
// если записи не было). Память после диска (ру-cred-sync дисциплина).
func (d *Daemon) revertPolicyDeclaration(k bindings.Key, pre setPre) (string, bool) {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return "декларация не задействована (SourcePath пуст)", true
	}
	if !pre.declKnown {
		return "декларация НЕ возвращена: pre-чтение kgate.yaml не удалось — не выдумываю", false
	}
	if pre.declNode == nil {
		changed, err := removePolicyLine(d.cfg.SourcePath, k)
		if err != nil {
			return "строка декларации, добавленная командой, НЕ снята: " + err.Error(), false
		}
		if !changed {
			return "строки декларации нет (и до команды не было)", true
		}
		return "строка декларации, добавленная командой, снята (" + d.reloadPoliciesFromDisk() + ")", true
	}
	changed, err := restorePolicyNode(d.cfg.SourcePath, k, pre.declNode)
	if err != nil {
		return "декларация НЕ возвращена к прежнему поддереву: " + err.Error(), false
	}
	if !changed {
		return "декларация уже несёт прежнее поддерево записи (без записи)", true
	}
	return "декларация возвращена к прежнему поддереву записи (" + d.reloadPoliciesFromDisk() + ")", true
}

// reloadPoliciesFromDisk — зеркало adoptPolicyIntoYaml «память после диска»
// для revert-ветки: диск восстановлен поддеревом целиком (оси, формы) —
// память перечитывается, а не реконструируется по полям. Ошибка громкая
// (в описание шага), не тихая.
func (d *Daemon) reloadPoliciesFromDisk() string {
	cfg, err := model.Load(d.cfg.SourcePath)
	if err != nil {
		return "память НЕ перечитана с диска: " + err.Error() + " — перезапусти демон"
	}
	d.cfg.Policies = cfg.Policies
	return "память перечитана с диска"
}

// removePolicyLine — снятие строки записи цели из декларации (зеркало
// adoptPolicyLine по механике yaml.Node + атомарной записи; секция policies
// без записей цели остаётся — чужие записи не трогает).
func removePolicyLine(path string, k bindings.Key) (bool, error) {
	root, err := readYamlRoot(path)
	if err != nil {
		return false, err
	}
	changed, err := func() (bool, error) {
		polNode := yamlMapValue(root.Content[0], "policies")
		if polNode == nil {
			return false, nil
		}
		if k.IsDevice() {
			seq := yamlMapValue(polNode, "devices")
			if seq == nil {
				return false, nil
			}
			mac := k.Raw()
			for i, item := range seq.Content {
				if item.Kind != yaml.MappingNode {
					continue
				}
				macNode := yamlMapValue(item, "mac")
				if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
					continue
				}
				seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
				if len(seq.Content) == 0 {
					// опустевшая секция снимается (файл возвращается к
					// pre-виду, если команда создала её с нуля)
					yamlRemoveField(polNode, "devices")
				}
				if len(polNode.Content) == 0 {
					yamlRemoveField(root.Content[0], "policies")
				}
				return true, nil
			}
			return false, nil
		}
		segs := yamlMapValue(polNode, "segments")
		if segs == nil {
			return false, nil
		}
		seg := k.Raw()
		for i := 0; i+1 < len(segs.Content); i += 2 {
			if segs.Content[i].Value != seg {
				continue
			}
			segs.Content = append(segs.Content[:i], segs.Content[i+2:]...)
			if len(segs.Content) == 0 {
				yamlRemoveField(polNode, "segments")
			}
			if len(polNode.Content) == 0 {
				yamlRemoveField(root.Content[0], "policies")
			}
			return true, nil
		}
		return false, nil
	}()
	if err != nil || !changed {
		return false, err
	}
	return true, writeYamlRoot(path, root)
}

// restorePolicyNode — возврат pre-поддерева записи в декларацию (device item
// / segment value возвращаются ЦЕЛИКОМ: поля, оси, форма — всё как до
// команды; строки нет — вставляется на место).
func restorePolicyNode(path string, k bindings.Key, captured *yaml.Node) (bool, error) {
	root, err := readYamlRoot(path)
	if err != nil {
		return false, err
	}
	if k.IsDevice() {
		polNode := ensureMappingNode(root.Content[0], "policies")
		seq := ensureSequenceNode(polNode, "devices")
		mac := k.Raw()
		for _, item := range seq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			macNode := yamlMapValue(item, "mac")
			if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
				continue
			}
			item.Kind, item.Tag = captured.Kind, captured.Tag
			item.Content = captured.Content
			return true, writeYamlRoot(path, root)
		}
		seq.Content = append(seq.Content, captured)
		return true, writeYamlRoot(path, root)
	}
	polNode := ensureMappingNode(root.Content[0], "policies")
	segs := ensureMappingNode(polNode, "segments")
	seg := k.Raw()
	for i := 0; i+1 < len(segs.Content); i += 2 {
		if segs.Content[i].Value != seg {
			continue
		}
		segs.Content[i+1] = captured
		return true, writeYamlRoot(path, root)
	}
	segs.Content = append(segs.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: seg, Tag: "!!str"}, captured)
	return true, writeYamlRoot(path, root)
}

// findDeclNode — поддерево записи цели в декларации (device item / segment
// value); nil = записи нет. Только чтение — узлы не создаёт.
func findDeclNode(root *yaml.Node, k bindings.Key) *yaml.Node {
	polNode := yamlMapValue(root, "policies")
	if polNode == nil {
		return nil
	}
	if k.IsDevice() {
		seq := yamlMapValue(polNode, "devices")
		if seq == nil {
			return nil
		}
		mac := strings.ToLower(k.Raw())
		for _, item := range seq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			macNode := yamlMapValue(item, "mac")
			if macNode != nil && strings.ToLower(strings.TrimSpace(macNode.Value)) == mac {
				return item
			}
		}
		return nil
	}
	segs := yamlMapValue(polNode, "segments")
	if segs == nil {
		return nil
	}
	for i := 0; i+1 < len(segs.Content); i += 2 {
		if segs.Content[i].Value == k.Raw() {
			return segs.Content[i+1]
		}
	}
	return nil
}

// deepCopyNode — рекурсивная копия поддерева (capture ДО верба: файл живёт
// своей жизнью, узел обязан остаться неизменным).
func deepCopyNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Content = make([]*yaml.Node, len(n.Content))
	for i, c := range n.Content {
		cp.Content[i] = deepCopyNode(c)
	}
	return &cp
}

// readYamlRoot — общая преамбула adopt/remove/restore: чтение + разбор
// корня-отображения (fail-loud на пустом/чужом файле).
func readYamlRoot(path string) (*yaml.Node, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root yaml.Node
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%s пуст — править нечего", path)
	}
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: корень yaml — не отображение", path)
	}
	return &root, nil
}

// writeYamlRoot — общий хвост adopt/remove/restore: рендер (indent 2 — формат
// kgate.yaml) + атомарная замена с сохранением прав.
func writeYamlRoot(path string, root *yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return fmt.Errorf("%s: рендер: %w", path, err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("%s: закрытие рендера: %w", path, err)
	}
	tmp := path + ".policy-tmp"
	mode := os.FileMode(0o600)
	if st, serr := os.Stat(path); serr == nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(tmp, buf.Bytes(), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// adoptPolicyLine — точечная правка kgate.yaml через yaml.Node (зеркало
// adoptIntoYaml из deploy, с той разницей, что отсутствующая секция policies
// СОЗДАЕТСЯ: это первый adopt на роутере, где декларации не было — не ошибка).
// Возвращает changed=false, когда файл уже несёт значение (идемпотентный
// повтор — flash и churn комментариям ни к чему).
func adoptPolicyLine(path string, k bindings.Key, pol string) (bool, error) {
	root, err := readYamlRoot(path)
	if err != nil {
		return false, err
	}
	var changed bool
	if k.IsDevice() {
		changed, err = adoptDeviceLine(root.Content[0], k, pol)
	} else {
		changed, err = adoptSegmentLine(root.Content[0], k, pol)
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !changed {
		return false, nil
	}
	return true, writeYamlRoot(path, root)
}

// adoptDeviceLine — policies.devices: правка существующей записи по MAC или
// добавление {mac, policy}. При NO-VPN/none оси удаляются (валидность при
// следующем model.Load).
func adoptDeviceLine(root *yaml.Node, k bindings.Key, pol string) (bool, error) {
	mac := k.Raw()
	if !policy.ValidMAC(mac) {
		return false, fmt.Errorf("mac %q вне ndm-барьера формы", mac)
	}
	polNode := ensureMappingNode(root, "policies")
	seq := ensureSequenceNode(polNode, "devices")
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue // строковая форма невалидна — не трогаем
		}
		macNode := yamlMapValue(item, "mac")
		if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
			continue
		}
		if cur := yamlMapValue(item, "policy"); cur != nil && cur.Kind == yaml.ScalarNode && cur.Value == pol {
			axesCleared := pol != policy.PolicyNoVPN && pol != policy.PolicyNone ||
				!hasAnyField(item, "protocols", "split", "ru")
			if axesCleared {
				return false, nil
			}
		}
		yamlSetScalar(item, "policy", pol)
		if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
			for _, axis := range []string{"protocols", "split", "ru"} {
				yamlRemoveField(item, axis)
			}
		}
		return true, nil
	}
	item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	item.Content = []*yaml.Node{
		{Kind: yaml.ScalarNode, Value: "mac", Tag: "!!str"},
		{Kind: yaml.ScalarNode, Value: mac, Tag: "!!str"},
		{Kind: yaml.ScalarNode, Value: "policy", Tag: "!!str"},
		{Kind: yaml.ScalarNode, Value: pol, Tag: "!!str"},
	}
	seq.Content = append(seq.Content, item)
	return true, nil
}

// adoptSegmentLine — policies.segments: правка/добавление ключа сегмента.
// Значение — скаляр (политика) или отображение (матрица): политика
// пишется в поле policy, оси при NO-VPN/none удаляются.
func adoptSegmentLine(root *yaml.Node, k bindings.Key, pol string) (bool, error) {
	seg := k.Raw()
	if !policy.ValidPolicyName(seg) {
		return false, fmt.Errorf("сегмент %q вне ndm-токен-барьера", seg)
	}
	polNode := ensureMappingNode(root, "policies")
	segs := ensureMappingNode(polNode, "segments")
	for i := 0; i+1 < len(segs.Content); i += 2 {
		if segs.Content[i].Value != seg {
			continue
		}
		val := segs.Content[i+1]
		switch {
		case val.Kind == yaml.ScalarNode:
			if val.Value == pol {
				return false, nil
			}
			val.Value = pol
			val.Tag = "!!str"
			return true, nil
		case val.Kind == yaml.MappingNode:
			pcur := yamlMapValue(val, "policy")
			if pcur != nil && pcur.Kind == yaml.ScalarNode && pcur.Value == pol &&
				(pol != policy.PolicyNoVPN && pol != policy.PolicyNone ||
					!hasAnyField(val, "ipv6", "protocols", "split", "ru")) {
				return false, nil
			}
			yamlSetScalar(val, "policy", pol)
			if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
				for _, axis := range []string{"ipv6", "protocols", "split", "ru"} {
					yamlRemoveField(val, axis)
				}
			}
			return true, nil
		default:
			return false, fmt.Errorf("значение сегмента %s — не строка и не отображение (%s)", seg, val.Tag)
		}
	}
	segs.Content = append(segs.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: seg, Tag: "!!str"},
		&yaml.Node{Kind: yaml.ScalarNode, Value: pol, Tag: "!!str"})
	return true, nil
}

// ---- yaml.Node-хелперы (компактное зеркало deploy/policies_drift.go и
// ruexit/yaml.go: в своих пакетах они неэкспортируемы, кросс-пакетный
// generalization в v1.19.2 не окупается расстановкой экспортов) ----

func yamlMapValue(m *yaml.Node, key string) *yaml.Node {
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

func hasAnyField(m *yaml.Node, keys ...string) bool {
	for _, k := range keys {
		if yamlMapValue(m, k) != nil {
			return true
		}
	}
	return false
}

// ensureMappingNode — значение key как mapping; узла нет/не mapping —
// создаётся и вставляется в parent.
func ensureMappingNode(parent *yaml.Node, key string) *yaml.Node {
	if v := yamlMapValue(parent, key); v != nil && v.Kind == yaml.MappingNode {
		return v
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"}, v)
	return v
}

func ensureSequenceNode(parent *yaml.Node, key string) *yaml.Node {
	if v := yamlMapValue(parent, key); v != nil && v.Kind == yaml.SequenceNode {
		return v
	}
	v := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"}, v)
	return v
}

func yamlSetScalar(m *yaml.Node, key, val string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			if v.Kind == yaml.ScalarNode {
				v.Value = val
				v.Tag = "!!str"
				return
			}
			m.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Value: val, Tag: "!!str"}
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"},
		&yaml.Node{Kind: yaml.ScalarNode, Value: val, Tag: "!!str"})
}

func yamlRemoveField(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
		return
	}
}
