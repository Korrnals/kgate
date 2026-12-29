// Package decl — единый АВТОРИТЕТ ДЕКЛАРАЦИИ policy-привязок (K7-B, полевой
// факт Т-4: «set говорит уже-задекларировано, drift видит C1»). До К7-B
// правку строки декларации держали ЗЕРКАЛЬНЫЕ копии с расползающейся
// семантикой — та же болезнь, что лечил yamlx-дом (fce7aeb) для node-хелперов:
//
//   - демон `policy set-*` адоптил строку в РОУТЕРНЫЙ kgate.yaml
//     (internal/daemon/policy_persist.go);
//   - deploy --adopt-user адоптил в НОУТБУЧНЫЙ kgate.yaml своей копией
//     (internal/deploy/policies_drift.go adoptIntoYaml);
//   - `kgate policy drift` (клиент) читал НОУТБУЧНЫЙ yaml — после set-верба
//     роутерный слой был уже новый, ноутбучный старый → вердикты расходились
//     (C1 «применится тихо» при живом «уже задекларировано»).
//
// Один дом = одна семантика: точечная правка строки привязки через yaml.Node
// (структура и комментарии файла переживают правку, меняется ТОЛЬКО поле
// policy; при исключающей политике NO-VPN/none routing-оси удаляются —
// «NO-VPN + оси» отвергает следующая загрузка kgate.yaml). Отсутствующая
// секция policies СОЗДАЁТСЯ (первый adopt там, где декларации не было).
// Идемпотентность: строка, уже несущая целевое значение, не переписывается
// (changed=false — flash/churn и комментарии не трогаются зря).
//
// Потребители (все поверхности — один путь):
//   - демон policy set-* (роутерный kgate.yaml) — persistPolicySet;
//   - клиент policy set-* (ноутбучный kgate.yaml, K7-B: set пишет через тот
//     же API, что читает drift) — internal/client/policy_set.go;
//   - deploy --adopt-user (ноутбучный kgate.yaml) — обёртка adoptIntoYaml.
//
// Шов F1 (ADR-0006 Phase 1, волна F): здесь же пять контрактных символов,
// разрывающих сборочное замыкание internal/daemon → internal/client →
// internal/deploy → x/crypto/ssh — StackHealth (stackhealth.go), DNSHostsPlan
// (dnshostplan.go), KgateUserName + KgateKeyMarker + KgateChannelArtifacts
// (kgate_channel.go). Выбран минимальный шов «чистые контракты живут здесь,
// deploy — реализующий потребитель»: символы не зависят от ssh-транспорта,
// уезжают целиком, deploy оставляет за собой прежние имена тонкими
// ре-экспортами (type-алиас / const-алиас / адаптер), а internal/client
// импортирует только decl. Инъекция func-варов из main не использована:
// main.go был заморожен до Phase 2, а после Phase 3 роутерный бинарь обязан
// вызывать doctor-контракты без linked deploy — статический decl для этого
// единственный корректный вариант.
package decl

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"kgate/internal/bindings"
	"kgate/internal/policy"
	"kgate/internal/yamlx"
)

// ReadYamlRoot — общая преамбула adopt/remove/restore: чтение + разбор
// корня-отображения (fail-loud на пустом/чужом файле).
func ReadYamlRoot(path string) (*yaml.Node, error) {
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

// WriteYamlRoot — общий хвост adopt/remove/restore: рендер (indent 2 — формат
// kgate.yaml) + атомарная замена с сохранением прав.
func WriteYamlRoot(path string, root *yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return fmt.Errorf("%s: рендер: %w", path, err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("%s: закрытие рендера: %w", path, err)
	}
	tmp := path + ".decl-tmp"
	mode := os.FileMode(0o600)
	if st, serr := os.Stat(path); serr == nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(tmp, buf.Bytes(), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AdoptPolicyLine — точечная правка строки привязки (device/segment) в
// секции policies kgate.yaml. Возвращает changed=false, когда файл уже несёт
// значение (идемпотентный повтор — ноль записей).
func AdoptPolicyLine(path string, k bindings.Key, pol string) (bool, error) {
	root, err := ReadYamlRoot(path)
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
		return false, fmt.Errorf("%s: %s %s: %w", path, k.Type(), k.Raw(), err)
	}
	if !changed {
		return false, nil
	}
	return true, WriteYamlRoot(path, root)
}

// adoptDeviceLine — policies.devices: правка существующей записи по MAC или
// добавление {mac, policy}. При NO-VPN/none оси удаляются (валидность при
// следующем model.Load).
func adoptDeviceLine(root *yaml.Node, k bindings.Key, pol string) (bool, error) {
	mac := k.Raw()
	if !policy.ValidMAC(mac) {
		return false, fmt.Errorf("mac %q вне ndm-барьера формы", mac)
	}
	polNode := yamlx.EnsureMapping(root, "policies")
	seq := yamlx.EnsureSequence(polNode, "devices")
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue // строковая форма невалидна — не трогаем
		}
		macNode := yamlx.MapValue(item, "mac")
		if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
			continue
		}
		if cur := yamlx.MapValue(item, "policy"); cur != nil && cur.Kind == yaml.ScalarNode && cur.Value == pol {
			axesCleared := pol != policy.PolicyNoVPN && pol != policy.PolicyNone ||
				!yamlx.HasAnyField(item, "protocols", "split", "ru")
			if axesCleared {
				return false, nil
			}
		}
		yamlx.SetScalar(item, "policy", pol)
		if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
			for _, axis := range []string{"protocols", "split", "ru"} {
				yamlx.RemoveField(item, axis)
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
	polNode := yamlx.EnsureMapping(root, "policies")
	segs := yamlx.EnsureMapping(polNode, "segments")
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
			pcur := yamlx.MapValue(val, "policy")
			if pcur != nil && pcur.Kind == yaml.ScalarNode && pcur.Value == pol &&
				(pol != policy.PolicyNoVPN && pol != policy.PolicyNone ||
					!yamlx.HasAnyField(val, "ipv6", "protocols", "split", "ru")) {
				return false, nil
			}
			yamlx.SetScalar(val, "policy", pol)
			if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
				for _, axis := range []string{"ipv6", "protocols", "split", "ru"} {
					yamlx.RemoveField(val, axis)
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

// RemovePolicyLine — снятие строки записи цели из декларации (зеркало
// AdoptPolicyLine по механике yaml.Node + атомарной записи; секция policies
// без записей цели остаётся — чужие записи не трогает).
func RemovePolicyLine(path string, k bindings.Key) (bool, error) {
	root, err := ReadYamlRoot(path)
	if err != nil {
		return false, err
	}
	changed, err := func() (bool, error) {
		polNode := yamlx.MapValue(root.Content[0], "policies")
		if polNode == nil {
			return false, nil
		}
		if k.IsDevice() {
			seq := yamlx.MapValue(polNode, "devices")
			if seq == nil {
				return false, nil
			}
			mac := k.Raw()
			for i, item := range seq.Content {
				if item.Kind != yaml.MappingNode {
					continue
				}
				macNode := yamlx.MapValue(item, "mac")
				if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
					continue
				}
				seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
				if len(seq.Content) == 0 {
					// опустевшая секция снимается (файл возвращается к
					// pre-виду, если команда создала её с нуля)
					yamlx.RemoveField(polNode, "devices")
				}
				if len(polNode.Content) == 0 {
					yamlx.RemoveField(root.Content[0], "policies")
				}
				return true, nil
			}
			return false, nil
		}
		segs := yamlx.MapValue(polNode, "segments")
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
				yamlx.RemoveField(polNode, "segments")
			}
			if len(polNode.Content) == 0 {
				yamlx.RemoveField(root.Content[0], "policies")
			}
			return true, nil
		}
		return false, nil
	}()
	if err != nil || !changed {
		return false, err
	}
	return true, WriteYamlRoot(path, root)
}

// RestorePolicyNode — возврат pre-поддерева записи в декларацию (device item
// / segment value возвращаются ЦЕЛИКОМ: поля, оси, форма — всё как до
// команды; строки нет — вставляется на место).
func RestorePolicyNode(path string, k bindings.Key, captured *yaml.Node) (bool, error) {
	root, err := ReadYamlRoot(path)
	if err != nil {
		return false, err
	}
	if k.IsDevice() {
		polNode := yamlx.EnsureMapping(root.Content[0], "policies")
		seq := yamlx.EnsureSequence(polNode, "devices")
		mac := k.Raw()
		for _, item := range seq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			macNode := yamlx.MapValue(item, "mac")
			if macNode == nil || strings.ToLower(strings.TrimSpace(macNode.Value)) != mac {
				continue
			}
			item.Kind, item.Tag = captured.Kind, captured.Tag
			item.Content = captured.Content
			return true, WriteYamlRoot(path, root)
		}
		seq.Content = append(seq.Content, captured)
		return true, WriteYamlRoot(path, root)
	}
	polNode := yamlx.EnsureMapping(root.Content[0], "policies")
	segs := yamlx.EnsureMapping(polNode, "segments")
	seg := k.Raw()
	for i := 0; i+1 < len(segs.Content); i += 2 {
		if segs.Content[i].Value != seg {
			continue
		}
		segs.Content[i+1] = captured
		return true, WriteYamlRoot(path, root)
	}
	segs.Content = append(segs.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: seg, Tag: "!!str"}, captured)
	return true, WriteYamlRoot(path, root)
}

// FindDeclNode — поддерево записи цели в декларации (device item / segment
// value); nil = записи нет. Только чтение — узлы не создаёт.
func FindDeclNode(root *yaml.Node, k bindings.Key) *yaml.Node {
	polNode := yamlx.MapValue(root, "policies")
	if polNode == nil {
		return nil
	}
	if k.IsDevice() {
		seq := yamlx.MapValue(polNode, "devices")
		if seq == nil {
			return nil
		}
		mac := strings.ToLower(k.Raw())
		for _, item := range seq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			macNode := yamlx.MapValue(item, "mac")
			if macNode != nil && strings.ToLower(strings.TrimSpace(macNode.Value)) == mac {
				return item
			}
		}
		return nil
	}
	segs := yamlx.MapValue(polNode, "segments")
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

// DeepCopyNode — рекурсивная копия поддерева (capture ДО верба: файл живёт
// своей жизнью, узел обязан остаться неизменным).
func DeepCopyNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Content = make([]*yaml.Node, len(n.Content))
	for i, c := range n.Content {
		cp.Content[i] = DeepCopyNode(c)
	}
	return &cp
}
