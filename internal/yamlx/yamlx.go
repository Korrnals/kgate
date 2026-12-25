// Package yamlx — общие yaml.Node-хелперы правки kgate.yaml (К5-hardening
// п.14, quality F10): до слайса они жили зеркальными копиями в трёх пакетах
// (daemon/policy_persist.go — yamlMapValue/ensureMappingNode/…;
// deploy/policies_drift.go — mapValue/setScalarField/removeField;
// deploy/router_sections.go — mapValueNode) с расползающейся семантикой.
// Единый дом: одна реализация, один тест.
//
// Семантика унифицирована по daemon-версии: SetScalar при существующем
// НЕ-скалярном значении ЗАМЕНЯЕТ узел (прежняя deploy-копия дописывала
// вторую пару с тем же ключом — невалидный double-key yaml).
//
// Пакет без I/O и без политики: только структурные правки дерева.
// ruexit/yaml.go сознательно НЕ перенесён: его mapValue возвращает индекс
// пары (другой контракт), ensureMap — та же форма — миграция отдельно.
package yamlx

import "gopkg.in/yaml.v3"

// MapValue — значение ключа mapping-узла; не mapping / ключа нет / nil = nil.
func MapValue(m *yaml.Node, key string) *yaml.Node {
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

// HasAnyField — хоть один из ключей присутствует в mapping-узле.
func HasAnyField(m *yaml.Node, keys ...string) bool {
	for _, k := range keys {
		if MapValue(m, k) != nil {
			return true
		}
	}
	return false
}

// EnsureMapping — значение key как mapping; узла нет/не mapping — создаётся
// и вставляется в parent.
func EnsureMapping(parent *yaml.Node, key string) *yaml.Node {
	if v := MapValue(parent, key); v != nil && v.Kind == yaml.MappingNode {
		return v
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"}, v)
	return v
}

// EnsureSequence — значение key как sequence; узла нет/не sequence —
// создаётся и вставляется в parent.
func EnsureSequence(parent *yaml.Node, key string) *yaml.Node {
	if v := MapValue(parent, key); v != nil && v.Kind == yaml.SequenceNode {
		return v
	}
	v := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"}, v)
	return v
}

// SetScalar — замена значения поля на месте; поля нет — пара добавляется в
// конец; существующее не-скалярное значение ЗАМЕНЯЕТСЯ скаляром (не
// double-key).
func SetScalar(m *yaml.Node, key, val string) {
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

// RemoveField — удаление пары ключ-значение из mapping-узла.
func RemoveField(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
		return
	}
}
