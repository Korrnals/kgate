package ruexit

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// WriteFile обновляет только subscription.ru_exit в локальном yaml.
// Секрет (uri) пишется в файл и не возвращается. Прочие поля не трогаются.
// Файл создаётся с mode 0600.
func WriteFile(path string, st State) error {
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var doc yaml.Node
	if len(b) == 0 {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	} else if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("yaml конфигурации не разбирается")
	}
	root := doc.Content[0]
	sub := ensureMap(root, "subscription")
	exit := ensureMap(sub, "ru_exit")
	setBool(exit, "enabled", st.Enabled)
	node := st.Node
	if node == "" {
		node = NodeAuto
	}
	setScalar(exit, "node", node)
	ref := st.AccountRef
	if ref == "" {
		ref = AccountRef
	}
	setScalar(exit, "account_ref", ref)
	if strings.TrimSpace(st.URI) != "" {
		setScalar(exit, "uri", st.URI)
	}
	fronts := st.Fronts
	if len(fronts) == 0 {
		fronts = DefaultFronts()
	}
	setFronts(exit, fronts)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ensureMap(parent *yaml.Node, key string) *yaml.Node {
	if v, _ := mapValue(parent, key); v != nil && v.Kind == yaml.MappingNode {
		return v
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"},
		v,
	)
	return v
}

func mapValue(m *yaml.Node, key string) (*yaml.Node, int) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], i + 1
		}
	}
	return nil, -1
}

func ensureScalar(m *yaml.Node, key string) *yaml.Node {
	if v, _ := mapValue(m, key); v != nil {
		return v
	}
	v := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str"}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key, Tag: "!!str"},
		v,
	)
	return v
}

func setScalar(m *yaml.Node, key, value string) {
	v := ensureScalar(m, key)
	v.Kind = yaml.ScalarNode
	v.Tag = "!!str"
	v.Value = value
	v.Content = nil
}

// setBool / setInt — теги обязаны соответствовать типу: yaml.v3 НЕ грузит
// !!str в bool/int (поле-находка ревью: enabled: "true" ронял model.Load
// целиком, демон не поднимался после рестарта).
func setBool(m *yaml.Node, key string, value bool) {
	v := ensureScalar(m, key)
	v.Kind = yaml.ScalarNode
	v.Tag = "!!bool"
	v.Value = strconv.FormatBool(value)
	v.Content = nil
}

func setInt(m *yaml.Node, key string, value int) {
	v := ensureScalar(m, key)
	v.Kind = yaml.ScalarNode
	v.Tag = "!!int"
	v.Value = strconv.Itoa(value)
	v.Content = nil
}

func setFronts(m *yaml.Node, fronts []Front) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, f := range fronts {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setScalar(item, "name", f.Name)
		setScalar(item, "address", f.Address)
		port := f.Port
		if port == 0 {
			port = 443
		}
		setInt(item, "port", port)
		if f.CDNHY2 != "" {
			setScalar(item, "cdn_hy2", f.CDNHY2)
		}
		if f.Note != "" {
			setScalar(item, "note", f.Note)
		}
		seq.Content = append(seq.Content, item)
	}
	if _, idx := mapValue(m, "fronts"); idx >= 0 {
		m.Content[idx] = seq
		return
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: "fronts", Tag: "!!str"},
		seq,
	)
}
