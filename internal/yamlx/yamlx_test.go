package yamlx

// yamlx_test.go — единый тест общего дома yaml.Node-хелперов (К5-hardening
// п.14): до слайса три зеркальные копии с расползающейся семантикой —
// унификация по daemon-версии (SetScalar заменяет не-скаляр, не double-key).

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func testMap(t *testing.T, doc string) *yaml.Node {
	t.Helper()
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatal(err)
	}
	return root.Content[0] // document → mapping (контракт прод-вызовов)
}

func TestYamlx_Helpers(t *testing.T) {
	root := testMap(t, "policies:\n  devices: []\n  timeout: 5\n")
	pol := MapValue(root, "policies")
	if pol == nil || pol.Kind != yaml.MappingNode {
		t.Fatalf("policies не найден")
	}
	if MapValue(pol, "absent") != nil {
		t.Fatal("MapValue отдал несуществующий ключ")
	}
	if !HasAnyField(pol, "absent", "devices") {
		t.Fatal("HasAnyField не нашёл devices")
	}

	dev := EnsureSequence(pol, "devices")
	if dev.Kind != yaml.SequenceNode {
		t.Fatal("devices не sequence")
	}
	seg := EnsureMapping(pol, "segments")
	if seg.Kind != yaml.MappingNode || MapValue(pol, "segments") != seg {
		t.Fatal("EnsureMapping не идемпотентен")
	}

	SetScalar(pol, "timeout", "15")
	if got := MapValue(pol, "timeout").Value; got != "15" {
		t.Fatalf("SetScalar не заменил: %q", got)
	}
	// унифицированная семантика: не-скалярное значение ЗАМЕНЯЕТСЯ (не double-key)
	SetScalar(root, "policies", "gone")
	if got := MapValue(root, "policies"); got == nil || got.Value != "gone" {
		t.Fatalf("SetScalar обязан заменить не-скаляр: %+v", got)
	}
	count := 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "policies" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("double-key после SetScalar: %d пар policies", count)
	}

	RemoveField(root, "policies")
	if MapValue(root, "policies") != nil {
		t.Fatal("RemoveField не снял ключ")
	}
}
