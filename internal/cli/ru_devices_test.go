package cli

// ru_devices_test.go — KGATE/P35 (ночной полигон F-1): структурные пины
// ветки `kgate ru devices` + регресс на КЛАСС fall-through: sub-команда,
// получившая `RunE: родителя.RunE` (или Run-алиас), печатает ровно
// родительский view — обещанный help-ой собственный вывод не появляется
// никогда. Behavior-часть (список ≠ режим-view) — в internal/client.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRuDevicesWiring(t *testing.T) {
	root := NewRootCmd(Assets{})
	dev, _, err := root.Find([]string{"ru", "devices"})
	if err != nil || dev == nil || dev.RunE == nil {
		t.Fatalf("kgate ru devices отсутствует или не исполним (дефолт = список): %v", err)
	}
	list, _, err := root.Find([]string{"ru", "devices", "list"})
	if err != nil || list == nil || list.RunE == nil {
		t.Fatalf("kgate ru devices list отсутствует или не исполним: %v", err)
	}
	// help обещает «текущий список exit_devices» — формулируем пин на этот
	// текст: он и обязан быть печатаемым действий (дефект был в обратном)
	if !strings.Contains(list.Short, "exit_devices") {
		t.Errorf("list.Short не называет список: %q", list.Short)
	}
	for _, name := range []string{"add", "remove"} {
		sub, _, ferr := root.Find([]string{"ru", "devices", name})
		if ferr != nil || sub == nil || sub.RunE == nil {
			t.Fatalf("ru devices %s не исполним: %v", name, ferr)
		}
		if sub.Args == nil || sub.Args(sub, []string{}) == nil {
			t.Errorf("ru devices %s без ExactArgs — имя теряет смысл", name)
		}
	}
}

// TestNoSubcommandRunEAlias — свип всей поверхности пакета: ни одна
// sub-команда не смеет быть алиасом Run/RunE родителя (класс P35;
// прецедент structural-пинов исходника —
// TestRoutesRollbackWiring_GateBeforeMutations). Алиас = байт-идентичный
// вывод родителя; отдельная closure при том же действии (дефолт родителя =
// список) — легальна и свипом не флагится.
func TestNoSubcommandRunEAlias(t *testing.T) {
	re := regexp.MustCompile(`(?m)\bRunE?:\s*[A-Za-z_]\w*\.(RunE|Run)\b`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(src); m != nil {
			t.Errorf("%s: алиас %q — sub-команда наследует вывод родителя (класс P35); вынеси отдельную closure", f, m)
		}
	}
}
