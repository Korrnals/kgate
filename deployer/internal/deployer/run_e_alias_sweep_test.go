package deployer

// run_e_alias_sweep_test.go — KGATE/P35 регресс на класс fall-through для
// деплой-семейства: алиас `RunE: родителя.RunE` (или Run) делает sub-
// команду печатью родительского view (полигон F-1 на ru devices list).
// Парный свип исходников internal/cli живёт там же (ru_devices_test.go) —
// вместе покрывают всю поверхность единого бинаря.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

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
