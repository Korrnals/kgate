// verb_flags_h15_test.go — нога H15 (INC 31.12): пин ТОЧНОГО состава
// канонического набора флагов верба `kgate routes purge-kernel`
// (RoutePurgeKernelFlagNames выводит набор из живого парсера — cli.go,
// нога H15). Снос флага, который деплойер шлёт (sweep/post-ndm/kill-hev/
// del-link/del-default/default-via/default-dev/bad-via), красит здесь и в
// контрактном парите-тесте deployer (deployer/internal/deploy/
// verb_flags_h15_test.go); немотивированное добавление нового флага красит
// здесь — расширение контракта верба обязан быть осознанным актом
// (документ в Long + рендер-сторона, не молчаливая правка флаг-сета).
package cli

import (
	"sort"
	"strings"
	"testing"
)

func TestRoutePurgeKernelFlagNames_Exact_H15(t *testing.T) {
	got := RoutePurgeKernelFlagNames()
	if got == nil {
		t.Fatal("RoutePurgeKernelFlagNames() = nil — routes purge-kernel не найден в NewRootCmd (структурный регресс)")
	}
	want := []string{
		"bad-via", "check-only", "default-dev", "default-via",
		"del-default", "del-link", "fix-default", "kill-hev",
		"post-ndm", "sweep",
	}
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("набор флагов верба дрейфовал:\n got  %v\n want %v\n— расширил/сузил контракт верба? синхронизируй деплойерские рендеры (verb_flags_h15_test.go в deployer) и Long-док верба одним актом", names, want)
	}
}
