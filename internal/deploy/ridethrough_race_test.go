package deploy

// CLI-пин гонки окна close (P3 v1.18.11): present-маркер с ПУСТЫМ телом =
// файл ещё пишется (truncate-before-write) — НЕ [FAIL] и НЕ failures++:
// возврат откладывается тику демона (Proxy0 up → close).

import (
	"strings"
	"testing"
)

func TestRideThroughCloseCLI_EmptyBodyDeferredNotFail(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "cat "+rtStatePath) {
			return "KGATE_RT_STATE=present\n\n", nil // маркер есть, тело ещё пишется
		}
		return "KGATE_RT_STATE=absent\n", nil
	}}
	r := ndmTestRunner(t, tr)
	r.RideThroughClose()
	if r.failures != 0 {
		t.Fatalf("failures = %d, want 0 (пустое тело — не провал)", r.failures)
	}
	// восстановительных шагов не было: одна проба fetch-скрипта
	if len(tr.scripts) != 1 {
		t.Fatalf("скриптов = %d, want 1 (без вербов возврата): %v", len(tr.scripts), tr.scripts)
	}
}
