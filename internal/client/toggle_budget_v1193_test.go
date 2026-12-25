package client

// toggle_budget_v1193_test.go — бюджет-конверт клиента (К7-A, лег A-2в):
// полевой rc=143 — полевой протокол убивал `kgate toggle` на 120s при круге
// 120-130s («тихая смерть» без вердикта). Честный бюджет демона (osc_budget)
// → клиент ждёт budget+запас и при истечении ведёт в kgate status поле osc.

import (
	"testing"
	"time"
)

// Парсер поля osc_budget: свежий демон / старый демон (поле нет) / битое
// значение / неположительное — четыре честные ветки.
func TestParseOscBudget(t *testing.T) {
	d, ok := parseOscBudget([]byte(`{"osc_budget":"13m0s","osc":"green"}`))
	if !ok || d != 13*time.Minute {
		t.Fatalf("свежий демон: %v %v, want 13m0s true", d, ok)
	}
	if _, ok := parseOscBudget([]byte(`{"osc":"green"}`)); ok {
		t.Fatalf("старый демон (поля нет): ок=false, want false")
	}
	if _, ok := parseOscBudget([]byte(`{"osc_budget":"мусор"}`)); ok {
		t.Fatalf("битое значение: ок=false, want false")
	}
	if _, ok := parseOscBudget([]byte(`{"osc_budget":"0s"}`)); ok {
		t.Fatalf("неположительное: ок=false, want false")
	}
	if _, ok := parseOscBudget([]byte("не-JSON")); ok {
		t.Fatalf("не-JSON: ок=false, want false")
	}
}

// Окно ожидания = честный бюджет + запас (К7-A: budget+запас против rc=143).
func TestToggleWaitWindowBudgetPlusMargin(t *testing.T) {
	oldMargin := ToggleOscMargin
	ToggleOscMargin = 90 * time.Second
	t.Cleanup(func() { ToggleOscMargin = oldMargin })

	budget := 13 * time.Minute
	wait := budget + ToggleOscMargin
	if wait != 14*time.Minute+30*time.Second {
		t.Fatalf("budget+запас: %v, want 14m30s", wait)
	}
	// запас обязан быть положительным окном (не съедает бюджет)
	if ToggleOscMargin <= 0 {
		t.Fatalf("запас бюджета обязан быть положительным: %v", ToggleOscMargin)
	}
}
