package daemon

// armed_preflight_test — К7-C2: прямые пины armed-preflight ×2. До сих пор
// отказ armed breaker'а на policy set / деплое был покрыт ТОЛЬКО косвенно
// (через show-fail → 500) — пинов нет (QA-аудит 8a52bafe, смягчённый P2-3:
// «прямой armed-breaker пин для policy set/deploy отсутствует, греп пуст»).
// Оба теста — по паттерну TestTogglePreflight_Breaker_ZeroMutations:
// armed breaker → громкий отказ/keep + НОЛЬ мутаций.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPolicySetPreflight_Breaker_ZeroMutations — C-2 пин 1: armed breaker →
// policy set ОТКАЗЫВАЕТ громко (sentinel виден в поверхности ошибки), ноль
// ndm-спавнов, ноль вербов, фиксация (baseline/декларация) не пишется.
func TestPolicySetPreflight_Breaker_ZeroMutations(t *testing.T) {
	d, fake := policyTestDaemon(t)
	d.ndmBr = ndmBreaker{armed: true, left: ndmBudgetPerTick, openUntil: time.Now().Add(time.Hour)}

	// фиксация (v1.19.2 D1) пишет baseline/декларацию рядом с SourcePath —
	// снимаем отпечаток ДО: при armed-отказе файлы обязаны остаться нетронуты
	sp := d.cfg.SourcePath
	declBefore, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("SourcePath: %v", err)
	}

	_, setErr := d.policySetDevice("pixel-phone", "NO-VPN")
	if setErr == nil {
		t.Fatal("armed breaker обязан отказать policy set")
	}
	if !strings.Contains(setErr.Error(), "circuit-breaker открыт") {
		t.Fatalf("отказ обязан нести sentinel armed-breaker громко: %v", setErr)
	}
	if len(fake.cmds) != 0 {
		t.Fatalf("ноль ndm-вызовов при armed-отказе: %v", fake.cmds)
	}
	declAfter, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("SourcePath после отказа: %v", err)
	}
	if string(declBefore) != string(declAfter) {
		t.Fatal("декларация не должна переписываться при armed-отказе (ноль мутаций)")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(sp), "policy-baseline.json")); !os.IsNotExist(err) {
		t.Fatalf("baseline не должен писаться при armed-отказе: %v", err)
	}
}
