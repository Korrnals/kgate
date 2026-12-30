package cli

// policy_drift_test.go — area-6 (Т-1Б): структурный тест регистрации
// `kgate policy drift` — подкоманда существует, исполняема, help её
// называет. Перенос из main_policy_drift_test.go (волна F Phase 2):
// policy — роутерный глагол (висит на internal/client, не на deploy);
// упоминание deploy-FINALLY в шапке прежнего файла указывало на диапазон
// строк main.go (~700-730) — после экстракции тело deploy переехало в
// internal/deployer/stages.go.

import (
	"strings"
	"testing"
)

func TestPolicyDriftCommandRegistered(t *testing.T) {
	root := NewRootCmd(Assets{})
	cmd, _, err := root.Find([]string{"policy", "drift"})
	if err != nil || cmd == nil {
		t.Fatalf("команда kgate policy drift не зарегистрирована: %v", err)
	}
	if cmd.RunE == nil {
		t.Fatal("kgate policy drift без RunE — не исполняема")
	}
	if !strings.Contains(cmd.Short, "read-only") {
		t.Errorf("Short должен фиксировать read-only-контракт (rc=0 при дрейфе): %q", cmd.Short)
	}
	policy, _, _ := root.Find([]string{"policy"})
	if policy == nil || !strings.Contains(policy.Long, "kgate policy drift") {
		t.Error("help команды policy не упоминает kgate policy drift")
	}
}
