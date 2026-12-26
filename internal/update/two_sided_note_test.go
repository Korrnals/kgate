package update

// two_sided_note_test.go — пин UX двухстороннего обновления (нога C4a волны
// C): обновление одной стороны ОБЯЗАНО громко называть вторую сторону и её
// легальный путь — роутер-лег (deploy --only files обновлённым бинарем,
// автогейт деплоя подтверждает туннель), ноутбук (kgate update там).

import (
	"strings"
	"testing"
)

func TestTwoSidedUpdateNote(t *testing.T) {
	laptop := strings.Join(twoSidedUpdateNote(false), "\n")
	if !strings.Contains(laptop, "kgate deploy --only files") {
		t.Fatalf("ноутбучная нота без роутер-лег инструкции (deploy --only files): %q", laptop)
	}
	if !strings.Contains(laptop, "автогейт") {
		t.Fatalf("ноутбучная нота без указания на автогейт деплоя: %q", laptop)
	}
	router := strings.Join(twoSidedUpdateNote(true), "\n")
	if !strings.Contains(router, "kgate update") {
		t.Fatalf("роутерная нота без ноутбучной инструкции (kgate update на ноутбуке): %q", router)
	}
}
