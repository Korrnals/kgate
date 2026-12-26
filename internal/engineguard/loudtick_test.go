package engineguard

// Тесты log-once-щеколды громкого WARN (v1.19.5 B3, поле: restart-окна
// штормов клали в kgate.log полный 4-строчный WARN-блок повторно на каждый
// старт демона). Контракт LoudTick: первое состояние/смена — полный Loud(),
// повтор того же состояния — одна строка-повтор; Match (ClearState) — re-arm;
// нечитаемая/битая щеколда и провал записи = полный громкий рендер (громкость
// важнее дедупликации).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mismatchFixture — Result-вердикт «чужой движок»: пин 1.14.11 (sha поля),
// находка 1.14.10 (чужой sha).
func mismatchFixture(pinSHA, foundSHA string) Result {
	return Result{
		Status:       StatusMismatch,
		Pin:          Pin{Version: "1.14.11", SHA256: pinSHA},
		FoundSHA:     foundSHA,
		FoundVersion: "1.14.10",
		Reason:       "sha256 расходится",
	}
}

func TestLoudTick_FirstEmissionIsFullLoud(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "engine.guard-state")
	lines := mismatchFixture("64063d77", "9f934324").LoudTick(state)
	joined := strings.Join(lines, "\n")
	if len(lines) != 4 || !strings.Contains(joined, "ГРОМКИЙ WARN") || !strings.Contains(joined, "restore: ") {
		t.Fatalf("первая эмиссия обязана быть полным Loud-блоком:\n%s", joined)
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("щеколда обязана быть записана: %v", err)
	}
	if got := strings.TrimSpace(string(b)); got != "status=mismatch pin=64063d77 found=9f934324" {
		t.Fatalf("ключ состояния не той формы: %q", got)
	}
}

func TestLoudTick_RepeatStateIsSingleLine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "engine.guard-state")
	res := mismatchFixture("64063d77", "9f934324")
	res.LoudTick(state)          // первый тик: полный блок
	lines := res.LoudTick(state) // второй тик того же состояния
	if len(lines) != 1 {
		t.Fatalf("повтор того же состояния обязан быть ОДНОЙ строкой, got %d:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	joined := lines[0]
	if !strings.Contains(joined, "повтор") || !strings.Contains(joined, "restore: ") {
		t.Fatalf("строка-повтор обязана звать состояние и нести restore-подсказку: %q", joined)
	}
	if strings.Contains(joined, "ГРОМКИЙ WARN") {
		t.Fatalf("повтор не должен рендерить полный блок: %q", joined)
	}
}

func TestLoudTick_StateChangeRearsFullLoud(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "engine.guard-state")
	mismatchFixture("64063d77", "9f934324").LoudTick(state)
	if got := len(mismatchFixture("64063d77", "9f934324").LoudTick(state)); got != 1 {
		t.Fatalf("то же состояние — жду повтор из 1 строки, got %d", got)
	}
	// движок заменили на ДРУГОЙ чужой sha — состояние сменилось: re-arm, полный блок
	lines := mismatchFixture("64063d77", "aaaaaaaaaaaa").LoudTick(state)
	if len(lines) != 4 || !strings.Contains(strings.Join(lines, "\n"), "ГРОМКИЙ WARN") {
		t.Fatalf("смена состояния обязана перезвонить полным блоком:\n%s", strings.Join(lines, "\n"))
	}
}

func TestLoudTick_MatchClearsState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "engine.guard-state")
	mismatchFixture("64063d77", "9f934324").LoudTick(state)
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("щеколда обязана существовать после mismatch: %v", err)
	}
	ClearState(state) // Match-тик демона
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("Match обязан снять щеколду (re-arm), файл жив: %v", err)
	}
	lines := mismatchFixture("64063d77", "9f934324").LoudTick(state)
	if len(lines) != 4 {
		t.Fatalf("после re-arm mismatch обязан быть полным блоком снова, got %d строк", len(lines))
	}
}

func TestLoudTick_CorruptOrMissingDirStillLoud(t *testing.T) {
	// битая щеколда = «истории нет» → полный блок (громкость важнее дедупа)
	dir := t.TempDir()
	state := filepath.Join(dir, "engine.guard-state")
	if err := os.WriteFile(state, []byte("\x00мусор"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := mismatchFixture("64063d77", "9f934324").LoudTick(state)
	if len(lines) != 4 {
		t.Fatalf("битая щеколда обязана дать полный блок, got %d строк", len(lines))
	}
	// путь в несуществующем каталоге: чтение и запись фейлятся — вердикт
	// не должен измениться (провал записи не валит тик)
	lines = mismatchFixture("64063d77", "9f934324").LoudTick(filepath.Join(dir, "nope", "guard-state"))
	if len(lines) != 4 || !strings.Contains(strings.Join(lines, "\n"), "ГРОМКИЙ WARN") {
		t.Fatalf("недоступная щеколда обязана дать полный блок:\n%s", strings.Join(lines, "\n"))
	}
}
