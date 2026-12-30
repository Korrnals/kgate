package deploy

// wavee_c15_deploy_test.go — нога C15 (круг 11): координационный гейт на
// входе RunRotate (security P2-1). Прецедент-шаблон —
// TestSetupEntryCoordination_C14 (wavee_c14_deploy_test.go): тот же шов
// setupCoordinationFn, та же политика fail-open (setupCoordinationRefusal,
// reinstall.go), та же форма wiring-пина (шов + порядок по исходнику).

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"kgate/internal/model"
)

// TestRotateEntryCoordination_C15 — setup --rotate мутирует канал учётки;
// до фикса проходил мимо гейта RunSetup entirely. Пин: (1) отказ шва
// отдаётся наружу и фиксируется в журнале с остановом «ДО генерации пары»;
// (2) проходная ветка — зелёная строка журнала; (3) план ротации называет
// шаг между «целью» и «парой»; (4) проводка RunRotate — вызов гейта после
// resolveTarget и ДО generateKeyPair/pickRotateTransport (source-order по
// телу, прецедент TestRoutesRollbackWiring_GateBeforeMutations).
func TestRotateEntryCoordination_C15(t *testing.T) {
	saved := setupCoordinationFn
	defer func() { setupCoordinationFn = saved }()

	const stopNote = "rotate остановлен ДО генерации пары и выбора транспорта"

	// 1. отказ: ошибка наружу + журнал назвал останов до мутаций.
	setupCoordinationFn = func(*model.Config) error {
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall — вход setup/rotate отказан ДО первой мутации (тест-шов)")
	}
	var buf strings.Builder
	c := &model.Config{}
	c.Host = "192.0.2.1"
	s := &setupRun{out: &buf, j: newJournal(&buf, rotateStepNames()...), cfg: c}
	if err := s.coordinationStep(rotStepCoordination, stopNote); err == nil || !strings.Contains(err.Error(), "отказан ДО первой мутации") {
		t.Fatalf("гейт ротации не отдал отказ наружу: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, stopNote) {
		t.Fatalf("журнал не назвал останов ДО первой мутации:\n%s", out)
	}
	if !strings.Contains(out, rotStepCoordination) {
		t.Fatalf("журнал не зафиксировал шаг координации:\n%s", out)
	}

	// 2. проход: вердикт без ошибки, зелёная строка плана.
	setupCoordinationFn = func(*model.Config) error { return nil }
	var ok2 strings.Builder
	s2 := &setupRun{out: &ok2, j: newJournal(&ok2, rotateStepNames()...), cfg: c}
	if err := s2.coordinationStep(rotStepCoordination, stopNote); err != nil {
		t.Fatalf("проходной вердикт гейта вернул ошибку: %v", err)
	}
	if !strings.Contains(ok2.String(), "[OK] координация входа") {
		t.Fatalf("журнал не отметил проход:\n%s", ok2.String())
	}

	// 3. план журнала: координация — строго между целью и генерацией пары.
	names := rotateStepNames()
	iT, iC, iK := -1, -1, -1
	for i, n := range names {
		switch n {
		case rotStepTarget:
			iT = i
		case rotStepCoordination:
			iC = i
		case rotStepKeyPair:
			iK = i
		}
	}
	if iT < 0 || iC < 0 || iK < 0 || !(iT < iC && iC < iK) {
		t.Fatalf("план ротации: координация обязана стоять между целью и парой (target@%d coord@%d keypair@%d): %v", iT, iC, iK, names)
	}

	// 4. проводка RunRotate: resolveTarget → гейт → генерация пары → транспорт.
	raw, err := os.ReadFile("setup_rotate.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	iBody := strings.Index(body, "func RunRotate(o SetupOptions) error {")
	// C16 A7: guard ДО слайсинга — дрейф сигнатуры обязан давать явную
	// подсказку «маркер не найден», а не панику body[-1:].
	if iBody < 0 {
		t.Fatalf("сигнатура `func RunRotate(o SetupOptions) error {` не найдена в setup_rotate.go — проводка переехала/переименована, обнови пин осознанно (маркер не найден, а не порядок нарушен)")
	}
	body = body[iBody:]
	iResolve := strings.Index(body, "s.resolveTarget()")
	iGate := strings.Index(body, "s.coordinationStep(rotStepCoordination,")
	iPair := strings.Index(body, "generateKeyPair()")
	iTr := strings.Index(body, "pickRotateTransport(s,")
	if iResolve < 0 || iGate < 0 || iPair < 0 || iTr < 0 {
		t.Fatalf("маркеры проводки RunRotate не найдены (resolve=%d gate=%d pair=%d transport=%d) — перенос/переименование, обнови пин осознанно", iResolve, iGate, iPair, iTr)
	}
	if !(iResolve < iGate && iGate < iPair && iGate < iTr) {
		t.Errorf("гейт координации обязан идти после resolveTarget и ДО генерации пары/выбора транспорта: resolve@%d gate@%d pair@%d transport@%d", iResolve, iGate, iPair, iTr)
	}
}
