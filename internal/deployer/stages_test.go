package deployer

// stages_test.go — wiring-пины choke-порядка runDeployStages (перенос из
// main_test.go волны F Phase 2): lease → window → epoch → стадии. Сеамы
// (deployLeaseBusyFn/deployWindowRefusalFn/deployEpochStampFn) и флаги-состояние
// (dryRun/onlyStage) живут в этом пакете — тесты идут за кодом.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"kgate/internal/deploy"
	"kgate/internal/model"
)

// TestDeployLeaseRejectBeforeStages — deploy при BUSY-lease purge отклоняется
// ДО любых стадий, свободный lease стадии пропускает (wiring dispatch-порядка
// runDeployStages; волна-3 P3 — wiring не был тестирован; зеркало destroy-
// ветки purge_test.go). Сухой прогон (конвенция deploy: dry не контактирует) —
// детерминированно и без сети; lease-сеам подменён детерминированным ответом.
func TestDeployLeaseRejectBeforeStages(t *testing.T) {
	savedBusy, savedDry, savedOnly := deployLeaseBusyFn, dryRun, onlyStage
	defer func() { deployLeaseBusyFn, dryRun, onlyStage = savedBusy, savedDry, savedOnly }()

	c := &model.Config{}
	c.Host = "emulated-router"
	dryRun = true
	onlyStage = "all"
	stages := []string{}
	rec := func(stage string) error {
		stages = append(stages, stage)
		return nil
	}

	deployLeaseBusyFn = func(*deploy.Runner) bool { return true }
	err := runDeployStages(c, rec)
	if err == nil || !strings.Contains(err.Error(), "kgate purge") {
		t.Fatalf("deploy при BUSY-lease обязан быть отклонён с lease-ошибкой до стадий: err=%v stages=%v", err, stages)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались при BUSY-lease: %v", stages)
	}

	// свободный lease: dispatch доходит до стадий (все четыре мутирующие
	// стадии исполняются dry-печатями) и lease-верб не отклоняет
	deployLeaseBusyFn = func(*deploy.Runner) bool { return false }
	stages = nil
	if err := runDeployStages(c, rec); err != nil {
		t.Fatalf("dry-деплой при свободном lease не должен падать: %v", err)
	}
	if got, want := stages, []string{"files", "config", "ndm", "services"}; !slices.Equal(got, want) {
		t.Fatalf("стадии после свободного lease: got %v want %v", got, want)
	}
}

// TestDeployWindowStampRejectBeforeStages — фикс-волна 4A design P2-1 (a):
// живой штамп reinstall.window отказывает деплой ДО любых стадий (тот же
// choke'up runDeployStages накрывает и делегирующий setup — DeployFn).
// Порядок диспатча пинится детерминированно: lease-проба идёт раньше
// window-гейта, window-гейт — раньше первой мутации; при отказе стадий ноль.
func TestDeployWindowStampRejectBeforeStages(t *testing.T) {
	savedBusy, savedWin, savedEpoch, savedDry, savedOnly := deployLeaseBusyFn, deployWindowRefusalFn, deployEpochStampFn, dryRun, onlyStage
	defer func() {
		deployLeaseBusyFn, deployWindowRefusalFn, deployEpochStampFn, dryRun, onlyStage = savedBusy, savedWin, savedEpoch, savedDry, savedOnly
	}()

	c := &model.Config{}
	c.Host = "emulated-router"
	dryRun = true
	onlyStage = "all"

	var calls []string
	deployLeaseBusyFn = func(*deploy.Runner) bool {
		calls = append(calls, "lease")
		return false
	}
	stages := []string{}
	rec := func(stage string) error {
		stages = append(stages, stage)
		return nil
	}

	deployWindowRefusalFn = func(*deploy.Runner) error {
		calls = append(calls, "window")
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall — деплой отказан ДО первой мутации (фикс-волна 4A design P2-1)")
	}
	deployEpochStampFn = func(*deploy.Runner) error {
		calls = append(calls, "epoch")
		return nil
	}
	err := runDeployStages(c, rec)
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЕ окно reinstall") {
		t.Fatalf("деплой при живом окне обязан быть отклонён до стадий: err=%v stages=%v", err, stages)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались под живым окном reinstall: %v", stages)
	}
	if len(calls) != 2 || calls[0] != "lease" || calls[1] != "window" {
		t.Fatalf("порядок гейтов сломан (lease → window → стадии; epoch при отказе окна не взводится): %v", calls)
	}

	// свободное окно: гейт не мешает диспатчу всех стадий; взвод epoch идёт
	// ПОСЛЕ window-гейта и ДО первой стадии (фикс-волна 5C design P2-1:
	// прежде штамп ставился только в Services, и минуты файлов/конфига/ndm
	// шли с пустым g1/g2 → reinstall входил параллельно).
	deployWindowRefusalFn = func(*deploy.Runner) error { return nil }
	stages = nil
	calls = nil
	deployEpochStampFn = func(*deploy.Runner) error {
		calls = append(calls, fmt.Sprintf("epoch@stages=%d", len(stages)))
		return nil
	}
	if err := runDeployStages(c, rec); err != nil {
		t.Fatalf("dry-деплой при свободном окне не должен падать: %v", err)
	}
	if got, want := stages, []string{"files", "config", "ndm", "services"}; !slices.Equal(got, want) {
		t.Fatalf("стадии после чистого window-гейта: got %v want %v", got, want)
	}
	if len(calls) != 2 || calls[0] != "lease" || calls[1] != "epoch@stages=0" {
		t.Fatalf("взвод epoch обязан идти сразу за choke'ом и до первой стадии: %v", calls)
	}

	// провал взвода epoch = отказ ДО стадий (инвариант «взвод до мутации»):
	// незаложированный вход без координации опаснее отказа.
	deployEpochStampFn = func(*deploy.Runner) error {
		return fmt.Errorf("deploy epoch stamp FAILED")
	}
	stages = nil
	if err := runDeployStages(c, rec); err == nil || !strings.Contains(err.Error(), "deploy epoch stamp FAILED") {
		t.Fatalf("провал взвода epoch обязан отклонять деплой: %v", err)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались при непринятом штампе epoch: %v", stages)
	}
}
