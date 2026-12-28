package deploy

// Тесты операторского отката (нога C4a волны C, вишлист №5 68a885ef):
// happy-path / отказ-без-бэкапа ДО мутаций / неподтверждённый restore без
// рестарта / громкий бут-таймаут / retry-ветка (ровно один toggle) /
// fail-ветка громкая с честной атрибуцией / nil-сеамы отказ до действий /
// dry-run без скриптов. Паттерн тестов автогейта (autogate_test.go):
// мок-ssh fakeTransport, daemonUp/waitUp/probe — сеамы; host-независимость
// (никакой реальной сети), нулевые паузы (gateTestRunner).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/model"
)

// rollbackRespond — маршрутизатор скриптов отката по уникальным подстрокам:
// probe → KGATE_BAK; restore → config.json.rollback (уникальный cp-цель
// configBackupRestoreScript); остальное — rest ("" по умолчанию).
func rollbackRespond(bak, restore string, rest func(script string) (string, error)) func(string) (string, error) {
	return func(script string) (string, error) {
		switch {
		case strings.Contains(script, "KGATE_BAK"):
			return bak, nil
		case strings.Contains(script, "config.json.rollback"):
			return restore, nil
		}
		if rest != nil {
			return rest(script)
		}
		return "", nil
	}
}

// rollbackSteps — скрипты полного круга отката (после pre-probe).
var rollbackSteps = []string{
	"date +%s",              // deploy-маркер
	"/opt/etc/kgate/intent", // intent=up
	"config.json.rollback",  // restore
	"S99kgate stop",         // верифицированный рестарт
}

func TestRollbackConfig_HappyPath(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "restored\n", respondProxy0(&proxyCalls, "state: up", "state: up")))
	err := r.RollbackConfig(seamUp, seamUp, seamUp)
	if err != nil {
		t.Fatalf("полный круг обязан пройти: %v", err)
	}
	tr := r.ssh.(*fakeTransport)
	for _, sub := range rollbackSteps {
		if !ranScriptContaining(tr, sub) {
			t.Fatalf("шаг отката %q не исполнялся", sub)
		}
	}
	// clear-on-done: маркер снят по зелёному вердикту. Точное равенство
	// (колесо 6 security P3-1): честный штамп в отказной ветке сам несёт
	// rm -f строку — Contains был бы тавтологией на одном штампе.
	if !ranScriptEqual(tr, "rm -f /opt/etc/kgate/deploy.epoch") {
		t.Fatal("deploy-маркер не снят по вердикту (clear-on-done)")
	}
	if toggleCount(r) != 0 {
		t.Fatal("автотоггл при зелёном verify недопустим")
	}
}

func TestRollbackConfig_NoBackup_RefusesBeforeMutations(t *testing.T) {
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=absent\n", "restored\n", nil))
	err := r.RollbackConfig(seamUp, seamUp, seamUp)
	if err == nil || !strings.Contains(err.Error(), "ОТКАТ НЕВОЗМОЖЕН") {
		t.Fatalf("отсутствие бэкапа обязано громко отказывать ДО мутаций: %v", err)
	}
	tr := r.ssh.(*fakeTransport)
	// 5A design F4: первым — read-only гейт reinstall.window (ABSENT), затем
	// pre-probe backup; мутаций ноль.
	if len(tr.scripts) != 2 || !strings.Contains(tr.scripts[0], reinstallPhaseMarker+"winprobe") || !strings.Contains(tr.scripts[1], "KGATE_BAK") {
		t.Fatalf("до отказа — гейт-проба + pre-probe, журналов %d: %v", len(tr.scripts), tr.scripts)
	}
}

func TestRollbackConfig_BackupProbeGarbage_RefusesBeforeMutations(t *testing.T) {
	// пустой/мусорный вывод probe = неубедительное состояние — fail-closed
	r := gateTestRunner(t, rollbackRespond("", "restored\n", nil))
	err := r.RollbackConfig(seamUp, seamUp, seamUp)
	if err == nil || !strings.Contains(err.Error(), "не прочитано достоверно") {
		t.Fatalf("мусорный probe обязан отказывать ДО мутаций: %v", err)
	}
	// гейт-проба (ABSENT) + мусорный pre-probe = два read-only журнала,
	// мутаций ноль (5A design F4 сдвинул счётчик с 1 на 2).
	if len(r.ssh.(*fakeTransport).scripts) != 2 {
		t.Fatalf("до отказа — гейт + pre-probe, журналов %d", len(r.ssh.(*fakeTransport).scripts))
	}
}

func TestRollbackConfig_RestoreUnconfirmed_NoRestart(t *testing.T) {
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "", nil))
	err := r.RollbackConfig(seamUp, seamUp, seamUp)
	if err == nil || !strings.Contains(err.Error(), "ОТКАТ НЕ УДАЛСЯ") {
		t.Fatalf("неподтверждённый restore обязан громко отказывать: %v", err)
	}
	tr := r.ssh.(*fakeTransport)
	if ranScriptContaining(tr, "S99kgate stop") {
		t.Fatal("рестарт под видом отката при неподтверждённом restore недопустим")
	}
	// clear-on-done обязан сработать и на отказе (штамп уже жив); точное
	// равенство — см. TestRollbackConfig_HappyPath (rm-ветка штампа)
	if !ranScriptEqual(tr, "rm -f /opt/etc/kgate/deploy.epoch") {
		t.Fatal("deploy-маркер не снят по отказу (clear-on-done)")
	}
}

func TestRollbackConfig_BootTimeout_Loud(t *testing.T) {
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "restored\n", nil))
	err := r.RollbackConfig(seamDown, seamUp, seamUp) // daemonUp всегда false
	var rf *RollbackGateFailure
	if !errors.As(err, &rf) {
		t.Fatalf("бут-таймаут обязан быть громким RollbackGateFailure (не тихий skip с rc=0): %v", err)
	}
	if !strings.Contains(err.Error(), "не ожил") {
		t.Fatalf("текст бут-таймаута без атрибуции: %v", err)
	}
	// мутации состоялись — вердикт обязан об этом говорить (restore+restart были)
	if !ranScriptContaining(r.ssh.(*fakeTransport), "S99kgate stop") {
		t.Fatal("рестарт не исполнялся, а вердикт должен быть про подтверждение туннеля")
	}
}

func TestRollbackConfig_RetryBranch_OneToggle(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "restored\n", respondProxy0(&proxyCalls, "state: down", "state: up")))
	probeCalls := 0
	err := r.RollbackConfig(seamUp, seamUp, func() bool { probeCalls++; return true })
	if err != nil {
		t.Fatalf("retry-ветка обязана пройти: %v", err)
	}
	if got := toggleCount(r); got != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 (один ретрай, без шторма)", got)
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2 (до и после toggle)", proxyCalls)
	}
	if probeCalls != 2 {
		t.Fatalf("egress пробован %d раз, want 2", probeCalls)
	}
}

func TestRollbackConfig_FailBranch_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "restored\n", respondProxy0(&proxyCalls, "state: down", "state: down")))
	err := r.RollbackConfig(seamUp, seamUp, seamDown)
	var rf *RollbackGateFailure
	if !errors.As(err, &rf) {
		t.Fatalf("fail-ветка обязана вернуть *RollbackGateFailure: %v", err)
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 и затем громкий FAIL", toggleCount(r))
	}
	for _, sub := range []string{"kgate status", "kgate verify", "ПРЕЖНЕМ конфиге"} {
		if !strings.Contains(err.Error(), sub) {
			t.Fatalf("FAIL-текст без %q: %v", sub, err)
		}
	}
}

func TestRollbackConfig_NilSeams_RefusesBeforeActions(t *testing.T) {
	r := gateTestRunner(t, rollbackRespond("KGATE_BAK=present\n", "restored\n", nil))
	err := r.RollbackConfig(seamUp, seamUp, nil)
	if err == nil {
		t.Fatal("nil-сеам verify обязан отказывать до действий")
	}
	if len(r.ssh.(*fakeTransport).scripts) != 0 {
		t.Fatal("отказ до действий — ни одного скрипта в журнале")
	}
}

func TestRollbackConfig_DryRun_NoScripts(t *testing.T) {
	tr := &fakeTransport{}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, true)
	r.ssh = tr
	if err := r.RollbackConfig(seamUp, seamUp, seamUp); err != nil {
		t.Fatalf("dry-run обязан пройти без ошибок: %v", err)
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("dry-run не должен исполнять скрипты, журналов %d: %v", len(tr.scripts), tr.scripts)
	}
}
