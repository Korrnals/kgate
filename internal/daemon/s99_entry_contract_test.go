package daemon

// s99_entry_contract_test.go — BUG-S99 wave-3 (Quality P3-2 + QA P3-3): пин
// контракта провала entryRestartEngine. mgr.restart не подтвердил recycle →
// честный «НЕ ПОДТВЕРЖДЁН» в логе; свитч-буккипинг (lastSwitch/fails/
// awaitGreen) и singboxStartedAt не тронуты; зелёное «переключено» не
// печатается — деплой-пайплайн и мониторинг не должны видеть успех там,
// где движок мог остаться на старом входе.

import (
	"strings"
	"testing"
)

func TestEntryFailover_RestartFailure_HonestContract(t *testing.T) {
	d, h := entryFODriver(t, "203.0.113.20", "203.0.113.20", "198.51.100.10")
	// прод-путь рестарта (spy снят): пустой logfile драйвера гарантирует
	// провал OpenFile ДО спавна (тот же трюк, что s99_recycle_test через
	// каталог) — mgr.restart честно вернёт error, процесса не будет
	d.entryRestartFn = nil

	scriptProbe(d, func() (int, []byte, error) { return probeFail("timeout") })
	for i := 0; i < 3; i++ { // entryFailThreshold неудачных проб подряд
		h.step(d)
	}

	joined := strings.Join(h.logs.lines, "\n")
	if !h.logs.has("ПЕРЕЗАПУСК ДВИЖКА НЕ ПОДТВЕРЖДЁН") {
		t.Fatalf("нет честного вердикта провала recycle: %v", h.logs.lines)
	}
	if h.logs.has("переключено на") {
		t.Fatalf("зелёное «переключено» напечатано при непотверждённом recycle: %v", joined)
	}
	fo := d.entryFO
	if fo == nil {
		t.Fatal("состояние фейловера не инициализировано")
	}
	if !fo.lastSwitch.IsZero() {
		t.Fatalf("lastSwitch зафиксирован при непотверждённом свитче: %v — cooldown сгорел зря", fo.lastSwitch)
	}
	if fo.fails < entryFailThreshold {
		t.Fatalf("счётчик деградации сброшен при провале: %d — повтор пробы потерян", fo.fails)
	}
	if fo.awaitGreen {
		t.Fatal("awaitGreen взведён — зелёная проба входа ждётся, которого могло не быть")
	}
	if !d.singboxStartedAt.IsZero() {
		t.Fatalf("singboxStartedAt обновлён при провале: %v — flapSelfHeal увидит ложный прогрев", d.singboxStartedAt)
	}
	// wave-4 п.8: adoption-grace (markSelfToggle) на несостоявшемся свитче не
	// ставится — чужие тумблер-перевороты в этом окне адоптить нельзя
	if !d.lastSelfToggle.IsZero() {
		t.Fatalf("lastSelfToggle обновлён при провале: %v — grace от adoption не должен ставиться", d.lastSelfToggle)
	}
}
