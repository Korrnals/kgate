package daemon

// TestMain — сжатие boot-tolerant окна PV OSC для всего тест-бинаря демона
// (фаза-1 К2): оси PV в юнит-тестах дозревают мгновенно, паузы между
// попытками — no-op. Прод-константы (osc.PVWindow 60s / PVAttemptGap 2s /
// реальный sleep) не затрагиваются — seam'и osc-пакета восстанавливаются
// процессом не нужны: значение живёт только внутри тест-бинаря.
// Мотивация: круг toggle теперь исполняет PV в toggleHandler — прежние тесты
// handler'а (TestToggleHandler_*) с красными осями на фейковом ndm иначе
// жгли бы реальное окно 32×2s на ось.

import (
	"os"
	"testing"
	"time"

	"kgate/internal/osc"
)

func TestMain(m *testing.M) {
	osc.PVWindow = time.Millisecond
	osc.PVAttemptGap = 0
	osc.PVSleep = func(time.Duration) {}
	os.Exit(m.Run())
}
