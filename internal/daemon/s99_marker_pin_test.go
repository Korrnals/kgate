package daemon

// s99_marker_pin_test.go — cascade wave-2 P2: маркер-строки старт-верификации
// в examples/S99kgate пинены с Go-источником (daemon.go). Рефактор формулировок
// любой из сторон молча ломал бы верификацию старта на всех полях (скрипт ждал
// бы строку, которую демон больше не печатает, и честно падал по таймауту —
// или хуже: снимал живой демона в timeout-ветке). Прецедент:
// dnsfilter_test.go TestS99SafetyHook.

import (
	"os"
	"strings"
	"testing"
)

func TestS99MarkerStringsPinned(t *testing.T) {
	s99, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatalf("daemon.go не читается: %v", err)
	}
	// источник: обе строки обязаны жить в daemon.go (печатаемые лог-строки)
	for _, must := range []string{
		"dns-health: монитор стартовал", // dnsHealthStart — ТОЛЬКО при DNS.Managed()
		"supervisor: принял стек",       // Run() — безусловная boot-строка (фолбэк)
	} {
		if !strings.Contains(string(src), must) {
			t.Errorf("daemon.go потерял маркер-строку %q — S99-верификация старта на полях ляжет; меняй формулировку синхронно в examples/S99kgate (MARKER/MARKER_FB) и в этом тесте", must)
		}
	}
	// потребитель: скрипт ждёт РОВНО эти строки в приросте boot.log
	for _, lit := range []string{
		`MARKER="dns-health: монитор стартовал"`,
		`MARKER_FB="supervisor: принял стек"`,
	} {
		if !strings.Contains(string(s99), lit) {
			t.Errorf("examples/S99kgate потерял пин-литерал %s — верификация старта не увидит бут", lit)
		}
	}
}
