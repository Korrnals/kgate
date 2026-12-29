package deployer

// Тесты потока kgate certs (К3, guard инцидента x509): отказ = НОЛЬ файлов
// в каталоге, --offline генерирует, переиспользование не минтит. probe —
// сеам (ни одного ssh-вызова); фикстурные значения — вымышленные.
// Перенос из main_certs_test.go (волна F Phase 2): certs едет в deployer по
// факту — RunE дёргает deploy.Runner.ProbeRouterCA (ADR-0006 п.3,
// перенос строго по факту обращений).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/certs"
)

func TestRunCerts_RefusalLeavesDirEmpty(t *testing.T) {
	dir := t.TempDir()
	err := runCerts(dir, "203.0.113.10", false, func() (bool, bool) { return true, true })
	if err == nil {
		t.Fatal("пустой каталог + роутерный ca.crt обязан отказать")
	}
	if !strings.Contains(err.Error(), "отминтила бы чужой корень") {
		t.Fatalf("текст отказа не из спеки: %v", err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("после отказа в каталоге файлы: %v (отказ ДО любых записей)", entries)
	}
}

func TestRunCerts_OfflineWithoutRouterGenerates(t *testing.T) {
	dir := t.TempDir()
	if err := runCerts(dir, "203.0.113.10", true, func() (bool, bool) {
		t.Fatal("--offline не опрашивает роутер")
		return true, true
	}); err != nil {
		t.Fatalf("offline генерация: %v", err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 6 {
		t.Fatalf("файлов = %d, want 6: %v", len(entries), entries)
	}
}

func TestRunCerts_ReuseNoGeneration(t *testing.T) {
	dir := t.TempDir()
	// фикстура корня — настоящий набор (PreFlight/Ensure смотрят пару
	// ca.crt+ca.key; манекен не годится)
	if _, err := certs.Ensure(dir, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	caBefore, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := runCerts(dir, "203.0.113.10", false, func() (bool, bool) { return true, true }); err != nil {
		t.Fatalf("переиспользование: %v", err)
	}
	caAfter, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(caBefore) != string(caAfter) {
		t.Fatal("переиспользование переминтило корень (класс инцидента x509)")
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 6 {
		t.Fatalf("файлов = %d, want 6: %v", len(entries), entries)
	}
}
