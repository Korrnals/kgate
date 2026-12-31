//go:build linux

package update

// verify_linux_test.go — реальность сеама verifyNewBinary без подмены:
// на linux-машине «новый бинарь» эмулируется shell-скриптом, печатающим
// строку `kgate version` ровно вprod-формате (internal/cli/cli.go:629).
// Классы: успех; другая версия (role-mix/mislabel — ред-флаг); неисполняемый
// файл; чужой интерпретатор (аналог exec format error на кросс-арх).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeBin(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyNewBinaryReal(t *testing.T) {
	dir := t.TempDir()

	ok := writeFakeBin(t, dir, "kgate-ok", "#!/bin/sh\necho 'kgate 1.2.0 (serve + mTLS client + deployer)'\n")
	if err := verifyNewBinary(ok, "v1.2.0"); err != nil {
		t.Fatalf("совпадающая версия не должна падать: %v", err)
	}

	wrong := writeFakeBin(t, dir, "kgate-wrong", "#!/bin/sh\necho 'kgate 9.9.9 (serve + mTLS client + deployer)'\n")
	if err := verifyNewBinary(wrong, "v1.2.0"); err == nil || !strings.Contains(err.Error(), "ожидалось") {
		t.Fatalf("чужая версия обязана краснеть: %v", err)
	}

	noExec := filepath.Join(dir, "kgate-noexec")
	if err := os.WriteFile(noExec, []byte("#!/bin/sh\necho x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyNewBinary(noExec, "v1.2.0"); err == nil {
		t.Fatal("неисполняемый файл обязан давать отказ (pre-swap позиция)")
	}

	bad := writeFakeBin(t, dir, "kgate-bad", "#!/nonexistent-interp-kgate-test\necho x\n")
	if err := verifyNewBinary(bad, "v1.2.0"); err == nil {
		t.Fatal("незапускаемый бинарь (класс exec format error) обязан давать отказ")
	}
}
