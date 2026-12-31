package client

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// wave-1 C3: apiAssertOK must exit 1 on HTTP >=400 (previously the client
// printed the error body and exited 0 — scripts saw success on failure).
// os.Exit is untestable in-process → subprocess pattern.
func TestApiAssertOK_Non4xxExitCode(t *testing.T) {
	if os.Getenv("KGATE_TEST_API_ASSERT") == "1" {
		apiAssertOK(500, []byte("ndmc: system failed"))
		return // must have exited
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestApiAssertOK_Non4xxExitCode")
	cmd.Env = append(os.Environ(), "KGATE_TEST_API_ASSERT=1")
	err := cmd.Run()
	if err == nil {
		t.Fatal("apiAssertOK(500, …) должен завершать процесс с ненулевым кодом, а не печатать и продолжать")
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("want exit status 1, got: %v", err)
	}
}

func TestApiAssertOK_OKPassthrough(t *testing.T) {
	b := apiAssertOK(200, []byte(`{"ok":true}`))
	if string(b) != `{"ok":true}` {
		t.Fatalf("body = %q", string(b))
	}
}

// per-device RU-EXIT v1.18.8 (P3-1 ревью): статус несёт opt-in список —
// непустой рендерится с числом и именами, пустой — видимой констатацией
// без аларма (легальное состояние по умолчанию).
func TestFormatRU_ExitDevices(t *testing.T) {
	nonEmpty := formatRU([]byte(`{"mode":"on","exit_devices":["abyss","phone"]}`))
	// H7 (v1.19.8, п.2) ре-пин: имена — построчно (один объект = одна
	// строка), comma-join простыня запрещена; усиление против старой формы.
	if !strings.Contains(nonEmpty, "2 устройств") ||
		!strings.Contains(nonEmpty, "\n            abyss\n            phone") ||
		strings.Contains(nonEmpty, "abyss, phone") {
		t.Fatalf("непустой список не отрендерился построчно: %q", nonEmpty)
	}
	empty := formatRU([]byte(`{"mode":"on","exit_devices":[]}`))
	if !strings.Contains(empty, "список устройств пуст") || !strings.Contains(empty, "все устройства RU напрямую") {
		t.Fatalf("пустой список не виден в статусе: %s", empty)
	}
	// поле нет (легаси-демон) — строка не появляется вовсе
	legacy := formatRU([]byte(`{"mode":"off"}`))
	if strings.Contains(legacy, "ru-exit:") {
		t.Fatalf("легаси-ответ не должен рендерить строку списка: %s", legacy)
	}
}
