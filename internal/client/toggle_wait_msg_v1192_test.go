package client

// toggle_wait_msg_v1192_test.go — К5-hardening п.12 (quality F9/design F9):
// toggle-клиент ветвит транспорт-отказ и таймаут окна круга — два РАЗНЫХ
// совета оператору. Пин на обе ветки (чистая функция toggleWaitMessage;
// call-site в Toggle — две строки).

import (
	"errors"
	"strings"
	"testing"
)

func TestToggleWaitMessage_RefusedVsTimeout(t *testing.T) {
	refused := toggleWaitMessage(errors.New(`Post "https://192.0.2.10:1443/api/v1/toggle": dial tcp 192.0.2.10:1443: connect: connection refused`))
	for _, want := range []string{"демон недоступен", "жив ли S99kgate", "/opt/etc/init.d/S99kgate start"} {
		if !strings.Contains(refused, want) {
			t.Fatalf("ветка connection refused обязана советовать живость S99kgate (%q):\n%s", want, refused)
		}
	}
	if strings.Contains(refused, "running") {
		t.Fatalf("ветка refused не должна звать в статус за running (демона нет):\n%s", refused)
	}

	timeout := toggleWaitMessage(errors.New(`Post "https://192.0.2.10:1443/api/v1/toggle": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`))
	for _, want := range []string{"kgate status поле osc", `osc="running"`, "до ~12 мин"} {
		if !strings.Contains(timeout, want) {
			t.Fatalf("ветка таймаута окна обязана вести в статус за running-полем (п.4) (%q):\n%s", want, timeout)
		}
	}
	if strings.Contains(timeout, "S99kgate") {
		t.Fatalf("ветка таймаута не должна советовать рестарт (круг мог идти):\n%s", timeout)
	}

	// прочие транспорт-ошибки (TLS/нет маршрута) — та же нога, что таймаут:
	// вердикт неизвестен ≠ успех, в статус
	other := toggleWaitMessage(errors.New(`dial tcp: i/o timeout`))
	if !strings.Contains(other, "kgate status поле osc") {
		t.Fatalf("прочие ошибки обязаны вести в статус:\n%s", other)
	}
}
