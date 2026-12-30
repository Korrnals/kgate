package client

// doctor_loghygiene_test — приёмка G5-2 (волна G, нога D) на проекции
// `kgate doctor`: хвост singbox.log классифицируется (expected-blocked vs
// actionable), вердикт — loud-строкой-сводкой вместо стены. Read-only:
// только шов fileTail, сырой лог не трогается.

import (
	"bytes"
	"strings"
	"testing"
)

// sbWall — поле v1.19.6: 2 expected-blocked timeout (direct-ru) + 1 реальный
// сбой + INFO-строки.
const sbWall = `ERROR dial direct-ru 93.158.177.1:443 timeout
ERROR dial direct-ru 93.158.177.9:443 i/o timeout
ERROR dns: exchange DoH[1.1.1.1]: unexpected status 503
INFO connection closed
`

func TestDoctor_SingboxLogClassification(t *testing.T) {
	deps := okDeps()
	deps.fileTail = func(path string, maxBytes int64) (string, error) {
		if path != "/opt/var/log/singbox.log" {
			return "", notExistErr(path)
		}
		return sbWall, nil
	}
	c := doctorTestConfig(t)
	c.Daemon.SingBoxLog = "/opt/var/log/singbox.log"
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	out := buf.String()
	if !strings.Contains(out, "--- Гигиена логов ---") {
		t.Fatalf("секция гигиена логов не отрендерилась:\n%s", out)
	}
	if !strings.Contains(out, "singbox: 2 expected-blocked timeout, 1 actionable") {
		t.Fatalf("сводка не в контрактуемом формате:\n%s", out)
	}
	if !strings.Contains(out, "FAIL") || code == 0 {
		t.Fatalf("actionable>0 обязан валить exit-код доктора: code=%d\n%s", code, out)
	}
	// remedy-подсказка на месте
	if !strings.Contains(out, "kgate logs singbox") {
		t.Fatalf("нет remedy-строки: %s", out)
	}
}

func TestDoctor_SingboxLogExpectedOnlyGreen(t *testing.T) {
	deps := okDeps()
	deps.fileTail = func(path string, maxBytes int64) (string, error) {
		return "ERROR dial direct-ru 93.158.177.1:443 timeout\nINFO box started\n", nil
	}
	c := doctorTestConfig(t)
	c.Daemon.SingBoxLog = "/opt/var/log/singbox.log"
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	out := buf.String()
	if !strings.Contains(out, "singbox: 1 expected-blocked timeout, 0 actionable") {
		t.Fatalf("нет зелёной сводки при чистом шуме:\n%s", out)
	}
	// шум провайдерских блокировок НЕ валит вердикт и НЕ добавляет WARN
	if strings.Contains(out, "FAIL") || code != 0 {
		t.Fatalf("expected-blocked не смеет краснить: code=%d\n%s", code, out)
	}
}

func TestDoctor_SingboxLogMissingWarns(t *testing.T) {
	deps := okDeps()
	deps.fileTail = func(path string, maxBytes int64) (string, error) {
		return "", notExistErr(path)
	}
	c := doctorTestConfig(t)
	c.Daemon.SingBoxLog = "/opt/var/log/singbox.log"
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	out := buf.String()
	if !strings.Contains(out, "singbox-лог") || !strings.Contains(out, "(!)") || code != 0 {
		t.Fatalf("вне роутера/до первого лога — WARN, не FAIL: code=%d\n%s", code, out)
	}
}

// nil-шов (старые тестовые контуры) — проверка пропускается молча:
// прежние golden-ассерты доктора (count WARN/FAIL) не сдвигаются.
func TestDoctor_SingboxLogNoSeamSkips(t *testing.T) {
	out, code := doctorRun(t, okDeps())
	if strings.Contains(out, "Гигиена логов") || strings.Contains(out, "singbox-лог") {
		t.Fatalf("проверка вылезла без шва fileTail:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("code=%d, want 0 (okDeps зелёный мир)", code)
	}
}
