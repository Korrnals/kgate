package client

// verify_d1fix_v1196_test — verify против fake-демона (аудит контрактов
// 1.19.6 P2): HTTP 500 раньше печатался как обычный отчёт при rc=0
// (скрипты видели успех на отказе). os.Exit непроверяем in-process →
// subprocess-паттерн; mTLS-fake — oscTLSServer (health_snapshot_test.go).

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestVerify_HTTP500_LoudExit — daemon 500: rc≠0 с громким FAIL, и БЕЗ
// заголовка отчёта (apiAssertOK стоит до pretty-рендера), socks-этап не
// стартует.
func TestVerify_HTTP500_LoudExit(t *testing.T) {
	if os.Getenv("KGATE_TEST_VERIFY_500") == "1" {
		c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/verify" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			http.Error(w, "supervisor: ndm недоступен", http.StatusInternalServerError)
		}))
		Verify(c)
		return // must have exited
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestVerify_HTTP500_LoudExit")
	cmd.Env = append(os.Environ(), "KGATE_TEST_VERIFY_500=1")
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		t.Fatalf("verify при HTTP 500 обязан rc≠0; stdout: %s", out.String())
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("want exit status 1, got: %v", err)
	}
	if strings.Contains(out.String(), "=== verify daemon") {
		t.Fatalf("500 обязан ломать процесс ДО pretty-рендера отчёта; stdout: %s", out.String())
	}
	if !strings.Contains(out.String(), "HTTP 500") || !strings.Contains(out.String(), "supervisor: ndm недоступен") {
		t.Fatalf("громкое сообщение об отказе не дошло до stdout: %s", out.String())
	}
}

// TestVerify_200_ReportRendered — daemon 200: отчёт (заголовок + тело)
// рендерится как раньше, новый assert ничего не съел. rc в fake-среде будет
// 1 — socks-этап (настоящий SOCKS5→api.ipify.org) в тесте недостижим и
// фейлит процесс ПОСЛЕ отчёта: тест пинит только порядок «отчёт напечатан».
func TestVerify_200_ReportRendered(t *testing.T) {
	if os.Getenv("KGATE_TEST_VERIFY_200") == "1" {
		c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/verify" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = io.WriteString(w, `{"status":"up","supervisor":{"checked":3,"restarted":0}}`)
		}))
		Verify(c)
		return // socks-этап фейлит (fake-среда без SOCKS5) — уже после отчёта
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestVerify_200_ReportRendered")
	cmd.Env = append(os.Environ(), "KGATE_TEST_VERIFY_200=1")
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run() // rc не пиним: socks-этап в fake-среде rc≠0 по определению
	if !strings.Contains(out.String(), "=== verify daemon (mTLS 200") ||
		!strings.Contains(out.String(), "supervisor:") {
		t.Fatalf("отчёт 200 не отрендерился (или порван assert'ом): %s", out.String())
	}
}
