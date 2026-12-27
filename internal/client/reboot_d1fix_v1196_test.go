package client

// reboot_d1fix_v1196_test — клиент reboot против fake-демона (аудит
// контрактов 1.19.6 P2): 500 при ndmc-отказе → громкий FAIL и rc≠0
// (раньше тело печаталось и rc был 0 — ложное «принято»); 200 → зелёный
// путь; connection refused → честное «команда НЕ принята» (отличать от
// обрыва уже начавшегося ребута); обрыв начавшегося ответа → «команда
// принята» (единственная ветка успеха на transport-error). os.Exit
// непроверяем in-process → subprocess-паттерн (прецедент
// TestApiAssertOK_Non4xxExitCode); mTLS-fake — oscTLSServer
// (health_snapshot_test.go, дисциплина демона).

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestReboot_HTTP500_LoudExit — daemon 500: процесс обязан выйти с rc≠0,
// на stdout — громкий FAIL с кодом и телом отказа.
func TestReboot_HTTP500_LoudExit(t *testing.T) {
	if os.Getenv("KGATE_TEST_REBOOT_500") == "1" {
		c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/reboot" || r.Method != "POST" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			http.Error(w, "ndmc отклонил reboot: ERR(...): system failed [0x44023005]", http.StatusInternalServerError)
		}))
		Reboot(c)
		return // must have exited
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestReboot_HTTP500_LoudExit")
	cmd.Env = append(os.Environ(), "KGATE_TEST_REBOOT_500=1")
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		t.Fatalf("reboot при HTTP 500 обязан завершать процесс rc≠0; stdout: %s", out.String())
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("want exit status 1, got: %v", err)
	}
	if !strings.Contains(out.String(), "HTTP 500") || !strings.Contains(out.String(), "ndmc отклонил reboot") {
		t.Fatalf("громкое сообщение об отказе не дошло до stdout: %s", out.String())
	}
}

// TestReboot_200_GreenPath — daemon 200: сообщение с телом ответа, процесс
// жив (exit не вызывается).
func TestReboot_200_GreenPath(t *testing.T) {
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/reboot" || r.Method != "POST" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"ndmc":"[E] May  1 10:00:00 ndhcpc: done"}`)
	}))
	old := os.Stdout
	rpipe, wpipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wpipe
	Reboot(c)
	os.Stdout = old
	_ = wpipe.Close()
	buf, _ := io.ReadAll(rpipe)
	if got := string(buf); !strings.Contains(got, "ndmc") {
		t.Fatalf("зелёный путь потерял тело ответа: %q", got)
	}
}

// TestReboot_Refused_LoudNotAccepted — connection refused: команда ДО демона
// не дошла, «принята» была бы ложью → громкий FAIL rc≠0.
func TestReboot_Refused_LoudNotAccepted(t *testing.T) {
	if os.Getenv("KGATE_TEST_REBOOT_REFUSED") == "1" {
		// закрытый порт: слушатель поднимается и сразу закрывается —
		// connect получает ECONNREFUSED, TLS-рукопожатия не будет
		l, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Skipf("нет свободного порта: %v", lerr)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		c.Host = "127.0.0.1"
		c.API.Port = port
		Reboot(c)
		return // must have exited
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestReboot_Refused_LoudNotAccepted")
	cmd.Env = append(os.Environ(), "KGATE_TEST_REBOOT_REFUSED=1")
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		t.Fatalf("connection refused обязан rc≠0 с «команда НЕ принята»; stdout: %s", out.String())
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("want exit status 1, got: %v", err)
	}
	if !strings.Contains(out.String(), "НЕ принята") {
		t.Fatalf("честное «НЕ принята» не дошло до stdout: %s", out.String())
	}
}

// TestReboot_DropMidResponse_Accepted — обрыв УЖЕ начавшегося ответа:
// демон успел стартовать ответ и ушёл вместе с ndm (тело не дочитано) →
// транспортная ошибка, НЕ ECONNREFUSED → «команда принята». Единственная
// ветка, объявляющая успех на transport-error (аудит контрактов 1.19.6
// P2: были покрыты refused/500/200, drop не был). Hijack: заголовки
// целиком + усечённое тело (Content-Length обещает больше, чем написано)
// → клиент ловит «тело ответа не дочитано», а не refused. Процесс жив
// (exit не вызывается — in-process паттерн TestReboot_200_GreenPath;
// регрессия ветки в fatal уронила бы тест-бинарь).
func TestReboot_DropMidResponse_Accepted(t *testing.T) {
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/reboot" || r.Method != "POST" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			http.Error(w, "hijack: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"partial")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	old := os.Stdout
	rpipe, wpipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wpipe
	Reboot(c)
	os.Stdout = old
	_ = wpipe.Close()
	buf, _ := io.ReadAll(rpipe)
	got := string(buf)
	if !strings.Contains(got, "команда принята") {
		t.Fatalf("обрыв начавшегося ответа обязан печатать «команда принята»: %q", got)
	}
	if strings.Contains(got, "НЕ принята") || strings.Contains(got, "FAIL") {
		t.Fatalf("обрыв классифицирован как refused/фатал — семантика ветки сломана: %q", got)
	}
}
