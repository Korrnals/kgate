package client

// Тесты `kgate doctor` (v1.10.0): каждая проверка на сеам-моках, OK/FAIL и
// код выхода. Живой роутер не нужен — все внешние эффекты в doctorDeps.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"fmt"
	"kgate/internal/build"
	"kgate/internal/model"
	"net/http"
	"net/http/httptest"
)

func doctorTestConfig(t *testing.T) *model.Config {
	t.Helper()
	c := &model.Config{}
	c.Panel.Password = "pw" // панель включена
	// живой конфиг sing-box для серт-проверки: минимальный hy2-outbound
	cfg := filepath.Join(t.TempDir(), "sing-box-config.json")
	if err := os.WriteFile(cfg, []byte(`{"outbounds":[{"type":"hy2","server":"cdn.srwx.app","server_port":443,"tls":{"server_name":"cdn.srwx.app"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Daemon.SingBoxConfig = cfg
	return c
}

func notExistErr(path string) error {
	return fmt.Errorf("%s: %w", path, fs.ErrNotExist)
}

// routerPlatformDeps — живой роутер: юзерленд и ядро v6 на месте (фактура
// ADR-0002: ip6tables v1.4.21, Entware busybox).
func routerPlatformDeps() (procRead func(string) (string, error), binVersion func(string, ...string) (string, error), linkTarget func(string) (string, error)) {
	procRead = func(path string) (string, error) {
		if path == "/proc/net/ip6_tables_names" {
			return "filter\nnat\n", nil
		}
		return "", notExistErr(path)
	}
	binVersion = func(path string, args ...string) (string, error) {
		switch path {
		case "/opt/sbin/ip6tables":
			return "ip6tables v1.4.21 (legacy)", nil
		case "/opt/sbin/ip":
			return "iproute2, v5.10.0", nil
		}
		return "", notExistErr(path)
	}
	linkTarget = func(path string) (string, error) {
		if path == "/opt/sbin/ip" {
			return "/opt/sbin/ip", nil // не симлинк — EvalSymlinks вернул бы сам путь
		}
		return "", notExistErr(path)
	}
	return procRead, binVersion, linkTarget
}

func okDeps() doctorDeps {
	procRead, binVersion, linkTarget := routerPlatformDeps()
	return doctorDeps{
		daemonStatus: func() (string, error) { return build.Version, nil },
		ndmcShow: func(cmd string) (string, error) {
			if cmd == "show ip policy" {
				return "policy, name = VPN, description = t\npolicy, name = NO-VPN, description = d\n", nil
			}
			// running-config: привязки сходятся с пустой декларацией (нет policies/dns в конфиге)
			return "", nil
		},
		tunnelProbe: func(proxy string) (int, error) { return 204, nil },
		certProbe:   func(server, sni string) error { return nil },
		panelProbe:  func(url string) (int, error) { return 200, nil },
		procRead:    procRead,
		binVersion:  binVersion,
		linkTarget:  linkTarget,
	}
}

func doctorRun(t *testing.T, deps doctorDeps) (string, int) {
	t.Helper()
	var buf bytes.Buffer
	code := runDoctor(doctorTestConfig(t), deps, &buf)
	return buf.String(), code
}

func TestDoctor_AllOK(t *testing.T) {
	out, code := doctorRun(t, okDeps())
	if code != 0 {
		t.Fatalf("exit = %d, want 0:\n%s", code, out)
	}
	// kgate-010: единственный WARN — ip6t_REDIRECT ждёт окно M1; FAIL-строк нет
	if strings.Count(out, "FAIL") != 0 || !strings.Contains(out, "критичных проблем нет, предупреждений: 1") {
		t.Fatalf("expected all-OK table with single M1-pending WARN:\n%s", out)
	}
	if !strings.Contains(out, "--- TC-0 / платформа ---") || !strings.Contains(out, "ip6tables v1.4.21") {
		t.Fatalf("TC-0 platform block missing:\n%s", out)
	}
}

func TestDoctor_VersionMismatch(t *testing.T) {
	deps := okDeps()
	deps.daemonStatus = func() (string, error) { return "1.9.2", nil } // инцидент 16.11
	out, code := doctorRun(t, deps)
	if code != 1 {
		t.Fatalf("exit = %d, want 1:\n%s", code, out)
	}
	if !strings.Contains(out, "бинарник "+build.Version) || !strings.Contains(out, "демон 1.9.2") ||
		!strings.Contains(out, "S99kgate restart") {
		t.Fatalf("version mismatch not reported with restart hint:\n%s", out)
	}
}

func TestDoctor_DaemonDown(t *testing.T) {
	deps := okDeps()
	deps.daemonStatus = func() (string, error) { return "", errors.New("HTTP 000") }
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "FAIL") || !strings.Contains(out, "S99kgate status") {
		t.Fatalf("daemon-down check wrong (exit=%d):\n%s", code, out)
	}
}

func TestDoctor_SocksProbeFail(t *testing.T) {
	deps := okDeps()
	deps.tunnelProbe = func(proxy string) (int, error) { return 0, errors.New("connection refused") }
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "туннель") || !strings.Contains(out, "connection refused") {
		t.Fatalf("socks fail not surfaced:\n%s", out)
	}
}

func TestDoctor_SocksWrongStatus(t *testing.T) {
	deps := okDeps()
	deps.tunnelProbe = func(proxy string) (int, error) { return 200, nil } // не generate_204
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "ожидался 204") {
		t.Fatalf("non-204 egress must FAIL:\n%s", out)
	}
}

func TestDoctor_CertMismatch(t *testing.T) {
	deps := okDeps()
	deps.certProbe = func(server, sni string) error {
		return errors.New("x509: certificate is valid for example.com, not cdn.srwx.app")
	}
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "серт сервера") || !strings.Contains(out, "умрёт при следующем handle") {
		t.Fatalf("cert mismatch not warned:\n%s", out)
	}
}

func TestDoctor_PolicyDrift(t *testing.T) {
	deps := okDeps()
	c := doctorTestConfig(t)
	c.Policies.Segments = map[string]string{"Home": "VPN"}
	deps.ndmcShow = func(cmd string) (string, error) {
		if cmd == "show ip policy" {
			return "policy, name = VPN\n", nil // NO-VPN политика отсутствует
		}
		return "ip hotspot\n  policy Home NO-VPN\n", nil // живая привязка расходится
	}
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	if code != 1 || !strings.Contains(buf.String(), "политики (дрейф)") ||
		!strings.Contains(buf.String(), "kgate deploy") {
		t.Fatalf("policy drift not reported:\n%s", buf.String())
	}
}

func TestDoctor_DNSDrift(t *testing.T) {
	deps := okDeps()
	c := doctorTestConfig(t)
	c.DNS.Hosts = map[string]string{"nas.home.arpa": "192.168.1.60"}
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	if code != 1 || !strings.Contains(buf.String(), "dns.hosts (дрейф)") {
		t.Fatalf("dns drift not reported:\n%s", buf.String())
	}
}

func TestDoctor_PanelOffAndUp(t *testing.T) {
	c := doctorTestConfig(t)
	c.Panel.Password = "" // панель выключена = OK, не FAIL
	var buf bytes.Buffer
	if code := runDoctor(c, okDeps(), &buf); code != 0 || !strings.Contains(buf.String(), "выключена") {
		t.Fatalf("panel-off must be OK:\n%s", buf.String())
	}
}

func TestDoctor_PanelDown(t *testing.T) {
	deps := okDeps()
	deps.panelProbe = func(url string) (int, error) { return 0, errors.New("refused") }
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "панель") {
		t.Fatalf("panel-down must FAIL:\n%s", out)
	}
}

func TestServerEndpoint(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config.json"
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"outbounds":[{"type":"direct"},{"type":"hy2","server":"cdn.srwx.app","server_port":443,"tls":{"server_name":"cdn.srwx.app"}}]}`)
	server, sni, err := serverEndpoint(path)
	if err != nil || server != "cdn.srwx.app" || sni != "cdn.srwx.app" {
		t.Fatalf("serverEndpoint = (%q,%q,%v)", server, sni, err)
	}
	write(`{"outbounds":[{"type":"direct"}]}`)
	if _, _, err := serverEndpoint(path); err == nil {
		t.Fatal("config без tls.server_name должен давать ошибку")
	}
}

// Router-local fallback: mTLS-сёртов нет, но панель с паролем отвечает —
// версия демона должна приходить из /kgate/api/status (инцидент 16.11:
// doctor на роутере падал с «CA не найден» до этого fallback'а).
func TestPanelDaemonVersion_Fallback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kgate/login":
			if r.PostFormValue("password") != "pw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "kgate_panel", Value: "t"})
			w.WriteHeader(http.StatusSeeOther)
		case "/kgate/api/status":
			for _, ck := range r.Cookies() {
				if ck.Name == "kgate_panel" && ck.Value == "t" {
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, `{"version":"1.10.0","singbox":"running"}`)
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	v, err := panelDaemonVersion(srv.URL, "pw")
	if err != nil {
		t.Fatalf("panel fallback: %v", err)
	}
	if v != "1.10.0" {
		t.Fatalf("version = %q, want 1.10.0", v)
	}
	if _, err := panelDaemonVersion(srv.URL, "wrong"); err == nil {
		t.Fatal("неверный пароль должен давать ошибку")
	}
}

// ---- TC-0 / платформа (kgate-010, ADR-0002 п. 8) ----

// Вне роутера (нет /opt, нет /proc-файла) проверки TC-0 деградируют в WARN —
// doctor не падает и не валит exit-код (паттерн router-local fallback).
func TestDoctor_TC0_Degrade_NotRouter(t *testing.T) {
	deps := okDeps()
	deps.binVersion = func(path string, args ...string) (string, error) { return "", notExistErr(path) }
	deps.linkTarget = func(path string) (string, error) { return "", notExistErr(path) }
	deps.procRead = func(path string) (string, error) { return "", notExistErr(path) }
	out, code := doctorRun(t, deps)
	if code != 0 {
		t.Fatalf("вне роутера doctor должен деградировать без падения (exit=%d):\n%s", code, out)
	}
	if strings.Contains(out, "FAIL") {
		t.Fatalf("degrade вне роутера не должен давать FAIL:\n%s", out)
	}
	// ip6tables + ядро + ip — три WARN-деградации, плюс постоянная пометка REDIRECT
	warnN := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "WARN") {
			warnN++
		}
	}
	if warnN != 4 {
		t.Fatalf("WARN rows = %d, want 4:\n%s", warnN, out)
	}
	if !strings.Contains(out, "не роутер или Entware") {
		t.Fatalf("degrade-текст без объяснения:\n%s", out)
	}
	if !strings.Contains(out, "требуется окно M1") {
		t.Fatalf("ip6t_REDIRECT pending note missing:\n%s", out)
	}
}

// Ядерные таблицы без filter — FAIL с вербальным вердиктом и подсказкой про
// пустость дампа (ровно сценарий ADR-0002 п. 8).
func TestDoctor_TC0_KernelNoFilter_FAIL(t *testing.T) {
	deps := okDeps()
	deps.procRead = func(string) (string, error) { return "nat\n", nil } // filter не загружен
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "юзерленд есть, ядро filter/nat: нет") ||
		!strings.Contains(out, "нет filter") || !strings.Contains(out, "пустость дампа") {
		t.Fatalf("kernel-without-filter must FAIL with verbal verdict (exit=%d):\n%s", code, out)
	}
}

// Роутер с юзерлендом, но без /proc/net/ip6_tables_names — модуль ip6_tables
// не загружен: FAIL (это НЕ degrade: механизм отсутствует).
func TestDoctor_TC0_KernelFileMissing_OnRouter_FAIL(t *testing.T) {
	deps := okDeps()
	deps.procRead = func(string) (string, error) { return "", notExistErr("/proc/net/ip6_tables_names") }
	out, code := doctorRun(t, deps)
	if code != 1 || !strings.Contains(out, "ядро filter/nat: нет") || !strings.Contains(out, "ip6_tables не загружен") {
		t.Fatalf("missing ip6_tables_names on a router must FAIL (exit=%d):\n%s", code, out)
	}
}

// /opt/sbin/ip указывает вне /opt — системный busybox, не Entware: WARN со
// сравнением путей (ADR-0002 п. 8 TC-0c).
func TestDoctor_TC0_IPSystemBusybox_WARN(t *testing.T) {
	deps := okDeps()
	deps.linkTarget = func(string) (string, error) { return "/bin/busybox", nil }
	out, code := doctorRun(t, deps)
	if code != 0 || !strings.Contains(out, "ВНЕ /opt") || !strings.Contains(out, "/bin/busybox") {
		t.Fatalf("system busybox must WARN with path evidence (exit=%d):\n%s", code, out)
	}
}

// Entware-busybox: /opt/sbin/ip → /opt/bin/busybox, версию applet по -V не
// отдаёт — берём первую строку самого busybox (фактура ADR-0002: busybox 1.37).
func TestDoctor_TC0_IPEntwareBusybox_OK(t *testing.T) {
	deps := okDeps()
	deps.linkTarget = func(string) (string, error) { return "/opt/bin/busybox", nil }
	deps.binVersion = func(path string, args ...string) (string, error) {
		switch {
		case path == "/opt/sbin/ip6tables":
			return "ip6tables v1.4.21 (legacy)", nil
		case path == "/opt/sbin/ip" && len(args) > 0 && args[0] == "-V":
			return "", nil // busybox-ip -V не понимает — пустой вывод
		case path == "/opt/bin/busybox":
			return "BusyBox v1.37.0 (2024-01-01) built-in shell (ash)\nusage: ...", nil
		}
		return "", notExistErr(path)
	}
	out, code := doctorRun(t, deps)
	if code != 0 || !strings.Contains(out, "→ /opt/bin/busybox: BusyBox v1.37.0") {
		t.Fatalf("Entware busybox version must be reported (exit=%d):\n%s", code, out)
	}
}

// Вывод doctor парсится: каждая строка данных — OK|WARN|FAIL + имя + деталь;
// имена уникальны; exit-код согласован с числом FAIL.
func TestDoctor_OutputParses(t *testing.T) {
	out, code := doctorRun(t, okDeps())
	rowRE := regexp.MustCompile(`^(OK|WARN|FAIL)\s+(\S[^\s]*(?: [^\s]+)*?)\s{2,}`)
	failN, names, inTC0, inDNS := 0, map[string]bool{}, false, false
	for _, line := range strings.Split(out, "\n") {
		if line == "--- TC-0 / платформа ---" {
			inTC0 = true
			continue
		}
		if line == "--- DNS / резолверы ---" {
			inDNS = true
			continue
		}
		m := rowRE.FindStringSubmatch(line)
		if m == nil {
			continue // шапка, подсказки, итог
		}
		if names[m[2]] {
			t.Fatalf("дублирующееся имя проверки: %q", m[2])
		}
		names[m[2]] = true
		if m[1] == "FAIL" {
			failN++
		}
	}
	// зелёный прогон: 6 базовых + 1 dns (легаси unmanaged) + 4 TC-0 = 11 строк
	if len(names) != 11 {
		t.Fatalf("parsed %d check rows, want 11:\n%s", len(names), out)
	}
	if !names["dns: upstreams"] || !names["ip6tables"] || !names["ядро v6"] || !names["ip6t_REDIRECT"] || !names["ip (Entware)"] {
		t.Fatalf("dns/TC-0 rows not parsed as names:\n%s", out)
	}
	if inTC0 != true || inDNS != true || failN != 0 || code != 0 {
		t.Fatalf("green run: failN=%d code=%d (want 0/0), headers tc0/dns seen=%v/%v:\n%s", failN, code, inTC0, inDNS, out)
	}
}
