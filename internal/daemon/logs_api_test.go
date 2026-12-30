package daemon

// logs_api_test — C4b (вишлист №10): тело GET /api/v1/logs — легаси-байты
// без параметров, выбор sink'ов/lines, follow-протокол offset+X-Kgate-Log-Size.

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"kgate/internal/model"
)

// testCfgWithLog — минимальный конфиг пробы follow-заголовка (проба P1 аудита
// 1.19.6, logs_follow_header_probe_test.go): Daemon.Log = log, mgr == nil —
// shp идёт реальной shell, sink-путь берётся из поля конфига.
func testCfgWithLog(t *testing.T, log string) *model.Config {
	t.Helper()
	cfg := &model.Config{}
	cfg.Daemon.Log = log
	return cfg
}

// logsTestDaemon — демон с тремя temp-sink'ами (kgate/singbox/boot).
func logsTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	dir := t.TempDir()
	mk := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	d, _ := testDaemon(t, "203.0.113.10")
	d.cfg.Daemon.Log = mk("kgate.log", "kgate line 1\nkgate line 2\nkgate line 3\n")
	d.cfg.Daemon.SingBoxLog = mk("singbox.log", "\x1b[31msing ERROR[00001] conn a\x1b[0m\nsing line 2\nsing line 3\n")
	mk("kgate-boot.log", "boot line 1\nboot line 2\n") // путь boot = дериват Replace
	return d
}

// TestLogsAPI_LegacyBytes — без параметров прежний вывод байт-в-байт:
// tail -40 kgate.log; '--- boot ---'; tail -10 boot (панель/старые клиенты
// не видят разницы).
func TestLogsAPI_LegacyBytes(t *testing.T) {
	d := logsTestDaemon(t)
	want := sh("tail -40 " + strconv.Quote(d.cfg.Daemon.Log) + "; echo '--- boot ---'; tail -10 " + strconv.Quote(strings.Replace(d.cfg.Daemon.Log, "kgate.log", "kgate-boot.log", 1)))
	got := d.logsAPI(url.Values{}, http.Header{})
	if got != want {
		t.Fatalf("легаси-байты разошлись:\n got: %q\nwant: %q", got, want)
	}
	if !strings.Contains(got, "--- boot ---") {
		t.Fatalf("легаси потерял boot-секцию: %q", got)
	}
}

// TestLogsAPI_Sinks — file=all (три секции с заголовками), file=singbox
// (одна секция), lines=1 (хвост по одному), файл-нет — честная констатация.
func TestLogsAPI_Sinks(t *testing.T) {
	d := logsTestDaemon(t)
	hdr := http.Header{}

	all := d.logsAPI(url.Values{"file": {"all"}, "lines": {"1"}}, hdr)
	for _, want := range []string{"=== kgate (", "=== singbox (", "=== boot (", "kgate line 3", "sing line 3", "boot line 2"} {
		if !strings.Contains(all, want) {
			t.Fatalf("file=all потерял %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "kgate line 1") {
		t.Fatalf("lines=1 не обрезал хвост:\n%s", all)
	}

	sb := d.logsAPI(url.Values{"file": {"singbox"}, "lines": {"50"}}, hdr)
	if !strings.Contains(sb, "=== singbox (") || strings.Contains(sb, "=== kgate (") {
		t.Fatalf("file=singbox одиночный не тот:\n%s", sb)
	}
	// ANSI жив в теле (чистка — клиентская дисциплина, демон отдаёт сырьё)
	if !strings.Contains(sb, "\x1b[31m") {
		t.Fatalf("демон зачистил ANSI (контракт: сырьё): %q", sb)
	}

	// singbox путь из procManager (proc[0].logfile) — same as cfg поле
	if p := d.logsSinkPath(); p != d.cfg.Daemon.SingBoxLog {
		t.Fatalf("logsSinkPath = %s, ждали %s", p, d.cfg.Daemon.SingBoxLog)
	}

	// файл отсутствует — honest-констатация, не ошибка
	d2 := logsTestDaemon(t)
	os.Remove(d2.cfg.Daemon.Log)
	out := d2.logsAPI(url.Values{"file": {"kgate"}, "lines": {"5"}}, hdr)
	if !strings.Contains(out, "файла нет") {
		t.Fatalf("отсутствующий файл: %q", out)
	}

	// неизвестный sink — честный отказ внутри тела
	out = d.logsAPI(url.Values{"file": {"nginx"}, "lines": {"5"}}, hdr)
	if !strings.Contains(out, "неизвестный sink") {
		t.Fatalf("неизвестный sink: %q", out)
	}
}

// TestLogsAPI_FollowProtocol — offset-дельта: пустое тело при offset==size,
// хвост-байты при offset<size, размер в X-Kgate-Log-Size.
func TestLogsAPI_FollowProtocol(t *testing.T) {
	d := logsTestDaemon(t)
	hdr := http.Header{}
	q := url.Values{"file": {"kgate"}, "lines": {"40"}}

	// первый опрос (без offset): размер ОБЯЗАН прийти — контракт 1.19.6 (находка
	// P1 аудита, карточка a9903148): первый poll follow шлёт file=&lines= без
	// offset, читатель (opsview.go logsFollow) сразу требует заголовок; старое
	// ожидание «без offset заголовка нет» молча деградировало follow в one-shot.
	d.logsAPI(q, hdr)
	if hdr.Get("X-Kgate-Log-Size") != "39" {
		t.Fatalf("первый опрос без offset не нёс X-Kgate-Log-Size: %q", hdr.Get("X-Kgate-Log-Size"))
	}

	// размер файла = len("kgate line 1\nkgate line 2\nkgate line 3\n") = 39
	const size = 39
	hdr = http.Header{}
	tail := d.logsAPI(url.Values{"file": {"kgate"}, "offset": {"13"}}, hdr)
	if got := hdr.Get("X-Kgate-Log-Size"); got != "39" {
		t.Fatalf("X-Kgate-Log-Size = %q, ждали %d", got, size)
	}
	if !strings.Contains(tail, "kgate line 2\nkgate line 3") || strings.Contains(tail, "kgate line 1") {
		t.Fatalf("offset=13: %q", tail)
	}

	// offset == size: новых байт нет — пустое тело
	hdr = http.Header{}
	if got := d.logsAPI(url.Values{"file": {"kgate"}, "offset": {"39"}}, hdr); got != "" {
		t.Fatalf("offset==size вернул %q", got)
	}

	// offset > size (ротация/усечение потеряла байты): tail -c за EOF —
	// пустое тело, размер в заголовке честный (следующий опрос по нему)
	hdr = http.Header{}
	got := d.logsAPI(url.Values{"file": {"kgate"}, "offset": {"100"}}, hdr)
	if got != "" {
		t.Fatalf("offset>size вернул %q, ждали пустое тело", got)
	}
	if h := hdr.Get("X-Kgate-Log-Size"); h != "39" {
		t.Fatalf("offset>size: X-Kgate-Log-Size = %q", h)
	}
}
