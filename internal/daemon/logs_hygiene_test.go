package daemon

// logs_hygiene_test — приёмка G5-2 (волна G, нога D): классификация
// ERROR-стены singbox.log на НАШЕЙ проекции (`kgate logs` / панель).
// Контракт: хвост отдаётся сырьём без изменений (ANSI живое, сырой лог вне
// нашего файла), под ним — одна loud-строка-сводка «singbox: N
// expected-blocked timeout, M actionable»; при нуле ERROR — без строки
// (шум не лечим шумом); follow-дельта (offset>0) — побайтно, без сводки;
// панельный raw-download (download=1) — побайтный слепок без сводки
// (побайтность двух последних путей запинена ниже — оговорка 2
// лидер-подписи ноги D; структурная гарантия была — return дельты в
// logsAPI до цикла сводок и download-гейт в logsHandler, теста не было).

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// sbWallLog — полевой ландшафт v1.19.6: два expected-blocked timeout + один
// реальный сбой + INFO-строки (ANSI-шум движка на месте).
const sbWallLog = "\x1b[31mERROR\x1b[0m dial direct-ru 93.158.177.1:443 timeout\n" +
	"ERROR dial direct-ru 93.158.177.9:443 i/o timeout\n" +
	"ERROR dns: exchange DoH[1.1.1.1]: unexpected status 503\n" +
	"INFO connection closed\n"

func sbDaemon(t *testing.T, body string) *Daemon {
	t.Helper()
	d, _ := testDaemon(t, "203.0.113.10")
	p := filepath.Join(t.TempDir(), "singbox.log")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	d.cfg.Daemon.SingBoxLog = p
	return d
}

func TestLogsAPI_SingboxSummary(t *testing.T) {
	d := sbDaemon(t, sbWallLog)
	out := d.logsAPI(url.Values{"file": {"singbox"}, "lines": {"50"}}, http.Header{})
	want := "singbox: 2 expected-blocked timeout, 1 actionable"
	if !strings.Contains(out, want) {
		t.Fatalf("нет сводки %q в выводе:\n%s", want, out)
	}
	// сырьё не тронуто: ANSI и обе direct-ru строки на месте, порядок тот же
	for _, raw := range []string{"\x1b[31mERROR\x1b[0m dial direct-ru 93.158.177.1:443 timeout", "unexpected status 503"} {
		if !strings.Contains(out, raw) {
			t.Fatalf("проекция зачистила/переписала сырой лог, потеряно %q:\n%s", raw, out)
		}
	}
	// сводка — одна строка после хвоста
	iFirst := strings.Index(out, "ERROR dns: exchange")
	iSum := strings.Index(out, want)
	if iSum < 0 || iSum < iFirst {
		t.Fatalf("сводка встала над хвостом (должна быть под): %s", out)
	}
	if strings.Count(out, "expected-blocked") != 1 {
		t.Fatalf("сводка не единственная: %s", out)
	}
}

func TestLogsAPI_SingboxQuietNoSummary(t *testing.T) {
	d := sbDaemon(t, "INFO box started\nINFO listening 127.0.0.1:1080\n")
	out := d.logsAPI(url.Values{"file": {"singbox"}, "lines": {"50"}}, http.Header{})
	if strings.Contains(out, "expected-blocked") {
		t.Fatalf("сводка при нуле ERROR не нужна (шум не лечим шумом):\n%s", out)
	}
	if !strings.Contains(out, "INFO box started") {
		t.Fatalf("тихий хвост потерялся: %s", out)
	}
}

// Follow-дельта singbox-источника (offset>0) — побайтно и БЕЗ сводки: тело
// обязано равняться байтам файла от offset (с точностью до established
// whitespace-trim шва sh; срез строки не на границе — доказательство
// байтовой, а не построчной семантики), сводка G5-2 в дельту не попадает,
// X-Kgate-Log-Size несёт размер файла. Контроль нетривиальности: тот же
// фикстур на offset=0 сводку даёт — иначе «дельта без сводки» была бы
// вакуумной зелёной (урок helpdiff).
func TestLogsAPI_SingboxFollowDeltaByteIdentity(t *testing.T) {
	raw := sbWallLog
	d := sbDaemon(t, raw)
	idx := strings.Index(raw, "93.158.177.9") // НЕ граница строки
	suffix := raw[idx:]

	hdr0 := http.Header{}
	base := d.logsAPI(url.Values{"file": {"singbox"}, "lines": {"50"}}, hdr0)
	if !strings.Contains(base, "expected-blocked") {
		t.Fatalf("контроль: базовая проекция того же фикстура не несёт сводку — фикстур рассогласован с классификацией, ассерт дельты вакуумен:\n%s", base)
	}
	if got := hdr0.Get("X-Kgate-Log-Size"); got != strconv.Itoa(len(raw)) {
		t.Fatalf("базовый poll X-Kgate-Log-Size = %q, want %d", got, len(raw))
	}

	hdr := http.Header{}
	got := d.logsAPI(url.Values{"file": {"singbox"}, "offset": {strconv.Itoa(idx)}}, hdr)
	if want := strings.TrimSpace(suffix); got != want {
		t.Fatalf("follow-дельта не побайтна (rewritten/добавки):\ngot  %q\nwant %q", got, want)
	}
	if strings.Contains(got, "expected-blocked") || strings.Contains(got, "классификация kgate") {
		t.Fatalf("сводка попала в follow-дельту — клиент получит мусор в потоке побайтного хвоста:\n%s", got)
	}
	if got := hdr.Get("X-Kgate-Log-Size"); got != strconv.Itoa(len(raw)) {
		t.Fatalf("дельта X-Kgate-Log-Size = %q, want размер файла %d", got, len(raw))
	}
}

// Панельный raw-download (download=1) — побайтный слепок сырого лога:
// ANSI не вычищен, сводка не добавлена; Content-Disposition на месте.
// Контроль ветвления: экранная проекция того же фикстура сводку несёт
// (иначе «download без сводки» — вакуумная зелёная).
func TestPanelLogs_SingboxDownloadByteIdentity(t *testing.T) {
	d := newPanelTestDaemon(t)
	p := filepath.Join(t.TempDir(), "singbox.log")
	if err := os.WriteFile(p, []byte(sbWallLog), 0o644); err != nil {
		t.Fatal(err)
	}
	d.cfg.Daemon.SingBoxLog = p
	srv := newPanelServer(d)
	var tok string
	for _, c := range panelLogin(srv, "test-pw").Result().Cookies() {
		if c.Name == cookieName {
			tok = c.Value
		}
	}
	if tok == "" {
		t.Fatal("login не выдал сессионный cookie")
	}
	rec := panelGet(srv, "/kgate/api/logs?src=singbox&tail=200", tok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "expected-blocked") {
		t.Fatalf("контроль: экранный сингбокс-лог = %d без сводки — download-гейт сломал видимую ветку:\n%s", rec.Code, rec.Body.String())
	}
	rec = panelGet(srv, "/kgate/api/logs?src=singbox&download=1", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("download = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	// tailLines join-ит строки без завершающего перевода — побайтность
	// пиним против того же established-преобразования (TrimRight по \n)
	if want := strings.TrimRight(sbWallLog, "\n"); body != want {
		t.Fatalf("download не побайтный слепок сырого лога:\ngot  %q\nwant %q", body, want)
	}
	if !strings.Contains(body, "\x1b[31mERROR\x1b[0m") {
		t.Fatal("download зачистил ANSI — это не raw-экспорт")
	}
	if strings.Contains(body, "expected-blocked") {
		t.Fatal("сводка попала в raw-download — экспорт перестал быть слепком")
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="kgate-singbox.log"`) {
		t.Fatalf("download-маркер разъехался (ветка распознана не тем, чем надо): %q", cd)
	}
}

// Тик-повтор host-таблицы (семья «tun: host-таблица недоступна»): при
// мёртвом ndm строка звучит один раз на окно, а НЕ каждый тик; возврат
// ndm-ответа закрывает эпизод, и следующая потеря таблицы звучит снова
// полным текстом (ре-арм на честной смене состояния).
func TestTunTick_HosttblRollPerWindowThenRearm(t *testing.T) {
	d, logs, _, _ := ruTickScenario(t, true)
	healthy := d.ndmcFn // фикстурный живой ndm — возврат после саботажа
	d.ndmcFn = func(string) string { return "ERR(pty): ndmc down" }
	// точный префикс семьи: латч-строка maintainKillChainsStale содержит
	// подстроку «host-таблица недоступна» в скобках — не считаем её
	const hosttbl = "tun: host-таблица недоступна:"
	logs.lines = nil
	for i := 0; i < loudRollWindow; i++ {
		d.tunTick(logs.add)
	}
	if got := logs.count(hosttbl); got != 1 {
		t.Fatalf("за %d тиков одного состояния — %d loud-строк, want 1: %v", loudRollWindow, got, logs.lines)
	}
	d.tunTick(logs.add)
	if !logs.has(hosttbl) || !logs.has("повторено ×"+strconv.Itoa(loudRollWindow)) {
		t.Fatalf("нет свёртки на окне: %v", logs.lines)
	}
	// восстановление: ndm жив (seam из фикстуры) — эпизод закрыт тихо;
	// следующая потеря таблицы обязана звучать полным текстом снова
	d.ndmcFn = healthy
	d.tunTick(logs.add)
	nBefore := logs.count(hosttbl)
	d.ndmcFn = func(string) string { return "ERR(pty): ndmc down" }
	d.tunTick(logs.add)
	if logs.count(hosttbl) != nBefore+1 {
		t.Fatalf("повторная потеря таблицы замолчала (щеколда не снялась на восстановлении): %v", logs.lines)
	}
}
