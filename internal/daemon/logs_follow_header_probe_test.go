// Пин follow-протокола логов: ПЕРВЫЙ poll (без offset) обязан нести
// X-Kgate-Log-Size — иначе клиент деградирует в one-shot tail с ложным
// советом «обнови kgate».
//
// Контракт сторон:
//   - писатель (internal/daemon/logs_api.go): заголовок ставится при
//     len(sinks)==1 НЕЗАВИСИМО от offset (фикс D1 P1; до него — только в
//     дельта-ветке offset>0);
//   - читатель (internal/client/opsview.go logsFollow): первый poll шлёт
//     file=&lines= без offset и требует заголовок; отсутствие = ветка
//     «демон без follow-протокола».
//
// Файл живёт в internal/daemon: logsAPI неэкспортирован, из-вне тест
// невозможен (намеренно). Дельта-ветка (offset>0) пинится вторым случаем —
// регрессия follow-протокола не должна проходить незаметно.
//
// Provenance: вырос из пробы P1 аудита интеграционных контрактов
// (волна 1.19.6); на неисправленном коде был красным.
package daemon

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestLogsFollowHeaderFirstPoll(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "kgate.log")
	if err := os.WriteFile(log, []byte("line1\nline2\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: testCfgWithLog(t, log)} // конфиг с Daemon.Log = log, mgr == nil

	hdr := http.Header{}
	q := url.Values{"file": {"kgate"}, "lines": {"2"}} // ПЕРВЫЙ poll follow: без offset
	_ = d.logsAPI(q, hdr)

	if hs := hdr.Get("X-Kgate-Log-Size"); hs == "" {
		t.Fatalf("X-Kgate-Log-Size отсутствует на ПЕРВОМ poll follow (offset нет) — клиент logsFollow уйдёт в ветку «демон без follow-протокола»: следить нечем. Контракт читателя: internal/client/opsview.go first&& !sizeOK")
	}
	// дельта-ветка тоже пинится: offset>0 → заголовок обязан остаться
	hdr2 := http.Header{}
	q2 := url.Values{"file": {"kgate"}, "offset": {"1"}}
	_ = d.logsAPI(q2, hdr2)
	if hdr2.Get("X-Kgate-Log-Size") == "" {
		t.Fatalf("X-Kgate-Log-Size отсутствует в дельта-ветке (offset>0) — регрессия follow-протокола")
	}
}
