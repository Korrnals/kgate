// Проба P1 (аудит интеграционных контрактов, main @ 622b82c):
// follow-протокол логов — первый poll БЕЗ offset обязан нести X-Kgate-Log-Size.
//
// Стороны рассинхрона (срез main @ 622b82c):
//   - писатель: internal/daemon/logs_api.go — hdr.Set("X-Kgate-Log-Size", ...)
//     исполняется ТОЛЬКО в ветке `offset > 0 && len(sinks) == 1`;
//   - читатель: internal/client/opsview.go logsFollow — ПЕРВЫЙ poll шлёт
//     file=&lines= без offset и сразу требует заголовок; его отсутствие =
//     ветка «демон без follow-протокола» → follow молча деградирует в
//     one-shot tail + ложный совет «обнови kgate на роутере».
//
// Как исполнить (файл кладётся в internal/daemon/ пакета на время фикс-волны —
// logsAPI неэкспортирован; из-вне недоступен намеренно):
//
//	cp /var/home/abyss/tmp-kgate-audit-v1196/probe/logs_follow_header_probe_test.go \
//	   internal/daemon/logs_follow_header_probe_test.go
//	cd /var/home/abyss/LABs/Projects/kgate && GOTOOLCHAIN=go1.27.5 go test ./internal/daemon -run TestLogsFollowHeaderFirstPoll -count=1
//
// На неисправленном коде тест КРАСНЫЙ (заголовка на первом poll нет) —
// детерминированное доказательство P1; после фикса (hdr.Set при len(sinks)==1
// независимо от offset) — зелёный и остаётся пином.
//
// Примечание аудитора: bash-канал сессии умер (spawn /usr/bin/bash ENOENT),
// проба подготовлена и НЕ исполнена — вердикт P1 поставлен чтением обеих
// сторон (writer: logs_api.go:104-115; reader: opsview.go:146-177).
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
