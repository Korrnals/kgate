package update

// download_test.go — поведенческие тесты скачивания обновления (тикет
// db3185a6: `kgate update` падал «context deadline exceeded (Client.Timeout…)»
// на ~40MB tar.gz при канале <5Мбит/с; директива владельца — продуктовый путь
// обязан работать). Каждый тест сжимает тайминговые ручки пакета (fastTimings).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fastTimings shrinks the download knobs for the test duration and restores
// them afterwards. stallTimeout 1s: chunk pauses up to ~300ms stay healthy,
// a deliberate silence of >1s trips the watchdog fast.
func fastTimings(t *testing.T) {
	t.Helper()
	saved := struct {
		api, budget, stall, every time.Duration
		attempts                  int
		base, max                 time.Duration
	}{
		apiTimeout, downloadBudget, stallTimeout, progressEvery,
		downloadMaxAttempts, backoffBase, backoffMax,
	}
	t.Cleanup(func() {
		apiTimeout, downloadBudget, stallTimeout, progressEvery = saved.api, saved.budget, saved.stall, saved.every
		downloadMaxAttempts, backoffBase, backoffMax = saved.attempts, saved.base, saved.max
	})
	stallTimeout = 1 * time.Second
	downloadBudget = 30 * time.Second
	downloadMaxAttempts = 3
	backoffBase = 10 * time.Millisecond
	backoffMax = 50 * time.Millisecond
	progressEvery = 200 * time.Millisecond
}

func mkContent(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// mkArchive builds a tar.gz holding a single "kgate" member with content.
func mkArchive(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "kgate", Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func contentRange(start, end, total int64) (string, string) {
	// Content-Length of a 206 response = the byte COUNT being sent
	return fmt.Sprintf("bytes %d-%d/%d", start, end, total), strconv.FormatInt(end-start+1, 10)
}

// --- (a) slow body: pauses between chunks, total read time far beyond the
// old blanket http.Client.Timeout. The control client reproduces the field
// failure of ticket db3185a6; the new download path completes byte-exact.
func TestDownloadSlowBodySurvives(t *testing.T) {
	fastTimings(t)
	content := mkContent(256 * 1024) // 8 chunks × 32KB, 300ms pause → ~2.4s body
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		fl, _ := w.(http.Flusher)
		for off := 0; off < len(content); off += 32 * 1024 {
			end := off + 32*1024
			if end > len(content) {
				end = len(content)
			}
			if _, err := w.Write(content[off:end]); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(300 * time.Millisecond)
		}
	}))
	defer srv.Close()

	// control: the OLD shape (blanket Client.Timeout) must fail on this body
	old := &http.Client{Timeout: 800 * time.Millisecond}
	tmp := filepath.Join(t.TempDir(), "control.bin")
	resp, err := old.Get(srv.URL)
	if err == nil {
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	_ = tmp
	if err == nil {
		t.Fatal("контроль: blanket-timeout клиент НЕ упал на медленном теле — контроль утратил смысл")
	}
	if !strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("контроль: ждали Client.Timeout-ошибку (как в поле), получили: %v", err)
	}

	// fixed path: no blanket deadline — the slow body completes
	dst := filepath.Join(t.TempDir(), "slow.bin")
	var calls int
	var lastDone, lastTotal int64
	n, err := downloadArchive(srv.URL, dst, func(done, total int64) {
		calls++
		lastDone, lastTotal = done, total
	})
	if err != nil {
		t.Fatalf("downloadArchive на медленном теле: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("скачано %d байт, ждали %d", n, len(content))
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("содержимое после медленного скачивания не совпало с оригиналом")
	}
	if calls == 0 || lastDone != int64(len(content)) || lastTotal != int64(len(content)) {
		t.Fatalf("прогресс не дошёл до конца: calls=%d last=(%d,%d), ждали (>=1,%d,%d)", calls, lastDone, lastTotal, len(content), len(content))
	}
}

// --- (b) mid-body connection drop → retry resumes with Range: bytes=N-
// into the same file; final content and sha256 are exact; exactly one
// resume request was made.
func TestDownloadResumeAfterDrop(t *testing.T) {
	fastTimings(t)
	content := mkContent(200 * 1024)
	half := len(content) / 2
	var mu sync.Mutex
	var ranges []string
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		mu.Lock()
		reqs++
		n := reqs
		if rng != "" {
			ranges = append(ranges, rng)
		}
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(content[:half])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler) // kill the connection mid-body
		}
		off := int64(0)
		fmt.Sscanf(rng, "bytes=%d-", &off)
		if off == 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(content)
			return
		}
		cr, cl := contentRange(off, int64(len(content)-1), int64(len(content)))
		w.Header().Set("Content-Range", cr)
		w.Header().Set("Content-Length", cl)
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[off:])
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "resume.bin")
	n, err := downloadArchive(srv.URL, dst, nil)
	if err != nil {
		t.Fatalf("downloadArchive с resume: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("итоговый размер %d, ждали %d", n, len(content))
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatalf("файл после resume отличается: %d байт против %d", len(body), len(content))
	}
	if digest(body) != digest(content) {
		t.Fatal("sha256 после resume не совпал")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса (обрыв + resume), было %d", reqs)
	}
	wantRange := fmt.Sprintf("bytes=%d-", half)
	if len(ranges) != 1 || ranges[0] != wantRange {
		t.Fatalf("Range-запросы: %v, ждали [%s]", ranges, wantRange)
	}
}

// --- resume fallback: server ignores the Range header and answers plain
// 200 — the download must restart from scratch and stay byte-exact.
func TestDownloadRestartWhenRangeIgnored(t *testing.T) {
	fastTimings(t)
	content := mkContent(100 * 1024)
	half := len(content) / 2
	var mu sync.Mutex
	var ranges []string
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		if r.Header.Get("Range") != "" {
			ranges = append(ranges, r.Header.Get("Range"))
		}
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(content[:half])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Write(content) // plain 200: range support absent
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "restart200.bin")
	if _, err := downloadArchive(srv.URL, dst, nil); err != nil {
		t.Fatalf("downloadArchive с рестартом после 200: %v", err)
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatal("файл после рестарта не совпал с оригиналом")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса, было %d", reqs)
	}
	wantRange := fmt.Sprintf("bytes=%d-", half)
	if len(ranges) != 1 || ranges[0] != wantRange {
		t.Fatalf("Range-запросы: %v, ждали [%s]", ranges, wantRange)
	}
}

// --- misaligned 206: a Content-Range that does not start at our offset
// must NOT be appended and its body must NOT be consumed — the attempt
// returns a retryable error with off=0 and the NEXT request goes out without
// Range (restart from byte 0); final bytes exact.
func TestDownloadRestartOnMisaligned206(t *testing.T) {
	fastTimings(t)
	content := mkContent(100 * 1024)
	half := len(content) / 2
	var mu sync.Mutex
	var reqs int
	var ranged []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		if rng := r.Header.Get("Range"); rng != "" {
			ranged = append(ranged, rng)
		}
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(content[:half])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		if r.Header.Get("Range") != "" {
			// rogue 206: claims byte 0 while the client already has `half`;
			// the body is announced but the client must never consume it
			cr, cl := contentRange(0, int64(len(content)-1), int64(len(content)))
			w.Header().Set("Content-Range", cr)
			w.Header().Set("Content-Length", cl)
			w.WriteHeader(http.StatusPartialContent)
			w.Write(content)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Write(content)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "misaligned.bin")
	if _, err := downloadArchive(srv.URL, dst, nil); err != nil {
		t.Fatalf("downloadArchive с несовпадающим Content-Range: %v", err)
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatal("после несовпадающего 206 файл склеен неверно (ожидали рестарт с нуля)")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 3 {
		t.Fatalf("ждали 3 запроса (обрыв + misaligned-206 + рестарт без Range), было %d", reqs)
	}
	if len(ranged) != 1 || ranged[0] != fmt.Sprintf("bytes=%d-", half) {
		t.Fatalf("Range-запросы: %v — после misaligned-206 рестарт обязан идти без Range", ranged)
	}
}

// --- misaligned 206, unit level: requestRange returns (0, retryable error)
// and leaves the file byte-for-byte as it was — no O_TRUNC, no append, body
// unconsumed.
func TestRequestRangeMisaligned206LeavesFileUntouched(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cr, cl := contentRange(0, int64(len(content)-1), int64(len(content)))
		w.Header().Set("Content-Range", cr)
		w.Header().Set("Content-Length", cl)
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content) // rogue body, never consumed by the client
	}))
	defer srv.Close()

	have := int64(len(content) / 2)
	dst := filepath.Join(t.TempDir(), "misaligned-unit.bin")
	prefix := content[:have]
	if err := os.WriteFile(dst, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	off, err := requestRange(context.Background(), srv.Client(), srv.URL, dst, have, nil)
	if err == nil {
		t.Fatal("несовпадающий Content-Range должен дать ошибку")
	}
	if off != 0 {
		t.Fatalf("misaligned-ветка обязана вернуть off=0, получила %d", off)
	}
	if !retryable(err) {
		t.Fatalf("misaligned-ответ должен быть retryable: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("файл изменён misaligned-веткой: %d байт вместо %d байт префикса", len(got), len(prefix))
	}
}

// --- short 206 (clean EOF): the server announces the full remaining span in
// Content-Range but delivers only half of it over a chunked body closed
// cleanly. The attempt must NOT count as SUCCESS (that hid the refusal
// behind the sha256 gate as «sha256 не совпал — файл удалён»): the span is
// verified against the bytes actually delivered and the attempt burns.
func TestDownloadShort206SpanMismatchBurnsAttempt(t *testing.T) {
	fastTimings(t)
	content := mkContent(100 * 1024)
	total := int64(len(content))
	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		mu.Unlock()
		off := int64(0)
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &off)
		end := total - 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, end, total))
		w.WriteHeader(http.StatusPartialContent)
		// deliver only HALF of the announced span, then close cleanly:
		// Flush forces chunked framing, the handler return writes the
		// terminating chunk — a clean EOF with a short body
		span := end - off + 1
		w.Write(content[off : off+span/2])
		w.(http.Flusher).Flush()
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "short206.bin")
	n, err := downloadArchive(srv.URL, dst, nil)
	if err == nil {
		t.Fatal("короткий 206 не должен засчитываться как успех")
	}
	if !retryable(err) {
		t.Fatalf("недокачанный спан должен оставаться retryable-классом: %v", err)
	}
	if !strings.Contains(err.Error(), "байт объявленного спана") {
		t.Fatalf("ошибка без маркера недокачанного спана: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != downloadMaxAttempts {
		t.Fatalf("ждали %d запросов (попытки сгорают честно), было %d", downloadMaxAttempts, reqs)
	}
	if n <= 0 || n >= total {
		t.Fatalf("на диске должен остаться частичный файл, получено %d из %d", n, total)
	}
}

// --- span overflow (микро-волна-2 п.2): mirror Content-Range
// "bytes 0-9223372036854775807/*" при have=0 — end-have+1 wraps в
// отрицательный span, которым гейт недокачки отключил бы сам себя. Обязан
// классифицироваться malformed → misaligned-ветка: retryable, off=0, файл не
// тронут, тело не потреблено.
func TestRequestRange_SpanOverflow_MisalignedRestart(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-9223372036854775807/*")
		w.Header().Set("Content-Length", "1024")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[:1024]) // rogue body, never consumed by the client
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "overflow.bin")
	prefix := content[:32]
	if err := os.WriteFile(dst, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	off, err := requestRange(context.Background(), srv.Client(), srv.URL, dst, 0, nil)
	if err == nil {
		t.Fatal("переполненный Content-Range должен дать ошибку")
	}
	if off != 0 {
		t.Fatalf("overflow-ветка обязана вернуть off=0, получила %d", off)
	}
	if !retryable(err) {
		t.Fatalf("overflow-ответ должен быть retryable (рестарт с нуля): %v", err)
	}
	if !strings.Contains(err.Error(), "рестарт с нуля") {
		t.Fatalf("ошибка не из misaligned-ветки: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("файл изменён overflow-веткой: %d байт вместо %d", len(got), len(prefix))
	}
}

// --- end<have (волна-3 QA в), unit: 206 объявил спан, ЗАКАНЧИВАЮЩИЙСЯ ДО
// нашего offset (`bytes 0-<have-2>` при have>0) — misaligned-ветка: тело не
// потребляется, файл не тронут, off=0 (рестарт с нуля на следующей попытке).
// До пина удаление guard'а end<have не ломало ни один тест.
func TestRequestRange_EndBelowHave_MisalignedRestart(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-30/*") // end=30 < have=32
		w.Header().Set("Content-Length", "1024")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[:1024]) // rogue body, never consumed by the client
	}))
	defer srv.Close()

	have := int64(32)
	dst := filepath.Join(t.TempDir(), "end-below-have.bin")
	prefix := content[:have]
	if err := os.WriteFile(dst, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	off, err := requestRange(context.Background(), srv.Client(), srv.URL, dst, have, nil)
	if err == nil {
		t.Fatal("Content-Range с end<have должен дать ошибку")
	}
	if off != 0 {
		t.Fatalf("end<have ветка обязана вернуть off=0, получила %d", off)
	}
	if !retryable(err) {
		t.Fatalf("end<have ответ должен быть retryable (рестарт с нуля): %v", err)
	}
	if !strings.Contains(err.Error(), "рестарт с нуля") {
		t.Fatalf("ошибка не из misaligned-ветки: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("файл изменён end<have веткой: %d байт вместо %d", len(got), len(prefix))
	}
}

// --- end<have boundary (волна-4 QA в): ровно граница end=have-1
// (`bytes 0-31/*` при have=32) — тоже misaligned-ветка. Волновой смысл:
// guard, ОСЛАБЛЕННЫЙ на единицу (end<have-1), этот кейс пропустил бы —
// старый вектор end=have-2 не различал честный `end<have` и ослабленный.
func TestRequestRange_EndBelowHave_BoundaryEndEqualsHaveMinusOne(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-31/*") // end=31 = have-1 ровно
		w.Header().Set("Content-Length", "1024")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[:1024]) // rogue body, never consumed by the client
	}))
	defer srv.Close()

	have := int64(32)
	dst := filepath.Join(t.TempDir(), "end-boundary.bin")
	prefix := content[:have]
	if err := os.WriteFile(dst, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	off, err := requestRange(context.Background(), srv.Client(), srv.URL, dst, have, nil)
	if err == nil {
		t.Fatal("Content-Range с end=have-1 обязан дать ошибку (спан нулевой/отрицательный)")
	}
	if off != 0 {
		t.Fatalf("граничный end<have обязан вернуть off=0, получила %d", off)
	}
	if !retryable(err) {
		t.Fatalf("граничный end<have должен быть retryable (рестарт с нуля): %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("файл изменён граничной end<have веткой: %d байт вместо %d", len(got), len(prefix))
	}
}

// --- over-delivery (микро-волна-2 п.3), unit: 206 объявил спан N, тело
// доставило N+K чистым EOF — излишек НЕ доверенный: файл обрезается до
// have+span, попытка сгорает (retryable), возвращённый offset = have+span
// (следующий Range не продолжит с загрязнённого offset).
func TestRequestRange_OverDeliveryTruncatesToSpan(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	span := int64(len(content) / 2) // объявленный спан N
	extra := 4096                   // K байт сверх спана
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", span-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		// no Content-Length → chunked framing: N+K bytes, clean terminating chunk
		w.Write(content[:span])
		w.Write(mkContent(extra))
		w.(http.Flusher).Flush()
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "over.bin")
	off, err := requestRange(context.Background(), srv.Client(), srv.URL, dst, 0, nil)
	if err == nil {
		t.Fatal("перепоставка не должна засчитываться как успех")
	}
	if !retryable(err) {
		t.Fatalf("перепоставка должна оставаться retryable-классом: %v", err)
	}
	if !strings.Contains(err.Error(), "ПЕРЕЛИЛО") || !strings.Contains(err.Error(), "обрезан") {
		t.Fatalf("ошибка не называет перепоставку и обрезку: %v", err)
	}
	if off != span {
		t.Fatalf("offset после обрезки %d, хочу have+span=%d (чистый offset для следующего Range)", off, span)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content[:span]) {
		t.Fatalf("файл после обрезки %d байт, хочу ровно %d байт объявленного спана", len(got), span)
	}
}

// --- over-delivery (микро-волна-2 п.3), интеграционно: попытка сгорела,
// файл ровно N байт, СЛЕДУЮЩИЙ запрос уходит с Range have+N (capture
// ranged[]) и докачивает честный 206 — итог байт-точный.
func TestDownload_OverDeliveryTruncatesAndResumes(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024)
	total := int64(len(content))
	span := total / 2 // N
	var mu sync.Mutex
	var reqs int
	var ranged []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		rng := r.Header.Get("Range")
		if rng != "" {
			ranged = append(ranged, rng)
		}
		mu.Unlock()
		if n == 1 {
			// rogue 206: спан N, тело N+K chunked чистым EOF
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", span-1, total))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(content[:span])
			w.Write(mkContent(4096))
			w.(http.Flusher).Flush()
			return
		}
		off := int64(0)
		fmt.Sscanf(rng, "bytes=%d-", &off)
		cr, cl := contentRange(off, total-1, total)
		w.Header().Set("Content-Range", cr)
		w.Header().Set("Content-Length", cl)
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[off:])
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "over-resume.bin")
	got, err := downloadArchive(srv.URL, dst, nil)
	if err != nil {
		t.Fatalf("downloadArchive после перепоставки: %v", err)
	}
	if got != total {
		t.Fatalf("итоговый размер %d, ждали %d", got, total)
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatalf("файл после перепоставки+resume не совпал с оригиналом (%d байт)", len(body))
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса (перепоставка + resume), было %d", reqs)
	}
	wantRange := fmt.Sprintf("bytes=%d-", span)
	if len(ranged) != 1 || ranged[0] != wantRange {
		t.Fatalf("Range-запросы: %v, ждали [%s] — resume обязан идти от have+span (обрезка)", ranged, wantRange)
	}
}

// --- plain 200 with Content-Length (микро-волна-2 п.4): тело короче
// заявленного CL, закрытое чистым EOF (здесь — hand-made response через
// RoundTripper: реальный http-транспорт при CL-фрейминге даёт
// ErrUnexpectedEOF, тест целенаправленно изолирует ветку гейта). Попытка
// обязана сгореть retryable «недокачано», а не уезжать в SHA-гейт как
// «sha256 не совпал». Chunked-200 без CL принципиально недетектируем на
// HTTP-слое — там честный backstop по-прежнему SHA-гейт.
func TestRequestRange_200ShortContentLengthBurns(t *testing.T) {
	fastTimings(t)
	content := mkContent(48 * 1024)
	short := content[:len(content)-1024]
	rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        http.Header{},
			ContentLength: int64(len(content)),                  // заявлено N
			Body:          io.NopCloser(bytes.NewReader(short)), // доставлено N-K, чистый EOF
		}, nil
	})
	hc := &http.Client{Transport: rt}

	dst := filepath.Join(t.TempDir(), "short200.bin")
	off, err := requestRange(context.Background(), hc, "http://golden.local/x", dst, 0, nil)
	if err == nil {
		t.Fatal("короткий 200 не должен засчитываться как успех")
	}
	if !retryable(err) {
		t.Fatalf("короткий 200 должен быть retryable-классом (не sha-fatal): %v", err)
	}
	if !strings.Contains(err.Error(), "Content-Length") || !strings.Contains(err.Error(), "недокачано") {
		t.Fatalf("ошибка не называет CL-недокачку: %v", err)
	}
	if off != int64(len(short)) {
		t.Fatalf("offset %d, хочу %d (доставленные байты валидны, resume продолжит с них)", off, len(short))
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, short) {
		t.Fatalf("на диске %d байт, хочу доставленные %d", len(got), len(short))
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// --- 416 on resume (offset beyond the content — the release was replaced):
// the attempt returns retryable with off=0, the next request goes out
// WITHOUT Range, the file restarts with O_TRUNC — exactly 3 requests and a
// byte-exact result (a missing truncate would leave half + full content).
func TestDownloadRestartOn416(t *testing.T) {
	fastTimings(t)
	content := mkContent(100 * 1024)
	half := len(content) / 2
	var mu sync.Mutex
	var reqs int
	var ranged []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		if rng := r.Header.Get("Range"); rng != "" {
			ranged = append(ranged, rng)
		}
		mu.Unlock()
		switch n {
		case 1:
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(content[:half])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case 2:
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Write(content)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "restart416.bin")
	n, err := downloadArchive(srv.URL, dst, nil)
	if err != nil {
		t.Fatalf("downloadArchive с рестартом после 416: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("итоговый размер %d, ждали %d", n, len(content))
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatal("файл после рестарта по 416 не совпал с оригиналом (O_TRUNC + полная запись)")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 3 {
		t.Fatalf("ждали 3 запроса (обрыв + 416 + рестарт), было %d", reqs)
	}
	if len(ranged) != 1 || ranged[0] != fmt.Sprintf("bytes=%d-", half) {
		t.Fatalf("Range-запросы: %v, ждали ровно один resume-запрос", ranged)
	}
}

// --- budget vs backoff: the backoff sleep must be ctx-aware. With a budget
// shorter than backoffDelay(1) and a failing server the error class is
// «не уложилось в бюджет» (not «после N попыток»), the server sees exactly
// one request and the wall-clock does not stretch past the budget by a full
// backoff step.
func TestDownloadBudgetInterruptsBackoffSleep(t *testing.T) {
	fastTimings(t)
	// budget shorter than backoffDelay(1): the sleep must be cut by ctx
	downloadBudget = 300 * time.Millisecond
	backoffBase = 1 * time.Second
	backoffMax = 1 * time.Second

	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		mu.Unlock()
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "budget.bin")
	start := time.Now()
	_, err := downloadArchive(srv.URL, dst, nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("исчерпанный бюджет должен дать ошибку")
	}
	if !strings.Contains(err.Error(), "не уложилось в бюджет") {
		t.Fatalf("класс ошибки должен быть «не уложилось в бюджет»: %v", err)
	}
	if strings.Contains(err.Error(), "попыток") {
		t.Fatalf("ошибка не должна быть «после N попыток»: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 1 {
		t.Fatalf("падающий сервер должен увидеть 1 запрос (sleep прерван бюджетом), было %d", reqs)
	}
	// functional bound with generous headroom: budget 300ms, backoff 1s —
	// an uncut sleep would stretch the run beyond 1s
	if elapsed >= 800*time.Millisecond {
		t.Fatalf("backoff-sleep не прерван бюджетом: %v (бюджет 300ms, backoff 1s)", elapsed)
	}
}

// --- watchdog margin: inter-chunk pauses just below the stall threshold
// (600ms against stallTimeout=1s) over a >2s body must NOT trip the watchdog
// — exactly one request, no retry, byte-exact result. Guards against false
// positives; thresholds stay put.
//
// TIMING-SENSITIVE (микро-волна-2 п.11): запас 1.67× (пауза 600ms против
// watchdog 1s, тело >2s). При флаке — НЕ поднимать пороги молча: тест в
// карантин + тикет на пересмотр запаса (детекция столла в поле дороже
// стен-тайма теста).
func TestDownloadWatchdogToleratesSlowChunks(t *testing.T) {
	fastTimings(t) // stallTimeout = 1s
	chunk := 8 * 1024
	chunks := 7 // 6 inter-chunk pauses × 600ms ≈ 3.6s of body
	content := mkContent(chunk * chunks)
	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		mu.Unlock()
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		fl, _ := w.(http.Flusher)
		for off := 0; off < len(content); off += chunk {
			end := off + chunk
			if end > len(content) {
				end = len(content)
			}
			if _, err := w.Write(content[off:end]); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			if end < len(content) {
				time.Sleep(600 * time.Millisecond) // below the 1s threshold
			}
		}
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "drip.bin")
	start := time.Now()
	n, err := downloadArchive(srv.URL, dst, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("до-пороговый drip не должен ронять скачивание: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("итоговый размер %d, ждали %d", n, len(content))
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatal("файл после до-порогового drip не совпал с оригиналом")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 1 {
		t.Fatalf("до-пороговый drip обязан пройти одним запросом (столл не сработал), было %d", reqs)
	}
	if elapsed < 3*time.Second {
		t.Fatalf("тело должно было тянуться >2s (6 пауз × 600ms), вышло %v — тест утратил смысл", elapsed)
	}
}

// --- stall watchdog: headers + a few bytes, then silence — the attempt is
// abandoned within stallTimeout and the resume attempt completes quickly.
func TestDownloadStallWatchdog(t *testing.T) {
	fastTimings(t) // stallTimeout = 1s
	content := mkContent(64 * 1024)
	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Write(mkContent(16))
			w.(http.Flusher).Flush()
			// channel goes silent; if the client gave up, this returns early
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Write(content)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "stall.bin")
	start := time.Now()
	n, err := downloadArchive(srv.URL, dst, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stall-retry: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("итоговый размер %d, ждали %d", n, len(content))
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, content) {
		t.Fatal("файл после stall-retry не совпал с оригиналом")
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса (столл + resume), было %d", reqs)
	}
	// functional bound with generous headroom: watchdog=1s, attempt 2 instant
	if elapsed > 5*time.Second {
		t.Fatalf("детекция столла слишком медленная: %v (stallTimeout=1s)", elapsed)
	}
}

// --- (d) client errors must fail immediately: exactly one request, no
// retry round, error classified non-retryable.
func TestDownloadNoRetryOnHTTPStatus(t *testing.T) {
	fastTimings(t)
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden} {
		var reqs int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs++
			http.Error(w, "nope", code)
		}))
		dst := filepath.Join(t.TempDir(), "no.bin")
		_, err := downloadArchive(srv.URL, dst, nil)
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d: ждали ошибку", code)
		}
		if reqs != 1 {
			t.Fatalf("HTTP %d: ждали 1 запрос (без ретраев), было %d", code, reqs)
		}
		if retryable(err) {
			t.Fatalf("HTTP %d: ошибка должна быть non-retryable: %v", code, err)
		}
	}
}

// --- retryable server failure: a 500 is retried and the next attempt
// completes the download.
func TestDownloadRetriesOn5xx(t *testing.T) {
	fastTimings(t)
	content := mkContent(32 * 1024)
	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs++
		n := reqs
		mu.Unlock()
		if n == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Write(content)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "five.bin")
	n, err := downloadArchive(srv.URL, dst, nil)
	if err != nil {
		t.Fatalf("после ретрая 500: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("итоговый размер %d, ждали %d", n, len(content))
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса (500 + успех), было %d", reqs)
	}
}

// --- (c) checksum mismatch: loud sha256 error, temp file removed, install
// (extract/swap) never starts.
func TestApplyUpdateHashMismatchFails(t *testing.T) {
	fastTimings(t)
	content := mkContent(48 * 1024)
	archive := mkArchive(t, content)
	wrong := digest(mkContent(1000)) // deliberately different
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, checksumAsset):
			fmt.Fprintf(w, "%s  kgate_9.9.9_linux_amd64.tar.gz\n", wrong)
		case strings.HasSuffix(r.URL.Path, ".tar.gz"):
			w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	rel := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: "kgate_9.9.9_linux_amd64.tar.gz", URL: srv.URL + "/kgate_9.9.9_linux_amd64.tar.gz", Size: int64(len(archive))},
		{Name: checksumAsset, URL: srv.URL + "/" + checksumAsset},
	}}

	err := applyUpdate(exe, rel, rel.pickAsset("linux", "amd64"), kindTarGZ, nil)
	if err == nil {
		t.Fatal("ожидали ошибку sha256-мисматча, получили nil")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("ошибка без sha256-маркера: %v", err)
	}
	for _, name := range []string{".kgate-update.tmp", ".kgate-new.tmp", "kgate"} {
		if _, e := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			t.Fatalf("%s не должен существовать после отказа по хэшу: %v", name, e)
		}
	}
}

// --- happy path end-to-end: mid-body drop, Range resume, matching checksum,
// binary extracted and swapped in, temp files cleaned up.
func TestApplyUpdateInstallsAfterResume(t *testing.T) {
	fastTimings(t)
	content := mkContent(64 * 1024) // member payload
	archive := mkArchive(t, content)
	half := len(archive) / 2
	var mu sync.Mutex
	var reqs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, checksumAsset) {
			fmt.Fprintf(w, "%s  kgate_9.9.9_linux_amd64.tar.gz\n", digest(archive))
			return
		}
		mu.Lock()
		reqs++
		n := reqs
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
			w.Write(archive[:half])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		off := int64(0)
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &off)
		if off == 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
			w.Write(archive)
			return
		}
		cr, cl := contentRange(off, int64(len(archive)-1), int64(len(archive)))
		w.Header().Set("Content-Range", cr)
		w.Header().Set("Content-Length", cl)
		w.WriteHeader(http.StatusPartialContent)
		w.Write(archive[off:])
	}))
	defer srv.Close()

	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: "kgate_9.9.9_linux_amd64.tar.gz", URL: srv.URL + "/kgate_9.9.9_linux_amd64.tar.gz"},
		{Name: checksumAsset, URL: srv.URL + "/" + checksumAsset},
	}}

	if err := applyUpdate(exe, rel, rel.pickAsset("linux", "amd64"), kindTarGZ, nil); err != nil {
		t.Fatalf("applyUpdate: %v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("бинарник не равен member-у архива: %d байт против %d", len(got), len(content))
	}
	for _, leftover := range []string{".kgate-update.tmp", ".kgate-new.tmp"} {
		if _, e := os.Stat(filepath.Join(dir, leftover)); !os.IsNotExist(e) {
			t.Fatalf("%s остался после установки", leftover)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if reqs != 2 {
		t.Fatalf("ждали 2 запроса к архиву (обрыв + resume), было %d", reqs)
	}
}

// --- unit: Content-Range parsing and backoff mapping.
func TestParseContentRange(t *testing.T) {
	cases := []struct {
		in                string
		start, end, total int64
		ok                bool
	}{
		{"bytes 1024-2047/4096", 1024, 2047, 4096, true},
		{"bytes 0-99/*", 0, 99, -1, true},
		// mirror-сервер с end=MaxInt64: парсер обязан принять (guard от
		// переполнения span = end-have+1 живёт в requestRange, не здесь)
		{"bytes 0-9223372036854775807/*", 0, math.MaxInt64, -1, true},
		// инвертированный спан (end<start): парсер СИНТАКСИЧЕСКИЙ — принимает,
		// семантический guard end<have в requestRange отвечает misaligned
		// (волна-3 QA в: до пина удаление guard'а не ломало ни один тест)
		{"bytes 10-5/*", 10, 5, -1, true},
		{"bytes 51200-199999/200000", 51200, 199999, 200000, true},
		{"bytes 51200/200000", 0, 0, 0, false},
		{"garbage", 0, 0, 0, false},
		{"", 0, 0, 0, false},
		{"bytes a-b/c", 0, 0, 0, false},
	}
	for _, c := range cases {
		start, end, total, ok := parseContentRange(c.in)
		if ok != c.ok || (ok && (start != c.start || end != c.end || total != c.total)) {
			t.Fatalf("parseContentRange(%q) = (%d,%d,%d,%v), ждали (%d,%d,%d,%v)", c.in, start, end, total, ok, c.start, c.end, c.total, c.ok)
		}
	}
}

func TestBackoffDelay(t *testing.T) {
	savedBase, savedMax := backoffBase, backoffMax
	defer func() { backoffBase, backoffMax = savedBase, savedMax }()
	backoffBase, backoffMax = 2*time.Second, 30*time.Second
	if d := backoffDelay(1); d != 2*time.Second {
		t.Fatalf("backoffDelay(1)=%v, ждали 2s", d)
	}
	if d := backoffDelay(2); d != 4*time.Second {
		t.Fatalf("backoffDelay(2)=%v, ждали 4s", d)
	}
	if d := backoffDelay(10); d != 30*time.Second {
		t.Fatalf("backoffDelay(10)=%v, ждали кап 30s", d)
	}
}
