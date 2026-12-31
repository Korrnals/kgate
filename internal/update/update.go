// Package update implements the `kgate update` self-update flow:
// GitHub Releases API -> version compare -> download the platform artifact
// (tar.gz archive; on linux/mipsle the Entware ipk of the wave-G release
// channel — H6; long-budget body read, stall watchdog, Range resume, retry —
// sized for slow/flapping channels, ticket db3185a6) -> sha256 verify over the
// assembled file -> atomic replace of the running binary -> (on the
// router) restart of the S99kgate service.
// Pure net/http over TLS: no curl/wget dependency.
package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"kgate/internal/engineguard"
)

const repo = "Korrnals/kgate"

// checksumAsset is the goreleaser checksum file published with every release
// (checksum.name_template in .goreleaser.yaml). Integrity is mandatory:
// without it the download is refused.
const checksumAsset = "checksums-sha256.txt"

// Timing and retry knobs of the update flow. Package-level vars (not consts)
// so tests can shrink them; the product defaults are sized for the field case
// of ticket db3185a6: a ~40MB archive over a <5Mbit/s flapping channel
// (≈64s+ of pure transfer) must go through — a blanket 30s deadline is what
// killed it.
var (
	// apiTimeout bounds service requests (GitHub API metadata, the tiny
	// checksum file); bodies here are kilobytes.
	apiTimeout = 30 * time.Second
	// downloadBudget is the overall wall-clock budget of one archive
	// download (all attempts and resumes inside one `kgate update` run);
	// 40MB fits down to a ~180kbit/s channel.
	downloadBudget = 30 * time.Minute
	// stallTimeout is how long the body may deliver no bytes before the
	// attempt is abandoned (a flapping channel leaves a dead connection
	// that would otherwise block io.Copy for minutes).
	stallTimeout = 20 * time.Second
	// downloadMaxAttempts: one full attempt plus retries on retryable
	// failures (network/timeout/stall/5xx/429). Range-resume keeps every
	// retry cheap.
	downloadMaxAttempts = 3
	// exponential backoff between attempts: base, 2×, 4×… capped at max.
	backoffBase = 2 * time.Second
	backoffMax  = 30 * time.Second
	// progressEvery throttles stderr progress lines.
	progressEvery = 2 * time.Second
	// opkgTimeout bounds `opkg install` of the ipk router leg (H6): tar+unpack
	// of a ~40MB package on slow mipsel flash; a package manager that hangs
	// past this is a failed install, not a slow success.
	opkgTimeout = 10 * time.Minute
)

// Release mirrors the fields of GET /repos/{repo}/releases/latest we need.
type Release struct {
	TagName string  `json:"tag_name"`
	Assets  []Asset `json:"assets"`
}

// Asset is one downloadable release artifact.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// ArchiveName builds the goreleaser asset name for a platform
// (kgate_<ver>_<os>_<arch>.tar.gz, ver without the "v" prefix).
func ArchiveName(ver, goos, goarch string) string {
	return "kgate_" + ver + "_" + goos + "_" + goarch + ".tar.gz"
}

// IpkRouterName builds the Entware ipk asset name for a ROUTER architecture,
// mirroring scripts/build-ipk.sh (`kgate_${VER}-1_${ARCH}.ipk`):
//   - arm64  router → VER=<ver>,              ARCH=aarch64-3.10  → kgate_<ver>-1_aarch64-3.10.ipk
//   - mipsle router → VER=<ver>-mipsel (field note: the VERSION SUFFIX moves
//     inside the package version), ARCH=mipsel-3.4 → kgate_<ver>-mipsel-1_mipsel-3.4.ipk
//
// goreleaser binaries only linux amd64/arm64 tarballs; BOTH router legs update
// through the wave-G ipk channel (release extra_files + checksums-sha256.txt,
// P32 + opkg feed). Names pinned against the published v1.19.7 assets (field
// report KN-1810, 30.12). ok=false — no ipk leg for that arch (amd64 и т.п.).
func IpkRouterName(goarch, ver string) (name string, ok bool) {
	switch goarch {
	case "arm64":
		return "kgate_" + ver + "-1_aarch64-3.10.ipk", true
	case "mipsle":
		return "kgate_" + ver + "-mipsel-1_mipsel-3.4.ipk", true
	}
	return "", false
}

// IpkMipselName — mipsel-форма ipk-имени (публичная pin-точка тестов и
// сообщений отказа; см. IpkRouterName).
func IpkMipselName(ver string) string {
	n, _ := IpkRouterName("mipsle", ver)
	return n
}

// Artifact kinds of a release download — what applyUpdate installs:
// kindTarGZ — the laptop/client goreleaser archive (atomic binary swap);
// kindIPK   — the Entware/opkg router package (opkg install, postinst
// engine-guard included — archcom H6: package semantics, не ручная распаковка).
const (
	kindTarGZ = "tar.gz"
	kindIPK   = "ipk"
)

// pickArtifact selects the release artifact for a platform together with its
// kind (H6 + корректив архкома — ROLE-MIX гейт):
//   - роутер-нога (S99kgate стоит) НИКОГДА не берёт ноутбуковый tar.gz: на
//     aarch64-роутере прежний селектор отдавал linux_arm64.tar.gz =
//     deployer-бинарь вместо роутерного (дефект, закрыт здесь). Роутер идёт
//     через ipk-канал своей архитектуры;
//   - linux/mipsle — всегда ipk-канал (tar.gz для mipsle не существует в
//     принципе; второй артефакт этой ноге просто недоступен);
//   - остальные платформы — прежний goreleaser tar.gz без изменений.
func (r *Release) pickArtifact(goos, goarch string, routerLeg bool) (*Asset, string) {
	ver := strings.TrimPrefix(r.TagName, "v")
	if goos == "linux" && (goarch == "mipsle" || (routerLeg && goarch == "arm64")) {
		name, ok := IpkRouterName(goarch, ver)
		if !ok {
			return nil, kindIPK
		}
		return r.assetByName(name), kindIPK
	}
	return r.pickAsset(goos, goarch), kindTarGZ
}

// parseVer turns "v1.2.0", "1.2.0-1" or "1.2.0-dev.2" into a triple plus
// the prerelease marker (build metadata after "+" is cut: semver §10 —
// в сравнении не участвует).
func parseVer(s string) ([3]int, string, bool) {
	s = strings.TrimPrefix(s, "v")
	if i := strings.Index(s, "+"); i >= 0 {
		s = s[:i]
	}
	pre := ""
	if i := strings.Index(s, "-"); i >= 0 {
		pre = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return [3]int{}, "", false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, "", false
		}
		out[i] = n
	}
	return out, pre, true
}

// Compare — semver-порядок (§11): одна тройка с prerelease СТАРШЕ релиза той
// же тройки (1.18.5-dev.2 < 1.18.5): dev-маркер не блокирует апгрейд на
// релиз и сам не предлагается как «новее» релиза. Без prerelease > с
// prerelease; обе — сравнение dot-идентификаторов (числа численно, строки
// лексикографически; короче список — младше). Непарсируемое —
// лексикографический фолбэк (a locally built "dev" binary always updates).
func Compare(a, b string) int {
	av, apre, aok := parseVer(a)
	bv, bpre, bok := parseVer(b)
	if !aok || !bok {
		return strings.Compare(a, b)
	}
	for i := range av {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1
			}
			return 1
		}
	}
	if apre == bpre {
		return 0
	}
	if apre == "" {
		return 1 // релиз старше prerelease-собрата
	}
	if bpre == "" {
		return -1 // prerelease младше релиза той же тройки
	}
	return comparePre(apre, bpre)
}

// comparePre — prerelease-идентификаторы по semver §11.4: числа сравниваются
// численно (и старше буквенных), строки — лексикографически, короче список —
// младше.
func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case aerr == nil:
			return 1
		case berr == nil:
			return -1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	if len(as) != len(bs) {
		if len(as) < len(bs) {
			return -1
		}
		return 1
	}
	return 0
}

func (r *Release) pickAsset(goos, goarch string) *Asset {
	ver := strings.TrimPrefix(r.TagName, "v")
	want := ArchiveName(ver, goos, goarch)
	for i := range r.Assets {
		if r.Assets[i].Name == want {
			return &r.Assets[i]
		}
	}
	return nil
}

func (r *Release) assetByName(name string) *Asset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// ---- TLS-capable HTTP clients ----

// poolFromFile parses a PEM bundle; a missing/unparsable file yields nil.
func poolFromFile(path string) *x509.CertPool {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil
	}
	return pool
}

// transports builds one Transport per cert store in fallback order: the
// default Go store (honours SSL_CERT_FILE and system stores, incl. firmware
// /etc/ssl/certs) first, then explicit CA files shipped with the ipk or
// installed by Entware — a safety net for firmware builds without a system
// cert directory.
func transports() []*http.Transport {
	mk := func(pool *x509.CertPool) *http.Transport {
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
		if pool != nil {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		return tr
	}
	var list []*http.Transport
	list = append(list, mk(nil))
	for _, p := range []string{"/opt/etc/kgate/ca-bundle.crt", "/opt/etc/ssl/cert.pem"} {
		if pool := poolFromFile(p); pool != nil {
			list = append(list, mk(pool))
		}
	}
	return list
}

// apiClients returns clients for service requests (GitHub API, checksum
// file): kilobyte bodies, a blanket Timeout is safe here.
func apiClients() []*http.Client {
	var list []*http.Client
	for _, tr := range transports() {
		list = append(list, &http.Client{Transport: tr, Timeout: apiTimeout})
	}
	return list
}

// downloadClients returns clients for the archive download — deliberately
// WITHOUT Client.Timeout. A blanket deadline covers the body read and is
// exactly what killed slow-channel updates (ticket db3185a6: "context
// deadline exceeded (Client.Timeout or context cancellation while reading
// body)" at ~40MB on <5Mbit/s). The download is bounded instead by its
// request context (downloadBudget) and the stall watchdog (stallTimeout),
// both in downloadArchive.
func downloadClients() []*http.Client {
	var list []*http.Client
	for _, tr := range transports() {
		list = append(list, &http.Client{Transport: tr})
	}
	return list
}

// fetch streams url to w trying each client in turn (a TLS failure on the
// system store falls back to the shipped CA bundle).
func fetch(url string, w io.Writer) (int64, error) {
	var lastErr error
	for _, hc := range apiClients() {
		resp, err := hc.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		n, err := io.Copy(w, resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return n, nil
	}
	if lastErr == nil {
		lastErr = errors.New("нет доступных HTTP-клиентов")
	}
	return 0, lastErr
}

// ---- archive download: long budget, stall watchdog, Range resume, retry ----

// fatalError marks a download failure that must NOT be retried (HTTP 4xx
// other than 429, local file errors, malformed responses).
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

func fatalf(format string, a ...any) error { return &fatalError{fmt.Errorf(format, a...)} }

func fatalWrap(err error) error { return &fatalError{err} }

// retryable reports whether the download loop may try again on err.
func retryable(err error) bool {
	var fe *fatalError
	return !errors.As(err, &fe)
}

// progressFn receives (bytes on disk, total size); total <= 0 means unknown.
type progressFn func(done, total int64)

// stallReader wraps a response body and timestamps every byte it delivers.
// Without it a flapping channel leaves io.Copy blocked on a dead connection
// for minutes (TCP keepalive is far too slow to matter here).
type stallReader struct {
	r    io.Reader
	last atomic.Int64 // unix-nano of the last delivered byte
}

func (s *stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// watch aborts the request (cancel) when no body byte arrives within
// timeout. The returned flag reports that a stall fired; the returned func
// stops the watcher (detection granularity: timeout/4).
func (s *stallReader) watch(timeout time.Duration, cancel context.CancelFunc) (stalled *atomic.Bool, stop func()) {
	stalled = &atomic.Bool{}
	done := make(chan struct{})
	var once sync.Once
	stop = func() { once.Do(func() { close(done) }) }
	go func() {
		interval := timeout / 4
		if interval <= 0 {
			interval = time.Millisecond
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if time.Since(time.Unix(0, s.last.Load())) > timeout {
					stalled.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	return stalled, stop
}

// writerOnly hides the underlying *os.File's io.ReaderFrom fast-path so that
// io.CopyBuffer actually loops through the stall-wrapped reader.
type writerOnly struct{ io.Writer }

// progressWriter counts copied bytes (offset from the resumed prefix
// included) and throttles progress callbacks: a report goes out when
// progressEvery elapsed OR ≥5% of total moved since the previous one.
// Write errors (local fs) are fatal — re-downloading cannot fix a disk.
type progressWriter struct {
	w        io.Writer
	fn       progressFn
	done     int64 // bytes on disk
	total    int64 // <=0 unknown
	lastAt   time.Time
	lastDone int64
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	if n > 0 {
		p.done += int64(n)
		p.maybeProgress()
	}
	if err != nil {
		return n, fatalWrap(fmt.Errorf("запись в файл: %w", err))
	}
	return n, nil
}

func (p *progressWriter) maybeProgress() {
	if p.fn == nil {
		return
	}
	if p.total > 0 && p.done-p.lastDone >= p.total/20 {
		p.report()
		return
	}
	if time.Since(p.lastAt) >= progressEvery {
		p.report()
	}
}

func (p *progressWriter) report() {
	p.lastAt = time.Now()
	p.lastDone = p.done
	p.fn(p.done, p.total)
}

// parseContentRange parses a Content-Range header "bytes N-M/total"
// (the canonical form uses a space, "bytes=N-M/total" is tolerated; total
// may be "*").
func parseContentRange(h string) (start, end, total int64, ok bool) {
	h = strings.TrimSpace(h)
	if len(h) >= 5 && strings.EqualFold(h[:5], "bytes") {
		h = h[5:]
	}
	h = strings.TrimLeft(h, "= \t")
	slash := strings.IndexByte(h, '/')
	if slash < 0 {
		return 0, 0, 0, false
	}
	span := strings.SplitN(h[:slash], "-", 2)
	if len(span) != 2 {
		return 0, 0, 0, false
	}
	var err error
	start, err = strconv.ParseInt(strings.TrimSpace(span[0]), 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	end, err = strconv.ParseInt(strings.TrimSpace(span[1]), 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	tail := strings.TrimSpace(h[slash+1:])
	if tail == "*" {
		total = -1
	} else if total, err = strconv.ParseInt(tail, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

// backoffDelay maps the number of failed attempts to the pause before the
// next one: base, 2×, 4×… capped at backoffMax.
func backoffDelay(failedAttempts int) time.Duration {
	d := backoffBase << (failedAttempts - 1)
	if d <= 0 || d > backoffMax {
		return backoffMax
	}
	return d
}

// downloadAttempt carries path from byte `have` (or closer) toward the end
// using one HTTP attempt: it walks the client fallback list while requests
// fail to establish (TLS-store failures); once a response starts moving
// bytes, any failure is handed back to the retry loop of downloadArchive.
// Returns the bytes now on disk.
func downloadAttempt(ctx context.Context, url, path string, have int64, progress progressFn) (int64, error) {
	var lastErr error
	for _, hc := range downloadClients() {
		if ctx.Err() != nil {
			return have, fmt.Errorf("бюджет скачивания исчерпан: %w", ctx.Err())
		}
		off, err := requestRange(ctx, hc, url, path, have, progress)
		if err == nil {
			return off, nil
		}
		if off != have || !retryable(err) {
			// bytes moved or the failure is permanent: the retry/resume
			// loop decides
			return off, err
		}
		lastErr = err // never established: try the next cert fallback
	}
	if lastErr == nil {
		lastErr = errors.New("нет доступных HTTP-клиентов")
	}
	return have, lastErr
}

// requestRange performs one request that should append the remainder of url
// to path starting at byte `have`.
//
// Resume contract: with have > 0 a Range request is sent and only a 206
// whose Content-Range starts exactly at `have` may be appended to the file —
// and only when the body delivers the full announced span: a chunked answer
// cut short by a clean EOF must count as a burned attempt, not as success
// (otherwise the refusal surfaces only at the SHA gate as a misleading
// "sha256 не совпал" — the file is truncated, not corrupt); an over-long
// chunked answer is truncated back to the announced span for the same reason
// (the extra bytes are untrusted and would poison the next Range offset). A
// plain 200 (server ignores ranges) verifies against its Content-Length when
// one is declared; a 416 (offset beyond content — the release was replaced)
// restarts from byte 0 on the next attempt; a misaligned/malformed
// Content-Range returns a retryable error immediately, its body unconsumed
// and the file untouched (pouring a partial 206 body over the prefix would
// only corrupt it). The final SHA256 gate in applyUpdate is unaffected.
func requestRange(ctx context.Context, hc *http.Client, url, path string, have int64, progress progressFn) (int64, error) {
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return have, fatalWrap(err)
	}
	resume := have > 0
	if resume {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return have, err // transport-level: retryable, nothing appended yet
	}
	defer resp.Body.Close()

	// span: how many body bytes an aligned 206 promised (end-have+1);
	// -1 = nothing promised (plain 200, or a misaligned 206 that returns early)
	span := int64(-1)
	switch {
	case resp.StatusCode == http.StatusPartialContent:
		start, end, _, ok := parseContentRange(resp.Header.Get("Content-Range"))
		// end-have >= MaxInt64: span = end-have+1 wrapped in a mirror header
		// like "bytes 0-9223372036854775807/*" (have=0, end=MaxInt64) into a
		// negative — the span>=0 gate below would silently disable itself;
		// malformed, same handling as misaligned (микро-волна-2 п.2).
		// Subtractive form on purpose: `end > MaxInt64-have` misses the
		// have==0 edge (end == MaxInt64), where the +1 itself overflows.
		if !ok || start != have || end < have || end-have >= math.MaxInt64 {
			// misaligned/malformed Content-Range: the body can be trusted
			// neither as the promised remainder nor as full content —
			// return without consuming it and without touching the file;
			// the next attempt restarts from byte 0 (no Range header)
			return 0, fmt.Errorf("HTTP 206: Content-Range %q не совпадает с offset %d — рестарт с нуля",
				resp.Header.Get("Content-Range"), have)
		}
		span = end - have + 1
	case resp.StatusCode == http.StatusOK:
		resume = false // server ignored the Range header: full content ahead
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		// offset beyond the content — the release was replaced; retry
		// from scratch (the next attempt re-requests without Range)
		return 0, fmt.Errorf("HTTP 416: дообнение с offset %d невозможно", have)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return have, fmt.Errorf("HTTP %d", resp.StatusCode)
	case resp.StatusCode >= 400:
		return have, fatalf("HTTP %d при скачивании", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return have, fatalf("неожиданный HTTP-статус %d", resp.StatusCode)
	}

	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if !resume {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		have = 0
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return have, fatalWrap(err)
	}

	total := resp.ContentLength // on 206 this is the REMAINING length
	if total > 0 {
		total += have
	}

	sr := &stallReader{r: resp.Body}
	sr.last.Store(time.Now().UnixNano())
	stalled, stop := sr.watch(stallTimeout, cancel)
	defer stop()

	pw := &progressWriter{w: writerOnly{f}, done: have, total: total, fn: progress, lastAt: time.Now()}
	_, copyErr := io.CopyBuffer(pw, sr, make([]byte, 64<<10))
	stallFired := stalled.Load()
	closeErr := f.Close()
	if stallFired {
		if copyErr != nil {
			return pw.done, fmt.Errorf("канал простаивал > %v (последняя ошибка чтения: %v)", stallTimeout, copyErr)
		}
		return pw.done, fmt.Errorf("канал простаивал > %v", stallTimeout)
	}
	if copyErr != nil {
		// network read errors stay retryable; local fs write errors were
		// wrapped into fatalError by progressWriter
		return pw.done, copyErr
	}
	if closeErr != nil {
		return pw.done, fatalWrap(fmt.Errorf("закрытие файла: %w", closeErr))
	}
	if span >= 0 {
		// The 206 promised bytes have..end in Content-Range. With Content-
		// Length framing a short body already fails the copy, but a chunked
		// body cut short by a clean terminating chunk ends in plain EOF:
		// without this check the attempt counts as SUCCESS, downloadArchive
		// returns without a retry and the truncation surfaces only at the
		// SHA gate as a misleading "sha256 не совпал — файл удалён".
		// Over-delivery (chunked body LONGER than the announced span) is the
		// mirror lie: bytes beyond the span are untrusted, so the file is
		// truncated back to have+span and the attempt burns — otherwise the
		// next Range resume would continue from a polluted offset
		// (микро-волна-2 п.3).
		if delivered := pw.done - have; delivered != span {
			if delivered > span {
				if terr := os.Truncate(path, have+span); terr != nil {
					// local fs trouble: the disk state is untrustworthy —
					// fatal, the SHA gate would catch it anyway
					return pw.done, fatalWrap(fmt.Errorf("обрезка излишка до объявленного спана: %w", terr))
				}
				return have + span, fmt.Errorf("HTTP 206: получено %d байт при объявленном спане %d (Content-Range) — тело ПЕРЕЛИЛО спан, излишек обрезан до %d, попытка не засчитана",
					delivered, span, have+span)
			}
			return pw.done, fmt.Errorf("HTTP 206: получено %d из %d байт объявленного спана (Content-Range) — недокачано, попытка не засчитана",
				delivered, span)
		}
	} else if resp.ContentLength > 0 && pw.done != resp.ContentLength {
		// Plain 200 with Content-Length framing: a body cut short by a clean
		// EOF must burn the attempt too, not sneak into the SHA gate as a
		// misleading "sha256 не совпал" (микро-волна-2 п.4). A chunked 200
		// without Content-Length is fundamentally undetectable at the HTTP
		// layer (no declared size to compare) — the SHA gate stays the honest
		// backstop for that class.
		return pw.done, fmt.Errorf("HTTP 200: получено %d из %d байт (Content-Length) — недокачано, попытка не засчитана",
			pw.done, resp.ContentLength)
	}
	return pw.done, nil
}

// sleepBackoff waits d, returning as soon as ctx is done: a download budget
// that expires during the backoff must not keep the caller waiting out the
// full pause for a next attempt that cannot run.
func sleepBackoff(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// downloadArchive fetches url into path: at most downloadMaxAttempts HTTP
// attempts with exponential backoff; after any mid-body network failure the
// next attempt resumes from the bytes already on disk (Range resume). The
// caller's SHA256 gate over the assembled file is the final arbiter.
func downloadArchive(url, path string, fn progressFn) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), downloadBudget)
	defer cancel()
	have := int64(0)
	var lastErr error
	for attempt := 1; attempt <= downloadMaxAttempts; attempt++ {
		if attempt > 1 {
			sleepBackoff(ctx, backoffDelay(attempt-1))
			if ctx.Err() != nil {
				// the budget died during the backoff — no next attempt,
				// report the budget class, not "после N попыток"
				break
			}
		}
		off, err := downloadAttempt(ctx, url, path, have, fn)
		have = off
		if err == nil {
			return have, nil
		}
		lastErr = err
		if !retryable(err) {
			return have, err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return have, fmt.Errorf("скачивание не уложилось в бюджет %v (последняя ошибка: %w)", downloadBudget, lastErr)
	}
	return have, fmt.Errorf("после %d попыток: %w", downloadMaxAttempts, lastErr)
}

// sha256File hashes a file from disk. After a resumed multi-connection
// download a streaming hash state can't be trusted — the assembled file is
// the single source of truth for the integrity gate.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shortSha(s string) string {
	if len(s) > 12 {
		s = s[:12]
	}
	return s + "…"
}

// stderrProgress renders throttled progress lines (percent + bytes) to
// stderr, leaving stdout for the verdict messages.
func stderrProgress(done, total int64) {
	mb := func(b int64) string {
		return strconv.FormatFloat(float64(b)/(1<<20), 'f', 1, 64)
	}
	if total > 0 {
		pct := 100 * done / total
		if pct > 100 {
			pct = 100
		}
		fmt.Fprintf(os.Stderr, "  скачивание: %d%% (%s из %s МБ)\n", pct, mb(done), mb(total))
		return
	}
	fmt.Fprintf(os.Stderr, "  скачивание: %s МБ\n", mb(done))
}

// applyUpdate fetches the checksum file, downloads the artifact (resume +
// retry via downloadArchive) and verifies sha256 over the assembled file —
// integrity is mandatory and unchanged by the resume machinery: any checksum
// trouble aborts before install. kind selects the install shape (H6):
// kindTarGZ — atomic swap of the packaged binary over exe (прежняя механика);
// kindIPK — router leg: pre-install проверка распакованного бинаря (exec +
// version, анти-INC-1712 ДО мутаций), затем opkg install (пакетная семантика:
// control-зависимости, postinst engine-guard), затем post-update проверка
// живого exe. Любой провал = живой бинарь не тронут (или не перезапущен),
// громкая инструкция в выводе.
func applyUpdate(exe string, rel *Release, asset *Asset, kind string, progress progressFn) error {
	sumsAsset := rel.assetByName(checksumAsset)
	if sumsAsset == nil {
		return fatalf("в релизе нет %s — целостность проверить нельзя, установка отменена", checksumAsset)
	}
	var sumsBuf strings.Builder
	if _, err := fetch(sumsAsset.URL, &sumsBuf); err != nil {
		return fmt.Errorf("не могу скачать %s: %w", checksumAsset, err)
	}
	want := wantedSha([]byte(sumsBuf.String()), asset.Name)
	if want == "" {
		return fatalf("в %s нет строки для %s — установка отменена", checksumAsset, asset.Name)
	}

	// download to a temp file next to the target (same fs => atomic rename)
	tmp := filepath.Join(filepath.Dir(exe), ".kgate-update.tmp")
	os.Remove(tmp)
	n, err := downloadArchive(asset.URL, tmp, progress)
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("скачивание: %w", err)
	}
	fmt.Printf("скачано %d байт\n", n)
	if got, err := sha256File(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("подсчёт sha256: %w", err)
	} else if got != want {
		os.Remove(tmp)
		return fatalf("sha256 не совпал (ожидалось %s, получено %s) — файл удалён", shortSha(want), shortSha(got))
	}

	if kind == kindIPK {
		// Router-leg install (H6, корректив архкома): пакетная семантика —
		// opkg install несёт preinst/postinst (engine-guard вало-25.12 живёт
		// в postinst, зависимости объявлены в control), поэтому установка НЕ
		// ручная раскладка бинаря. Порядок гейтов:
		//  1. pre-install проверка РАСПАКОВАННОГО бинаря (exec + version) —
		//     INC-1712-класс (чужая арх в пакете) ловится ДО любых мутаций:
		//     живой /opt/sbin/kgate остаётся целым;
		//  2. opkg install ipk;
		//  3. post-update проверка живого exe — пак реально положил версию
		//     релиза (провал = громкий FAIL до S99-рестарта ветки ниже).
		// Анти-downgrade floor: сюда доходит только строго более свежий
		// релиз (Compare-гейт в Run; локально-новее = отказ), force-флагов
		// (--force-downgrade/--force-architecture) в дереве глаголов нет
		// и не появляется (конструктивный запрет, cmdtree-пин волны G).
		bin := filepath.Join(filepath.Dir(exe), ".kgate-new.tmp")
		os.Remove(bin)
		if err := extractIPKBinary(tmp, bin); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("распаковка ipk (pre-install проверка): %w", err)
		}
		if err := verifyNewBinary(bin, rel.TagName); err != nil {
			os.Remove(bin)
			os.Remove(tmp)
			return fmt.Errorf("pre-install проверка нового бинаря: %w", err)
		}
		os.Remove(bin)
		if err := installIPK(tmp, exe); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("установка ipk: %w", err)
		}
		os.Remove(tmp)
		if err := verifyNewBinary(exe, rel.TagName); err != nil {
			return fmt.Errorf("пост-update проверка после opkg: %w (стек ещё на старых процессах; S99kgate stop && start только после починки пакета)", err)
		}
		return nil
	}

	// unpack the binary and atomically swap it in (client tar.gz path —
	// байт-в-байт прежняя механика, H6 её не трогает)
	bin := filepath.Join(filepath.Dir(exe), ".kgate-new.tmp")
	os.Remove(bin)
	if err := extractMember(tmp, "kgate", bin); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("распаковка: %w", err)
	}
	os.Remove(tmp)
	if err := os.Rename(bin, exe); err != nil {
		os.Remove(bin)
		return fmt.Errorf("замена бинарника: %w", err)
	}
	return nil
}

// extractIPKBinary pulls the kgate binary out of an Entware ipk (pre-install
// проверка applyUpdate). The ipk is gzip(tar){./debian-binary,
// ./control.tar.gz, ./data.tar.gz} (classic Debian ar is NOT readable by this
// opkg — format note in scripts/build-ipk.sh); the binary lives in
// data.tar.gz at opt/sbin/kgate (cp target line there), so unpacking is two
// tar.gz hops. extractMember's suffix match handles both "./data.tar.gz" and
// "opt/sbin/kgate" spellings.
func extractIPKBinary(ipkPath, dst string) error {
	data := dst + ".data"
	os.Remove(data)
	defer os.Remove(data)
	if err := extractMember(ipkPath, "data.tar.gz", data); err != nil {
		return fmt.Errorf("data.tar.gz внутри ipk: %w", err)
	}
	return extractMember(data, "kgate", dst)
}

// installIPK — сеам установки ipk-ноги: прод — `opkg install <файл>` (Entware:
// зависимости control, preinst/postinst engine-guard исполняет пакетник;
// целевой путь пакета — /opt/sbin/kgate). Тесты подменяют (реальный opkg в
// юнитах не дёргается). exe передаётся, чтобы отказ/эмуляция были привязаны
// к цели, но прод его не переопределяет (путь владеет opkg).
var installIPK = func(ipkPath, exe string) error {
	// PATH апдейтера может не знать /opt/bin (запуск вне интерактивной сессии
	// Entware): штатные места — PATH, затем /opt/bin/opkg; нет обоих =
	// честный отказ с ручной инструкцией (CR-019: без скрытых костылей).
	bin, lerr := exec.LookPath("opkg")
	if lerr != nil {
		if _, serr := os.Stat("/opt/bin/opkg"); serr == nil {
			bin = "/opt/bin/opkg"
		} else {
			return &fatalError{errors.New("opkg не найден (ни в PATH, ни /opt/bin/opkg) — установить ipk нечем; проверь Entware или поставь руками: opkg install <ipk> (sha по checksums-sha256.txt того же релиза)")}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), opkgTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "install", ipkPath).CombinedOutput()
	if err != nil {
		return &fatalError{fmt.Errorf("opkg install %s: %v — %s (ipk-временщик удалён; живой бинарь не перезапускался — после починки пакета повтори kgate update)",
			filepath.Base(ipkPath), err, firstLine(string(out)))}
	}
	return nil
}

// verifyNewBinary runs `<path> version` and requires the release version
// (kgate version emits "kgate <ver> (serve + mTLS client + deployer)"). Used
// by the ipk leg twice (H6): BEFORE opkg install on the freshly unpacked
// binary (exec format error = чужая архитектура в пакете, класс INC-1712) and
// AFTER the install on the live exe (post-update проверка: пакет действительно
// положил версию релиза). Package-level var so tests can stub the exec (the
// same knob convention as the timing vars above).
var verifyNewBinary = func(path, tag string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("новый бинарь не исполняется на этой машине (%v: %s)", err, firstLine(string(out)))
	}
	want := "kgate " + strings.TrimPrefix(tag, "v")
	if s := string(out); !strings.Contains(s, want) {
		return fmt.Errorf("новый бинарь рапортует %q, ожидалось %q — ассет не соответствует этой машине/релизу", firstLine(s), want)
	}
	return nil
}

// firstLine trims output to its first line (loud strings stay one-liners even
// when a remote/script prints a stack).
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// wantedSha extracts the checksum line for name from goreleaser's
// checksums-sha256.txt ("<hex>  <name>" format).
func wantedSha(sums []byte, name string) string {
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == name {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

// extractMember pulls a single file out of a tar.gz archive into dst.
func extractMember(archivePath, member, dst string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("файл %q не найден в архиве", member)
		}
		if err != nil {
			return err
		}
		if h.Name == member || strings.HasSuffix(h.Name, "/"+member) {
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			return out.Close()
		}
	}
}

// latestRelease queries the GitHub Releases API (anonymous; the repo is public).
func latestRelease() (*Release, error) {
	req, err := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	var lastErr error
	for _, hc := range apiClients() {
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			return nil, fmt.Errorf("в %s ещё нет релизов", repo)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
			continue
		}
		var rel Release
		err = json.NewDecoder(resp.Body).Decode(&rel)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		return &rel, nil
	}
	if lastErr == nil {
		lastErr = errors.New("нет доступных HTTP-клиентов")
	}
	return nil, lastErr
}

// twoSidedUpdateNote — UX двухстороннего обновления (нога C4a волны C):
// ноутбук и роутер несут НЕЗАВИСИМЫЕ копии бинаря; `kgate update` обновляет
// только ту сторону, где исполнен. Другой стороне — громкая инструкция её
// легальным путём: роутер-лег обновляется пушем стека обновлённым бинарем
// (deploy --only files; финальный автогейт деплоя подтверждает туннель),
// ноутбучная — тем же kgate update на ноутбуке.
func twoSidedUpdateNote(routerLeg bool) []string {
	if routerLeg {
		return []string{
			"вторая сторона обновления — ноутбук: его копия бинаря осталась прежней; обнови её тем же kgate update на ноутбуке",
		}
	}
	return []string{
		"вторая сторона обновления — роутер: его копия бинаря осталась прежней. Обнови лег с этого (обновлённого) бинаря:",
		"  kgate deploy --only files   (пуш стека по ssh; финальный автогейт подтвердит туннель)",
	}
}

// Run executes the self-update and returns the process exit code.
func Run(appVersion string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Println("FAIL: не могу определить путь бинарника:", err)
		return 1
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		fmt.Println("FAIL:", err)
		return 1
	}
	fmt.Printf("kgate %s — проверяю обновления (github.com/%s)\n", appVersion, repo)

	rel, err := latestRelease()
	if err != nil {
		fmt.Println("FAIL:", err)
		return 1
	}
	switch Compare(appVersion, rel.TagName) {
	case 0:
		fmt.Printf("установлена последняя версия (%s) — обновление не требуется\n", appVersion)
		return 0
	case 1:
		fmt.Printf("локальная версия (%s) новее релиза (%s) — обновление не выполняю\n", appVersion, rel.TagName)
		return 0
	}

	// H6 + корректив архкома (role-mix гейт): нога определяется ДО выбора
	// артефакта. Роутер-нога НИКОГДА не берёт ноутбуковый tar.gz — на
	// aarch64-роутере прежний селектор отдавал linux_arm64.tar.gz, т.е.
	// deployer-бинарь поверх роутерного (находка SysEng 31.12). Роутер идёт
	// только ipk-каналом своей архитектуры (arm64→aarch64-3.10, mipsle→
	// mipsel-3.4); mipsle — ipk всегда; остальные платформы — прежний
	// goreleaser tar.gz без изменений.
	_, statErr := os.Stat("/opt/etc/init.d/S99kgate")
	isRouter := statErr == nil
	asset, kind := rel.pickArtifact(runtime.GOOS, runtime.GOARCH, isRouter)
	if asset == nil {
		switch {
		case kind == kindIPK && isRouter:
			want, _ := IpkRouterName(runtime.GOARCH, strings.TrimPrefix(rel.TagName, "v"))
			fmt.Printf("FAIL: релиз %s не несёт роутерный ipk %s — роутер-нога обновляется ТОЛЬКО ipk-каналом (ассеты релиза + checksums-sha256.txt + opkg-фид); ноутбуковый tar.gz на роутер не ставится (role-mix, v1.19.8). Доступны:\n", rel.TagName, want)
		case kind == kindIPK:
			// честный отказ вместо прежнего «нет артефакта linux/mipsle»:
			// имя ожидаемого ipk по номенклатуре фида — оператор видит, что
			// именно отсутствует в релизе.
			fmt.Printf("FAIL: в релизе %s нет mipsel-артефакта %s (ipk-канал: ассеты релиза + checksums-sha256.txt + opkg-фид). Доступны:\n",
				rel.TagName, IpkMipselName(strings.TrimPrefix(rel.TagName, "v")))
		default:
			fmt.Printf("FAIL: в релизе %s нет артефакта для %s/%s. Доступны:\n", rel.TagName, runtime.GOOS, runtime.GOARCH)
		}
		for _, a := range rel.Assets {
			fmt.Println("  -", a.Name)
		}
		return 1
	}
	fmt.Printf("обновление: %s → %s (%s, %d байт)\n", appVersion, rel.TagName, asset.Name, asset.Size)

	// download (resume/retry), checksum-verify and atomic swap — integrity
	// is mandatory: no matching checksum, no install.
	if err := applyUpdate(exe, rel, asset, kind, stderrProgress); err != nil {
		fmt.Println("FAIL:", err)
		return 1
	}
	fmt.Printf("обновлено: %s (%s)\n", rel.TagName, exe)

	// on the router: restart the service detached — S99 stop does killall kgate,
	// which would otherwise kill THIS process mid-flight. Proxy0 опускается при
	// stop и поднимется автоматически (boot_autoup) через ~25-40с.
	// (isRouter посчитан выше — тот же стат нужен селектору артефакта, H6.)
	if isRouter {
		// ENGINE-ГАРД (k8-план v1.19.4 P1-2, инцидент 25.12): полевой движок
		// против объявленного пина engine.pin — restore-подсказка живёт в
		// выводе update по плану. Чек ДО рестарта сервиса: WARN виден
		// оператору сразу, а не в boot.log после рестарта. NoPin — тихо
		// (легаси-инсталляции); Match/NoEngine/BadPin решает демон при
		// старте (update лишь дублирует Mismatch в stdout оператору).
		if res := engineguard.Check(engineguard.EnginePath, engineguard.PinPath); res.Status == engineguard.StatusMismatch {
			fmt.Println("=== ENGINE-ГАРД: полевой движок не соответствует объявленному пину ===")
			for _, line := range res.Loud() {
				fmt.Println(line)
			}
			fmt.Println("обновление продолжится, но туннель может не подняться на чужом движке — восстанови движок ДО рестарта сервиса")
		}
		fmt.Println("перезапускаю S99kgate (туннель поднимется автоматически за ~30-60с)…")
		// stop+start вместо restart: у S99, установленного старыми версиями kgate,
		// restart-кейса нет — self-update обязан работать с любым установленным
		// скриптом (и совет при провале такой же: stop && start, НЕ restart —
		// на legacy-S99 restart = usage с rc=0, тихий NO-OP).
		// &&-дисциплина: прежняя
		// «;»-цепочка глотала честный rc stop (BUG-S99: stop rc!=0 = смерть не
		// подтверждена) и рапортовала «обновлено» при старом бинаре.
		// exec-редирект (каскад BUG-S99): вывод цепочки по умолчанию уходит
		// в boot.log — но у него честная асимметрия: boot-маркеры демона и
		// verdict-echo открывают файл ЯВНЫМ `>>` (актуальный файл всегда),
		// а success-литералы start едут по exec-fd — при (кап boot.log ∧
		// успешный старт) exec-fd указывает на осироченный инод и
		// success-литерал теряется (маркер демона при этом в актуальном
		// файле — успех верифицируется им, см. ghost-fd ниже).
		// sleep 1 перед stop (Design): updater сам comm=kgate — killall в
		// stop сразил бы его до выхода (rc=143 без указателя); секунда даёт
		// updater'у допечатать и выйти.
		// Ghost-fd (Security+Design): verdict-echo открывает boot.log ЯВНЫМ
		// `>>` — inherited exec-fd после возможного капа (tmp+mv в start)
		// остаётся на осироченном (отвязанном от пути) иноде — вердикт улетел
		// бы в невидимый инод.
		cmd := exec.Command("/bin/sh", "-c",
			`exec >> /opt/var/log/kgate-boot.log 2>&1
sleep 1
if /opt/etc/init.d/S99kgate stop && { sleep 1; /opt/etc/init.d/S99kgate start; }; then exit 0; fi
echo "update: перезапуск НЕ ПОДТВЕРЖДЁН (stop/start rc!=0) — обновлённый бинарник НЕ активен, сделай вручную: S99kgate stop && S99kgate start" >> /opt/var/log/kgate-boot.log
exit 1`)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			fmt.Println("WARN: перезапуск не запущен — сделай вручную:", err)
		} else {
			fmt.Println("kgate обновлён, сервис перезапускается (вердикт перезапуска — в kgate-boot.log).")
		}
	} else {
		fmt.Println("новая версия установлена; перезапусти сервис/процесс вручную (на этом хосте S99kgate нет).")
	}
	// двухсторонний UX (нога C4a): вторая сторона обновления получает
	// громкую инструкцию — роутер-лег (deploy --only files) или ноутбук
	// (kgate update там).
	for _, line := range twoSidedUpdateNote(isRouter) {
		fmt.Println(line)
	}
	return 0
}
