// Tests for the relay rebirth guard + quiet aggregation (wave B leg B1,
// relayguard.go). Coverage per the leg brief:
//
//   - backoff schedule: base/multiplier sequence, cap, reset on success;
//   - rate-limit window: per-dst dial budget, window rollover;
//   - restart semantics: a fresh daemon starts unthrottled; the gate never
//     sleeps (owner off-click / shutdown are never delayed);
//   - dead-endpoint simulation: bounded real upstream dials per window,
//     bounded fd usage at the engine, bounded log lines per window;
//   - per-connection noise: N attempts in a window → ≤K log lines.
package daemon

import (
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kgate/internal/model"
)

// guardClock — fake clock for guard/agg decisions; tests advance it
// explicitly. Thread-safe: the relay calls it from conn goroutines.
type guardClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *guardClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *guardClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newRelayGuardDaemon — Daemon with a temp kgate.log (readRelayLog) and
// pre-seeded guard/aggregator on the fake clock (bypasses lazy init).
func newRelayGuardDaemon(t *testing.T, clk *guardClock) *Daemon {
	t.Helper()
	cfg := &model.Config{}
	cfg.Daemon.Log = filepath.Join(t.TempDir(), "relay.log")
	d := &Daemon{cfg: cfg}
	d.rebirth = &rebirthGuard{entries: map[string]*rebirthEntry{}, now: clk.Now}
	d.quiet = &quietAgg{entries: map[string]*quietEntry{}, now: clk.Now}
	return d
}

// TestRebirthDelay_Schedule — 10s ×2 per failure, cap 10m from the 7th
// failure (10s<<6=640s > 600s), no panic on overflow, n<1 clamps.
func TestRebirthDelay_Schedule(t *testing.T) {
	want := []time.Duration{
		10 * time.Second,
		20 * time.Second,
		40 * time.Second,
		80 * time.Second,
		160 * time.Second,
		320 * time.Second,
		rebirthBackoffCap, // 640s > cap
		rebirthBackoffCap,
	}
	for i, w := range want {
		if got := rebirthDelay(i + 1); got != w {
			t.Fatalf("rebirthDelay(%d) = %s, want %s", i+1, got, w)
		}
	}
	if got := rebirthDelay(100); got != rebirthBackoffCap {
		t.Fatalf("rebirthDelay(100) = %s, want cap (shift overflow must collapse)", got)
	}
	if got := rebirthDelay(0); got != rebirthBackoffBase {
		t.Fatalf("rebirthDelay(0) = %s, want base (negative shift would panic)", got)
	}
}

// TestRebirthGuard_BackoffScheduleReset — the full episode lifecycle on a
// fake clock: enter backoff loudly on first failure, silent escalations,
// cap announced once, recovery resets, a new episode starts from the base.
func TestRebirthGuard_BackoffScheduleReset(t *testing.T) {
	clk := &guardClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	d := newRelayGuardDaemon(t, clk)
	dst := "192.168.67.178:8443"

	// healthy endpoint: first attempt allowed
	if !d.rebirthAllow(dst) {
		t.Fatal("first attempt to a fresh dst must be allowed")
	}

	// first failure → enter backoff loudly, base step
	d.rebirthOutcome(dst, false, "upstream rejected: rep=5")
	log1 := readRelayLog(t, d)
	if n := strings.Count(log1, "вход в backoff"); n != 1 {
		t.Fatalf("enter-backoff lines = %d, want 1; log:\n%s", n, log1)
	}
	if !strings.Contains(log1, "backoff 10s") {
		t.Fatalf("enter line must name the base step 10s; log:\n%s", log1)
	}

	// inside the backoff delay: gated
	if d.rebirthAllow(dst) {
		t.Fatal("attempt inside backoff delay must be gated")
	}
	clk.Advance(9 * time.Second)
	if d.rebirthAllow(dst) {
		t.Fatal("attempt at base-1s must still be gated")
	}
	clk.Advance(1 * time.Second)
	if !d.rebirthAllow(dst) {
		t.Fatal("attempt after the base delay must be allowed")
	}

	// escalation: silent, next step 20s
	d.rebirthOutcome(dst, false, "upstream rejected: rep=5")
	if n := strings.Count(readRelayLog(t, d), "вход в backoff"); n != 1 {
		t.Fatalf("escalation must be silent (enter lines = %d, want 1)", n)
	}
	clk.Advance(19 * time.Second)
	if d.rebirthAllow(dst) {
		t.Fatal("attempt at step2-1s must be gated")
	}
	clk.Advance(1 * time.Second)
	if !d.rebirthAllow(dst) {
		t.Fatal("attempt after step2 delay must be allowed")
	}

	// walk to the cap: failures 3..7 (40s,80s,160s,320s,cap)
	steps := []time.Duration{40 * time.Second, 80 * time.Second, 160 * time.Second, 320 * time.Second, rebirthBackoffCap}
	for i, step := range steps {
		d.rebirthOutcome(dst, false, "upstream rejected: rep=5")
		fails := i + 3
		if d.rebirthAllow(dst) {
			t.Fatalf("attempt immediately after failure #%d must be gated", fails)
		}
		clk.Advance(step - time.Second)
		if d.rebirthAllow(dst) {
			t.Fatalf("attempt 1s before the step-%s delay must be gated", step)
		}
		clk.Advance(time.Second)
		if !d.rebirthAllow(dst) {
			t.Fatalf("attempt after the step-%s delay must be allowed", step)
		}
	}
	logCap := readRelayLog(t, d)
	if n := strings.Count(logCap, "backoff достиг капа"); n != 1 {
		t.Fatalf("cap-reached lines = %d, want 1 (once per episode); log:\n%s", n, logCap)
	}

	// one more failure past the cap: cap line stays at 1
	d.rebirthOutcome(dst, false, "upstream rejected: rep=5")
	if n := strings.Count(readRelayLog(t, d), "backoff достиг капа"); n != 1 {
		t.Fatalf("cap line must not repeat (got %d)", n)
	}
	if d.rebirthAllow(dst) {
		t.Fatal("attempt inside the cap delay must be gated")
	}

	// success → recovery line + reset; next failure starts a fresh episode
	d.rebirthOutcome(dst, true, "")
	logRec := readRelayLog(t, d)
	if n := strings.Count(logRec, "восстановлен после"); n != 1 {
		t.Fatalf("recovery lines = %d, want 1; log:\n%s", n, logRec)
	}
	if !strings.Contains(logRec, "восстановлен после 8 отказов") {
		t.Fatalf("recovery line must carry the episode length; log:\n%s", logRec)
	}
	if !d.rebirthAllow(dst) {
		t.Fatal("healthy dst must never stay throttled (reset on success)")
	}
	d.rebirthOutcome(dst, false, "upstream rejected: rep=5")
	if n := strings.Count(readRelayLog(t, d), "вход в backoff"); n != 2 {
		t.Fatalf("a fresh episode must re-announce entry (enter lines = %d, want 2)", n)
	}
	if d.rebirthAllow(dst) {
		t.Fatal("fresh episode must gate immediately (base delay re-armed)")
	}
}

// TestRebirthGuard_WindowBudget — the per-window dial budget is an
// independent bound: budget spent → gated until the window rolls over,
// even outside any backoff delay.
func TestRebirthGuard_WindowBudget(t *testing.T) {
	clk := &guardClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	d := newRelayGuardDaemon(t, clk)
	dst := "10.1.10.1:443"

	d.rebirth.entries[dst] = &rebirthEntry{winStart: clk.Now(), winDials: rebirthWindowDialBudget}
	if d.rebirthAllow(dst) {
		t.Fatal("attempt past the window budget must be gated")
	}
	clk.Advance(rebirthWindow - time.Second)
	if d.rebirthAllow(dst) {
		t.Fatal("window must not roll over early")
	}
	clk.Advance(time.Second)
	if !d.rebirthAllow(dst) {
		t.Fatal("window rollover must refresh the dial budget")
	}
	if d.rebirth.entries[dst].winDials != 1 {
		t.Fatalf("allowed attempt must consume budget (winDials=%d, want 1)",
			d.rebirth.entries[dst].winDials)
	}
}

// TestRebirthGuard_RestartSemantics — the guard is in-memory by design: a
// fresh daemon (restart) starts unthrottled and re-bounds within the first
// window; the gate never sleeps, so shutdown/toggle-off are never delayed.
func TestRebirthGuard_RestartSemantics(t *testing.T) {
	clk := &guardClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	old := newRelayGuardDaemon(t, clk)
	dst := "192.168.67.178:8443"
	// episode deep in the cap on the "old" daemon
	for i := 0; i < 10; i++ {
		if !old.rebirthAllow(dst) {
			clk.Advance(rebirthBackoffCap) // keep feeding failures past gates
		}
		old.rebirthOutcome(dst, false, "upstream rejected: rep=5")
	}
	if old.rebirthAllow(dst) {
		t.Fatal("old daemon must be throttled for this dst")
	}

	// restart: a fresh daemon shares nothing — first attempt goes through
	fresh := newRelayGuardDaemon(t, clk)
	if !fresh.rebirthAllow(dst) {
		t.Fatal("fresh daemon (restart) must allow the first attempt")
	}

	// the gate decides, never sleeps: 1000 gated calls are instant
	gated := newRelayGuardDaemon(t, clk)
	gated.rebirth.entries[dst] = &rebirthEntry{winStart: clk.Now(),
		winDials: rebirthWindowDialBudget, nextDial: clk.Now().Add(rebirthBackoffCap)}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if gated.rebirthAllow(dst) {
			t.Fatal("seeded entry must gate every call")
		}
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("gated path must not sleep (1000 calls took %s)", el)
	}
}

// rejectingSingbox — mock engine upstream that accepts the SOCKS5 greeting
// but rejects every CONNECT/ASSOCIATE request (rep=5) — the field-storm
// dead-endpoint behavior. flaky mode: the first failFirst requests reject,
// then succeed (dead → healed endpoint).
type rejectingSingbox struct {
	addr      string
	dialed    chan struct{} // one send per accepted upstream conn
	failFirst int           // 0 = always reject; N>0 = reject the first N requests
	handled   atomic.Int64
}

func startRejectingSingbox(t *testing.T, failFirst int) *rejectingSingbox {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("rejecting upstream listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	m := &rejectingSingbox{addr: ln.Addr().String(), dialed: make(chan struct{}, 64), failFirst: failFirst}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m
}

func (m *rejectingSingbox) serve(c net.Conn) {
	defer c.Close()
	select {
	case m.dialed <- struct{}{}:
	default:
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if n := int(hdr[1]); n > 0 {
		if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
			return
		}
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var addrLen int
	switch req[3] {
	case 1:
		addrLen = 4
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		addrLen = 1 + int(l[0])
	case 4:
		addrLen = 16
	default:
		return
	}
	if _, err := io.ReadFull(c, make([]byte, addrLen+2)); err != nil {
		return
	}
	m.handled.Add(1)
	if m.failFirst == 0 || m.handled.Load() <= int64(m.failFirst) {
		socksReply(c, 5, 1, net.IPv4zero, 0) // rep=5 — connection refused/timeout class
		return
	}
	// healed: reply success and echo — the relay pipes both directions
	if err := socksReply(c, 0, 1, net.IPv4(127, 0, 0, 1), 1080); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, c)
}

// TestRelayGuard_DeadEndpointBounded — the storm simulation: a dead endpoint
// hammered through the relay yields at most rebirthWindowDialBudget real
// upstream dials in the first window (1 in the solo, race-free case), bounded
// engine fds, bounded log lines; the client surface is unchanged (bogus bind
// reply on every attempt, allowed or gated).
func TestRelayGuard_DeadEndpointBounded(t *testing.T) {
	m := startRejectingSingbox(t, 0) // always rejects — dead endpoint
	relayAddr, d := startTestRelay(t, m.addr)
	dstHdr := ipv4Hdr(192, 168, 67, 178, 8443)

	// attempt #1: the only allowed dial of the window (it fails)
	c1, rep := socksClient(t, relayAddr, 1, dstHdr)
	if rep[1] != 0 {
		t.Fatalf("bogus bind expected on allowed attempt, rep=%d", rep[1])
	}
	await(t, m.dialed, "first upstream dial")
	_ = c1.Close()

	// attempts #2..#30: inside the backoff delay — locally gated; the window
	// dial budget is the hard bound. Under heavy parallel-test CPU load a few
	// attempts may race past the gate BEFORE attempt #1's failure lands —
	// each consumes the window budget, so the bound (≤rebirthWindowDialBudget
	// real dials per dst per window) holds deterministically; solo it is 1.
	for i := 2; i <= 30; i++ {
		ci, rep := socksClient(t, relayAddr, 1, dstHdr)
		if rep[1] != 0 {
			t.Fatalf("attempt #%d: bogus bind expected on gated attempt too, rep=%d", i, rep[1])
		}
		_ = ci.Close()
	}
	time.Sleep(150 * time.Millisecond) // settle: let racing outcomes land
	if dials := m.handled.Load(); dials < 1 || dials > int64(rebirthWindowDialBudget) {
		t.Fatalf("upstream saw %d CONNECTs, want 1..%d (storm bound: window dial budget)", dials, rebirthWindowDialBudget)
	}

	logAll := readRelayLog(t, d)
	for name, want := range map[string]int{
		"вход в backoff":    1, // loud, one transition line
		"upstream-reject":   1, // quiet: first event of the window
		"rebirth-gated":     1, // quiet: first gated attempt of the window
		"upstream accepted": 1, // life sample: only the allowed attempt logged it
	} {
		if n := strings.Count(logAll, name); n != want {
			t.Fatalf("%s lines = %d, want %d; log:\n%s", name, n, want, logAll)
		}
	}
	// bounded log lines overall: 30 attempts → ≤5 lines (4 counted + slack)
	if n := strings.Count(logAll, "relay:"); n > 5 {
		t.Fatalf("log line bound exceeded: %d lines for 30 attempts (want ≤5):\n%s", n, logAll)
	}
}

// TestRelayGuard_RecoveryAfterHeal — fail → gated → heal detection on the
// next allowed dial → reset: recovery line, subsequent attempts dial freely.
func TestRelayGuard_RecoveryAfterHeal(t *testing.T) {
	m := startRejectingSingbox(t, 1) // first CONNECT rejects, then heal
	relayAddr, d := startTestRelay(t, m.addr)
	dstHdr := ipv4Hdr(192, 168, 67, 178, 8443)

	// attempt 1: allowed, rejected → backoff 10s
	c, _ := socksClient(t, relayAddr, 1, dstHdr)
	_ = c.Close()
	await(t, m.dialed, "dial #1 (rejected)")
	// the outcome lands asynchronously (the relay handler must read rep=5
	// first): wait for the loud enter-backoff line before the next attempt
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(readRelayLog(t, d), "вход в backoff") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// attempt 2: gated (backoff), no dial
	c, _ = socksClient(t, relayAddr, 1, dstHdr)
	_ = c.Close()
	time.Sleep(100 * time.Millisecond)
	if n := len(m.dialed); n != 0 {
		t.Fatalf("gated attempt reached the upstream (extra = %d)", n)
	}

	// attempt 3 still gated: the recovery probe is not due yet
	time.Sleep(50 * time.Millisecond)
	c, _ = socksClient(t, relayAddr, 1, dstHdr)
	_ = c.Close()
	time.Sleep(100 * time.Millisecond)
	if n := len(m.dialed); n != 0 {
		t.Fatalf("second gated attempt reached the upstream (extra = %d)", n)
	}
	if n := strings.Count(readRelayLog(t, d), "вход в backoff"); n != 1 {
		t.Fatalf("enter-backoff lines = %d, want 1", n)
	}

	// heal detection: shrink the backoff — advance the guard clock past the
	// base delay by re-arming the entry (restart-immune semantics in prod:
	// real time passes; here we fast-forward the seeded guard's clock).
	d.rebirth.mu.Lock()
	if e := d.rebirth.entries["192.168.67.178:8443"]; e != nil {
		e.nextDial = time.Now().Add(-time.Second)
	}
	d.rebirth.mu.Unlock()

	// attempt 4: allowed; upstream healed → success → reset + recovery line
	c4, _ := socksClient(t, relayAddr, 1, dstHdr)
	_ = c4.Close()
	await(t, m.dialed, "dial #4 (healed)")
	// wait for the outcome to land (pipe teardown is async)
	recDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(recDeadline) {
		if strings.Contains(readRelayLog(t, d), "восстановлен после 1 отказов") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	logAll := readRelayLog(t, d)
	if !strings.Contains(logAll, "восстановлен после 1 отказов") {
		t.Fatalf("recovery line missing after a healed dial; log:\n%s", logAll)
	}

	// reset confirmed: the next attempt dials immediately (no gating state)
	c5, _ := socksClient(t, relayAddr, 1, dstHdr)
	_ = c5.Close()
	await(t, m.dialed, "dial #5 (post-reset, immediate)")
}

// TestQuietAgg_WindowAggregation — 50 events in one window → 1 immediate
// line; the suppressed count flushes as one aggregate line at the next
// window; keys are independent.
func TestQuietAgg_WindowAggregation(t *testing.T) {
	clk := &guardClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	d := newRelayGuardDaemon(t, clk)

	for i := 0; i < 50; i++ {
		d.relayQuiet("upstream-reject", "192.168.67.178:8443", fmt.Sprintf("err #%d", i))
	}
	log1 := readRelayLog(t, d)
	if n := strings.Count(log1, "upstream-reject"); n != 1 {
		t.Fatalf("50 events in one window must log once (got %d):\n%s", n, log1)
	}
	if !strings.Contains(log1, "(окно 1m0s: 1)") {
		t.Fatalf("first-event line missing; log:\n%s", log1)
	}

	// independent key: its own first-event line
	d.relayQuiet("upstream-dial", "127.0.0.1:1080", "connection refused")
	if n := strings.Count(readRelayLog(t, d), "upstream-dial"); n != 1 {
		t.Fatal("second key must aggregate independently")
	}

	// window rollover: suppressed 49 flush as one aggregate line, then the
	// new window's first event logs immediately
	clk.Advance(quietWindow + time.Second)
	d.relayQuiet("upstream-reject", "192.168.67.178:8443", "err again")
	log2 := readRelayLog(t, d)
	if !strings.Contains(log2, "+49 повторов за предыдущее окно") {
		t.Fatalf("aggregate flush line missing; log:\n%s", log2)
	}
	if n := strings.Count(log2, "+49 повторов"); n != 1 {
		t.Fatalf("flush line must appear exactly once (got %d)", n)
	}
}

// TestQuietAgg_TableBound — the aggregator table stays bounded under churn:
// fully-reported expired windows are evictable when the table overflows.
func TestQuietAgg_TableBound(t *testing.T) {
	clk := &guardClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	d := newRelayGuardDaemon(t, clk)
	// overflow the table with single-event keys (logged == events → evictable
	// after their window expires)
	for i := 0; i < rebirthMaxEntries+50; i++ {
		d.relayQuiet("noise", strconv.Itoa(i), "x")
	}
	clk.Advance(quietWindow + time.Second)
	// one more event: rollover + eviction pass
	d.relayQuiet("noise", "keepalive-key", "x")
	if len(d.quiet.entries) > rebirthMaxEntries {
		t.Fatalf("quiet table exceeded its bound: %d entries", len(d.quiet.entries))
	}
}

// TestQuietAgg_UDPRejectBounded — the UDP associate legs aggregate too:
// repeated associate failures against a rejecting upstream → ≤2 lines.
func TestQuietAgg_UDPRejectBounded(t *testing.T) {
	m := startRejectingSingbox(t, 0)
	relayAddr, d := startTestRelay(t, m.addr)
	for i := 0; i < 6; i++ {
		c, rep := socksClient(t, relayAddr, 3, ipv4Hdr(0, 0, 0, 0, 0)) // UDP ASSOCIATE
		if rep[1] != 5 {
			// rep=5 is the pre-existing honest failure surface of the UDP
			// associate leg (socksReply failure code, unchanged by this leg)
			t.Fatalf("udp associate: rep=%d, want the existing rep=5 failure", rep[1])
		}
		_ = c.Close()
	}
	time.Sleep(150 * time.Millisecond)
	logAll := readRelayLog(t, d)
	if n := strings.Count(logAll, "udp-reject"); n != 1 {
		t.Fatalf("udp-reject lines = %d, want 1 (windowed aggregate); log:\n%s", n, logAll)
	}
	// the ndm keepalive semantics are untouched: each associate still got a
	// reply and its own upstream dial (UDP path is NOT gated, card fdadf91b)
	if n := strings.Count(logAll, "rebirth-gated"); n != 0 {
		t.Fatalf("UDP must stay ungated (gated lines = %d)", n)
	}
}

// TestRelayGuard_HonestErrorsStayLoud — client protocol errors are not
// retry noise: "not SOCKS5" still logs on every occurrence (existing field
// contract, logrotate_test asserts the same line via its own path).
func TestRelayGuard_HonestErrorsStayLoud(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startTestRelay(t, m.serveAddr)
	for i := 0; i < 3; i++ {
		bad, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("bad client dial: %v", err)
		}
		_, _ = bad.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		bad.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadAll(bad)
		bad.Close()
	}
	logAll := readRelayLog(t, d)
	if n := strings.Count(logAll, "not SOCKS5 - closing"); n != 3 {
		t.Fatalf("honest protocol errors must stay loud (got %d, want 3):\n%s", n, logAll)
	}
}
