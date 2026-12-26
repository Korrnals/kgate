// Rebirth guard + quiet log aggregation for the relay (wave B leg B1,
// roadmap plan-ID B1).
//
// Field storms 24.12 and 25.12×2 (memory cards fdadf91b / 2e379f77 /
// ecbc548d): when the SNX session dies, the SNX transport client — an ndm-side,
// restart-immune state-driven retry loop outside this codebase — re-dials the
// dead endpoint through this relay 1-7 conn/s. Every attempt costs an upstream
// dial, an engine-side dial (per-connection "dial tcp … i/o timeout" ERROR
// lines in singbox.log), held fds and conntrack — the storm reached 14.3k fds
// vs a quiet base of ~82, plus swap thrash and the ndm circuit breaker. kgate
// cannot touch ndm (hard boundary: ndm/NVRAM/SNX static routes are out of
// scope), but it owns the gate: relayguard bounds per-destination retry
// damage while leaving honest user-traffic errors untouched.
//
// Two mechanisms, both in-process, no timers/goroutines:
//
//  1. rebirthGuard — per-destination exponential backoff (base 10s, ×2, cap
//     10m) + a per-window dial budget (rate limit) on top. Allowed attempts
//     proceed exactly as before; failed attempts arm the backoff; a successful
//     upstream CONNECT resets the entry. Gated attempts never reach the
//     upstream dial — they get today's dead-endpoint client surface (bogus
//     bind + immediate close) at negligible cost (no engine dial, no held
//     fds, no singbox.log ERROR line). State is in-memory by design: a daemon
//     restart clears it, but the budget re-arms within the first window, so
//     the ndm retry loop stays bounded across restarts too ("state-driven
//     remains, but bounded"). No sleeps on the gate path: owner's toggle-off
//     and shutdown are never delayed by this code.
//
//     Loud logging is transition-only, one line per transition: enter backoff
//     (first failure of an episode), cap reached (once per episode), recovery
//     (success after ≥1 failure). Attempts and escalations inside an episode
//     are silent — their volume lives in the quiet aggregator counters.
//
//  2. quietAgg — windowed aggregation for per-attempt/per-connection noise
//     (upstream dial errors, upstream rejects, gated attempts). First event of
//     a window per key is logged immediately; the rest of the window is
//     suppressed and counted; the suppressed remainder is flushed as one
//     aggregate line when the next window opens for that key. Honest client
//     protocol errors ("not SOCKS5", ATYP, greeting) keep their always-loud
//     path — they are rare and are not retry noise.
package daemon

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Backoff schedule and budget of the rebirth guard. Values per the wave B
// brief: base ~10s, ×2, cap ~10m; the window budget is a second, independent
// bound so that even a fresh (post-restart) episode cannot exceed
// rebirthWindowDialBudget real upstream dials per destination per window.
const (
	rebirthBackoffBase = 10 * time.Second
	rebirthBackoffCap  = 10 * time.Minute
	rebirthWindow      = time.Minute
	// rebirthWindowDialBudget — real upstream dials per destination per
	// rebirthWindow. Backoff alone (10s→10m) already keeps dials ≪ this; the
	// budget is belt-and-braces for the first window of an episode and after
	// a daemon restart.
	rebirthWindowDialBudget = 6
	// rebirthMaxEntries — hard bound of the guard table (one entry per dst
	// with recent activity). On overflow, entries with no active failure
	// episode are dropped first; an entry is ~64 bytes, so the worst case
	// stays negligible on a 1GB box.
	rebirthMaxEntries = 1024
)

// Quiet-aggregation window. One immediate line per key per window plus one
// flush line carrying the suppressed count — ≤2 lines per key per window,
// whatever the event rate.
const quietWindow = time.Minute

// Quiet-aggregator categories (log line prefixes after "relay:").
const (
	quietCatRebirthGated   = "rebirth-gated"   // CONNECT gated by the guard (backoff/window)
	quietCatUpstreamDial   = "upstream-dial"   // relay→sing-box dial failed (engine down/rejecting)
	quietCatUpstreamReject = "upstream-reject" // sing-box CONNECT reply != success (dead dst/node)
	quietCatUDPReject      = "udp-reject"      // UDP associate leg: upstream dial/associate failed
)

// rebirthEntry — guard state of one destination (host:port of the CONNECT).
type rebirthEntry struct {
	fails        int       // consecutive failed upstream attempts (episode length)
	nextDial     time.Time // earliest next real upstream dial (backoff)
	winStart     time.Time // rate-limit window start
	winDials     int       // real dials issued in the current window
	episodeStart time.Time // first failure of the current episode
	capLogged    bool      // cap-reached loud line emitted for this episode
}

// rebirthGuard — per-destination backoff + window budget. All state under mu;
// now is a test seam (nil = time.Now).
type rebirthGuard struct {
	mu      sync.Mutex
	entries map[string]*rebirthEntry
	now     func() time.Time
}

// quietEntry — aggregation state of one key (category|dst).
type quietEntry struct {
	winStart time.Time
	events   int // events seen in the current window
	logged   int // events already reflected in emitted lines
}

// quietAgg — windowed per-key noise aggregation. All state under mu;
// now is a test seam (nil = time.Now).
type quietAgg struct {
	mu      sync.Mutex
	entries map[string]*quietEntry
	now     func() time.Time
}

// rebirthDelay — exponential backoff for the n-th consecutive failure:
// base ×2^(n-1), capped. n<1 clamps to the first step (a negative shift
// count would panic at runtime); shift overflow (n beyond ~40) and
// negative/zero results collapse to the cap (precedent: relayAcceptDelay).
func rebirthDelay(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	d := rebirthBackoffBase << (n - 1)
	if d <= 0 || d > rebirthBackoffCap {
		return rebirthBackoffCap
	}
	return d
}

// rebirthGuardFor — lazy nil-safe accessor. Tests construct Daemon{} directly
// (no constructor), so the guard appears on first use; rebirthMu only guards
// the one-time init and is uncontended afterwards.
func (d *Daemon) rebirthGuardFor() *rebirthGuard {
	d.rebirthMu.Lock()
	defer d.rebirthMu.Unlock()
	if d.rebirth == nil {
		g := &rebirthGuard{entries: make(map[string]*rebirthEntry)}
		g.now = time.Now
		d.rebirth = g
	}
	return d.rebirth
}

// quietAggFor — lazy nil-safe accessor (see rebirthGuardFor).
func (d *Daemon) quietAggFor() *quietAgg {
	d.quietMu.Lock()
	defer d.quietMu.Unlock()
	if d.quiet == nil {
		a := &quietAgg{entries: make(map[string]*quietEntry)}
		a.now = time.Now
		d.quiet = a
	}
	return d.quiet
}

// rebirthAllow gates one real upstream dial to dst. true = proceed (the
// attempt is counted against the window budget); false = gated — the caller
// must NOT dial upstream and must keep the client surface unchanged (bogus
// bind + close). Never sleeps: the only throttle is the decision itself, so
// owner actions (toggle off, restart) are never delayed by the guard.
func (d *Daemon) rebirthAllow(dst string) bool {
	g := d.rebirthGuardFor()
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowCall()
	if len(g.entries) > rebirthMaxEntries {
		// table bound: entries with no active failure episode and an expired
		// window are droppable — they only carry rate-limit bookkeeping
		for k, v := range g.entries {
			if v.fails == 0 && now.Sub(v.winStart) >= rebirthWindow {
				delete(g.entries, k)
				if len(g.entries) <= rebirthMaxEntries {
					break
				}
			}
		}
	}
	e := g.entries[dst]
	if e == nil {
		// first attempt to this dst: fresh window, allowed
		g.entries[dst] = &rebirthEntry{winStart: now, winDials: 1}
		return true
	}
	if now.Before(e.nextDial) {
		return false // inside the backoff delay of the current episode
	}
	if now.Sub(e.winStart) >= rebirthWindow {
		e.winStart = now // window rollover: budget refreshes
		e.winDials = 0
	}
	if e.winDials >= rebirthWindowDialBudget {
		return false // window budget spent — rate limit
	}
	e.winDials++
	return true
}

// rebirthOutcome reports the result of a real upstream attempt for dst.
// ok=true (CONNECT through the engine succeeded) resets the destination —
// a healthy endpoint must never stay throttled. ok=false extends the
// episode: first failure enters backoff loudly, escalations are silent,
// the cap is announced once per episode.
func (d *Daemon) rebirthOutcome(dst string, ok bool, detail string) {
	g := d.rebirthGuardFor()
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowCall()
	if ok {
		if e := g.entries[dst]; e != nil && e.fails > 0 {
			d.relayWriteLog(fmt.Sprintf(
				"rebirth-гвард: %s: восстановлен после %d отказов (эпизод %s)",
				dst, e.fails, now.Sub(e.episodeStart).Round(time.Second)))
		}
		delete(g.entries, dst) // reset on success
		return
	}
	e := g.entries[dst]
	if e == nil {
		// failure of an untracked attempt (guard raced/restarted between
		// allow and outcome): track it from here so the backoff still arms.
		e = &rebirthEntry{winStart: now, winDials: 0}
		g.entries[dst] = e
	}
	e.fails++
	if e.fails == 1 {
		e.episodeStart = now
		e.nextDial = now.Add(rebirthDelay(e.fails))
		d.relayWriteLog(fmt.Sprintf(
			"rebirth-гвард: %s: %s — %d-й отказ подряд, вход в backoff %s",
			dst, detail, e.fails, rebirthDelay(e.fails)))
		return
	}
	delay := rebirthDelay(e.fails)
	e.nextDial = now.Add(delay)
	if delay == rebirthBackoffCap && !e.capLogged {
		e.capLogged = true
		d.relayWriteLog(fmt.Sprintf(
			"rebirth-гвард: %s: backoff достиг капа %s (эпизод %s, отказов %d) — вероятно, мёртвый эндпоинт; ретраи ограничены",
			dst, rebirthBackoffCap, now.Sub(e.episodeStart).Round(time.Second), e.fails))
	}
}

// nowCall resolves the clock seam (nil = prod time.Now).
func (g *rebirthGuard) nowCall() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// nowCall resolves the clock seam (nil = prod time.Now).
func (a *quietAgg) nowCall() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// relayQuiet records one per-attempt noise event under (category, dst) with
// windowed aggregation: the first event of a window logs immediately, the
// rest of the window is silent and counted, and the suppressed remainder is
// flushed as one aggregate line when the next window opens for the key.
func (d *Daemon) relayQuiet(cat, dst, detail string) {
	a := d.quietAggFor()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowCall()
	key := cat + "|" + dst
	e := a.entries[key]
	if e == nil || now.Sub(e.winStart) >= quietWindow {
		if e != nil && e.events > e.logged {
			d.relayWriteLog(fmt.Sprintf(
				"тихо: %s %s: +%d повторов за предыдущее окно (агрегат, окно %s)",
				cat, dst, e.events-e.logged, quietWindow))
		}
		a.entries[key] = &quietEntry{winStart: now, events: 1, logged: 1}
		d.relayWriteLog(fmt.Sprintf("%s %s: %s (окно %s: 1)",
			cat, dst, detail, quietWindow))
	} else {
		e.events++
	}
	a.evictExpiredLocked(now)
}

// evictExpiredLocked — table bound (caller holds a.mu): fully reported
// windows whose quietWindow has expired carry no unrevealed counts and are
// droppable; keeps the aggregator table bounded under dst churn.
func (a *quietAgg) evictExpiredLocked(now time.Time) {
	if len(a.entries) <= rebirthMaxEntries {
		return
	}
	for k, v := range a.entries {
		if v.events == v.logged && now.Sub(v.winStart) >= quietWindow {
			delete(a.entries, k)
			if len(a.entries) <= rebirthMaxEntries {
				break
			}
		}
	}
}

// relayWriteLog — the relay's own kgate.log writer (one append+write per
// line, same shape as relayHandle's logl): shared by relayHandle, the guard
// loud lines and the quiet aggregator.
func (d *Daemon) relayWriteLog(s string) {
	if f, err := os.OpenFile(d.cfg.Daemon.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		fmt.Fprintf(f, "%s relay: %s\n", time.Now().Format("Jan 02 15:04:05"), s)
		f.Close()
	}
}
