package daemon

// selfstop_stamps_c2_test.go — волна-Е фикс-подсрез C2 (каскад-Е, findings
// security S2 / design F1 / design F6; TL-verification on code).
//
// S2+F6 [P2] «вечное окно self-stop»: selfStopStampLive treated broken
// format / future-epoch stamp as live=true WITHOUT a boundary. Writers are
// non-atomic (`date +%s > file` — a torn write leaves garbage), so a single
// corrupt stamp could suppress flapSelfHeal/bootAutoup forever (the window
// never closes, the daemon never re-checks content). Fix: the mtime boundary
// (os.Stat; age by mtime vs selfStopWindow) — while mtime is fresh the
// fail-closed logic is preserved, a stale mtime is released LOUDLY. The
// script side of the pair: examples/S99kgate writes the stamp atomically
// (tmp + mv -f), the harness pins the form (s99-restart.test.sh).
//
// F1 [P2, design] «remedy-noise on the deploy path»: the bootAutoup remedy
// line fired on ANY fresh self-stop stamp + intent=down — including the
// deploy restart (S99kgate stop is part of the deploy flow). While
// operationWindowOwns() is true (live deploy.epoch / reinstall.window) the
// restart belongs to the operation, not to a bare S99 stop: the intent=down
// on boot there is handled by the operation itself; the KN-1810 remedy alarm
// must remain only for the bare stop (test
// TestSelfStop_BootAutoup_DownIntentWithFreshStamp_LoudRemedy covers it).

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// writeSelfStopStampForm — fixture for stamps of ANY content (corrupt body)
// with a controlled mtime (the mtime boundary reader).
func writeSelfStopStampForm(t *testing.T, d *Daemon, body string, mtimeAge time.Duration) {
	t.Helper()
	p := d.selfStopStampPath()
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Add(-mtimeAge)
	if err := os.Chtimes(p, ts, ts); err != nil {
		t.Fatal(err)
	}
}

// F6 (boundary): corrupt content with fresh mtime — the window is alive
// (fail-closed, as before); the same content with stale mtime — released
// (before the fix, both were "alive forever").
func TestSelfStopStamp_CorruptContent_MtimeBounded(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)

	writeSelfStopStampForm(t, d, "не-epoch-мусор\n", 5*time.Second)
	why, live := d.selfStopStampLive()
	if !live {
		t.Fatalf("corrupt stamp with fresh mtime must be alive (fail-closed): %q", why)
	}

	writeSelfStopStampForm(t, d, "не-epoch-мусор\n", selfStopWindow+2*time.Minute)
	why, live = d.selfStopStampLive()
	if live {
		t.Fatalf("corrupt stamp with stale mtime is an eternal window (S2/F6): %q", why)
	}
	if !strings.Contains(why, "mtime") || !strings.Contains(why, "ГРОМКО") {
		t.Fatalf("release must be loud and name the boundary (mtime): %q", why)
	}
}

// Future epoch (writer clock ahead) has the same boundary: until mtime ages
// out of selfStopWindow — alive, afterwards — released (before the fix it
// was eternal if the clock stayed ahead).
func TestSelfStopStamp_FutureEpoch_MtimeBounded(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)

	future := fmt.Sprint(time.Now().Add(time.Hour).Unix())
	writeSelfStopStampForm(t, d, future+"\n", selfStopWindow+time.Minute)
	why, live := d.selfStopStampLive()
	if live {
		t.Fatalf("future epoch with stale mtime is an eternal window (S2): %q", why)
	}

	writeSelfStopStampForm(t, d, future+"\n", 10*time.Second)
	if _, live := d.selfStopStampLive(); !live {
		t.Fatal("future epoch with fresh mtime must stay fail-closed (alive)")
	}
}

// Boot capture with corrupt stamp: stale mtime does not arm the remedy
// branch (selfStopAtBoot=false), fresh mtime arms it (recoverability kept).
func TestSelfStop_BootCapture_CorruptStampFollowsMtime(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)

	writeSelfStopStampForm(t, d, "garbage", selfStopWindow+3*time.Minute)
	d.consumeSelfStopAtBoot(func(string) {})
	if d.selfStopAtBoot {
		t.Fatal("corrupt stamp with stale mtime arms the remedy forever (S2/F6)")
	}

	writeSelfStopStampForm(t, d, "garbage", 3*time.Second)
	d.consumeSelfStopAtBoot(func(string) {})
	if !d.selfStopAtBoot {
		t.Fatal("corrupt stamp with fresh mtime must arm the remedy (fail-closed inside TTL)")
	}
}

// F1: intent=down + fresh self-stop stamp + LIVE deploy.epoch — the restart
// belongs to the deploy: quiet skip (no KN-1810 remedy alarm, no verbs,
// intent untouched).
func TestSelfStop_BootAutoup_IntentDownWithLiveEpoch_QuietSkip(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	d.consumeSelfStopAtBoot(func(string) {})
	if !d.selfStopAtBoot {
		t.Fatal("fixture: fresh stamp must be consumed at boot")
	}

	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")

	if strings.Contains(joined, "ГРОМКО") || strings.Contains(joined, "kgate toggle on") {
		t.Fatalf("remedy-alarm fired during a live operation window (deploy owns the restart; F1): %v", lines)
	}
	if !strings.Contains(joined, "пропущен") || !strings.Contains(joined, "окно") {
		t.Fatalf("quiet skip must NAME the owning window (observable, not silent): %v", lines)
	}
	for _, c := range fake.cmds {
		if strings.Contains(c, "interface Proxy0") {
			t.Fatalf("skip branch emitted verbs: %v", fake.cmds)
		}
	}
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down overwritten during skip: %q", b)
	}
}

// F1 boundary of the filter: STALE deploy.epoch (past TTL) is not a live
// window — the bare S99-stop remedy must fire as before (the filter does
// not silently disable the KN-1810 recoverability).
func TestSelfStop_BootAutoup_StaleEpochStillLoudRemedy(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	stale := time.Now().Add(-deployInFlightWindow - time.Minute).Unix()
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(stale)), 0o644); err != nil {
		t.Fatal(err)
	}
	d.consumeSelfStopAtBoot(func(string) {})

	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "ГРОМКО") || !strings.Contains(joined, "kgate toggle on") {
		t.Fatalf("remedy disappeared with stale epoch (bare-stop alarm must stay): %v", lines)
	}
}

// Audit part (quality F-4, deferred to registry): deployInFlight is the
// fail-OPEN sibling of the stamp family (unreadable/corrupt stamp = no
// window). It is NOT changed in this slice — the pin-comment below keeps
// the asymmetry visible so nobody silently relies on both directions.
func TestSelfStop_DeployInFlight_FailOpenPinned(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.deployEpochPath(), []byte("мусор-не-epoch"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d.deployInFlight() {
		t.Fatal("deploy.epoch corrupt = live window? fail-OPEN semantics changed — re-audit (F-4)")
	}
	// selfStopStampLive on the same corrupt body but fresh mtime — fail-CLOSED:
	writeSelfStopStampForm(t, d, "мусор-не-epoch", time.Second)
	if _, live := d.selfStopStampLive(); !live {
		t.Fatal("self-stop corrupt+fresh must be fail-CLOSED (window alive) — asymmetry pinned")
	}
}

// TL-хвост каскада-Е (аудит C2 / quality F-4 частично): та же mtime-граница
// перенесена на reinstall.window. Нечитаемый/битый штамп или будущий opened
// НЕ дают вечной блокировки deploy/reinstall/purge: живой mtime (<TTL
// survivor'а) — fail-closed окно, протухший — ГРОМКО снято.
func TestReinstallWindow_CorruptAndFuture_MtimeBounded(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	write := func(body string, mtimeAge time.Duration) {
		t.Helper()
		p := d.reinstallWindowStampPath()
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := time.Now().Add(-mtimeAge)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	// (а) битое содержимое, mtime свежий — окно живо (fail-closed как прежде;
	// формулировка владельца = base без суффикса, паритет с dns-health зондой);
	write("не-штамп $(мусор)", time.Minute)
	who, live := d.reinstallWindowLive()
	if !live {
		t.Fatalf("corrupt+fresh mtime must stay fail-CLOSED alive: %q live=%v", who, live)
	}
	// base-формулировка без mtime-суффикса (паритет с зондой): «… — x», не
	// «…mtime штампа меньше…»
	if !strings.Contains(who, "чужой/битой формы") || strings.Contains(who, "mtime") {
		t.Fatalf("живый недоверенный штамп обязан формулировать владельца base-строкой без mtime-суффикса (паритет dns-health): %q", who)
	}
	// (б) то же содержимое, mtime старше TTL — окно ГРОМКО снято (было вечным).
	write("не-штамп $(мусор)", reinstallSurvivorTTL+2*time.Minute)
	if who, live := d.reinstallWindowLive(); live || !strings.Contains(who, "ГРОМКО снимаю невалидный штамп") {
		t.Fatalf("corrupt+stale mtime must release loudly (S2-class eternal window): %q live=%v", who, live)
	}
	// (в) strict-форма с будущим opened (часы писателя впереди), mtime свежий —
	// живое окно; тот же штамп с протухшим mtime — снятие (прежде: вечное).
	future := time.Now().Add(time.Hour).Unix()
	strict := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-test\n", future)
	write(strict, time.Minute)
	if who, live := d.reinstallWindowLive(); !live || !strings.Contains(who, "часами вперёд") {
		t.Fatalf("future-opened with fresh mtime must be alive (fail-closed): %q live=%v", who, live)
	}
	write(strict, reinstallSurvivorTTL+time.Minute)
	if who, live := d.reinstallWindowLive(); live || !strings.Contains(who, "ГРОМКО снимаю невалидный штамп") {
		t.Fatalf("future-opened with stale mtime must release loudly: %q live=%v", who, live)
	}
	// (г) обычный живой strict-штамп (прошлое, mtime свежий) — не затронут
	// семантикой: окно живо по содержимому.
	write(fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-test\n", time.Now().Add(-time.Minute).Unix()), time.Minute)
	if who, live := d.reinstallWindowLive(); !live || !strings.Contains(who, "окно reinstall открыто") {
		t.Fatalf("normal live window semantics changed: %q live=%v", who, live)
	}
}
