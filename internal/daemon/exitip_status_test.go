package daemon

// exitip_status_test — P3-7: Status.ExitIP (json "exit_ip") carries the
// tunnel's public egress IP through the SHARED daemon cache (exitIPCached):
// one probe per TTL, previous value kept on probe error, key omitted until
// the first success and when RelayUpstream is undeclared. The probe runs
// through the fetchExitIPFn seam — zero network in tests.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeExitIP — seam stub: returns ips[i] per call (last one sticks), or an
// error while fail is true. Returns a restore func (defer pattern).
func fakeExitIP(t *testing.T, ips []string, fail *bool) (calls *int, restore func()) {
	t.Helper()
	n := 0
	old := fetchExitIPFn
	fetchExitIPFn = func(addr string) (string, error) {
		n++
		if *fail {
			return "", fmt.Errorf("probe down (fixture)")
		}
		ip := ips[len(ips)-1]
		if n <= len(ips) {
			ip = ips[n-1]
		}
		return ip, nil
	}
	return &n, func() { fetchExitIPFn = old }
}

func TestStatus_ExitIP_ProbeOncePerTTL(t *testing.T) {
	d := statusTestDaemon(t)
	d.cfg.Daemon.RelayUpstream = "127.0.0.1:1" // seam replaces the dial
	fail := false
	calls, restore := fakeExitIP(t, []string{"203.0.113.7", "198.51.100.9"}, &fail)
	defer restore()

	j1 := statusJSON(t, d)
	if !strings.Contains(j1, `"exit_ip":"203.0.113.7"`) {
		t.Fatalf("в статусе нет exit_ip с первой пробой:\n%s", j1)
	}
	// second poll within the TTL: served from cache, no new probe
	j2 := statusJSON(t, d)
	if *calls != 1 {
		t.Fatalf("кэш пробил повторно: calls=%d, ожидался 1", *calls)
	}
	if !strings.Contains(j2, `"exit_ip":"203.0.113.7"`) {
		t.Fatalf("кэш потерял значение на втором опросе:\n%s", j2)
	}
	// TTL expiry: probe again, fresh value lands
	d.exitIPMu.Lock()
	d.exitIPAt = time.Now().Add(-exitIPCache - time.Second)
	d.exitIPMu.Unlock()
	j3 := statusJSON(t, d)
	if *calls != 2 {
		t.Fatalf("после истечения TTL проба не случилась: calls=%d", *calls)
	}
	if !strings.Contains(j3, `"exit_ip":"198.51.100.9"`) {
		t.Fatalf("свежая проба не попала в статус:\n%s", j3)
	}
	// order discipline: exit_ip is the struct tail — after osc_budget
	if strings.Index(j3, `"osc_budget"`) > strings.Index(j3, `"exit_ip"`) {
		t.Fatalf("exit_ip обязан идти последним ключом (порядок = совместимость):\n%s", j3)
	}
}

func TestStatus_ExitIP_ErrorKeepsPrevious(t *testing.T) {
	d := statusTestDaemon(t)
	d.cfg.Daemon.RelayUpstream = "127.0.0.1:1"
	fail := true
	calls, restore := fakeExitIP(t, []string{"203.0.113.7"}, &fail)
	defer restore()

	// first probe fails → key omitted (honest absence, omitempty)
	j1 := statusJSON(t, d)
	if strings.Contains(j1, `"exit_ip"`) {
		t.Fatalf("неудавшаяся проба не должна давать ключ exit_ip:\n%s", j1)
	}
	// probe succeeds → value appears
	fail = false
	j2 := statusJSON(t, d)
	if !strings.Contains(j2, `"exit_ip":"203.0.113.7"`) {
		t.Fatalf("успешная проба не попала в статус:\n%s", j2)
	}
	// TTL expiry with the probe failing again → previous value kept
	// (stale IP beats flapping to absent)
	fail = true
	d.exitIPMu.Lock()
	d.exitIPAt = time.Now().Add(-exitIPCache - time.Second)
	d.exitIPMu.Unlock()
	j3 := statusJSON(t, d)
	if *calls != 3 {
		t.Fatalf("проба после TTL не случилась: calls=%d", *calls)
	}
	if !strings.Contains(j3, `"exit_ip":"203.0.113.7"`) {
		t.Fatalf("ошибка пробы стёрла предыдущее значение:\n%s", j3)
	}
}

func TestStatus_ExitIP_UndeclaredUpstream_NoProbe(t *testing.T) {
	d := statusTestDaemon(t) // cfg.Daemon.RelayUpstream пуст — пробить нечего
	fail := false
	calls, restore := fakeExitIP(t, []string{"203.0.113.7"}, &fail)
	defer restore()

	j := statusJSON(t, d)
	if strings.Contains(j, `"exit_ip"`) {
		t.Fatalf("без RelayUpstream ключа exit_ip быть не должно:\n%s", j)
	}
	if *calls != 0 {
		t.Fatalf("без RelayUpstream проба не должна зваться: calls=%d", *calls)
	}
}
