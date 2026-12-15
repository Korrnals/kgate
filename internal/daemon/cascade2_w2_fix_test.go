package daemon

// cascade2_w2_fix_test — микрофикс-волна 2 каскада-2 (1 P2 + 3 P3):
//
//	P2 removals-by-managed: probe-only поверхность (dot/doh без spki) не
//	     управляется ndm ни в одну сторону — нездоровое без-spki плечо,
//	     стоящее в running-config, НЕ снимается ndm-вербом (прежде снималось
//	     и вычищалось навсегда без автономного восстановления); removals для
//	     managed unhealthy остаются допустимы (last-healthy не задет);
//	P3 poisoned-спам: строка «pidfile отравлен, процесс жив по ps» —
//	     log-once per эпизод (паттерн deferLoggedFor), сброс при выходе
//	     из состояния.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// P2: снятие только по managed-поверхности.
func TestDNSRemediation_SPKIProbeOnlySurface(t *testing.T) {
	t.Run("dot без spki, unhealthy, в rc — не снимается", func(t *testing.T) {
		ups := []model.DNSUpstream{
			{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1}, // без spki — probe-only
			{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},
		}
		ndm := newHealthNDM("dns-proxy tls upstream 1.1.1.1 853\nip name-server 77.88.8.8\n")
		var logs []string
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m := newDNSHealthMonitor(cfg, func(cmd string) string {
			if strings.Contains(cmd, "show running-config") {
				return ndm.show()
			}
			return ndm.verb(cmd)
		}, func(s string) { logs = append(logs, s) })
		m.probeFn = func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
			if up.Proto == model.DNSProtoDOT {
				// MITM-нога: цепочка не сходится — плечо нездорово
				return 0, fmt.Errorf("tls: failed to verify certificate")
			}
			return 20 * time.Millisecond, nil
		}
		m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
		m.round()

		if len(ndm.verbs) != 0 {
			t.Fatalf("probe-only плечо тронуто ndm-вербом: %v", ndm.verbs)
		}
		if got := ndm.show(); !strings.Contains(got, "dns-proxy tls upstream 1.1.1.1 853") {
			t.Fatalf("probe-only запись вычищена из running-config: %q", got)
		}
		if got := ndm.show(); !strings.Contains(got, "ip name-server 77.88.8.8") {
			t.Fatalf("healthy udp-запись затронута: %q", got)
		}
		loud := false
		for _, l := range logs {
			if strings.Contains(l, "probe-only — НЕ снимается") {
				loud = true
			}
		}
		if !loud {
			t.Fatalf("нет log-once о неснятии probe-only плеча: %v", logs)
		}
	})

	// Инвариант last-healthy не задет: управляемое (с пином) unhealthy-плечо
	// по-прежнему снимается — гейт режет только probe-only поверхность.
	t.Run("dot с spki, unhealthy, в rc — снимается", func(t *testing.T) {
		ups := []model.DNSUpstream{
			{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1, SPKI: testSPKIPin()},
			{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},
		}
		ndm := newHealthNDM("dns-proxy tls upstream 1.1.1.1 853\nip name-server 77.88.8.8\n")
		m := newTestMonitor(t, ups, ndm, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
			if up.Proto == model.DNSProtoDOT {
				return 0, fmt.Errorf("timeout")
			}
			return 20 * time.Millisecond, nil
		})
		m.round()

		found := map[string]bool{}
		for _, v := range ndm.verbs {
			found[v] = true
		}
		if !found["no dns-proxy tls upstream 1.1.1.1 853"] {
			t.Fatalf("managed unhealthy плечо перестало сниматься (гейт пережал): %v", ndm.verbs)
		}
		got := ndm.show()
		if strings.Contains(got, "dns-proxy tls upstream") || !strings.Contains(got, "ip name-server 77.88.8.8") {
			t.Fatalf("итог: dead DoT снят, healthy udp стоит: %q", got)
		}
	})
}

// P3: poisoned-строка — log-once per эпизод, сброс при выходе из состояния.
func TestEnsure_PoisonedLogOncePerEpisode(t *testing.T) {
	dir := t.TempDir()
	p := &proc{name: "sing-box", bin: "/opt/sbin/sing-box",
		logfile: filepath.Join(dir, "l.log"), pidfile: filepath.Join(dir, "l.pid")}
	sub := "спавн заблокирован до подтверждённой смерти"
	psAlive := func() string {
		return " 1234 ? S     0:00 /opt/sbin/sing-box run -c /opt/etc/sing-box/config.json"
	}
	psDead := func() string { return "  999 ? Ss   0:00 kgate serve" }

	// эпизод 1: pidfile мусор, процесс жив по ps — три тика, строка ОДИН раз
	if err := os.WriteFile(p.pidfile, []byte("мусор\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m := &procManager{procs: []*proc{p}, psFn: psAlive}
	var all []string
	for i := 0; i < 3; i++ {
		all = append(all, m.ensure()...)
	}
	if n := countLinesContaining(all, sub); n != 1 {
		t.Fatalf("poisoned-строка повторилась %d раз за 3 тика (log-once нарушен): %v", n, all)
	}

	// выход из состояния: процесс мёртв по ps — pidfile очищен, эпизод закрыт
	p.bin = "/nonexistent/sing-box" // старт упадёт (START ERR) — сирота не родится
	m.psFn = psDead
	rep := m.ensure()
	if !containsLine(rep, "pidfile очищен") {
		t.Fatalf("выход из poisoned-состояния не зафиксирован: %v", rep)
	}
	if p.poisonLogged {
		t.Fatal("выход из poisoned-состояния не сбросил log-once метку")
	}

	// эпизод 2: снова мусор в pidfile, процесс жив по ps — строка звучит снова
	if err := os.WriteFile(p.pidfile, []byte("мусор 2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m.psFn = psAlive
	rep2 := m.ensure()
	if !containsLine(rep2, sub) {
		t.Fatalf("новый эпизод после сброса молчит — сброс не работает: %v", rep2)
	}
}

func countLinesContaining(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}
