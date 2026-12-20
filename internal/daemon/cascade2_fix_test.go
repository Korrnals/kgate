package daemon

// cascade2_fix_test — фикс-волна каскада-2: ndnproxy-dead в статусе (P2-8),
// spki-гейт remediation (P2-2), dot-парсер без порта (P2-9), merge-семантика
// dns-блока (P3-12), bindBoth TOCTOU (P2-7), pidfile-poisoned (P3-15).

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- P2-8: ndnproxy-dead в статусе + WARN, очистка при успехе ----

func TestDNSStatus_NdnproxyDead(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	var logs []string
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) { logs = append(logs, s) })
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 20 * time.Millisecond, nil // апстримы живы
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 0, fmt.Errorf("no listener") }

	m.round()
	if st := m.statusString(); strings.Contains(st, "ndnproxy dead") {
		t.Fatalf("один провал ndn-пробы — ещё не dead: %q", st)
	}
	m.round()
	if st := m.statusString(); st != "degraded (ndnproxy dead)" {
		t.Fatalf("2 подряд провала ndn-пробы: %q (ожидался degraded (ndnproxy dead))", st)
	}
	warned := false
	for _, l := range logs {
		if strings.Contains(l, "ndnproxy-проба") && strings.Contains(l, "подряд") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("WARN о ndnproxy-dead не залогирован: %v", logs)
	}
	// успех — очистка: статус возвращается к healthy
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
	m.round()
	if st := m.statusString(); st != "healthy" {
		t.Fatalf("после успеха ndn-пробы статус = %q (ожидался healthy)", st)
	}
}

// ---- P2-2: spki-гейт remediation — dot/doh без пина probe-only ----

func TestDNSRemediation_SpkiGate(t *testing.T) {
	t.Run("dot без spki: вербов нет, из rc не снимается", func(t *testing.T) {
		ups := []model.DNSUpstream{
			{Server: "1.1.1.1", Proto: model.DNSProtoDOT}, // healthy, БЕЗ пина
			{Server: "9.9.9.9", Proto: model.DNSProtoUDP}, // healthy, не в rc
		}
		ndm := newHealthNDM("dns-proxy tls upstream 1.1.1.1 853\n")
		var logs []string
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m := newDNSHealthMonitor(cfg, func(cmd string) string {
			if strings.Contains(cmd, "show running-config") {
				return ndm.show()
			}
			return ndm.verb(cmd)
		}, func(s string) { logs = append(logs, s) })
		m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
			return 20 * time.Millisecond, nil
		}
		m.round()
		for _, v := range ndm.verbs {
			if strings.Contains(v, "dns-proxy") {
				t.Fatalf("dot без spki попал в remediation: %v", ndm.verbs)
			}
		}
		if !containsID(ndm.verbs, "ip name-server 9.9.9.9") {
			t.Fatalf("udp-семейство застряло вместе с гейтом: %v", ndm.verbs)
		}
		// исключённое плечо из rc НЕ снимается (мы им больше не управляем)
		if got := ndm.show(); !strings.Contains(got, "dns-proxy tls upstream 1.1.1.1") {
			t.Fatalf("spki-исключённое плечо снято из running-config: %q", got)
		}
		excluded := false
		for _, l := range logs {
			if strings.Contains(l, "исключён из remediation") && strings.Contains(l, "dot:1.1.1.1:853") {
				excluded = true
			}
		}
		if !excluded {
			t.Fatalf("WARN об исключении не залогирован: %v", logs)
		}
	})

	t.Run("dot c spki управляется как прежде (контроль)", func(t *testing.T) {
		pin := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		ups := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: pin}}
		ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
		cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
		m := newDNSHealthMonitor(cfg, func(cmd string) string {
			if strings.Contains(cmd, "show running-config") {
				return ndm.show()
			}
			return ndm.verb(cmd)
		}, func(string) {})
		m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
			return 20 * time.Millisecond, nil
		}
		m.round()
		if !containsID(ndm.verbs, "dns-proxy tls upstream 1.1.1.1 853 sni  spki "+pin) &&
			!containsID(ndm.verbs, "dns-proxy tls upstream 1.1.1.1 853 spki "+pin) {
			t.Fatalf("dot c spki не поставлен remediation: %v", ndm.verbs)
		}
	})
}

// ---- P2-9: dot-парсер — рендер без порта = дефолт 853 (был недостижим) ----

func TestParseDNSUpstreamIDs_DotNoPortDefaults853(t *testing.T) {
	rc := "dns-proxy tls upstream 1.1.1.1\ndns-proxy tls upstream 9.9.9.9 553\n"
	ids := parseDNSUpstreamIDs(rc)
	if len(ids) != 2 {
		t.Fatalf("ids = %v, want 2 записи", ids)
	}
	if ids[0] != "dot:1.1.1.1:853" {
		t.Fatalf("рендер без порта: %q (ожидался дефолт 853)", ids[0])
	}
	if ids[1] != "dot:9.9.9.9:553" {
		t.Fatalf("явный порт потерян: %q", ids[1])
	}
	// парная форма снятия для дефолтного ID корректна (truth table)
	if v := removeVerbFor(ids[0]); v != "no dns-proxy tls upstream 1.1.1.1 853" {
		t.Fatalf("remove-верб для безпортового рендера: %q", v)
	}
}

// ---- P3-12: merge-семантика rebuildDNSBlock ----

func TestRebuildDNSBlock_MergeSemantics(t *testing.T) {
	cfg := map[string]any{
		"dns": map[string]any{
			"servers": []any{map[string]any{"tag": "old"}},
			"final":   "old",
			"cache":   map[string]any{"enabled": true, "size": 4096},
		},
		"route": map[string]any{
			"default_domain_resolver": "old", // строковая форма
		},
	}
	ups := []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoUDP, Priority: 1}}
	rebuildDNSBlock(cfg, ups, "hy2-out", testBridgeHost)

	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		t.Fatalf("dns-секция не map: %T", cfg["dns"])
	}
	if _, ok := dns["cache"]; !ok {
		t.Fatalf("чужой ключ dns.cache стёрт (kgate владеет только servers+final): %v", dns)
	}
	if dns["final"] != "kgate-up-0" {
		t.Fatalf("final не переписан: %v", dns["final"])
	}
	// строковая ddr-форма приведена к map-форме с новым final
	route := cfg["route"].(map[string]any)
	ddr, ok := route["default_domain_resolver"].(map[string]any)
	if !ok {
		t.Fatalf("строковая ddr-форма не приведена к map: %T", route["default_domain_resolver"])
	}
	if ddr["server"] != "kgate-up-0" {
		t.Fatalf("ddr.server = %v (dangling-тег старого сервера)", ddr["server"])
	}
	// map-форма ddr обновляется на месте (прежде работало — регресс-контроль)
	route["default_domain_resolver"] = map[string]any{"server": "stale", "strategy": "prefer_ipv4"}
	rebuildDNSBlock(cfg, ups, "hy2-out", testBridgeHost)
	ddr = route["default_domain_resolver"].(map[string]any)
	if ddr["server"] != "kgate-up-0" || ddr["strategy"] != "prefer_ipv4" {
		t.Fatalf("map-форма ddr: server=%v strategy=%v", ddr["server"], ddr["strategy"])
	}
}

// ---- P2-7: bindBoth — ОБА сокета одной попыткой, ретрай пары ----

func TestBindBoth(t *testing.T) {
	t.Run("оба свободны — пара слушает один адрес", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := probe.Addr().String() // конкретный порт: :0 дал бы разные эфемерные
		probe.Close()
		udp, tcp, err := bindBoth(addr)
		if err != nil {
			t.Fatalf("свободный адрес: %v", err)
		}
		defer tcp.Close()
		defer udp.Close()
		if udp.LocalAddr().String() != tcp.Addr().String() {
			t.Fatalf("udp и tcp на разных адресах: %s vs %s", udp.LocalAddr(), tcp.Addr())
		}
	})
	t.Run("tcp занят — отказ tcp bind (без сироты udp)", func(t *testing.T) {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcpLn.Close()
		_, _, err = bindBoth(tcpLn.Addr().String())
		if err == nil || !strings.Contains(err.Error(), "tcp bind") {
			t.Fatalf("ожидался отказ tcp bind: %v", err)
		}
	})
	t.Run("udp занят — частичный захват откатывается, отказ udp bind", func(t *testing.T) {
		uc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		_, _, err = bindBoth(uc.LocalAddr().String())
		if err == nil || !strings.Contains(err.Error(), "udp bind") {
			t.Fatalf("ожидался отказ udp bind: %v", err)
		}
	})
}

// startDNSFilter на занятом tcp-порту: фильтр не поднимается, ошибка честная
// (fail-open вызывателя — прежний контракт).
func TestStartDNSFilter_TCPBusy(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	f, err := startDNSFilter(tcpLn.Addr().String(), "127.0.0.1:53")
	if err == nil {
		f.stop()
		t.Fatal("startDNSFilter поднялся на занятом tcp-порту")
	}
	if !strings.Contains(err.Error(), "tcp bind") {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
}

// ---- P3-15: pidfile-poisoned — помечается, не респавнится до подтверждённой смерти ----

func TestEnsure_PoisonedPidfile(t *testing.T) {
	dir := t.TempDir()
	p := &proc{name: "sing-box", bin: "/opt/sbin/sing-box",
		logfile: filepath.Join(dir, "l.log"), pidfile: filepath.Join(dir, "l.pid")}
	if err := os.WriteFile(p.pidfile, []byte("коррумпированный мусор\n"), 0644); err != nil {
		t.Fatal(err)
	}

	t.Run("процесс жив по ps — спавн заблокирован, pidfile не тронут", func(t *testing.T) {
		m := &procManager{procs: []*proc{p}, psFn: func() string {
			return " 1234 ? S     0:00 /opt/sbin/sing-box run -c /opt/etc/sing-box/config.json"
		}}
		rep := m.ensure()
		if !p.poisoned {
			t.Fatal("alive не пометил proc.poisoned на мусорном pidfile")
		}
		if !containsLine(rep, "спавн заблокирован до подтверждённой смерти") {
			t.Fatalf("нет честной строки блокировки: %v", rep)
		}
		if _, err := os.Stat(p.pidfile); err != nil {
			t.Fatalf("pidfile снесён при живом процессе: %v", err)
		}
	})

	t.Run("процесс мёртв по ps — pidfile очищен, спавн разрешён", func(t *testing.T) {
		p.bin = "/nonexistent/sing-box" // старт упадёт (START ERR) — это ок, сирота не родится
		m := &procManager{procs: []*proc{p}, psFn: func() string {
			return "  123 ? Ss   0:00 kgate serve"
		}}
		rep := m.ensure()
		if p.poisoned {
			t.Fatal("подтверждённая смерть не сняла пометку poisoned")
		}
		if !containsLine(rep, "pidfile очищен") {
			t.Fatalf("нет строки очистки pidfile: %v", rep)
		}
		if _, err := os.Stat(p.pidfile); !os.IsNotExist(err) {
			t.Fatalf("мусорный pidfile не очищен: %v", err)
		}
	})
}

func containsLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
