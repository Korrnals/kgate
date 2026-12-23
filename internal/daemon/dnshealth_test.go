package daemon

// dnshealth_test — kgate-015: state-машина, инварианты remediation
// (last-healthy ЧЕРЕЗ ВСЕ ПРОТОКОЛЫ, replace-before-remove, all-dead
// fail-current), идемпотентность, fail-loud на syntax-класс, парсер
// running-config, словарь статуса, -race на монитор+читатели.

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// testSPKIPin — валидная spki-форма (43 base64 + '=') для фикстур remediation:
// каскад-2 требует пин на dot/doh-плечах remediation.
func testSPKIPin() string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }

// testBridgeHost — LAN-адрес роутера для фикстур моста ndnproxy→dns-in
// (RFC 5737 TEST-NET-1: не маршрутизируется — прод-пробы тестов не бьют в
// живой роутер). ndm не принимает loopback в ip name-server — модель
// DNSBridgeHost, поэтому фикстуры не 127.x.
const testBridgeHost = "192.0.2.1"

// healthNDM — фейковый ndm: running-config как набор строк + журнал вербов с
// реальным применением (add/no-формы мутируют текст). reject — ручной
// отказо-предикат (syntax-класс/транзиент).
type healthNDM struct {
	mu      sync.Mutex
	lines   []string
	verbs   []string
	reject  func(cmd string) (string, bool)
	showErr bool
}

func newHealthNDM(runCfg string) *healthNDM {
	var lines []string
	for _, l := range strings.Split(runCfg, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return &healthNDM{lines: lines}
}

func (n *healthNDM) show() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.showErr {
		return "ERR(ndmc: timeout)"
	}
	return strings.Join(n.lines, "\n")
}

func (n *healthNDM) verb(cmd string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.verbs = append(n.verbs, cmd)
	if n.reject != nil {
		if out, rej := n.reject(cmd); rej {
			return out
		}
	}
	if out, rej := applyFakeVerb(&n.lines, cmd); rej {
		return out
	}
	return "" // ndm-успех = молчание
}

// applyFakeVerb — применение верба к тексту running-config (канонические
// строки: `ip name-server X`, `dns-proxy tls upstream <addr> <port> …`,
// `dns-proxy https upstream <url> …`). false = верб опознан и применён.
func applyFakeVerb(lines *[]string, cmd string) (string, bool) {
	f := strings.Fields(cmd)
	inv := func() (string, bool) { return "[C] ndm: Cli::Main: system failed [0xc7405602]", true }
	switch {
	case len(f) == 3 && f[0] == "ip" && f[1] == "name-server":
		*lines = append(*lines, "ip name-server "+f[2])
	case len(f) == 4 && f[0] == "no" && f[1] == "ip" && f[2] == "name-server":
		removeLine(lines, "ip name-server "+f[3])
	case len(f) >= 5 && f[0] == "dns-proxy" && f[1] == "tls" && f[2] == "upstream":
		*lines = append(*lines, strings.Join(f[:5], " "))
	case len(f) == 6 && f[0] == "no" && f[1] == "dns-proxy" && f[2] == "tls" && f[3] == "upstream":
		removeLine(lines, "dns-proxy tls upstream "+f[4]+" "+f[5])
	case len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "https" && f[2] == "upstream":
		*lines = append(*lines, strings.Join(f[:4], " "))
	case len(f) == 5 && f[0] == "no" && f[1] == "dns-proxy" && f[2] == "https" && f[3] == "upstream":
		removeLine(lines, "dns-proxy https upstream "+f[4])
	default:
		return inv()
	}
	return "", false
}

func removeLine(lines *[]string, canon string) {
	out := (*lines)[:0]
	for _, l := range *lines {
		if l != canon {
			out = append(out, l)
		}
	}
	*lines = out
}

// newTestMonitor — монитор с фейками: сценарий проб (имя апстрима → ok?,
// латентность), ndn 10ms, фейковый ndm.
func newTestMonitor(t *testing.T, ups []model.DNSUpstream, ndm *healthNDM, probe func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error)) *dnsHealthMonitor {
	t.Helper()
	cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: ups}}
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) {})
	m.probeFn = probe
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
	return m
}

// ---- state-машина (чистые переходы) ----

// stepN — шаг машины на фейковом clock: +60с к последней пробе самой машины
// (дефолтный probe_interval), чтобы since/dwell-тайминги были предсказуемы и
// гонки на глобальных часах не было (task:dns-dwell-v1190: dwell таймится
// РАУНДАМИ, ts — clock'ом).
func stepN(st *upstreamState, ok bool, lat time.Duration, ms int) {
	st.step(ok, lat, ms, st.lastProbe.Add(time.Minute))
}

func TestDNSStateMachine(t *testing.T) {
	t.Run("healthy остаётся при успехах", func(t *testing.T) {
		st := &upstreamState{state: upHealthy, prevState: upHealthy}
		stepN(st, true, 50*time.Millisecond, 1500)
		if st.state != upHealthy {
			t.Fatalf("healthy + ok = %s", st.state)
		}
	})

	t.Run("healthy→degraded: одна потеря из 3", func(t *testing.T) {
		st := &upstreamState{state: upHealthy, prevState: upHealthy}
		stepN(st, false, 0, 1500)
		if st.state != upDegraded {
			t.Fatalf("healthy + 1 потеря = %s (ожидался degraded)", st.state)
		}
	})

	t.Run("healthy→degraded: p50 выше порога", func(t *testing.T) {
		st := &upstreamState{state: upHealthy, prevState: upHealthy}
		stepN(st, true, 2*time.Second, 1500)
		if st.state != upDegraded {
			t.Fatalf("healthy + p50 2s = %s (ожидался degraded)", st.state)
		}
	})

	t.Run("degraded→dead: 3 подряд провала", func(t *testing.T) {
		st := &upstreamState{state: upDegraded, prevState: upDegraded}
		for i := 0; i < 3; i++ {
			stepN(st, false, 0, 1500)
		}
		if st.state != upDead {
			t.Fatalf("degraded + 3 провала = %s (ожидался dead)", st.state)
		}
	})

	t.Run("dead остаётся при одиночном успехе", func(t *testing.T) {
		st := &upstreamState{state: upDead, prevState: upDead}
		stepN(st, true, 30*time.Millisecond, 1500)
		if st.state != upDead {
			t.Fatalf("dead + 1 успех = %s (ожидался dead)", st.state)
		}
	})

	t.Run("dead→healthy: 2 подряд успеха (восстановление)", func(t *testing.T) {
		st := &upstreamState{state: upDead, prevState: upDead, fails: 3}
		stepN(st, true, 30*time.Millisecond, 1500)
		stepN(st, true, 30*time.Millisecond, 1500)
		if st.state != upHealthy {
			t.Fatalf("dead + 2 успеха = %s (ожидался healthy)", st.state)
		}
		// ring сброшен восстановлением: свежая потеря снова деградирует (не «мертвит»)
		stepN(st, false, 0, 1500)
		if st.state != upDegraded {
			t.Fatalf("после восстановления 1 потеря = %s (ожидался degraded)", st.state)
		}
	})

	t.Run("degraded→healthy: 2 подряд успеха", func(t *testing.T) {
		st := &upstreamState{state: upDegraded, prevState: upDegraded}
		stepN(st, true, 30*time.Millisecond, 1500)
		stepN(st, true, 30*time.Millisecond, 1500)
		if st.state != upHealthy {
			t.Fatalf("degraded + 2 успеха = %s (ожидался healthy)", st.state)
		}
	})

	t.Run("неуспех обнуляет серию успехов", func(t *testing.T) {
		st := &upstreamState{state: upDead, prevState: upDead, fails: 3}
		stepN(st, true, 30*time.Millisecond, 1500)
		stepN(st, false, 0, 1500) // серия сброшена
		stepN(st, true, 30*time.Millisecond, 1500)
		if st.state != upDead {
			t.Fatalf("прерванная серия = %s (ожидался dead)", st.state)
		}
	})
}

// ---- remediation: инварианты ----

// replace-before-remove + last-healthy: живой апстрим НЕ в running-config,
// устаревший (в running-config) нездоров. Если добавление НЕ подтверждается —
// снятия отложены (лишний апстрим безвреден, пустой список смертелен).
func TestDNSRemediation_FailedAddDefersRemoval(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoUDP, Priority: 2},   // healthy, не в rc
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 1}, // нездоров, в rc
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	ndm.reject = func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "ip name-server") {
			return "ERR(ndmc: timeout)", true // транзиент: add не подтверждён
		}
		return "", false
	}
	m := newTestMonitor(t, ups, ndm, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Server == "1.1.1.1" {
			return 20 * time.Millisecond, nil // healthy
		}
		return 0, fmt.Errorf("timeout") // нездоров
	})
	m.round()

	for _, v := range ndm.verbs {
		if strings.HasPrefix(v, "no ip name-server") {
			t.Fatalf("инвариант нарушен: снятие %q при неподтверждённом добавлении (verbs=%v)", v, ndm.verbs)
		}
	}
	if got := ndm.show(); !strings.Contains(got, "ip name-server 77.88.8.8") {
		t.Fatalf("последний (устаревший) апстрим снят при неподтверждённом add: %q", got)
	}
}

// Тот же сценарий с УСПЕШНЫМ добавлением: replace-before-remove — add
// подтверждён, снятие исполняется.
func TestDNSRemediation_ReplaceBeforeRemove(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoUDP, Priority: 2},
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 1},
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	m := newTestMonitor(t, ups, ndm, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Server == "1.1.1.1" {
			return 20 * time.Millisecond, nil
		}
		return 0, fmt.Errorf("timeout")
	})
	m.round()

	found := map[string]bool{}
	for _, v := range ndm.verbs {
		found[v] = true
	}
	if !found["ip name-server 1.1.1.1"] || !found["no ip name-server 77.88.8.8"] {
		t.Fatalf("replace-before-remove не состоялся: verbs=%v", ndm.verbs)
	}
	// порядок: add раньше remove (порядок в журнале)
	addIdx, rmIdx := -1, -1
	for i, v := range ndm.verbs {
		if v == "ip name-server 1.1.1.1" && addIdx < 0 {
			addIdx = i
		}
		if v == "no ip name-server 77.88.8.8" && rmIdx < 0 {
			rmIdx = i
		}
	}
	if addIdx > rmIdx {
		t.Fatalf("порядок нарушен: снятие раньше добавления: %v", ndm.verbs)
	}
	// post-state ⊇ desired ≠ ∅
	if got := ndm.show(); !strings.Contains(got, "ip name-server 1.1.1.1") || strings.Contains(got, "77.88.8.8") {
		t.Fatalf("итоговое состояние не сходится с декларацией: %q", got)
	}
}

// Инвариант через ВСЕ протоколы: udp-запись снимается, пока живо DoT-плечо;
// при мёртвом DoT (в rc) и живом udp (не в rc) всё симметрично.
// (каскад-2: DoT-плечо несёт spki — remediation-плечи dot/doh требуют пина.)
func TestDNSRemediation_CrossProtoLastHealthy(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1, SPKI: testSPKIPin()}, // DoT-плечо живо
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},                    // udp нездоров
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\nip route 0.0.0.0/0 ISP\n")
	m := newTestMonitor(t, ups, ndm, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Proto == model.DNSProtoDOT {
			return 20 * time.Millisecond, nil
		}
		return 0, fmt.Errorf("timeout")
	})
	m.round()

	found := map[string]bool{}
	for _, v := range ndm.verbs {
		found[v] = true
	}
	if !found["dns-proxy tls upstream 1.1.1.1 853 spki "+testSPKIPin()] || !found["no ip name-server 77.88.8.8"] {
		t.Fatalf("cross-proto remediation не состоялась: verbs=%v", ndm.verbs)
	}
	got := ndm.show()
	if !strings.Contains(got, "dns-proxy tls upstream 1.1.1.1 853") || strings.Contains(got, "ip name-server") {
		t.Fatalf("итог: udp снят, DoT стоит: %q", got)
	}
	if !strings.Contains(got, "ip route 0.0.0.0/0 ISP") {
		t.Fatalf("чужие строки running-config тронуты: %q", got)
	}
}

// ВСЕ нездоровы → НИЧЕГО не удалять (fail-current > fail-empty, урок
// инцидента: удаление единственного апстрима = смерть сети).
func TestDNSRemediation_AllUnhealthy_NoMutations(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP},
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 853},
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\ndns-proxy tls upstream 1.1.1.1 853\n")
	var logs []string
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, func(s string) { logs = append(logs, s) })
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) { return 0, fmt.Errorf("down") }
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 0, fmt.Errorf("down") }
	for i := 0; i < 3; i++ { // 3 раунда: все уходят в dead
		m.round()
	}
	if len(ndm.verbs) != 0 {
		t.Fatalf("all-dead: вербы не должны исполняться: %v", ndm.verbs)
	}
	crit := false
	for _, l := range logs {
		if strings.Contains(l, "CRITICAL") {
			crit = true
		}
	}
	if !crit {
		t.Fatalf("all-dead: нет CRITICAL-лога: %v", logs)
	}
	if st := m.statusString(); !strings.HasPrefix(st, "dead (all upstreams)") {
		t.Fatalf("all-dead статус = %q", st)
	}
}

// Идемпотентность: сошедшееся состояние — второй раунд без вербов.
func TestDNSRemediation_Idempotent(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	m := newTestMonitor(t, ups, ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 20 * time.Millisecond, nil
	})
	m.round()
	n1 := len(ndm.verbs)
	m.round()
	if len(ndm.verbs) != n1 {
		t.Fatalf("повторный раунд не идемпотентен: было %d вербов, стало %d (%v)", n1, len(ndm.verbs), ndm.verbs)
	}
}

// Fail-loud на syntax-класс: ndm отклонил DoT-верб формой (parse error —
// класс error[7405602]) → громкий лог + manage unsupported в статусе;
// udp-семейство продолжает управляться.
// (каскад-2: DoT-плечо несёт spki — remediation-плечи dot/doh требуют пина.)
func TestDNSRemediation_SyntaxErrorFailLoud(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1, SPKI: testSPKIPin()},
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},
	}
	ndm := newHealthNDM("ip route 0.0.0.0/0 ISP\n")
	ndm.reject = func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "dns-proxy tls upstream") {
			return "ndm: Cli::Main: argument parse error [7405602]", true
		}
		return "", false
	}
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
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
	m.round()

	loud := false
	for _, l := range logs {
		if strings.Contains(l, "FAIL-LOUD") && strings.Contains(l, "7405602") {
			loud = true
		}
	}
	if !loud {
		t.Fatalf("syntax-отказ не залогирован громко: %v", logs)
	}
	if st := m.statusString(); !strings.Contains(st, "manage unsupported") || !strings.Contains(st, "dot") {
		t.Fatalf("статус без пометки manage unsupported (dot): %q", st)
	}
	// udp-семейство живо: udp-верб применён
	if got := ndm.show(); !strings.Contains(got, "ip name-server 77.88.8.8") {
		t.Fatalf("udp-семейство сломано вместе с dot: %q", got)
	}
}

// show running-config недоступен → remediation отложена (fail-current), вербов нет.
func TestDNSRemediation_ShowUnavailable_NoMutations(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	ndm := newHealthNDM("")
	ndm.showErr = true
	m := newTestMonitor(t, ups, ndm, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 20 * time.Millisecond, nil
	})
	m.round()
	if len(ndm.verbs) != 0 {
		t.Fatalf("show недоступен, но вербы исполнялись: %v", ndm.verbs)
	}
}

// ---- парсер running-config и remove-вербы ----

func TestParseDNSUpstreamIDs(t *testing.T) {
	rc := `ip host nas.abyss.lab 192.168.1.10
ip name-server 77.88.8.8
dns-proxy tls upstream 1.1.1.1 853 sni cloudflare-dns.com on eth3
dns-proxy https upstream https://dns.google/dns-query
    ip hotspot policy VPN
ip route 0.0.0.0/0 ISP`
	ids := parseDNSUpstreamIDs(rc)
	want := []string{"udp:77.88.8.8", "dot:1.1.1.1:853", "doh:https://dns.google/dns-query"}
	if len(ids) != len(want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("ids[%d] = %q, want %q", i, ids[i], want[i])
		}
	}
	for _, id := range ids {
		// remove-верб по ID всегда соответствует семейству
		switch {
		case strings.HasPrefix(id, "udp:") && !strings.HasPrefix(removeVerbFor(id), "no ip name-server"):
			t.Fatalf("udp remove-верб: %s", removeVerbFor(id))
		case strings.HasPrefix(id, "dot:") && !strings.HasPrefix(removeVerbFor(id), "no dns-proxy tls"):
			t.Fatalf("dot remove-верб: %s", removeVerbFor(id))
		case strings.HasPrefix(id, "doh:") && !strings.HasPrefix(removeVerbFor(id), "no dns-proxy https"):
			t.Fatalf("doh remove-верб: %s", removeVerbFor(id))
		}
	}
}

// ---- словарь статуса ----

func TestDNSStatusStrings(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1},
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\ndns-proxy tls upstream 1.1.1.1 853\n")
	m := newTestMonitor(t, ups, ndm, nil)
	if st := m.statusString(); !strings.HasPrefix(st, "starting") {
		t.Fatalf("до первого раунда: %q (ожидался starting)", st)
	}
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 20 * time.Millisecond, nil
	}
	m.round()
	if st := m.statusString(); st != "healthy" {
		t.Fatalf("все живы: %q", st)
	}
	// udp деградирует (потеря), DoT жив: degraded с proto и сервером
	m.probeFn = func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Proto == model.DNSProtoUDP {
			return 0, fmt.Errorf("loss")
		}
		return 20 * time.Millisecond, nil
	}
	m.round()
	if st := m.statusString(); !strings.HasPrefix(st, "degraded (udp 77.88.8.8") {
		t.Fatalf("udp деградировал: %q (словарь п. 4: proto server latency)", st)
	}
	// ndnproxy медленный при живых апстримах → degraded (ndnproxy …)
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 20 * time.Millisecond, nil
	}
	// восстановим udp (2 успеха) и сделаем ndn медленным
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 2 * time.Second, nil }
	m.round()
	m.round()
	if st := m.statusString(); st != "degraded (ndnproxy 2s)" {
		t.Fatalf("ndnproxy медленный: %q", st)
	}
}

// Легаси: секция пуста — монитор не стартует, status unmanaged, ndm не трогается.
func TestDNSLegacy_Unmanaged(t *testing.T) {
	cfg := &model.Config{}
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg), pinWarned: map[string]bool{}, ksKillWarned: map[string]bool{}}
	var dnsVerbs []string
	d.ndmcFn = func(cmd string) string {
		// статус-пробы (show interface/show ip route) легитимны; фиксируем
		// ТОЛЬКО DNS-мутирующие вербы — их при unmanaged быть не должно
		if strings.Contains(cmd, "name-server") || strings.Contains(cmd, "dns-proxy") {
			dnsVerbs = append(dnsVerbs, cmd)
		}
		return "state: up"
	}
	d.dnsHealthStart(func(string) {})
	if d.dnsH != nil {
		t.Fatal("монитор стартовал при пустой секции dns.upstreams")
	}
	if st := d.status().DNS; st != "unmanaged" {
		t.Fatalf("легаси status.dns = %q (ожидался unmanaged)", st)
	}
	if len(dnsVerbs) != 0 {
		t.Fatalf("легаси: ndm DNS-вербы исполнялись: %v", dnsVerbs)
	}
	if ups := d.healthyDNSUpstreams(); ups != nil {
		t.Fatalf("healthyDNSUpstreams при nil-мониторе = %v", ups)
	}
}

// -race: монитор (раунды с remediation) параллельно с читателями
// status/healthyList — полная чистота под гонкой.
func TestDNSMonitor_Race(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP},
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Priority: 1},
	}
	ndm := newHealthNDM("ip name-server 77.88.8.8\n")
	m := newTestMonitor(t, ups, ndm, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Proto == model.DNSProtoUDP {
			return 1 * time.Millisecond, nil
		}
		// флап: половина раундов — потеря (драйвит переходы состояния)
		if time.Now().UnixNano()/int64(time.Millisecond)%2 == 0 {
			return 0, fmt.Errorf("flap")
		}
		return 1 * time.Millisecond, nil
	})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			m.round()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = m.statusString()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = m.healthyList()
		}
	}()
	wg.Wait()
}

// ---- backoff проб мёртвого апстрима (ночной инцидент 20.12, тикет
// fd-шторма: 4420 коннектов к мёртвому Yandex-DoT за день — ретрай без
// ограничения держал fd-пол демона на пиках 89% soft limit). Формула —
// чистая функция; монитор — счётчик проб по раундам. ----

func TestUpstreamBackoffSkip_Formula(t *testing.T) {
	cases := []struct {
		fails int
		want  int
	}{
		{0, 0}, {1, 0}, {2, 0}, // до dead-порога пауз нет — детект смерти как прежде
		{3, 1},                                   // только что dead: раз в 2 раунда
		{4, 2},                                   // раз в 3
		{5, 4},                                   // раз в 5
		{6, 8},                                   // раз в 9
		{7, 15},                                  // потолок
		{8, 15}, {20, 15}, {100, 15}, {1000, 15}, // потолок держит, переполнения сдвига нет
	}
	for _, c := range cases {
		if got := upstreamBackoffSkip(c.fails); got != c.want {
			t.Errorf("upstreamBackoffSkip(%d) = %d, хочу %d", c.fails, got, c.want)
		}
	}
}

// probeCounter — fake probeFn со счётчиком вызовов по имени апстрима.
type probeCounter struct {
	calls map[string]int
	fail  map[string]bool
}

func newProbeCounter(fail map[string]bool) *probeCounter {
	return &probeCounter{calls: map[string]int{}, fail: fail}
}

func (p *probeCounter) probe(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
	p.calls[up.Server]++
	if p.fail[up.Server] {
		return 0, fmt.Errorf("dot handshake %s: мёртв", up.Server)
	}
	return 15 * time.Millisecond, nil
}

func backoffTestUps() []model.DNSUpstream {
	// мёртвый — 192.0.2.53 (RFC 5737 TEST-NET-1, не маршрутизируется):
	// hotfix4 гвард state-load вычёркивает bare-IP 77.88.8.8:853 из рабочего
	// набора монитора (маркер 3 реестра PoisonUpstreams) — механика бэкоффа
	// испытывается на честно мёртвом НЕ-ядовитом адресе, интент тестов цел.
	return []model.DNSUpstream{
		{Proto: model.DNSProtoDOT, Server: "192.0.2.53", Port: 853}, // мёртвый (RFC 5737 TEST-NET-1)
		{Proto: model.DNSProtoDOT, Server: "1.1.1.1", Port: 853},    // живой
	}
}

func TestDNSHealth_DeadUpstream_ProbeBackoff(t *testing.T) {
	pc := newProbeCounter(map[string]bool{"192.0.2.53": true, "1.1.1.1": false})
	m := newTestMonitor(t, backoffTestUps(), &healthNDM{}, pc.probe)
	const rounds = 40
	for i := 0; i < rounds; i++ {
		m.round()
	}
	// живой пробуется КАЖДЫЙ раунд (backoff его не касается)
	if pc.calls["1.1.1.1"] != rounds {
		t.Fatalf("живой апстрим пробован %d раз из %d раундов — backoff не должен его трогать", pc.calls["1.1.1.1"], rounds)
	}
	// мёртвый: экспоненциальная пауза делает пробы СУБЛИНЕЙНЫМИ. Сумма пауз
	// по формуле: fails 3→1, 4→2, 5→4, 6→8, 7+→15 (кап). Пробы после смерти =
	// раунды − сумма пропущенных; строгая верхняя граница против регрессии на
	// «каждый раунд» и нижняя против слишком агрессивного пропуска.
	if got := pc.calls["192.0.2.53"]; got >= rounds/2 {
		t.Fatalf("мёртвый апстрим пробован %d раз из %d раундов — backoff не работает (ретрай-шторм вернулся)", got, rounds)
	}
	// точное ожидание = симуляция того же алгоритма раунд за раундом
	// (пауза съедает раунд молчания; после пробы dead-апстрима выставляется
	// upstreamBackoffSkip от глубины fails)
	skipLeft, fails, want := 0, 0, 0
	for r := 0; r < rounds; r++ {
		if skipLeft > 0 {
			skipLeft--
			continue
		}
		want++
		fails++
		if fails >= deadStreak {
			skipLeft = upstreamBackoffSkip(fails)
		}
	}
	if pc.calls["192.0.2.53"] != want {
		t.Fatalf("мёртвый апстрим пробован %d раз, по формуле backoff хочу %d", pc.calls["192.0.2.53"], want)
	}
	// state-машина не сломана: мёртвый остаётся dead весь цикл пропусков
	m.mu.Lock()
	st := m.st["dot:192.0.2.53:853"]
	state := st.state
	skipNow := st.skipRounds
	m.mu.Unlock()
	if state != upDead {
		t.Fatalf("мёртвый апстрим в состоянии %q во время backoff — state-машина сломана", state)
	}
	if skipNow < 0 || skipNow > upBackoffCap {
		t.Fatalf("skipRounds вне [0, потолка]: %d", skipNow)
	}
}

func TestDNSHealth_BackoffResetsOnSuccess(t *testing.T) {
	pc := newProbeCounter(map[string]bool{"192.0.2.53": true, "1.1.1.1": false})
	m := newTestMonitor(t, backoffTestUps(), &healthNDM{}, pc.probe)
	// 12 раундов провалов мёртвого → глубокий backoff
	for i := 0; i < 12; i++ {
		m.round()
	}
	deep := pc.calls["192.0.2.53"]
	if deep >= 12 {
		t.Fatalf("backoff не разогнался за 12 раундов провалов: %d проб", deep)
	}
	// апстрим ОЖИЛ: следующая же пауза не мешает пробе в свой ход, успех
	// сбрасывает backoff — дальше проба КАЖДЫЙ раунд
	pc.fail["192.0.2.53"] = false
	for i := 0; i < 10; i++ {
		m.round()
	}
	if got := pc.calls["192.0.2.53"]; got != deep+10 {
		t.Fatalf("после успеха пробовано %d раз (до успеха %d) — backoff обязан сброситься и пробовать каждый раунд", got, deep)
	}
	m.mu.Lock()
	st := m.st["dot:192.0.2.53:853"]
	state, skip := st.state, st.skipRounds
	m.mu.Unlock()
	if state != upHealthy || skip != 0 {
		t.Fatalf("после 10 успехов state=%s skip=%d — хочу healthy/0 (восстановление 2 подряд)", state, skip)
	}
}

// TestDNSHealth_BackoffLogOnLevelChange — лог backoff на СМЕНЕ УРОВНЯ паузы
// (каскад DevWave-20.12, п.5a: прежнее сравнение нового уровня с остатком
// skipRounds всегда давало «неравно» — строка на КАЖДОЙ dead-пробе).
// Уровни 1→2→4→8→15 логируются по одному разу, на потолке строка одна;
// сброс успешной пробой пере-вооружает лог — новая серия провалов логирует
// уровень 1 заново.
func TestDNSHealth_BackoffLogOnLevelChange(t *testing.T) {
	logs := &logcap{}
	cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: backoffTestUps()}}
	m := newDNSHealthMonitor(cfg, func(string) string { return "" }, logs.add)
	fail := true
	m.probeFn = func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Server == "192.0.2.53" && fail {
			return 0, fmt.Errorf("dot handshake: мёртв")
		}
		return 5 * time.Millisecond, nil
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) { return time.Millisecond, nil }
	// серия до потолка и dead-проба НА нём (по симуляции уровней: пробы на
	// раундах 1,2,3,5,8,13,22,38,54 — уровни 1,2,4,8,15,15; 60 покрывают всё)
	for i := 0; i < 60; i++ {
		m.round()
	}
	for _, lvl := range []string{"пауза 1 раунд", "пауза 2 раунд", "пауза 4 раунд", "пауза 8 раунд", "пауза 15 раунд"} {
		if c := logs.count(lvl); c != 1 {
			t.Fatalf("уровень %q залогирован %d раз, хочу ровно 1 (лог на смене уровня): %v", lvl, c, logs.lines)
		}
	}
	if c := logs.count("пауза"); c != 5 {
		t.Fatalf("строк backoff-паузы %d, хочу 5 (уровни 1,2,4,8,15; на потолке одна): %v", c, logs.lines)
	}
	// успех сбрасывает паузу и пере-вооружает лог уровня
	fail = false
	for i := 0; i < 20; i++ {
		m.round()
	}
	if c := logs.count("backoff сброшен"); c != 1 {
		t.Fatalf("строк сброса backoff %d, хочу 1: %v", c, logs.lines)
	}
	// новая серия провалов: уровень 1 логируется ЗАНОВО
	fail = true
	for i := 0; i < 5; i++ {
		m.round()
	}
	if c := logs.count("пауза 1 раунд"); c != 2 {
		t.Fatalf("после сброса новая серия обязана логировать уровень 1 заново (сейчас %d): %v", c, logs.lines)
	}
}

// TestDNSHealth_InvalidBridgeHost_FailClosed — монитор с невалидным host
// декларации (каскад DevWave-20.12, QA-дыра 8a): bridgeHost="" → прод-проба
// detour-цепи невозможна с ошибкой класса «мост dns-in не разрешён», раунд
// не дёргает прод-сокет и ndm (ни show, ни вербов remediation), FAIL-LOUD
// сидит на warnOnce("bridge-host").
func TestDNSHealth_InvalidBridgeHost_FailClosed(t *testing.T) {
	logs := &logcap{}
	cfg := &model.Config{Host: "127.0.0.1", DNS: model.DNS{Upstreams: detourUps()}}
	verbs, shows := 0, 0
	m := newDNSHealthMonitor(cfg, func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			shows++
			return ""
		}
		verbs++
		return ""
	}, logs.add)
	m.ndnFn = func(time.Duration) (time.Duration, error) { return time.Millisecond, nil }
	if m.bridgeHost != "" {
		t.Fatalf("loopback host обязан оставить bridgeHost пустым, получен %q", m.bridgeHost)
	}
	// прод-probeFn: честный отказ класса «мост не разрешён», без прод-сокета
	if _, err := m.probeFn(detourUps()[0], time.Second); err == nil || !strings.Contains(err.Error(), "мост dns-in не разрешён") {
		t.Fatalf("probeFn обязан отказать классом «мост dns-in не разрешён», получено: %v", err)
	}
	// раунды на отказе пробы: state-машина доезжает до dead, ndm не тронут
	for i := 0; i < 4; i++ {
		m.round()
	}
	if verbs != 0 || shows != 0 {
		t.Errorf("remediation при bridgeHost=\"\" не должна трогать ndm (вербов %d, show %d)", verbs, shows)
	}
	if !m.warned["bridge-host"] || !logs.has("host декларации не даёт валидного адреса моста") {
		t.Errorf("нет warnOnce bridge-host / FAIL-LOUD строки: %v", logs.lines)
	}
	m.mu.Lock()
	st, ok := m.st[detourUps()[0].ID()]
	var state string
	if ok {
		state = st.state
	}
	m.mu.Unlock()
	if !ok || state != upDead {
		t.Errorf("после 4 раундов отказов пробы состояние %q (ok=%v), хочу dead", state, ok)
	}
}

// TestStateLoadPort_Table — caller-стопа шва state-load (design F2): гвард
// матчит ТО, куда демон реально стучится, а не форму декларации — dot →
// EffPort (853 при незаданном, явный при заданном), udp → 53 (probeUpstream
// и верб `ip name-server` порт декларации не носят), doh → 0
// (URL-производный порт dial'а не восстанавливается — решают SNI-маркеры
// реестра, задекларированное сужение шва dnspoison.go).
func TestStateLoadPort_Table(t *testing.T) {
	cases := []struct {
		name string
		up   model.DNSUpstream
		want int
	}{
		{"dot без явного порта → 853 (дефолт DoT, == EffPort)", model.DNSUpstream{Server: "192.0.2.53", Proto: model.DNSProtoDOT}, 853},
		{"dot с явным портом → явный порт", model.DNSUpstream{Server: "192.0.2.53", Proto: model.DNSProtoDOT, Port: 5353}, 5353},
		{"udp → 53 (порт декларации не матчится: dial всегда 53)", model.DNSUpstream{Server: "192.0.2.53", Proto: model.DNSProtoUDP, Port: 5353}, 53},
		{"doh → 0 (порт-ноги реестра 2/3 форму не видят)", model.DNSUpstream{Server: "https://192.0.2.53/dns-query", Proto: model.DNSProtoDOH}, 0},
	}
	for _, c := range cases {
		if got := stateLoadPort(c.up); got != c.want {
			t.Fatalf("%s: stateLoadPort = %d, want %d", c.name, got, c.want)
		}
	}
}

// TestDNSHealth_StartLine_DualDigit — contains-пин старт-строки (design F3):
// формат «N в декларации, M в работе» пинен — операторские grep'ы по
// старт-строке стабильны, расхождение цифр = сработавший state-load гвард
// (смена формата молча ломает grep'ы по старой форме «(N апстримов,» —
// CHANGELOG hotfix4 называет смену). Фикстура — яд-подпись реестра
// (bare-IP 77.88.8.8:853 DoT, маркер yandex-dot-853-bare-ip) + ndmcFn-
// заглушка "" (remediation no-op): гвард вычёркивает яд при state-load →
// строка «1 в декларации, 0 в работе» — N≠M, и перестановка аргументов
// Sprintf красит (свап дал бы «0 в декларации, 1 в работе»); при N==M
// (прежняя TEST-NET фикстура) свап был бы байт-невидим. Проб ноль:
// рабочий набор пуст — апстримы не dial'ятся вовсе, единственная проба —
// ndnproxy 127.0.0.1 (loopback); монитор остановлен до выхода из теста.
func TestDNSHealth_StartLine_DualDigit(t *testing.T) {
	logs := &logcap{}
	cfg := &model.Config{
		Host: testBridgeHost,
		DNS:  model.DNS{Upstreams: []model.DNSUpstream{{Server: "77.88.8.8", Port: 853, Proto: model.DNSProtoDOT}}},
	}
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg), ndmcFn: func(string) string { return "" }, pinWarned: map[string]bool{}, ksKillWarned: map[string]bool{}}
	d.dnsHealthStart(logs.add)
	if d.dnsH == nil {
		t.Fatal("монитор не стартовал при managed dns-секции")
	}
	defer d.dnsH.stop()
	if c := logs.count("в декларации, "); c != 1 {
		t.Fatalf("старт-строка потеряла dual-digit формат «N в декларации, M в работе» (совпадений %d): %v — операторские grep'ы по формату ломаются; меняй синхронно CHANGELOG/докс", c, logs.lines)
	}
	if c := logs.count("в работе, "); c != 1 {
		t.Fatalf("старт-строка потеряла вторую цифру «M в работе» (совпадений %d): %v — grep'ы по рабочему набору ломаются; меняй синхронно CHANGELOG/докс", c, logs.lines)
	}
	if c := logs.count("1 в декларации, 0 в работе"); c != 1 {
		t.Fatalf("старт-строка потеряла расхождение N≠M от state-load гвара (совпадений %d): %v — фикстура обязана давать «1 в декларации, 0 в работе» (яд-подпись 77.88.8.8:853 вычеркнута); иначе перестановка цифр неотличима от честной строки", c, logs.lines)
	}
}
