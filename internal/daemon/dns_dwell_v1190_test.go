package daemon

// dns_dwell_v1190_test — task:dns-dwell-v1190 (архком 23.12 п.5, вишлист №4):
//  1. dwell-гейт выхода degraded→healthy: recoverStreak=2 + пребывание
//     ≥2 probe-раунда; вход 1/3 и failover 3/10 — НЕ тронуты (пины);
//  2. chain-view status — только из кэшированного tick-состояния, со
//     staleness-маркером (класс b83f0d40: живых iptables/ndm в момент
//     status быть не должно — счётчик вызовов швов пинен);
//  3. первичное поле dns_state (одна строка машины) + дериват-совместимость
//     прежнего словаря status.dns (клиенты ≤1.18.11).

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- helpers: фейковый clock + скрипт проб ----

// newClockMonitor — монитор на фейковом времени: каждый раунд сдвигает часы
// на probe_interval (60s). Возвращает m, tick (один probe-раунд на фейковых
// часах) и cur (курсор часов: тест двигает их и дальше без раунда —
// staleness). m.round() вызывает только tick.
func newClockMonitor(t *testing.T, ups []model.DNSUpstream, probe func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error)) (m *dnsHealthMonitor, tick func(), cur *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cfg := &model.Config{Host: testBridgeHost, DNS: model.DNS{Upstreams: ups}}
	m = newDNSHealthMonitor(cfg, func(string) string { return "" }, func(string) {})
	m.probeFn = probe
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 10 * time.Millisecond, nil }
	m.nowFn = func() time.Time { return now }
	tick = func() { now = now.Add(m.probeInterval); m.round() }
	return m, tick, &now
}

// seqProbe — скрипт исходов по порядку вызовов: lat<=0 = потеря, после
// скрипта — успех 20ms.
func seqProbe(script []time.Duration) func(model.DNSUpstream, time.Duration) (time.Duration, error) {
	i := 0
	return func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		if i < len(script) {
			lat := script[i]
			i++
			if lat <= 0 {
				return 0, fmt.Errorf("injected loss #%d", i)
			}
			return lat, nil
		}
		return 20 * time.Millisecond, nil
	}
}

// ---- 1. dwell ----

// Вход в degraded — НЕ тронут: одиночная потеря деградирует в том же раунде
// (порог 1/3 не поднят — PA/AL единогласно; M5.2 time-to-degraded ≤2 циклов).
func TestDwell_EntryThresholdUnchanged(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}
	m, tick, _ := newClockMonitor(t, ups, seqProbe([]time.Duration{0}))
	tick()
	if st := m.statusString(); !strings.HasPrefix(st, "degraded (udp 192.0.2.53") {
		t.Fatalf("порог входа изменён: одиночная потеря дала %q, хочу degraded (1/3 не тронут)", st)
	}
}

// Dwell-укус: вход в degraded при УЖЕ выполненной серии успехов (p50-канал —
// именно он давал однораундовый строб ~60с: recoverStreak满足 на входе).
// Прежняя машина поднимала healthy на следующем же раунде; dwell держит
// эпизод ≥2 probe-раундов (≈120с при дефолтном интервале).
func TestDwell_ExitRequiresTwoProbeRounds(t *testing.T) {
	st := &upstreamState{state: upHealthy, prevState: upHealthy}
	stepN(st, true, 20*time.Millisecond, 1500)
	stepN(st, true, 2*time.Second, 1500) // p50 [20ms,2s] верхняя медиана 2s → degraded при oks=2
	if st.state != upDegraded {
		t.Fatalf("p50-вход не состоялся: %s", st.state)
	}
	if st.oks < recoverStreak {
		t.Fatalf("вход должен случаться при выполненном recoverStreak (oks=%d) — иначе сценарий строба не воспроизведён", st.oks)
	}
	epStart := st.since // раунд входа (фейковый clock stepN: +60с на шаг)
	// раунд +1: streak по-прежнему выполнен — БЕЗ dwell преЖняя машина ушла
	// бы в healthy (эпизод 60с). Dwell держит.
	stepN(st, true, 20*time.Millisecond, 1500)
	if st.state != upDegraded {
		t.Fatalf("dwell не удержал выход: %s (ожидался degraded до 2-го раунда пребывания)", st.state)
	}
	// раунд +2: dwell выполнен (2 раунда ≈120с) → healthy.
	stepN(st, true, 20*time.Millisecond, 1500)
	if st.state != upHealthy {
		t.Fatalf("после dwell-2 раундов и streak=2 ожидался healthy, получен %s", st.state)
	}
	// ts-тайминг фейкового clock: since эпизода → since healthy = ровно
	// 2 probe-раунда (120с при дефолтном интервале).
	if d := st.since.Sub(epStart); d != 2*time.Minute {
		t.Fatalf("длительность эпизода по clock = %v, хочу ровно 120с (2×probe_interval)", d)
	}
}

// Потеря-канал (полевой сценарий «учётка мигала»): одиночный транзиент =
// ОДИН эпизод ~2мин. 16 сэмплов статуса в окне (poller-класс: два чтения
// между раундами) — ровно один вход в degraded, эпизод ≥2 раундов, хвост
// стабильный healthy без мигания.
func TestDwell_SingleLossCoherentEpisode(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoDOT, Port: 853}}
	m, tick, _ := newClockMonitor(t, ups, seqProbe([]time.Duration{
		20 * time.Millisecond, 0, // r1 ok, r2 LOSS (транзиент)
		20 * time.Millisecond, 20 * time.Millisecond, // r3, r4 — выздоровление (streak+ dwell)
		20 * time.Millisecond, 20 * time.Millisecond, // r5, r6
		20 * time.Millisecond, 20 * time.Millisecond, // r7, r8
	}))
	var samples []string
	for r := 0; r < 8; r++ {
		tick()
		for s := 0; s < 2; s++ { // poller: 10+ опросов в 10-мин окне
			samples = append(samples, m.statusString())
		}
	}
	flips := 0
	for i := 1; i < len(samples); i++ {
		if !strings.HasPrefix(samples[i-1], "degraded") && strings.HasPrefix(samples[i], "degraded") {
			flips++
		}
	}
	if flips != 1 {
		t.Fatalf("входов в degraded за окно: %d, хочу ровно 1 (строб вернулся): %v", flips, samples)
	}
	firstDeg, lastDeg := -1, -1
	for i, s := range samples {
		if strings.HasPrefix(s, "degraded") {
			if firstDeg < 0 {
				firstDeg = i
			}
			lastDeg = i
		}
	}
	if firstDeg < 0 || lastDeg-firstDeg+1 < 4 {
		t.Fatalf("эпизод короче dwell-минимума (2 раунда × 2 сэмпла): %v", samples)
	}
	for _, s := range samples[lastDeg+1:] {
		if s != "healthy" {
			t.Fatalf("хвост после эпизода не healthy: %q (весь ряд: %v)", s, samples)
		}
	}
}

// Dead-канал не затронут dwell'ом: 3 подряд провала → dead, восстановление
// по-прежнему streak=2 (эпизод dead и так ≥ dwell — backoff-раунды длиннее).
func TestDwell_DeadChannelUnchanged(t *testing.T) {
	st := &upstreamState{state: upHealthy, prevState: upHealthy}
	for i := 0; i < deadStreak; i++ {
		stepN(st, false, 0, 1500)
	}
	if st.state != upDead {
		t.Fatalf("dead-порог сдвинут: %s", st.state)
	}
	stepN(st, true, 20*time.Millisecond, 1500)
	if st.state != upDead {
		t.Fatalf("dead + 1 успех: %s (streak держит)", st.state)
	}
	stepN(st, true, 20*time.Millisecond, 1500)
	if st.state != upHealthy {
		t.Fatalf("dead + 2 успеха: %s — dwell не должен удлинять dead-восстановление", st.state)
	}
}

// ---- 2. chain-view + первичное поле ----

// Полная схема chain-view из фейкового tick-состояния + staleness-маркер.
// Живые швы (probe/ndn/show/verb) в момент chainView/dnsStateAndChain НЕ
// дёргаются — пин швами-ловушками (класс b83f0d40).
func TestChainView_FakeStateAndStaleness(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "192.0.2.53", Proto: model.DNSProtoDOT, Port: 853, Detour: model.DNSDetourTunnel}, // r2 теряет
		{Server: "198.51.100.7", Proto: model.DNSProtoUDP},                                         // живёт всё окно
	}
	round := 0
	m, tick, cur := newClockMonitor(t, ups, func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		if up.Detour == model.DNSDetourTunnel && round == 2 {
			return 0, fmt.Errorf("injected chain loss")
		}
		return 25 * time.Millisecond, nil
	})
	m.showFn = func() string { return "" } // detour-ремедиация: fail-current без ndm-мутиций
	tickWrap := func() { round++; tick() }
	tickWrap() // r1: оба ok (dns-in отвечал)
	tickWrap() // r2: detour-плечо LOSS → degraded, dns-in молчал

	c := m.chainView(*cur)
	if c.stale != "ok" {
		t.Fatalf("staleness сразу после тика = %q, хочу ok", c.stale)
	}
	if c.tickAt.IsZero() {
		t.Fatal("tick_at пуст после раундов")
	}
	if c.in.Addr != "192.0.2.1:5354" || c.in.Mode != "detour" {
		t.Fatalf("dns-in из декларации: %+v", c.in)
	}
	if c.in.Answers != "no" {
		t.Fatalf("dns-in после потерявшей detour-пробы = %q, хочу no (цепь молчала)", c.in.Answers)
	}
	if len(c.ups) != 2 {
		t.Fatalf("upstreams = %d, хочу 2 (порядок декларации): %+v", len(c.ups), c.ups)
	}
	u0 := c.ups[0]
	if u0.ID != "dot:192.0.2.53:853" || u0.State != upDegraded || u0.Detour != "tunnel" {
		t.Fatalf("per-upstream fields: %+v", u0)
	}
	if u0.Since == "" || u0.Last == "" {
		t.Fatalf("since/last_probe пусты: %+v", u0)
	}
	if u0.Loss != "· ok LOSS" {
		t.Fatalf("loss ring = %q, хочу «· ok LOSS» (стар→нов, newest справа)", u0.Loss)
	}
	if u0.P50Ms != 25 {
		t.Fatalf("p50_ms = %d, хочу 25 (окно успешных)", u0.P50Ms)
	}
	if u1 := c.ups[1]; u1.State != upHealthy || u1.Detour != "direct" || u1.Loss != "· ok ok" {
		t.Fatalf("живое direct-плечо: %+v", u1)
	}
	if !strings.HasPrefix(c.detour, "tunnel") {
		t.Fatalf("detour = %q", c.detour)
	}
	if c.ndn.State != "healthy" {
		t.Fatalf("ndn = %+v (фейк жив)", c.ndn)
	}

	// первичное поле + дериват рядом (тот же кэш — рассинхрон невозможен)
	state, _ := (&Daemon{dnsH: m}).dnsStateAndChain(*cur)
	if !strings.HasPrefix(state, "degraded(since ") {
		t.Fatalf("dns_state = %q, хочу degraded(since ts)", state)
	}
	if !strings.Contains(m.statusString(), "degraded (dot 192.0.2.53") {
		t.Fatalf("дериват status.dns выпал из словаря kgate-015 п.4: %q", m.statusString())
	}

	// staleness: часы ушли за 2×probe_interval без нового тика → «stale Ns»,
	// dns-in кэш протух → unknown
	*cur = cur.Add(140 * time.Second)
	c2 := m.chainView(*cur)
	if !strings.HasPrefix(c2.stale, "stale ") || !strings.HasSuffix(c2.stale, "s") {
		t.Fatalf("staleness-маркер = %q, хочу «stale Ns»", c2.stale)
	}
	if c2.in.Answers != "unknown" {
		t.Fatalf("dns-in answers при протухшем кэше = %q, хочу unknown", c2.in.Answers)
	}

	// швы-ловушки: chainView/dnsStateAndChain не дёргают НИ ОДИН живой путь
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		t.Fatal("chainView дёрнул probe-шов (класс b83f0d40)")
		return 0, nil
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) {
		t.Fatal("chainView дёрнул ndn-шов")
		return 0, nil
	}
	m.showFn = func() string { t.Fatal("chainView дёрнул show running-config"); return "" }
	m.verbFn = func(string) string { t.Fatal("chainView дёрнул ndm-верб"); return "" }
	_, chain := (&Daemon{dnsH: m}).dnsStateAndChain(*cur)
	if chain == nil {
		t.Fatal("dns_chain пуст при живом мониторе")
	}
	b, err := json.Marshal(chain)
	if err != nil {
		t.Fatalf("chain не маршалится: %v", err)
	}
	// «failover» отсутствует намеренно: FO-монитор не заведён → omitempty
	// (его проекция пинится в TestChainView_FailoverPending)
	for _, key := range []string{"tick_at", "stale", "dns_in", "detour", "upstreams", "ndn"} {
		if !strings.Contains(string(b), `"`+key+`"`) {
			t.Fatalf("JSON chain-view потерял поле %q: %s", key, b)
		}
	}
	for _, key := range []string{"state", "since", "last_probe", "p50_ms", "loss", "id", "backoff_rounds"} {
		if !strings.Contains(string(b), `"`+key+`"`) {
			t.Fatalf("per-upstream JSON потерял поле %q: %s", key, b)
		}
	}
}

// Failover-счётчик в chain-view: «2/3 to ON» до флипа; после флипа ON —
// since + «8/10 to OFF»; первичная строка при ON замещает базу; дериват dns
// уходит в прежнюю failover-строку (клиенты ≤1.18.11).
func TestChainView_FailoverPending(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}
	m, tick, cur := newClockMonitor(t, ups, seqProbe([]time.Duration{20 * time.Millisecond}))
	tick() // один раунд — healthy

	fo := &dnsFailoverMonitor{stopCh: make(chan struct{}), probeFn: func() bool { return false }}
	fo.nowFn = func() time.Time { return *cur }
	d := &Daemon{dnsH: m, dnsFO: fo}

	fo.probeRound()
	fo.probeRound()
	state, chain := d.dnsStateAndChain(*cur)
	if state != "healthy | failover-pending(2/3 to ON)" {
		t.Fatalf("dns_state при 2/3 неудач = %q", state)
	}
	if chain.Failover == nil || chain.Failover.Pending != "2/3 to ON" || chain.Failover.On {
		t.Fatalf("failover pending: %+v", chain.Failover)
	}
	if chain.Failover.Stale != "ok" {
		t.Fatalf("failover staleness = %q, хочу ok", chain.Failover.Stale)
	}
	fo.probeRound() // 3/3 → ON
	state, chain = d.dnsStateAndChain(*cur)
	if !strings.HasPrefix(state, "failover-ON(since ") {
		t.Fatalf("dns_state после флипа = %q, хочу failover-ON(since ts)", state)
	}
	if !chain.Failover.On || chain.Failover.Since == "" {
		t.Fatalf("failover ON/since: %+v", chain.Failover)
	}
	if got := d.dnsStatusField(); got != dnsFOStatusField {
		t.Fatalf("дериват при ON = %q, хочу %q", got, dnsFOStatusField)
	}
	// возврат: 8/10 успехов — pending to OFF виден ДО флипа
	fo.probeFn = func() bool { return true }
	for i := 0; i < dnsFOOkThreshold-2; i++ {
		fo.probeRound()
	}
	state, chain = d.dnsStateAndChain(*cur)
	if !strings.Contains(state, "8/10 to OFF") || chain.Failover.Pending != "8/10 to OFF" {
		t.Fatalf("pending to OFF не виден: state=%q fo=%+v", state, chain.Failover)
	}
}

// ---- 3. additive/compat на уровне Status ----

// status(): chain-код не добавляет НИ ОДНОГО shFn/ndmcFn-вызова (класс
// b83f0d40) — счётчики пинятся ровно; прежние ключи JSON на месте и в том же
// словаре, новые — только добавлены в конец (аддитивность ≤1.18.11).
func TestStatus_DNSChain_NoLiveProbes(t *testing.T) {
	cfg := &model.Config{}
	cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}
	d := New(cfg)
	m, tick, _ := newClockMonitor(t, cfg.DNS.Upstreams, seqProbe([]time.Duration{20 * time.Millisecond}))
	d.dnsH = m
	tick()

	sh, ndm := 0, 0
	d.ndmcFn = func(verb string) string {
		ndm++
		if verb == "show ip route" {
			return "10.0.0.0/32 dev eth3\n"
		}
		return "state: up"
	}
	d.shFn = func(string) string {
		sh++
		return "dns rules: 2\nopen files 8192\n1337.42 1\n"
	}
	d.clashModeFn = func() string { return "rule" }
	d.ifaceFn = func(string) string { return "up" }

	st := d.status()
	// ровно прежний набор: shp ×3 (dns rules, fd, uptime) + ndm ×2 (route,
	// Proxy0). Chain-view — только кэш, добавочных вызовов нет.
	if sh != 3 || ndm != 2 {
		t.Fatalf("status сделал лишних проб: shFn=%d (хочу 3), ndmcFn=%d (хочу 2) — chain-view обязан читать кэш", sh, ndm)
	}
	if st.DNSState != "healthy" {
		t.Fatalf("dns_state = %q", st.DNSState)
	}
	if st.DNSChain == nil || len(st.DNSChain.Upstreams) != 1 {
		t.Fatalf("dns_chain отсутствует/пуст: %+v", st.DNSChain)
	}
	if st.DNS != "healthy" {
		t.Fatalf("дериват dns = %q, хочу прежний словарь", st.DNS)
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, key := range []string{`"version"`, `"singbox"`, `"relay"`, `"dns_rules"`, `"dns"`, `"failover"`, `"ru_mode"`, `"memory_limit"`} {
		if !strings.Contains(s, key) {
			t.Fatalf("старый ключ %q пропал из JSON (ломает ≤1.18.11): %s", key, s)
		}
	}
	if !strings.Contains(s, `"dns_state"`) || !strings.Contains(s, `"dns_chain"`) {
		t.Fatalf("новые ключи не добавлены: %s", s)
	}
	if strings.Index(s, `"dns_state"`) < strings.Index(s, `"memory_limit"`) {
		t.Fatalf("dns_state встал не в конец JSON (порядок ключей = контракт панели): %s", s)
	}

	// unmanaged: nil-монитор — прежний дериват-словарь, chain omit, машина
	// на том же слове
	d2 := New(&model.Config{})
	d2.ndmcFn = func(string) string { return "state: up" }
	d2.shFn = func(string) string { return "dns rules: 0\nopen files 8192\n1.0 1\n" }
	d2.clashModeFn = func() string { return "rule" }
	st2 := d2.status()
	b2, _ := json.Marshal(st2)
	if !strings.Contains(string(b2), `"dns":"unmanaged"`) || strings.Contains(string(b2), `"dns_chain":`) {
		t.Fatalf("unmanaged-форма изменилась или притащила chain: %s", b2)
	}
	if st2.DNSState != "unmanaged" {
		t.Fatalf("dns_state при unmanaged = %q", st2.DNSState)
	}
}

// Первичное поле при всех мёртвых: dead(all,since) — наихудший ранг;
// дериват остаётся «dead (all upstreams)» (словарь не тронут).
func TestDNSState_DeadAll(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}
	m, tick, cur := newClockMonitor(t, ups, func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 0, fmt.Errorf("all dead")
	})
	m.showFn = func() string { return "ERR(ndmc: timeout)" } // remediation fail-current
	for i := 0; i < 3; i++ {
		tick()
	}
	state, chain := (&Daemon{dnsH: m}).dnsStateAndChain(*cur)
	if !strings.HasPrefix(state, "dead(all,since ") {
		t.Fatalf("dns_state = %q, хочу dead(all,since ts)", state)
	}
	if chain.Upstreams[0].State != upDead || chain.Upstreams[0].Loss != "LOSS LOSS LOSS" {
		t.Fatalf("ring/state dead-фикстуры: %+v", chain.Upstreams[0])
	}
	if st := m.statusString(); !strings.HasPrefix(st, "dead (all upstreams)") {
		t.Fatalf("дериват вышел из словаря: %q", st)
	}
}

// starting: монитор создан, раундов нет — первичное поле честно про статус
// деривата (прежний «starting» словари совпадают по смыслу).
func TestDNSState_Starting(t *testing.T) {
	ups := []model.DNSUpstream{{Server: "192.0.2.53", Proto: model.DNSProtoUDP}}
	m, _, cur := newClockMonitor(t, ups, seqProbe(nil))
	state, chain := (&Daemon{dnsH: m}).dnsStateAndChain(*cur)
	if state != "starting (проб не было)" {
		t.Fatalf("dns_state до первого раунда = %q", state)
	}
	if chain.Stale != "never" {
		t.Fatalf("staleness до первого раунда = %q, хочу never", chain.Stale)
	}
}
