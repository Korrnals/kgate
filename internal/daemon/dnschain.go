package daemon

// dnschain — chain-view DNS (вишлист №4, карточка 68a885ef; архком 23.12
// п.5, task:dns-dwell-v1190). Цепочка DNS читается из status ОДНИМ
// когерентным блоком: первичное поле-машина status.dns_state + структура
// status.dns_chain {tick/staleness, dns-in :5354, per-upstream, ndn,
// detour, failover pending}.
//
// КОНТРАКТ b83f0d40 (класс «учётка врёт», аудит C 23.12): ноль живых
// iptables/ndm/socket-проб в момент вызова status — поля берутся ТОЛЬКО из
// кэшированного валидированного tick-состояния мониторов
// (dnsHealthMonitor.st/lastRound/dnsIn*, dnsFailoverMonitor.on/fails/oks/
// since) под их же мьютексами. Протухший кэш ЧЕСТНО помечается маркером
// «stale Ns», а не ретушируется живой пробой.
//
// ПЕРВИЧНОЕ ПОЛЕ + ДЕРИВАТ (3bd9fe18: двойной флап degraded↔failover —
// рассинхрон двух статус-полей при флипе): dns_state — ОДНА строка
// state-машины; прежние dns/dns_rules/failover строки остаются преЖним
// словарём и деривятся из того же состояния (клиенты ≤1.18.11 читают их без
// изменений — аддитивность surface-декларации, CR-075).
//
// Грамматика dns_state (словарь — в тесте TestDNSStateMachineField):
//
//	unmanaged | starting (проб не было)
//	healthy
//	degraded(since <RFC3339>)              — ≥1 апстрим degraded/dead ИЛИ ndn
//	dead(all,since <RFC3339>)              — все пробуемые апстримы dead
//	<base> | failover-pending(<n>/3 to ON) — счётчик туннельного фейловера набирается
//	failover-ON(since <RFC3339>[, pending <n>/10 to OFF]) — замещает base
//
// since = РАНОЕ начало активного эпизода (минимум по нездоровым апстримам и
// ndn-плечу); нулевые ts в строке не печатаются.

import (
	"fmt"
	"strings"
	"time"

	"kgate/internal/model"
)

// ---- JSON-структура status.dns_chain (ts — RFC3339 UTC; "" = данных нет) ----

type dnsChainView struct {
	TickAt    string       `json:"tick_at"` // wall-clock последнего раунда dns-health
	Stale     string       `json:"stale"`   // ok | stale Ns | never (ни одного тика)
	DnsIn     dnsInView    `json:"dns_in"`  // LAN-вход цепочки (dns-in :5354)
	Detour    string       `json:"detour"`  // путь апстримов из декларации
	Upstreams []dnsUpView  `json:"upstreams"`
	Ndn       dnsNdnView   `json:"ndn"`                // плечо ndnproxy 127.0.0.1:53
	Failover  *dnsFOView   `json:"failover,omitempty"` // nil = монитор не заведён
	Cache     dnsCacheView `json:"cache"`              // параметры кэша/serve-stale рендера (C4b)
}

type dnsInView struct {
	Addr    string `json:"addr"`    // host:5354 (model.DNSInboundAddr); "" = dns-in нет в конфиге
	Mode    string `json:"mode"`    // detour | absent
	Answers string `json:"answers"` // yes | no | unknown (нет свежих detour-проб) | n/a (не detour-режим)
	At      string `json:"at"`      // RFC3339 последней пробы по цели dns-in
	// Listen — «слушает ли dns-in» из tracked-состояния (волна C C4b, вишлист
	// №4): yes = tracked процесс движка жив И dns-in в конфиге (рендер ставит
	// direct-inbound на bridge:5354); no = detour-конфиг есть, движок мёртв;
	// unknown = dns-in нет в конфиге / живость неизвестна. Выводится ТОЛЬКО из
	// кэша (mgr.aliveRead — tracked-чтение, не dial): живой socket-пробой
	// статус не врёт (класс b83f0d40). Процесс жив ≠ порт принят соединение —
	// финальное доказательство слушателя несут свежие пробы Answers.
	Listen string `json:"listen"`
}

// dnsCacheView — отрендеренные параметры dns-кэша движка (волна C C4b:
// «кэш/serve-stale статистика» вишлиста №4). kgate владеет РЕНДЕРОМ
// (rebuildDNSBlock: cache_capacity/optimistic/strategy в detour-режиме),
// внутренние hit/miss-счётчики движок наружу не несёт — честная констатация
// конфигурации + свежесть проб монитора (tick_at/stale выше), а не выдуманные
// счётчики. Mode: optimistic (serve-stale до 3d включён рендером) | legacy
// (детур-режима нет — кэш скелета не тронут kgate).
type dnsCacheView struct {
	Mode       string `json:"mode"`               // optimistic | legacy
	Capacity   int    `json:"capacity,omitempty"` // dnsCacheCapacity (4096) в detour-режиме
	ServeStale string `json:"serve_stale"`        // yes | no
	Strategy   string `json:"strategy,omitempty"` // ipv4_only в detour-режиме
}

type dnsUpView struct {
	ID      string `json:"id"` // канонический ID (dot:1.1.1.1:853 / udp:77.88.8.8 / doh:…)
	Proto   string `json:"proto"`
	Server  string `json:"server"`
	Detour  string `json:"detour"` // tunnel | direct
	State   string `json:"state"`  // healthy | degraded | dead
	Since   string `json:"since"`  // вход в ТЕКУЩЕЕ состояние
	Last    string `json:"last_probe"`
	LastMs  int64  `json:"last_ms"`        // латентность последней пробы (0 = не было/нет ответа)
	P50Ms   int64  `json:"p50_ms"`         // медиана окна успешных латентностей (0 = нет данных)
	Loss    string `json:"loss"`           // кольцо 3 проб стар→нов: «ok ok LOSS»
	Backoff int    `json:"backoff_rounds"` // пауза до следующей пробы (dead-backoff)
}

type dnsNdnView struct {
	State string `json:"state"` // healthy | degraded
	Since string `json:"since"` // вход в degraded ("" = healthy/нет эпизода)
	P50Ms int64  `json:"p50_ms"`
	Fails int    `json:"streak_fails"` // подряд провалов ndn-пробы
}

type dnsFOView struct {
	Monitor bool   `json:"monitor"` // монитор заведён (detour + tun-секция)
	On      bool   `json:"on"`
	Since   string `json:"since"`   // последний флип («» = флипов не было)
	Pending string `json:"pending"` // «2/3 to ON» | «8/10 to OFF» | «»
	Last    string `json:"last_probe"`
	Stale   string `json:"stale"` // ok | stale Ns | never — каденс dnsFOProbeInterval
}

// tsRFC — машиночитаемый ts (UTC, секунды); zero → "".
func tsRFC(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// staleOf — маркер протухания кэша: never (ни одной пробы) / stale Ns
// (возраст > tol) / ok. Отрицательный возраст (clock назад) = ok.
func staleOf(last time.Time, now time.Time, tol time.Duration) string {
	if last.IsZero() {
		return "never"
	}
	if age := now.Sub(last); age > tol {
		return fmt.Sprintf("stale %ds", int(age.Seconds()))
	}
	return "ok"
}

// ringString — кольцо последних lossRingLen проб стар→нов («ok ok LOSS»,
// newest справа); незаполненные (ранние) слоты дополняются слева «·», чтобы
// окно читалось фиксированной ширины и хронология не сползала.
func ringString(st *upstreamState) string {
	if st.ringN == 0 {
		return ""
	}
	var slots []string
	for i := 0; i < lossRingLen-st.ringN; i++ {
		slots = append(slots, "·")
	}
	for i := 0; i < st.ringN; i++ {
		slot := (st.ringI - st.ringN + i + lossRingLen*2) % lossRingLen
		if st.ring[slot] {
			slots = append(slots, "ok")
		} else {
			slots = append(slots, "LOSS")
		}
	}
	return strings.Join(slots, " ")
}

// dnsHealthCore — внутренний снимок монитора (строгие ts + счётчик раундов
// для сборки первичной строки; JSON-проекция — dnsChainView).
type dnsHealthCore struct {
	in         dnsInView
	ups        []dnsUpView
	ndn        dnsNdnView
	detour     string
	stale      string
	tickAt     time.Time
	rounds     int
	worstSince time.Time
	deadAll    bool
}

// chainView — СНІМОК кэшированного tick-состояния монитора под mu. Никаких
// внешних вызовов (probeFn/showFn/verbFn не дёргаются — контракт b83f0d40);
// now — часы вызывающего для staleness.
func (m *dnsHealthMonitor) chainView(now time.Time) dnsHealthCore {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := dnsHealthCore{rounds: m.rounds, tickAt: m.lastRound, ndn: dnsNdnView{State: "healthy"}}

	// dns-in: режим из декларации (detourMode + валидированный bridgeHost);
	// ответ — итог последних проб, целью которых был DNSInboundAddr
	// (detour-плечи бьют ровно в него). «no» = цепь dns-in→туннель молчала
	// (не обязательно сам dns-in — это пишет note-поле detour).
	c.in = dnsInView{Mode: "absent", Answers: "n/a"}
	if m.detourMode && m.bridgeHost != "" {
		c.in.Addr = model.DNSInboundAddr(m.bridgeHost)
		c.in.Mode = "detour"
		c.in.Answers = "unknown"
		if !m.dnsInAt.IsZero() {
			c.in.At = tsRFC(m.dnsInAt)
			if now.Sub(m.dnsInAt) <= 2*m.probeInterval {
				if m.dnsInOK {
					c.in.Answers = "yes"
				} else {
					c.in.Answers = "no"
				}
			}
		}
	}

	probed, deadN := 0, 0
	for _, up := range m.ups {
		st, ok := m.st[up.ID()]
		if !ok {
			continue // ещё ни разу не пробован
		}
		probed++
		switch st.state {
		case upDead:
			deadN++
		case upDegraded:
		}
		v := dnsUpView{
			ID:      up.ID(),
			Proto:   up.Proto,
			Server:  up.Server,
			Detour:  "direct",
			State:   st.state,
			Since:   tsRFC(st.since),
			Last:    tsRFC(st.lastProbe),
			LastMs:  st.lastLat.Milliseconds(),
			P50Ms:   p50(st.lats).Milliseconds(),
			Loss:    ringString(st),
			Backoff: st.skipRounds,
		}
		if up.Detour == model.DNSDetourTunnel {
			v.Detour = "tunnel"
		}
		if st.state == upDegraded || st.state == upDead {
			if c.worstSince.IsZero() || st.since.Before(c.worstSince) {
				c.worstSince = st.since
			}
		}
		c.ups = append(c.ups, v)
	}
	c.deadAll = probed > 0 && deadN == probed

	c.ndn.P50Ms = p50(m.ndnLats).Milliseconds()
	c.ndn.Fails = m.ndnStreak
	if !m.ndnBadSince.IsZero() {
		c.ndn.State = "degraded"
		c.ndn.Since = tsRFC(m.ndnBadSince)
		if c.worstSince.IsZero() || m.ndnBadSince.Before(c.worstSince) {
			c.worstSince = m.ndnBadSince
		}
	}

	c.stale = staleOf(m.lastRound, now, 2*m.probeInterval)
	if m.rounds == 0 {
		c.stale = "never"
	}

	c.detour = "direct (апстримы без detour)"
	if m.detourMode {
		c.detour = "tunnel через dns-in " + c.in.Addr
		if m.bridgeHost == "" {
			c.detour = "tunnel (мост не разрешён из декларации — пробы отложены)"
		}
	}
	return c
}

// machine — первичная строка state-машины из снимка (+ снимок фейловера).
// Тот же источник состояния, что и дериват-словарь statusString, — флап
// «два поля разошлись» физически невозможен.
func (c dnsHealthCore) machine(fo dnsFOSnap) string {
	if c.rounds == 0 {
		return "starting (проб не было)"
	}
	if len(c.ups) == 0 {
		// паритет со словарём деривата (statusString «unmanaged»): пробных
		// апстримов нет (например, все вычеркнуты poison-гвардом state-load)
		return "unmanaged"
	}
	// ON замещает health-базу (показания монитора относятся к декларации на
	// мёртвом транспорте — та же семантика, что у dnsFOStatusField в деривате)
	if fo.monitor && fo.on {
		s := "failover-ON("
		if !fo.since.IsZero() {
			s += "since " + tsRFC(fo.since)
			if fo.oks > 0 {
				s += ", "
			}
		}
		if fo.oks > 0 {
			s += fmt.Sprintf("%d/%d to OFF", fo.oks, dnsFOOkThreshold)
		}
		return s + ")"
	}
	var base string
	switch {
	case c.deadAll:
		base = "dead(all"
		if !c.worstSince.IsZero() {
			base += ",since " + tsRFC(c.worstSince)
		}
		base += ")"
	case !c.worstSince.IsZero():
		base = "degraded(since " + tsRFC(c.worstSince) + ")"
	default:
		base = "healthy"
	}
	if fo.monitor && fo.fails > 0 {
		base += fmt.Sprintf(" | failover-pending(%d/%d to ON)", fo.fails, dnsFOFailThreshold)
	}
	return base
}

// dnsFOSnap — сырой снимок счётчиков туннельного фейловера (assembly-формат;
// JSON-проекция — dnsFOView).
type dnsFOSnap struct {
	monitor   bool
	on        bool
	fails     int
	oks       int
	since     time.Time
	lastProbe time.Time
}

// snapshot — чтение состояния под mu (nil-монитор = monitor:false).
func (m *dnsFailoverMonitor) snapshot() dnsFOSnap {
	if m == nil {
		return dnsFOSnap{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return dnsFOSnap{monitor: true, on: m.on, fails: m.fails, oks: m.oks, since: m.since, lastProbe: m.lastProbe}
}

// foView — JSON-проекция снимка со staleness по каденсу dnsFOProbeInterval.
func (s dnsFOSnap) foView(now time.Time) *dnsFOView {
	if !s.monitor {
		return nil
	}
	v := &dnsFOView{Monitor: true, On: s.on, Since: tsRFC(s.since), Last: tsRFC(s.lastProbe),
		Stale: staleOf(s.lastProbe, now, 3*dnsFOProbeInterval)}
	if s.on {
		if s.oks > 0 {
			v.Pending = fmt.Sprintf("%d/%d to OFF", s.oks, dnsFOOkThreshold)
		}
	} else if s.fails > 0 {
		v.Pending = fmt.Sprintf("%d/%d to ON", s.fails, dnsFOFailThreshold)
	}
	return v
}

// singboxAliveCached — tracked-живость процесса движка (не dial, не спавн):
// тот же non-mutating aliveRead, что у Status.SingBox. nil-mgr (тестовые
// демоны без конструктора) = false.
func (d *Daemon) singboxAliveCached() bool {
	if d.mgr == nil || len(d.mgr.procs) == 0 {
		return false
	}
	return d.mgr.aliveRead(d.mgr.procs[0])
}

// dnsStateAndChain — сборка пары (dns_state, dns_chain) для Status.
// Единственный источник — кэш мониторов; живых проб НЕТ. now — часы
// вызова (staleness считается от них; в тестах — фейковый clock).
// Вызывается из status(); nil-монитор = unmanaged (тот же предикат, что у
// dnsStatusField — первичное и дериват поле не могут разойтись).
func (d *Daemon) dnsStateAndChain(now time.Time) (string, *dnsChainView) {
	if d.dnsH == nil {
		return "unmanaged", nil
	}
	core := d.dnsH.chainView(now)
	fo := d.dnsFO.snapshot()
	state := core.machine(fo)
	chain := &dnsChainView{
		TickAt:    tsRFC(core.tickAt),
		Stale:     core.stale,
		DnsIn:     core.in,
		Detour:    core.detour,
		Upstreams: core.ups,
		Ndn:       core.ndn,
		Failover:  fo.foView(now),
	}
	// C4b (вишлист №4): «слушает ли dns-in» — из tracked-живости движка,
	// без socket-проб (класс b83f0d40: живой dial лгал DEAD-ом под load).
	switch {
	case chain.DnsIn.Mode != "detour":
		chain.DnsIn.Listen = "unknown" // dns-in нет в конфиге
	case d.singboxAliveCached():
		chain.DnsIn.Listen = "yes"
	default:
		chain.DnsIn.Listen = "no"
	}
	// C4b: параметры кэша/serve-stale — как их отрендерил rebuildDNSBlock
	// (те же константы/условия; hit/miss-счётчики движок наружу не несёт).
	// nil-cfg (тестовые демоны Daemon{dnsH: m}) — честная legacy-форма.
	if d.cfg != nil && model.DetourModeOf(d.cfg.DNS.EffectiveUpstreams()) {
		chain.Cache = dnsCacheView{Mode: "optimistic", Capacity: dnsCacheCapacity, ServeStale: "yes", Strategy: dnsStrategy}
	} else {
		chain.Cache = dnsCacheView{Mode: "legacy", ServeStale: "no"}
	}
	return state, chain
}
