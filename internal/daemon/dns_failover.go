package daemon

// dns_failover — DNS-FAILOVER (поле, P0: смерть туннеля вешала LAN-резолв).
//
// Полевая фактура: kgate перехватывает DNS LAN на dns-in:5354, все
// декларированные апстримы (DoT) идут detour через туннель; туннель умер
// (auth) — резолв всего LAN умер, включая веб-панель роутера («еле зашёл
// на роутер»). RU-FAILOVER тут бессилен: умер транспорт ЦЕЛИКОМ, а не
// RU-направление.
//
// СЕМАНТИКА: при подтверждённой смерти туннеля dns-блок движка
// ПЕРЕСОБИРАЕТСЯ из одного direct-апстрима (plain udp 1.1.1.1:53, минуя
// туннель — форма legacy-direct), LAN-резолв жив; при оживлении туннеля
// dns-блок возвращается к декларации. ЗАМЕНА, не добавка: detour-апстримы
// мёртвого туннеля в блоке вешают запросы — остаточная секция хуже честного
// failover. Дедуп: если в декларации уже есть идентичный direct-апстрим,
// фейловер рендерит ЕГО (в секции ровно один такой сервер — «DNS не
// дублируется»).
//
// ПРОБА: clash delay живого route.final (туннельный outbound движка),
// timeout 3s, интервал 5s, ноль ndmc. ГИСТЕРЕЗИС по образцу RU-FAILOVER:
// 3 подряд неудачи → failover ON (~15s), 10 подряд успехов → OFF (~50s),
// встречный результат сбрасывает противоположное плечо. Состояние БЕЗ
// файла — re-деривация пробами на старте (philosophy poison-guard).
//
// ФЛИП — РЕНДЕР-УРОВЕНЬ: тот же reconciler tunTick (check → swap →
// restart, apply fail-closed) под tickMu через ruRerender — сериализация
// с супервизорным тиком, гейт stopping (после SIGTERM мутаций нет).
//
// ГРОМКИЕ СТРОКИ:
//
//	DNS-FAILOVER: туннель мёртв (3 пробы) — LAN-резолв переведён на direct upstream (1.1.1.1:53, минуя туннель)
//	DNS-FAILOVER: туннель восстановлен (10 проб) — возврат на декларированные upstreams
//
// STATUS: при ON поле dns статуса = «failover (direct 1.1.1.1:53)» —
// «dns: dead» уходит (показания монитора dns-health относятся к декларации
// на мёртвом транспорте и вводили бы в заблуждение).

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"kgate/internal/model"
)

// dnsFOFailThreshold / dnsFOOkThreshold — пороги гистерезиса (по образцу
// RU-FAILOVER 3/10); dnsFOProbeInterval — период пробы; dnsFOProbeTimeout —
// таймаут одной delay-пробы.
const (
	dnsFOFailThreshold  = 3
	dnsFOOkThreshold    = 10
	dnsFOProbeInterval  = 5 * time.Second
	dnsFOProbeTimeout   = 3 * time.Second
	dnsFOFallbackServer = "1.1.1.1"
	dnsFOFallbackPort   = 53
	dnsFOStatusField    = "failover (direct 1.1.1.1:53)"
)

// dnsFailoverMonitor — пробник транспорта + счётчики гистерезиса + триггер
// ререндера. Единственный писатель состояния — горутина run() (пробная фаза
// без mu, запись под mu; читатели — onState). Паттерн ruFailoverMonitor.
type dnsFailoverMonitor struct {
	mu       sync.Mutex
	on       bool // DNS-FAILOVER: false = декларация, true = direct 1.1.1.1:53
	fails    int  // подряд неудач (плечо OFF→ON)
	oks      int  // подряд успехов (плечо ON→OFF)
	stopCh   chan struct{}
	stopOnce sync.Once

	// сеамы (nil в проде = прод-реализация; тесты подменяют): проба туннеля,
	// логгер, ререндер (прод — d.ruRerender под tickMu).
	probeFn  func() bool
	logger   func(string)
	rerender func()
}

// step — один результат пробы через счётчики (асимметричный гистерезис).
// Возвращает факт флипа. Встречный результат обнуляет противоположное плечо;
// состоявшийся флип обнуляет своё плечо (новая серия).
func (m *dnsFailoverMonitor) step(ok bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ok {
		m.fails = 0
		m.oks++
		if m.on && m.oks >= dnsFOOkThreshold {
			m.on = false
			m.oks = 0
			return true
		}
		return false
	}
	m.oks = 0
	m.fails++
	if !m.on && m.fails >= dnsFOFailThreshold {
		m.on = true
		m.fails = 0
		return true
	}
	return false
}

// onState — чтение фейловер-гейта (nil-монитор = OFF).
func (m *dnsFailoverMonitor) onState() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.on
}

// probeRound — одна проба туннеля → счётчики → флип → громкая строка →
// ререндер. Паттерн ruFailoverMonitor.probeRound.
func (m *dnsFailoverMonitor) probeRound() {
	probe := m.probeFn
	if probe == nil {
		return
	}
	ok := probe()
	flipped := m.step(ok)
	if !flipped {
		return
	}
	if m.logger != nil {
		if m.onState() {
			m.logger(fmt.Sprintf("DNS-FAILOVER: туннель мёртв (%d пробы) — LAN-резолв переведён на direct upstream (%s:%d, минуя туннель)", dnsFOFailThreshold, dnsFOFallbackServer, dnsFOFallbackPort))
		} else {
			m.logger(fmt.Sprintf("DNS-FAILOVER: туннель восстановлен (%d проб) — возврат на декларированные upstreams", dnsFOOkThreshold))
		}
	}
	if m.rerender != nil {
		m.rerender()
	}
}

// run — цикл монитора: первая проба сразу (re-деривация состояния на старте),
// далее по dnsFOProbeInterval (паттерн ruFailoverMonitor.run).
func (m *dnsFailoverMonitor) run() {
	m.probeRound()
	t := time.NewTicker(dnsFOProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.probeRound()
		}
	}
}

// stop — останов цикла.
func (m *dnsFailoverMonitor) stop() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

// dnsFailoverStart — старт монитора: только при DNS через туннель
// (detour-декларация + tun-секция = рендер-поверхность есть). Апстримы
// direct (легаси) туннель не переживают? — переживают: фейловер не нужен.
func (d *Daemon) dnsFailoverStart(logger func(string)) {
	if d.dnsH == nil || !d.cfg.DNS.DetourMode() || len(d.cfg.Tun.Segments) == 0 {
		return // DNS не через туннель — фейловер не заводится (не дублируется)
	}
	m := &dnsFailoverMonitor{logger: logger, stopCh: make(chan struct{})}
	m.probeFn = func() bool { return d.prodDNSFailoverProbe() }
	m.rerender = func() { d.ruRerender(logger) } // тот же fail-closed reconciler под tickMu
	d.dnsFO = m
	go m.run()
	logger(fmt.Sprintf("dns-failover: монитор стартовал (проба туннеля clash delay route.final, timeout %v, интервал %v; пороги: %d подряд неудач → failover на direct %s:%d, %d подряд успехов → возврат на декларацию; состояние re-деривится пробами — без файла)",
		dnsFOProbeTimeout, dnsFOProbeInterval, dnsFOFailThreshold, dnsFOFallbackServer, dnsFOFallbackPort, dnsFOOkThreshold))
}

// prodDNSFailoverProbe — проба туннеля: clash delay живого route.final
// (туннельный outbound движка; фолбэк hy2-out). Паттерн ruExitHealthy:
// endpoint list + delay-тест, 200+delay = жив. Движок не отвечает — красная.
func (d *Daemon) prodDNSFailoverProbe() bool {
	final := "hy2-out"
	if b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig); err == nil {
		var cfg struct {
			Route struct {
				Final string `json:"final"`
			} `json:"route"`
		}
		if json.Unmarshal(b, &cfg) == nil && cfg.Route.Final != "" {
			final = cfg.Route.Final
		}
	}
	get := d.entryProbeGet
	if get == nil {
		get = func(u string, t time.Duration) (int, []byte, error) {
			client := &http.Client{Timeout: t}
			resp, err := client.Get(u)
			if err != nil {
				return 0, nil, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil {
				return resp.StatusCode, nil, err
			}
			return resp.StatusCode, body, nil
		}
	}
	for _, ep := range d.entryProbeEndpointList() {
		target, barrier := probeDelayURL(ep, final)
		if barrier != "" {
			return false // инфра-отказ барьера — честно красная
		}
		status, b, err := get(target, dnsFOProbeTimeout)
		if err != nil {
			continue // этот bind недостижим — пробуем следующий
		}
		if status != http.StatusOK {
			return false
		}
		var r struct {
			Delay int `json:"delay"`
		}
		return json.Unmarshal(b, &r) == nil && r.Delay > 0
	}
	return false
}

// dnsUpsForFailover — рендер dns-блока с учётом фейловера: ON → ровно один
// direct-апстрим (минуя туннель); OFF → декларация как прежде. Дедуп: если
// декларация уже содержит идентичный direct-апстрим, рендерится она
// (синтетический клон не появляется — «DNS не дублируется»).
func (d *Daemon) dnsUpsForFailover(ups []model.DNSUpstream, logger func(string)) []model.DNSUpstream {
	if !d.dnsFO.onState() {
		return ups
	}
	fail := model.DNSUpstream{Server: dnsFOFallbackServer, Proto: model.DNSProtoUDP, Port: dnsFOFallbackPort}
	for _, u := range d.cfg.DNS.Upstreams {
		if sameDirectUpstream(u, fail) {
			return []model.DNSUpstream{u}
		}
	}
	return []model.DNSUpstream{fail}
}

// sameDirectUpstream — идентичность direct-апстримов (server+proto+port;
// detour оба пустые — иначе это не легаси-direct).
func sameDirectUpstream(a, b model.DNSUpstream) bool {
	return a.Server == b.Server && a.Proto == b.Proto && a.EffPort() == b.EffPort() &&
		a.Detour != model.DNSDetourTunnel && b.Detour != model.DNSDetourTunnel
}

// dnsFOStatusActive — фейловер активен (поле dns статуса).
func (d *Daemon) dnsFOStatusActive() bool {
	return d.dnsFO != nil && d.dnsFO.onState()
}
