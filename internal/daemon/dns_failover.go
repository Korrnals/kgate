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
// ПЕРЕСОБИРАЕТСЯ из direct-апстримов ДЕКЛАРАЦИИ владельца (минуя туннель —
// форма legacy-direct) — LAN-резолв жив; кастомные апстримы (8.8.8.8, SPKI-
// пины, SNI) сохраняются со всеми полями — контракт «не терять поля
// владельца» выше literal 1.1.1.1 (TL-решение, волна GO-с-оговорками).
// Detour-апстримы из блока убираются: запросы в мёртвый туннель вешают
// LAN. Синтетическое direct-плечо (DoT 1.1.1.1:853, model.DNSFallbackDotDirectLeg)
// добавляется ТОЛЬКО если direct-апстримов в эффективном множестве (декларация
// + ноги dns.fallback) нет. При оживлении туннеля dns-блок возвращается к
// декларации целиком («DNS не дублируется»).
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
//	DNS-FAILOVER: туннель мёртв (3 пробы) — LAN-резолв переведён на direct upstream (dot 1.1.1.1:853, минуя туннель)
//	DNS-FAILOVER: туннель восстановлен (10 проб) — возврат на декларированные upstreams
//
// STATUS: при ON поле dns статуса = «failover (direct dot 1.1.1.1:853)» —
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
// таймаут одной delay-пробы. Синтетическое плечо — DoT 1.1.1.1:853 direct
// (P1 266d48e7, проба 23.12: прямой DoT:853 жив в поле, прямой UDP:53
// провайдер деградирует рандом-дропами — прежняя синтетика udp 1.1.1.1:53
// была мёртвой ногой ровно в том сценарии, ради которого фейловер exists).
const (
	dnsFOFailThreshold  = 3
	dnsFOOkThreshold    = 10
	dnsFOProbeInterval  = 5 * time.Second
	dnsFOProbeTimeout   = 3 * time.Second
	dnsFOFallbackServer = "1.1.1.1"
	dnsFOFallbackPort   = 853
	dnsFOStatusField    = "failover (direct dot 1.1.1.1:853)"
)

// dnsFailoverMonitor — пробник транспорта + счётчики гистерезиса + триггер
// ререндера. Единственный писатель состояния — горутина run() (пробная фаза
// без mu, запись под mu; читатели — onState). Паттерн ruFailoverMonitor.
type dnsFailoverMonitor struct {
	mu       sync.Mutex
	on       bool // DNS-FAILOVER: false = декларация, true = direct dot 1.1.1.1:853
	fails    int  // подряд неудач (плечо OFF→ON)
	oks      int  // подряд успехов (плечо ON→OFF)
	stopCh   chan struct{}
	stopOnce sync.Once
	// chain-view (task:dns-dwell-v1190): since — момент ПОСЛЕДНЕГО флипа,
	// lastProbe — момент последней применённой пробы; пишутся только под mu
	// (единый писатель — горутина run()). Живых проб в статус не попадает —
	// status читает snapshot() (dnschain.go, контракт b83f0d40).
	since     time.Time
	lastProbe time.Time

	// сеамы (nil в проде = прод-реализация; тесты подменяют): проба туннеля,
	// логгер, ререндер (прод — d.ruRerender под tickMu), часы (nil = Now).
	probeFn  func() bool
	logger   func(string)
	rerender func()
	nowFn    func() time.Time
	// warmFn — волна-Е E5 (KN-1810): движок в окне прогрева после бута/свопа.
	// nil = гейта нет (прямые сборки в тестах ведут себя как прежде).
	// Красная проба в окне — СЕРАЯ ЗОНА: счётчики не двигаются вовсе (не ++ и
	// не reset — накопленное до окна не теряется, прогрев не считается),
	// флипа OFF→ON нет; зелёная проходит обычным шагом (возврат не
	// задерживается — данные есть данные). За окном пороги 3/10 —
	// байт-в-байт прежние (steady-детекция не ослаблена).
	warmFn         func() bool
	warmLoggedOnce bool
}

// inWarm — флаг прогрева (nil-seam = никогда не прогрет).
func (m *dnsFailoverMonitor) inWarm() bool { return m.warmFn != nil && m.warmFn() }

// now — часы монитора (nil-safe: прямые конструкции в тестах без nowFn).
func (m *dnsFailoverMonitor) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// step — один результат пробы через счётчики (асимметричный гистерезис
// 3/10 НЕ тронут — архком п.5; добавлены только ts-метки chain-view).
// Возвращает факт флипа. Встречный результат обнуляет противоположное плечо;
// состоявшийся флип обнуляет своё плечо (новая серия).
func (m *dnsFailoverMonitor) step(ok bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastProbe = m.now()
	if ok {
		m.fails = 0
		m.oks++
		if m.on && m.oks >= dnsFOOkThreshold {
			m.on = false
			m.oks = 0
			m.since = m.lastProbe
			return true
		}
		return false
	}
	m.oks = 0
	m.fails++
	if !m.on && m.fails >= dnsFOFailThreshold {
		m.on = true
		m.fails = 0
		m.since = m.lastProbe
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
	if !ok && m.inWarm() {
		// E5/KN-1810 серая зона: туннель прогревается (dial'ы mipsel living
		// contexts до ~1м21с), красная delay-проба — ещё не отказ.
		if !m.warmLoggedOnce && m.logger != nil {
			m.logger("DNS-FAILOVER: движок в окне прогрева (KN-1810) — красная проба туннеля не считается в порог, счётчики заморожены; озеленение после прогрева решает по-прежнему")
			m.warmLoggedOnce = true
		}
		return
	}
	m.warmLoggedOnce = false // зелёная/за-окном проба пере-вооружает гремучесть
	flipped := m.step(ok)
	if !flipped {
		return
	}
	if m.logger != nil {
		if m.onState() {
			m.logger(fmt.Sprintf("DNS-FAILOVER: туннель мёртв (%d пробы) — LAN-резолв переведён на direct upstream (dot %s:%d, минуя туннель)", dnsFOFailThreshold, dnsFOFallbackServer, dnsFOFallbackPort))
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

// stop — останов цикла (nil-safe: Stop зовёт его без проверки).
func (m *dnsFailoverMonitor) stop() {
	if m == nil {
		return
	}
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
	m.warmFn = d.engineWarm                      // E5/KN-1810: серая зона прогрева движка
	d.dnsFO = m
	go m.run()
	logger(fmt.Sprintf("dns-failover: монитор стартовал (проба туннеля clash delay route.final, timeout %v, интервал %v; пороги: %d подряд неудач → failover на direct dot %s:%d, %d подряд успехов → возврат на декларацию; состояние re-деривится пробами — без файла)",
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

// dnsUpsForFailover — рендер dns-блока с учётом фейловера: ON → direct-
// апстримы ЭФФЕКТИВНОГО множества (декларация + ноги dns.fallback; ноги
// dot_direct переживают смерть туннеля по построению, doh_tunnel уходит —
// detour) целиком (со всеми полями — SPKI/SNI/порт; TL-решение: кастомные
// не режутся), синтетическое dot-плечо только если direct-апстримов нет;
// OFF → декларация как прежде.
func (d *Daemon) dnsUpsForFailover() []model.DNSUpstream {
	if !d.dnsFO.onState() {
		return d.healthyDNSUpstreams()
	}
	ups := d.cfg.DNS.Upstreams
	if d.dnsH != nil {
		// эффективное множество монитора (декларация + ноги, poison-гвард):
		// флаг dot_direct даёт живое direct-плечо и без записи в декларации
		ups = d.dnsH.ups
	}
	var keep []model.DNSUpstream
	for _, u := range ups {
		if u.Detour != model.DNSDetourTunnel {
			keep = append(keep, u) // direct: туннель не участвует — переживает смерть
		}
	}
	if len(keep) > 0 {
		return keep
	}
	return []model.DNSUpstream{model.DNSFallbackDotDirectLeg()}
}

// dnsFOStatusActive — фейловер активен (поле dns статуса).
func (d *Daemon) dnsFOStatusActive() bool {
	return d.dnsFO != nil && d.dnsFO.onState()
}
