// osc_toggle.go — OSC полный круг toggle (фаза-1, срез К2; спека
// docs/spec-osc-v1.md §2 строка toggle + §8.1 TL-решение). Демон-сайд:
//
//	PRE   — snapshotHealth + ndm-предполёт ДО первой записи (OSC-1: ndm не
//	        отвечает = «toggle отложен», ноль мутаций; reboot-исключение
//	        daemon.go /api/v1/reboot НЕ расширяется — оно сознательно мимо
//	        breaker'а, TestAPIReboot_NdmcBypassPin);
//	MUT   — как прежде: intent → ride-through (off) → верб ndm;
//	POST  — osc.RunPV по осям §2 (proxy0=запрошенному; dns-in; ndnproxy;
//	        биндинги=HS; egress — on→зелёный, off→инверсия ожидаемо-красного;
//	        ndm-сентинел), boot-tolerant окно PVWindow=60s с bounded-ретраем
//	        (НЕ одиночные пробы — урок гонки 23.12, board 7219a991: без
//	        ложных красных в бут-окне);
//	ROLL  — PV красный при зелёном pre → откат СТРОГО в порядке §2:
//	        (а) intent к pre-значению + обратный toggle-верб РОВНО ОДИН,
//	        направление — из pre-снапшота (фикс каскада P1-1: направление
//	        ИСХОДНОЙ команды выводило «обратный» верб наизнанку — после
//	        успешного отката мир в pre, PV2 с ожиданиями команды оставался
//	        красным (ROLLBACK FAILED на успехе), несработавший откат —
//	        зелёным (ROLLED BACK на провале); кейс «toggle on при уже
//	        поднятом туннеле» регрессией dns опускал туннель, поднятый ДО
//	        команды);
//	        (б) re-assert моста ndnproxy→dns-in (remediation монитора,
//	        dnshealth.go remediateDetourLocked);
//	        (в) re-bind биндингов из HS-захвата (формат ride-through-стейта);
//	        повторный PV с ожиданиями pre-направления и per-axis сверкой
//	        против PRE-осей через osc.Decide (post красный при pre красном =
//	        успех отката, не регрессия — образец верификации: policy set,
//	        policy_osc.go preExplicitWant); system configuration save —
//	        ТОЛЬКО после подтверждённой стабильности (КРИТИЧЕСКИЙ УРОК
//	        24.12: при сносе биндингов не сохранять flash до re-bind).
//	        Red→red (pre красный) = громкий keep с диагнозом, откатывать
//	        причину запрещено (OSC-6, osc.Decide классифицирует).
//
//	БЮДЖЕТ (каскад PV×БЮДЖЕТ, выбор А из двух — отдельная бюджетная полоса
//	для PV-проб отвергнута: инвазивно в breaker, а честное «не доказано»
//	уже есть в словаре осей): PV-пробы делят ndm-бюджет 32/тик с
//	супервизором; sentinel-поверхности («circuit-breaker открыт», «budget
//	исчерпан») означают «вызов НЕ выполнялся» = ось НЕДОКАЗУЕМА, а не
//	сломано: голоса регрессии такая ось не даёт → громкий keep без отката
//	(не зелёный, не красный-регрессия).
//
// Вердикт круга: JSON-ответ несёт поле osc (строка словаря green |
// rolled_back | rollback_failed — Verdict.MarshalJSON) + osc_report (рендер
// конверта §1.3, CLI печатает в stdout и маппит ExitCode в rc); последнее
// СОСТОЯНИЕ круга живёт в статусе (поле osc + osc_taken_at, К5-hardening
// п.4): "running" от guard'а мутации до замены вердиктом (CLI-таймаут
// оператора видит именно его — круг длится до ~12 мин, design F4),
// прерванный круг восстанавливает прежнее значение — TL §8.1 «вердикт
// асинхронным полем».
//
// Словарь вердиктов osc (К1 + К5-hardening п.5): громкий keep red→red /
// недоказуемо несёт ОТДЕЛЬНОЕ значение kept (KEPT-конверт с честной
// причиной «откат НЕ выполнялся — pre был красный») — rc≠0 и диагноз
// сохранены; прежде keep рендерился RollbackFailed-формой и мониторинг по
// osc!=green давал ложные тревоги «провал отката» на осознанном keep.

package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

// toggleOSCAxes — заявленные оси PV toggle (§2); порядок даёт osc.RunPV
// (канонический словарь осей).
var toggleOSCAxes = []string{
	osc.AxisProxy0, osc.AxisDNSIn, osc.AxisNdnProxy,
	osc.AxisBindings, osc.AxisEgress, osc.AxisNDM,
}

// oscPVWindowProd — прод-окно оси PV для честного бюджета круга (К7-A).
// osc.PVWindow — тестовый шов (тесты сжимают окно для скорости): бюджет,
// объявляемый клиенту/полевому протоколу, обязан отражать ПРОД-окна, поэтому
// считается от собственной прод-константы (60s — зеркало osc.PVWindow;
// изменение окна в osc двигает и эту константу осознанно, вместе с бюджетом).
const oscPVWindowProd = 60 * time.Second

// toggleOSCBudget — ЧЕСТНЫЙ бюджет круга toggle до вердикта (К7-A, лег
// A-2в; полевой факт Т-1А/Т-2 rc=143: полевой протокол убивал клиента на
// 120s при круге 120-130s — «тихая смерть» без вердикта). Худший круг =
// два PV (первичный + откатный) × оси §2 × прод-окно оси (60s) + запас на
// вербы отката, re-bind/remediation и save (60s) = 780s. Детерминирован
// (прод-константа, не тестовый шов) — пинен байт-совместимостью статуса.
func toggleOSCBudget() time.Duration {
	return time.Duration(2*len(toggleOSCAxes))*oscPVWindowProd + 60*time.Second
}

// oscDNSAxes — пара dns-осей из кэша мониторов (тот же вывод, что у
// snapshotHealth: ноль живых DNS-проб, stale = красный — «нет доказательства»
// ≠ зелёный).
type oscDNSAxes struct {
	DNSIn    osc.Axis
	NdnProxy osc.Axis
}

func (d *Daemon) oscDNSAxes(now time.Time) oscDNSAxes {
	state, chain := d.dnsStateAndChain(now)
	if chain == nil {
		return oscDNSAxes{
			DNSIn:    osc.Axis{OK: true, Detail: "unmanaged: dns.upstreams пуст (dns-in не заведён)"},
			NdnProxy: osc.Axis{OK: true, Detail: "unmanaged: canary ndnproxy не заведён"},
		}
	}
	var ax oscDNSAxes
	if chain.DnsIn.Mode == "absent" {
		ax.DNSIn = osc.Axis{OK: true, Detail: fmt.Sprintf("dns-in: absent (детур не заведён), state=%s", state)}
	} else {
		ok := chain.DnsIn.Answers == "yes" && chain.Stale == "ok"
		ax.DNSIn = osc.Axis{OK: ok, Detail: fmt.Sprintf("dns-in %s: answers=%s, tick=%s, state=%s",
			chain.DnsIn.Addr, chain.DnsIn.Answers, chain.Stale, state)}
	}
	ndnOK := chain.Ndn.State == "healthy" && chain.Stale == "ok"
	ax.NdnProxy = osc.Axis{OK: ndnOK, Detail: fmt.Sprintf("ndnproxy canary: %s (p50=%dms, fails=%d, tick=%s)",
		chain.Ndn.State, chain.Ndn.P50Ms, chain.Ndn.Fails, chain.Stale)}
	return ax
}

// oscEgressTag — тег пробы egress: route.final живого конфига движка
// (subscribeProbe-канон), недоступен/не опознан → канон статичного дома
// (entryProbeOutbound). Читается ОДИН раз на круг (toggle конфиг не меняет).
func (d *Daemon) oscEgressTag() string {
	if b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig); err == nil {
		if tag, err := finalTagOf(b); err == nil && tag != "" {
			return tag
		}
	}
	return entryProbeOutbound
}

// oscDelayProbe — одна проба egress через clash API delay-test по тегу.
// Механика и классификация = subscribeProbe (entry_failover.go / каскад
// волна-2 P2: probeDelayURL + барьеры, 503/504 = смерть, 401/404/транспорт =
// инфра); отдельная копия БЕЗ кеша bind'ов — пробы PV не должны портить кеши
// фейловера/подписки (их probeEP принадлежит своим монитором).
func (d *Daemon) oscDelayProbe(tag string) (entryProbeVerdict, string) {
	eps := d.entryProbeEndpointList()
	if len(eps) == 0 {
		return entryProbeInfra, "probe: список clash-endpoint'ов пуст"
	}
	timeout := entryProbeTimeout
	if d.entryProbeTimeout > 0 {
		timeout = d.entryProbeTimeout // тесты: короткий таймаут
	}
	get := d.entryProbeGet
	if get == nil {
		get = prodProbeGet
	}
	var lastErr error
	for _, ep := range eps {
		target, barrier := probeDelayURL(ep, tag)
		if barrier != "" {
			return entryProbeInfra, barrier
		}
		status, b, err := get(target, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if status == http.StatusUnauthorized || status == http.StatusNotFound {
			return entryProbeInfra, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		if status == http.StatusGatewayTimeout || status == http.StatusServiceUnavailable {
			// 504 «Timeout» / 503 «error in the delay test» — задокументированные
			// отказы delay-теста sing-box: канал жив, egress мёртв (поле 17.12)
			return entryProbeDead, "probe: HTTP " + fmt.Sprint(status) + ": " + truncateForLog(string(b))
		}
		if status != http.StatusOK {
			return entryProbeInfra, "probe: HTTP " + fmt.Sprint(status) + " от clash API: " + truncateForLog(string(b))
		}
		var r struct {
			Delay   int    `json:"delay"`
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &r) != nil {
			return entryProbeDead, "probe: не-JSON ответ: " + truncateForLog(string(b))
		}
		if r.Delay > 0 {
			return entryProbeAlive, "delay=" + fmt.Sprint(r.Delay) + "ms"
		}
		if r.Message != "" {
			return entryProbeDead, "probe: " + r.Message
		}
		return entryProbeDead, "probe: пустой ответ без delay: " + truncateForLog(string(b))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("нет endpoint'ов для пробы")
	}
	return entryProbeInfra, "probe: " + lastErr.Error()
}

// oscEgressAxis — ось egress с инверсией ожидания (§1.2 ось 4: Axis.OK =
// «наблюдение совпало с ожиданием команды»; toggle off — ожидаемо красный).
func (d *Daemon) oscEgressAxis(tag string, expectAlive bool) osc.Axis {
	v, why := d.oscDelayProbe(tag)
	alive := v == entryProbeAlive
	if alive == expectAlive {
		want := "жив"
		if !expectAlive {
			want = "мёртв (ожидаемо красный при toggle off)"
		}
		return osc.Axis{OK: true, Detail: "egress " + want + " (" + why + ")"}
	}
	switch {
	case expectAlive:
		return osc.Axis{Detail: "egress не отвечает: " + why}
	default:
		return osc.Axis{Detail: "egress ОСТАЁТСЯ ЖИВЫМ после toggle off (не доказано опускание): " + why}
	}
}

// togglePreflight — OSC-1: health-снапшот + ndm-предполёт. Отказ (sentinel
// breaker'а / exec-отказ чтения Proxy0) = ошибка «toggle отложен» ДО любого
// изменения (intent тоже запись окна — снапшот строго раньше него).
// Дополнительно снимает базу оси egress (одна живая проба pre-мутации — база
// матрицы было/стало для osc.Decide; HS §1.1 оси egress не несёт).
func (d *Daemon) togglePreflight(logger func(string)) (osc.Snapshot, osc.Axis, error) {
	pre := d.snapshotHealth("toggle", time.Now())
	if !pre.NDM.OK {
		cause := strings.TrimPrefix(pre.NDM.Detail, "sentinel: ")
		logger("osc: toggle отложен — ndm не отвечает (" + cause + "): мутация вслепую запрещена (OSC-1); повтори, когда ndm ответит (kgate status)")
		return pre, osc.Axis{}, fmt.Errorf("toggle отложен: ndm не отвечает (%s) — мутация вслепую запрещена (OSC-1); повтори, когда ndm ответит", cause)
	}
	tag := d.oscEgressTag()
	preEgress := d.oscEgressAxis(tag, true) // база: жив ли egress СЕЙЧАС (до верба)
	return pre, preEgress, nil
}

// toggleProbes — сеамы PV по осям §2. proxyUp — ожидаемое направление
// Proxy0 (инверсия egress/dns-in для опущенного туннеля кодируется здесь,
// не в решении); egressAlive — ожидание оси egress (PV1: направление
// команды; PV2: pre-наблюдение — фикс каскада P1-1); pre — HS (pre-значения
// осей для сравнения биндингов); preEgress — база оси egress; tag — тег
// delay-пробы.
func (d *Daemon) toggleProbes(proxyUp, egressAlive bool, pre osc.Snapshot, preEgress osc.Axis, tag string) osc.PVProbes {
	now := func() time.Time { return time.Now() }
	return osc.PVProbes{
		// dns-in: tunnel-down убивает детур-апстримы легитимно → при ожидании
		// опущенного туннеля ось инвертируется (ожидаемо красный; ndnproxy при
		// этом обязан остаться зелёным — LAN не теряет DNS ни при каком исходе,
		// инцидент 24.12).
		DNSIn: func() osc.Axis {
			ax := d.oscDNSAxes(now()).DNSIn
			if !proxyUp {
				ax = invertExpected(ax, "dns-in (детур через туннель) при опущенном туннеле")
			}
			return ax
		},
		NdnProxy: func() osc.Axis {
			return d.oscDNSAxes(now()).NdnProxy
		},
		// биндинги = HS: сравнение живого захвата с HS-захватом. Открытое окно
		// ride-through делает сравнение бессмысленным (временные NO-VPN —
		// отпечаток самого окна, тик вернёт классы) — ось честно «ожидаемо
		// не сравнивается», а не зелёная задаром.
		Bindings: func() osc.Axis {
			if _, err := os.Stat(d.rideThroughPath()); err == nil {
				return osc.Axis{OK: true, Detail: "окно ride-through открыто — временные NO-VPN захвата окна, сравнение с HS бессмысленно до закрытия (тик вернёт классы)"}
			}
			hosts, binds, segBinds, err := d.rideThroughLive()
			if err != nil {
				return osc.Axis{Detail: "живые биндинги не прочитаны: " + firstLine(err.Error())}
			}
			cur := policy.CaptureRideThrough(hosts, binds, segBinds)
			if pre.BindingsError != "" || pre.Bindings == nil {
				// HS-захвата нет → сверка недоказуема в обе стороны: красная
				// с честной причиной («не доказано» ≠ зелёная задаром, OSC-2);
				// pre-ось тоже красная → red→red keep (OSC-6), отката не будет
				return osc.Axis{Detail: fmt.Sprintf("HS-захват недоступен (%s) — сверка биндингов не доказуема; живых VPN-устройств %d",
					osdNonEmpty(pre.BindingsError, "capture пуст"), len(cur))}
			}
			wiped, extra := diffBindings(pre.Bindings, cur)
			if len(wiped) == 0 && len(extra) == 0 {
				return osc.Axis{OK: true, Detail: fmt.Sprintf("биндинги = HS (%d VPN-устройств)", len(cur))}
			}
			if len(wiped) == 0 {
				// H4 (v1.19.8, инцидент 30.12): новые/незнакомые устройства,
				// появившиеся в окне (присоединились/унаследовали VPN-сегмент),
				// — изменение среды, НЕ регрессия мутации: голос отката не дают,
				// loud-строка в детали оси обязана (GV-наблюдаемость). Зеркало
				// deploy-осци oscBindingsProbe (фикс каскада P1-2 v1.19.6 extra
				// уже легальна там). Снос/перевязка (wiped) голосует КАК ПРЕЖДЕ —
				// ось не ослаблена; прочие оси (proxy0/dns-in/ndnproxy/egress/ndm)
				// не тронуты.
				// test-change: power-reducing src-verification (причина B —
				// директива спеки H4 v1.19.8, ратифицирована архкомом;
				// TL-verdict при хендоффе).
				return osc.Axis{OK: true, Detail: fmt.Sprintf("биндинги = HS, +%d новых живых ключей вне HS (%s) — незнакомые устройства в окне НЕ регрессия (голос отката не дают, зеркало deploy-осци v1.19.8), снесено/изменено: 0",
					len(extra), strings.Join(extra, ", "))}
			}
			return osc.Axis{Detail: fmt.Sprintf("биндинги ≠ HS: снесено/изменено %d (%s), появилось %d (%s)",
				len(wiped), strings.Join(wiped, ", "), len(extra), strings.Join(extra, ", "))}
		},
		// egress: ожидание подано сеамом (PV1 — направление команды, PV2 —
		// pre-наблюдение preEgress.OK).
		Egress: func() osc.Axis {
			return d.oscEgressAxis(tag, egressAlive)
		},
		// ndm: sentinel breaker'а из того же строгого чтения Proxy0 (красный с
		// причиной; доп. ndm-вызовов нет).
		NDM: func() osc.Axis {
			read := d.ndmInterfaceRead("Proxy0")
			if read.Class == readExecErr {
				return osc.Axis{Detail: "sentinel: " + firstLine(policy.StripANSI(read.Render))}
			}
			return osc.Axis{OK: true, Detail: fmt.Sprintf("ndm отвечает (sentinel: show interface Proxy0, read=%s, attempts=%d)", read.Class, read.Attempts)}
		},
		// proxy0 = ожидаемому направлению (ось §2 — ожидание кодируется сеамом:
		// PV1 — команда, PV2 — pre-состояние).
		Proxy0: func() osc.Axis {
			read := d.ndmInterfaceRead("Proxy0")
			want := "down"
			if proxyUp {
				want = "up"
			}
			if read.Class == readExecErr {
				return osc.Axis{Detail: "ndm не ответил: " + firstLine(policy.StripANSI(read.Render))}
			}
			state := read.State
			if state == "missing" {
				// fallback-режим (компонент не докачан) легитимен: ось решает
				// egress (зеркало deploy-автогейта), а не «down»
				return osc.Axis{OK: true, Detail: "Proxy0 missing (fallback-режим легитимен) — ось решает egress"}
			}
			if state == want {
				return osc.Axis{OK: true, Detail: read.proxyLine()}
			}
			return osc.Axis{Detail: fmt.Sprintf("%s — ожидалось state: %s", read.proxyLine(), want)}
		},
	}
}

// invertExpected — инверсия оси для off-команд: наблюдение «красный»
// совпадает с ожиданием = OK; живая ось при ожидании красного = регрессия.
// n/a-поверхности (unmanaged/absent — оси фактически НЕ СУЩЕСТВУЕТ)
// инверсии не подлежат: «заведение детура» не является фактом туннеля,
// честный вердикт такой оси — «не заведена», и ожидаемо-красное ожидание
// off-команды её не кает (иначе каждый toggle off на unmanaged-dns доме
// фальшиво откатывался — поймано тестом IntentVocabulary).
func invertExpected(ax osc.Axis, what string) osc.Axis {
	if ax.OK {
		if oscAxisNA(ax.Detail) {
			return ax
		}
		return osc.Axis{Detail: "ожидаемо красный " + what + ", но ось жива: " + ax.Detail}
	}
	return osc.Axis{OK: true, Detail: "ожидаемо красный " + what + ": " + ax.Detail}
}

// oscAxisNA — деталь оси описывает «поверхности нет» (unmanaged/absent),
// а не «живая поверхность».
func oscAxisNA(detail string) bool {
	return strings.HasPrefix(detail, "unmanaged:") || strings.HasPrefix(detail, "dns-in: absent")
}

// preProxy0Up — направление МИРА до команды (источник обратного верба и
// ожиданий PV2, фикс каскада P1-1): наблюдение pre-снапшота, а не направление
// команды — «toggle on при уже поднятом туннеле» не должен откатом опускать
// туннель, поднятый ДО команды. Порядок источников: валидное чтение pre.Proxy0
// («state: up|down» — голова детали оси, proxyLine-контракт) → intent-файл
// (последняя операторская команда) → down (missing/неизвестно = туннеля не
// было — «обратный» верб не должен его поднимать).
func preProxy0Up(pre osc.Snapshot) bool {
	switch {
	case strings.HasPrefix(pre.Proxy0.Detail, "state: up"):
		return true
	case strings.HasPrefix(pre.Proxy0.Detail, "state: down"):
		return false
	}
	switch pre.Intent {
	case "up":
		return true
	case "down":
		return false
	}
	return false
}

// oscAxisSentinel — деталь оси несёт sentinel-поверхность ndm (каскад
// PV×БЮДЖЕТ); словарь маркеров живёт в osc.AxisSentinel (deploy-нога
// матрицы deploy-гейта проверяет тем же предикатом).
func oscAxisSentinel(detail string) bool {
	return osc.AxisSentinel(detail)
}

// diffBindings — расхождение живого захвата с HS: wiped — ключи HS, которых
// нет/другой класс в живом (снос/перевязка), extra — новые живые ключи.
func diffBindings(hs, cur map[string]string) (wiped, extra []string) {
	for mac, want := range hs {
		if cur[mac] != want {
			wiped = append(wiped, mac+"→"+cur[mac])
		}
	}
	for mac := range cur {
		if _, ok := hs[mac]; !ok {
			extra = append(extra, mac)
		}
	}
	sort.Strings(wiped)
	sort.Strings(extra)
	return wiped, extra
}

func osdNonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// togglePostVerify — PV + решение keep-or-rollback + откат при регрессии.
// Возвращает конверт круга (§1.3) и результат PV (для JSON/логов).
func (d *Daemon) togglePostVerify(state string, wantUp bool, pre osc.Snapshot, preEgress osc.Axis, logger func(string)) (osc.Envelope, osc.VerifyResult) {
	tag := d.oscEgressTag()
	res := osc.RunPV(toggleOSCAxes, d.toggleProbes(wantUp, wantUp, pre, preEgress, tag), nil)

	// решение по осям (OSC-5/6): матрица было/стало per-axis; sentinel-оси
	// (каскад PV×БЮДЖЕТ) голоса регрессии не дают — «недоказуема» ≠ «сломано»
	rollback := false
	var rules, unprov []string
	preAxes := map[string]osc.Axis{
		osc.AxisProxy0:   pre.Proxy0,
		osc.AxisDNSIn:    pre.DNSIn,
		osc.AxisNdnProxy: pre.NdnProxy,
		osc.AxisBindings: {OK: pre.BindingsError == "" && pre.Bindings != nil,
			Detail: osdNonEmpty(pre.BindingsError, "HS-захват пуст")},
		osc.AxisEgress: preEgress,
		osc.AxisNDM:    pre.NDM,
	}
	for _, name := range res.Axes {
		logger("osc: PV " + name.Name + ": " + map[bool]string{true: "ok", false: "КРАСНАЯ"}[name.OK] +
			" (" + intPlural(name.Attempts, "попытка", "попытки", "попыток") + ") — " + name.Detail)
		if oscAxisSentinel(name.Detail) {
			unprov = append(unprov, name.Name)
			logger("osc: PV " + name.Name + ": НЕДОКАЗУЕМО (sentinel ndm, вызов не выполнялся) — голоса регрессии нет, откат по ней не зовётся (PV×БЮДЖЕТ)")
			continue
		}
		dec := osc.Decide(name.Name, preAxes[name.Name], osc.Axis{OK: name.OK, Detail: name.Detail})
		if dec.Rollback {
			rollback = true
			rules = append(rules, fmt.Sprintf("ось %s: %s", name.Name, name.Detail))
		}
	}

	if !rollback {
		if !res.Green {
			// PV красный, но ни одна ось не регрессия (red→red / sentinel /
			// не сравнивается) → громкий keep с диагнозом, откатывать причину
			// запрещено (OSC-6).
			return d.toggleKeepEnvelope(state, res, pre, unprov, logger), res
		}
		// зелёный круг: подтверждённая стабильность → flash (замена
		// «sleep 1 + save + sleep 5» прежнего хвоста)
		if out := d.policySave(); ndmcFailed(out) {
			// К5-hardening п.13 (quality F11): честный текст — save-ретрая на
			// тике НЕ существует; прежняя строка обещала «тик повторят».
			logger("osc: system configuration save НЕ подтвердился (" + firstLine(out) + ") — вербы не зафиксированы во flash; intent держит состояние, flash догонит следующей мутацией")
		}
		env := osc.GreenEnvelope(res)
		logger("osc: " + strings.ReplaceAll(env.Render(), "\n", "; "))
		return env, res
	}

	// регрессия (зелёный pre → красный post): авто-откат по порядку §2
	reason := fmt.Sprintf("после toggle %s погасла %s при зелёном pre — регрессия мутации, авто-откат (OSC-3)",
		state, strings.Join(rules, "; "))
	env := d.toggleRollback(state, pre, preEgress, tag, reason, logger)
	return env, res
}

// toggleRollback — откат (а)→(б)→(в) → повторный PV → save только после
// подтверждённой стабильности. Направление обратного верба и ожидания PV2
// выводятся из pre-снапшота (фикс каскада P1-1: направление ИСХОДНОЙ команды
// инвертировало вердикт — успех отката рендерился ROLLBACK FAILED и
// наоборот; «toggle on при поднятом» регрессией опускал туннель, поднятый
// ДО команды). PV2 верифицируется per-axis против PRE-осей через osc.Decide:
// post красный при pre красном = успех отката, не регрессия (образец —
// policy set, policy_osc.go preExplicitWant). Возвращает ROLLED BACK или
// ROLLBACK FAILED.
func (d *Daemon) toggleRollback(state string, pre osc.Snapshot, preEgress osc.Axis, tag, reason string, logger func(string)) osc.Envelope {
	preUp := preProxy0Up(pre)
	// PRE-оси для per-axis сверки PV2 (та же таблица, что в решении PV1)
	preAxes := map[string]osc.Axis{
		osc.AxisProxy0:   pre.Proxy0,
		osc.AxisDNSIn:    pre.DNSIn,
		osc.AxisNdnProxy: pre.NdnProxy,
		osc.AxisBindings: {OK: pre.BindingsError == "" && pre.Bindings != nil,
			Detail: osdNonEmpty(pre.BindingsError, "HS-захват пуст")},
		osc.AxisEgress: preEgress,
		osc.AxisNDM:    pre.NDM,
	}
	var steps []osc.RollStep

	// (а0) intent к pre-значению ДО обратного верба (дисциплина
	// toggleHandler: маршрутизатор интенций супервизора не обгоняется)
	intentStep := "intent возвращён к pre"
	if pre.Intent == "" {
		intentStep = "intent снят (до toggle файла не было)"
		if err := os.Remove(d.intentFile()); err != nil && !os.IsNotExist(err) {
			intentStep += ": НЕ УДАЛОСЬ (" + err.Error() + ")"
			steps = append(steps, osc.RollStep{Desc: intentStep, Confirmed: false})
			logger("osc: откат: " + intentStep)
		} else {
			steps = append(steps, osc.RollStep{Desc: intentStep, Confirmed: true})
		}
	} else {
		err := os.WriteFile(d.intentFile(), []byte(pre.Intent+"\n"), 0644)
		if err == nil {
			intentStep += " («" + pre.Intent + "»)"
		} else {
			intentStep += ": НЕ УДАЛОСЬ (" + err.Error() + ")"
		}
		steps = append(steps, osc.RollStep{Desc: intentStep, Confirmed: err == nil})
		logger("osc: откат: " + intentStep)
	}

	// (а) обратный toggle-верб — РОВНО ОДИН (шторм toggles недопустим);
	// направление = pre-состояние мира, не команда: при preUp==wantUp верб
	// переутверждает pre-направление (no-op для туннеля, поднятого ДО команды)
	reverseVerb := "down"
	if preUp {
		reverseVerb = "up"
	}
	out := d.toggle(reverseVerb)
	d.markSelfToggle()
	verbOK := !ndmcFailed(out)
	steps = append(steps, osc.RollStep{
		Desc:      "обратный toggle-верб (interface Proxy0 " + reverseVerb + ")",
		Confirmed: verbOK,
	})
	if !verbOK {
		logger("osc: откат: обратный верб НЕ подтверждён (" + strings.TrimSpace(out) + ")")
	} else {
		logger("osc: откат: обратный toggle-верб исполнен (Proxy0 " + reverseVerb + ")")
	}

	// (б) re-assert моста ndnproxy→dns-in — та же идемпотентная remediation
	// монитора (replace-before-remove + verify-сходимость, dnshealth.go);
	// dns unmanaged — моста нет, шаг честно «не требуется»
	if d.dnsH == nil {
		steps = append(steps, osc.RollStep{Desc: "re-assert моста ndnproxy→dns-in: не требуется (dns unmanaged — детур не заведён)", Confirmed: true})
	} else {
		d.dnsH.remedyNow()
		steps = append(steps, osc.RollStep{Desc: "re-assert моста ndnproxy→dns-in (remediation монитора: replace-before-remove + verify)", Confirmed: true})
		logger("osc: откат: remediation моста исполнена (идемпотентно; расхождения повторит раунд монитора)")
	}

	// (в) re-bind биндингов из HS-захвата (формат ride-through-стейта)
	rb := d.rebindFromCapture(pre.Bindings, logger)
	steps = append(steps, osc.RollStep{Desc: rb.desc, Confirmed: rb.confirmed})

	// повторный PV: откат сам верифицируется тем же PV (OSC-3); ожидания —
	// pre-направление мира (фикс P1-1), база оси egress — pre-наблюдение.
	res2 := osc.RunPV(toggleOSCAxes, d.toggleProbes(preUp, preEgress.OK, pre, preEgress, tag), nil)
	// вердикт отката — per-axis сверка против PRE-осей (OSC-5/6): оси
	// направления (proxy0/egress) обязаны вернуться в pre-состояние; оси
	// здоровья сверяются osc.Decide — post красный при pre красном = успех
	// отката, не регрессия; sentinel-оси «недоказуемы» и не голосуют
	// (каскад PV×БЮДЖЕТ). Отклонённый обратный верб = откат не состоялся
	// уже на шаге (шаг-уровень доказательства).
	rollbackFailed := !verbOK
	var failedAxes []string
	for _, ax := range res2.Axes {
		logger("osc: повторный PV " + ax.Name + ": " + map[bool]string{true: "ok", false: "КРАСНАЯ"}[ax.OK] + " — " + ax.Detail)
		if oscAxisSentinel(ax.Detail) {
			logger("osc: повторный PV " + ax.Name + ": НЕДОКАЗУЕМО (sentinel ndm) — голоса нет")
			continue
		}
		switch ax.Name {
		case osc.AxisProxy0, osc.AxisEgress:
			if !ax.OK {
				rollbackFailed = true
				failedAxes = append(failedAxes, fmt.Sprintf("ось %s: %s", ax.Name, ax.Detail))
			}
		default:
			dec := osc.Decide(ax.Name, preAxes[ax.Name], osc.Axis{OK: ax.OK, Detail: ax.Detail})
			if dec.Rollback {
				rollbackFailed = true
				failedAxes = append(failedAxes, fmt.Sprintf("ось %s: %s", ax.Name, ax.Detail))
			}
		}
	}
	if !rollbackFailed {
		// подтверждённая стабильность — ТОЛЬКО теперь flash (урок 24.12:
		// не сохранять до re-bind из захвата)
		if out := d.policySave(); ndmcFailed(out) {
			logger("osc: system configuration save НЕ подтвердился (" + firstLine(out) + ") — живые вербы отката не зафиксированы во flash; intent держит состояние, flash догонит следующей мутацией (save-ретрая на тике нет)")
		}
		steps = append(steps, osc.RollStep{Desc: "повторный PV: мир вернулся в pre-состояние по всем осям (сверка против PRE, OSC-5/6)", Confirmed: true})
		return osc.RolledBack(reason, steps)
	}

	steps = append(steps, osc.RollStep{Desc: "повторный PV: мир НЕ вернулся в pre: " + strings.Join(failedAxes, "; "), Confirmed: false})
	manual := []string{"kgate status / kgate verify — диагностика осей"}
	if !rb.confirmed && len(pre.Bindings) > 0 {
		keys := make([]string, 0, len(pre.Bindings))
		for mac, class := range pre.Bindings {
			keys = append(keys, mac+" → "+class)
		}
		sort.Strings(keys)
		manual = append(manual, "биндинги из HS-захвата не вернулись — восстанови руками: kgate policy set device <mac> VPN|NO-VPN по списку: "+strings.Join(keys, "; "))
	}
	if !verbOK {
		manual = append(manual, "обратный toggle-верб не подтверждён — проверь ndm (kgate status поле ndm/breaker); при зависшем ndm жди окно breaker'а или S99kgate restart")
	}
	return osc.RollbackFailed(reason, steps, manual)
}

// toggleKeepEnvelope — громкий keep red→red / недоказуемо (OSC-6): откат не
// выполнялся (вернул бы причину), диагноз в причине; rc≠0 (OSC-4) через
// KEPT-конверт (К5-hardening п.5: отдельный вердикт словаря — мониторинг по
// osc!=green больше не путает осознанный keep с провалом отката) с честным
// шагом «откат не выполнялся». unprov — sentinel-оси (каскад PV×БЮДЖЕТ):
// недоказанность названа честно и не смешана с регрессией.
func (d *Daemon) toggleKeepEnvelope(state string, res osc.VerifyResult, pre osc.Snapshot, unprov []string, logger func(string)) osc.Envelope {
	reason := "PV красный, но регрессии нет (OSC-6): откат не выполнялся, откат вернул бы причину; " + redAxesSummary(res)
	if len(unprov) > 0 {
		reason += "; оси НЕДОКАЗУЕМЫ (sentinel ndm — вызов не выполнялся, бюджет 32/тик делится с супервизором): " + strings.Join(unprov, ", ")
	}
	steps := []osc.RollStep{{Desc: "откат НЕ выполнялся: громкий keep (не откатывать причину, OSC-6)", Confirmed: true}}
	manual := []string{
		"kgate status / kgate verify — ось была красной ДО toggle: чини причину, не toggle",
	}
	if len(unprov) > 0 {
		manual = append(manual, "оси не доказаны из-за ndm budget/breaker — повтори проверку, когда breaker закроется (kgate status поле ndm); живой мир откатом не тронут")
	}
	if pre.BindingsError != "" {
		manual = append(manual, "HS-захват биндингов был недоступен ("+pre.BindingsError+") — сверка биндингов не доказана; проверь kgate policy list")
	}
	logger("osc: " + reason)
	return osc.Kept(reason, steps, manual)
}

// redAxesSummary — компактный перечень красных осей вердикта.
func redAxesSummary(res osc.VerifyResult) string {
	var red []string
	for _, ax := range res.Axes {
		if !ax.OK {
			red = append(red, ax.Name+" ("+ax.Detail+")")
		}
	}
	if len(red) == 0 {
		return "красных осей нет"
	}
	return "красные оси: " + strings.Join(red, "; ")
}

// rebindResult — итог шага (в) re-bind из HS-захвата.
type rebindResult struct {
	desc      string
	confirmed bool
}

// rebindFromCapture — возврат захвата HS (формат ride-through-стейта).
// Guard оператора = зеркало rideThroughClose: временная NO-VPN / легаси /
// «уже дома» → вернуть/пропустить; ИНАЯ живая привязка = воля оператора,
// она сильнее отката (громко, возврата нет). Flash НЕ сохраняет — save делает
// круг после подтверждённой стабильности (урок 24.12). Захвата в HS нет
// (BindingsError) — восстановить нечего: шаг честно НЕ подтверждён.
func (d *Daemon) rebindFromCapture(captured map[string]string, logger func(string)) rebindResult {
	if len(captured) == 0 {
		return rebindResult{desc: "re-bind из HS-захвата: захват пуст — восстанавливать нечего", confirmed: true}
	}
	hosts, binds, _, err := d.rideThroughLive()
	if err != nil {
		logger("osc: откат: re-bind невозможен — живое состояние политик не прочитано: " + firstLine(err.Error()))
		return rebindResult{desc: fmt.Sprintf("re-bind из HS-захвата: НЕ выполнен (%d ключей в HS, живое состояние не прочитано)", len(captured)), confirmed: false}
	}
	known := map[string]bool{}
	for _, h := range hosts {
		if h.MAC != "" {
			known[h.MAC] = true
		}
	}
	macs := make([]string, 0, len(captured))
	for mac := range captured {
		macs = append(macs, mac)
	}
	sort.Strings(macs) // детерминированный порядок вербов/лога
	restored, home, skipped, failed := 0, 0, 0, 0
	for _, mac := range macs {
		want := captured[mac]
		cur := binds[mac]
		switch {
		case cur == want:
			home++ // уже дома — верба не нужно
			continue
		case !known[mac]:
			// К5-hardening п.11 (design F8, оживление known-мапы): MAC из
			// HS-захвата отсутствует в ЖИВОЙ таблице hotspot (offline/отключён) —
			// верба нет: ndm отверг бы перевод отсутствующего host'а; класс
			// вернёт стадия Policies/тик, когда устройство появится в таблице.
			skipped++
			logger("osc: откат: " + mac + " отсутствует в живой таблице hotspot — верба нет (появится — класс вернёт тик/стадия Policies)")
			continue
		case cur == policy.PolicyNoVPN:
			// отпечаток окна/временной привязки — возвращаем класс
		case cur == "" && want == policy.PolicyVPN:
			// легаси-окно/снятый unbind — возврат rebind
		case cur == "" && want == policy.PolicyNone:
			home++ // наследование сегмента уже вернулось
			continue
		default:
			skipped++
			logger("osc: откат: " + mac + " перевязан на " + cur + " — возврат на " + want + " не делаю (воля оператора сильнее отката)")
			continue
		}
		cmd, err := policy.RideThroughRestoreCmd(mac, want)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			failed++
			logger("osc: откат: возврат " + mac + " на " + want + " не прошёл: " + firstLine(err.Error()))
			continue
		}
		restored++
	}
	rb := rebindResult{
		desc:      fmt.Sprintf("re-bind из HS-захвата: возвращено %d, уже дома %d, пропущено %d (воля оператора/отсутствует в таблице), провалено %d (из %d)", restored, home, skipped, failed, len(captured)),
		confirmed: failed == 0,
	}
	logger("osc: откат: " + rb.desc)
	return rb
}

// clearOscState — снятие артефакта круга по завершении (TTL+GC К1 страхуют
// краш: просроченный/битый артефакт тик снимет громко).
func (d *Daemon) clearOscState(cmd string, logger func(string)) {
	path, err := d.oscStatePath(cmd)
	if err != nil {
		return // guard имени — cmd из словаря кругов, недостижимо
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logger("osc: артефакт " + path + " не снят (" + err.Error() + ") — TTL+GC подстрахуют")
	}
}

// intPlural — «1 попытка / 2 попытки / 5 попыток» (компактный лог PV).
func intPlural(n int, one, few, many string) string {
	s := n % 10
	switch {
	case n%10 == 1 && n%100 != 11:
		return fmt.Sprint(n, " ", one)
	case s >= 2 && s <= 4 && (n%100 < 10 || n%100 >= 20):
		return fmt.Sprint(n, " ", few)
	default:
		return fmt.Sprint(n, " ", many)
	}
}
