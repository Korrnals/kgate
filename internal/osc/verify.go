// verify.go — post-verify (OSC-2) и классификация было/стало (OSC-5).
//
// Пакет чистый: живые оси приходят СЕАМАМИ (PVProbes — паттерн sbcaps
// sbVersionFn / verbFn+showFn dnshealth), время — сеамом clock (паттерн
// nowFn ndm_budget). Хаос в тестах = последовательность ответов сеамов
// (спека §6): ни одна ось не пробуется «напрямую».
package osc

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Имена осей PV (§1.2) — ключи want/PVProbes и AxisResult.Name.
const (
	AxisDNSIn    = "dns-in"
	AxisNdnProxy = "ndnproxy"
	AxisBindings = "bindings"
	AxisEgress   = "egress"
	AxisNDM      = "ndm"
	AxisProxy0   = "proxy0"
)

// axisNames — каноничный порядок осей (детерминизм результата/рендера).
var axisNames = []string{AxisDNSIn, AxisNdnProxy, AxisBindings, AxisEgress, AxisNDM, AxisProxy0}

// AxisResult — исход проверки одной оси: имя, вердикт, причина, число
// попыток (boot-tolerant окно: Attempts>1 — признак тёплого ожидания,
// урок гонки 23.12, board 7219a991). Reason — классифицированная
// reason-chain красной оси (OSC-2, К7-C1: поле 24.12 ×3 оси ×3 деплоя
// теряло подлинную причину под load — мониторинг обязан различать КЛАСС
// сбоя, даже когда поверхность пробы потеряла текст; зелёная ось — пусто).
type AxisResult struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Detail   string `json:"detail"`
	Reason   string `json:"reason,omitempty"`
	Attempts int    `json:"attempts"`
}

// ReasonClass — класс причины красной оси (reason-chain OSC-2). Три класса,
// причины не теряются: класс различим даже по пустой поверхности.
type ReasonClass string

const (
	// ReasonTimeoutTransport — проба не доехала до оси: ndmc/sh-таймаут,
	// транспорт умер, ответ не получен. Поле 24.12 (деплой №1.5): пустая
	// причина красной оси = ndmc-таймаут под load 14–21 — этот класс и есть
	// честная классификация потерянного текста.
	ReasonTimeoutTransport ReasonClass = "timeout-transport"
	// ReasonNDMCOverload — вызов НЕ выполнялся: ndm budget/breaker зарезал
	// пробу (sentinel ndm_budget.go; каскад PV×БЮДЖЕТ). Ось «недоказуема»,
	// не «сломано» — голоса регрессии не даёт.
	ReasonNDMCOverload ReasonClass = "ndmc-overload"
	// ReasonAxisReal — ось дала живое наблюдение (текст пробы дошёл):
	// причина подлинная, сохраняется байт-в-байт.
	ReasonAxisReal ReasonClass = "axis-real"
)

// ClassifyReason — класс причины по поверхности пробы. Порядок важен:
// sentinel (вызов не выполнялся) различается ДО транспортных маркеров —
// sentinel-текст сам содержит «недоступен», но это другой класс.
// Неразбираемая/пустая поверхность = timeout-transport (полевой факт 24.12:
// терянная причина — это ndmc-таймаут под load, не тишина оси).
func ClassifyReason(detail string) ReasonClass {
	if AxisSentinel(detail) || strings.Contains(strings.ToLower(detail), "sentinel:") {
		return ReasonNDMCOverload
	}
	d := strings.ToLower(strings.TrimSpace(detail))
	if d == "" {
		return ReasonTimeoutTransport
	}
	for _, m := range []string{
		"не завершился за", "sh timeout", "таймаут", "timeout",
		"connection refused", "недоступен", "не ответил", "транспорт", "pty",
	} {
		if strings.Contains(d, m) {
			return ReasonTimeoutTransport
		}
	}
	return ReasonAxisReal
}

// ReasonChain — классифицированная reason-chain красной оси (в конверте,
// поле Reason): «класс: причина». Причины не теряются ни на одной из трёх
// поверхностей: пустая деталь классифицируется по полевому факту и несёт
// маркер OSC-2; sentinel несёт свой текст (вызов не выполнялся); живое
// наблюдение сохраняется байт-в-байт. Машина различает класс префиксом,
// человек читает причину. Зелёной оси chain не навязывается ("").
func ReasonChain(detail string) string {
	switch ClassifyReason(detail) {
	case ReasonNDMCOverload:
		return "ndmc-overload (вызов не выполнялся — ndm budget/breaker): " + strings.TrimSpace(detail)
	case ReasonTimeoutTransport:
		return "timeout-transport: " + EnsureDetail(false, detail)
	default:
		return "axis-real: " + strings.TrimSpace(detail)
	}
}

// VerifyResult — результат PV по всем ЗАЯВЛЕННЫМ осям. Green = ВСЕ оси
// зелёные: частичный успех — не успех (OSC-5).
type VerifyResult struct {
	Axes  []AxisResult `json:"axes"`
	Green bool         `json:"green"`
}

// Axis — результат по имени; неизвестное имя = красная заглушка с причиной
// (не паниковать на опечатке оси — fail-loud в данных).
func (r VerifyResult) Axis(name string) AxisResult {
	for _, a := range r.Axes {
		if a.Name == name {
			return a
		}
	}
	return AxisResult{Name: name, Detail: "ось не проверялась"}
}

// axisProbes — сеам-набор одной оси (nil-поле = ось не задана).
type PVProbes struct {
	DNSIn    func() Axis // кэш монитора dns-in (fresh tick; stale = красный)
	NdnProxy func() Axis // canary ndnproxy (LAN-DNS)
	Bindings func() Axis // биндинги = HS (классификация U4 — bindings.Classify)
	Egress   func() Axis // 2 зелёных подряд (healthgate); off-команды — инверсия
	NDM      func() Axis // ndm/breaker sentinel (красный с причиной)
	Proxy0   func() Axis // ожидаемое состояние Proxy0
}

// probeByName — доступ к сеамам по имени оси (таблица осей — единый источник
// порядка и валидации).
func (p PVProbes) probeByName(name string) (func() Axis, bool) {
	switch name {
	case AxisDNSIn:
		return p.DNSIn, p.DNSIn != nil
	case AxisNdnProxy:
		return p.NdnProxy, p.NdnProxy != nil
	case AxisBindings:
		return p.Bindings, p.Bindings != nil
	case AxisEgress:
		return p.Egress, p.Egress != nil
	case AxisNDM:
		return p.NDM, p.NDM != nil
	case AxisProxy0:
		return p.Proxy0, p.Proxy0 != nil
	}
	return nil, false
}

// PVWindow — boot-tolerant окно PV (TL §8.1: до ~60с с boot-tolerance;
// зеркала waitDaemonBoot autogate.go / subGateProbeAttempts healthgate.go;
// урок гонки 23.12 — без окна ложный вердикт давал лишний авто-откат).
// var — тестовый шов (паттерн reconfigRecycleWindow).
var PVWindow = 60 * time.Second

// PVAttemptGap — пауза между попытками одной оси внутри окна.
var PVAttemptGap = 2 * time.Second

// PVSleep — сеам паузы между попытками (тесты — счётчик без реального sleep).
var PVSleep = func(d time.Duration) { time.Sleep(d) }

// pvMaxAttempts — потолок попыток одной оси (защита от горячего спина на
// застывшем фейковом clock: deadline может никогда не наступить в тестах).
const pvMaxAttempts = 32

// RunPV — исполнитель PV: пробует каждую ЗАЯВЛЕННУЮ ось (ключ want) через
// её сеам, с bounded-ретраем внутри boot-tolerant окна. Инверсия оси
// (egress для toggle off / ru off — ожидаемо красный) кодируется САМИМ сеамом
// (Axis.OK = «наблюдение совпало с ожиданием команды»). Ось заявлена, но
// сеам не задан = красная с честной причиной (мис-wire не проходит тихо).
// clock nil = time.Now (прод).
func RunPV(want []string, probes PVProbes, clock func() time.Time) VerifyResult {
	if clock == nil {
		clock = time.Now
	}
	// заявленные имена — в каноничном порядке (детерминизм JSON/рендера)
	ordered := make([]string, 0, len(want))
	seen := map[string]bool{}
	for _, n := range want {
		seen[n] = true
	}
	for _, n := range axisNames {
		if seen[n] {
			ordered = append(ordered, n)
		}
	}
	// незнакомые имена want — в хвост по алфавиту (fail-loud в данных,
	// порядок всё равно детерминирован)
	var unknown []string
	for _, n := range want {
		if !isKnownAxis(n) {
			unknown = append(unknown, n)
		}
	}
	sort.Strings(unknown)
	ordered = append(ordered, unknown...)

	res := VerifyResult{Green: true}
	for _, name := range ordered {
		probe, ok := probes.probeByName(name)
		if !ok {
			res.Axes = append(res.Axes, AxisResult{Name: name, Detail: "ось заявлена, сеам-проба не задана — PV не может доказать «не сломано»"})
			res.Green = false
			continue
		}
		res.Axes = append(res.Axes, runAxis(name, probe, clock))
		if !res.Axes[len(res.Axes)-1].OK {
			res.Green = false
		}
	}
	return res
}

// runAxis — одна ось с bounded-ретраем: первая попытка сразу, дальше — до
// дедлайна окна (boot-tolerance: движок после мутации может ещё подниматься).
func runAxis(name string, probe func() Axis, clock func() time.Time) AxisResult {
	deadline := clock().Add(PVWindow)
	for attempt := 1; ; attempt++ {
		ax := probe()
		if ax.OK {
			return AxisResult{Name: name, OK: true, Detail: ax.Detail, Attempts: attempt}
		}
		if attempt >= pvMaxAttempts || !clock().Before(deadline) {
			return AxisResult{
				Name: name, OK: false,
				Detail:   EnsureDetail(false, ax.Detail),
				Reason:   ReasonChain(ax.Detail), // reason-chain OSC-2: класс не теряется даже с текстом (К7-C1)
				Attempts: attempt,
			}
		}
		PVSleep(PVAttemptGap)
	}
}

// EnsureDetail — контракт OSC-2 на границе исполнителя: красная ось ОБЯЗАНА
// нести человеческую причину. Пустая/пробельная деталь красной оси заменяется
// громким маркером нарушения контракта (не молчаливым пропуском): исполнитель
// (RunPV/runAxis и deploy-нога oscGateAxes) не может выдать [FAIL] без
// причины, даже если поверхность пробы потеряла текст — поле 24.12 (деплой
// №1.5): оси OSC падали с [FAIL] и ПУСТОЙ причиной ×3 (ndmc-таймауты под
// load 14–21), мониторинг не мог различить «что именно погасло». Зелёной оси
// деталь не навязывается (пустая деталь зелёной оси легальна — рендер
// конверта идёт по именам осей). Маркер НЕ содержит sentinel-поверхностей
// ndm и не читается предикатами решений.
func EnsureDetail(ok bool, detail string) string {
	if ok || strings.TrimSpace(detail) != "" {
		return detail
	}
	return "причина потеряна поверхностью пробы (контракт OSC-2 нарушен) — вероятен ndmc-таймаут/транспорт-сбой под load"
}

// isKnownAxis — имя из словаря осей.
func isKnownAxis(name string) bool {
	for _, n := range axisNames {
		if n == name {
			return true
		}
	}
	return false
}

// ---- классификация было/стало (OSC-5 / OSC-6) ----

// Transition — класс пары осей было/стало (матрица OSC-5).
type Transition int

const (
	TransitionStableGreen Transition = iota // green → green
	TransitionRecovered                     // red → green
	TransitionRegressed                     // green → red — регрессия мутации
	TransitionStableRed                     // red → red — НЕ регрессия (OSC-6)
)

func (t Transition) String() string {
	switch t {
	case TransitionStableGreen:
		return "stable-green"
	case TransitionRecovered:
		return "recovered"
	case TransitionRegressed:
		return "regressed"
	case TransitionStableRed:
		return "stable-red"
	}
	return "?"
}

// ClassifyTransition — матрица было/стало одной оси (OSC-5).
func ClassifyTransition(pre, post Axis) Transition {
	switch {
	case pre.OK && post.OK:
		return TransitionStableGreen
	case !pre.OK && post.OK:
		return TransitionRecovered
	case pre.OK && !post.OK:
		return TransitionRegressed
	default:
		return TransitionStableRed
	}
}

// AxisSentinel — деталь оси несёт sentinel-поверхность ndm (каскад
// PV×БЮДЖЕТ): breaker открыт / budget исчерпан. Такой вызов НЕ выполнялся —
// ось «недоказуема», а не «сломано» (OSC-2): голоса регрессии она не даёт
// (исполнители — toggle/deploy/PV — решают keep), ложного авто-отката в
// бут-окне нет (PV-пробы делят ndm-бюджет 32/тик с супервизором).
func AxisSentinel(detail string) bool {
	return strings.Contains(detail, "circuit-breaker открыт") ||
		strings.Contains(detail, "budget исчерпан")
}

// Decision — решение матрицы было/стало: keep-or-rollback + правило
// (человеческая формулировка — попадает в громкий конверт).
type Decision struct {
	Rollback bool
	Rule     string
}

// Decide — keep-or-rollback по оси: авто-откат ТОЛЬКО при зелёном pre и
// красном post (OSC-3); red→red — НЕ регрессия: громкий keep с диагнозом,
// откатывать причину запрещено (OSC-6, дисциплина ConfigKept). name — имя
// оси для человеческой формулировки правила (идёт в громкий конверт).
func Decide(name string, pre, post Axis) Decision {
	switch ClassifyTransition(pre, post) {
	case TransitionRegressed:
		return Decision{Rollback: true, Rule: fmt.Sprintf("ось %s: было зелёным, стало красным (%s) — регрессия мутации, авто-откат (OSC-3)", name, post.Detail)}
	case TransitionStableRed:
		return Decision{Rollback: false, Rule: fmt.Sprintf("ось %s: red→red (%s) — ось была красной ДО мутации, откат не вернёт зелёный: громкий keep, не откатывать причину (OSC-6)", name, post.Detail)}
	case TransitionRecovered:
		return Decision{Rollback: false, Rule: fmt.Sprintf("ось %s: было красным, стало зелёным (%s) — ось исправлена", name, post.Detail)}
	default:
		return Decision{Rollback: false, Rule: fmt.Sprintf("ось %s: зелёное→зелёное (%s)", name, post.Detail)}
	}
}
