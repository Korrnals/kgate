package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"syscall"
	"time"

	"kgate/internal/subscribe"
)

// Fallback-слой транспортной отказоустойчивости (поле 2026-12-17, полный
// блэкаут VPN: ISP-дроп + смерть hy2-входа + отказ UDP-транзита дефолтного
// маршрута — кольцо фейловера крутилось впустую, hy2 = QUIC/UDP непроходим
// в принципе). Аутбаунд reality-out (vless+REALITY, TCP/443, маскарад под
// обычный TLS) настраивается ОПЕРАТОРОМ в sing-box конфиге рядом с hy2-out;
// демон автоопределяет его присутствие и держит второй уровень:
//
//	hy2-вход деградировал (порог 3 + cooldown) и reality-out жив
//	  → правила перепонтируются на reality-out + честный recycle-рестарт;
//	3 зелёных пробы hy2-out подряд → возврат на hy2.
//
// Конвенция байт-в-байт правок и атомарной записи — паттерн
// entryRewriteServer (полнотекстовый SED-токен, charset-гвард не нужен:
// from/to — внутренние константы).
const (
	// fallbackOutbound — тег reality-аутбаунда в sing-box конфиге. Не
	// настроен → фича off (404 пробы, молчание). Сам outbound —
	// ОПЕРАТОРСКИЙ (устанавливается по документированной процедуре рядом с
	// hy2-out, operations.md «транспортный фолбэк»; requirements.md:
	// ручной reality-out не стирается и заново не заливается); демон
	// управляет его ИСПОЛЬЗОВАНИЕМ: перепонтирование правил ЗДЕСЬ при
	// деградации hy2 (entry-failover) + server-rewrite при кольцевом
	// свитче (entryRewriteServer). Алиас-константа держит демона и
	// subscribe на одном байте (passthrough переносит/сохраняет тег как
	// операторский, коллизия с merged-копией — идемпотентный no-op по
	// контент-сравнению; полевой инцидент 20.12: прежняя fail-loud
	// «коллизия тега» роняла деплой подписочного дома); расхождение =
	// ошибка компиляции.
	fallbackOutbound = subscribe.RuntimeTagFallback

	fallbackModeHy2     = "hy2"     // правила указывают на hy2-out (основной транспорт)
	fallbackModeReality = "reality" // правила указывают на reality-out (фолбэк)

	// fallbackRecoverStreak — зелёных проб hy2-out ПОДРЯД для возврата с
	// reality на hy2 (защита от дребезга при флапающем UDP-пути).
	fallbackRecoverStreak = 3
)

// Паттерны перепонтирования/детекта оперируют двумя константными токенами —
// компилируются один раз на пакете (P3 ревью 17.12: mipsel компилировал
// регэкспы каждый тик; per-tick re-detect + repoint ≈ 5 компиляций на цикл).
var (
	reDetectMode = regexp.MustCompile(`"(outbound|final)"\s*:\s*"` + fallbackOutbound + `"`)

	// repointPatterns["from\x00to"] — 4 паттерна пары токенов; пары —
	// константные режимы fallbackTransportSwitch, прочие (тесты/наследники)
	// компилируются на месте.
	repointPatterns = map[string][4]*regexp.Regexp{
		fallbackOutbound + "\x00" + entryProbeOutbound: repointPatternSet(fallbackOutbound, entryProbeOutbound),
		entryProbeOutbound + "\x00" + fallbackOutbound: repointPatternSet(entryProbeOutbound, fallbackOutbound),
	}
)

func repointPatternSet(from, to string) [4]*regexp.Regexp {
	return [4]*regexp.Regexp{
		regexp.MustCompile(`"outbound"\s*:\s*"` + regexp.QuoteMeta(from) + `"`),
		regexp.MustCompile(`"final"\s*:\s*"` + regexp.QuoteMeta(from) + `"`),
		regexp.MustCompile(`"outbound"\s*:\s*"` + regexp.QuoteMeta(to) + `"`),
		regexp.MustCompile(`"final"\s*:\s*"` + regexp.QuoteMeta(to) + `"`),
	}
}

// fallbackProbeVerdict — исход пробы reality-out. 404 = outbound не настроен
// оператором (фича off) — это НЕ ошибка и НЕ смерть.
type fallbackProbeVerdict int

const (
	fallbackAlive fallbackProbeVerdict = iota // 200 + {"delay":N} — reality путь жив
	fallbackDead                              // delay-тест провален / не-200 5xx — reality не проходим
	fallbackOff                               // 404 — outbound не настроен (фича выключена)
	fallbackInfra                             // clash-канал не ответил (transport error)
)

// fallbackProbe — одна проба reality-out через clash API: тот же список
// endpoint'ов и тот же get-сеам, что entryProbe (перебор bind'ов с кешем).
func (d *Daemon) fallbackProbe(fo *entryFOState) (fallbackProbeVerdict, string) {
	eps := d.entryProbeEndpointList()
	if len(eps) == 0 {
		return fallbackInfra, "probe: список clash-endpoint'ов пуст"
	}
	timeout := entryProbeTimeout
	if d.entryProbeTimeout > 0 {
		timeout = d.entryProbeTimeout // тесты: короткий таймаут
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
			body, err := readAllLimited(resp.Body, 4096)
			if err != nil {
				return resp.StatusCode, nil, err
			}
			return resp.StatusCode, body, nil
		}
	}
	order := make([]string, 0, len(eps))
	if fo.probeEP != "" {
		order = append(order, fo.probeEP)
	}
	for _, ep := range eps {
		if ep != fo.probeEP {
			order = append(order, ep)
		}
	}
	var lastErr error
	for _, ep := range order {
		// каскад волна-3 quality: третий дом сборки probe-URL сведён к общему
		// билдеру probeDelayURL (tag-константа reality-out; цель gstatic-204 —
		// внутри билдера, QueryEscape-форма совпадала байт-в-байт); dot-барьер
		// на тег не нужен — fallbackOutbound литерал, но билдер даёт единую
		// форму для всех домов проб
		target, probeReason := probeDelayURL(ep, fallbackOutbound)
		if probeReason != "" {
			return fallbackInfra, probeReason
		}
		status, b, err := get(target, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		fo.probeEP = ep
		if status == http.StatusNotFound {
			return fallbackOff, "outbound " + fallbackOutbound + " не настроен"
		}
		if status == http.StatusUnauthorized {
			// 401 — на clash_api добавили secret: канал сконфигурирован против
			// нас (зеркало entryProbe, security-ревью 17.12) — инфра, не смерть.
			return fallbackInfra, "HTTP 401 от clash API: " + truncateForLog(string(b))
		}
		if status == http.StatusGatewayTimeout || status == http.StatusServiceUnavailable {
			// 504 («Timeout») / 503 («error in the delay test») — задокументи-
			// рованные отказы delay-теста sing-box: канал жив, outbound мёртв
			// (зеркало entryProbe, поле 2026-12-17).
			return fallbackDead, "HTTP " + fmt.Sprint(status) + ": " + truncateForLog(string(b))
		}
		if status != http.StatusOK {
			// неизвестные не-200 (502-класс инфры и пр.) — консервативная
			// инфра-заморозка (зеркало entryProbe, security-ревью 17.12)
			return fallbackInfra, "HTTP " + fmt.Sprint(status) + ": " + truncateForLog(string(b))
		}
		var r struct {
			Delay   int    `json:"delay"`
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &r) != nil {
			return fallbackDead, "не-JSON: " + truncateForLog(string(b))
		}
		if r.Delay > 0 {
			return fallbackAlive, "delay=" + fmt.Sprint(r.Delay) + "ms"
		}
		return fallbackDead, truncateForLog(string(b))
	}
	fo.probeEP = ""
	if lastErr == nil {
		lastErr = fmt.Errorf("нет endpoint'ов для пробы")
	}
	return fallbackInfra, lastErr.Error()
}

// repointOutbound — перепонтирование транспорта: токены `"outbound": "<from>"`
// (правила) И `"final": "<from>"` → to, одной атомарной записью (паттерн
// entryRewriteServer). final обязателен: в tun-режиме конфиг-регенератор
// каждый тик перестраивает матрицу правил из tunnelTag=final — репонт правил
// без финала откатывается тем же тиком (security-ревью 0ceb40b P1, поле
// 17.12). Форма с ключами "outbound"/"final" не матчит собственный "tag"
// аутбаунда. Возвращает суммарное число замен.
func (d *Daemon) repointOutbound(from, to string) (int, error) {
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err != nil {
		return 0, fmt.Errorf("живой конфиг %s: %w", d.cfg.Daemon.SingBoxConfig, err)
	}
	pats, ok := repointPatterns[from+"\x00"+to]
	if !ok {
		pats = repointPatternSet(from, to) // не-константная пара (тесты/наследники)
	}
	pOut, pFin, tOut, tFin := pats[0], pats[1], pats[2], pats[3]
	nOut := len(pOut.FindAll(b, -1))
	nFin := len(pFin.FindAll(b, -1))
	if nOut+nFin == 0 {
		// Уже на цели (повторный свитч/возврат после неуспешного отката) —
		// идемпотентный no-op успех: правила и так указывают куда надо
		// (state-machine ревью 0ceb40b P2-десинхрон).
		if len(tOut.FindAll(b, -1))+len(tFin.FindAll(b, -1)) > 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("в живом конфиге нет токенов outbound/final: %q — форма конфига не распознана, правка отменена (fail-loud)", from)
	}
	nb := pOut.ReplaceAll(b, []byte(`"outbound": "`+to+`"`))
	nb = pFin.ReplaceAll(nb, []byte(`"final": "`+to+`"`))
	if err := d.writeConfigAtomic(nb); err != nil {
		return 0, err
	}
	return nOut + nFin, nil
}

// writeConfigAtomic — атомарная замена живого sing-box конфига: .new
// (O_EXCL|O_NOFOLLOW, 0600) + rename в том же каталоге, обломки не
// оставляются. Общий путь repointOutbound и entryRewriteServer
// (security-ревью 17.12: один харденинг на оба сайта записи).
func (d *Daemon) writeConfigAtomic(nb []byte) error {
	tmp := d.cfg.Daemon.SingBoxConfig + ".new"
	os.Remove(tmp) //nolint:errcheck // нет файла — не страшно; unlink симлинка безопасен
	tf, oerr := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if oerr != nil {
		return fmt.Errorf("создание %s: %w", tmp, oerr)
	}
	_, werr := tf.Write(nb)
	cerr := tf.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp)
		if werr != nil {
			return fmt.Errorf("запись %s: %w", tmp, werr)
		}
		return fmt.Errorf("закрытие %s: %w", tmp, cerr)
	}
	if err := os.Rename(tmp, d.cfg.Daemon.SingBoxConfig); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("подмена конфига: %w", err)
	}
	return nil
}

// fallbackTransportSwitch — перепонтировать правила на транспорт to +
// честный recycle-рестарт. При провале рестарта — откат перепонтирования
// (best-effort; неудавшийся откат логируется громко) и честная ошибка.
func (d *Daemon) fallbackTransportSwitch(logger func(string), to string) error {
	from := fallbackOutbound
	target := entryProbeOutbound
	if to == fallbackModeReality {
		from, target = entryProbeOutbound, fallbackOutbound
	}
	n, err := d.repointOutbound(from, target)
	if err != nil {
		return err
	}
	if err := d.entryRestartEngine(logger); err != nil {
		if n == 0 {
			// P3 (quality-ревью 17.12): перепонтирование было no-op — правила
			// уже указывали на цель; «откат» увёл бы конфиг с корректного
			// состояния (гонка с регенератором в том же тике). Откатывать нечего.
			logger("entry-failover: рестарт не удался; перепонтирование было no-op — откат не требуется")
			return err
		}
		if _, rerr := d.repointOutbound(target, from); rerr != nil {
			logger("entry-failover: ОТКАТ перепонтирования не удался: " + rerr.Error() + " — конфиг указывает на " + target + " при живом/мёртвом движке, разберись руками")
		}
		return err
	}
	logger("entry-failover: транспорт перепонтирован (" + from + " → " + target + ", замен: " + fmt.Sprint(n) + "); движок перезапущен (recycle подтверждён)")
	d.conntrackRecycle(logger) // строка на recycle (v1.19.0 п.2, conntrack_obs.go)
	return nil
}

// fallbackDetectMode — режим на бут: правила, уже указывающие на reality-out
// (пережили рестарт), = reality.
func (d *Daemon) fallbackDetectMode() string {
	if d.cfg == nil || d.cfg.Daemon.SingBoxConfig == "" {
		return fallbackModeHy2 // без конфига нечего детектить (тесты/наследники)
	}
	b, err := os.ReadFile(d.cfg.Daemon.SingBoxConfig)
	if err == nil {
		if len(reDetectMode.FindAll(b, -1)) > 0 {
			return fallbackModeReality
		}
	}
	return fallbackModeHy2
}
