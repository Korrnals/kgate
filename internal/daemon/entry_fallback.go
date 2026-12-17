package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"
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
	// настроен оператором → фича off (404 пробы, молчание).
	fallbackOutbound = "reality-out"

	fallbackModeHy2     = "hy2"     // правила указывают на hy2-out (основной транспорт)
	fallbackModeReality = "reality" // правила указывают на reality-out (фолбэк)

	// fallbackRecoverStreak — зелёных проб hy2-out ПОДРЯД для возврата с
	// reality на hy2 (защита от дребезга при флапающем UDP-пути).
	fallbackRecoverStreak = 3
)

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
		target := ep + "/proxies/" + fallbackOutbound + "/delay?timeout=" +
			fmt.Sprint(entryProbeQueryTimeoutMS) + "&url=" + url.QueryEscape("http://www.gstatic.com/generate_204")
		status, b, err := get(target, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		fo.probeEP = ep
		if status == http.StatusNotFound {
			return fallbackOff, "outbound " + fallbackOutbound + " не настроен"
		}
		if status != http.StatusOK {
			return fallbackDead, "HTTP " + fmt.Sprint(status) + ": " + truncateForLog(string(b))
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
	pOut := regexp.MustCompile(`"outbound"\s*:\s*"` + regexp.QuoteMeta(from) + `"`)
	pFin := regexp.MustCompile(`"final"\s*:\s*"` + regexp.QuoteMeta(from) + `"`)
	tOut := regexp.MustCompile(`"outbound"\s*:\s*"` + regexp.QuoteMeta(to) + `"`)
	tFin := regexp.MustCompile(`"final"\s*:\s*"` + regexp.QuoteMeta(to) + `"`)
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
	tmp := d.cfg.Daemon.SingBoxConfig + ".new"
	if err := os.WriteFile(tmp, nb, 0600); err != nil {
		return 0, fmt.Errorf("запись %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, d.cfg.Daemon.SingBoxConfig); err != nil {
		os.Remove(tmp)
		return 0, fmt.Errorf("подмена конфига: %w", err)
	}
	return nOut + nFin, nil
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
		if _, rerr := d.repointOutbound(target, from); rerr != nil {
			logger("entry-failover: ОТКАТ перепонтирования не удался: " + rerr.Error() + " — конфиг указывает на " + target + " при живом/мёртвом движке, разберись руками")
		}
		return err
	}
	logger("entry-failover: транспорт перепонтирован (" + from + " → " + target + ", замен: " + fmt.Sprint(n) + "); движок перезапущен (recycle подтверждён)")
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
		re := regexp.MustCompile(`"(outbound|final)"\s*:\s*"` + fallbackOutbound + `"`)
		if len(re.FindAll(b, -1)) > 0 {
			return fallbackModeReality
		}
	}
	return fallbackModeHy2
}
