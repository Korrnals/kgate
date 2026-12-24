// sbcaps.go — capability-детект ядра sing-box (P1 24.12, живой инцидент:
// генератор рендерил guard-правила с route-rule полем dest_ip безразлично
// к версии ядра, а sing-box 1.14.10 роутера поле не знает — check отвергал
// каждый пересобранный конфиг (~15с такт тика), apply конфиг-части мёртв
// fail-closed, живой конфиг оставался от 24.12 01:23 МСК). Лечение по
// контракту ADR-0002 п.17: ядро без dest_ip получает ЛЕГАСИ-РЕНДЕР
// «нулевой guard» байт-в-байт (guard честно выключен, apply жив), ядро с
// dest_ip — текущий guarded-рендер.

package daemon

import (
	"strconv"
	"strings"
)

// destIPMinCore — минорная версия ядра, начиная с которой route-rule поле
// dest_ip известно (порог провизорный: 1.14.10 field-verified поле
// отвергает — инцидент 24.12; первый поддерживающий релиз не верифицирован
// в поле). Если будущий check отвергнет поле на якобы поддерживающем ядре,
// маркер apply=check-rejected в route_guard (нога F1, tun_apply.go)
// подсветит отказ громко — порог снижается патчем.
const destIPMinCore = "1.15.0"

// destIPRules — поддерживает ядро поле dest_ip? Зонд один на процесс
// (бинарь меняется только деплоем, а деплой рестартует демона — S99;
// кэш в Daemon.sbDestIP). Отказ зонда/неразбираемая версия → false:
// легаси-рендер сохраняет apply (матрица/dns доезжают), тогда как
// guarded-рендер на старом ядре мертвил ВЕСЬ конфиг-канал; громкая строка
// о даунгрейде — один раз, при самом зонде.
func (d *Daemon) destIPRules(logger func(string)) bool {
	if v, ok := d.sbDestIP.Load().(bool); ok {
		return v
	}
	v, ver := d.probeDestIPRules()
	d.sbDestIP.Store(v)
	if !v {
		shown := ver
		if shown == "" {
			shown = "неопознанной версии"
		}
		logger("tun: guard dest_ip: ядро sing-box " + shown + " не поддерживает route-rule поле dest_ip (порог " + destIPMinCore + ") — guard-артефакты не рендерятся, легаси-рендер (ADR-0002 п.17 golden)")
	}
	return v
}

// probeDestIPRules — зондирует версию ядра и сравнивает с destIPMinCore.
// Возвращает также разобранную версию (для громкой строки).
func (d *Daemon) probeDestIPRules() (bool, string) {
	ver := semverToken(d.sbCoreVersion())
	return destIPSupportedVerdict(ver), ver
}

// destIPSupportedVerdict — версия поддерживает dest_ip? Неразбираемая
// версия = unsupported (легаси-рендер сохраняет apply).
func destIPSupportedVerdict(ver string) bool {
	maj, min, pat, ok := semverParts(ver)
	if !ok {
		return false
	}
	tmaj, tmin, tpat, _ := semverParts(destIPMinCore)
	return maj > tmaj || (maj == tmaj && (min > tmin || (min == tmin && pat >= tpat)))
}

// sbCoreVersion — вывод `sing-box version` (прода: shRun по декларированному
// бинарю; тесты — сеам sbVersionFn, паттерн shRunFn/restartFn).
func (d *Daemon) sbCoreVersion() string {
	if d.sbVersionFn != nil {
		return d.sbVersionFn()
	}
	return d.shRun(shQuote(d.cfg.Daemon.SingBoxBin) + " version")
}

// semverToken — первый токен X.Y.Z в тексте (формат `sing-box version`:
// «version 1.14.10», далее Environment/Tags); "" = семвера нет.
func semverToken(out string) string {
	for i := 0; i < len(out); i++ {
		if out[i] < '0' || out[i] > '9' {
			continue
		}
		j := i
		dots := 0
		for j < len(out) && ((out[j] >= '0' && out[j] <= '9') || out[j] == '.') {
			if out[j] == '.' {
				dots++
			}
			j++
		}
		if dots == 2 {
			return out[i:j]
		}
		i = j
	}
	return ""
}

// semverParts — "1.14.10" → (1, 14, 10, true); кривая форма → ok=false.
func semverParts(v string) (maj, min, pat int, ok bool) {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var err error
	if maj, err = strconv.Atoi(parts[0]); err != nil {
		return 0, 0, 0, false
	}
	if min, err = strconv.Atoi(parts[1]); err != nil {
		return 0, 0, 0, false
	}
	if pat, err = strconv.Atoi(parts[2]); err != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}
