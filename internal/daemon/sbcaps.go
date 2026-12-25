// sbcaps.go — capability-инфраструктура ядра sing-box (разбор версии).
//
// История: P1 24.12 — живой инцидент: генератор рендерил guard-правила с
// route-rule полем dest_ip безразлично к версии ядра, а sing-box 1.14.10
// роутера поле не знал — check отвергал каждый пересобранный конфиг (~15с
// такт тика), apply конфиг-части мёртв fail-closed, живой конфиг оставался
// от 24.12 01:23 МСК. Поставлен верси-гейт (порог destIPMinCore=1.15.0,
// провизорный): ядро без dest_ip получало ЛЕГАСИ-РЕНДЕР «нулевой guard»
// (ADR-0002 п.17 golden), ядро «с dest_ip» — guarded-рендер.
//
// K6 24.12 — гейт СНЯТ по доказанным пробам ТРЁХ ядер: dest_ip
// field-verified ОТВЕРГАЕТСЯ 1.14.10, 1.14.11 И 1.15.0-beta.6
// (json: unknown field) — поле НЕ СУЩЕСТВУЕТ upstream ни в одной версии,
// provisional-порог 1.15.0 никогда бы не открылся. Порог снят,
// guarded-рендер (полная anti-loop защита) переведён на корректное поле
// назначения ip_cidr и работает на ВСЕХ ядрах; путь рендера гварда от
// зонда отвязан (tun_apply.go/configgen.go, поле NoDestIP удалено).
//
// К7-C4 — ОГРЫЗОК СНЕСЁН (guard-by-structure): вердикт destIPRules
// («supported» по синтаксическому порогу для НЕСУЩЕСТВУЮЩЕГО поля) кэш
// sbDestIP и таблица destIPSupportedVerdict удалены целиком — поле без
// потребителей не может ни «поддерживаться», ни молча вернуться. СОХРАНЕНА
// база capability-проб: semverToken / semverParts / sbCoreVersion (сеам
// sbVersionFn — паттерн shRunFn). Будущая capability-нога обязана сначала
// ПОВТОРИТЬ field-пробы на трёх ядрах (урок K6: синтаксический порог
// подтверждённого несуществующего поля — ложный вердикт), и только потом
// строить на этой базе гейт.

package daemon

import (
	"strconv"
	"strings"
)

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
