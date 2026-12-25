// sbcaps.go — capability-детект ядра sing-box (probe-инфраструктура).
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
// САМ ЗОНД (разбор версии + порог-сравнение) СОХРАНЁН как инфраструктура
// будущих capability-нужд; ЖИВЫХ ПОТРЕБИТЕЛЕЙ НЕТ — вызов destIPRules
// означает будущую ногу, и её автор обязан сначала повторить пробы.

package daemon

import (
	"strconv"
	"strings"
)

// destIPMinCore — минорная версия ядра, начиная с которой route-rule поле
// dest_ip известно. ИСТОРИЧЕСКИЙ артефакт K6: поле field-verified не
// существует upstream ни в одной версии (пробы 1.14.10/1.14.11/1.15.0-beta.6,
// 24.12 — json: unknown field на всех трёх), порог для guard'а снят
// (эмиссия через ip_cidr). Значение сохранено как часть probe-инфраструктуры
// (образец порог-сравнения для будущих capability-ног).
const destIPMinCore = "1.15.0"

// destIPRules — поддерживает ядро поле dest_ip по СИНТАКСИЧЕСКОМУ порогу
// destIPMinCore? K6 24.12: field-verified поле не существует ни в одной
// версии upstream — вердикт «supported» синтаксический, содержательной
// нагрузки не несёт; живых потребителей нет (guard рендерится ip_cidr,
// путь рендера от зонда отвязан). Зонд один на процесс (бинарь меняется
// только деплоем, а деплой рестартует демона — S99; кэш в Daemon.sbDestIP).
// Отказ зонда/неразбираемая версия → false.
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
		logger("tun: sbcaps: ядро sing-box " + shown + " не поддерживает route-rule поле dest_ip по порогу " + destIPMinCore + " (K6: поле не существует upstream — пробы 24.12 отвергли его на 1.14.10/1.14.11/1.15.0-beta.6; guard рендерится ip_cidr, зонд без потребителей)")
	}
	return v
}

// probeDestIPRules — зондирует версию ядра и сравнивает с destIPMinCore.
// Возвращает также разобранную версию (для громкой строки).
func (d *Daemon) probeDestIPRules() (bool, string) {
	ver := semverToken(d.sbCoreVersion())
	return destIPSupportedVerdict(ver), ver
}

// destIPSupportedVerdict — версия ≥ порога destIPMinCore? (синтаксический
// вердикт probe-инфраструктуры; содержательно dest_ip не существует ни в
// одной версии — см. шапку). Неразбираемая версия = unsupported.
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
