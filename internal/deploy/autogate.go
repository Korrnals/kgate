package deploy

// DEPLOY-АВТОГЕЙТ (v1.18.9, нога B — б2; wishlist №2 68a885ef). Прецедент
// deploy 23.12 21:48Z: rc=0 при FAIL-строке verify standby + Proxy0 остался
// down — деплой отчитался успехом с мёртвым туннелем, подъём потребовал
// ручного `kgate toggle on` (autoup-гэп). С этого релиза ЛЮБОЙ недря-деплой
// заканчивается финальным гейтом «proxy0 up + egress жив»: не подтвердилось —
// ОДИН автотоггл-ретрай (ровно то действие, которое 23.12 делали руками),
// всё равно мёртво — ГРОМКИЙ FAIL (ненулевой rc у CLI).
//
// Семантика проб (зеркало post-swap health-gate, healthgate.go):
//   - daemonUp — ОДНОРАЗОВАЯ проба доступности daemon mTLS API
//     (client.PingDaemon из main.go; deploy не импортирует client — цикл
//     импортов). Сеам окна бута демона (v1.18.10): живой API = демон
//     поднимается, стадия services ИДЁТ — skip-вердикт «staged/partial»
//     в этом окне недопустим (полевой deploy 3 23.12: connection refused
//     в окне подъёма демона прочитан как staged — гейт пропущен, Proxy0
//     остался down до ручного toggle);
//   - waitUp — консультация через daemon mTLS API (client.WaitProxyUp из
//     main.go). НЕДОСТУПНОСТЬ API вердиктом не является — решают ssh-пробы
//     ниже;
//   - proxy0 — ssh `show interface Proxy0`, РЕШАЮЩИЙ: up = маршрут устройств
//     в туннель жив; down = гейт красный немедленно (socks-проба при этом
//     была бы ложной зелёной: LAN-socks :1080 не зависит от Proxy0);
//     missing = fallback-режим легитимен (компонент «Клиент прокси» не
//     докачался) — вердикт по egress; unknown (мусор транспорта) —
//     fail-closed, как verify NDM-стадии;
//   - probe — egress через роутерный socks5 (main.go даёт client.FetchExitIP),
//     РЕШАЮЩИЙ в fallback-режиме; 2 зелёных подряд, окно 4 попыток
//     (гейты от единичного флапа — те же константы, что у health-gate).
//
// Гейт НЕ откатывает конфиг (в отличие от subscribe-гейта: здесь нет семантики
// «прежний конфиг» — деплой целенаправленно ставил стек); провал = громкий
// вердикт + remedy, решение за оператором. Автотоггл пишет intent=up ПЕРЕД
// вербом (дисциплина toggleHandler: off-switch/momentum супервизора).

import (
	"fmt"
	"strings"
	"time"

	"kgate/internal/policy"
)

// DeployGateFailure — вердикт финального автогейта «НЕ ПРОЙДЕН»: стек
// установлен, туннель не подтверждён и после автотоггла. errors.As-различим
// в CLI — рендерит громкий итоговый блок с remedy.
type DeployGateFailure struct{ Err error }

func (e *DeployGateFailure) Error() string { return e.Err.Error() }
func (e *DeployGateFailure) Unwrap() error { return e.Err }

// gateToggleScript — автотоггл-ретрай: intent=up ДО верба (дисциплина
// toggleHandler — маршрутизатор интенций супервизора не обгоняется).
const gateToggleScript = `set -e
mkdir -p /opt/etc/kgate
echo up > /opt/etc/kgate/intent
ndmc -c "interface Proxy0 up"
echo gate-toggle-ok`

// gateProxy0Script — решающая проба состояния Proxy0.
const gateProxy0Script = `ndmc -c "show interface Proxy0"`

// parseProxy0GateState — вердикт по выводу show interface Proxy0:
// up | down | missing (fallback-режим) | unknown (мусор транспорта —
// fail-closed; «неубедительная проба» не считается ни up, ни missing —
// дисциплина presence-гейта NDM-стадии).
func parseProxy0GateState(out string) string {
	o := strings.ToLower(policy.StripANSI(out))
	switch {
	case proxy0Missing(o):
		return "missing"
	case strings.Contains(o, "state: up"):
		return "up"
	case strings.Contains(o, "state: down"):
		return "down"
	default:
		return "unknown"
	}
}

// gateStackProbeScript — вердикт «стек в принципе несёт туннель»: живой
// конфиг движка есть И sing-box жив. Промежуточные стадии staged-установки
// (files/config/ndm до первого services) и мёртвый ДО деплоя движок вердикта
// не получают — иначе честный partial-деплой умирал бы на чужом гейте
// (например `--only config` по этапам files→config→ndm→services).
// bracket-trick в grep — не матчить собственный sh (wave-1 C7).
const gateStackProbeScript = `if [ -f /opt/etc/sing-box/config.json ] && ps w | grep -q "[s]ing-box"; then echo "KGATE_STACK=up"; else echo "KGATE_STACK=down"; fi`

// stackRunnable — читает вердикт stack-пробы. Сбой транспорта НЕ скипает
// гейт (true): пробы гейта скажут своё — fail-closed.
func (r *Runner) stackRunnable() bool {
	out, err := r.ssh.run(gateStackProbeScript)
	if err != nil {
		return true
	}
	return strings.Contains(policy.StripANSI(out), "KGATE_STACK=up")
}

const (
	// GateBootWait — граница окна ожидания API демона ПЕРЕД skip-вердиктом
	// (v1.18.10, autogate-wait): подъём демона занимает десятки секунд, окно
	// ~30-60с покрывает штатный бут с запасом. Экспортная: прод-замыкание
	// daemonUp живёт в main.go, тесты сужают окно сеамами ниже.
	GateBootWait = 45 * time.Second
	// gateBootPollCap — потолок бэкоффа проб API (1s → 2s → 4s → cap).
	gateBootPollCap = 8 * time.Second
)

// Сеамы окна бута (паттерн gateProbePause): тесты ставят нулевую паузу и
// мгновенный дедлайн, прод — значения по умолчанию.
var (
	gateBootPause    = 1 * time.Second
	gateBootDeadline = GateBootWait
)

// waitDaemonBoot — окно ожидания API демона с бэкоффом (фикс поля 23.12:
// деплой 3 — connection refused к API в окне подъёма демона прочитан как
// staged/partial, гейт ГРОМКО пропущен, Proxy0 остался down до ручного
// toggle). true = API ожил (демон поднимается — skip-вердикт отменяется,
// гейт продолжает вердикт штатно); false = окно gateBootDeadline истекло,
// API так и не ожил (демона нет — staged/partial ДОКАЗАН).
func (r *Runner) waitDaemonBoot(daemonUp func() bool) bool {
	deadline := time.Now().Add(gateBootDeadline)
	pause := gateBootPause
	for attempt := 1; ; attempt++ {
		if daemonUp() {
			fmt.Printf("      daemon API: ожил (проба %d) — окно бута, а не staged\n", attempt)
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		fmt.Printf("      daemon API: недоступен (проба %d) — повтор через %v\n", attempt, pause)
		time.Sleep(pause)
		pause *= 2
		if pause > gateBootPollCap {
			pause = gateBootPollCap
		}
	}
}

// PostDeployGate — финальный автогейт деплоя. daemonUp/waitUp/probe —
// обязательные сеамы (прод-замыкания в main.go, моки в тестах; nil = отказ
// ДО действий — тихий пропуск гейта недопустим по построению). Skip без
// вердикта: стек не несёт туннель И API демона не ожил за окно бута
// (gateBootDeadline) — staged/partial ДОКАЗАН (движок мёртв ДО деплоя /
// установка до первого services), гейт пропускается ГРОМКО, не «зелёный».
// Стек не несёт туннель, но демон поднимается (API ожил в окне) — НЕ skip:
// гейт вердиктит штатно (waitUp даёт движку подняться, пробы решают).
func (r *Runner) PostDeployGate(daemonUp, waitUp, probe func() bool) error {
	if r.dry {
		fmt.Printf("  %s автогейт деплоя (dry-run: пробы пропущены)\n", r.mark(true))
		return nil
	}
	if daemonUp == nil || waitUp == nil || probe == nil {
		return fmt.Errorf("автогейт: сеамы daemonUp/waitUp/probe не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	if !r.stackRunnable() {
		fmt.Println("→ автогейт: движок не несёт туннель — проверяю окно бута демона (API, retry с бэкоффом)")
		if !r.waitDaemonBoot(daemonUp) {
			fmt.Printf("  %s автогейт: движок не несёт туннель и API демона не ожил за %v (нет живого конфига или sing-box не запущен — staged/partial-установка ДОКАЗАНА) — гейт пропущен ГРОМКО\n", r.warnMark(), gateBootDeadline)
			return nil
		}
		fmt.Println("  демон поднимается (API ожил в окне бута) — гейт вердиктит штатно, а не скипает")
	}
	fmt.Println("→ автогейт деплоя: жду демона и подъём туннеля (proxy0 up + egress жив)")
	raised := waitUp()
	if !raised {
		fmt.Printf("  %s демон не подтвердил подъём за %v (API недоступен или движок не поднялся) — решают пробы автогейта\n", r.warnMark(), GateWaitUpTimeout)
	}
	if r.gateAttempt(probe) {
		fmt.Println("  ✓ автогейт пройден: proxy0 up, egress жив — туннель подтверждён")
		return nil
	}
	// ОДИН автотоггл-ретрай (прецедент 23.12 21:48Z: ручной toggle on —
	// теперь автоматом, ровно один раз — шторм toggles недопустим)
	fmt.Printf("  %s автогейт: туннель не подтверждён — авто-toggle on (ретрай 1/1)\n", r.warnMark())
	if err := r.gateToggleOn(); err != nil {
		return &DeployGateFailure{fmt.Errorf("proxy0 не подтвердился, автотоггл не удался: %w; диагностика: kgate status, kgate verify, kgate logs; если супервизор не поднял — kgate toggle on вручную", err)}
	}
	if r.gateAttempt(probe) {
		fmt.Println("  ✓ автогейт пройден после авто-toggle (ретрай 1/1): proxy0 up, egress жив")
		return nil
	}
	return &DeployGateFailure{fmt.Errorf("туннель НЕ подтверждён и после автотоггла (proxy0 down/неубедителен или egress мёртв) — деплой завершён с ГРОМКИМ FAIL; intent=up записан, супервизор уважает его; диагностика: kgate status, kgate verify, kgate logs; при необходимости kgate toggle on вручную")}
}

// gateAttempt — одна попытка вердикта: Proxy0 (ssh, решающий) + egress
// (socks-окно, решающее в fallback / подтверждающее в штатном).
func (r *Runner) gateAttempt(probe func() bool) bool {
	out, err := r.ssh.run(gateProxy0Script)
	if err != nil {
		fmt.Printf("      proxy0: проба не прошла по транспорту (%v)\n", err)
		return false
	}
	switch parseProxy0GateState(out) {
	case "up":
		fmt.Println("      proxy0: state: up")
	case "missing":
		fmt.Printf("      proxy0: %s интерфейс отсутствует (fallback-режим легитимен) — вердикт по egress-пробе\n", r.warnMark())
	case "down":
		fmt.Println("      proxy0: state: down")
		return false
	default:
		fmt.Printf("      proxy0: неубедительный ответ ndm (%q) — fail-closed\n", strings.TrimSpace(firstLine(out)))
		return false
	}
	return r.gateEgress(probe)
}

// gateEgress — окно egress-проб (зеркало PostSwapHealthGate: 2 зелёных
// подряд от единичного флапа, окно gateProbeAttempts, пауза gateProbePause).
func (r *Runner) gateEgress(probe func() bool) bool {
	greens := 0
	for attempt := 1; attempt <= gateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		if probe() {
			greens++
			if greens >= gateGreenStreak {
				return true
			}
			continue
		}
		greens = 0
		fmt.Printf("      проба egress %d/%d: не отвечает — повтор через %v\n", attempt, gateProbeAttempts, gateProbePause)
	}
	fmt.Printf("  %s egress-проба не дала %d зелёных подряд за %d попыток\n", r.warnMark(), gateGreenStreak, gateProbeAttempts)
	return false
}

// gateToggleOn — автотоггл-ретрай: intent=up ДО верба, шаг с честным
// счётчиком failures (провал транспорта = красная строка деплоя).
func (r *Runner) gateToggleOn() error {
	return r.stepErr("автотоггл: intent=up + interface Proxy0 up", gateToggleScript)
}
