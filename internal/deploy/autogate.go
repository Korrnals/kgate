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
//   - proxy0 — ssh PTY `show interface Proxy0` (show-чтение идёт через
//     ptyRun — контракт ssh.go), РЕШАЮЩИЙ: up = маршрут устройств в туннель
//     жив; down = гейт красный немедленно (socks-проба при этом была бы
//     ложной зелёной: LAN-socks :1080 не зависит от Proxy0);
//     missing = fallback-режим легитимен (компонент «Клиент прокси» не
//     докачался) — вердикт по egress; неубедительное ЧТЕНИЕ (empty/garbage,
//     поле 23.12) с v1.19.x — НЕ down: bounded-ретрай свежими PTY-сессиями,
//     затем финальная сверка по egress, вердикт ГРОМКИЙ и с атрибуцией
//     причины (fail-closed сохранён: зелёный egress-стрик обязателен);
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

	"kgate/internal/osc"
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

// gateReadRetries — потолок ПОВТОРОВ proxy0-пробы на неубедительное чтение
// (task:pty-robust-v119x). Каждая попытка — ssh.exec открывает НОВУЮ сессию
// (fresh session), т.е. свежий PTY-рендер на роутере; мутаций нет — верб
// только show. var — сеам тестов (0 отключает ретраи).
var gateReadRetries = 2

// parseProxy0GateState — вердикт по выводу show interface Proxy0:
// up | down | missing (fallback-режим) | unknown (не распознано — см.
// gateReadQuality: с v1.19.x это НЕ автотомждественно «down»).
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

// gateReadQuality — класс качества ЧТЕНИЯ (отдельно от СОСТОЯНИЯ — поле
// 23.12: повреждённый PTY-рендер «\x00\x00…priority: 1200» укладывался в
// один bucket с реальным down, гейт врал причиной). ok — парсируемый ответ
// (up/down/missing); empty — ноль значимых байт; garbage — control-мусор
// или обрывок без структуры; transport — сам ssh-вызов упал.
func gateReadQuality(out string, err error) string {
	if err != nil {
		return "transport"
	}
	scrubbed := policy.StripANSI(out)
	for i := 0; i < len(scrubbed); i++ {
		if b := scrubbed[i]; (b < 0x20 && b != '\t' && b != '\n') || b == 0x7f {
			return "garbage"
		}
	}
	if strings.TrimSpace(scrubbed) == "" {
		return "empty"
	}
	if parseProxy0GateState(out) != "unknown" {
		return "ok"
	}
	return "garbage"
}

// gateProxy0Read — решающая проба с bounded-ретраем: empty/garbage →
// свежая PTY-сессия (ssh.exec пересоздаёт session), до gateReadRetries
// повторов. ok/transport возвращаются сразу. Возвращает (state, quality,
// attempts). ВНИМАНИЕ: transport-ошибка не ретраится здесь — ssh.exec
// уже переподключается ретраем внутри (stale connection), повтор сверху
// добавил бы только шум в журнале скриптов.
func (r *Runner) gateProxy0Read() (string, string, int) {
	state, quality := "unknown", "empty"
	for attempt := range 1 + gateReadRetries {
		if attempt > 0 {
			time.Sleep(gateProbePause)
		}
		out, err := r.ssh.ptyRun(gateProxy0Script)
		quality = gateReadQuality(out, err)
		switch quality {
		case "ok":
			return parseProxy0GateState(out), quality, attempt + 1
		case "transport":
			fmt.Printf("      proxy0: проба не прошла по транспорту (%v)\n", err)
			return "unknown", quality, attempt + 1
		}
		state = "unknown"
	}
	return state, quality, 1 + gateReadRetries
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
	// OSC PV-оси (фаза-1 К2, osc_deploy.go): при снятом HS финальный вердикт
	// = proxy0+egress И оси dns-in/ndnproxy/биндинги-vs-HS/ndm (boot-tolerant
	// то же окно). osc.taken=false (dry/--yes-эскейп) — прежняя механика
	// байт-в-байт (защита ослаблена честно, TL §8.4).
	first := r.gateAttempt(probe)
	if first.pass {
		if r.osc.taken {
			// API-first проба живости демона (osc_deploy.go, полевой дефект №4
			// 27.12): окно осей открывается только после зелёной пробы mTLS API;
			// оба бюджета пробы исчерпаны — законный fail-closed (оси «не
			// выполнялись», вердикт по матрице было/стало, путь отката прежний).
			if r.oscAxesFn != nil && !r.waitOscAxesAPI(daemonUp) {
				return r.oscAxesNotReadyVerdict("proxy0 up и egress жив, но API демона не ожил за оба бюджета API-first пробы — окно осей не открывалось")
			}
			if ok, res := r.oscGateAxes(); ok {
				r.markOSCGreen(res)
			} else {
				// оси красные при зелёном proxy0+egress: автотоггл dns/биндинги
				// не чинит — сразу OSC-вердикт (откат по стадиям / keep)
				return r.OscPostGateVerdict("proxy0 up и egress жив, но оси OSC красные (dns-in/ndnproxy/биндинги/ndm)", true, res)
			}
		}
		if first.state == "unknown" {
			fmt.Printf("  %s автогейт ПРОЙДЕН по финальной сверке с egress: собственное чтение Proxy0 недостоверно (класс %s) — класс ndm-PTY-флака, зафиксирован в вердикте\n", r.warnMark(), first.quality)
		}
		fmt.Println("  ✓ автогейт пройден: proxy0 up, egress жив — туннель подтверждён")
		return nil
	}
	// ОДИН автотоггл-ретрай (прецедент 23.12 21:48Z: ручной toggle on —
	// теперь автоматом, ровно один раз — шторм toggles недопустим)
	fmt.Printf("  %s автогейт: туннель не подтверждён — авто-toggle on (ретрай 1/1)\n", r.warnMark())
	if err := r.gateToggleOn(); err != nil {
		if r.osc.taken {
			return r.OscPostGateVerdict(fmt.Sprintf("туннель не подтверждён, автотоггл не удался (%v)", err), false, osc.VerifyResult{})
		}
		return &DeployGateFailure{fmt.Errorf("proxy0 не подтвердился, автотоггл не удался: %w; диагностика: kgate status, kgate verify, kgate logs; если супервизор не поднял — kgate toggle on вручную", err)}
	}
	second := r.gateAttempt(probe)
	if second.pass {
		if r.osc.taken {
			// API-first проба и в retry-ветке (тот же полевой дефект №4 27.12)
			if r.oscAxesFn != nil && !r.waitOscAxesAPI(daemonUp) {
				return r.oscAxesNotReadyVerdict("proxy0 up и egress жив после автотоггла, но API демона не ожил за оба бюджета API-first пробы — окно осей не открывалось")
			}
			if ok, res := r.oscGateAxes(); ok {
				r.markOSCGreen(res)
			} else {
				return r.OscPostGateVerdict("proxy0 up и egress жив после автотоггла, но оси OSC красные (dns-in/ndnproxy/биндинги/ndm)", true, res)
			}
		}
		if second.state == "unknown" {
			fmt.Printf("  %s автогейт пройден после авто-toggle по сверке с egress: чтение Proxy0 по-прежнему недостоверно (класс %s)\n", r.warnMark(), second.quality)
		} else {
			fmt.Println("  ✓ автогейт пройден после авто-toggle (ретрай 1/1): proxy0 up, egress жив")
		}
		return nil
	}
	// OSC-вердикт при снятом HS: зелёная база → откат по стадиям §2, красная
	// база → громкий keep (OSC-6). Без HS (эскейп) — прежние громкие тексты.
	if r.osc.taken {
		return r.OscPostGateVerdict("туннель НЕ подтверждён и после автотоггла (proxy0/egress красные)", false, osc.VerifyResult{})
	}
	// ГРОМКИЙ FAIL с честной атрибуцией причины (task:pty-robust-v119x):
	// «неубедительное чтение» больше не подписывается как «proxy0 down» —
	// оператор видит, чем именно не подтверждён туннель.
	if first.state == "down" || second.state == "down" {
		return &DeployGateFailure{fmt.Errorf("туннель НЕ подтверждён и после автотоггла: proxy0 прочитан down (класс чтения ok), egress мёртв — деплой завершён с ГРОМКИМ FAIL; intent=up записан, супервизор уважает его; диагностика: kgate status, kgate verify, kgate logs; при необходимости kgate toggle on вручную")}
	}
	return &DeployGateFailure{fmt.Errorf("туннель НЕ подтверждён и после автотоггла: состояние Proxy0 не прочитано достоверно (класс %s после %d свежих PTY-сессий) И egress мёртв — ЭТО НЕ «proxy0 down»: неубедительное чтение, вероятен флаг ndm-PTY (сверь pty_open/pty_total в kgate status); деплой завершён с ГРОМКИМ FAIL; intent=up записан, супервизор уважает его; диагностика: kgate status, kgate verify, kgate logs; при необходимости kgate toggle on вручную",
		second.quality, second.attempts)}
}

// gateOutcome — результат раунда гейта: вердикт + разделённые СОСТОЯНИЕ и
// класс ЧТЕНИЯ (field 23.12: корзина «unknown=down» лгала причиной).
type gateOutcome struct {
	pass     bool
	state    string // up | down | missing | unknown
	quality  string // ok | empty | garbage | transport
	attempts int
}

// gateAttempt — одна попытка вердикта: Proxy0 (ssh PTY, решающий при
// достоверном чтении) + egress (socks-окно, решающий в fallback /
// подтверждающий в штатном). down = красный немедленно; неубедительное
// чтение = финальная сверка по egress (loud-но-accurate, fail-closed по
// egress-стрику).
func (r *Runner) gateAttempt(probe func() bool) gateOutcome {
	state, quality, attempts := r.gateProxy0Read()
	switch state {
	case "up":
		fmt.Println("      proxy0: state: up")
	case "missing":
		fmt.Printf("      proxy0: %s интерфейс отсутствует (fallback-режим легитимен) — вердикт по egress-пробе\n", r.warnMark())
	case "down":
		fmt.Println("      proxy0: state: down")
		return gateOutcome{state: state, quality: quality, attempts: attempts}
	default:
		fmt.Printf("      proxy0: %s надёжное чтение не получено (класс %s после %d свежих PTY-сессий) — не считаю down, вердикт по финальной сверке с egress\n", r.warnMark(), quality, attempts)
	}
	return gateOutcome{pass: r.gateEgress(probe), state: state, quality: quality, attempts: attempts}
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
