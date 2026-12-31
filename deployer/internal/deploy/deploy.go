// Package deploy pushes kgate and the VPN stack to the router over ssh.
// Every stage reports itself to the console with a colored ✓/✗ mark and
// duration (plain text when stdout is not a terminal or NO_COLOR is set).
package deploy

import (
	"bufio"
	"io"
	"net"
	"path/filepath"

	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kgate/internal/bindings"
	"kgate/internal/certs"
	"kgate/internal/model"
	"kgate/internal/opwindow"
	"kgate/internal/osc"
	"kgate/internal/policy"
	"kgate/internal/subscribe"

	"golang.org/x/term"
)

// Payload объявлен в deploy_stub.go (по умолчанию: 45B заглушка) и
// deploy_real.go (-tags kgate_real_payload: реальный payload из payload.tgz).

// payloadIsPlaceholder reports the embedded 45-byte stub committed for fresh
// checkouts: deploying it would unpack nothing and wipe nothing, but the
// stack would be left broken — refuse loudly instead.
func payloadIsPlaceholder() bool { return len(Payload) < 1<<20 }

// transport — ssh-поверхность Runner: seam для тестов стадий (каскад-2).
// Мок подменяет ТОЛЬКО транспорт; консольная механика step/upload и счётчик
// failures остаются продовыми — тесты проверяют честность самой механики.
// Прод — *sshRunner.
type transport interface {
	run(script string) (string, error)
	ptyRun(script string) (string, error)
	upload(data []byte, remoteCmd string) error
}

type Runner struct {
	c        *model.Config
	dry      bool
	color    bool
	ssh      transport
	failures int

	// policy-drift-diff (S2): разрешение дрейф-строк стадии Policies.
	// resolution — bulk-решение из CLI-флагов (0 = интерактивно); autoYes —
	// --yes (скрипт, вопросы невозможны → keep-user); stdin/stdinTTY/
	// stdinScanner — источник построчных ответов (тестовый шов SetPolicyStdin);
	// cfgPath — путь kgate.yaml на ноутбуке (adopt-правка через yaml.Node).
	resolution   PolicyResolution
	autoYes      bool
	stdin        io.Reader
	stdinTTY     bool
	stdinScanner *bufio.Scanner
	cfgPath      string

	// purgeFresh — E3-A (волна E, поле 28.12): post-purge маркер прочитан
	// свежим при НЕизвестном baseline (стадия Policies). Дефолт авторазрешения
	// дрейфа вне tty — не keep, а реставрация декларации (пустое живое после
	// purge = разрушенное состояние, а не руки владельца); в tty — Enter =
	// [r]евернуть с громким баннером. Bulk-флаги перекрывают маркер (воля
	// оператора старше). Живёт одну стадию: Policies читает/снимает маркер
	// read-once (см. purge.go).
	purgeFresh bool

	// deployEpochStamped — штамп deploy.epoch реально записан на роутере этим
	// прогоном (Services полного деплоя или ApplyConfigWithGate subscribe):
	// по нему ClearDeployEpoch снимает маркер FINALLY по любому вердикту
	// (v1.19.0 leg-1, архком п.3b clear-on-done). Не записан (dry-run,
	// отмена до stamping, --only без services) — снятие не нужно.
	deployEpochStamped bool

	// routerCfg — кэш чтения роутерного kgate.yaml (v1.19.2 D1b): один cat
	// на прогон обслуживает merge ru_exit, merge policies и стадию Policies
	// (конвейер деплоя не пересобирает yaml между стадиями).
	routerCfg     *model.Config
	routerCfgErr  error
	routerCfgRead bool
	// routerCfgRaw — сырой текст роутерного yaml из того же чтения (E4-F4:
	// loud diff-at-apply сравнивает НЕ парсенную моделью, а БЛОК В БЛОК
	// исходного файла — модель знает секции, владелец мог оставить и своё).
	routerCfgRaw []byte

	// payloadSel — ветка embed-payload, выбранная под arch цели на
	// preflight/reinstall g3b (L6, v1.19.8; payload_select.go). nil —
	// селекция не выполнялась (dry, тестовые пути без пробы) → основной
	// слот Payload. Только та ветка, что прошла ELF-гейт H6, уезжает
	// в Files()/staging/engine-pin.
	payloadSel []byte

	// SkipPayloadGate — H10 (полевой инцидент 31.12): flows, которые НИКОГДА
	// не передают payload на роутер (destroy/purge — только снятие стека),
	// не платят гейт «arch цели vs встроенный payload» в Preflight. L6/H6
	// задуман стражем ПЕРЕДАЧИ (громкий отказ до первой мутации, уезжающей
	// стек); на несъёмных потоках он блокировал удаление битым/чужим embed —
	// purge не должен требовать живого payload. Transfer-пути (deploy stages,
	// reinstall) флаг НЕ ставят: их сверка остаётся в силе.
	SkipPayloadGate bool

	// OSC деплоя (фаза-1 К2, osc_deploy.go): pre-HS (ssh-снапшот) + сеам осей
	// финального PV + конверт вердикта. osc.taken=false (dry/--yes-эскейп) —
	// поверхности честно пропускаются громко (TL §8.4).
	osc                oscState
	oscAxesFn          OscAxesFn
	oscDaemonUpF       func() bool                 // API-first проба живости демона (дефект #4 27.12): pre-оси OscPreSnapshot; пост-окно берёт тот же сеам параметром
	oscEgressProbeF    func() bool                 // повторная проба egress (самоверификация отката, D-5)
	oscEgressClassifyF func() (EgressPath, string) // классификация пути egress: tunnel|direct|dead (К7-A)
	stackHealthProbeF  func() StackHealth          // проба ПОЛНОГО стека после отката (К7-A)
	lastOSC            *osc.Envelope
}

func New(c *model.Config, dry bool) *Runner {
	// stdinTTY детектится один раз при конструкторе: разрушать интерактивный
	// режим посреди деплоя нельзя, а переключать stdin в процессе — тоже.
	// term.IsTerminal вместо os.ModeCharDevice (ревью P3-1): /dev/null в cron —
	// ТОЖЕ character device, деплой по расписанию ошибочно включал бы
	// интерактивный режим дрейф-вопросов; x/term уже в go.mod (ssh-транспорт).
	tty := term.IsTerminal(int(os.Stdin.Fd()))
	return &Runner{c: c, dry: dry, color: useColor(), ssh: newSSHRunner(c), stdin: os.Stdin, stdinTTY: tty}
}

// Failures returns the number of failed steps so far.
func (r *Runner) Failures() int { return r.failures }

// ---- console UX ----

func useColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (r *Runner) mark(ok bool) string {
	if !r.color {
		if ok {
			return "[OK]"
		}
		return "[FAIL]"
	}
	if ok {
		return "\033[32m✓\033[0m"
	}
	return "\033[31m✗\033[0m"
}

// warnMark — нейтральный маркер легитимного предупреждения (волна 2 P3):
// строка presence-гейта (Proxy0 missing → fallback) не является ни успехом
// ([OK] прежде вводил в заблуждение), ни провалом — failures не растёт.
func (r *Runner) warnMark() string {
	if !r.color {
		return "[WARN]"
	}
	return "\033[33m[WARN]\033[0m"
}

// step runs a named script, printing a colored ✓/✗ line with duration; on
// failure the script output is indented under the mark and failures counter
// grows.
func (r *Runner) step(name, script string) string {
	return r.stepBudget(name, script, 0)
}

// stepBudget — тот же консольный рендер step (mark/длительность/failures++/
// printStepEcho), но не-PTY вызов транспорта идёт с СВОИМ бюджетом
// (W9 design P2-3, контракт C12 рукопожатия): budget>0 и транспорт знает
// runWithBudget — шаг под ним, floor stepExecBudget его НЕ рубит; budget<=0 —
// plain run (floor внутри exec, семантика step без изменений). Фоллбэк на
// plain run — для фиков транспорта без шва (тот же паттерн, что ndmCall;
// hang-семантика на таком фике проверяется его blockRun).
func (r *Runner) stepBudget(name, script string, budget time.Duration) string {
	if r.dry {
		fmt.Printf("  %s %s (dry-run, скрипт пропущен)\n", r.mark(true), name)
		return ""
	}
	t0 := time.Now()
	out, err := r.runTransport(script, budget)
	d := time.Since(t0).Round(100 * time.Millisecond)
	if err != nil {
		r.failures++
		fmt.Printf("  %s %s (%v)\n", r.mark(false), name, d)
	} else {
		fmt.Printf("  %s %s (%v)\n", r.mark(true), name, d)
	}
	// вывод скрипта виден и на успехе (с отступом): version-evidence,
	// S99 status — зелёная галочка должна быть объяснима из консоли.
	// N3 (security, каскад-Е C4): эх идёт через printStepEcho — control
	// bytes роутера (ESC/OSC/BEL/CR из head -n 1 пина / head -n 2 чужого
	// `sing-box version`, threat-класс S1) в терминал не печатаются.
	printStepEcho(out)
	return out
}

// upload transfers data with the same step reporting; fatal failures abort.
func (r *Runner) upload(data []byte, remoteCmd, name string) {
	if r.dry {
		fmt.Printf("  %s %s (dry-run, %d байт не передаются)\n", r.mark(true), name, len(data))
		return
	}
	t0 := time.Now()
	err := r.ssh.upload(data, remoteCmd)
	d := time.Since(t0).Round(100 * time.Millisecond)
	if err != nil {
		r.failures++
		fmt.Printf("  %s %s (%v): %v\n", r.mark(false), name, d, err)
		return
	}
	fmt.Printf("  %s %s — %d байт (%v)\n", r.mark(true), name, len(data), d)
}

// fatal prints a red abort line and exits — used for pre-flight blockers
// where continuing would leave the router half-configured.
// deployExitFn — сеам финального выхода fatal (фикс-волна 5C design P2-2):
// прод — os.Exit(1); тест подменяет panic-сентинелом и доказывает честное
// «отказан ДО первой мутации» (0 удалённых скриптов в журнале), не убивая
// процесс теста.
var deployExitFn = os.Exit

func (r *Runner) fatal(msg string) {
	fmt.Printf("  %s %s\n", r.mark(false), msg)
	deployExitFn(1)
}

// DestroyPlan renders what Destroy will do — printed for confirmation.
func DestroyPlan(c *model.Config) string {
	pins := c.ServerIP
	if pins == "" {
		pins = "—"
	}
	return fmt.Sprintf(`Действия на роутере %s:
  - остановить S99kgate (Proxy0 опустится — дом пойдёт напрямую)
  - opkg remove kgate, если стек ставился пакетом (снимет и sing-box)
  - удалить файлы: /opt/sbin/{kgate,sing-box}, /opt/etc/{kgate,sing-box},
    init-скрипт, ndm-commands.sh, логи
  - ndm: снять route-pin'ы (%s, 77.88.8.8) и name-server 77.88.8.8
  - ndm: снять декларированные в kgate.yaml policies-привязки
    (сегменты и устройства, секция policies)
  - ndm: снять декларированные dns-записи (секция dns.hosts)
  - ndm: ПОЛНОСТЬЮ удалить интерфейс Proxy0 и политики-сценарии
    (v2: VPN, NO-VPN; legacy v1: VPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN)
  - проверить, что следов kgate в running-config не осталось
Останется: sshd и Entware; клиентские файлы на ноутбуке
(~/.kgate, ~/.local/bin/kgate).`, c.Host, pins)
}

// serverIPOrFatal validates ServerIP before it is interpolated into root-shell
// scripts (ndmc and destroy verbs, wave-1 B3): a non-IP string (hostname,
// shell metachars) would be interpreted by the remote sh as root. Fatal —
// конфигурация-ошибка, до ssh.
func (r *Runner) serverIPOrFatal() string {
	if r.c.ServerIP != "" && net.ParseIP(r.c.ServerIP) == nil { // пустой = легаси-деградация (как раньше), битый = отказ до ssh
		r.fatal(fmt.Sprintf("конфиг: server_ip %q — не валидный IP (net.ParseIP); деплой/destroy отменён до ssh", r.c.ServerIP))
	}
	return r.c.ServerIP
}

// ---- deploy stages ----

// NDM-стадия харденинг (hotfix3 P2, два полевых деплоя 20.12 умерли
// одинаково): ndmc в D-state ~10 мин на show-вербах, CLI-канал 12+ мин
// 0 байт 0% CPU БЕЗ таймаута — вечное молчание вместо честного отказа.
// Дисциплина: per-call watchdog на каждом ndmc-шаге стадии (ответил = как
// прежде; завис >бюджета = громкая строка «ndmc не ответил за Ns — ретрай
// k/3», идемпотентный прогон повторяется); исчерпаны попытки = финальный
// fail-loud «ndm-стадия не пройдена — деплой прерван, движок не тронут»
// (r.fatal: продолжать на полуприменённом ndm = полурастворённый роутер).
// Бюджеты: ndmc под клином отвечает ~10 мин на ВЫЗОВ или не отвечает
// никогда (поле 20.12: D-state 17:54–18:08Z сам рассосался, CLI не ожил) —
// «медленный, но живой» ndmc отвечает секундами, поэтому per-call порог
// ~60–90s отделяет клин от жизни без cry-wolf. Бюджет скрипта
// ndm-commands.sh — агрегат (сотни ndmc-вызовов; шторм замедляет каждый):
// 600s хватает живому, клин-скрипт никогда не финиширует — отсечётся.
// Обновлено W7 design F-1: зависший не-PTY вызов больше НЕ вечен — exec-шов
// транспорта сам рвёт его по бюджету (сессия+клиент закрываются, транспорт
// помечается ядовитым, следующий шаг переподключается). Обновлено W8 design
// D1 (C12, бюджет-рукопожатие): лик ndmOnce-контуров ограничен НЕ
// min(budget, stepExecBudget), а СВОИМ бюджетом вызова: exec получает
// budget+execBudgetGrace (runWithBudget), caller-таймер ndmOnce выигрывает
// гонку, вердикт hung достижим, и фатал-лестница 3×budget жива (прежде при
// stepExecBudget 300s < ndmScriptBudget 600s транспорт возвращал ошибку на
// 300s, ndmOnce видел не hung, ndmStep глотал ошибку (failures++, nil), и
// полураспаренный NDM проезжал дальше). Остаточное ограничение (осознано):
// удалённый sh может доживать параллельно ретраю на роутере (клиентский close
// не убивает процесс-потомок гарантированно); ndm-verbs идемпотентны и
// ndm-core сериализует запись конфига — параллельный прогон безопасен по
// контракту скрипта («идемпотентным прогоном»).
const (
	ndmcAttempts = 3
	// ndmStageFailMsg — финальная fail-loud строка NDM-стадии (пин тестом).
	ndmStageFailMsg = "ndm-стадия не пройдена — деплой прерван, движок не тронут"
	// ndmcPtyCallTimeout — per-call watchdog pty-чтений ndmc (ssh.exec):
	// show-верб в D-state не отвечает вечно — попытка рвётся по sess.Close,
	// ретрай-цикл readState(Validated) отрабатывает как на обычной ошибке
	// (3 попытки, бэкофф 2s/4s).
	ndmcPtyCallTimeout = 75 * time.Second
	// бюджеты шагов NDM-стадии (см. блок выше).
	ndmScriptBudget = 600 * time.Second // ndm-commands.sh (сотни вызовов)
	ndmProbeBudget  = 90 * time.Second  // проба Proxy0 (1 вызов)
	ndmVerifyBudget = 120 * time.Second // verify standby (show ip route)
	ndmCompBudget   = 300 * time.Second // components check/install/commit (3 вызова)
	ndmSaveBudget   = 90 * time.Second  // system configuration save (1 вызов)
)

// opkgStepBudget — собственный бюджет opkg-шагов (W9 design P2-3, сайт
// второй добавлен W10 design F-1): легитимно долгоживущих НЕ-PTY шагов вне
// ndm-контура ДВА — opkg-зависимости стадии Files() (opkgDepsStep) и prereq
// канала setup-ревизии (channelPrereqStep → kgateChannelPrereqScript,
// `test -x sshd || opkg update && opkg install openssh-server`), оба идут под
// этим же бюджетом через один seam (runBudgetSeam/stepBudget) —
// `opkg update` + установка iptables/openssh-server зависят от WAN: на
// 3G/satellite-линках (полевой класс подключений kgate, preparation.md)
// докачка списков пакетов и тел — штатные десятки минут, на ethernet —
// секунды-минуты. Floor stepExecBudget (300s) рубил их красной строкой
// шага, не отличая медленный линк от клина — ровно тот же класс, что C12
// снял для ndm-пути рукопожатием. 1800s (30 мин): покрывает худший
// поддерживаемый линк с запасом; дальше — клин/мёртвый DNS, который и
// floor не лечил. Grace не нужен: своего caller-таймера у шага нет,
// транспортный watchdog = бюджет (runTransport → runWithBudget). Полевой
// замер 3G/satellite — кандидат тест.2 (tc-netem-пробник не в счёт).
// const (по брифу): тесты пинят и бюджет, и скрипт — значение в одном
// месте, без дубля 1800 в ассерте.
const opkgStepBudget = 1800 * time.Second

// opkgDepsScript — скрипт opkg-зависимостей (извлечён из строки Files():
// пин формата head -n + behavioral-тест бюджета шага). head -n 2 — W9 P3-3
// (портативность, KGATE/P15-класс закрыт на этом сайте).
const opkgDepsScript = `opkg update >/dev/null 2>&1; for p in iptables openssh-server; do opkg list-installed | grep -q "^$p " || opkg install $p; done; opkg list-installed | grep -E "^(iptables|openssh-server) " | head -n 2`

// opkgDepsStep — стадия Files(): opkg-зависимости под СВОИМ бюджетом
// (см. opkgStepBudget). step-семантика без изменений: красная строка при
// превышении, failures++, деплой продолжается (зависимости best-effort —
// iptables/openssh уже стоят на штатном Entware в большинстве прогонов).
func (r *Runner) opkgDepsStep() {
	r.stepBudget("opkg-зависимости (iptables, openssh-server)", opkgDepsScript, opkgStepBudget)
}

// ndmStep — шаг NDM-стадии с per-call watchdog и ретраем на зависание.
// Консольная механика продовая (mark/длительность/вывод/счётчик failures —
// зеркало r.step); отличие: зависание дольше budget НЕ молчит вечно, а
// громко ретраится (ndmcAttempts) и в итоге возвращает ошибку — вызывающий
// (NDM) роняет деплой r.fatal с ndmStageFailMsg. Ошибка транспорта/rc
// НЕ ретраится (продовая семантика step: failures++ и вывод).
func (r *Runner) ndmStep(label, script string, budget time.Duration) (string, error) {
	if r.dry {
		fmt.Printf("  %s %s (dry-run, скрипт пропущен)\n", r.mark(true), label)
		return "", nil
	}
	for attempt := 1; attempt <= ndmcAttempts; attempt++ {
		t0 := time.Now()
		out, err, hung := r.ndmOnce(script, budget)
		if hung {
			if attempt < ndmcAttempts {
				fmt.Printf("  %s %s: ndmc не ответил за %v — ретрай %d/%d\n", r.warnMark(), label, budget, attempt, ndmcAttempts)
				// W8 design D1: между попытками лестницы — свежий транспорт.
				// kill-таймер предыдущей попытки (budget+grace) стреляет
				// посредине следующей; на общем клиенте он убил бы её
				// транспортной ошибкой, которую step-семантика проглотила бы
				// — лестница снова мертва. На разрыве висящая горутина
				// разморажается немедленно.
				r.ndmDiscardTransport()
				continue
			}
			r.failures++
			fmt.Printf("  %s %s: ndmc не ответил за %v ×%d попыток\n", r.mark(false), label, budget, ndmcAttempts)
			return "", fmt.Errorf("ndmc не ответил за %v ×%d попыток (%s)", budget, ndmcAttempts, label)
		}
		d := time.Since(t0).Round(100 * time.Millisecond)
		if err != nil {
			r.failures++
		}
		fmt.Printf("  %s %s (%v)\n", r.mark(err == nil), label, d)
		printStepEcho(out)
		return out, nil
	}
	return "", nil // недостижимо: цикл всегда завершается return
}

// ndmOnce — одна попытка ndmc-скрипта под per-call watchdog (тело ndmStep,
// тот же goroutine+select): возвращает вывод, транспортную/rc ошибку либо
// hung-сигнал (бюджет истёк). failures/консоль НЕ трогает: вердикт рисует
// вызывающий (ndmStep — step-семантика, ndmVerifyStandby — окно материализации
// E3-B). W8 design D1: горутина транспорта ЕДИНСТВЕННАЯ (нижний ndmCall), а
// её exec-таймер = budget+execBudgetGrace — caller-таймер здесь выигрывает
// гонку, и зависание даёт hung, а не проглоченную step-семантикой ошибку
// (бюджет-рукопожатие; прежде при stepExecBudget < budget hung был недостижим).
func (r *Runner) ndmOnce(script string, budget time.Duration) (out string, err error, hung bool) {
	type call struct {
		out string
		err error
	}
	// Seam-чтение — на ГОРУТИНЕ ВЫЗЫВАЮЩЕГО (W8, -race поймал wavee_c12):
	// горутина транспорта переживает hung-вердикт, и глобалы (execBudgetGrace)
	// после её запуска читаться не должны — иначе восстановление шва в
	// t.Cleanup конкурентно с ней. Внутри горутины — только локалы.
	// Фоллбэк для фиков без per-call бюджета: r.ssh.run; execBudget —
	// локальная константа вызова (seam читается ДО спавна горуты).
	execBudget := budget + execBudgetGrace
	ch := make(chan call, 1)
	go func() {
		o, e := r.ndmCall(script, execBudget)
		ch <- call{o, e}
	}()
	select {
	case res := <-ch:
		return res.out, res.err, false
	case <-time.After(budget):
		return "", nil, true
	}
}

// ndmCall — транспортный вызов ndm-пути с бюджетом шага (W8 design D1):
// ssh-транспорт гонит не-PTY exec под execBudget (= caller budget +
// execBudgetGrace, сумма считается в ndmOnce); глобальный stepExecBudget для
// него — только floor безбюджетных вызовов. Фолбэк на plain run — для
// тестовых фиков транспорта, не знающих про per-call бюджет (их blockRun и
// так висит до конца теста, hung-семантика проверяется именно на них).
// Статический инвариант пинов TestStepBudgetInvariant_C12: ndm-путь не
// ходит в r.ssh.run напрямую.
func (r *Runner) ndmCall(script string, execBudget time.Duration) (string, error) {
	if bt, ok := r.ssh.(budgetRun); ok {
		return bt.runWithBudget(script, execBudget)
	}
	return r.ssh.run(script)
}

// ---- именованные optional-швы бюджетного контура (фикс-волна W10 quality
// П2-2/П3: вместо четырёх анонимных литералов в ndmCall/runTransport/
// ndmDiscardTransport/assert — контракт шва в одном месте, компилятор
// сверяет) ----

// budgetRun — половина шва per-call бюджета (transport-носители, знающие
// runWithBudget); фоллбек на plain run для фиков без неё — легален (см.
// контракт C12 в ssh.go).
type budgetRun interface {
	runWithBudget(script string, budget time.Duration) (string, error)
}

// budgetDiscard — половина шва смены транспорта (ndm-лестница W8 design D1).
type budgetDiscard interface {
	discardTransport()
}

// budgetTransport — ПОЛНЫЙ бюджетный контур прод-транспорта; компиляционный
// assert ниже держит обе половины на sshRunner. Рефакторинг ssh.go
// (переименование/смена сигнатуры runWithBudget или discardTransport) без
// assert'а молча превращает type-assert'ы ndmCall/ndmDiscardTransport/
// runTransport в вечный no-op — лестница C12 деградирует до «r.ssh.run +
// floor» (hung недостижим, kill-таймер прошлой попытки задалбливает
// следующую), и ловить это пришлось бы полевой регрессией вместо сборки
// (W9 security P3-2; именование — W10 quality П2-2, семантика сайтов
// сохранена по-половинно: называемые assertion'ами половины НЕ сливаются в
// одну, иначе фики вроде c13BudgetProbe (runWithBudget без discardTransport)
// легально деградировали бы в plain run — пины C13 краснели бы не за дефект).
type budgetTransport interface {
	budgetRun
	budgetDiscard
}

// Компиляционный assert (W9 security P3-2; имя-шов — W10 quality П2-2):
// прод-транспорт ОБЯЗАН нести оба optional-шва бюджетного контура.
var _ budgetTransport = (*sshRunner)(nil)

// runTransport — вызов не-PTY транспорта с опциональным per-call бюджетом
// (шов stepBudget; W9 design P2-3). budget<=0 или фик без runWithBudget —
// plain run (floor stepExecBudget внутри exec; см. контракт C12, ssh.go).
func (r *Runner) runTransport(script string, budget time.Duration) (string, error) {
	return runBudgetSeam(r.ssh, script, budget)
}

// runBudgetSeam — общая фоллбек-логика бюджетного шва (фикс-волна W10
// design F-1): Runner.runTransport (путь stepBudget, Files() и пр.) и путь
// setup-ревизии (channelPrereqStep — Runner там нет, есть setupRun.runner)
// гоняют через неё, чтобы «бюджет vs floor» был одним кодом, а не второй
// копией. budget<=0 или tr без budgetRun — plain run (floor внутри exec).
func runBudgetSeam(tr transport, script string, budget time.Duration) (string, error) {
	if budget > 0 {
		if bt, ok := tr.(budgetRun); ok {
			return bt.runWithBudget(script, budget)
		}
	}
	return tr.run(script)
}

// ndmDiscardTransport — смена транспорта между попытками ndm-лестницы
// (W8 design D1, см. ndmStep/ndmVerifyStandby): sshRunner реализует
// discardTransport; фикы — нет, тогда no-op.
func (r *Runner) ndmDiscardTransport() {
	if d, ok := r.ssh.(budgetDiscard); ok {
		d.discardTransport()
	}
}

// printStepEcho — эх-страница вывода шага (общий рендер r.step/ndmStep/
// ndmVerifyStandby: консоль стадии остаётся единой формы). N3 (security,
// каскад-Е C4): строки санитизируются stripRouterControl ПЕРЕД печатью —
// ранее r.step печатал вывод роутера сырым, и атакерские файлы (head -n 1
// живого engine.pin, head -n 2 чужого `sing-box version`) несли ESC/OSC,
// которыми подменный бинарь затирает или подделывает громкие строки
// оператора («пин смещён вниз», «держим»). F6sec-доктрина (control-символы
// роутера в терминал не едут) была закрыта только для yaml-notice
// (strconv.Quote в notice()); эх-шаг — тот же канал.
func printStepEcho(out string) {
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" {
			fmt.Println("      " + stripRouterControl(line))
		}
	}
}

// stripRouterControl — вычищает управляющие последовательности из вывода
// роутера перед печатью в терминал оператора: CSI (ESC [ … final 0x40–0x7E),
// OSC (ESC ] … BEL | ESC \), одиночный ESC, прочие C0 кроме \n/\t и DEL.
// S5 (security, каскад-Е C5): плюс C1-канал — изолированные байты
// 0x80–0x9F (в не-UTF-8 терминале 0x9B=CSI, 0x9D=OSC: зонд probe3
// «a\x9b2Kb» проходил раньше без изменений) и легально закодированные
// U+0080–U+009F (C2 80–9F — те же контрольные коды в UTF-8 локали).
// Многобайтные коды UTF-8 вне C1-диапазона не трогаются байт-в-байт:
// байты 0x80–0x9F внутри валидных последовательностей (кириллица, эмодзи)
// — continuation-байты, а не control-канал.
// Возвращаемый текст остаётся читаемым (посимвольный dropout, не drop-line):
// evidence шага должна оставаться объяснимой, просто без способности
// управлять терминалом.
func stripRouterControl(s string) string {
	// fast path: чистая строка (подавляющее большинство шагов)
	needs := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\n' && c != '\t' || c == 0x1b || c == 0x7f {
			needs = true
			break
		}
		// S5: одиночный C1 или закодированный C2-лидом — тоже повод в медленный путь
		if c := s[i]; c >= 0x80 && c <= 0x9f {
			needs = true
			break
		}
		if s[i] == 0xc2 && i+1 < len(s) && s[i+1] >= 0x80 && s[i+1] <= 0x9f {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == 0x1b: // ESC
			i++
			if i >= len(s) {
				continue
			}
			switch s[i] {
			case ']': // OSC … BEL | ST(ESC \)
				i++
				for i < len(s) {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			case '[': // CSI … final byte 0x40–0x7E
				i++
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
			default:
				// одиночный ESC перед не-последовательностью: ESC снят,
				// байт решается своими правилами на следующей итерации
			}
		case c == '\n' || c == '\t':
			out = append(out, c)
			i++
		case c < 0x20 || c == 0x7f:
			i++ // C0 (\r в т.ч.) и DEL — в терминал не едут
		case c >= 0x80 && c <= 0x9f:
			i++ // S5: изолированный C1 (вне валидной UTF-8-последовательности
			// — она разобрана ниже и копируется целиком) в терминал не едет
		default:
			if c >= 0x80 {
				// Валидная многобайтная последовательность копируется ЦЕЛИКОМ
				// (иначе continuation-байты кириллицы/эмодзи 0x80–0x9F
				// просядут в изолированный кейс выше), легальный код
				// U+0080–U+009F (C2 80–9F) снимается целиком как C1-канал,
				// невалидный лид/мусор (size==1) решается посимвольно.
				if r, size := utf8.DecodeRuneInString(s[i:]); size >= 2 {
					if r <= 0x9f {
						i += size
						continue
					}
					out = append(out, s[i:i+size]...)
					i += size
					continue
				}
			}
			out = append(out, c)
			i++
		}
	}
	return string(out)
}

// standbyVerifyScript — verify дефолтного standby-маршрута 0/0 via Proxy0.
// Тело байт-в-байт идентично скрипту до появления окна (E3-B): pin-подстрока
// deploy_ndm_test `grep -c "0.0.0.0/0.*Proxy0"` и MISSING-маркер — контракт
// вердикта.
//
// Усиление v1.19.8 (H2, инцидент 30.12): присутствие 0/0 via Proxy0 больше
// НЕ единственный вердикт шага — композиция «standby ЕСТЬ, но активный
// дефолт НЕ на туннеле». Тело presence-ноги и MISSING-маркер не тронуты
// (окно материализации E3-B привязано к MISSING); вторая нога — kernel
// main-default (/proc/net/route, busybox-safe, без ip/таблиц — урок ГЭП-3):
// default dev ∈ {t2s0, utkg, Proxy0} = MAIN-DEFAULT-FLIP. Собственный маркер
// отказа БЕЗ MISSING-подстроки → ndmVerifyStandby ведёт себя как с честной
// rc-ошибкой (failures++, НЕ глотает окно): фlip — не гонка материализации.
const standbyVerifyScript = `set -e
ndmc -c "show ip route" | grep -c "0.0.0.0/0.*Proxy0" >/dev/null || { echo "0/0 via Proxy0 MISSING — таблица политики VPN без дефолта"; exit 1; }
awk '$2=="00000000"{print $1}' /proc/net/route 2>/dev/null | grep -Eq '^(t2s0|utkg|[Pp]roxy0)$' && { echo "MAIN-DEFAULT-FLIP: kernel default смотрит в туннельное устройство — активный дефолт не ISP"; exit 1; }
echo "standby default via Proxy0 present (активный дефолт = ISP по приоритетам)"`

// standbyMissingVerdict — СОБСТВЕННЫЙ маркер отказа скрипта: rc=1 с этим
// текстом = вердикт «маршрута ещё нет в таблице» — кандидат на гонку
// материализации (E3-B); rc=1 БЕЗ него (или транспортная ошибка) = честный
// сбой ndmc/ssh — НЕ гонка, fail-loud как прежде (окно для него не вводится:
// подавлять честный FAIL нельзя).
const standbyMissingVerdict = "0/0 via Proxy0 MISSING"

// standbyRetryLadder — окно материализации маршрута после коммита
// ndm-commands.sh (E3-B, поле 28.12 Netcraze: reinstall 13:17 и deploy
// 12:52 — show ip route читается при route в ctrl: pending, верб закоммичен,
// маршрут ещё не в таблице → «MISSING» → rc=1 при полностью здоровом
// финале). Лестница 1/2/4/8 c потолком 8: 7 пауз = 39с, 8 чтений — семья
// API-first waitDaemonBoot (коммит 1e2d35b волны C: «повтор через Ns»).
// var — тестовый шов (паттерн gateProbePause): прод — секунды, тесты
// обнуляют паузу, не трогая число чтений.
var standbyRetryLadder = []time.Duration{
	1 * time.Second, 2 * time.Second, 4 * time.Second,
	8 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second,
}

// standbyWindowTotal — суммарная пауза окна (для финальной красной строки;
// выводится как измеряемая величина, не хардкод).
func standbyWindowTotal() time.Duration {
	var t time.Duration
	for _, p := range standbyRetryLadder {
		t += p
	}
	return t
}

// ndmVerifyStandby — шаг NDM «verify standby 0/0 via Proxy0» с retry-окном
// материализации (E3-B). Вердикты:
//   - маршрут в таблице → [OK], failures НЕ растёт (консоль — зеркало ndmStep,
//     приписка при попадании не на первое чтение);
//   - MISSING на всё окно → РОВНО ОДИН failures++ и красная строка: окно
//     задерживает вердикт, но не отменяет (прежняя rc-семантика ndmStep:
//     стадия продолжает, итоговый rc краснеет по failures; честный FAIL не глушён);
//   - зависание ×ndmcAttempts → ОДИН учёт (F-5, каскад-Е): failures++ здесь
//     есть учёт отказа; ошибка → вызывающий r.fatal делает exit 1 БЕЗ
//     инкремента счётчика (см. fatal) — двойного счёта нет, та же конвенция,
//     что в hang-ветке ndmStep (пин TestNDMStep_HangFiresWatchdog);
//   - rc/транспортная ошибка БЕЗ MISSING-маркера → один failures++ (не гонка).
func (r *Runner) ndmVerifyStandby(label, script string, budget time.Duration) error {
	if r.dry {
		fmt.Printf("  %s %s (dry-run, скрипт пропущен)\n", r.mark(true), label)
		return nil
	}
	hangs := 0
	for attempt := 0; ; attempt++ {
		t0 := time.Now()
		out, err, hung := r.ndmOnce(script, budget)
		if hung {
			hangs++
			if hangs < ndmcAttempts {
				fmt.Printf("  %s %s: ndmc не ответил за %v — ретрай %d/%d\n", r.warnMark(), label, budget, hangs, ndmcAttempts)
				r.ndmDiscardTransport() // та же дисциплина, что в ndmStep (W8 D1)
				continue
			}
			r.failures++
			fmt.Printf("  %s %s: ndmc не ответил за %v ×%d попыток\n", r.mark(false), label, budget, ndmcAttempts)
			return fmt.Errorf("ndmc не ответил за %v ×%d попыток (%s)", budget, ndmcAttempts, label)
		}
		hangs = 0
		o := policy.StripANSI(out)
		d := time.Since(t0).Round(100 * time.Millisecond)
		switch {
		case err == nil && !strings.Contains(o, standbyMissingVerdict):
			if attempt == 0 {
				fmt.Printf("  %s %s (%v)\n", r.mark(true), label, d)
			} else {
				fmt.Printf("  %s %s (маршрут материализовался в окне — чтение %d/%d)\n", r.mark(true), label, attempt+1, len(standbyRetryLadder)+1)
			}
			printStepEcho(out)
			return nil
		case !strings.Contains(o, standbyMissingVerdict):
			// честная rc/транспортная ошибка — не гонка: красим как прежде
			r.failures++
			fmt.Printf("  %s %s (%v)\n", r.mark(false), label, d)
			printStepEcho(out)
			return nil
		case attempt >= len(standbyRetryLadder):
			r.failures++
			fmt.Printf("  %s %s: за окно материализации (%d чтений, суммарный wait %v) маршрут 0/0 via Proxy0 не появился — таблица политики VPN без дефолта (не transient: переприми kgate deploy после разбора ndmc -c \"show ip route\")\n",
				r.mark(false), label, attempt+1, standbyWindowTotal())
			printStepEcho(out)
			return nil
		default:
			pause := standbyRetryLadder[attempt]
			fmt.Printf("  %s %s: маршрут ещё не материализован (ndm ctrl: pending — гонка после коммита, поле 28.12) — повтор через %v (чтение %d/%d)\n",
				r.warnMark(), label, pause, attempt+2, len(standbyRetryLadder)+1)
			time.Sleep(pause)
		}
	}
}

// ================= Гейты H1/H2 — v1.19.8 (инцидент 30.12) =================
//
// Инцидент: purge→opkg install→deploy оставил на роутере шаблонный конфиг
// (плейсхолдеры HY2_PASSWORD / hy2.example.com); ndm-commands.sh поднял
// Proxy0 на мёртвый хост, main-default перевернулся на Proxy0 — роутер без
// интернета при живом ISP, деплой «успешен». Демон гасит Proxy0 на
// плейсхолдере только ПОСЛЕ подъёма (warnPlaceholders,
// internal/daemon/daemon.go) — эти гейты закрывают дыру ДО мутаций и
// проверяют композицию ПОСЛЕ:
//
//	Гейт Ф0 (перед ndm-commands.sh, H1 + G-ISP-A): конфиг туннеля на роутере
//	  несёт плейсхолдеры (тот же маркер-сет, что warnPlaceholders — пин
//	  TestGatePlaceholderMarkersSyncDaemon) ИЛИ источник туннеля нет вовсе
//	  (config.json пуст/нет и подписка не настроена) → ГРОМКИЙ АБОРТ rc≠0.
//	  Плюс G-ISP-A: kernel main default обязан существовать и НЕ смотреть в
//	  туннельное устройство. Красный = НИ ОДНОГО ndmc-верба не выпущено
//	  (порядок пинится тестами по журналу транспорта).
//	Гейт Ф2 (после system configuration save, G-ISP-B): main-default всё ещё
//	  ISP (композиция, не только присутствие standby-строки); флип →
//	  ремедиация по прецеденту toggle-down (Proxy0 down + intent=down) +
//	  останов. Плюс финальный вердикт-блок фактов (минимальный; полный
//	  рендер — H7, отдельная нога).
//
// Ground truth решения — ядро (/proc/net/route): два полевых рендера
// `show ip route` противоречат друг другу, обязан ли здоровый дом нести
// 0/0 ISP-строку (content_guard.fieldRouteTable — в «здоровом окне» только
// Proxy0; комментарий examples/ndm-commands.sh утверждает ISP). Строка ядра
// однозначна: busybox-safe чтение /proc — без ip/чисел таблиц (урок ГЭП-3:
// busybox ip молча лжёт). Композиция 0/0-строк ndm — громкая INFO-строка
// на Ф0 (защита от cry-wolf на двусмысленной форме) и факт вердикта на Ф2.

// gatePlaceholderMarkers — тот же маркер-сет, что warnPlaceholders
// (internal/daemon/daemon.go): синхронность пинит TestGatePlaceholderMarkersSyncDaemon
// (кросс-модульное чтение исходника демона — deployer-модуль не импортирует daemon).
var gatePlaceholderMarkers = []string{"HY2_PASSWORD", "hy2.example.com"}

// gateTunnelDefaultDevs — dev'ы kernel main-default, нарушающие I1 (слой
// туннеля вместо ISP): t2s0 (hev-socks5-tunnel, поднимается вместе с ndm
// Proxy0), utkg (kgate tun, ADR-0002), Proxy0 (device ndm-интерфейса).
// Проверка регистронезависимая (ndm имя точное, но рендеры разнятся).
var gateTunnelDefaultDevs = map[string]bool{"t2s0": true, "utkg": true, "proxy0": true}

// ispGateProbeScript — ЕДИНАЯ read-only факт-проба обоих гейтов (ни одного
// ndmc-верба, ни одной мутации): плейсхолдер-маркеры на обеих конфиг-
// поверхностях туннеля, факт настроенности подписки, kernel main-default
// строки из /proc/net/route (dev/gw hex/metric — active = минимальный
// metric), best-effort пинг шлюза БЕЗ -W (busybox-пинг флаг не обязан знать;
// INFO: ICMP-блок провайдера ≠ красный вердикт — TSPU-класс). Границы
// BEGIN/END — форма образца (вывод без границ = нечитаем, fail-closed на
// Ф0). grep -c, а не -o: busybox-safe.
const ispGateProbeScript = `echo KGATE_ISPGATE_BEGIN
for f in /opt/etc/sing-box/config.json /opt/etc/kgate/kgate.yaml; do
  if [ -s "$f" ]; then
    a=$(grep -c "HY2_PASSWORD" "$f" 2>/dev/null); [ -n "$a" ] || a=0
    b=$(grep -c "hy2.example.com" "$f" 2>/dev/null); [ -n "$b" ] || b=0
    echo "KGATE_ISPGATE_MARKS $f password=$a host=$b"
  else
    echo "KGATE_ISPGATE_MARKS $f ABSENT_OR_EMPTY"
  fi
done
if [ -s /opt/etc/kgate/subscribe-state.json ]; then echo KGATE_ISPGATE_SUBSTATE=present; else echo KGATE_ISPGATE_SUBSTATE=absent; fi
awk 'BEGIN{insec=0;found=0} /^subscription:/{insec=1;next} insec && /^[^[:space:]]/{insec=0} insec && /^[[:space:]]+url:[[:space:]]*[^[:space:]]/{found=1} END{print (found ? "KGATE_ISPGATE_SUBURL=present" : "KGATE_ISPGATE_SUBURL=absent")}' /opt/etc/kgate/kgate.yaml 2>/dev/null || echo KGATE_ISPGATE_SUBURL=absent
awk '$2=="00000000"{print "KGATE_ISPGATE_KDEF dev="$1" gw="$3" metric="$7}' /proc/net/route 2>/dev/null
DEFVIA=$(ip route 2>/dev/null | awk '$1=="default" && $3=="via"{print $2; exit}')
if [ -n "$DEFVIA" ]; then
  if ping -c 1 "$DEFVIA" >/dev/null 2>&1; then echo KGATE_ISPGATE_PING=ok; else echo KGATE_ISPGATE_PING=fail; fi
else
  echo KGATE_ISPGATE_PING=skip
fi
echo KGATE_ISPGATE_END`

// ispFlipRemediationScript — ремедиация флипа на Ф2 по прецеденту toggle-down
// (снимание активности туннеля; зеркало gateToggleScript, наоборот):
// intent=down ДО верба (дисциплина маршрутизатора интенций — супервизор/
// автообнов не должны обогнать снятие и поднять Proxy0 обратно в mid-deploy),
// interface Proxy0 down — активный дефолт возвращается на ISP-цепочку
// (приоритеты 700<1200, ndm-commands.sh). Провал верба = rc=1 (step красит,
// fatal гейта всё равно наступает — останемся с красным, не с тихим).
const ispFlipRemediationScript = `set -e
mkdir -p /opt/etc/kgate
echo down > /opt/etc/kgate/intent
ndmc -c "interface Proxy0 down" || { echo "Proxy0 down FAILED — ремедиация не удалась"; exit 1; }
echo "REMEDIATION-OK: Proxy0 снят с активности, intent=down (прецедент toggle-down)"`

// ispGateDefault — строка default из kernel main-таблицы (/proc/net/route,
// Destination==00000000). gwHex — little-endian hex (gwHexToIP), metric —
// поле Metric ($7), active-выбор = минимальный metric.
type ispGateDefault struct {
	dev    string
	gwHex  string
	metric int
}

// ispGateFacts — разобранный вывод ispGateProbeScript. readable=false —
// образец без маркерных границ или транспорт упал (reason различает).
type ispGateFacts struct {
	readable     bool
	reason       string
	configAbsent bool
	configMarks  []string
	yamlAbsent   bool
	yamlMarks    []string
	subState     bool // /opt/etc/kgate/subscribe-state.json непустой
	subURLRouter bool // subscription.url в роутерном kgate.yaml
	ping         string
	defaults     []ispGateDefault
}

// parseISPGateFacts — разбор маркерного вывода. Требование обеих границ
// (BEGIN+END) — хвостовой обрезок (обрыв ssh посреди скрипта) не читается
// как полный набор фактов: «файлов нет» выглядел бы как ABSENT-вердикты.
func parseISPGateFacts(out string) ispGateFacts {
	f := ispGateFacts{}
	started, ended := false, false
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case t == "KGATE_ISPGATE_BEGIN":
			started = true
		case t == "KGATE_ISPGATE_END":
			ended = true
		case strings.HasPrefix(t, "KGATE_ISPGATE_MARKS "):
			fields := strings.Fields(strings.TrimPrefix(t, "KGATE_ISPGATE_MARKS "))
			if len(fields) < 2 {
				continue
			}
			path := fields[0]
			var marks []string
			absent := fields[1] == "ABSENT_OR_EMPTY"
			if !absent {
				for _, kvf := range fields[1:] {
					kv := strings.SplitN(kvf, "=", 2)
					if len(kv) != 2 {
						continue
					}
					n, err := strconv.Atoi(kv[1])
					if err != nil || n <= 0 {
						continue
					}
					switch kv[0] {
					case "password":
						marks = append(marks, gatePlaceholderMarkers[0])
					case "host":
						marks = append(marks, gatePlaceholderMarkers[1])
					}
				}
			}
			switch path {
			case "/opt/etc/sing-box/config.json":
				f.configAbsent, f.configMarks = absent, marks
			case "/opt/etc/kgate/kgate.yaml":
				f.yamlAbsent, f.yamlMarks = absent, marks
			}
		case strings.HasPrefix(t, "KGATE_ISPGATE_SUBSTATE="):
			f.subState = strings.TrimPrefix(t, "KGATE_ISPGATE_SUBSTATE=") == "present"
		case strings.HasPrefix(t, "KGATE_ISPGATE_SUBURL="):
			f.subURLRouter = strings.TrimPrefix(t, "KGATE_ISPGATE_SUBURL=") == "present"
		case strings.HasPrefix(t, "KGATE_ISPGATE_PING="):
			f.ping = strings.TrimPrefix(t, "KGATE_ISPGATE_PING=")
		case strings.HasPrefix(t, "KGATE_ISPGATE_KDEF "):
			d := ispGateDefault{}
			for _, kvf := range strings.Fields(strings.TrimPrefix(t, "KGATE_ISPGATE_KDEF ")) {
				kv := strings.SplitN(kvf, "=", 2)
				if len(kv) != 2 {
					continue
				}
				switch kv[0] {
				case "dev":
					d.dev = kv[1]
				case "gw":
					d.gwHex = kv[1]
				case "metric":
					d.metric, _ = strconv.Atoi(kv[1])
				}
			}
			if d.dev != "" {
				f.defaults = append(f.defaults, d)
			}
		}
	}
	if !started || !ended {
		f.reason = "проба без полных маркерных границ KGATE_ISPGATE_BEGIN/END (обрыв/мусор)"
		return f
	}
	f.readable = true
	return f
}

// activeDefault — активный kernel default: минимальный metric (kernel FIB
// выбирает ровно один default по нему; несколько 0/0-строк — штатная
// multi-WAN форма, standby-строки с бо́льшим metric не решают).
func (f ispGateFacts) activeDefault() (ispGateDefault, bool) {
	if len(f.defaults) == 0 {
		return ispGateDefault{}, false
	}
	best := f.defaults[0]
	for _, d := range f.defaults[1:] {
		if d.metric < best.metric {
			best = d
		}
	}
	return best, true
}

func (f ispGateFacts) activeDevOnTunnel() (ispGateDefault, bool) {
	d, ok := f.activeDefault()
	if !ok {
		return d, false
	}
	return d, gateTunnelDefaultDevs[strings.ToLower(d.dev)]
}

// gwHexToIP — little-endian hex из /proc/net/route в dotted-quad (для
// консоли; 00000000 = on-link).
func gwHexToIP(h string) string {
	if len(h) != 8 {
		return h
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return h
	}
	return fmt.Sprintf("%d.%d.%d.%d", v&0xff, (v>>8)&0xff, (v>>16)&0xff, (v>>24)&0xff)
}

// ispGateProbe — read-only факт-чтение обоих гейтов (plain run: скрипт —
// файлы + /proc, ndmc не зовёт; бюджетный шов общий с stepBudget).
func (r *Runner) ispGateProbe() ispGateFacts {
	out, err := r.runTransport(ispGateProbeScript, 0)
	if err != nil {
		return ispGateFacts{reason: fmt.Sprintf("транспорт: %v", err)}
	}
	return parseISPGateFacts(policy.StripANSI(out))
}

// ndmDefaultRouteRows — композиционный факт 0/0 из валидированного
// readStateValidated show ip route: имена интерфейсов строк дефолта
// (Proxy0 / прочее). readable=false — чтение не прошло контент-гвард
// (крик, но НЕ вердикт гейта на Ф0: ground truth — kernel-нога).
func (r *Runner) ndmDefaultRouteRows() (rows []string, readable bool) {
	out, ok := r.readStateValidated(`ndmc -c "show ip route"`)
	if !ok {
		return nil, false
	}
	for _, l := range strings.Split(policy.StripANSI(out), "\n") {
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "0.0.0.0/0") {
			continue
		}
		if strings.Contains(t, "Proxy0") {
			rows = append(rows, "Proxy0")
		} else if fields := strings.Fields(t); len(fields) > 2 {
			rows = append(rows, fields[2])
		} else {
			rows = append(rows, "?")
		}
	}
	return rows, true
}

// gateF0NeverPlaceholder — Гейт Ф0 (H1 never-placeholder + G-ISP-A):
// последний read-only гейт ДО первой ndm-мутации (ndm-commands.sh — первый
// мутирующий шаг стадии NDM). Красный = ГРОМКИЙ баннер + r.fatal (rc≠0):
// к этому моменту не выпущено НИ ОДНОГО ndmc-верба, состояние маршрутизации
// роутера не тронуто, интернет на ISP. Nечитаемая проба = fail-closed
// (продолжать мутации с неподтверждённым инвариантом запрещено — канон
// cleanliness-гейта). Возвращает факты Ф0 — их несёт вердикт-блок на Ф2.
func (r *Runner) gateF0NeverPlaceholder() ispGateFacts {
	r.phase("deploy: гейт Ф0 (H1 never-placeholder + G-ISP-A default=ISP, read-only)")
	if r.dry {
		fmt.Printf("  %s гейт Ф0 (dry-run: пробы пропущены, роутер не читается)\n", r.mark(true))
		return ispGateFacts{readable: true}
	}
	f := r.ispGateProbe()
	if !f.readable {
		r.fatal(fmt.Sprintf("гейт Ф0 (H1/G-ISP-A): состояние роутера НЕ ПРОЧИТАНО (%s) — ndm-мутации с неподтверждёнными "+
			"плейсхолдерами/дефолтом запрещены (fail-closed); роутер НЕ тронут", f.reason))
	}
	// H1 (а): живой конфиг туннеля на плейсхолдере = гарантированный
	// инцидент 30.12 (мёртвый Proxy0 вместо интернета).
	if len(f.configMarks) > 0 {
		fmt.Printf("  %s ДЕПЛОЙ ЗАБЛОКИРОВАН: конфиг туннеля на роутере — шаблон (плейсхолдеры %s в %s).\n",
			r.mark(false), strings.Join(f.configMarks, ", "), liveConfigPath)
		fmt.Println("      Туннель, поднятый на шаблоне, = мёртвый дефолт: инцидент 30.12 (Proxy0 на hy2.example.com, роутер без интернета при живом ISP).")
		fmt.Println("      Восстановите подписку ДО деплоя: kgate subscribe update <URL>")
		fmt.Printf("        re-supply URL: digest-пин последнего тара — %s/backup.state (restore — только с digest-вето).\n", backupPersistentDir)
		fmt.Printf("      Либо впишите реальные server/password в %s и повторите kgate deploy.\n", liveConfigPath)
		fmt.Println("      Состояние роутера НЕ тронуто: НИ ОДНОЙ ndm-мутации не выполнено, main-default = ISP, интернет на ISP.")
		r.fatal("гейт Ф0 (H1 never-placeholder): конфиг туннеля — шаблон (" + strings.Join(f.configMarks, ", ") + ") — deploy отменён до первой ndm-мутации")
	}
	// H1 (б): источника туннеля нет вовсе — ни живого конфига, ни подписки
	// (ни роутерного subscribe-state/url, ни локального URL). «не мёртвый
	// туннель» иначе не обеспечить: поднимать нечего, а стадия всё равно
	// вернёт «деплой успешен».
	if f.configAbsent && !f.subState && !f.subURLRouter && strings.TrimSpace(r.c.Subscription.URL) == "" {
		fmt.Printf("  %s ДЕПЛОЙ ЗАБЛОКИРОВАН: конфиг туннеля отсутствует/пуст (%s) И подписка не настроена "+
			"(ни subscribe-state на роутере, ни subscription.url в kgate.yaml, ни локально) — поднимать туннель нечем.\n",
			r.mark(false), liveConfigPath)
		fmt.Println("      Восстановите подписку: kgate subscribe update <URL> (re-supply URL: backup.state digest в " + backupPersistentDir + ").")
		fmt.Println("      Состояние роутера НЕ тронуто: НИ ОДНОЙ ndm-мутации не выполнено, main-default = ISP, интернет на ISP.")
		r.fatal("гейт Ф0 (H1 never-placeholder): подписка не настроена и конфиг туннеля пуст — deploy отменён до первой ndm-мутации")
	}
	// шаблонный kgate.yaml при чистом конфиге туннеля — предупреждение
	// (деплой писал его из локального шаблона; туннель живой — H1 не нарушен,
	// но `kgate subscribe update` роутеру будет нечем запустить — ГЭП-5).
	if len(f.yamlMarks) > 0 {
		// H7 (v1.19.8, п.4): длинный WARN перенесён — факт первой строкой,
		// действие продолжением с отступом; ядро маркера целое.
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			fmt.Sprintf("роутерный kgate.yaml несёт плейсхолдеры (%s) при чистом конфиге туннеля — самообновление подписки на роутере не работает; восстановите kgate subscribe update (URL: backup.state digest в %s)", strings.Join(f.yamlMarks, ", "), backupPersistentDir)))
	}
	// G-ISP-A: kernel main-default — ground truth «база священна» (И1).
	def, haveDef := f.activeDefault()
	if onTunnel, bad := f.activeDevOnTunnel(); bad {
		fmt.Printf("  %s ДЕПЛОЙ ЗАБЛОКИРОВАН (G-ISP-A): main-default роутера НЕ на ISP — kernel main-таблица: default dev %s (gw %s), туннельное устройство.\n",
			r.mark(false), onTunnel.dev, gwHexToIP(onTunnel.gwHex))
		fmt.Println("      Поднятие Proxy0 поверх такого дефолта воспроизводит инцидент 30.12 (мёртвый туннель вместо интернета).")
		fmt.Println("      Снимите флип: kgate toggle off (или ndmc -c \"interface Proxy0 down\") и проверьте, почему дефолт ушёл в туннель; затем повторите kgate deploy.")
		fmt.Println("      Состояние роутера НЕ тронуто это командой: НИ ОДНОЙ ndm-мутации не выполнено.")
		r.fatal("гейт Ф0 (G-ISP-A): kernel main-default = " + onTunnel.dev + " (туннель) — deploy отменён до первой ndm-мутации")
	}
	if !haveDef {
		fmt.Printf("  %s ДЕПЛОЙ ЗАБЛОКИРОВАН (G-ISP-A): в kernel main-таблице НЕТ default-маршрута (WAN не поднят?) — инвариант И1 (main-default=ISP) не выполнен ещё до деплоя.\n", r.mark(false))
		fmt.Println("      ndm-пины ставятся ЧЕРЕЗ шлюз дефолтного маршрута (ndm-commands.sh) — без дефолта деплой дал бы полуконфиг; поднимите WAN и повторите.")
		fmt.Println("      Состояние роутера НЕ тронуто: НИ ОДНОЙ ndm-мутации не выполнено.")
		r.fatal("гейт Ф0 (G-ISP-A): default-маршрут в main-таблице отсутствует — deploy отменён до первой ndm-мутации")
	}
	// Композиция ndm — факт рядом с ground truth (см. преамблу про
	// противоречивые полевые рендеры): крик при нечитаемости, не отказ.
	rows, ndmOK := r.ndmDefaultRouteRows()
	if !ndmOK {
		fmt.Printf("  %s ndm show ip route не прочитан за 3 попытки (контент-гвард) — композиция 0/0 не подтверждена; решение по kernel-факту\n", r.warnMark())
	} else if len(rows) == 0 {
		fmt.Printf("  %s ndm 0/0 строк нет — активный дефолт держит kernel (%s)\n", r.warnMark(), def.dev)
	}
	pingNote := map[string]string{"ok": "шлюз пингуется", "fail": "шлюз НЕ пингуется (INFO: ICMP может блокироваться провайдером — не вердикт)", "skip": "шлюз/пинг недоступен (INFO)"}[f.ping]
	if pingNote == "" {
		pingNote = "пинг шлюза: нет данных"
	}
	fmt.Printf("  %s гейт Ф0: конфиг туннеля без плейсхолдеров · kernel default dev %s gw %s metric %d (не туннель) · подписка: state=%v url(роутер)=%v · %s · ndm 0/0: %v\n",
		r.mark(true), def.dev, gwHexToIP(def.gwHex), def.metric, f.subState, f.subURLRouter, pingNote, rows)
	return f
}

// gateISPPostSave — Гейт Ф2 (H2, G-ISP-B): после `system configuration save`
// (после ВСЕХ ndm-мутаций стадии) main-default обязан ОСТАТЬСЯ на ISP —
// проверяется композиция, не только присутствие standby-строки (прежний
// verify умел только grep присутствия, инцидент 30.12 прошёл именно сквозь
// неё). Флип на туннельное устройство → ремедиация по прецеденту toggle-down
// (Proxy0 down + intent=down) + ГРОМКИЙ останов (И1: продолжать — значит
// поднять мёртвый туннель обратно). Нечитаемая проба на Ф2 — честный
// failures++ (мутации уже сделаны; финальный автогейт перепроверит стек),
// не fatal. Зелёный → вердикт-блок фактов (минимальный; H7 полный рендер —
// отдельная нога).
func (r *Runner) gateISPPostSave(f0 ispGateFacts) {
	r.phase("deploy: гейт Ф2 (H2 G-ISP-B: main-default всё ещё ISP, read-only)")
	if r.dry {
		fmt.Printf("  %s гейт Ф2 (dry-run: пробы пропущены)\n", r.mark(true))
		return
	}
	f := r.ispGateProbe()
	if !f.readable {
		r.failures++
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.mark(false)),
			fmt.Sprintf("гейт Ф2 (G-ISP-B): состояние НЕ ПРОЧИТАНО (%s) — default=ISP после мутаций не подтверждён, вердикт красный (финальный автогейт перепроверит стек)", f.reason)))
		return
	}
	if onTunnel, bad := f.activeDevOnTunnel(); bad {
		prev := "—"
		if d, ok := f0.activeDefault(); ok {
			prev = d.dev
		}
		fmt.Printf("  %s MAIN-DEFAULT-FLIP (G-ISP-B): после ndm-мутаций kernel default ушёл в туннельное устройство: dev %s gw %s (на гейте Ф0 было dev %s).\n",
			r.mark(false), onTunnel.dev, gwHexToIP(onTunnel.gwHex), prev)
		// P3 честность (wave-H close): «Proxy0 снят» утверждается ТОЛЬКО при
		// подтверждении шага (REMEDIATION-OK sentinel — set -e + || exit 1 внутри);
		// на utkg/t2s0-флипе верб мог пасть, а флип — остаться: иначе честная
		// форма «запрошено, не подтверждено» (оговорка подписи L4).
		remOut := r.step("ремедиация: снятие Proxy0 с активности (intent=down, прецедент toggle-down)", ispFlipRemediationScript)
		remDone := strings.Contains(remOut, "REMEDIATION-OK")
		remLine := "      Снятие Proxy0 НЕ ПОДТВЕРЖДЕНО (нет REMEDIATION-OK в выводе шага) — дефолт может оставаться на туннеле. Деплой ОСТАНОВЛЕН намеренно (И1)."
		remClaim := "снятие Proxy0 запрошено, но НЕ подтверждено rc шага (туннель может оставаться активным)"
		if remDone {
			remLine = "      Дефолт возвращается на ISP-цепочку (приоритеты 700<1200). Деплой ОСТАНОВЛЕН намеренно (И1): продолжение подняло бы мёртвый туннель обратно."
			remClaim = "Proxy0 снят (intent=down)"
		}
		fmt.Println(remLine)
		fmt.Println("      Разберитесь, почему main-default переключился на туннель (WAN-линк? приоритеты ndm? веб «Приоритеты доступов» вернула статику?), затем: kgate toggle on и повторный kgate deploy.")
		r.fatal("гейт Ф2 (H2 G-ISP-B): main-default перевернулся на " + onTunnel.dev + " — " + remClaim + ", deploy остановлен")
	}
	def, haveDef := f.activeDefault()
	rows, ndmOK := r.ndmDefaultRouteRows()
	standbyRow := false
	nonTunRow := false
	for _, iface := range rows {
		if strings.EqualFold(iface, "Proxy0") {
			standbyRow = true
		} else {
			nonTunRow = true
		}
	}
	if !haveDef {
		prev := "—"
		if d, ok := f0.activeDefault(); ok {
			prev = d.dev
		}
		r.failures++
		fmt.Printf("  %s гейт Ф2: default-маршрут в kernel main-таблице ПРОПАЛ (на гейте Ф0 был dev %s) — WAN-линк лёг посреди деплоя? main-default=ISP не подтверждён, вердикт красный\n",
			r.mark(false), prev)
		return
	}
	if !ndmOK {
		fmt.Printf("  %s гейт Ф2: ndm show ip route не прочитан за 3 попытки — композиция 0/0 не подтверждена (kernel default %s в порядке, вердикт по нему)\n", r.warnMark(), def.dev)
	}
	// Вердикт-блок (минимальный, И4-форма без полного H7-рендера): строки фактов.
	standbyNote := "standby-строки 0/0 Proxy0 нет (fallback-режим легитимен)"
	if standbyRow {
		standbyNote = "standby 0/0 via Proxy0 есть"
	}
	if !ndmOK {
		standbyNote = "standby 0/0 Proxy0: ndm не прочитан"
	}
	compo := "дефолтных строк ndm нет"
	switch {
	case nonTunRow && standbyRow:
		compo = "ISP-дефолт + standby Proxy0 (композиция целая)"
	case nonTunRow:
		compo = "не-Proxy0 дефолт есть, standby-строки нет"
	case standbyRow:
		compo = "0/0 только Proxy0-строки — kernel default решает (" + def.dev + ", INFO: полевые рендеры двусмысленны)"
	}
	r.phase("deploy: вердикт — база/туннель (факты гейтов Ф0/Ф2; полный рендер — H7):")
	fmt.Printf("  база:    main-default = ISP ✓ · kernel default dev %s (gw %s) · ndm 0/0: %s\n",
		def.dev, gwHexToIP(def.gwHex), compo)
	fmt.Printf("  туннель: конфиг без плейсхолдеров ✓ · подписка: state=%v url=%v · %s · egress — финальный автогейт\n",
		f.subState, f.subURLRouter, standbyNote)
}

func (r *Runner) Preflight() {
	r.phase("deploy: preflight")
	out := r.step("Entware, uptime, arch", `test -d /opt/etc/init.d || { echo "Entware NOT mounted"; exit 1; }; cat /proc/uptime | awk "{print \"uptime: \" \$1 \"s\"}"; echo "arch: $(uname -m)"; case "$(uname -m)" in mips*) echo "NOTE: legacy mipsel — сборка без QUIC (hysteria2/tuic недоступны), см. docs/admin/requirements.md";; esac`)
	r.preflightPayloadGate(out)
}

// preflightPayloadGate — H6 (v1.19.8, KN-1810): гейт «arch цели vs встроенный
// payload» по выводу preflight, ДО первой передачи payload. L6 (v1.19.8): в
// бинаре может быть ДВЕ ветки (payload_select.go) — сначала селектор по arch
// цели (mipsle→PayloadMipsel, arm64→Payload), затем ELF-гейт H6 над
// ВЫБРАННОЙ веткой: страж не снят, он сверяет те байты, что поедут.
// Заглушка- payload (обе ветки) остаётся на собственном fatal стадии
// Files() (там адрес точнее); dry с роутером не контактирует
// (конвенция deploy).
//
// H10 (полевой инцидент 31.12): гейт — страж ПЕРЕДАЧИ, поэтому у него есть
// честный выключатель SkipPayloadGate для destroy/purge: эти flows payload не
// передают и не выбирают, но общий Preflight звал гейт у всех вызывающих —
// purge встал насмерть на обрезанном embed («чтение ELF-заголовка: EOF»)
// ровно тогда, когда обязан снимать стек. Вынос гейта из Preflight в метод —
// адрес флага; логика сверки не изменена ни на байт.
func (r *Runner) preflightPayloadGate(out string) {
	if r.dry || r.SkipPayloadGate {
		return
	}
	if msg := r.selectPayloadForTarget(out); msg != "" {
		r.fatal(msg)
	}
	if !payloadBranchPlaceholder(r.payloadSel) {
		if err := payloadArchMismatchFor(r.payloadSel, out); err != nil {
			r.fatal(err.Error())
		}
		// want==mipsle + live mipsel-ветка ⇒ селектор взял именно её
		// (payloadForTarget), строка честная:
		if want := mapRouterArch(routerArchFromOutput(out)); want == "mipsle" && !payloadBranchPlaceholder(PayloadMipsel) {
			fmt.Printf("  %s payload: выбрана mipsel-ветка (payload-mipsel.tgz embed; член kgate-arm64 несёт mipsle ELF — H6 сверяет ELF, не имя)\n", r.mark(true))
		}
	}
}

func (r *Runner) Files() {
	// L6 (v1.19.8): на роутер уезжает ВЫБРАННАЯ по arch ветка (payloadSel из
	// preflight; без селекции — основной слот Payload). Имя remote-слота и
	// члены тара не параметризуются arch'ом: mipsel-тгз несёт mipsle в члене
	// kgate-arm64 (пин payload_arch.go — ELF-истина, имя не переименовываем).
	sel := r.payload()
	if payloadBranchPlaceholder(sel) && !r.dry {
		r.phase("deploy: files")
		r.fatal("встроенный payload — заглушка; релизный бинарь не несёт стек. Собери локально: make payload, затем повтори kgate deploy" + payloadBranchHint())
	}
	r.phase("deploy: files")
	r.upload(sel, `cat > /tmp/payload.tgz`, "передача payload на роутер")
	// coordination: exempt — embed-носитель (upload ветки payload выше —
	// go:embed Payload/PayloadMipsel через селектор): отдельным глаголом не открыт, единственный вызов — stages.go из-под choke'а runDeployStages (lease→window→epoch до стадий); каталог c16CoordinationCatalog (R16 D9). Режим подписки: локальный merged-конфиг едет на роутер ВМЕСТО шаблона
	// ТОЛЬКО при активной подписке (состояние subscribe.json существует) и
	// валидном JSON. Протухшая копия после subscribe remove больше не
	// воскресает подписку (wave-1 review MAJOR-6/MINOR-1); fallback на файл
	// из TMPDIR убран — при чужом TMPDIR он подкладывал мусор в конфиг.
	h, _ := os.UserHomeDir()
	subConfig := filepath.Join(h, "subscribe-config.json")
	_, subStatErr := os.Stat(subscribe.StatePath()) // имя файла состояния — один источник (subscribe.StatePath)
	if subStatErr == nil {
		if b, err := os.ReadFile(subConfig); err == nil && len(b) > 2 && json.Valid(b) {
			// passthrough (design-P2 17.12; заменяет WARN 1.16.1 о стирании):
			// деплой в подписочном доме обновляет merged-копию операторскими
			// аутбаундами ЖИВОГО конфига — добавленные руками после apply
			// переживают деплой. reality-out — ОПЕРАТОРСКИЙ аутбаунд
			// (установлен по документированной процедуре, requirements.md:54;
			// демон лишь перепонтирует на него правила при деградации hy2 —
			// entry_fallback.go): переносится как операторский; коллизия
			// «live vs merged-копия, сохранившая тег с apply-времени» решается
			// идемпотентным no-op по контент-сравнению — идентичное тело =
			// громкая строка «идемпотентно», различие = fail-loud «расхождение
			// версий» (полевой инцидент 20.12: прежняя fail-loud «коллизия
			// тега» на идентичной паре роняла деплой). Dry-run ssh не трогает
			// (в dry байты всё равно никуда не едут). Отказ = отмена замены
			// ДО upload: роутер не тронут.
			if !r.dry {
				live, ferr := r.FetchLiveSingBoxConfig()
				if ferr != nil {
					r.fatal(fmt.Sprintf("деплой подписочного дома: живой конфиг роутера недоступен (%v) — владение outbounds не проверить, замена конфига отменена (fail-loud)", ferr))
				}
				if len(live) > 0 {
					prevNodes, serr := subscribe.StateNodeTags()
					if serr != nil {
						r.fatal(fmt.Sprintf("деплой подписочного дома: %v — владельческие теги узлов не восстановить, замена конфига отменена (fail-loud)", serr))
					}
					// managed-набор (унификация с apply-путём, тикет c8b3d94a):
					// теги kgate-рендера демона. Единственный рендер сегодня —
					// ru-exit из декларации subscription.ru_exit (augmentRUExitOutbound,
					// приоритет декларации + pinRUExitFront перепинивает server):
					// коллизия с отставшей копией = refresh телом живого конфига,
					// не fail-loud (самострел f1e759e8: перепиненный фронт ронял
					// деплой своим же гейтом, деплой v1.18.6 22.12). Без декларации
					// демон ru-exit не рендерит — тег остаётся операторским,
					// прежняя защита «расхождение версий» в силе. Декларация
					// ЭФФЕКТИВНАЯ (локальная или роутерная, managedRenderTags):
					// laptop без uri не делает ru-exit операторским (23.12).
					managed := r.managedRenderTags()
					nb, res, perr := subscribe.PassthroughManaged(live, b, prevNodes, managed)
					if perr != nil {
						r.fatal(fmt.Sprintf("деплой подписочного дома: passthrough не удался: %v — замена конфига отменена, роутер не тронут", perr))
					}
					b = nb
					if len(res.Kept) > 0 {
						// %q (не %s-join) — log-spoofing-гигиена, мр-10 W12b
						fmt.Printf("      passthrough: %d операторских аутбаундов из живого конфига (%q)\n", len(res.Kept), res.Kept)
					}
					for _, tg := range res.Refreshed {
						fmt.Printf("      passthrough: аутбаунд %q — kgate-рендер обновился на роутере, тело взято из живого конфига (копия отстала)\n", tg)
					}
					if notice := res.CopyOnlyNotice(); notice != "" {
						// не-скелетные теги копии, которых нет в живом конфиге:
						// «никаких тихих перезаписей» (мр-10 W12b-sec) — оператор,
						// выведший тег (например reality-out), видит громкую строку
						fmt.Printf("      %s %s\n", r.warnMark(), notice)
					}
					for _, tg := range res.Detours {
						fmt.Printf("      %s у операторского аутбаунда %q снесён висячий detour (ссылка на убывший тег) — проверьте конфиг\n", r.warnMark(), tg)
					}
					for _, tg := range res.Members {
						fmt.Printf("      %s у операторского аутбаунда %q почищен member-список (умершие члены убраны) — проверьте конфиг\n", r.warnMark(), tg)
					}
					if len(res.SkippedUnchanged) > 0 {
						// кри-волф канала потери (мр-10 W12b-sec): идентичное
						// тело = штатная замена, одна агрегатная строка
						fmt.Printf("      passthrough: kgate-owned аутбаунды заменены штатно, тело живого без изменений (%d): %q\n", len(res.SkippedUnchanged), res.SkippedUnchanged)
					}
					for _, tg := range res.SkippedChanged() {
						fmt.Printf("      %s аутбаунд %q живого конфига kgate-owned — не перенесён (заменён свежим парсом/скелетом); ручная правка по этому тегу потеряна\n", r.warnMark(), tg)
					}
				}
			}
			// DNS-POISON ИНВАРИАНТ (hotfix3, аддендум-4 TL): ВТОРОЙ РУБЕЖ
			// перед пушем merged-конфига подписки — яд приезжает из
			// мердж-скелета/подписки ПОСЛЕ (или помимо) рендера демона
			// (полевой инцидент 20.12: dns.servers[0] 77.88.8.8:853 SNI
			// dns.yandex.ru при серте *.dot.dns.yandex.net = x509 mismatch
			// каждого обмена = CPU-шторм). Санитизация: poison вырезается,
			// dns.final переназначается на первый чистый апстрим; fail-loud
			// (отмена замены ДО пуша, роутер не тронут) только если вся
			// dns-секция ядо — шипить все-ядо = шторм без изменений. Чистый
			// конфиг — байт-в-байт. Работает и в dry-run (чистый
			// контент-вердикт; ssh ниже по механике dry не трогается).
			{
				gb, rep, gerr := policy.SanitizeDNSPoison(b)
				if gerr != nil {
					r.fatal(fmt.Sprintf("конфиг из подписки: %v", gerr))
				}
				if rep.Poisoned() {
					b = gb
					for _, l := range rep.LoudLines() {
						fmt.Printf("      dns-инвариант: %s\n", l)
					}
				}
			}
			// замена конфига — с валидацией на роутере (P2-fix TL-гейта 17.12):
			// merged-конфиг подписки несёт операторский контент as-is
			// (passthrough), голый cat поверх живого конфига невалидным JSON
			// клал бы движок; схема PushConfig — .new → sing-box check →
			// провал: .new удалён, живой конфиг не тронут; успех: backup+swap.
			if err := r.pushSubscriptionConfig(b); err != nil {
				r.fatal(fmt.Sprintf("конфиг из подписки НЕ применён (проверка/замена провалены, живой конфиг роутера не тронут): %v", err))
			}
		}
	}
	// fail-loud (ночной инцидент 20.12, тикет eb5fe082): провал распаковки —
	// в т.ч. тихо потерянные .srs rule_sets — оставляет роутер с «живым»
	// sing-box, чьи правила матчат ничего, и трафик молча уходит не туда.
	// Продолжать деплой с полурастворённым стеком запрещено: любой провал
	// стадии = deploy FAIL.
	if err := r.stepErr("распаковка и раскладка (бинари, S99, ndm, конфиг, rulesets)", filesUntarScript()); err != nil {
		r.fatal(fmt.Sprintf("распаковка/раскладка провалена (%v) — деплой прерван: стек недокомплектован, правила могли остаться без rule_sets (fail-loud)", err))
	}
	r.opkgDepsStep()
	// engine-guard (E4-F1, поле Netcraze 28.12): пин движка пишется и на
	// deploy-пути — прежний ipk-only postinst оставлял деплой-установку без
	// объявления, и чек подмены молчал «легаси-инсталляция» (engine_pin.go).
	r.enginePinStep()
}

// filesUntarScript — распаковка payload и раскладка стека. Вынесена из Files()
// (тело байт-в-байт, + ca-bundle-строка): в тестах на ЗАКОММИЧЕННОМ
// payload-стабе Files() роняет стадию через r.fatal/os.Exit, а ca-bundle-гард
// пиннится структурой скрипта (паттерн условного backup 19.12); пины E4-F1
// исполняют Files() целиком на подменённом Payload (engine_pin_test.go) —
// стаб-ветка остаётся проверенной fatal-тестами предыдущих волн.
func filesUntarScript() string {
	return `set -e
mkdir -p /tmp/px && cd /tmp/px && rm -rf * && tar -xzf /tmp/payload.tgz
mv -f kgate-arm64 /opt/sbin/kgate
mv -f sing-box /opt/sbin/sing-box
mv -f ndm-commands.sh /opt/etc/ndm-commands.sh
mv -f S99kgate /opt/etc/init.d/S99kgate
mkdir -p /opt/etc/sing-box/rulesets
# sing-box конфиг: НЕ перетираем существующий (им может управлять kgate subscribe
# или руки оператора); на чистом роутере кладём шаблон из payload.
# WAIVER (волна-13): эта копия — ПЯТАЯ поверхность появления config.json на
# диске МИМО инварианта 4 поверхностей SanitizeDNSPoison; санитизации в bash
# НЕТ — осознанный выбор TL. Контент = repo-owned скелет
# examples/etc/sing-box/config.json (release-payload собирается ТОЛЬКО из
# него — Makefile payload-release ETC_DIR=examples/etc): dns = udp system
# 192.168.1.1, feed-производного dns нет; все feed-пути движкового конфига
# гвардятся SanitizeDNSPoison на 4 поверхностях (рендер configgen, deploy
# Files, PushConfig, subscribe-refresh). Форма скелета запинена тестом
# TestBootstrapSkeleton_NoFeedDNS (deploy_substate_test.go). Исключение —
# локальный make payload (НЕ release): он несёт local/etc при наличии,
# dns-форму local/etc красит условная нога того же теста. Если payload
# однажды начнёт регенерироваться с DoT/feed-апстримами —
# верни сюда гвард.
if [ -s /opt/etc/sing-box/config.json ]; then echo "config.json: сохранён (существующий/подписочный)"; else cp -f root/opt/etc/sing-box/config.json /opt/etc/sing-box/config.json; fi
# rulesets — FAIL-LOUD (ночной инцидент 20.12, тикет eb5fe082): проглоченная
# ошибка копии оставляла роутер без .srs — sing-box стартовал, правило матчило
# ничего, трафик молча уходил не туда. Каждая ошибка копии — явный error с
# именем файла; после копии — верификация НА ДИСКЕ (существует, не пуст,
# байт-в-байт равен источнику, пока /tmp/px ещё не убран); любой провал = FAIL.
if ! ls root/opt/etc/sing-box/rulesets/*.srs >/dev/null 2>&1; then
  echo "FATAL: в payload нет .srs rule_sets (root/opt/etc/sing-box/rulesets/) — деплой прерван, отсутствующие rule_sets = молчаливая неверная маршрутизация"; exit 1
fi
for f in root/opt/etc/sing-box/rulesets/*.srs; do
  cp -f "$f" /opt/etc/sing-box/rulesets/ || { echo "FATAL: копия rule_set не удалась: $f"; exit 1; }
done
for f in root/opt/etc/sing-box/rulesets/*.srs; do
  d="/opt/etc/sing-box/rulesets/${f##*/}"
  [ -s "$d" ] || { echo "FATAL: rule_set отсутствует/пуст на диске: $d"; exit 1; }
  if command -v cmp >/dev/null 2>&1; then
    cmp -s "$f" "$d" || { echo "FATAL: rule_set не совпадает с источником (битая копия): $d"; exit 1; }
  fi
done
echo "rulesets: скопировано и проверено на диске: $(ls root/opt/etc/sing-box/rulesets/*.srs | wc -l) файл(ов)"
cp -f root/opt/etc/ssh/authorized_keys /opt/etc/ssh/authorized_keys.new
grep -q "^sshd:" /opt/etc/passwd || cat root/opt/etc/passwd >> /opt/etc/passwd
# ssh-ключи: НИКОГДА не затирать существующие — релизный payload несёт
# санитизированную заглушку, и безусловный cp запер бы оператора снаружи
# (v1.4.1 E2E: поймано живьём); заглушка кладётся только на чистый роутер
[ -s /opt/etc/ssh/authorized_keys ] || mv -f /opt/etc/ssh/authorized_keys.new /opt/etc/ssh/authorized_keys
rm -f /opt/etc/ssh/authorized_keys.new
chmod +x /opt/sbin/kgate /opt/sbin/sing-box /opt/etc/init.d/S99kgate
mkdir -p /opt/etc/kgate /opt/etc/ssh /opt/var/log /opt/var/run
# ca-bundle: ТОЛЬКО на чистый роутер (гард не перетирает более свежий бандл
# с ipk-релиза — тот обновляется на каждом релизе, build-ipk.sh); нужен
# TLS-фетчу подписки демоном при отсутствии firmware /etc/ssl/certs
# (daemonEnv SSL_CERT_FILE, daemon.go)
[ -s /opt/etc/kgate/ca-bundle.crt ] || cp -f root/opt/etc/kgate/ca-bundle.crt /opt/etc/kgate/ca-bundle.crt
# staging-чистка ПОСЛЕ ca-bundle cp (поле 27.12: чистый роутер после purge —
# cp тянет root/opt/etc/kgate/ca-bundle.crt из staging; прежний порядок
# (rm до cp) маскировался гардом upgrade-путей, где ca-bundle уже на диске)
rm -rf /tmp/px /tmp/payload.tgz
# version-evidence БЕЗ съеденного exit-кода (wave-1 B1): head в пайпе маскировал
# бы падение самого бинаря
v=$(/opt/sbin/kgate version) || { echo "kgate version FAILED"; exit 1; }
echo "$v" | head -n 1`
}

func (r *Runner) Migrate() {
	r.phase("deploy: migrate (legacy под замок)")
	// retire a previous routerctl install (if any); the kgate daemon takes over the stack
	r.step("retire S99routerctl, глушение S99sing-box/S24xray, чистка rc.unslung", `set -e
# set -e (wave-2 F2): retire мутирует init-скрипты — тихий частичный провал
# оставляет легаси живым. Условия — через if/fi (false-условие при set -e
# скрипт не убивает), killall без процесса — явный || true.
if [ -f /opt/etc/init.d/S99routerctl ]; then /opt/etc/init.d/S99routerctl stop 2>/dev/null; mv /opt/etc/init.d/S99routerctl /opt/etc/init.d/S99routerctl.disabled; fi
rm -f /opt/var/run/routerctl*.pid /opt/var/run/routerctl.pid
if [ -f /opt/etc/init.d/S99sing-box ]; then mv /opt/etc/init.d/S99sing-box /opt/etc/init.d/S99sing-box.disabled; fi
grep -vE "(rc-redirect|boot-autoup|\{kgate\})" /opt/etc/init.d/rc.unslung > /tmp/rcu && cat /tmp/rcu > /opt/etc/init.d/rc.unslung && rm /tmp/rcu
for P in $(ps w | grep "[r]c-redirect-watchdog" | awk "{print \$1}"); do kill $P 2>/dev/null; done   # bracket-trick: не матчим собственный sh (wave-1 C7)
if [ -f /opt/etc/init.d/S24xray ]; then mv /opt/etc/init.d/S24xray /opt/etc/init.d/S24xray.disabled; fi
killall xray 2>/dev/null || true
echo "legacy disabled"`)
}

func (r *Runner) ConfigAndCerts(cfg *model.Config) {
	r.phase("deploy: config + mTLS certs")
	// router-variant yaml: api paths point into /opt/etc/kgate (the daemon
	// web_root) so the router-side CLI (kgate status) finds the certs. The
	// operator's ~/.kgate paths don't exist on the router: /root is a
	// read-only squashfs (field 2026-12-05).
	rc := *cfg
	rc.API.CA = "/opt/etc/kgate/ca.crt"
	rc.API.Cert = "/opt/etc/kgate/client.crt"
	rc.API.Key = "/opt/etc/kgate/client.key"
	// ru_exit живёт на роутере (v1.18.5, контракт roundtrip-рендера — класс
	// «deploy теряет поля», вишлист №3): локальный конфиг БЕЗ блока ru_exit
	// не гасит включение — блок мерджится из текущего роутерного yaml
	// (enabled+uri+node+fronts). Локальный блок побеждает осознанно ДЛЯ РЕЖИМА,
	// но учётка (uri/account_ref) сохраняется из роутерного yaml, когда
	// локальный блок её не несёт (ru-cred-sync, поле 23.12 27fe5bdd: laptop
	// enabled+exit_devices без uri перетирал роутерный кред пустым).
	// Чтение роутерного yaml нужно только когда merge может что-то дать:
	// блока нет вовсе ИЛИ в нём нет учёта.
	if !rc.RUExitDeclared() || rc.Subscription.RUExit.URI == "" {
		if cur, err := r.routerConfig(); err == nil {
			hadBlock := rc.RUExitDeclared()
			rc.MergeRUExitFrom(cur)
			switch {
			case !hadBlock && rc.RUExitDeclared():
				fmt.Printf("  %s deploy: ru_exit сохранён из роутерного yaml (в локальном блоке нет) — включение переживает deploy\n", r.mark(true))
			case hadBlock && rc.Subscription.RUExit.URI != "":
				fmt.Printf("  %s deploy: учётка ru_exit сохранена из роутерного yaml (локальный блок без uri) — кред переживает deploy\n", r.mark(true))
			}
		} else {
			fmt.Printf("  %s deploy: роутерный yaml не прочитан (%v) — merge ru_exit пропущен (новая установка?)\n", r.warnMark(), err)
		}
	}
	// policies-merge по образцу ru_exit (v1.19.2 D1, mergeRouterPolicies):
	// ноутбучный конфиг без секции policies не стирает роутерный источник
	// истины утилитных привязок. Осторожно с алиасом: rc — shallow-копия
	// cfg, поэтому merge пишет в rc CLONE (ClonePolicies), а не общий map.
	r.mergeRouterPolicies(&rc.Policies)
	yml, _ := yamlMarshal(&rc)
	// E4-F4 (KN-1810 28.12): громкий diff-at-apply — таблица блоков
	// роутерного yaml, которые ЭТИМ выкатом удаляются/усыхают (ru_exit и
	// policies уже смёржены выше; всё остальное — на совести клиента).
	// L7/H9 (31.12): предупреждение получило тело — путь волнового бэкапа в
	// каждой строке, tty-вопрос [y]/[n] и ОБЯЗАТЕЛЬНЫЙ бэкап затираемого
	// файла ДО upload (router_yaml_backup.go). Перезапись не отменяется по
	// умолчанию (декларация = источник истины), но руки владельца больше не
	// исчезают без точки возврата.
	r.gateRouterYamlRewrite(yml)
	r.upload(yml, `mkdir -p /opt/etc/kgate && cat > /opt/etc/kgate/kgate.yaml`, "рендер kgate.yaml на роутер (router-вариант api-путей)")
	// кэш routerConfig обновлён содержимым выката: стадия Policies читает
	// ТУ ЖЕ декларацию, что легла на роутер (v1.19.2 D1b; без этого кэш
	// держал бы преддеплойный yaml — на чистой установке «файла нет»).
	r.routerCfg, r.routerCfgErr, r.routerCfgRead = &rc, nil, true
	if r.dry {
		fmt.Printf("  %s mTLS-сертификаты (dry-run: генерация и чтение пропущены)\n", r.mark(true))
		return
	}
	// каталог сертов = каталог api.ca из конфига (уже развёрнут expandHomes;
	// имена файлов фиксированы генерацией certs.Ensure)
	certDir := filepath.Dir(cfg.API.CA)
	// OSC CA-preflight (фаза-1 К2, osc_deploy.go): отпечаток локального ca.crt
	// vs роутерного — расхождение/нечитаемость = ОТКАЗ до upload и до
	// генерации (guard инцидента x509: генерация отминтила бы чужой корень).
	if err := r.OscCAPreflight(certDir + "/ca.crt"); err != nil {
		r.fatal(err.Error())
	}
	created, err := certs.Ensure(certDir, cfg.Host)
	if err != nil {
		r.fatal("генерация mTLS-сертификатов: " + err.Error())
	}
	fmt.Printf("  %s mTLS-сертификаты: %s\n", r.mark(true), map[bool]string{true: "сгенерированы новые (ECDSA P-256)", false: "переиспользованы существующие"}[created])
	home := certDir
	for _, pair := range [][2]string{
		{home + "/ca.crt", "/opt/etc/kgate/ca.crt"},
		{home + "/client.crt", "/opt/etc/kgate/client.crt"},
		{home + "/client.key", "/opt/etc/kgate/client.key"},
		{home + "/server.crt", "/opt/etc/kgate/server.crt"},
		{home + "/server.key", "/opt/etc/kgate/server.key"},
	} {
		b, err := os.ReadFile(pair[0])
		if err != nil {
			r.fatal("чтение " + pair[0] + ": " + err.Error())
		}
		r.upload(b, `cat > `+pair[1], "загрузка "+pair[1])
	}
	r.step("chmod 600 ключей (server+client)", `chmod 600 /opt/etc/kgate/server.key /opt/etc/kgate/client.key`)
}

// managedRenderTags — managed-набор passthrough стадии Files(): ru-exit
// считается kgate-рендером при ЭФФЕКТИВНОЙ декларации ru_exit.uri — локальной
// ИЛИ роутерной (deploy merge сохраняет роутерную учётку, ConfigAndCerts).
// Стадия Files() идёт ДО config-merge, поэтому сырой локальный yaml без uri
// (полевой laptop 23.12) не должен делать ru-exit «операторским»: после
// ротации кредов тело живого конфига разошлось бы с копией и fail-loud
// «расхождение версий» ронял бы деплой (класс самострела f1e759e8).
// Роутерный yaml не прочитан/пуст → managed пуст: без декларации демон
// ru-exit не рендерит, тег остаётся операторским, прежняя защита в силе.
func (r *Runner) managedRenderTags() map[string]bool {
	managed := map[string]bool{}
	uri := r.c.Subscription.RUExit.URI
	if uri == "" {
		if cur, err := r.routerConfig(); err == nil {
			uri = cur.Subscription.RUExit.URI
		}
	}
	if uri != "" {
		managed[subscribe.RuntimeTagRUExit] = true
	}
	return managed
}

// yamlReadScript — чтение роутерного yaml с РАЗЛИЧЕНИЕМ причин отказа
// (каскад D-4, полевой деплой №1: единый WARN «не прочитан (новая
// установка?)» маскировал и отсутствие файла, и отказ чтения по правам).
const yamlReadScript = `if [ -f /opt/etc/kgate/kgate.yaml ]; then cat /opt/etc/kgate/kgate.yaml || echo "KGATE_YAML_RC=$?"; else echo "KGATE_YAML_ABSENT"; fi`

// routerConfig — текущий yaml роутера (deploy merge ru_exit; с v1.19.2 и
// merge policies — тот же читатель). Кэш на прогон: ru_exit-merge,
// policies-merge и стадия Policies ходят в один cat (между стадиями деплоя
// yaml не пересобирается). Пусто/ошибка = «нечего мерджить» (новая
// установка): деплоится локальный конфиг как прежде.
//
// Каскад D-4: три причины отказа различимы и обрабатываются по-своему —
//   - файла нет (KGATE_YAML_ABSENT) → честная «новая установка»;
//   - файл есть, не читается (KGATE_YAML_RC=N) → «права?» — громко;
//   - файл читается, но не разбирается ЦЕЛИКОМ (строгость секции policies:
//     неизвестное подполе/ось × NO-VPN от чужого или битого yaml) →
//     lenient-извлечение СЕКЦИЙ (ru_exit + policies) — merge-критичные
//     секции доезжают, ядовитые оси санитизируются (дисциплина писателя
//     демона: NO-VPN/none осей не несёт); битые ключи пропускаются.
func (r *Runner) routerConfig() (*model.Config, error) {
	if r.routerCfgRead {
		return r.routerCfg, r.routerCfgErr
	}
	r.routerCfgRead = true
	out, err := r.ssh.run(yamlReadScript)
	if err != nil {
		r.routerCfgErr = err
		return nil, err
	}
	out = policy.StripANSI(out)
	r.routerCfgRaw = []byte(out)
	if strings.Contains(out, "KGATE_YAML_ABSENT") {
		r.routerCfgErr = fmt.Errorf("роутерный yaml отсутствует (новая установка)")
		return nil, r.routerCfgErr
	}
	if strings.Contains(out, "KGATE_YAML_RC=") {
		line := firstLine(strings.TrimPrefix(out, ""))
		r.routerCfgErr = fmt.Errorf("роутерный yaml не читается (%s) — проверь права на /opt/etc/kgate/kgate.yaml", strings.TrimSpace(line))
		return nil, r.routerCfgErr
	}
	cfg, err := model.Parse([]byte(out))
	if err != nil {
		fmt.Printf("  %s deploy: роутерный yaml не разобран целиком (%v) — merge идёт по секциям (ru_exit/policies), остальное берётся из локального конфига\n", r.warnMark(), firstLine(err.Error()))
		cfg, err = lenientRouterSections([]byte(out))
		if err != nil {
			r.routerCfgErr = err
			return nil, err
		}
	}
	r.routerCfg = cfg
	return cfg, nil
}

// mergeRouterPolicies — policies-merge (binding-persist v1.19.2, D1;
// каскад-ревью P1-3: per-key UNION вместо wholesale). Демон `policy set-*`
// усыновляет строку в секцию policies роутерного kgate.yaml — она источник
// истины для утилитных привязок. Локальный конфиг БЕЗ секции не должен
// стирать её ни при рендере (ConfigAndCerts — поле «deploy теряет поля»,
// прецедент ru_exit 23.12), ни при классификации дрейфа. Локальная секция
// ЕСТЬ — слияние ПО КЛЮЧАМ (TL-решение каскада P1-3): ключ, отсутствующий
// в локальной секции, приезжает из роутерной фиксации (иначе D1-фиксация
// умирала при первом деплое с ноутбука: рендер стирал adopted-строку,
// стадия Policies классифицировала C1 — тихий unbind); локальная побеждает
// ПО КЛЮЧУ: удаление строки из декларации ноутбука при живой утилитной
// фиксации — это уже не unbind-интент, а расхождение слоёв; снимать
// утилитную привязку следует командой (kgate policy set <объект> none),
// которая обновляет и роутерную фиксацию. Список adopted-ключей — ГРОМКО
// (имена/MAC, без секретов). Возвращает true, если merge что-то дал.
func (r *Runner) mergeRouterPolicies(dst *model.Policies) bool {
	cur, err := r.routerConfig()
	if err != nil {
		fmt.Printf("  %s deploy: роутерный yaml не прочитан (%v) — merge policies пропущен (новая установка?)\n", r.warnMark(), err)
		return false
	}
	if !policiesDeclared(cur.Policies) {
		return false
	}
	if !policiesDeclared(*dst) {
		*dst = bindings.ClonePolicies(cur.Policies)
		fmt.Printf("  %s deploy: policies сохранены из роутерной фиксации (сегментов %d, устройств %d) — в локальном блоке секции нет\n",
			r.mark(true), len(cur.Policies.Segments), len(cur.Policies.Devices))
		return true
	}
	// per-key union: ключи локальной секции неприкосновенны, роутерная
	// фиксация докатывает СВОИ ключи в рендер/классификацию
	type adoptedEntry struct{ obj, name, pol string }
	adopted := []adoptedEntry{}
	for seg, pol := range cur.Policies.Segments {
		if _, ok := dst.Segments[seg]; ok {
			continue // локальная побеждает по ключу
		}
		if dst.Segments == nil {
			dst.Segments = map[string]string{}
		}
		dst.Segments[seg] = pol
		adopted = append(adopted, adoptedEntry{"сегмент " + seg, "", pol})
	}
	for seg, sp := range cur.Policies.SegmentBindings {
		if _, ok := dst.Segments[seg]; ok {
			continue // скалярная/объектная форма того же ключа уже локальная
		}
		if dst.SegmentBindings == nil {
			dst.SegmentBindings = map[string]model.SegmentPolicy{}
		}
		dst.SegmentBindings[seg] = sp
	}
	for _, dev := range cur.Policies.Devices {
		mac := strings.ToLower(strings.TrimSpace(dev.MAC))
		found := false
		for _, local := range dst.Devices {
			if strings.ToLower(strings.TrimSpace(local.MAC)) == mac {
				found = true
				break
			}
		}
		if found {
			continue // локальная побеждает по ключу
		}
		dst.Devices = append(dst.Devices, dev)
		adopted = append(adopted, adoptedEntry{"устройство " + mac, "", dev.Policy})
	}
	if len(adopted) == 0 {
		return false
	}
	// H7 (v1.19.8, п.2): ОДИН объект = ОДНА строка «объект | имя |
	// политика | источник» вместо comma-join простыни; порядок — по ключу
	// (детерминизм diff-гигиены).
	sort.Slice(adopted, func(i, j int) bool { return adopted[i].obj < adopted[j].obj })
	fmt.Printf("  %s deploy: adopted из роутерной фиксации (%d) — локальная секция побеждает по своим ключам (утилитную привязку снимает kgate policy set <объект> none, не удаление из ноутбука):\n",
		r.mark(true), len(adopted))
	for _, e := range adopted {
		fmt.Println(objectRow(e.obj, e.name, e.pol, "роутерная фиксация"))
	}
	return true
}

func (r *Runner) NDM() {
	serverIP := r.serverIPOrFatal()
	r.phase("deploy: ndm (Proxy0, пины, DNS, политики policy-v2)")
	// Гейт Ф0 (v1.19.8, H1 + G-ISP-A): ПОСЛЕДНЕЕ read-only чтение перед первой
	// ndm-мутацией (ndm-commands.sh ниже — первый мутирующий шаг стадии).
	// Инцидент 30.12: шаблонный конфиг + поднятый Proxy0 = мёртвый дефолт при
	// живом ISP; red = ГРОМКИЙ баннер + fatal, ни одного ndmc-верба не ушло.
	f0 := r.gateF0NeverPlaceholder()
	// H14 (правило владельца 31.12): NDM-стадия — связь-рвущая мутация
	// (Proxy0, пины, DNS, политики policy-v2) под страховкой на всю стадию.
	// Откат v0 = Proxy0 up + снятие туннельного дефолта + ISP-литералы из
	// Ф0-фактов (h14ISPLiteralsFromFacts; netlink-верб в deploy-контексте
	// недоступен — мутации верба авторизованы purge-lease, поэтому ndm-форма).
	// Пробы — build-набор (egress/fwd/dns; правила в 5401-5404 при создании
	// стек легитимен — stale-проба не участвует). Ошибка арма = стадия НЕ
	// выполняется: связь-рвущая мутация без страховки запрещена.
	h14Via, h14Dev := h14ISPLiteralsFromFacts(f0)
	snH14, h14Err := r.armSafetyNetH14(SafetyNetSpec{
		Title:        "deploy: NDM-стадия (Proxy0, пины, DNS, политики)",
		RevertScript: h14DefaultRevertScript(h14Via, h14Dev, ""),
		ProbeSet:     h14ProbeSetBuild,
	})
	if h14Err != nil {
		r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, h14Err))
	}
	// все ndmc-шаги стадии — через ndmStep (per-call watchdog + ретрай,
	// hotfix3 P2: два полевых клина 20.12 по 12+ мин без таймаута); любая
	// ошибка watchdog = финальный fail-loud: продолжать деплой на
	// полуприменённом ndm нельзя, движок остаётся на прежнем конфиге.
	if _, err := r.ndmStep("ndm-commands.sh идемпотентным прогоном", `{ test -f /opt/etc/ndm-commands.sh || { echo "ndm-commands.sh missing — run kgate files first"; exit 1; }; KGATE_SERVER_IP="`+serverIP+`" sh /opt/etc/ndm-commands.sh 2>&1; }`, ndmScriptBudget); err != nil {
		r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, err))
	}
	// Presence-гейт ПЕРВЫМ (каскад-2, P1 — двойное подтверждение Code+Design):
	// поле «компонент Клиент прокси не докачался» (EAEU-облако компонентов за
	// DNS/ТСПУ-подменой провайдера). Прежний безусловный verify standby ронял
	// ВЕСЬ деплой ДО best-effort установки компонента: без Proxy0 верб
	// `ip route 0.0.0.0/0 Proxy0` маршрут не создаёт. Fallback-режим демона
	// (iptables :1081) легитимен и задокументирован — отсутствие Proxy0 =
	// громкий WARN + skip verify, а не провал деплоя.
	probe, err := r.ndmStep("проба интерфейса Proxy0 (presence-гейт)", `ndmc -c "show interface Proxy0"`, ndmProbeBudget)
	if err != nil {
		r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, err))
	}
	if proxy0Missing(probe) {
		fmt.Printf("  %s PROXY0-MISSING: компонент ndm «Клиент прокси» не докачался — демон перейдёт в fallback (iptables :1081)\n", r.warnMark())
		fmt.Println("      WARNING: verify standby 0/0 via Proxy0 ПРОПУЩЕН (fallback-режим легитимен); после докачки компонента переприми kgate deploy")
	} else if n, known := r.liveVPNBindingsCount(); known && n == 0 {
		// H13 (поле 31.12, Netcraze): при нуле живых VPN-привязок (HS-захват
		// osc pre-HS: host+segment) таблице политики VPN дефолт не нужен —
		// ndm его не рендерит, финальный вердикт сам классифицирует отсутствие
		// standby как «fallback-режим легитимен». Прежний безусловный verify
		// ронял ЗДОРОВЫЙ деплой rc=1 («deploy завершён С ОШИБКАМИ») ровно на
		// чистой установке с дефолт-политикой И1 (никто не привязан). Счётчик
		// неизвестен (osc не снят/деградировал) или привязки есть — verify
		// остаётся fail-closed (класс KN-1810: привязанный ПК без standby =
		// чёрная дыра).
		fmt.Printf("  %s verify standby 0/0 via Proxy0 ПРОПУЩЕН честно: живых VPN-привязок 0 (HS-захват osc) — таблице политики VPN дефолт не нужен, fallback-режим легитимен (H13); после привязки устройства в VPN переприми kgate deploy\n", r.warnMark())
	} else {
		// standby-default verify (field 2026-12-05, инвертировано): маршрут
		// 0/0 via Proxy0 ОБЯЗАН существовать — приоритет 1200 держит его
		// standby (глобальный дефолт = ISP), а без него таблица политики VPN
		// остаётся без дефолта и привязанные устройства уходят в чёрную дыру
		// (live-воспроизведение на KN-1810: привязал ПК — связь пропала).
		// Verify только при существующем Proxy0; неубедительная проба
		// (пустой вывод/мусор транспорта) НЕ считается отсутствием —
		// verify остаётся (fail-closed как прежде).
		// set -e (wave-2 F2); E3-B (волна E, поле 28.12): MISSING внутри
		// окна материализации (лестница 1/2/4/8с, ~39с) — поле фиксило
		// rc=1 на route в ctrl: pending при здоровом финале; финальный
		// вердикт за окном — прежний честный красный.
		if err := r.ndmVerifyStandby("verify standby 0/0 via Proxy0 (дефолт таблицы политики VPN)", standbyVerifyScript, ndmVerifyBudget); err != nil {
			r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, err))
		}
	}
	// best-effort доставка компонента: manifest refresh + queue + commit.
	// Докачка идёт фоном и применяется при следующем ребуте роутера; на
	// ТСПУ-провайдерах канал может быть закрыт — шаг не фейлится.
	// binding-persist v1.19.2 (D2, аудит 7711424d, поле 23.12): шаг гейтен
	// фактом ОТСУТСТВИЯ Proxy0 — прежний безусловный `components install
	// proxy` + commit на роутере с ЖИВЫМ Proxy0 «реактивировал» компонент,
	// и ndm снёс явные host-биндинги (ip hotspot host … policy). Снос
	// прилетал в NDM-стадию — ДО стадии Policies и ДО открытия окна
	// ride-through, поэтому ни окно (захватывает состояние ПОСЛЕ ndm), ни
	// тихий декларационный apply того же прогона его не закрывали; при
	// keep-дефолте U4 (прежнем) потеря ещё и переживала деплой. При живом
	// Proxy0 шаг бессмыслен (компонент установлен, его версией kgate не
	// управляет) — риск без выгоды убран целиком; при отсутствующем Proxy0
	// шаг нужен, а его потенциальный снос (в т.ч. отложенный, после ребута)
	// закрывает стадия Policies ЭТОГО же прогона: дефолт U4 — реставрация
	// (D3, policies_drift.go resolveDrift), baseline пишется утилитой
	// (D1, daemon/policy_persist.go). Surround capture/re-assert вокруг
	// шага сознательно НЕ выбран: отложенное применение («докачка фоном,
	// применяется при ребуте») re-assert вокруг шага не накрывает вовсе,
	// а синхронный кейс уже накрыт конвейром NDM→Policies — второй захват
	// дублировал бы механику окна в обход её же fail-closed дисциплины.
	if !proxy0Missing(probe) {
		fmt.Printf("  %s ndm-компонент «Клиент прокси» не перевыставляется: Proxy0 есть — install/commit при живом Proxy0 реактивирует компонент и сносит host-биндинги (поле 23.12)\n", r.mark(true))
	} else if _, err := r.ndmStep("ndm-компонент «Клиент прокси» (best-effort, Proxy0 отсутствует)", `ndmc -c "components check" >/dev/null 2>&1; ndmc -c "components install proxy" 2>&1 | head -n 2; ndmc -c "components commit" 2>&1 | head -n 2; echo "commit issued (докачка фоном, применяется при ребуте)"`, ndmCompBudget); err != nil {
		r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, err))
	}

	// system configuration save ПОСЛЕ подъёма Proxy0: веб-переключатель читает
	// конфиг-вью (show.sc.interface up), и для объекта, хоть раз тронутого
	// вебом/RCI, up-узел в нём материализуется ТОЛЬКО явным save — без него
	// тумблер в дашборде рисует OFF при рабочем туннеле (см. investigate:
	// kgate-session-reports/tumbler-verdict.md). Save также фиксирует intent
	// "up" во flash — после ребута ОС уважает его.
	if _, err := r.ndmStep("system configuration save (веб-модель тумблера + intent up)", `set -e
# set -e + явный ассерт (wave-2 F2): провал save стопает шаг ДО записи intent —
# иначе intent=up пишется при НЕсохранённом флеше и переживает ребут ложью
ndmc -c "system configuration save" || { echo "ndmc save FAILED — intent НЕ записывается"; exit 1; }
echo saved
mkdir -p /opt/etc/kgate
# ГРОМКОЕ предупреждение при перевороте явно выключенного владельцем туннеля (wave-1 B4):
if [ -f /opt/etc/kgate/intent ] && [ "$(cat /opt/etc/kgate/intent 2>/dev/null)" = "down" ]; then
  echo "WARNING: существовал intent=down (туннель явно выключен владельцем) — deploy ПЕРЕВОРАЧИВАЕТ его в up"
  echo "WARNING: если это не ожидаемо — после deploy выполни: kgate toggle off"
fi
echo up > /opt/etc/kgate/intent`, ndmSaveBudget); err != nil {
		r.fatal(fmt.Sprintf("%s (%v)", ndmStageFailMsg, err))
	}
	// Гейт Ф2 (v1.19.8, H2 G-ISP-B): после ВСЕХ ndm-мутаций стадии main-default
	// обязан ОСТАТЬСЯ на ISP (композиция, не только присутствие standby);
	// флип → ремедиация toggle-down-прецедентом + останов + вердикт-блок.
	r.gateISPPostSave(f0)
	// H14: disarm страховки стадии — после успешного Ф2-гейта. Не-confirmed
	// вердикт = деплой прерван: rolled_back вернул до-стадийное состояние,
	// rollback_channel_dead = ручное вмешательство (fail-loud, не молча).
	if v := snH14.Disarm(); v != VerdictConfirmed {
		r.fatal(fmt.Sprintf("%s: страховка H14 NDM-стадии вернула %s — живость после мутаций не подтверждена, деплой прерван (И2)", ndmStageFailMsg, v))
	}
}

func (r *Runner) Services() {
	r.phase("deploy: services")
	// stop+start, не restart: у S99, развёрнутого старыми версиями kgate,
	// restart-кейса нет — --only services обязан работать с любой генерацией скрипта
	// kgate-1.4.4: принудительно свежий sing-box — живой старый процесс
	// (переживший killall) больше НЕ усыновляется свежим демоном: перед
	// стартом демона глушим движки и чистим их pidfiles, иначе конфиги,
	// заменённые files-стадией, не вступают в силу
	servicesScript := `set -e
# set -e (wave-2 F2); stop/killall «нет процесса» легитимен — || true,
# финальный status остаётся честным гейтом шага
# deploy-маркер: супервизор/автообновление ≤4.5 мин НЕ делают web-switch
# adoption (TTL — crash-fallback; CLI снимает маркер по любому вердикту —
# «деплой кончился = тик свободен»). Окно рестарта движка выглядит как
# «внешнее выключение» — поле 2026-11-11. REFRESH — атомарной формой
# (колесо 8 design P3-1, nit-2 колеса 7): голая date>файл = truncate, обрыв
# дозаполнения оставлял пустое тело = «не окно» = fail-open супервизора;
# tmp+mv оставляет либо старое значение, либо новое. mkdir здесь не нужен —
# каталог создан входным взводом (internal/deployer/stages.go deployEpochStampFn до стадий,
# вкл. --only services; провал взвода = отказ деплоя).
` + deployEpochRefreshScript + `
/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true; sleep 1
killall -9 sing-box xray 2>/dev/null || true
rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid
sleep 1
/opt/etc/init.d/S99kgate start
# poll вместо фиксированного sleep: свежий движок инициализируется дольше 4с
# (поймано в поле на v1.4.4: status на +4с падал, стек при этом поднимался)
i=0
while [ $i -lt 20 ]; do
  /opt/etc/init.d/S99kgate status >/dev/null 2>&1 && break
  sleep 1
  i=$((i+1))
done
/opt/etc/init.d/S99kgate status`
	r.step("S99kgate stop + свежий движок + start + статус", servicesScript)
	// clear-on-done (v1.19.0 leg-1, архком п.3b): штамп ставится не в dry,
	// снятие — на выходе deploy-команды после автогейта, по любому вердикту
	// (носитель — internal/deployer/stages.go); провал шага не отключает снятие — rm -f идемпотентен, а
	// зависший маркер при незакрытом окне дороже лишнего ssh-хопа.
	if !r.dry {
		r.deployEpochStamped = true
	}
}

// deployEpochClearScript — снятие deploy.epoch. Идемпотентен (rm -f): чистый
// роутер/снятый TTL — не ошибка.
const deployEpochClearScript = `rm -f /opt/etc/kgate/deploy.epoch`

// deployEpochStampScript — ЕДИНСТВЕННАЯ форма взвода штампа деплоя для всех
// писателей (фикс-волна 5C design P2-1 + колесо 6 design P3-1/security P3-1):
// honest-форма, как arm-скрипт окна reinstall (5A design F1 / 5C security
// P2): провал записи/подтверждения — rm + FAILED + rc=1, «успех» печатается
// только после видимого числа в файле. Прежний вход деплоя штампа НЕ имел
// (голая date-строка жила только в Services) — стадии files/config/ndm
// шли минуты с пустым g1/g2, и reinstall входил параллельно.
// mkdir — ЭТАП взвода, а не опциональный хвост (колесо 6 design P3-1): без
// него голый деплой на роутере без каталога kit умирал «stamp FAILED» ещё до
// стадий; предки (бывший CLI-штамп apply и arm-скрипт окна reinstall) его
// имели всегда. Read-back strict-числом закрывает и «рваное тело»: пустое
// после оборванной записи — не «не окно», а отказ взвода (5C security P2
// дисциплина, применённая теперь ко всем писателям одним байтом).
// Запись — tmp+mv (колесо 8 design P3-1, nit-2 колеса 7): truncate-then-write
// на живом файле оставлял наблюдателю пустое тело в окне между truncate и
// дозаполнением («не окно» = fail-open супервизора); rename атомарен — файл
// всегда несёт либо прежнее, либо полное новое значение. Read-back оставлен
// поясом: mv не обязан был состояться при мёртвом date, а честный шаг
// проверяет результат, а не путь к нему.
const deployEpochStampScript = `mkdir -p /opt/etc/kgate && date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$ && mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch && grep -q '[0-9]' /opt/etc/kgate/deploy.epoch && echo "deploy epoch stamped" || { rm -f /opt/etc/kgate/deploy.epoch /opt/etc/kgate/deploy.epoch.tmp.$$; echo "deploy epoch stamp FAILED"; exit 1; }`

// deployEpochRefreshScript — единый дом internal/opwindow (F3), алиас.
const deployEpochRefreshScript = opwindow.DeployEpochRefreshScript

// StampDeployEpoch — взвод deploy.epoch на ВХОДЕ деплоя, сразу за
// window/lease choke'ом и до первой мутации (фикс-волна 5C design P2-1;
// инвариант ADR-0005 §3 класса «взвод до мутации»): живой штамп отказывает
// reinstall (g1/g2, DeployEpochRefusal) на всём протяжении стадий, а не
// только с момента Services. Провал взвода = деплой ОТКАЗАН до первой
// мутации (незаложированный вход без координации опаснее отказа).
// Снятие — без изменений: clear-on-done (ClearDeployEpoch по любому
// вердикту, internal/deployer/stages.go) + TTL-зеркало демона как crash-fallback. Services
// перезабивает штамп перед рестартом движка (TTL-refresh: долгий деплой
// не «протухает» в момент остановки стека).
func (r *Runner) StampDeployEpoch() error {
	if r.dry {
		return nil
	}
	if err := r.stepErr("deploy.epoch: взвод окна деплоя (до первой мутации, 5C design P2-1)", deployEpochStampScript); err != nil {
		return err
	}
	// FINALLY-снятие (ClearDeployEpoch) привязано к факту записи, а не к
	// достижению Services: отказ/крах наfiles-стадии не оставляет висеть
	// живого штампа без владельца.
	r.deployEpochStamped = true
	return nil
}

// ClearDeployEpoch — FINALLY-снятие deploy-маркера по любому вердикту CLI
// (v1.19.0 leg-1, архком 23.12 п.3b): «деплой кончился = тик свободен».
// Вызывается после пост-своп/автогейт-вердикта; внутренняя точка — defer в
// ApplyConfigWithGate. Провал транспорта — WARN, НЕ отказ вердикта: маркер
// погаснет TTL (crash-fallback), как при смерти CLI до снятия.
func (r *Runner) ClearDeployEpoch() {
	if !r.deployEpochStamped || r.dry {
		return
	}
	r.deployEpochStamped = false
	if _, err := r.ssh.run(deployEpochClearScript); err != nil {
		fmt.Printf("  %s снятие deploy-маркера не удалось (%v) — окно погаснет само по TTL (≤4.5 мин, crash-fallback)\n", r.warnMark(), err)
		return
	}
	fmt.Printf("  %s снятие deploy-маркера: супервизор/автообновление снова работают (деплой кончился — тик свободен)\n", r.mark(true))
}

// ---- destroy ----

// stepErr / uploadErr — обёртки над reporting-механикой Runner: возвращают
// ошибку, если счётчик failures вырос за время шага (wave-1 review MAJOR-4:
// push-контракт подписки обязан быть честным).
func (r *Runner) stepErr(label, script string) error {
	before := r.failures
	r.step(label, script)
	if r.failures > before {
		return fmt.Errorf("шаг провален: %s", label)
	}
	return nil
}

func (r *Runner) uploadErr(data []byte, cmd, label string) error {
	before := r.failures
	r.upload(data, cmd, label)
	if r.failures > before {
		return fmt.Errorf("передача провалена: %s", label)
	}
	return nil
}

// FetchLiveSingBoxConfig returns the live engine config from the router
// (/opt/etc/sing-box/config.json); (nil, nil) — файла НЕТ (чистый роутер,
// subscribe до deploy). «Файл есть, но пуст/нечитаем» — это НЕ «чистый
// роутер»: молча пропустить passthrough значило бы заменить конфиг без
// операторских аутбаундов — поэтому пустой/нечитаемое тело = ошибка
// (P3-fix TL-гейта 17.12: различаем маркерами absent/empty/present/readfail,
// вывод без ожидаемого маркера = сбой транспорта, тоже ошибка).
// Источник истины по outbounds для passthrough (design-P2 17.12): владение
// не проверить на нечитаемом конфиге — ошибка возвращается, вызывающий
// обязан отменить замену конфига (тихий merge стёр бы операторские
// аутбаунды). Тело НИКОГДА не печатается в консоль — в аутбаундах
// uuid/пароли; stderr глушится в скрипте (exec мержит stderr в вывод).
// Чтение — через readState (pty; 3 попытки — 2 ретрая, как show-стадии): non-pty run()
// интермиттентно отдаёт ПУСТОЙ вывод с nil-ошибкой ssh (Entware sshd 19.12,
// живой пробник: echo X 2/3 пусто; ptyRun 3/3 с выводом; полевой кейс
// 2026-11-12) — на run() subscribe add падал «ssh-вывод без маркера ("")»
// 2/2 попыток. Скрипт — чистое чтение (cat), ретрай идемпотентен.
// pty-рендер (ANSI-коды, CRLF) снимается StripANSI до маркер-разбора
// (маркер-равенство через TrimSpace, тело без \r — json.Unmarshal
// whitespace терпит, но чистое тело надёжнее).
// liveConfigPath — путь живого конфига движка на роутере: единый источник
// строки для ssh-скриптов и сообщений об ошибках.
const liveConfigPath = "/opt/etc/sing-box/config.json"

func (r *Runner) FetchLiveSingBoxConfig() ([]byte, error) {
	const marker = "KGATE_LIVE_CONFIG="
	script := `f=` + liveConfigPath + `
if [ ! -e "$f" ]; then echo "` + marker + `absent"
elif [ ! -s "$f" ]; then echo "` + marker + `empty"
else
  echo "` + marker + `present"
  cat "$f" 2>/dev/null || echo "` + marker + `readfail"
fi`
	out, ok := r.readState(script)
	if !ok {
		// readStateRetrying возвращает "" при провале всех попыток — сам
		// пустой вывод с nil-ошибкой и есть полевой симптом; текст ошибки
		// сохранён (пин «без маркера» в deploy_pushconfig_test).
		return nil, fmt.Errorf("живой конфиг роутера: ssh-вывод без маркера состояния (%q) — сбой транспорта, замена конфига отменена", out)
	}
	out = policy.StripANSI(out)
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), marker) {
		return nil, fmt.Errorf("живой конфиг роутера: ssh-вывод без маркера состояния (%q) — сбой транспорта, замена конфига отменена", strings.TrimSpace(firstLine(out)))
	}
	switch strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), marker)) {
	case "absent":
		return nil, nil
	case "empty":
		return nil, fmt.Errorf("живой конфиг роутера: %s существует, но ПУСТ — движок на таком не работает; разберитесь с файлом на роутере (замена конфига отменена)", liveConfigPath)
	case "present":
		// тело = всё после строки-маркера; хвостовой readfail = cat сорвался
		for _, ln := range lines[1:] {
			if strings.TrimSpace(ln) == marker+"readfail" {
				return nil, fmt.Errorf("живой конфиг роутера: %s не читается (cat провален) — владение outbounds не проверить, замена конфига отменена", liveConfigPath)
			}
		}
		body := strings.Join(lines[1:], "\n")
		if strings.TrimSpace(body) == "" {
			return nil, fmt.Errorf("живой конфиг роутера: %s читается, но тело пустое — сбой передачи, замена конфига отменена", liveConfigPath)
		}
		return []byte(body), nil
	default:
		return nil, fmt.Errorf("живой конфиг роутера: неизвестный маркер состояния %q — замена конфига отменена", lines[0])
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// pushSubscriptionConfig — зеркало PushConfig-дисциплины для deploy-пути
// Files() (P2-fix TL-гейта 17.12): merged-конфиг подписки содержит
// операторский контент as-is (passthrough), и голый `cat` поверх живого
// конфига без валидации мог положить движок невалидным JSON. Схема PushConfig:
// upload в .new → sing-box check НА роутере → при провале .new удаляется
// (живой конфиг не тронут, роутер продолжает работать как работал) → при
// успехе backup + атомарный swap (mv в одной файловой системе).
// Осознанные отличия от PushConfig:
//   - без рестарта: deploy-поток перезапускает стек стадией Services();
//     рестарт здесь оставил бы стек в двойном рестарте за один прогон;
//   - check исполняется только при установленном бинаре: на чистом роутере
//     /opt/sbin/sing-box появляется ниже, в untar-шаге Files() — проверять
//     нечем; пропуск печатается громко (содержимое .new уже прошло check
//     при apply), а не глотается молча.
//
// Ошибка возвращается, а не r.fatal: fatal-path (os.Exit) не тестируем,
// ветку провала пиннит тест; Files() превращает её в fatal — у deploy-стадии
// нет канала ошибок.
func (r *Runner) pushSubscriptionConfig(b []byte) error {
	if !json.Valid(b) {
		return fmt.Errorf("конфиг подписки: невалидный JSON — роутер не трогаю")
	}
	// 1. upload to .new — живой конфиг не обрезаем in place (mkdir — чистый
	// роутер в порядке «subscribe до deploy»); при обрыве передачи
	// полуписанный .new подчищается
	if err := r.uploadErr(b, `mkdir -p /opt/etc/sing-box && cat > /opt/etc/sing-box/config.json.new`, "конфиг из подписки (.new, проверка перед заменой)"); err != nil {
		r.step("откат: .new удалён, живой конфиг не тронут", `rm -f /opt/etc/sing-box/config.json.new`)
		return fmt.Errorf("передача .new провалена — существующий config.json НЕ заменён: %w", err)
	}
	// 2. validate on the router: полный путь — PATH демона не гарантирует
	// /opt/sbin (идиома PushConfig); нет бинаря — громкий SKIP (см. шапку)
	if err := r.stepErr("sing-box check (config.json.new)", `if [ -x /opt/sbin/sing-box ]; then /opt/sbin/sing-box check -c /opt/etc/sing-box/config.json.new; else echo "check SKIPPED: /opt/sbin/sing-box ещё не установлен (чистый роутер) — конфиг проверялся при apply"; fi`); err != nil {
		r.step("откат: .new удалён, живой конфиг не тронут", `rm -f /opt/etc/sing-box/config.json.new`)
		return fmt.Errorf("sing-box check провален — существующий config.json НЕ заменён: %w", err)
	}
	// 3. backup + atomic swap: backup только если есть что бэкапить;
	// echo — только после успешного mv, иначе маскирует его провал
	return r.stepErr("swap: backup → атомарная замена", `if [ -f /opt/etc/sing-box/config.json ]; then cp -f /opt/etc/sing-box/config.json /opt/etc/sing-box/config.json.bak || { echo "backup FAILED"; exit 1; }; fi
mv -f /opt/etc/sing-box/config.json.new /opt/etc/sing-box/config.json && echo swapped`)
}

// routerSubStatePath — путь состояния подписки НА РОУТЕРЕ: единый источник
// строки для ssh-скриптов (зеркало liveConfigPath; то же имя, что пишет
// PushSubscriptionState и читает демон через subscribe.RouterStatePath).
const routerSubStatePath = "/opt/etc/kgate/subscribe-state.json"

// FetchSubscriptionState — чтение роутерного состояния подписки (subscribe-
// bootstrap 19.12): CLI apply достаёт пины hostname→IP (state.Resolved) для
// hostname-узлов, которые ноутбучный DNS не резолвит (домен под фильтром —
// главный ротационный кейс HYST-058). Чтение через readState (pty; 3 попытки — 2 ретрая)
// — та же дисциплина, что FetchLiveSingBoxConfig: non-pty run() интермиттентно
// отдаёт пустой вывод с nil-ошибкой (Entware sshd, полевой кейс 19.12).
// absent → (nil, nil) — bootstrap, состояния ещё нет (первый apply): НЕ ошибка,
// пинов просто нет. empty/readfail/битый транспорт — fail-loud: молча потерять
// пины = hostname-узлы в конфиге при мёртвом DNS роутера.
//
// Известное ограничение (P3 ре-ревью d28ee5d2 — задокументировано наблюдением,
// в этой волне НЕ чинится): readState-ретрай покрывает только ПУСТОЙ вывод
// (Entware-квирк), PARTIAL-тело маркер-протокол не ловит — обрезанное cat-ом
// тело прошло бы как «present». Последствие ограничено: ParseRouterState в
// internal/deployer/deployer.go (subscribe-вход) отвергает битый JSON → apply отменён ДО PushConfig (роутер не тронут;
// деградация = доступность, не корректность — пины молча не теряются). Файл
// состояния <1KB (вероятность обрыва в pty-канале ничтожна); честный фикс =
// протокол целостности (хвостовой маркер/длина) в readState, общем на
// 4 call-site — отдельный тикет, если поле покажет случай.
func (r *Runner) FetchSubscriptionState() ([]byte, error) {
	const marker = "KGATE_SUB_STATE="
	script := `f=` + routerSubStatePath + `
if [ ! -e "$f" ]; then echo "` + marker + `absent"
elif [ ! -s "$f" ]; then echo "` + marker + `empty"
else
  echo "` + marker + `present"
  cat "$f" 2>/dev/null || echo "` + marker + `readfail"
fi`
	out, ok := r.readState(script)
	if !ok {
		return nil, fmt.Errorf("состояние подписки роутера: ssh-вывод без маркера состояния (%q) — сбой транспорта, apply отменён", out)
	}
	out = policy.StripANSI(out)
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), marker) {
		return nil, fmt.Errorf("состояние подписки роутера: ssh-вывод без маркера состояния (%q) — сбой транспорта, apply отменён", strings.TrimSpace(firstLine(out)))
	}
	switch strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), marker)) {
	case "absent":
		return nil, nil
	case "empty":
		return nil, fmt.Errorf("состояние подписки роутера: %s существует, но ПУСТ — пины hostname→IP потеряны; разберитесь с файлом на роутере (apply отменён)", routerSubStatePath)
	case "present":
		for _, ln := range lines[1:] {
			if strings.TrimSpace(ln) == marker+"readfail" {
				return nil, fmt.Errorf("состояние подписки роутера: %s не читается (cat провален) — пины hostname→IP не проверить, apply отменён", routerSubStatePath)
			}
		}
		body := strings.Join(lines[1:], "\n")
		if strings.TrimSpace(body) == "" {
			return nil, fmt.Errorf("состояние подписки роутера: %s читается, но тело пустое — сбой передачи, apply отменён", routerSubStatePath)
		}
		return []byte(body), nil
	default:
		return nil, fmt.Errorf("состояние подписки роутера: неизвестный маркер состояния %q — apply отменён", lines[0])
	}
}

// PushSubscriptionState заливает файл состояния подписки НА РОУТЕР
// (/opt/etc/kgate/subscribe-state.json, 0600, атомарная замена) — владение
// прошлой подписки для daemon-side автообновления (v1.17.0): без него демон
// не может отличить узлы прошлой подписки от операторских аутбаундов и
// refresh навсегда откладывается (degraded bootstrap). Зовёт
// ApplyConfigWithGate (healthgate.go) ПОСЛЕ подтверждённого PushConfig — порядок «конфиг сначала, состояние после»
// (push-first доктрина wave-1 MAJOR-4). Провал передачи подчищает .new и
// возвращает ошибку — вызывающий решает (CLI: громкий WARN, apply не отмена).
func (r *Runner) PushSubscriptionState(b []byte) error {
	if !json.Valid(b) {
		return fmt.Errorf("состояние подписки: невалидный JSON — роутер не трогаю")
	}
	if err := r.uploadErr(b, `mkdir -p /opt/etc/kgate && cat > /opt/etc/kgate/subscribe-state.json.new`, "передача состояния подписки (.new)"); err != nil {
		r.step("откат: .new удалён", `rm -f /opt/etc/kgate/subscribe-state.json.new`)
		return fmt.Errorf("передача .new провалена — состояние НЕ записано: %w", err)
	}
	// атомарная замена; 0600 ДО mv (P3-3 фикс-волны 19.12: chmod ПОСЛЕ mv
	// оставлял окно world-readable state с токеном <SUBID> между mv и chmod)
	return r.stepErr("swap состояния: 0600 до mv → атомарная замена", `chmod 600 /opt/etc/kgate/subscribe-state.json.new && mv -f /opt/etc/kgate/subscribe-state.json.new /opt/etc/kgate/subscribe-state.json && echo swapped`)
}

// PushConfig uploads a generated sing-box config (subscription mode),
// validates it ON the router, swaps atomically with a backup and restarts
// the stack. Returns an error instead of silently succeeding
// (wave-1 review MAJOR-4/5): the caller must not record state unless this
// confirms success, and a check failure must leave the live config intact.
// Clean-router tail (гейт 19.12): в порядке «subscribe до deploy» на роутере
// ещё нет /opt/etc/sing-box и config.json — upload создаёт каталог (mkdir
// -p), backup условный (жёсткий cp ронял бы своп без config.json), а
// оборванная передача подчищает полуписанный .new (зеркало
// pushSubscriptionConfig; check остаётся жёстким — apply идёт после deploy).
func (r *Runner) PushConfig(merged []byte) error {
	if !json.Valid(merged) {
		return fmt.Errorf("merged config: невалидный JSON — роутер не трогаю")
	}
	// DNS-POISON ИНВАРИАНТ (hotfix3): push-поверхность CLI apply — тот же
	// рубеж, что deploy.Files перед pushSubscriptionConfig (мердж-скелет
	// несёт dns-секцию as-is; полевой инцидент 20.12). Санитизация
	// аддендума-4 TL: poison вырезается, final → первый чистый; fail-loud
	// (apply отменён, роутер не тронут) при все-ядо dns-секции.
	if gb, rep, gerr := policy.SanitizeDNSPoison(merged); gerr != nil {
		return gerr
	} else if rep.Poisoned() {
		merged = gb
		for _, l := range rep.LoudLines() {
			fmt.Printf("      dns-инвариант: %s\n", l)
		}
	}
	// 1. upload to .new — живой конфиг не обрезаем in place; mkdir — чистый
	// роутер в порядке «subscribe до deploy» (каталога ещё нет, голый cat
	// падал бы на передаче); при обрыве передачи полуписанный .new
	// подчищается
	if err := r.uploadErr(merged, `mkdir -p /opt/etc/sing-box && cat > /opt/etc/sing-box/config.json.new`, "передача конфига подписки (.new)"); err != nil {
		r.step("откат: .new удалён, живой конфиг не тронут", `rm -f /opt/etc/sing-box/config.json.new`)
		return fmt.Errorf("передача .new провалена — конфиг НЕ применён: %w", err)
	}
	// 2. validate on the router: невалидный merged не должен убить туннель;
	// полный путь — PATH демона не гарантирует /opt/sbin
	if err := r.stepErr("sing-box check (config.json.new)", `/opt/sbin/sing-box check -c /opt/etc/sing-box/config.json.new`); err != nil {
		r.step("откат: .new удалён, живой конфиг не тронут", `rm -f /opt/etc/sing-box/config.json.new`)
		return fmt.Errorf("sing-box check провален — конфиг НЕ применён: %w", err)
	}
	// 3. backup + atomic swap (mv в одной файловой системе): backup условный
	// — порядок «subscribe до deploy» оставляет роутер без config.json,
	// жёсткий cp ронял бы своп (гейт 19.12, зеркало pushSubscriptionConfig);
	// echo — только после успешного mv, иначе маскирует его провал
	if err := r.stepErr("swap: backup → атомарная замена", `if [ -f /opt/etc/sing-box/config.json ]; then cp -f /opt/etc/sing-box/config.json /opt/etc/sing-box/config.json.bak || { echo "backup FAILED"; exit 1; }; fi
mv -f /opt/etc/sing-box/config.json.new /opt/etc/sing-box/config.json && echo swapped`); err != nil {
		return err
	}
	// 4. restart — &&-цепочка с проверкой rc (cascade wave-2 QA): прежняя
	// `stop >/dev/null 2>&1; sleep 1; start; sleep 4; status` глотала честный
	// rc stop (BUG-S99: stop теперь может rc!=0 при непотверждённой смерти).
	// НЕ restart-кейс: у S99, развёрнутого старыми версиями kgate, его нет —
	// usage-строка с rc=0 была бы тихим NO-OP (та же причина, что в Services).
	// stop/start — верифицирующие ветки S99 (BUG-S99): rc!=0 = recycle не
	// подтверждён; финальный status (rc=1 при stopped) — второй честный гейт.
	// Цепочка — общий const s99RestartChain (healthgate.go): рестарт отката
	// health-gate обязан быть тем же подтверждённым recycle.
	return r.stepErr("рестарт sing-box (S99kgate)", s99RestartChain)
}

// Destroy undoes the deploy (the mechanical part — confirmation happens in
// the CLI verb, internal/deployer): stop the service, remove the stack files, delete the ndm objects
// (Proxy0 interface AND scenario policies — no rudiments left behind) and
// verify the running-config is clean.
// platformIsOpenWrt classifies the remote platform-detect echo. Exact match
// after TrimSpace: a substring match on "openwrt" also hits "non-openwrt" —
// the echo of Keenetic/Entware, the PRIMARY deploy target — which made
// `kgate destroy` deterministically refuse there (cascade wave-2, P1).
func platformIsOpenWrt(out string) bool {
	return strings.TrimSpace(out) == "openwrt"
}

// platformDetectKnown — замкнутое множество допустимых эхо детекта платформы.
// Пустой вывод или мусор = транзиентный сбой транспорта ssh; destroy на
// неизвестной платформе обязан отказать (fail-closed), а не продолжать
// (cascade wave-3, N-7).
func platformDetectKnown(out string) bool {
	switch strings.TrimSpace(out) {
	case "openwrt", "non-openwrt":
		return true
	}
	return false
}

// proxy0Missing — вердикт presence-пробы интерфейса Proxy0 (каскад-2, P1).
// Echo ndmc "unable to find Proxy0" / "unsupported interface type" = компонент
// «Клиент прокси» не установлен: fallback-режим демона легитимен (P1).
// Всё остальное — неубедительная проба (пустой вывод, мусор, ANSI/обрыв
// транспорта) — НЕ считается отсутствием: verify остаётся (fail-closed).
func proxy0Missing(out string) bool {
	o := strings.ToLower(policy.StripANSI(out))
	return strings.Contains(o, "unable to find proxy0") ||
		strings.Contains(o, "unsupported interface type")
}

func (r *Runner) Destroy() {
	// honest refusal on OpenWrt (wave-1 D3): destroy описан под Keenetic/Entware —
	// rm -rf /opt/etc/kgate на OpenWrt снимает симлинк, содержимое /etc/kgate
	// (intent) выживает, cleanliness-gate падает ложью; init/hotplug/shim остаются.
	out := r.step("детект платформы (OpenWrt → честный отказ)", `[ -f /etc/openwrt_release ] && echo openwrt || echo non-openwrt`)
	if !platformDetectKnown(out) {
		r.fatal(fmt.Sprintf("не удалось определить платформу роутера: %q — destroy отменён (пустой/непарсируемый вывод = сбой транспорта; продолжение вслепую опасно)", strings.TrimSpace(out)))
	}
	if platformIsOpenWrt(out) {
		r.fatal("destroy на OpenWrt НЕ поддержан (полный destroy — задача field E2E). Удали вручную:\n" +
			"      /etc/init.d/kgate disable && rm -f /etc/init.d/kgate\n" +
			"      rm -f /etc/hotplug.d/iface/50-kgate-pins /usr/bin/ndmc /bin/ndmc /usr/bin/kgate\n" +
			"      rm -rf /etc/kgate /opt/sbin /opt/etc/kgate /opt/etc/sing-box   # /opt/* — симлинки\n" +
			"      # ndm-объекты, если создавались: uci-шоу/удаление — см. docs/admin/uninstall.md")
	}
	// межкомандный lease purge (каскад волна-2 P3): destroy во время идущего
	// purge = две пары рук на одни файлы/ndm/passwd. Доказанный BUSY (живой
	// pid под /opt/var/run/kgate-purge.lock) = громкий отказ; недоказуемо
	// (транспорт flaky) = не кирпичим recovery-инструмент (fail-open
	// PurgeLeaseBusy осознан, см. комментарий там).
	if r.PurgeLeaseBusy() {
		r.fatal("на роутере идёт kgate purge (lease /opt/var/run/kgate-purge.lock, живой pid) — destroy во время purge запрещён (две пары рук на одни файлы/ndm/passwd); дождись окончания purge")
	}
	// фикс-волна 5C design P2-2: durable-штамп окна reinstall — второй гейт
	// destroy (зеркало входа purge, purgeWindowRefusal). Lease-pid видит
	// только живую сессию purge; crash-leftover окна (штамп ≤TTL) destroy
	// не видел вовсе: rm -rf /opt/etc/kgate сносил reinstall.window,
	// survivor-гард молча разоружался на ENOENT и откат НЕ происходил —
	// ADR-0005 §3 («тайм-аут ВСЕГДА откат») нарушался самим исходом
	// destroy. Форма fail-closed: живой/протухший штамп, битая форма и
	// нечитаемый штамп = отказ до первой мутации (первый мутирующий шаг —
	// S99kgate stop, ниже).
	if err := r.purgeWindowRefusal(); err != nil {
		r.fatal(err.Error())
	}
	// фикс-волна W10 design F-2: третий самогейт destroy — живой штамп
	// деплоя (deploy.epoch), зеркало входа Purge (purgeDeployEpochRefusal).
	// Reinstall гейтил его с 4A, purge — с W9, а destroy (тот же
	// rm -rf /opt/etc/kgate + ndm-снос) живого деплоя НЕ видел: сносил
	// маркер чужого мутирующего круга посреди прогона — две пары рук на
	// файлах стека/ndm. Форма fail-closed (transport-ошибка = отказ),
	// обрыв деплоера не кирпичит снос: протухший/мусорный штамп проходит
	// (паритет daemon.deployInFlight). Первый мутирующий шаг — ниже
	// (S99kgate stop), отказ обязан стоять ДО него (пин TestDestroy...).
	if err := r.destroyDeployEpochRefusal(); err != nil {
		r.fatal(err.Error())
	}
	serverIP := ""
	if r.c.ServerIP != "" {
		serverIP = r.serverIPOrFatal()
	}
	// H12 (поле 31.12, CR-041 владельца «отвала НЕ ПРИ КАКОМ раскладе»):
	// destroy сносит стек/ndm тем же классом, что purge — stale-правила в
	// таблицы 5401-5404 обязаны уйти ДО стопа стека (busybox-safe sh-путь);
	// не снято/не измерено — громкий отказ до первой мутации (И2).
	if herr := r.clearStalePolicyRulesGate(nil); herr != nil {
		r.fatal("H12 no-blackhole: " + herr.Error() + " — destroy ОТМЕНЁН до первой мутации, роутер в рабочем состоянии")
	}
	// H14 (правило владельца 31.12): destroy — связь-рвущая мутация
	// (стоп стека → Proxy0 опустится, снос пинов/объектов ndm) под
	// страховкой. Откат v0 = вернуть базу: Proxy0 up (если объект ещё
	// существует — mid-destroy) + снятие туннельного дефолта; ISP-литералы
	// в v0 не снимаются (routeBefore в destroy не читается — ndm-only форма,
	// приоритетная схема ndm возвращает ISP=700 при снятии туннельного
	// дефолта; честное ограничение зафиксировано в safetynet.go). Пробы —
	// teardown-набор (рост правил в 5401-5404 относительно базы = регресс
	// 31.12). Ошибка арма = destroy НЕ выполняется.
	snH14, h14Err := r.armSafetyNetH14(SafetyNetSpec{
		Title:        "destroy: стоп и снос стека",
		RevertScript: h14DefaultRevertScript("", "", ""),
		ProbeSet:     h14ProbeSetTeardown,
	})
	if h14Err != nil {
		r.fatal(fmt.Sprintf("destroy прерван ДО первой мутации: %v", h14Err))
	}
	fmt.Println("→ destroy: остановка и пакет")
	r.step("S99kgate stop (Proxy0 down) + opkg remove kgate", `/opt/etc/init.d/S99kgate stop 2>/dev/null
if opkg list-installed | grep -q "^kgate "; then opkg remove kgate; fi
killall kgate sing-box 2>/dev/null
echo "stack stopped"`)
	// kgate-1.4.4: killall НЕ гарантирован (поймано 06.11: sing-box пережил
	// destroy с удалёнными из-под него бинарём и конфигом и обслуживал дом
	// сутки). Эскалация до -9 и ГРОМКИЙ ассерт смерти — тихий выживший =
	// источник флапов и рассинхрона конфигов. Ассерт — pidof (имя процесса),
	// НЕ ps-греп: ps-греп матчнул собственный sh -c argv (литерал sing-box из
	// killall-строки) — ассерт красил всегда, поле 27.12 (та же улика, что и в
	// purge-стопе); pidof по имени self-match не даёт. Скоуп destroy —
	// name-level killall kgate sing-box — ассерт зеркально name-level.
	r.step("процессы мертвы (assert, SIGKILL-эскалация)", `command -v pidof >/dev/null 2>&1 || { echo "FAILED: pidof недоступен — смерть недоказуема (fail-closed)"; exit 1; }
i=0
while [ $i -lt 10 ]; do
  pidof kgate sing-box >/dev/null 2>&1 || break
  killall -9 kgate sing-box 2>/dev/null
  sleep 1
  i=$((i+1))
done
pidof kgate sing-box >/dev/null 2>&1 && { echo "FAILED: пережили killall: $(pidof kgate sing-box 2>/dev/null)"; exit 1; }
echo "processes dead"`)

	fmt.Println("→ destroy: файлы стека")
	r.step("удаление бинарей, init-скрипта, конфигов и логов", `rm -f  /opt/etc/init.d/S99kgate /opt/etc/init.d/S99kgate.disabled
rm -rf /opt/etc/kgate /opt/etc/sing-box
rm -f  /opt/etc/ndm-commands.sh /opt/sbin/kgate /opt/sbin/sing-box
rm -rf /opt/var/log/kgate*.log /opt/var/log/singbox.log
echo "stack files removed"`)

	fmt.Println("→ destroy: ndm (пины, DNS)")
	pins := ""
	if serverIP != "" {
		pins += `
ndmc -c "no ip route ` + serverIP + ` ISP"`
	}
	pins += `
ndmc -c "no ip route 77.88.8.8 ISP"
ndmc -c "no ip name-server 77.88.8.8"
echo "pins removed"`
	r.step("снятие route-pin'ов и name-server", pins)

	fmt.Println("→ destroy: ndm (объекты)")
	// декларативные dns-записи снимаются ДО политик (тот же порядок:
	// сначала зависимости, потом объекты)
	if dnsDeclared(r.c.DNS.Hosts) {
		r.step("снятие декларированных dns-записей (dns.hosts)", dnsUnbindScript(r.c.DNS.Hosts))
	}
	// декларативные dns-апстримы (kgate-015): udp name-servers + dns-proxy
	// tls/https — тот же структурный близнец, no-форма идемпотентна
	if len(r.c.DNS.Upstreams) > 0 {
		// destroy читает декларацию БЕЗ Config.Validate (model.Load не
		// валидирует; полный Config.Validate — только serve-стадия, apply
		// несёт секционные валидаторы DNS/Policies.Validate + bridge-host
		// fail-loud) — барьер инъекции стоит НА БИЛДЕРАХ unbind-скриптов
		// (dnshosts.go): fqdn — беллист model.DNSFqdnOK, upstream-server —
		// model.NdmVerbTokenOK, невалидный host рвёт quoting sh (каскад
		// security P2) и потому мост-верб на нём пропускается с громкой
		// echo-строкой (не тихо). Осиротевший мост (host валиден на apply,
		// испорчен позже) снимает структурный свип ШАГОМ НИЖЕ — независимо
		// от декларации.
		bridgeHost, err := r.c.DNSBridgeHost()
		if err != nil {
			bridgeHost = ""
		}
		r.step("снятие декларированных dns-апстримов (dns.upstreams)", dnsUpstreamsUnbindScript(r.c.DNS.Upstreams, bridgeHost))
	}
	// структурный свип мостов dns-in (каскад волна-2 P3): мост, поставленный
	// при валидном host и испорченный в декларации ПОСЛЕ apply, декларационным
	// вербом не снимается — свип читает running-config каноническим парсером
	// (scanBridgeHosts → parseUpstreamIDs) и снимает ВСЕ :5354-записи
	// независимо от декларации; cleanliness-гейт :5354 внизу красит остаток.
	// Skip-адвизори (каскад волна-4): печатается при skipped>0 НЕЗАВИСИМО от
	// hosts — mixed-случай «часть снята, часть не свипается» раньше уходил
	// без строки о нессипанных; ветка красит failures симметрично blind-sweep
	// (каскад волна-3 security: молча отчитаться «мостов нет» нельзя).
	fmt.Println("→ destroy: структурный свип мостов dns-in")
	// sample-переменные живут в скоупе функции: тот же валидированный
	// running-config обслуживает и свип мостов, и data-driven policy-вербы
	// ниже (E4-F2 — близнец purge, bad1b0a; второй cat не нужен, между
	// стадиями destroy ndm-объекты только добавочно снимаются dns-вербами,
	// множества политик это не касается)
	rcSample, rcSampleOK := r.readStateValidated(`ndmc -c "show running-config"`)
	if !rcSampleOK {
		r.failures++
		fmt.Printf("  %s running-config не читается/невалиден за 3 попытки (2 ретрая, бэкофф 2s/4s; контент-гвард: маркер NDMC_RC/rc/сигнатура ошибки/конфиг-форма) — слепой свип мостов запрещён; осиротевший мост мог остаться (проверь руками: ndmc -c \"show running-config\" | grep 5354)\n", r.mark(false))
	} else {
		hosts, skipped := scanBridgeHosts(policy.StripANSI(rcSample))
		if len(hosts) > 0 {
			r.step(fmt.Sprintf("структурное снятие мостов dns-in: %s", strings.Join(hosts, ", ")), dnsBridgeSweepScript(hosts))
		} else if skipped == 0 {
			fmt.Printf("  %s записей-мостов dns-in в running-config нет\n", r.mark(true))
		}
		if skipped > 0 {
			r.failures++
			fmt.Printf("  %s %d candidate :5354-записей не свипается (форма хоста вне барьера) — проверь руками: ndmc -c \"show running-config\" | grep 5354\n", r.mark(false), skipped)
		}
	}
	// декларативные привязки снимаются ДО удаления политик: ndm отказывается
	// удалять `no ip policy`, пока на политике остаются привязки (сегментные
	// или device-); `no policy` верб безопасен и при отсутствии привязки;
	// снимается D∪B (policy-drift-diff): ключ, выпавший из декларации, но
	// живущий в baseline, иначе заблокировал бы удаление политик
	if policiesDeclared(r.c.Policies) {
		r.step("снятие policies-привязок kgate (декларация ∪ baseline)", policiesUnbindScript(r.c.Policies, r.fetchBaselineForDestroy()))
	}
	// policy-v2: VPN/NO-VPN + legacy-эскейпы v1 (destroy обязан чистить обе
	// эпохи). E4-F2 (канон «близнецов чиним ОБА», поле 28.12) + F7 (волна-Е):
	// вербы data-driven по тому же валидированному sample (близнец purge):
	// нечитаемый rc → полный доктринальный набор (fail-loud лучше недоудаления),
	// читаемый → только фактические объекты; ndmc при rc=0 на отсутствующем
	// имени/политике эхо-ит «parse error»[7405602] — тот же класс у Proxy0.
	var polExisting map[string]bool
	if rcSampleOK {
		polExisting = existingKgatePolicyNames(policy.StripANSI(rcSample))
	}
	// F7: Proxy0-верб — по факту выборки (читаемый rc без интерфейса → тише).
	proxy0Verb := proxy0RevertVerb(rcSampleOK, policy.StripANSI(rcSample))
	r.step("удаление интерфейса Proxy0 и политик (v2 + legacy v1)", kgatePolicyRevertVerbs(polExisting)+proxy0Verb+
		`echo "ndm objects removed"`)
	// save после удаления: без него снятые ndm-объекты воскресают при ребуте
	// (running-config не равен startup; объекты жили только в running)
	// wave-3 NEW-5: СНАЧАЛА свип daemon-era /32 ISP-пинов (мульти-хост,
	// подписочные endpoint'ы — их знал только daemon), потом save: иначе save
	// окаменяет остаточные пины в startup-config навсегда
	r.step("свип daemon-era /32 ISP-пинов", `for r in $(ndmc -c "show ip route" | awk '/\/32/ && /ISP/ {split($1,a,"/"); print a[1]}' | sort -u); do ndmc -c "no ip route $r ISP"; done; echo "pin sweep done"`)
	r.step("system configuration save (фиксация удаления)", `ndmc -c "system configuration save" && echo saved`)

	fmt.Println("→ destroy: контроль чистоты")
	// PTY-канон для cleanliness-гейта (каскад волна-5 P2): образцы RC/RQ
	// читаются КАНОНИЧЕСКИ через readState (pty; 3 попытки — 2 ретрая,
	// бэкофф 2s/4s — тот же канал, что структурный свип выше), а не
	// ndmc-внутри-скрипта: без tty ndmc
	// клипует хвост running-config (канон ssh.go), и гейт на клипнутом
	// образце был бы ложно зелёным при живом осиротевшем мосте за точкой
	// клипа. StripANSI до рендера: ANSI-хвост слепил бы концевой якорь
	// `[[:space:]]*$` (остаток после :5354 не матчился бы). Скрипт сам
	// валидирует счётчики (test -eq 0): при остатках step поставит ✗ и
	// напечатает leftover=N с отступом. name-server35 — cleanliness-гейт
	// мостов dns-in (каскад волна-3 design): осиротевший мост, который свип
	// НЕ снял (форма хоста вне барьера, свип скипнулся, v6-форма), красит
	// destroy здесь — остаток `name-server <host>:5354` в running-config
	// недопустим, порт принадлежит мосту. Паттерн заякорен в конец строки
	// (каскад волна-4): соседняя чужая запись `...:53546` или v6 с хвостом-
	// гекстетом (`fd00::5354:1`) иначе давали ложное краснение — дисциплина
	// якорения как у счётчика LEFT.
	// Контент-гвард (волна-6/7 P2, аддендум W6-sec; пер-командная форма —
	// микро-раунд-7): образцы читаются readStateValidated — валидны только
	// при маркере NDMC_RC=0 (та же инвокация), без сигнатуры ошибки ndmc
	// и с формой ПО КОМАНДЕ: running-config — ndm-секции/порог конфига,
	// ip route — табличный рендер bare-IP строк (полевой зонд микро-раунда-7:
	// прежний общий конфиг-порог отвергал ЗДОРОВЫЙ рендер — destroy на
	// здоровом роутере кричал красным всегда). Текст ошибки ndmc (окна
	// деградации ndm-core) прежде грепался счётчиками до нуля — ложный
	// зелёный при живом осиротевшем мосте.
	rc, okRC := r.readStateValidated(`ndmc -c "show running-config"`)
	rq, okRQ := r.readStateValidated(`ndmc -c "show ip route"`)
	if !okRC || !okRQ {
		r.failures++
		fmt.Printf("  %s running-config/ip route не читаются/невалидны за 3 попытки (2 ретрая, бэкофф 2s/4s; контент-гвард: маркер NDMC_RC/rc/сигнатура ошибки/форма по команде) — слепой cleanliness-гейт запрещён; проверь руками: ndmc -c \"show running-config\" | grep -E '5354|Proxy0|policy VPN'\n", r.mark(false))
	} else if gate, err := cleanlinessGateScript(policy.StripANSI(rc), policy.StripANSI(rq)); err != nil {
		r.failures++
		fmt.Printf("  %s cleanliness-гейт не рендерится (%v) — проверь руками: ndmc -c \"show running-config\" | grep -E '5354|Proxy0|policy VPN'\n", r.mark(false), err)
	} else {
		r.step("следы kgate в running-config (ожидаем 0)", gate)
	}
	// H14: disarm страховки destroy — в конце (после cleanliness-гейта).
	// Не-confirmed вердикт красит failures громко: destroy при неподтверждённой
	// живости не считается завершённым (rolled_back = снос частично откатился,
	// rollback_channel_dead = ручное вмешательство).
	if v := snH14.Disarm(); v != VerdictConfirmed {
		r.failures++
		fmt.Printf("  %s страховка H14 destroy вернула %s — живость не подтверждена/снос откачен; проверь роутер руками (правило владельца 31.12)\n", r.mark(false), v)
	}
	fmt.Println("готово. На ноутбуке остались клиентские файлы (~/.kgate, ~/.local/bin/kgate) — удали руками, если больше не нужен клиент.")
}

// proxy0RevertVerb — F7 (design F7 + security open#2, каскад-Е): верб
// разрушения Proxy0 эмитится только при фактическом head `interface Proxy0`
// в валидном running-config (классификатор — общий rcHasNdmObject, F-9).
// ndmc при rc=0 на отсутствующем объекте печатает «argument parse
// error»[7405602] в вывод шага — прежний unconditional-верб штормил на
// каждом втором destroy.
// F-9 (design, каскад-Е C4): stderr верба заглушается ТОЛЬКО когда отсутствие
// доказано, — а при доказанном отсутствии верб не эмитится вовсе; значит на
// ЭМИТИРУЕМОМ вербе (присутствие или недоказуемая выборка) `2>/dev/null`
// быть не должно: прежняя пара «верб + глушение» прятала ровно реальный
// отказ сноса Proxy0 (живые привязки/ndm-core), превращая его в тихую
// зелёную строку. Нечитаемая выборка — верб остаётся (недоудаление хуже
// шума, открытый выбор архкома E2); parse-error-шум на отсутствующем
// объекте при rc=0 — эхо, не провал шага.
func proxy0RevertVerb(rcOK bool, rc string) string {
	if rcOK && !rcHasNdmObject(rc, "interface", "Proxy0") {
		return ""
	}
	return `ndmc -c "no interface Proxy0"` + "\n"
}

// rcHasNdmObject — ОБЩИЙ примитив «объект с head-токенами присутствует в
// running-config» (F-9, design, каскад-Е C4): top-level строка (без отступа,
// не '!' коммент-строка рендера, CRLF-толерантная), ТОЧНОЕ совпадение
// ведущих полей — `interface Proxy0Extra`/`Proxy00` head'ом `Proxy0` не
// матчится. До этого классификация «жив ли объект в running-config» жила в
// трёх рукописных копиях (rcHasNdmInterface в destroy,
// existingKgatePolicyNames в purge, hasPrefix-скан attributeRemovedLines) —
// следующий снос завёл бы четвёртую; теперь точка входа одна (скан
// attributeRemovedLines помечен там же кандидатом: у него per-line
// block-tracking, механический перенос в этом подсрезе не оправдан).
func rcHasNdmObject(rc string, head ...string) bool {
	if len(head) == 0 {
		return false
	}
	for _, raw := range strings.Split(rc, "\n") {
		f, ok := rcTopLevelFields(raw)
		if !ok || len(f) < len(head) {
			continue
		}
		match := true
		for i, w := range head {
			if f[i] != w {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// rcTopLevelFields — поля top-level строки running-config; пустая/индент
// (тело блока)/'!' комментарийная строка рендера → ok=false. Единый вход
// всех классификаторов присутствия объектов (F-9).
func rcTopLevelFields(raw string) ([]string, bool) {
	l := strings.TrimRight(raw, "\r")
	if l == "" || l[0] == ' ' || l[0] == '\t' || l[0] == '!' {
		return nil, false
	}
	return strings.Fields(l), true
}

// cleanlinessGateScript рендерит cleanliness-гейт destroy по pty-fed
// образцам (каскад волна-5 P2): счётчики LEFT/PINS/NS35 считает shell, а
// сами образцы въезжают квотированными heredoc'ами ('EOF' — контент
// shell'ом НЕ расширяется, инъекция из running-config исключена). Делимитер
// — не ndm-рендер форма; коллизия (строка буквально «KGATE_*_EOF» в
// образце) отсекается fail-loud проверкой ниже, а не молчаливой клипацией
// heredoc. StripANSI — обязанность вызывающего (см. комментарий на вызове).
// Контент-гвард образцов — на канале readStateValidated (волна-6/7 P2;
// пер-командная форма — микро-раунд-7): текст ошибки ndmc, образец без
// маркера NDMC_RC и рендер не по форме команды не доходят до рендера
// (провал попытки: 3 попытки — 2 ретрая, бэкофф 2s/4s) — скрипт получает
// доверенный образец; shell-проверки [ -n ] оставлены дешёвым
// предохранителем blind-гейта. Микро-раунд-8 W10-sec (шов PINS/trim): Go-гвард
// валидации образца матчит bare-IP строки ПОСЛЕ TrimSpace (ndmRouteRowSig на
// обрезанной строке), PINS-греп якорен к column-0 — легаси-индентированный
// рендер проходит гвард при мёртвом PINS = fail-open. Микро-раунд-9
// (W11-design+sec, полная формулировка): контракт column-0 = ЛЮБАЯ
// bare-IP строка с отступом — нарушение (не только полностью
// индентированный рендер: гибрид «column-0 default + индентированные /32»
// прежде проходил шов [IPTRIM>0 && IPCOL0=0], а PINS глядел только
// column-0 → индентированные пины невидимы). Одна нога IPIND: grep -cE
// «^[[:space:]]+IP([[:space:]]|$)» — любая индентированная bare-IP строка →
// exit 1 «рендер с отступом — контракт column-0 нарушен», ДО счётчиков
// (fail-closed; частичное окно отступа закрыто тем же грепом; микро-раунд-10
// W12-sec P3: хвост $ ловит и IP на КОНЦЕ строки — прежний хвост
// [[:space:]] требовал whitespace ПОСЛЕ IP, и индентированная bare-IP
// строка с IP на EOL проходила гейт невидимой). sed-free
// (Entware sed недоказан — прежний trim-счётчик через sed при отсутствии
// sed молча давал IPTRIM=0 и выключал шов в поле; grep -E с POSIX-классами
// доказан тем же скриптом и BusyBox'ом).
func cleanlinessGateScript(rc, rq string) (string, error) {
	delim := []struct{ name, sample string }{{"KGATE_RC_EOF", rc}, {"KGATE_RQ_EOF", rq}}
	for _, d := range delim {
		if strings.Contains(d.sample, d.name) {
			return "", fmt.Errorf("образец %s содержит строку-делимитер", d.name)
		}
	}
	return `RC=$(cat <<'KGATE_RC_EOF'
` + rc + `
KGATE_RC_EOF
)
[ -n "$RC" ] || { echo "running-config query EMPTY — blind gate запрещён"; exit 1; }
RQ=$(cat <<'KGATE_RQ_EOF'
` + rq + `
KGATE_RQ_EOF
)
[ -n "$RQ" ] || { echo "ip route query EMPTY — blind gate запрещён"; exit 1; }
IPIND=$(printf '%s\n' "$RQ" | grep -cE "^[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?([[:space:]]|$)" || true)
if [ "$IPIND" -gt 0 ]; then
	echo "рендер с отступом — контракт column-0 нарушен: bare-IP строк с отступом=$IPIND — PINS-греп (^-якорь) на индентированных строках слеп (легаси-рендер с отступом, вкл. гибрид column-0 + индентированные); рендер обязан быть column-0" >&2
	exit 1
fi
LEFT=$(printf '%s\n' "$RC" | grep -cE "Proxy0|VPN-TV|VPN-Laptops-Phones|DIRECT-NOVPN|(^|[[:space:]])policy VPN([[:space:]]|$)|(^|[[:space:]])policy NO-VPN([[:space:]]|$)" || true)
PINS=$(printf '%s\n' "$RQ" | grep -cE "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/32 .*ISP" || true)
NS35=$(printf '%s\n' "$RC" | grep -c "name-server .*:5354[[:space:]]*$" || true)
echo "leftover=$LEFT pins=$PINS name-server35=$NS35"
test "$LEFT" -eq 0 -a "$PINS" -eq 0 -a "$NS35" -eq 0`, nil
}
