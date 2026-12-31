package deployer

// stages.go — тело деплой-глаголов (перенос из main.go, волна F Phase 2,
// ADR-0006 п.3 «CLI-экстракция»): флаги-состояние семейства, гейты
// подтверждения (confirmGate/purge/reinstall), сеамы wiring-тестов
// (lease/window/epoch) и runDeployStages — общий конвейер deploy/setup.
// Пакет — единственная точка, где CLI-команды склеиваются с deploy.Runner;
// роутерная поверхность (internal/cli) отсюда не видна.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"kgate/deployer/internal/deploy"
	"kgate/internal/cli"
	"kgate/internal/client"
	"kgate/internal/model"
	"kgate/internal/osc"

	"golang.org/x/term"
)

var onlyStage string
var dryRun bool
var assumeYes bool

// kgate setup (ADR-0004, волна C C1): флаги верба.
var (
	setupPath          string
	setupHost          string
	setupAdmin         string
	setupPasswordStdin bool
	setupRotate        bool
	setupPassword      string // не используется: флаг оставлен громкой ошибкой (Д3)
)

// policy-drift-diff (S2): bulk-разрешение дрейфа policy-привязок + --yes
// для скриптов (deploy; у destroy свой --yes = assumeYes).
var (
	driftKeepUser           bool
	driftEnforceDeclaration bool
	driftAdoptUser          bool
	deployYes               bool
)

// stdinIsTTY reports whether stdin is an interactive terminal (destroy
// confirmation requires one unless --yes is passed). term.IsTerminal вместо
// os.ModeCharDevice (ревью P3-R2, зеркало internal/deploy): /dev/null в cron —
// ТОЖЕ character device, и деплой по расписанию ошибочно проходил бы
// tty-гейт destroy-подтверждения.
func stdinIsTTY() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// purgeConfirmFn — сеам гейта подтверждения purge (зеркало destroy-подтверждения).
// Каскад P1: purge-RunE вызывал PurgeConfirm БЕЗУСЛОВНО — флаг --yes был
// мёртв, скриптовая инвокация всегда падала с «stdin — не терминал».
var purgeConfirmFn = deploy.PurgeConfirm

// purgeOutageBannerFn — сеам печати banner громкого предупреждения confirm-
// пути purge (волна D, фаза P0 контракта ADR-0005 / архком KGATE/P3). Ночная
// фактура 27.12: purge с --yes обесточил туннель на ~5 часов — оператор не
// видел предупреждения, поэтому banner печатается ВСЕГДА, включая --yes, ДО
// решения гейта. Он информационный: решение гейта, flow и rc не меняет
// (liveness-гейт: recovery-путь операции не блокируется). Строки — только
// deploy.PurgeOutageBannerLines (сеам для help-тестов/пинов, литеральных
// копий нет).
var purgeOutageBannerFn = func() {
	for _, l := range deploy.PurgeOutageBannerLines() {
		fmt.Println(l)
	}
}

// confirmGate — ОДИН гейт подтверждения деструктивных команд (волна 3B
// quality P3-5: purgeConfirmGate/reinstallConfirmGate были двумя идентичными
// копиями «banner → --yes → typed-confirm»; расхождение двух копий —
// классический источник тихого дрейфа контракта ADR-0005). Семантика:
// громкое предупреждение печатается ВСЕГДА, включая --yes, ДО решения
// гейта; --yes пропускает typed-подтверждение (скриптовая инвокация);
// иначе — решение за confirmFn (отказ без TTY). bannerFn/confirmFn —
// сеамы команды (тесты подставляют); tty/in — параметры, не глобальный
// stdin (детерминированный сеам теста: реальный stdin в тест-среде бывает
// TTY — предсказать нельзя).
func confirmGate(bannerFn func(), confirmFn func(tty bool, in io.Reader) (bool, error), assumeYes, tty bool, in io.Reader) (bool, error) {
	bannerFn() // громкое предупреждение ДО решения — обе ветки, --yes тоже (ADR-0005 P0/P2)
	if assumeYes {
		return true, nil
	}
	return confirmFn(tty, in)
}

// purgeConfirmGate — гейт подтверждения purge поверх confirmGate (сеамы —
// purge-баннер и purge-confirm; пины поведения живут в TestPurgeBanner*/
// TestPurgeYesSkipsConfirm).
func purgeConfirmGate(assumeYes bool, tty bool, in io.Reader) (bool, error) {
	return confirmGate(purgeOutageBannerFn, purgeConfirmFn, assumeYes, tty, in)
}

// reinstallConfirmFn — сеам гейта подтверждения reinstall (зеркало purgeConfirmFn).
var reinstallConfirmFn = deploy.ReinstallConfirm

// reinstallOutageBannerFn — сеам печати banner громкого предупреждения confirm-
// пути reinstall (волна D, фаза P2 контракта ADR-0005 / архком KGATE/P3).
// Banner печатается ВСЕГДА, включая --yes, ДО решения гейта; он информационный:
// решение гейта, flow и rc не меняет (liveness-гейт: recovery-путь операции
// не блокируется). Строки — только deploy.ReinstallOutageBannerLines (сеам для
// пинов, литеральных копий нет).
var reinstallOutageBannerFn = func() {
	for _, l := range deploy.ReinstallOutageBannerLines() {
		fmt.Println(l)
	}
}

// reinstallConfirmGate — гейт подтверждения reinstall поверх того же
// confirmGate (сеамы — reinstall-баннер и reinstall-confirm; зеркало
// purgeConfirmGate — общая реализация, волна 3B quality P3-5).
func reinstallConfirmGate(assumeYes bool, tty bool, in io.Reader) (bool, error) {
	return confirmGate(reinstallOutageBannerFn, reinstallConfirmFn, assumeYes, tty, in)
}

// deployLeaseBusyFn — сеам wiring-теста dispatch-порядка (волна-3 P3, зеркало
// destroy-ветки): продовая реализация — Runner.PurgeLeaseBusy; тест подменяет
// детерминированным ответом и доказывает «reject ДО любых стадий».
var deployLeaseBusyFn = func(r *deploy.Runner) bool { return r.PurgeLeaseBusy() }

// deployWindowRefusalFn — сеам гейта reinstall.window на входе деплоя
// (фикс-волна 4A design P2-1): живой штамп окна владеет файлами стека/ndm —
// деплой (и делегирующий ему setup) отказан до первой мутации. Прод —
// Runner.DeployWindowRefusal (strict+legacy-парсер, fail-closed на
// битом/нечитаемом/непроклассифицированном blue-материале, форма purgeWindowRefusal); wiring-тест подменяет
// детерминированным ответом и доказывает порядок «lease → окно → стадии».
var deployWindowRefusalFn = func(r *deploy.Runner) error { return r.DeployWindowRefusal() }

// deployEpochStampFn — сеам взвода deploy.epoch на входе деплоя
// (фикс-волна 5C design P2-1): штамп ставится СРАЗУ за window/lease
// choke'ом, до OscPreSnapshot и первой мутации — стадии files/config/ndm
// идут минуты, и с пустым штампом reinstall входил параллельно
// («две пары рук на ndm»). Wiring-тест пиняет порядок
// lease → window → epoch → стадии; прод — Runner.StampDeployEpoch.
var deployEpochStampFn = func(r *deploy.Runner) error { return r.StampDeployEpoch() }

// runDeployStages — тело деплой-верба, извлечённое для делегации `kgate setup`
// (ADR-0004 п.5: setup завершается вызовом СУЩЕСТВУЮЩЕГО deploy — тот же код,
// тот же OSC-снапшот и автогейт; вторая копия оркестрации не пишется).
// afterStage — хук стража setup: после каждой мутирующей стадии
// (files/config/ndm/services); nil = обычный deploy.
func runDeployStages(c *model.Config, afterStage func(stage string) error) error {
	after := func(stage string) error {
		if afterStage == nil {
			return nil
		}
		return afterStage(stage)
	}
	switch onlyStage {
	case "all", "files", "config", "ndm", "services":
	default:
		return fmt.Errorf("неизвестное значение --only: %q (разрешены: all, files, config, ndm, services)", onlyStage)
	}
	// policy-drift-diff: bulk-разрешение дрейфа; совместность флагов —
	// ошибка ДО любого ssh (оператор не выразил одно намерение)
	res, err := deploy.ParsePolicyResolution(driftKeepUser, driftEnforceDeclaration, driftAdoptUser)
	if err != nil {
		return err
	}
	r := deploy.New(c, dryRun)
	r.SetConfigPath(cli.CfgPath())
	r.SetPolicyResolution(res)
	r.SetAutoYes(deployYes)
	r.Preflight()
	// межкомандный lease purge (каскад волна-2 P3): deploy во время идущего
	// purge = две пары рук на одни файлы/ndm. Доказанный BUSY = громкий
	// отказ до любых стадий (dry-run не контактирует — PurgeLeaseBusy false).
	if deployLeaseBusyFn(r) {
		return fmt.Errorf("на роутере идёт kgate purge (lease /opt/var/run/kgate-purge.lock, живой pid) — deploy во время purge запрещён (две пары рук на одни файлы/ndm); дождись окончания purge")
	}
	// фикс-волна 4A design P2-1 а: durable-штамп окна reinstall (тот же
	// класс взаимного исключения; lease межкомандно не доказывает — pid
	// умирает с ssh-сессией, урок e2550f36). Choke — сразу после проб и
	// lease-гейта, до OscPreSnapshot и первой мутации; setup делегирует
	// deploy (DeployFn) и накрывается этим же choke'ом.
	if err := deployWindowRefusalFn(r); err != nil {
		return err
	}
	// фикс-волна 5C design P2-1: взвод deploy.epoch до первой мутации
	// (см. сеам выше; провал = отказ деплоя, окно деплоя не заявлено).
	if err := deployEpochStampFn(r); err != nil {
		return err
	}
	// сеам осей финального PV: health-snapshot демона (HealthSnapshot
	// разбирает КОНВЕРТ {schema, snapshot} — osc.ParseSnapshotEnvelope;
	// ошибка = бут-окно, гейт ретраит; чужая схема / ключ без snapshot =
	// fail-loud). ДО OscPreSnapshot (каскад D-1): тем же сеамом снимаются
	// pre-оси демона — база per-axis матрицы было/стало красного гейта.
	// Голый osc.ParseSnapshot здесь — ловушка «оси пустые» (v1.19.5):
	// schema-чек проходил по верхнему полю конверта, оси терялись молча.
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return client.HealthSnapshot(c)
	})
	// API-first проба живости демона (полевой дефект #4 27.12): тот же
	// PingDaemon-сеам обслуживает pre-оси (OscPreSnapshot — живой демон ДО
	// снятия базы матрицы было/стало) и пост-окно осей (PostDeployGate)
	r.SetOscDaemonUp(func() bool { return client.PingDaemon(c) })
	// OSC фаза-1 (К2): pre-HS (ssh-снапшот) + артефакт osc-state ДО
	// первой мутации (OSC-1); HS снять не удалось → без --yes отказ
	// до изменений, с --yes громкое «защита ослаблена» (TL §8.4).
	if err := r.OscPreSnapshot(c, deployYes); err != nil {
		return err
	}
	// база матрицы было/стало: egress ДО деплоя (прецедент preAlive
	// ApplyConfigWithGate); красная база = red→red keep (OSC-6)
	r.SetOscPreAlive(func() bool {
		ip, err := client.FetchExitIP(fmt.Sprintf("%s:1080", c.Host))
		if err != nil {
			fmt.Printf("      osc: baseline egress ДО деплоя: %v (красная база — регрессий egress не откатываем)\n", err)
			return false
		}
		fmt.Printf("      osc: baseline egress ДО деплоя: exit-IP %s (зелёная база — регрессия будет откатана)\n", strings.TrimSpace(ip))
		return true
	}())
	only := func(s string) bool { return onlyStage == "all" || onlyStage == s }
	if only("files") {
		r.Files()
	}
	if only("files") { // legacy migration is part of the files stage
		r.Migrate()
	}
	if err := after("files"); err != nil {
		return err
	}
	if only("config") {
		r.ConfigAndCerts(c)
	}
	if err := after("config"); err != nil {
		return err
	}
	if only("ndm") {
		r.NDM()
		r.OscInterStageBindings() // сверка биндингов=HS сразу после NDM (§4: auto-RESTORE громко)
		r.Policies()              // декларативные hotspot-привязки (после ndm: политики VPN/NO-VPN уже созданы)
		r.DNSHosts()              // декларативные dns-записи (после policies: тот же структурный близнец)
		r.DNSUpstreams()          // декларативные dns-апстримы (каскад-2: до старта демона — база ndm раньше remediation)
	}
	if err := after("ndm"); err != nil {
		return err
	}
	if only("services") {
		// RIDE-THROUGH (v1.18.9 б1, snx 3560b9ca): окно ДО остановки стека —
		// VPN-устройства переживают рестарт на direct. Идемпотентно;
		// без VPN-привязок — no-op; dry-run печатает план.
		r.RideThroughOpen()
		r.Services()
	}
	if err := after("services"); err != nil {
		return err
	}
	// DEPLOY-АВТОГЕЙТ (v1.18.9 б2, wishlist №2 68a885ef): финальный вердикт
	// ЛЮБОГО недря-деплоя — proxy0 up + egress жив, ОДИН автотоггл-ретрай,
	// иначе громкий FAIL (прецедент 23.12 21:48Z: rc=0 при Proxy0 down).
	// Окно ride-through закрывается при ЛЮБОМ исходе гейта — деплой не
	// меняет policy-стейт молча; крах CLI посреди окна закрывает тик демона.
	// daemonUp — сеам окна бута (v1.18.10, autogate-wait): одно-
	// разовая проба mTLS API различает «демон ещё бутится» (skip
	// недопустим) и «демона нет — staged/partial» (skip громкий).
	daemonUp := func() bool { return client.PingDaemon(c) }
	waitUp := func() bool { return client.WaitProxyUp(c, deploy.GateWaitUpTimeout) }
	probe := func() bool {
		ip, err := client.FetchExitIP(fmt.Sprintf("%s:1080", c.Host))
		if err != nil {
			fmt.Printf("      egress: %v\n", err)
			return false
		}
		fmt.Printf("      egress: exit-IP %s\n", strings.TrimSpace(ip))
		return true
	}
	// повторная проба egress для самоверификации отката (каскад D-5,
	// OSC-3): тот же socks-пробник, что у гейта
	r.SetOscEgressProbe(probe)
	// верификация ПОЛНОГО стека после отката (К7-A, P1): ноги
	// (а) демон жив (mTLS status) + (б) proxy0 up + (в) stack≠fallback +
	// (г) dns отвечает — эпизоды rollback-без-демона 24.12 и
	// fallback-вступления 25.12: ROLLED BACK при деградировавшем поле.
	r.SetStackHealthProbe(func() deploy.StackHealth { return client.StackHealth(c) })
	// честный бюджет деплоя до вердикта (К7-A, лег A-2в): полевой
	// протокол видит длительность ЗАРАНЕЕ (класс rc=143 — обрыв на 120s
	// без вердикта); при обрыве вердикт доедет в kgate status поле osc
	fmt.Printf("→ osc: бюджет деплоя до вердикта до ~%s (бут ≤45s + подъём ≤90s + API-first проба осей ≤135s + оси PV с settling 90s + egress-окно + откат с ретрай-стартами ×2; ветка автотоггл-ретрая может приблизиться к константе вплотную) — заложи таймаут с запасом\n",
		deploy.OscDeployGateBudget().Round(time.Second))
	gateErr := r.PostDeployGate(daemonUp, waitUp, probe)
	// clear-on-done (v1.19.0 leg-1, архком 23.12 п.3b): вердикт
	// автогейта получен (успех/FAIL/ошибка) — deploy.epoch снимается
	// FINALLY, до выноса вердикта и до os.Exit: «деплой кончился =
	// тик свободен» для flapSelfHeal/subscribeRefresh/entry_failover/
	// ridethroughTick. Провал снятия — WARN (TTL ≤4.5 мин —
	// crash-fallback), вердикт не меняет.
	r.ClearDeployEpoch()
	r.RideThroughClose()
	// OSC FINALLY (фаза-1 К2): снятие артефакта osc-state + громкий
	// конверт вердикта (зелёный = ровно один «✓ PV», не-зелёный =
	// блок; rc≠0 несут существующие пути failures/gateErr ниже)
	r.OscFinally()
	if r.Failures() > 0 {
		// H7 (v1.19.8, п.5): финальный вердикт deploy — в итоговой рамке
		// (текст-ядро строки цел, обрамление добавлено).
		fmt.Printf("\n%s\n", deploy.SummaryRule("deploy: итог"))
		fmt.Printf("deploy завершён С ОШИБКАМИ (%d стадий/шагов) — см. лог выше\n", r.Failures())
		os.Exit(1)
	}
	if gateErr != nil {
		// наследник wave-1 MINOR-4: недоказанный туннель невидим для скриптов
		// быть не должен — гейт всегда оканчивается вердиктом и rc != 0
		var gf *deploy.DeployGateFailure
		if errors.As(gateErr, &gf) {
			fmt.Println("\n" + deploy.SummaryRule("DEPLOY-АВТОГЕЙТ НЕ ПРОЙДЕН"))
			fmt.Println(gateErr.Error())
		} else {
			fmt.Println("deploy завершён с ошибкой автогейта:", gateErr)
		}
		os.Exit(1)
	}
	if !dryRun && onlyStage == "all" {
		fmt.Println("\n" + deploy.SummaryRule("туннель подтверждён автогейтом — финальная верификация"))
		time.Sleep(3 * time.Second)
		client.Status(c)
		client.Verify(c)
	}
	return nil
}
