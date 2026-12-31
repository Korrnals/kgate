// Package deployer — СЕМЕЙСТВО деплой-глаголов единого бинаря kgate
// (волна F Phase 2, ADR-0006 п.3 «CLI-экстракция»): deploy/apply, setup,
// destroy/undeploy, purge/uninstall, reinstall, subscribe, rollback, certs.
// Это ЕДИНСТВЕННАЯ точка, где CLI-команды склеиваются с deploy.Runner
// (internal/deploy); каркас корня и роутерные глаголы — internal/cli.
//
// Пофактная принадлежность (перенос строго по факту обращений main.go к
// internal/deploy): certs идёт сюда (RunE дёргает Runner.ProbeRouterCA),
// policy/doctor остаются в cli (в main.go они висели только на
// internal/client — deploy-шов фазы 1 их не задевал).
//
// Поведение единого бинаря не меняется; разнесение модулей (./deployer
// go.mod) и роутерные заглушки — фаза 3.
package deployer

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kgate/deployer/internal/deploy"
	"kgate/internal/cli"
	"kgate/internal/client"
	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/subscribe"

	"github.com/spf13/cobra"
)

// Assets — встроенные ассеты, приходящие из main.go (go:embed не ходит выше
// каталога пакета; единый источник файлов — фаза 3).
type Assets struct {
	// SubscribeSkeleton — examples/etc/sing-box/config.json: скелет
	// merged-конфига подписки (applySubscription).
	SubscribeSkeleton []byte
}

// RegisterCommands вешает деплой-семейство на корень, построенный
// cli.NewRootCmd (main.go вызывает обязательно — иначе бинарь теряет
// deploy/setup/destroy/purge/reinstall/subscribe/rollback/certs).
func RegisterCommands(root *cobra.Command, a Assets) {
	deployCmd := &cobra.Command{
		Use:     "deploy",
		Aliases: []string{"apply"},
		Short:   "деплой стека на роутер по ssh (с нуля до рабочего состояния)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDeployStages(cli.LoadOrSetupPointer(), nil)
		},
	}
	deployCmd.Flags().StringVar(&onlyStage, "only", "all", "all|files|config|ndm|services")
	deployCmd.Flags().BoolVar(&dryRun, "dry-run", false, "показать план без изменений")
	// policy-drift-diff: bulk-разрешение дрейфа policy-привязок (спека:
	// флаги взаимоисключающие; без флагов в tty — построчные вопросы,
	// вне tty или с --yes — keep-user + таблица в выводе; E3-A: свежий
	// post-purge маркер меняет авто-дефолт на enforce декларации —
	// bulk-флаги по-прежнему старше).
	deployCmd.Flags().BoolVar(&driftKeepUser, "keep-user", false, "дрейф policy: сохранить ручное состояние (все строки — keep; перекрывает и post-purge маркер)")
	deployCmd.Flags().BoolVar(&driftEnforceDeclaration, "enforce-declaration", false, "дрейф policy: вернуть декларацию (все строки — revert)")
	deployCmd.Flags().BoolVar(&driftAdoptUser, "adopt-user", false, "дрейф policy: усыновить живое в декларацию (все строки — adopt, правка kgate.yaml)")
	deployCmd.Flags().BoolVar(&deployYes, "yes", false, "глушить вопросы дрейфа (дефолт вне tty — keep-user; после свежего purge по маркеру — enforce декларации); bulk-флаг --keep-user/--enforce-declaration/--adopt-user при наличии побеждает")
	root.AddCommand(deployCmd)

	setupCmd := &cobra.Command{
		Use:   "setup",
		Short: "первая установка одним шагом: ssh-ключ + базовый конфиг + deploy (ADR-0004)",
		Long: `Одноразовый bootstrap канала клиент↔роутер (ADR-0004, архком 26.12):

  подтверждение отпечатка ssh-хоста (SHA256, да/нет ДО пароля, пин per-port)
  → одноразовый админ-пароль (/dev/tty no-echo; --password-stdin для скриптов;
    --password ЗАПРЕЩЁН; KGATE_SSH_PASSWORD — repair-only, вычищается из env)
  → установка ssh-ключа (append-only, строка с маркером «kgate-managed» и
    опциями no-port-forwarding,no-agent-forwarding; test-connect с фоллбеком)
  → verify key-auth свежим соединением (ДО любых мутаций)
  → базовый конфиг из ndm-реалий + Config.Validate
  → вызов существующего deploy (страж обоих каналов после каждой мутирующей
    фазы: key-auth жив И пароль-аут включён).

Пути входа: детекция по признакам Entware (test -d /opt/etc/init.d) — роутер
или клиент (ноутбук); неоднозначность — громкий отказ, путь задаётся флагами
--path router/--path client. Повторный запуск = «продолжить с места отказа»
(per-step SKIP, пароль не запрашивается, если key-auth уже жив).

Ротация ключа учётки (--rotate, recovery-класс — управляемый ответ на
«украденный ключ» по утверждённой модели владельца «ключ — единственный вход»):
генерирует принудительно НОВУЮ пару ключа учётки (выделенный файл рядом с
клиентским, суффикс -kgate; ключ root-канала не заменяется), включает
verify-окно (оба ключа валидны — окна недоступности нет), проверяет :2222
свежим dial с НОВЫМ ключом ДО удаления старого и только затем заменяет
kgate_authorized_keys одной маркерной строкой (старый ключ уходит вместе с
заменой файла, не append; непустое прошлое — в .bak; never-clobber: пустая/
безмаркерная запись запрещена, отказ громко с restore-подсказкой из .bak).
Запись требует root-сессии: админ-пароль один раз (Д3) через root-канал :222
(пароль-аут — канал самовосстановления) прежде firmware SFTP :22.
Владельческие authorized_keys (root, firmware) не читаются и не пишутся;
громкий лог «ротация ключа учётки: старый …отпечаток → новый …отпечаток»
(SHA256-отпечатки, материалы не печатаются).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("password") {
				return fmt.Errorf("--password ЗАПРЕЩЁН (ADR-0004 Д3): секрет светится в /proc/*/cmdline всем локальным процессам — используй --password-stdin или TTY-промпт")
			}
			if setupRotate {
				return deploy.RunRotate(deploy.SetupOptions{
					PathOverride:  setupPath,
					Host:          setupHost,
					AdminUser:     setupAdmin,
					PasswordStdin: setupPasswordStdin,
				})
			}
			return deploy.RunSetup(deploy.SetupOptions{
				PathOverride:  setupPath,
				Host:          setupHost,
				AdminUser:     setupAdmin,
				PasswordStdin: setupPasswordStdin,
				DeployFn:      runDeployStages,
				PingFn:        client.PingDaemon,
			})
		},
	}
	setupCmd.Flags().StringVar(&setupPath, "path", "", "переопределить детекцию пути: router|client")
	setupCmd.Flags().StringVar(&setupHost, "host", "", "адрес роутера (клиент-путь; иначе промпт или конфиг)")
	setupCmd.Flags().StringVar(&setupAdmin, "admin", "", "логин firmware ssh :22 для SFTP-фоллбека (дефолт $KGATE_SSH_ADMIN, затем temp)")
	setupCmd.Flags().BoolVar(&setupPasswordStdin, "password-stdin", false, "читать пароль из stdin (для скриптов; пароль нигде не сохраняется)")
	setupCmd.Flags().BoolVar(&setupRotate, "rotate", false, "ротация ключа учётки :2222 (recovery-класс: новый ключ заменяет старый атомарно, never-clobber; админ-пароль запрашивается один раз)")
	setupCmd.Flags().StringVar(&setupPassword, "password", "", "ЗАПРЕЩЁНО (ADR-0004 Д3): секрет в argv — флаг существует только для громкой ошибки")
	root.AddCommand(setupCmd)

	destroy := &cobra.Command{
		Use:     "destroy",
		Aliases: []string{"undeploy"},
		Short:   "снять стек с роутера (обратный deploy; подтверждение обязательно)",
		RunE: func(cmd *cobra.Command, args []string) error {
			c := cli.Load()
			r := deploy.New(c, dryRun)
			fmt.Println(deploy.DestroyPlan(c)) // план всегда первым — и в dry-run, и перед подтверждением
			if dryRun {
				fmt.Println("DRY-RUN — изменений не будет.")
				return nil
			}
			// H10 (поле 31.12): destroy payload НЕ передаёт — общий Preflight
			// звал гейт L6/H6 и на нём; снятие стека не имеет права зависеть от
			// встроенного payload (битый/чужой embed блокировал побег). Probe
			// (Entware/uptime/arch) остаётся.
			r.SkipPayloadGate = true
			r.Preflight()
			if !assumeYes {
				if !stdinIsTTY() {
					return fmt.Errorf("stdin — не терминал: подтверждение невозможно; для скриптов добавь --yes")
				}
				fmt.Print("\nСнять стек kgate с роутера? Введи y для продолжения: ")
				answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				answer = strings.ToLower(strings.TrimSpace(answer))
				if answer != "y" && answer != "yes" && answer != "д" && answer != "да" {
					fmt.Println("отменено — ничего не изменено")
					return nil
				}
			}
			r.Destroy()
			if r.Failures() > 0 {
				fmt.Printf("destroy завершён С ОШИБКАМИ (%d шагов) — см. лог выше\n", r.Failures())
				os.Exit(1)
			}
			return nil
		},
	}
	destroy.Flags().BoolVar(&assumeYes, "yes", false, "не спрашивать подтверждение (для скриптов)")
	destroy.Flags().BoolVar(&dryRun, "dry-run", false, "показать план без изменений")
	root.AddCommand(destroy)

	purge := &cobra.Command{
		Use:     "purge",
		Aliases: []string{"uninstall"},
		Short:   "ПОЛНОЕ удаление kgate с роутера (destroy-класс: стек, ndm, kernel, :2222, учётка, файлы; подтверждение обязательно)",
		Long: `ПОЛНОЕ удаление ВСЕХ следов kgate с роутера: стек (S99kgate, бинари,
конфиги, логи), ndm-объекты (Proxy0, политики, пины, dns-записи — ТОЛЬКО
data-driven множества kgate: NVRAM-статики владельца не трогаются),
kernel-артефакты (KILLSWITCH/KGEXITNAT/SBREDIRECT, ip rules, таблицы),
канал учётки :2222 (ревизия), учётка kgate (passwd/group/home/spool с
md5-инвариантом чужих строк), файлы инвентаря. Бэкап-тар ПЕРСИСТЕНТНЫЙ
(/opt/etc/kgate-backup — 0700/0600, digest-пин в backup.state, ` + deploy.BackupRetentionPolicyText + `, переживает ребут; restore только после digest-чека) ДО стопа
стека и любых удалений (P1: провал тара = abort до разрушений); финальный
свип (инвентарь отсутствует, do-not-touch цел) и
отчёт «удалено / сохранено / НЕ тронуто (владельческое)». openssh-server
удаляется ТОЛЬКО если живых чужих ssh-демонов нет (установщики — kgate);
iptables остаётся всегда. Идемпотентно: чистый роутер = «уже чисто».
Аварийная политика: фазы канала :2222, учётки и файлов доводятся
до конца даже при провале ndm-фазы (итог красится ошибками, полный список
хвостов — в отчёте); прерывают прогон только несозданный бэкап (тар идёт
ДО стопа стека — abort безопасен), полумёртвый стек, неснятые
kernel-остатки или живой :2222. Одновременно идёт
только один purge (lease-лок; брошенный обрывом лок снимается по мёртвому
pid при следующем прогоне). Lease межкомандный: deploy и destroy при
живом lease purge отказываются стартовать (две пары рук на одни
файлы/ndm/passwd недопустимы). Живое или протухшее окно reinstall
(штамп /opt/etc/kgate/reinstall.window) отказывает purge ДО фаз —
окно владеет файлами стека, purge под ним = две пары рук.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c := cli.Load()
			fmt.Println(deploy.PurgePlan(c)) // полный план всегда первым — и в dry-run, и перед подтверждением
			if dryRun {
				fmt.Println("DRY-RUN — изменений не будет (план не сверялся с живым состоянием роутера).")
				return nil
			}
			r := deploy.New(c, false)
			// H10 (поле 31.12): purge payload НЕ передаёт — тот же класс, что
			// destroy: снятие не зависит от встроенного payload; probe цела.
			r.SkipPayloadGate = true
			r.Preflight()
			// каскад A1 #2 / волна 3B security P3-2: живой/протухший штамп окна
			// reinstall = отказ ДО любых фаз — гейт переехал внутрь Runner.Purge
			// (самогейт сразу после dry-guard, паритет с Runner.Reinstall);
			// на call-site остался только дешёвый CLI-слой (проба/confirm)
			// идемпотентность: чистый роутер = «уже чисто» без подтверждения
			probe, perr := r.PurgeProbeLive()
			if perr != nil {
				return fmt.Errorf("purge: проба состояния роутера не выполнилась: %w", perr)
			}
			if !probe.HasWork() {
				fmt.Println("\nроутер уже чист: ни одного объекта инвентаря не найдено (идемпотентный повтор — мутаций не было)")
				return nil
			}
			fmt.Printf("\nживая проба: файлов/каталогов=%d, kernel-остатков=%d, учётка opt=%d/group=%d, :2222 слушает=%v\n",
				probe.PresentCount(), probe.Kernel, probe.AcctOpt, probe.AcctGroup, probe.ChanList)
			// typed-подтверждение (прецедент destroy/rollback): без TTY — только --yes
			// (каскад P1: гейт вызывается ТОЛЬКО без --yes — флаг скриптового
			// режима больше не мёртв)
			ok, cerr := purgeConfirmGate(assumeYes, stdinIsTTY(), os.Stdin)
			if cerr != nil {
				return cerr
			}
			if !ok {
				return nil // «отменено» уже напечатано гейтом
			}
			if err := r.Purge(); err != nil {
				fmt.Printf("purge ПРЕРВАН: %v\n", err)
				os.Exit(1)
			}
			if r.Failures() > 0 {
				fmt.Printf("purge завершён С ОШИБКАМИ (%d шагов) — см. лог выше и отчёт\n", r.Failures())
				os.Exit(1)
			}
			return nil
		},
	}
	purge.Flags().BoolVar(&assumeYes, "yes", false, "не спрашивать подтверждение (для скриптов)")
	purge.Flags().BoolVar(&dryRun, "dry-run", false, "показать план без изменений (роутер не контактируется)")
	root.AddCommand(purge)

	reinstall := &cobra.Command{
		Use:   "reinstall",
		Short: "переустановка поколения стека на живом шлюзе без разрыва туннеля (overlap-окно / swap-after-confirm; ADR-0005 P2; подтверждение обязательно)",
		Long: `ПЕРЕУСТАНОВКА поколения стека kgate на ЖИВОМ шлюзе (ADR-0005 P2, формула
overlap-окно / swap-after-confirm): прежнее поколение (blue) сносится ТОЛЬКО
после подтверждённого подъёма замены (green).

ЗЕЛЁНАЯ ФАЗА (до окна, ноль разрушений): read-only пробы (живой стек, версии,
место), MustReuse CA (комплект сертов роутера читается ДО любых удалений,
расхождение/отсутствие = отказ; генерация сертов на этом пути невозможна —
certs.Ensure не вызывается), бэкап-тар персистентный (/opt/etc/kgate-backup,
digest-пин, ` + deploy.BackupRetentionPolicyText + `) + NVRAM-снапшот, staging payload в /tmp;
ndm-commands.sh записывается на диск КАК ФАЙЛ (zero-delta ndm зелёной фазы —
исполнение только в окне).

ОКНО ПЕРЕКЛЮЧЕНИЯ (цель ≤60с, полный вердикт гейта ≤10мин — числа приёмки
ADR-0005, печатаются измеренными в отчёте): ndm-дельты → стоп стека
(verified dead) → swap (blue в /tmp aside, green на диск) → старт → гейт
автогейта (proxy0 up + egress жив + оси OSC) → system configuration save →
снос blue-aside (каскад A1 #6: save ДО сноса — при провале save материал
отката цел) → client-kit по :222 до закрытия окна.

СЛОМАННАЯ ЗАМЕНА (гейт красный): blue восстанавливается из aside и
верифицируется, честный fail-loud, снос не выполняется. Watchdog потерянного
окна — фаза P3 (survivor на роутере), не здесь.

НЕ трогается: sing-box config.json и kgate.yaml (конфиг — не поколение),
серты (MustReuse), kernel/iptables, владельческие authorized_keys, путь
управления (:22/:222). Взаимное исключение двустороннее: reinstall сам
занимает lease-лок на всю операцию (зелёная фаза → закрытие окна); идущий
purge или живое окно другого reinstall (штамп /opt/etc/kgate/reinstall.window)
отказывают reinstall, живой штамп окна отказывает и purge — две пары рук
на одни файлы/ndm запрещены.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c := cli.Load()
			fmt.Println(deploy.ReinstallPlan(c)) // полный план всегда первым — и в dry-run, и перед подтверждением
			if dryRun {
				fmt.Println("DRY-RUN — изменений не будет (план не сверялся с живым состоянием роутера).")
				return nil
			}
			r := deploy.New(c, false)
			r.Preflight()
			// typed-подтверждение (прецедент purge): banner ВСЕГДА включая --yes,
			// до решения гейта; без TTY — только --yes
			ok, cerr := reinstallConfirmGate(assumeYes, stdinIsTTY(), os.Stdin)
			if cerr != nil {
				return cerr
			}
			if !ok {
				return nil // «отменено» уже напечатано гейтом
			}
			// сеамы гейта — те же прод-замыкания, что у deploy (client импортирует
			// deploy, обратной зависимости нет)
			probe := func() bool {
				ip, err := client.FetchExitIP(fmt.Sprintf("%s:1080", c.Host))
				if err != nil {
					fmt.Printf("      egress: %v\n", err)
					return false
				}
				fmt.Printf("      egress: exit-IP %s\n", strings.TrimSpace(ip))
				return true
			}
			r.SetOscAxesFn(func() (osc.Snapshot, error) { return client.HealthSnapshot(c) })
			r.SetOscDaemonUp(func() bool { return client.PingDaemon(c) })
			r.SetOscEgressProbe(probe)
			r.SetStackHealthProbe(func() deploy.StackHealth { return client.StackHealth(c) })
			err := r.Reinstall(deploy.ReinstallOptions{
				Yes:      assumeYes,
				DaemonUp: func() bool { return client.PingDaemon(c) },
				WaitUp:   func() bool { return client.WaitProxyUp(c, deploy.GateWaitUpTimeout) },
				Probe:    probe,
			})
			// OSC FINALLY (прецедент deploy): снятие артефакта osc-state + конверт
			r.OscFinally()
			if err != nil {
				var gf *deploy.ReinstallGateFailure
				if errors.As(err, &gf) {
					fmt.Println("=== REINSTALL: ЗАМЕНА НЕ ПОДТВЕРЖДЕНА — BLUE ВОССТАНОВЛЕН (zero-teardown) ===")
					fmt.Println(gf.Err.Error())
				} else {
					fmt.Printf("reinstall ПРЕРВАН: %v\n", err)
				}
				os.Exit(1)
			}
			return nil
		},
	}
	reinstall.Flags().BoolVar(&assumeYes, "yes", false, "не спрашивать подтверждение (для скриптов)")
	reinstall.Flags().BoolVar(&dryRun, "dry-run", false, "показать план без изменений (роутер не контактируется)")
	root.AddCommand(reinstall)

	homeDir, _ := os.UserHomeDir()
	subStatePath := subscribe.StatePath() // имя файла состояния — один источник
	// absent → (nil, nil); нечитаемый/битый → ошибка (не «не настроена»):
	// тихий fallback на yaml-URL при битом состоянии — это wave-1 MINOR-3
	readSubState := func() (map[string]any, error) {
		// общая реализация с subRemoveFlow (P34) — одна точка чтения состояния
		return readSubStateAt(subStatePath)
	}

	// writeFileAtomic — temp+rename вместо truncate-then-write: параллельный
	// deploy/краш посреди записи больше не видит обрезанный файл
	// (wave-1 review MINOR-2).
	writeFileAtomic := func(path string, data []byte, mode os.FileMode) error {
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, mode); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}

	subscribeCmd := &cobra.Command{
		Use:   "subscribe",
		Short: "подписка: узлы провайдера вместо статического конфига (vless/hysteria2/trojan/ss, sing-box JSON)",
	}
	applySubscription := func(c *model.Config, url string) error {
		// Конвергенция поколения (архком 23.12 п.7): фид — ДВЕ пробы с
		// интервалом 15–30с; разошлись → отказ ДО любых действий (роутер не
		// тронут). Инцидент полуротации 23.12: один GET = «лотерея фронтов»,
		// stale-edge отдаёт старое поколение при живом новом → час
		// 404-шторма. Пауза платит оператор 15–30с за применение заведомо
		// сошедшегося поколения.
		payload, err := subscribe.FetchConverged(url, subscribe.HTTPSClient(60*time.Second))
		if err != nil {
			var de *subscribe.FeedDivergedError
			if errors.As(err, &de) {
				return fmt.Errorf("применение отменено ДО записи: %w\nповтори kgate subscribe update позже (backoff, не вслепую); если расхождение повторяется — вопрос провайдеру: была ли ротация", err)
			}
			return fmt.Errorf("подписка недоступна: %w", err)
		}
		nodes, err := subscribe.Parse(payload)
		if err != nil {
			return fmt.Errorf("разбор подписки: %w", err)
		}
		if len(c.Subscription.DropProtocols) > 0 {
			var dropped int
			nodes, dropped = subscribe.FilterNodes(nodes, c.Subscription.DropProtocols)
			if dropped > 0 {
				fmt.Printf("подписка: отброшено нод (%v): %d — неподдерживаемые протоколы на этой архитектуре\n", c.Subscription.DropProtocols, dropped)
			}
			if len(nodes) == 0 {
				return fmt.Errorf("подписка: после фильтра %v не осталось ни одной ноды — туннель собирать не из чего", c.Subscription.DropProtocols)
			}
		}
		// фид-хэш ДО hostname-пинов (subscribe-bootstrap): канонический JSON
		// сырых узлов — идентичность ФИДА, не результата резолва. Демон считает
		// хэш по тем же сырым узлам; пин меняет только Outbound["server"], вариативность
		// резолва (несколько A-записей, разные ответы CLI/демона) не может
		// разорвать change detection (иначе churn: swap+рестарт на каждом цикле).
		feedHash, fherr := subscribe.NodesFeedHash(nodes)
		if fherr != nil {
			return fmt.Errorf("хэш фида подписки: %w", fherr)
		}
		// bootstrap-резолв hostname-узлов НА НОУТБУКЕ (TL-дизайн
		// subscribe-bootstrap: роутеру резолвер не нужен): system-DNS ноутбука
		// — при кризисе ротации интернет через телефон/hotspot. IP уходит в
		// Outbound["server"], hostname остаётся в ServerHost и пишется в
		// роутерный state (Resolved) — демон при refresh резолвит НИЧЕГО.
		fresh, failedHosts := subscribe.ResolveNodeHosts(nodes, nil)
		// passthrough операторских аутбаундов (design-P2 17.12, backlog
		// V1161): живой конфиг роутера — источник истины по outbounds
		// (configgen); всё, что не kgate-owned, переживает apply. Отказ
		// чтения живого конфига = отмена ДО PushConfig (роутер не тронут):
		// тихий merge стёр бы операторские аутбаунды.
		live, err := deploy.New(c, false).FetchLiveSingBoxConfig()
		if err != nil {
			return fmt.Errorf("живой конфиг роутера недоступен: %w — владение outbounds не проверить, apply отменён (роутер не тронут)", err)
		}
		prevNodes, err := subscribe.StateNodeTags()
		if err != nil {
			return fmt.Errorf("состояние подписки: %w — владельческие теги узлов не восстановить, apply отменён", err)
		}
		// роутерное состояние: пины hostname→IP прошлых резолвов — fallback,
		// когда ноутбучный DNS тоже не отвечает (домен под фильтром — главный
		// ротационный кейс HYST-058). Отказ чтения = отмена ДО PushConfig
		// (роутер не тронут): молча потерять пины = hostname-узлы в конфиге
		// при мёртвом DNS роутера.
		var prevResolved map[string]string
		prevStateBody, err := deploy.New(c, false).FetchSubscriptionState()
		if err != nil {
			return fmt.Errorf("состояние подписки роутера недоступна: %w — пины hostname→IP не проверить, apply отменён", err)
		}
		if prevStateBody != nil {
			prevState, perr := subscribe.ParseRouterState(prevStateBody)
			if perr != nil {
				return fmt.Errorf("состояние подписки роутера нечитаемо: %w — пины hostname→IP не проверить, apply отменён", perr)
			}
			prevResolved = prevState.Resolved
		}
		pins, unresolved := subscribe.MergeResolvedPins(fresh, failedHosts, prevResolved)
		pinned, rejectedPins := subscribe.PinResolvedServers(nodes, pins)
		if pinned > 0 {
			fmt.Printf("подписка: hostname→IP запинены (%d): system-резолв %d, из роутерного state %d\n",
				pinned, len(fresh), pinned-len(fresh))
		}
		for _, h := range rejectedPins {
			// НЕ-IP пин в state (root-подмена, P3 ре-ревью d28ee5d2): узел
			// считается unresolved, значение пина НЕ эхоим (root-контроль) и
			// НЕ пере-persistим в Resolved (яд не живёт дальше одной apply)
			delete(pins, h)
			unresolved = append(unresolved, h)
		}
		if len(rejectedPins) > 0 {
			fmt.Printf("WARN: пин hostname→IP из роутерного state — не IP-адрес, ОТБРОШЕН (узлы остались hostname, state не перезаписан): %s — проверь /opt/etc/kgate/subscribe-state.json на роутере\n",
				strings.Join(rejectedPins, ", "))
		}
		if len(unresolved) > 0 {
			fmt.Printf("WARN: hostname не резолвится и пина в state нет — остаются hostname в конфиге (при мёртвом DNS роутера эти узлы не поднимутся): %s — повтори apply с рабочим DNS (bootstrap-резолв описан в operations.md)\n",
				strings.Join(unresolved, ", "))
		}
		merged, res, err := subscribe.MergeLive(live, a.SubscribeSkeleton, nodes, prevNodes)
		if err != nil {
			return err
		}
		printPassthroughReport(res)
		tags := make([]string, len(nodes))
		for i, n := range nodes {
			tags[i] = n.Tag
		}
		state, _ := json.MarshalIndent(map[string]any{
			"url": url, "updated_at": time.Now().UTC().Format(time.RFC3339), "nodes": tags,
		}, "", "  ")
		// состояние НА РОУТЕР (v1.17.0): владение прошлой подписки для
		// daemon-side автообновления. feedHash посчитан ДО пинов (см. выше);
		// pins (system-резолв ∪ state carry-over) едут в Resolved — источник
		// hostname-пинов демона при refresh. Маршал до apply: ApplyConfigWithGate
		// пишет его ТОЛЬКО после подтверждённого здоровья (push-first)
		routerState, merr := json.MarshalIndent(subscribe.RouterState{
			URL:      url,
			Nodes:    tags,
			FeedHash: feedHash,
			// отпечаток ПОКОЛЕНИЯ по сырым байтам совпавшей пары (п.7):
			// feed_fp виден в `kgate subscribe status` — частичное закрытие
			// вишлиста №6 (68a885ef)
			FeedFp:      subscribe.GenerationFp(payload),
			Resolved:    pins,
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
			LastAttempt: time.Now().UTC().Format(time.RFC3339),
			LastResult:  "applied-cli",
		}, "", "  ")
		if merr != nil {
			return fmt.Errorf("состояние подписки (роутер): %w", merr)
		}
		r := deploy.New(c, dryRun)
		fmt.Printf("узлов: %d — применяю на роутер…\n", len(nodes))
		// push FIRST (wave-1 MAJOR-4) + post-swap health-gate (тикет d28ee5d2,
		// приёмка 19.12): своп+рестарт «готово» при мёртвом туннеле = strict
		// kill-switch закрыл LAN до ручного вмешательства. Гейт: окно бута
		// демона (PingDaemon, L4-паттерн — гонка 23.12 board 7219a991) →
		// подтверждение подъёма (mTLS, ≤90s) → boot-tolerant egress-окно через
		// роутерный socks (2 зелёных подряд) → мертво при зелёной базе =
		// автоматический откат на config.json.bak + рестарт; красная база
		// (ротация) = новый конфиг оставлен; состояние подписки НЕ пишется,
		// ошибка наружу. Прод-замыкания здесь: client импортирует deploy
		// (doctor) — прод-ветки не могут жить в deploy.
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
		// commit-confirm (п.7): та же socks/egress проба, но с классификацией
		// auth-отказа — в окне 15с после apply он решает revert-or-keep сразу.
		confirmFn := func() deploy.GateConfirm {
			ip, err := client.FetchExitIP(fmt.Sprintf("%s:1080", c.Host))
			if err == nil && strings.TrimSpace(ip) != "" {
				return deploy.GateConfirm{Alive: true, Detail: "exit-IP " + strings.TrimSpace(ip)}
			}
			if err != nil {
				if egressAuthRefused(err) {
					return deploy.GateConfirm{AuthRefused: true, Detail: err.Error()}
				}
				return deploy.GateConfirm{Detail: err.Error()}
			}
			return deploy.GateConfirm{Detail: "пустой exit-IP"}
		}
		if err := r.ApplyConfigWithGate(merged, routerState, daemonUp, waitUp, probe, confirmFn); err != nil {
			var gf *deploy.GateFailure
			if errors.As(err, &gf) {
				if gf.ConfigKept {
					// Порядок снятия apply-копии (тикет f1e759e8, самострел
					// деплоя v1.18.6 22.12): конфиг ОСТАЛСЯ на роутере (откат
					// невозможен/не подтверждён, ИЛИ red→red keep кейса ротации
					// — healthgate.go), а копия на
					// ноутбуке отстала бы от живого → следующий deploy упирается
					// в свой же гейт «расхождение версий». Копия синхронизируется
					// с применённым merged: деплой-гейт сравнивает live с копией
					// идемпотентно и проходит без ручной сверки. Состояние
					// подписки при этом НЕ пишется (push-first доктрина — живым
					// конфиг гейт не подтвердил).
					subCfgPath := filepath.Join(homeDir, "subscribe-config.json")
					if cerr := writeFileAtomic(subCfgPath, merged, 0o600); cerr != nil {
						fmt.Println("WARN: конфиг остался на роутере, но локальную копию сохранить не удалось:", cerr)
						fmt.Println("      следующий deploy может упереться в гейт расхождения копии — ремеди: kgate subscribe update, затем повтори deploy")
					} else {
						fmt.Println("конфиг остался на роутере — apply-копия обновлена под него (состояние подписки НЕ записано: гейт не подтверждён)")
						fmt.Println("      следующий deploy пройдёт гейт копии без ручной сверки; сперва подними туннель: kgate toggle on / kgate verify")
					}
				}
				return fmt.Errorf("конфиг подписки был применён, но health-gate НЕ ПРОЙДЕН — %w", err)
			}
			return fmt.Errorf("конфиг подписки НЕ применён (роутер не тронут, состояние не записано): %w", err)
		}
		if err := writeFileAtomic(subStatePath, state, 0o600); err != nil {
			return err
		}
		// сохраняем сгенерённый конфиг локально: следующий deploy подставит его
		// вместо шаблона (порядок «subscribe до deploy» тоже работает)
		subCfgPath := filepath.Join(homeDir, "subscribe-config.json")
		if err := writeFileAtomic(subCfgPath, merged, 0o600); err != nil {
			fmt.Println("WARN: не сохранил локальную копию конфига:", err)
			return nil
		}
		fmt.Println("готово: конфиг подписки установлен (и сохранён локально для будущих deploy); проверь: kgate verify")
		return nil
	}
	subAdd := &cobra.Command{
		Use:   "add <url>",
		Args:  cobra.ExactArgs(1),
		Short: "добавить подписку, применить узлы на роутер",
		RunE: func(cmd *cobra.Command, args []string) error {
			return applySubscription(cli.Load(), args[0])
		},
	}
	subUpdate := &cobra.Command{
		Use:   "update",
		Short: "перечитать подписку и применить заново",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := readSubState()
			if err != nil {
				// битое состояние — НЕ тихий fallback на yaml (wave-1 MINOR-3)
				return fmt.Errorf("состояние подписки нечитаемо: %w", err)
			}
			u, _ := st["url"].(string)
			if u == "" {
				u = cli.Load().Subscription.URL
			}
			if u == "" {
				return fmt.Errorf("подписка не добавлена: kgate subscribe add <url>")
			}
			return applySubscription(cli.Load(), u)
		},
	}
	// KGATE/P34 (ночной полигон F-2): прежний remove без аргументов в не-tty
	// печатал «подписка удалена» при rc=0, не удаляя ничего, а при наличии
	// состояния снос прошёл бы без имени и подтверждения — контракт
	// destroy-класса (purge/destroy/reinstall) нарушен. Теперь: обязательный
	// аргумент-имя, typed-подтверждение вне --yes, честные тексты и rc при
	// отсутствии состояния/несовпадении имени.
	subRemoveYes := false
	subRemove := &cobra.Command{
		Use:   "remove <имя>",
		Args:  cobra.ExactArgs(1),
		Short: "убрать подписку по имени хоста фида (локальные артефакты; подтверждение обязательно, --yes для скриптов)",
		Long: `Точечное удаление подписки с обязательным именем и подтверждением
(контракт destroy-класса, KGATE/P34): без имени — отказ; вне терминала —
отказ без --yes; состояние отсутствует — честная констатация «нет
подписок», а не ложный успех.

Имя — хост фида (именно он виден в маскированном выводе kgate subscribe
status и kgate config view): полный URL с токеном в argv не нужен —
секрет в командной строке светится в /proc/*/cmdline (прецедент запрета
--password в setup).

Удаляются только локальные артефакты ноутбука: состояние subscribe.json и
копия merged-конфига subscribe-config.json (без неё следующий deploy
воскресит подписку — wave-1 MAJOR-6). Роутер — руками:
rm /opt/etc/sing-box/config.json && kgate deploy --only files.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return subRemoveFlow(subStatePath, filepath.Join(homeDir, "subscribe-config.json"), args[0], subRemoveYes, stdinIsTTY(), os.Stdin)
		},
	}
	subRemove.Flags().BoolVar(&subRemoveYes, "yes", false, "не спрашивать подтверждение (для скриптов)")
	subStatus := &cobra.Command{
		Use: "status", Short: "статус подписки (ноутбучное состояние + поколения с роутера: feed_fp / last_attempt / last_result)",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := readSubState()
			if err != nil {
				fmt.Println("WARN: состояние подписки нечитаемо:", err)
				return nil
			}
			if st == nil {
				fmt.Println("подписка не настроена")
				return nil
			}
			b, _ := json.MarshalIndent(maskedSubStateForPrint(st), "", "  ")
			fmt.Println(string(b))
			// Роутерное состояние (вишлист №6, частичное — закрытие полей
			// feed_fp/last_attempt/last_result + вердикта конвергенции):
			// источник истины о ПОСЛЕДНЕМ подтверждённом поколении живёт на
			// роутере (его пишет CLI apply и демон после каждого цикла).
			// Недоступный роутер — честный WARN, не «поколения нет».
			body, rerr := deploy.New(cli.Load(), false).FetchSubscriptionState()
			if rerr != nil {
				fmt.Println("WARN: состояние с роутера не читается:", rerr)
				return nil
			}
			if body == nil {
				fmt.Println("роутерного состояния подписки нет (degraded bootstrap — выполни kgate subscribe update один раз)")
				return nil
			}
			rst, perr := subscribe.ParseRouterState(body)
			if perr != nil {
				fmt.Println("WARN: роутерное состояние нечитаемо:", perr)
				return nil
			}
			fmt.Print(renderRouterState(rst))
			return nil
		},
	}
	for _, c := range []*cobra.Command{subAdd, subUpdate, subRemove, subStatus} {
		subscribeCmd.AddCommand(c)
	}
	root.AddCommand(subscribeCmd)

	// kgate rollback (нога C4a волны C, вишлист №5 68a885ef): одно-командный
	// откат живого конфига движка на config.json.bak (PushConfig пишет его при
	// каждом свопе) вместо ssh-восстановления руками. Слой —
	// deploy.RollbackConfig: pre-probe → deploy-маркер → intent=up → restore →
	// верифицированный рестарт → verify (proxy0 up + egress жив, один
	// автотоггл-ретрай). Подтверждение — как у destroy (мутация живого конфига).
	rollbackYes := false
	rollbackCmd := &cobra.Command{
		Use:   "rollback",
		Short: "откат живого конфига движка на config.json.bak (restore → рестарт → verify)",
		Long: `Одно-командный откат конфига движка на предыдущее поколение.

Бэкап config.json.bak PushConfig пишет при каждом успешном свопе — прежнее
поколение всегда на диске. Полный круг одной команды:

  проверка backup (отказ ДО мутаций, если бэкапа нет) → deploy-маркер
  (супервизор/автообновление молчат ≤4.5 мин) → intent=up → атомарный возврат
  config.json.bak → верифицированный рестарт S99kgate → verify (proxy0 up +
  egress жив, один автотоггл-ретрай, иначе громкий FAIL) → снятие маркера.

  kgate rollback            — подтверждение в терминале, потом полный круг
  kgate rollback --yes      — без подтверждения (скрипты)
  kgate rollback --dry-run  — только план, ничего не исполняется

После успешного отката локальная apply-копия подписки (если есть)
синхронизируется с восстановленным конфигом — следующий deploy не упрётся
в гейт расхождения копии. Откат держится: демон-автообновление сверяет фид
с state.FeedHash (no-change), а не с живым конфигом.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			c := cli.Load()
			r := deploy.New(c, dryRun)
			if !dryRun && !rollbackYes {
				if !stdinIsTTY() {
					return fmt.Errorf("stdin — не терминал: подтверждение невозможно; для скриптов добавь --yes")
				}
				fmt.Print("\nОткатить живой конфиг движка на config.json.bak (рестарт стека)? Введи y для продолжения: ")
				answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				answer = strings.ToLower(strings.TrimSpace(answer))
				if answer != "y" && answer != "yes" && answer != "д" && answer != "да" {
					fmt.Println("отменено — ничего не изменено")
					return nil
				}
			}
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
			if err := r.RollbackConfig(daemonUp, waitUp, probe); err != nil {
				var rf *deploy.RollbackGateFailure
				if errors.As(err, &rf) {
					fmt.Println("=== ROLLBACK: ТУННЕЛЬ НЕ ПОДТВЕРЖДЁН ===")
					fmt.Println(err.Error())
				} else {
					fmt.Println("rollback отклонён:", err)
				}
				os.Exit(1)
			}
			if !dryRun {
				// apply-копия подписки (если есть) синхронизируется с живым
				// (= восстановленным) конфигом — дисциплина ConfigKept
				// (тикет f1e759e8): устаревшая копия гарантированно роняла бы
				// следующий deploy на гейте «расхождение версий».
				subCfgPath := filepath.Join(homeDir, "subscribe-config.json")
				if _, serr := os.Stat(subCfgPath); serr == nil {
					live, ferr := r.FetchLiveSingBoxConfig()
					switch {
					case ferr != nil:
						fmt.Println("WARN: локальную apply-копию подписки синхронизировать не удалось:", ferr)
						fmt.Println("      следующий deploy может упереться в гейт расхождения копии — ремеди: kgate subscribe update, затем повтори deploy")
					case live == nil:
						// восстановленный конфиг — прежнее поколение, а файл
						// apply-копии был: живой конфиг исчез — не молчать.
						fmt.Println("WARN: живой конфиг роутера не читается после отката (absent) — apply-копия НЕ синхронизирована; проверь /opt/etc/sing-box/config.json")
					default:
						if werr := writeFileAtomic(subCfgPath, live, 0o600); werr != nil {
							fmt.Println("WARN: локальную apply-копию подписки сохранить не удалось:", werr)
						} else {
							fmt.Println("локальная apply-копия подписки синхронизирована с восстановленным конфигом")
						}
					}
				}
				fmt.Println("=== финальная верификация ===")
				time.Sleep(3 * time.Second)
				client.Status(c)
				client.Verify(c)
			}
			return nil
		},
	}
	rollbackCmd.Flags().BoolVar(&rollbackYes, "yes", false, "не спрашивать подтверждение (для скриптов)")
	rollbackCmd.Flags().BoolVar(&dryRun, "dry-run", false, "показать план без изменений")
	root.AddCommand(rollbackCmd)

	certsCmd := &cobra.Command{
		Use:   "certs",
		Short: "генерация mTLS-сертификатов локально (обычно не нужна — deploy делает сам; guard инцидента x509)",
		RunE: func(cmd *cobra.Command, args []string) error {
			c := cli.Load()
			offline, _ := cmd.Flags().GetBool("offline")
			return runCerts(filepath.Dir(c.API.CA), c.Host, offline, func() (bool, bool) {
				return deploy.New(c, false).ProbeRouterCA()
			})
		},
	}
	certsCmd.Flags().Bool("offline", false, "осознанный обход guard'а: генерация без опроса роутера (окружение без деплоя)")
	root.AddCommand(certsCmd)
}

// ---- KGATE/P34: `subscribe remove <имя>` — контракт destroy-класса ----

// readSubStateAt — ноутбучное состояние подписки по пути: нет файла →
// (nil, nil); нечитаемый/битый → ошибка (тихий fallback на yaml-URL при
// битом состоянии — это wave-1 MINOR-3). Общая реализация для closure
// readSubState (add/update/status) и subRemoveFlow (P34): две копии
// чтения — класс дрейфа контракта (урок confirmGate, волна 3B P3-5).
func readSubStateAt(p string) (map[string]any, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil, fmt.Errorf("файл состояния %s не читается как JSON — разберитесь вручную или удалите его", p)
	}
	return m, nil
}

// subRemoveConfirmFn — сеам typed-подтверждения гейта (зеркало
// purgeConfirmFn: тесты подменяют решение, прод-ветка — subRemoveConfirm).
var subRemoveConfirmFn = subRemoveConfirm

// subRemoveConfirm — typed-подтверждение удаления подписки (прецедент
// destroy/PurgeConfirm): без TTY и без --yes = отказ; ответ читается из in
// (параметр, не глобальный stdin — детерминированный сеам теста).
func subRemoveConfirm(stdinTTY bool, in io.Reader) (bool, error) {
	if !stdinTTY {
		return false, errors.New("stdin — не терминал: подтверждение невозможно; для скриптов добавь --yes")
	}
	fmt.Print("\nУдалить подписку (локальные артефакты ноутбука: состояние + копия конфига)? Введи y для продолжения: ")
	answer, _ := io.ReadAll(io.LimitReader(in, 128))
	s := strings.ToLower(strings.TrimSpace(string(answer)))
	if s != "y" && s != "yes" && s != "д" && s != "да" {
		fmt.Println("отменено — ничего не изменено")
		return false, nil
	}
	return true, nil
}

// subRemoveGate — гейт подтверждения subscribe remove поверх общего
// confirmGate (прецедент purge/reinstall): план печатается ВСЕГДА и ДО
// решения (destroy: «план всегда первым»), --yes пропускает typed-ответ,
// но не скрывает план.
func subRemoveGate(plan string, assumeYes, tty bool, in io.Reader) (bool, error) {
	return confirmGate(func() { fmt.Println(plan) }, subRemoveConfirmFn, assumeYes, tty, in)
}

// subNameMatches — сверка аргумента-имени с url активной подписки. Имя
// даётся любой видимой формой: хостом, хостом с путём (вставка из
// маскированного вывода), со схемой — нормализуется до хоста. Токен фида
// в argv не фигурирует никогда (секрет в командной строке светится в
// /proc/*/cmdline — прецедент запрета --password в setup).
func subNameMatches(rawURL, name string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, "https://")
	n = strings.TrimPrefix(n, "http://")
	n = strings.TrimSuffix(n, "/…")
	if i := strings.IndexAny(n, "/?#"); i >= 0 {
		n = n[:i]
	}
	n = strings.Trim(n, ":/")
	return n != "" && n == strings.ToLower(u.Host)
}

// subRemoveFlow — тело `kgate subscribe remove <имя>` (KGATE/P34): имя
// обязательно и обязано совпасть с активной подпиской; подтверждение
// destroy-класса; при отсутствии состояния — честная констатация вместо
// ложного успеха. Возвращает ошибку для rc≠0; отмена typed-гейта — rc=0
// («отменено» уже напечатано гейтом, прецедент destroy).
func subRemoveFlow(statePath, cfgCopyPath, name string, assumeYes, tty bool, in io.Reader) error {
	st, err := readSubStateAt(statePath)
	if err != nil {
		return fmt.Errorf("состояние подписки нечитаемо: %w", err)
	}
	if st == nil {
		// Состояния нет — удалять нечего; rc=0 как у purge-«уже чисто»
		// (идемпотентный повтор), но НИКАКОГО «подписка удалена».
		fmt.Printf("нет подписок: состояние %s отсутствует — подписка %q не найдена; ничего не изменено\n", statePath, name)
		return nil
	}
	rawURL, _ := st["url"].(string)
	if rawURL == "" {
		return fmt.Errorf("url в состоянии пуст — имя подписки подтвердить нечем; разберитесь вручную: %s", statePath)
	}
	if !subNameMatches(rawURL, name) {
		return fmt.Errorf("подписка %q не найдена: активная — %s; удаляй её именем хоста (kgate subscribe status печатает маскированный url)", name, subscribe.MaskedURL(rawURL))
	}
	plan := fmt.Sprintf("будут удалены локальные артефакты:\n  состояние: %s\n  копия конфига: %s (если существует)", statePath, cfgCopyPath)
	ok, cerr := subRemoveGate(plan, assumeYes, tty, in)
	if cerr != nil {
		return cerr
	}
	if !ok {
		return nil // «отменено — ничего не изменено» уже напечатано гейтом
	}
	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("состояние подписки не удалено (%s): %w — ничего не изменено, разберитесь вручную", statePath, err)
	}
	// и локальную копию merged-конфига — иначе следующий deploy воскресит
	// удалённую подписку (wave-1 review MAJOR-6)
	if err := os.Remove(cfgCopyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("состояние удалено, а локальная копия конфига нет (%s): %w — следующий deploy может воскресить подписку; удали файл вручную", cfgCopyPath, err)
	}
	fmt.Printf("подписка удалена: %s (состояние + локальная копия конфига, если была);\n", subscribe.MaskedURL(rawURL))
	fmt.Println("вернуть статический конфиг на роутер: rm /opt/etc/sing-box/config.json && kgate deploy --only files")
	return nil
}
