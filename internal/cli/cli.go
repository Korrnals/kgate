// Package cli — общий каркас корневой команды kgate (волна F Phase 2,
// ADR-0006 п.3 «CLI-экстракция»): main.go расколот на этот пакет
// (global флаги + роутерные глаголы: version/update/serve/routes/ndm/man/
// config/status/verify/doctor/toggle/ru/tunnel/route/ruexit/logs/relay/dns/
// reboot/policy/udp-smoke) и internal/deployer (СЕМЕЙСТВО деплой-глаголов
// deploy/setup/destroy/purge/reinstall/subscribe/rollback/certs —
// единственная точка, где команды склеиваются с deploy.Runner).
//
// Инвариант приёмки фазы 2: пакет НЕ импортирует internal/deploy
// (ни напрямую, ни транзитивно) — гейт `go list -deps ./internal/cli |
// grep -c kgate/internal/deploy` == 0. Клиентская поверхность ходит через
// internal/client (шов internal/decl разорван фазой 1).
//
// Поведение единого бинаря НЕ меняется: main.go собирает корень здесь и
// наклеивает деплой-семейство deployer.RegisterCommands; роутерные заглушки
// и разнесение модулей — фаза 3 (deployer-модуль).
package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"kgate/internal/build"
	"kgate/internal/client"
	"kgate/internal/daemon"
	"kgate/internal/model"
	"kgate/internal/update"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Assets — встроенные ассеты, приходящие из main.go: go:embed не ходит
// выше каталога пакета, а единый источник файлов (examples/, docs/) до
// фазы 3 остаётся в корне репо. main.go обязан передать непустые байты.
type Assets struct {
	// ConfigTemplate — examples/kgate.yaml.example (`config create`).
	ConfigTemplate []byte
	// ManPage — docs/kgate.1, roff-исходник (`kgate man`).
	ManPage []byte
}

// NewRootCmd строит корень с роутерной поверхностью глаголов. Деплой-
// семейство добавляет internal/deployer.RegisterCommands(root) (main.go).
func NewRootCmd(a Assets) *cobra.Command {
	root := &cobra.Command{
		Use:   "kgate",
		Short: "kgate — одна утилита: демон-супервизор на роутере + mTLS-клиент + деплойер",
		Long: `kgate — единая утилита управления VPN-стеком Netcraze Ultra.

Роли:
  serve    — демон на роутере: супервизор sing-box, DNS-перехват (iptables),
             авто-подъём туннеля, mTLS API
  deploy   — деплой стека на роутер по ssh (payload встроен; алиас: apply)
  setup    — первая установка одним шагом: ssh-ключ + базовый конфиг + deploy (ADR-0004)
  destroy  — снять стек с роутера (с подтверждением; --yes для скриптов)
  config   — create/view/path/edit: yaml-конфиг по дефолтному пути
  update   — самобновление бинарника из GitHub Releases
  rollback — откат живого конфига движка на config.json.bak
  man      — man-страница kgate(1)
	policy   — политики трафика устройств/сегментов: VPN / NO-VPN / напрямую (policy-v2)
	dns      — dns list/pin/unpin/probe: апстримы, статические A-записи, проба цепи
	relay    — релей: status/restart (рестарт слушателя без демона)
	status/verify/toggle/ru/ruexit/logs/reboot — mTLS-клиент с ноутбука

Маркеры вывода (легенда одна на всю утилиту, не в каждом выводе):
  ✓/[OK]      шаг зелёный — успех;
  ✗/[FAIL]    провал — у deploy/purge/автогейта красит rc≠0;
  [WARN]      предупреждение, не провал (rc не меняет);
  ── фаза ──  видимая граница стадии в deploy/purge;
  ══ итог ══  финальный отчёт/вердикт команды;
  →           строка-действие под предупреждением (remedy/совет).`,
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", defaultCfgPath(), "yaml-конфиг (или $KGATE_CONFIG)")

	root.AddCommand(&cobra.Command{
		Use:   "serve",
		Short: "демон на роутере (супервизор + API)",
		RunE: func(cmd *cobra.Command, args []string) error {
			c := load()
			// валидация на СТАРТЕ (каскад P2, Code-F5): неизвестное dns.aaaa
			// (включая заданное env KGATE_DNS_AAAA — applyEnv отработал в load()),
			// дубликат MAC, битая ось матрицы — громкий отказ, а не тихое
			// поведение-по-умолчанию непонятно чего
			if err := c.Validate(); err != nil {
				return fmt.Errorf("конфиг %s не прошёл валидацию — старт отклонён: %v", cfgPath, err)
			}
			return daemon.New(c).Run()
		},
	})

	// routes — route-engine tun data-path (ADR-0002 п.5-6): downgrade/rollback.
	rollbackPrint := false
	routesCmd := &cobra.Command{
		Use:   "routes",
		Short: "route-engine tun data-path: откат tun-режима (ADR-0002 п.5-6)",
	}
	routesRollback := &cobra.Command{
		Use:   "rollback",
		Short: "откат tun data-path: netlink-очистка маршрутов/таблиц + kill-цепочки, легаси DNS и конфиг sing-box",
		Long: `Откат tun data-path (одна точка отката M1, ADR-0002 п.5-6).

Две части (kgate-017):
  1) маршруты/таблицы — движковая netlink-очистка (github.com/vishvananda/
     netlink, без ip-бинаря): снять правила ourPrefs = 96/97/7850/7900/8000
     (v4+v6; 96/97 — exit-правила v1.18.9, в свипе с ним же), flush таблиц
     5401-5404. Выполняется ТОЛЬКО при исполнении на роутере (поле
     16.12: Entware busybox ip table-семантики не имеет — ip-вербы из скрипта
     убраны вовсе). Для ПОЛНОГО ядерного снаряда purge (non-default остатки
     таблиц, utkg/t2s0, main-default, hev) — kgate routes purge-kernel;
  2) sh-хвост: снять KILLSWITCH-цепочки iptables, вернуть легаси sing-box
     конфиг (tun-инбаунд → redirect-in :1081), поднять Proxy0, re-bind
     VPN-сегментов, вернуть deny-форму DNS-цепочки.

ИСПОЛНЯЕТСЯ НА РОУТЕРЕ (netlink/ndmc/iptables/sing-box):
  на роутере:   kgate routes rollback
  с ноутбука:   kgate routes rollback --print печатает ТОЛЬКО sh-хвост —
                маршрутную часть выполняет запуск kgate routes rollback
                на роутере (например: ssh router /opt/sbin/kgate routes rollback)`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// генерация при нечитаемом роутерном конфиге — громкий отказ
			// (волна 2 P2): и для --print, и для исполнения — скрипт с
			// молчаливо пропущенным шагом восстановления sing-box опасен.
			script, err := daemon.RollbackScript(load())
			if err != nil {
				return fmt.Errorf("rollback: %w", err)
			}
			if rollbackPrint {
				// Колесо 6 security P3-2: --print сам по себе read-only, но
				// типовой потребитель вывода — `| ssh router 'sh -s -'`, т.е.
				// ИСПОЛНЕНИЕ В ОБХОД координационного гейта (он ниже и на
				// печати не chạyтся). Предупреждение — в STDERR: stdout
				// обязан оставаться чистым хвостом (доки: «печатает ТОЛЬКО
				// sh-хвост»), иначе строка уедет в ssh как команда.
				fmt.Fprintln(os.Stderr, "WARNING: печать sh-хвоста; исполнение на роутере идёт В ОБХОД координационного гейта (гейт только на локальном запуске) — только вручную, зная окно reinstall/deploy (kgate status, survivor.log)")
				fmt.Print(script)
				return nil
			}
			// router-guard (волна 2 P3): без --print rollback исполняется
			// ЛОКАЛЬНО; отсутствие /opt/sbin/iptables = это не роутер (ноутбук)
			// — громкий отказ вместо прострела ошибок по всем вербам.
			if _, err := os.Stat(routerIptablesPath); err != nil {
				return fmt.Errorf("это не роутер (%s отсутствует) — исполнение rollback отклонено; с ноутбука: kgate routes rollback --print | ssh router 'sh -s -' (маршрутную часть выполняет kgate на роутере)", routerIptablesPath)
			}
			// Фикс-волна 5C quality P10: routes rollback мутирует data-path
			// (netlink-таблицы, iptables-цепочки, sing-box конфиг, Proxy0,
			// DNS) локально на роутере — тот же класс опасности «две пары
			// рук», что deploy/apply/rollback/purge под живым reinstall.window
			// и живым deploy.epoch. Lease тут не писатель (локальный CLI),
			// поэтому гейт — durable-штампы (Daemon.RoutesRollbackCoordinationRefusal,
			// политика windowGate). --print выше не гейтится (read-only), но
			// печатает предупреждение об обходе (stderr, колесо 6 security P3-2).
			if err := daemon.New(load()).RoutesRollbackCoordinationRefusal(func(s string) { fmt.Println("  WARN " + s) }); err != nil {
				return err
			}
			// 1) маршруты/таблицы — движковая netlink-очистка (kgate-017):
			// отказ = прерывание ДО sh-хвоста (нет частичного отката, где
			// цепочки переставлены, а правила живы); повтор идемпотентен.
			fmt.Println("=== маршруты/таблицы: движковая netlink-очистка (kgate-017) ===")
			n, err := daemon.RouteRollback(load(), func(s string) { fmt.Println(s) })
			if err != nil {
				return fmt.Errorf("rollback (netlink-очистка маршрутов): %v — sh-хвост не запускался", err)
			}
			fmt.Printf("=== снято артефактов маршрутов: %d ===\n", n)
			// 2) sh-хвост (iptables/ndmc/sing-box/DNS)
			fmt.Println("=== хвост (iptables/ndmc/sing-box): исполнение /bin/sh на этом хосте ===")
			runner := exec.Command("/bin/sh", "-s")
			runner.Stdin = strings.NewReader(script)
			runner.Stdout, runner.Stderr = os.Stdout, os.Stderr
			if err := runner.Run(); err != nil {
				return fmt.Errorf("rollback-скрипт завершился с ошибкой: %v", err)
			}
			return nil
		},
	}
	routesRollback.Flags().BoolVar(&rollbackPrint, "print", false, "только напечатать скрипт (для | ssh router sh)")
	routesCmd.AddCommand(routesRollback)

	// purge-kernel (v1.19.8 H5, директива архкома wave-H): роутерный
	// kernel-движок purge поверх NETLINK-транспорта (правила 96/97/7850/7900/
	// 8000, таблицы 5401-5404 поштучно, utkg/t2s0, main-default, hev по
	// /proc). sh-путь для чистки/счёта routing-поверхностей НЕ используется
	// (Entware busybox не имеет table-семантики — поле 16.12; «не измерено»
	// = FAIL, ложного нуля нет). Основной писатель-вызыватель — kgate purge
	// (deployer-ядро, ssh); ручная диагностика — --check-only (read-only).
	var pkCheck bool
	var pkOpts daemon.PurgeKernelOpts
	routesPurgeKernel := &cobra.Command{
		Use:   "purge-kernel",
		Short: "ядро purge routing-поверхностей (netlink): факты и снятие; штатный вызов — kgate purge",
		Long: `Kernel-движок purge на роутере (v1.19.8 H5, И1/И2/И3).

Режимы:
  --check-only  read-only дамп фактов (KGPK-PRE-*/KGPK-POST-* строки:
                main-default, правила ourPrefs, таблицы 5401-5404, utkg/t2s0,
                hev-процессы). Мутаций нет, гейт не требуется.
  --sweep       снятие: правила 96/97/7850/7900/8000 (v4+v6, каждое живой
                идентичностью — множественные pref 97 снимаются все), flush
                таблиц 5401-5404 ПОЛНЫЙ (non-default остатки тоже), снос
                --del-link utkg|t2s0 (t2s0 только с --post-ndm), ремонт
                main-default (--del-default строки из фактов, затем
                --default-via/--default-dev). Требует живой purge-lease
                (/opt/var/run/kgate-purge.lock): глагол легитимен внутри
                ` + "`kgate purge`" + ` (окна reinstall/deploy гейтит сам
                purge); ручной мутирующий вызов вне purge отказан — для
                отката данных путей есть kgate routes rollback.

Вердикт KGPK=ok|left=N|unverified печатается последней строкой; exit≠0 при
любом вердикте, кроме ok («не измерено» = FAIL, не чистота).`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			mutations := pkOpts.Sweep || pkOpts.FixDefault
			if pkCheck == mutations {
				return fmt.Errorf("purge-kernel: нужен ровно один режим — --check-only (read-only) либо --sweep/--fix-default (мутации)")
			}
			if mutations {
				// router-guard (прецедент rollback): мутации только на роутере
				if _, err := os.Stat(routerIptablesPath); err != nil {
					return fmt.Errorf("это не роутер (%s отсутствует) — purge-kernel --sweep отказан", routerIptablesPath)
				}
				if err := daemon.RoutesPurgeKernelCoordinationRefusal(); err != nil {
					return err
				}
			}
			verdict, report := daemon.PurgeKernel(pkOpts, func(s string) { fmt.Println("  " + s) })
			for _, l := range report {
				fmt.Println(l)
			}
			if verdict != "ok" {
				return fmt.Errorf("purge-kernel: вердикт %s (не ok) — см. KGPK-* строки выше", verdict)
			}
			return nil
		},
	}
	routesPurgeKernel.Flags().BoolVar(&pkCheck, "check-only", false, "read-only дамп фактов без мутаций")
	routesPurgeKernel.Flags().BoolVar(&pkOpts.Sweep, "sweep", false, "снятие kgate-артефактов (нужен живой purge-lease)")
	routesPurgeKernel.Flags().BoolVar(&pkOpts.FixDefault, "fix-default", false, "только ремонт main-default (G-ISP-D preflight; нужен живой purge-lease)")
	routesPurgeKernel.Flags().BoolVar(&pkOpts.PostNDM, "post-ndm", false, "Proxy0 уже снесён: t2s0-линк и hev считаются остатками")
	routesPurgeKernel.Flags().BoolVar(&pkOpts.KillHev, "kill-hev", false, "TERM→KILL hev-socks5-tunnel (легитимно только с --post-ndm)")
	routesPurgeKernel.Flags().StringSliceVar(&pkOpts.DelLinks, "del-link", nil, "точные имена линков на снос (utkg|t2s0)")
	routesPurgeKernel.Flags().StringSliceVar(&pkOpts.DelDefault, "del-default", nil, "канонические строки default-маршрутов на снос (round-trip KDEFLINE)")
	routesPurgeKernel.Flags().StringVar(&pkOpts.DefaultVia, "default-via", "", "IPv4-шлюз восстановления main-default (И1)")
	routesPurgeKernel.Flags().StringVar(&pkOpts.DefaultDev, "default-dev", "", "point-to-point dev-форма восстановления main-default")
	routesPurgeKernel.Flags().StringSliceVar(&pkOpts.BadVia, "bad-via", nil, "next-hop'ы множества kgate для классификации main-default")
	routesCmd.AddCommand(routesPurgeKernel)
	root.AddCommand(routesCmd)

	root.AddCommand(&cobra.Command{
		Use:     "ndm <verb>",
		Example: `kgate ndm "show running-config"`,
		Short:   "прямой ndmc-вызов через PTY-читалку демона (диагностика чтения)",
		Long: `Выполняет вербу ровно тем путём, которым демон читает ndm
(локальный /bin/ndmc под PTY, полный неклипнутый вывод, ANSI/CR вычищены).
Read-only диагностика: показывает, что реально видят парсеры демона
(kgate-002: без PTY ndmc клипует хвост show running-config).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := daemon.NdmRun(args[0])
			if out != "" {
				fmt.Println(out)
			}
			return err
		},
	})

	manCmd := &cobra.Command{
		Use:   "man",
		Short: "man-страница kgate(1) (roff; в терминале рендерится через man)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if stdoutIsTTY() {
				if manBin, err := exec.LookPath("man"); err == nil {
					tmp := filepath.Join(os.TempDir(), "kgate.1")
					if err := os.WriteFile(tmp, a.ManPage, 0o644); err == nil {
						defer os.Remove(tmp)
						viewer := exec.Command(manBin, "-l", tmp)
						viewer.Stdin, viewer.Stdout, viewer.Stderr = os.Stdin, os.Stdout, os.Stderr
						if err := viewer.Run(); err == nil {
							return nil
						}
					}
				}
			}
			os.Stdout.Write(a.ManPage)
			if stdoutIsTTY() {
				fmt.Println("\n(hint: выше roff-исходник; man недоступен — `kgate man | man -l -` для рендера)")
			}
			return nil
		},
	}
	root.AddCommand(manCmd)

	root.AddCommand(configCmd(a.ConfigTemplate))

	root.AddCommand(&cobra.Command{
		Use:   "update",
		Short: "самобновление: GitHub Releases → проверка версии → атомарная замена (+ рестарт сервиса на роутере)",
		RunE: func(cmd *cobra.Command, args []string) error {
			os.Exit(update.Run(build.Version))
			return nil
		},
	})

	// status — родитель (дефолтное действие = полный статус, прежний вывод
	// байт-в-байт) + dedicated dns-view (C4b позиция 1, вишлист №4: цепь
	// DNS-TUN была невидима в общем статусе).
	statusCmd := &cobra.Command{Use: "status", Short: "статус стека через демона (status dns — dedicated dns chain-view)",
		RunE: func(cmd *cobra.Command, args []string) error { client.Status(loadOrSetupPointer()); return nil }}
	statusCmd.AddCommand(&cobra.Command{
		Use:   "dns",
		Short: "dns chain-view: dns-in (слушает/отвечает), detour, апстримы, ndn, кэш/serve-stale, пины",
		Long: `Dedicated dns-вид (C4b, вишлист №4): вся цепь DNS одним блоком.

dns_state — первичная строка машины; chain-view — dns-in :5354 (отвечает +
слушает: tracked-живость движка, не socket-проба — контракт b83f0d40),
путь детура, per-upstream {state, p50, кольцо потерь, backoff}, ndn,
параметры кэша/serve-stale рендера, пины dns.hosts. Те же данные —
kgate dns list (таблично).`,
		RunE: func(cmd *cobra.Command, args []string) error { client.DNSStatus(loadOrSetupPointer()); return nil },
	})
	root.AddCommand(statusCmd)
	root.AddCommand(&cobra.Command{Use: "verify", Short: "батарея проверок (демон + локальный socks-тест)",
		RunE: func(cmd *cobra.Command, args []string) error { client.Verify(load()); return nil }})
	root.AddCommand(&cobra.Command{Use: "doctor", Short: "самодиагностика на роутере: версия/туннель/серт/дрейф/панель (read-only)",
		RunE: func(cmd *cobra.Command, args []string) error { client.Doctor(load()); return nil }})
	toggle := &cobra.Command{Use: "toggle <on|off>", Args: cobra.ExactArgs(1),
		Short: "тумблер HYST VPN (OSC-круг: PV + авто-откат, rc≠0 у не-зелёного вердикта)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.Toggle(load(), args[0]); rc != 0 {
				os.Exit(rc) // OSC-4: не-зелёный вердикт/непроверенный исход = rc≠0
			}
			return nil
		}}
	root.AddCommand(toggle)
	ruNode := ""
	ruFrom := ""
	ruExpectFp := ""
	ruCmd := &cobra.Command{
		Use:   "ru",
		Short: "российский выход RU-сегмента: напрямую или через российский узел",
		Long: `Показывает режим и даёт включить, выключить и выбрать узел.

  kgate ru                         режим сейчас
  kgate ru off                     RU напрямую через найденный живой интерфейс
  kgate ru on                      RU через российский узел (нужна учётка)
  kgate ru on --node cloud.ru      явно cloud.ru
  kgate ru on --node beget         явно beget
  kgate ru on --node auto          здоровый узел, не mid-flow; beget не берётся, пока cdn hy2 down
  kgate ru node auto|cloud.ru|beget
  kgate ru on --from FILE          прочитать учётку из локального файла (не печатается)
  kgate ru on --from FILE --expect-fp bare,auth
                                   сверить пару fp из ready-верба провайдера ДО записи
                                   (несовпадение = отказ: двухфазная выдача, урок 23.12)

Без реально прочитанной учётки включение отказывается: «учётка российского выхода не задана».
На NL/sub-proxy молча не уходит. Секрет остаётся только в локальном yaml.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUStatus(load())
			return nil
		},
	}
	ruOn := &cobra.Command{
		Use:   "on",
		Short: "RU через российский узел (выход с его IP)",
		RunE: func(cmd *cobra.Command, args []string) error {
			uri, err := readRUAccount(ruFrom)
			if err != nil {
				return err
			}
			// --expect-fp (протокол ready-верба 97c7481b): сверка пары fp
			// ДО ЛЮБОЙ записи; несовпадение = отказ (двухфазная выдача —
			// преждевременный файл с плейсхолдером/полуротацией не смеет
			// стать живым поколением)
			if ruExpectFp != "" {
				if uri == "" {
					return fmt.Errorf("--expect-fp требует --from FILE: сверять нечего (учётка не передана)")
				}
				if err := checkRUExpectFp(uri, ruExpectFp); err != nil {
					return err
				}
			}
			client.RUApply(load(), "on", ruNode, uri)
			return nil
		},
	}
	ruOff := &cobra.Command{
		Use:   "off",
		Short: "RU напрямую через живой интерфейс, зарубежное через туннель",
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUApply(load(), "off", ruNode, "")
			return nil
		},
	}
	ruNodeCmd := &cobra.Command{
		Use:   "node <auto|cloud.ru|beget>",
		Short: "выбрать узел российского выхода",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUApply(load(), "node", args[0], "")
			return nil
		},
	}
	ruOn.Flags().StringVar(&ruNode, "node", "", "cloud.ru | beget | auto")
	ruOn.Flags().StringVar(&ruFrom, "from", "", "локальный файл учётки (URI или base64); содержимое не печатается")
	ruOn.Flags().StringVar(&ruExpectFp, "expect-fp", "", "пара fp из ready-верба провайдера: <bare>,<auth> (sha256[:12]); несовпадение = отказ ДО записи")
	ruOff.Flags().StringVar(&ruNode, "node", "", "запомнить узел, не включая выход")
	ruCmd.AddCommand(ruOn, ruOff, ruNodeCmd)
	// devices (v1.18.9, тик 1c5b33c5): переключатель владельца «устройство
	// через RU-узел ↔ RU напрямую» — opt-in список exit_devices. Устройство
	// из списка получает RU-класс через российский узел (требует kgate ru on
	// и VPN-политику устройства), остальные — RU напрямую по матрице.
	ruDevices := &cobra.Command{
		Use:   "devices",
		Short: "список устройств российского выхода (переключатель RU-узел ↔ direct); без подсказки — текущий список",
		Long: `Opt-in список exit_devices: перечисленные устройства получают RU-класс
через российский узел (ru-exit), остальные — RU напрямую.

  kgate ru devices list            текущий список
  kgate ru devices add kids-tv     kids-tv — через RU-узел
  kgate ru devices remove kids-tv  kids-tv — обратно RU напрямую

Правила существуют при включённом режиме (kgate ru on) и для устройств,
резолвящихся в VPN-политику; нерезолвленное имя шумит громкой строкой в логе
демона, список и стек не роняет. Повторный add/remove — честный no-op.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUDevices(load(), "list", "")
			return nil
		},
	}
	ruDevicesAdd := &cobra.Command{
		Use:   "add <имя>",
		Short: "добавить устройство в список ru-exit",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUDevices(load(), "add", args[0])
			return nil
		},
	}
	ruDevicesRemove := &cobra.Command{
		Use:   "remove <имя>",
		Short: "убрать устройство из списка (RU напрямую)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RUDevices(load(), "remove", args[0])
			return nil
		},
	}
	// KGATE/P35 (полигон F-1): list обязан быть СВОЕЙ веткой, а не
	// алиасом RunE родителя — тот класс, что делал вывод `ru devices
	// list` байт-идентичным родительскому view. Отдельная closure при
	// том же действии (дефолт родителя = список) — свип-тест пинит
	// отсутствие pointer-алиасов parent↔sub во всём дереве.
	ruDevicesList := &cobra.Command{Use: "list", Short: "текущий список exit_devices", RunE: func(cmd *cobra.Command, args []string) error {
		client.RUDevices(load(), "list", "")
		return nil
	}}
	ruDevices.AddCommand(ruDevicesAdd, ruDevicesRemove, ruDevicesList)
	ruCmd.AddCommand(ruDevices)
	root.AddCommand(ruCmd)
	tunnelCmd := &cobra.Command{
		Use:   "tunnel",
		Short: "туннель: on | off | status (kgate toggle — рабочий синоним)",
		RunE:  func(cmd *cobra.Command, args []string) error { client.Status(load()); return nil },
	}
	tunnelOn := &cobra.Command{Use: "on", Short: "поднять туннель",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.Toggle(load(), "on"); rc != 0 {
				os.Exit(rc)
			}
			return nil
		}}
	tunnelOff := &cobra.Command{Use: "off", Short: "опустить туннель",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.Toggle(load(), "off"); rc != 0 {
				os.Exit(rc)
			}
			return nil
		}}
	tunnelStatus := &cobra.Command{Use: "status", Short: "состояние туннеля и стека",
		RunE: func(cmd *cobra.Command, args []string) error { client.Status(load()); return nil }}
	tunnelCmd.AddCommand(tunnelOn, tunnelOff, tunnelStatus)
	root.AddCommand(tunnelCmd)
	routeCmd := &cobra.Command{
		Use:   "route",
		Short: "маршрутизация сегментов: таблица режимов и здоровья",
		Long: `Каноничная команда маршрутизации (v1.18.5).

  kgate route                          таблица: сегмент → режим + здоровье
  kgate route ru direct                RU напрямую через живой интерфейс (= kgate ru off)
  kgate route ru ru-node               RU через российский узел (= kgate ru on)
  kgate route ru auto                  RU через здоровый российский узел (auto не берёт beget, пока cdn hy2 down)
  kgate route ru proxy                 не поддержан: RU идёт direct или на российский узел
  kgate route ru node auto|cloud.ru|beget
  kgate route exit|media|all …         в этом слайсе не переключается (громкий отказ)

Контракты неизменны: без учётки — громкий отказ «учётка российского выхода не задана»;
проба прямого пути — набор ya.ru+lenta.ru TLS, не один TCP; интерфейс не захардкожен.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			client.RouteTable(load())
			return nil
		},
	}
	for _, seg := range []string{"ru", "exit", "media", "all"} {
		seg := seg
		sc := &cobra.Command{Use: seg, Short: "сегмент " + seg}
		for _, mode := range []string{"direct", "proxy", "ru-node", "auto"} {
			mode := mode
			mc := &cobra.Command{
				Use:   mode,
				Short: "режим сегмента " + seg + ": " + mode,
				RunE: func(cmd *cobra.Command, args []string) error {
					client.RouteSet(load(), seg, mode)
					return nil
				},
			}
			sc.AddCommand(mc)
		}
		nodeCmd := &cobra.Command{
			Use:   "node <auto|cloud.ru|beget>",
			Args:  cobra.ExactArgs(1),
			Short: "узел российского выхода",
			RunE: func(cmd *cobra.Command, args []string) error {
				client.RouteNode(load(), seg, args[0])
				return nil
			},
		}
		sc.AddCommand(nodeCmd)
		routeCmd.AddCommand(sc)
	}
	root.AddCommand(routeCmd)
	ruexit := &cobra.Command{Use: "ruexit <on|off>", Args: cobra.ExactArgs(1),
		Short: "RU-анонимизация (global/rule; нужен серверный RU-rule)",
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := "rule"
			if args[0] == "on" {
				mode = "global"
			}
			client.Ruexit(load(), mode)
			return nil
		}}
	root.AddCommand(ruexit)
	// logs — C4b позиция 6 (вишлист №10): kgate.log+singbox.log+boot.log,
	// фильтр и poll-follow. Ловушки поля (ANSI/CR/NUL) вычищаются на клиенте
	// до печати — grep по сырым байтам молча падал в «binary file matches».
	logsLines := 0
	logsGrep := ""
	logsFollow := false
	logsCmd := &cobra.Command{
		Use:   "logs [kgate|singbox|boot|all]",
		Short: "логи: kgate.log+singbox.log+boot.log (--lines/--grep/--follow)",
		Long: `Логи всех sink'ов стека (дефолт: kgate + singbox + boot).

  kgate logs                    все три (хвосты по 40 строк)
  kgate logs singbox --lines 200
  kgate logs kgate --grep "rebirth"
  kgate logs singbox --follow   следить (poll по byte-offset, Ctrl-C — выход)

ANSI/CR/NUL вычищаются до печати и фильтра: singbox.log несёт \x1b[K —
grep по сырым байтам молча матчит «binary file». --follow требует ОДИН
файл: дельта нескольких файлов одним offset не выражается.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = args[0]
			}
			return client.Logs(load(), client.LogsOpts{
				Target: target,
				Lines:  logsLines,
				Grep:   logsGrep,
				Follow: logsFollow,
			})
		},
	}
	logsCmd.Flags().IntVar(&logsLines, "lines", 0, "строк хвоста (1..500; 0 = 40)")
	logsCmd.Flags().StringVar(&logsGrep, "grep", "", "показать только строки с этой подстрокой (регистрозависимо)")
	logsCmd.Flags().BoolVar(&logsFollow, "follow", false, "следить за файлом (poll каждые 2s по byte-offset; требует один файл)")
	root.AddCommand(logsCmd)
	// relay — C4b позиция 5 (вишлист №9): ручной цикл релея без рестарта
	// демона — полевая ручка диагностики (rebirth-автоматика остаётся).
	relayCmd := &cobra.Command{
		Use:   "relay",
		Short: "релей: status (listening/статистика/guard) | restart (без рестарта демона)",
		Long: `Состояние и ручной цикл tolerant-SOCKS релея (127.0.0.1:1090).

  kgate relay           состояние: listening (tracked), TCP/UDP сессии и
                        причины закрытий, сводка rebirth/quiet guard'ов
  kgate relay restart   закрыть accept-листенер и переподнять БЕЗ рестарта
                        демона; живые сессии не рвутся; mut-гвард общий с
                        deploy/toggle (§4)`,
		RunE: func(cmd *cobra.Command, args []string) error { client.RelayStatusView(load()); return nil },
	}
	relayCmd.AddCommand(&cobra.Command{
		Use:   "restart",
		Short: "рестарт accept-листенера релея (сессии сохраняются)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.RelayRestart(load()); rc != 0 {
				os.Exit(rc)
			}
			return nil
		},
	})
	root.AddCommand(relayCmd)
	// dns — C4b позиция 3 (вишлист №7): DNS-операции одной командой вместо
	// правок yaml + deploy + ssh-nslookup.
	dnsCmd := &cobra.Command{
		Use:   "dns",
		Short: "dns: list (апстримы+пины+health) | pin/unpin (static A) | probe <домен>",
		Long: `DNS-операции через mTLS API демона.

  kgate dns list               апстримы+пины+health (таблично)
  kgate dns status             = kgate status dns (chain-view целиком)
  kgate dns pin nas.lan 192.168.1.10
                               static A-запись: ndm-верб ip host + обе декларации
                               (роутерная — демон, ноутбучная — этот adopt)
  kgate dns unpin nas.lan      снять запись
  kgate dns probe ya.ru        проба РЕАЛЬНОГО домена через текущую цепь:
                               ndn (127.0.0.1:53, весь LAN-путь) всегда;
                               dns-in bridge:5354 (туннельное плечо) в detour.
                               rc=0 пока живо хоть одно плечо.`,
		RunE: func(cmd *cobra.Command, args []string) error { client.DNSList(load()); return nil },
	}
	dnsCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "dns chain-view целиком (= kgate status dns)",
		RunE:  func(cmd *cobra.Command, args []string) error { client.DNSStatus(load()); return nil },
	})
	dnsCmd.AddCommand(&cobra.Command{
		Use:   "pin <host> <ip>",
		Args:  cobra.ExactArgs(2),
		Short: "static A-запись (ndm `ip host`) + фиксация в обе декларации",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateDNSHostPin(args[0], args[1]); err != nil {
				return err
			}
			if rc := client.DNSPin(load(), args[0], args[1]); rc != 0 {
				os.Exit(rc)
			}
			return nil
		},
	})
	dnsCmd.AddCommand(&cobra.Command{
		Use:   "unpin <host>",
		Args:  cobra.ExactArgs(1),
		Short: "снять static A-запись",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !model.ValidEntryToken(args[0]) {
				return fmt.Errorf("%q — не hostname-токен (буквы/цифры/./-, ≤253)", args[0])
			}
			if rc := client.DNSUnpin(load(), args[0]); rc != 0 {
				os.Exit(rc)
			}
			return nil
		},
	})
	dnsCmd.AddCommand(&cobra.Command{
		Use:   "probe <домен>",
		Args:  cobra.ExactArgs(1),
		Short: "проба домена через текущую цепь (ndn-плечо + dns-in в detour)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !model.ValidEntryToken(args[0]) {
				return fmt.Errorf("%q — не домен (hostname-токен: буквы/цифры/./-, ≤253)", args[0])
			}
			if rc := client.DNSProbe(load(), args[0]); rc != 0 {
				os.Exit(rc) // цепь мертва целиком — rc≠0 для скриптов/noc
			}
			return nil
		},
	})
	root.AddCommand(dnsCmd)
	root.AddCommand(&cobra.Command{Use: "reboot", Short: "ребут роутера",
		RunE: func(cmd *cobra.Command, args []string) error { client.Reboot(load()); return nil }})
	root.AddCommand(policyCmd())

	smokeAddr := "127.0.0.1:1090"
	smokeDNS := "77.88.8.8"
	smokeRFC := false
	smokeTimeout := 5 * time.Second
	udpSmoke := &cobra.Command{
		Use:   "udp-smoke",
		Short: "круговой UDP-тест релея (деплой-гейт kgate-004): cmd=5 → датаграмма → DNS-ответ",
		Long: `Круговой датаграммный тест UDP data-path релея — гейт live-swap
kgate-004. Идёт ровно путём LAN-клиентов: cmd=5 0.0.0.0:0 (диалект ndm),
датаграмма ndm-формой в control-конн, DNS-запрос через sing-box и туннель,
ответ кадром обратно. Ненулевой rc = UDP data-path мёртв (автооткат деплоера).

  kgate udp-smoke                                — релей на роутере (ssh-форвард или локально)
  kgate udp-smoke --addr 127.0.0.1:1090 --rfc   — вторая нога (cmd=3, RFC 1928 §7)

--dns по умолчанию 77.88.8.8 (общедоступный резолвер): тест заодно
доказывает живость туннеля целиком.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return client.UDPSmoke(smokeAddr, smokeDNS, 53, smokeRFC, smokeTimeout)
		},
	}
	udpSmoke.Flags().StringVar(&smokeAddr, "addr", smokeAddr, "адрес SOCKS-релея")
	udpSmoke.Flags().StringVar(&smokeDNS, "dns", smokeDNS, "резолвер для кругового теста (UDP:53)")
	udpSmoke.Flags().BoolVar(&smokeRFC, "rfc", smokeRFC, "RFC-нога (cmd=3 + BND-сокет) вместо ndm-диалекта")
	udpSmoke.Flags().DurationVar(&smokeTimeout, "timeout", smokeTimeout, "общий таймаут теста")
	root.AddCommand(udpSmoke)

	ver := &cobra.Command{Use: "version", Short: "версия", Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("kgate %s (serve + mTLS client + deployer)\n", build.Version)
	}}
	root.AddCommand(ver)

	return root
}

// RoutePurgeKernelFlagNames — канонический набор имён флагов верба
// `kgate routes purge-kernel`, выводимый из ЖИВОГО парсера (cobra/pflag
// флагсет реально собранной команды), не ручная таблица — single source
// of truth (нога H15, INC 31.12: деплойер волны H рендерил --for-purge,
// которого в вербе v1.19.8 нет → KGPK_RC=1 abort mid-purge; рендер
// почищен, паритет держит контрактный тест
// deployer/internal/deploy/verb_flags_h15_test.go: каждый флаг любого
// рендера обязан лежать в этом наборе; набор, выведенный из самого
// парсера, не может разойтись с тем, что парсер реально принимает).
// nil = команду найти не удалось (структурный регресс — тест красит).
func RoutePurgeKernelFlagNames() map[string]struct{} {
	root := NewRootCmd(Assets{})
	pk, _, err := root.Find([]string{"routes", "purge-kernel"})
	if err != nil || pk == nil || pk.Name() != "purge-kernel" {
		return nil
	}
	names := make(map[string]struct{})
	pk.Flags().VisitAll(func(f *pflag.Flag) { names[f.Name] = struct{}{} })
	return names
}
