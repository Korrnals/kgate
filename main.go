package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kgate/internal/build"
	"kgate/internal/certs"
	"kgate/internal/client"
	"kgate/internal/daemon"
	"kgate/internal/deploy"
	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/subscribe"
	"kgate/internal/update"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var cfgPath string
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

// configTemplate is the packaged yaml template with placeholders; `kgate
// config create` copies it to the default path and opens the editor.
//
//go:embed examples/kgate.yaml.example
var configTemplate []byte

//go:embed examples/etc/sing-box/config.json
var subscribeSkeleton []byte

// manPage is the kgate(1) roff source; `kgate man` renders it through man(1)
// when available.
//
//go:embed docs/kgate.1
var manPage []byte

// templateMarkers stay from the untouched template: if they survive the edit,
// the config is not filled in yet and we say so loudly.
var templateMarkers = []string{"203.0.113.10"}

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

func stdoutIsTTY() bool {
	st, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// readRUAccount читает учётку из локального файла. Пустой путь — учётка не передана
// (демон возьмёт уже записанную). Содержимое не печатается.
func readRUAccount(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("не прочитал файл учётки: %w", err)
	}
	return string(b), nil
}

// validateDNSHostPin — ранняя валидация пина на CLI-границе (тот же барьер,
// что повторит демон: hostname-токен + IPv4-литерал). Ошибка ДО mTLS-вызова —
// роутер не дёргается зря.
func validateDNSHostPin(host, ip string) error {
	if !model.ValidEntryToken(host) {
		return fmt.Errorf("%q — не hostname-токен (буквы/цифры/./-, ≤253)", host)
	}
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil || p.To4() == nil {
		return fmt.Errorf("%q — не IPv4-литерал: dns.hosts несёт IPv4 (ndm-верб ip host)", ip)
	}
	return nil
}

// orDash — пустая строка статуса печатается как «—» (поля state опциональны;
// «нет данных» должно читаться, а не пугать пустотой).
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// checkRUExpectFp — сверка учётки с парой fp из ready-верба провайдера до
// ЛЮБОЙ записи (--expect-fp <bare>,<auth>; урок 97c7481b: двухфазная выдача
// секретов, применять только после формального ready-верба с ДВУМЯ fp —
// bare-password fp И auth fp). Несовпадение = отказ ДО RUApply: роутер и
// учётка на нём не тронуты (reject-до-записи, Security 5ead0d7f). В тексте
// ошибки только хэши и имена — учётка не печатается.
func checkRUExpectFp(uri, expect string) error {
	want := strings.Split(expect, ",")
	if len(want) != 2 || strings.TrimSpace(want[0]) == "" || strings.TrimSpace(want[1]) == "" {
		return fmt.Errorf("--expect-fp ждёт ДВА fp через запятую (bare,auth) из ready-верба провайдера — получено %q", expect)
	}
	bare, auth, err := subscribe.AccountFps(uri)
	if err != nil {
		return fmt.Errorf("учётка для сверки fp: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(want[0]), bare) || !strings.EqualFold(strings.TrimSpace(want[1]), auth) {
		return fmt.Errorf("отказ ДО записи: fp учётки (%s,%s) НЕ совпали с ожиданием из ready-верба (%s,%s) — материал не выдан/полуротация/чужая учётка; роутер не тронут",
			bare, auth, strings.TrimSpace(want[0]), strings.TrimSpace(want[1]))
	}
	fmt.Printf("expect-fp сошёлся: bare=%s auth=%s — применяю\n", bare, auth)
	return nil
}

// egressAuthRefused — консервативный классификатор «auth-отказ» для
// commit-confirm-пробы (healthgate.GateConfirm): только явные вербы об
// аутентификации/методах SOCKS-рукопожатия. Прочие ошибки — НЕ вердикт
// (ложный откат рабочего поколения хуже молчания; решает boot-tolerant
// egress-окно, board 7219a991).
func egressAuthRefused(err error) bool {
	if err == nil {
		return false
	}
	e := strings.ToLower(err.Error())
	return strings.Contains(e, "auth") || strings.Contains(e, "credentials")
}

func load() *model.Config {
	c, err := model.Load(cfgPath)
	if err != nil {
		fmt.Println("FAIL config:", err)
		os.Exit(1)
	}
	return c
}

// setupEntryPointer — ЕДИНЫЙ громкий указатель на setup (спутник ревизии
// ADR-0004; прецедент fatal-строк client.go «— сначала …»): статус/деплой
// без конфига = установка не выполнялась, единственный вход — setup, а не
// Connection refused из глубины клиента.
func setupEntryPointer(cfgFile string) string {
	return fmt.Sprintf("FAIL: конфиг %s не найден — kgate ещё не установлен.\nЗапустите `kgate setup` — первая установка одним глаголом (ADR-0004): ssh-ключ клиента, учётка и канал роутера, стек и конфиг.\n", cfgFile)
}

// loadOrSetupPointer — load() с гвардом входа ревизии: конфига нет →
// единый указатель на setup и rc=1.
func loadOrSetupPointer() *model.Config {
	if _, err := os.Stat(cfgPath); err != nil {
		fmt.Print(setupEntryPointer(cfgPath))
		os.Exit(1)
	}
	return load()
}

// defaultCfgPath resolves the default config location: $KGATE_CONFIG, then
// ~/.kgate/kgate.yaml (canonical), falling back to ./kgate.yaml for a
// repo-local checkout that predates the canonical path, and to the
// Entware layout (/opt/etc/kgate/kgate.yaml) when running ON the router
// — там ~/.kgate не существует by construction (root's home пуст), а
// канонический путь рендерится деплоем (v1.10.2: doctor без -c читал
// дефолт-конфиг и рапортовал «panel.password не задан» на живой системе).
func defaultCfgPath() string {
	if p := os.Getenv("KGATE_CONFIG"); p != "" {
		return p
	}
	p := canonicalCfgPath()
	if _, err := os.Stat(p); err != nil {
		if _, err := os.Stat("kgate.yaml"); err == nil {
			return "kgate.yaml"
		}
		if _, err := os.Stat(routerCfgPath); err == nil {
			return routerCfgPath
		}
	}
	return p
}

// routerCfgPath — путь рендера конфига на роутере (S99kgate serve -c).
const routerCfgPath = "/opt/etc/kgate/kgate.yaml"

// routerIptablesPath — гард исполнения rollback (волна 2 P3): без --print
// скрипт идёт в локальный /bin/sh; отсутствие iptables = это не роутер —
// RunE отказывает до исполнения. var — seam теста (подменяют на отсутствующий
// путь).
var routerIptablesPath = "/opt/sbin/iptables"

// canonicalCfgPath is the canonical location WITHOUT the CWD fallback —
// `config create` targets it so a fresh setup never lands in the CWD.
func canonicalCfgPath() string {
	if p := os.Getenv("KGATE_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".kgate", "kgate.yaml")
}

// runEditor opens path in $VISUAL/$EDITOR (vi as last resort) and waits.
func runEditor(path string) error {
	editor := firstNonEmpty(os.Getenv("VISUAL"), os.Getenv("EDITOR"), "vi")
	cmd := exec.Command(editor, path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("редактор %q: %v — отредактируй файл вручную: %s", editor, err, path)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// renderRouterState — ПОЛНЫЙ state подписки на роутере в человеко-виде
// (C4b позиция 2, вишлист №6, карточка 68a885ef: прежний вывод нёс только
// feed_fp/last_attempt/last_result — feed_hash/resolved-пины/url/nodes/
// updated_at пришлось доставать cat'ом state по ssh). Pure-функция — тест-поверхность.
func renderRouterState(rst *subscribe.RouterState) string {
	var b strings.Builder
	fmt.Fprintln(&b, "поколение на роутере:")
	fmt.Fprintf(&b, "  url:          %s\n", orDash(rst.URL))
	fmt.Fprintf(&b, "  updated_at:   %s\n", orDash(rst.UpdatedAt))
	nodes := fmt.Sprintf("%d", len(rst.Nodes))
	if len(rst.Nodes) > 0 {
		nodes += " (" + strings.Join(rst.Nodes, ", ") + ")"
	}
	fmt.Fprintf(&b, "  nodes:        %s\n", nodes)
	fmt.Fprintf(&b, "  feed_hash:    %s\n", orDash(rst.FeedHash))
	fmt.Fprintf(&b, "  feed_fp:      %s\n", orDash(rst.FeedFp))
	if len(rst.Resolved) == 0 {
		fmt.Fprintln(&b, "  пины:         нет (все узлы IP-литералы или резолв не требовался)")
	} else {
		hosts := make([]string, 0, len(rst.Resolved))
		for h := range rst.Resolved {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		fmt.Fprintf(&b, "  пины (%d):    hostname→IP последнего резолва (bootstrap):", len(hosts))
		for _, h := range hosts {
			fmt.Fprintf(&b, "\n    %s → %s", h, rst.Resolved[h])
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "  last_attempt: %s\n", orDash(rst.LastAttempt))
	fmt.Fprintf(&b, "  last_result:  %s\n", orDash(rst.LastResult))
	if rst.DivergedPairs > 0 {
		// ГРОМКИЙ статус конвергенции (п.7): feed=divergent(since, attempts)
		// + старое поколение активно — вопрос выдаче, не рефетч вслепую.
		fmt.Fprintf(&b, "  feed=divergent(since=%s, attempts=%d) — выдача не сходится; применённое поколение: feed_fp=%s (старое, активно)\n",
			orDash(rst.DivergedSince), rst.DivergedPairs, orDash(rst.FeedFp))
		fmt.Fprintln(&b, "  подозревай ротацию у провайдера — спроси выдачу: была ли ротация; демон сам продолжит пары с backoff")
	}
	return b.String()
}

// printPassthroughReport — отчёт passthrough CLI-пути subscribe update (apply-фаза)
// (deployCmd RunE, alias apply): третий прод-потребитель PassthroughResult
// наряду с deploy.Files и daemon refresh-циклом («каждый факт сноса/потери
// громко»), форма микро-раунда-10 — эталоны internal/daemon/subscribe_refresh.go
// и internal/deploy/deploy.go Files. Kept — одной строкой с %q
// (log-spoofing-гигиена, не %s-join); SkippedUnchanged (kgate-owned тег
// с глубоко идентичным телом — штатная замена, правке нечего терять) —
// одна агрегатная строка, per-tag «потеря» только для SkippedChanged
// (кри-волф канала потери, мр-10 W12b-sec); Detours/Members — per-tag %q.
//
// CopyOnlyNotice на этом пути НЕ печатается — и не должна: CLI идёт через
// subscribe.MergeLive, передающий freshTags (теги свежего фида) в
// passthroughLive; merged = скелет (examples/etc/sing-box/config.json —
// outbounds только owned-константы hy2-out/direct) + узлы фида (freshTags)
// + extras из live (seen) — каждый тег mergedByTag ∈ owned ∪ seen ∪ fresh,
// CopyOnly структурно всегда пуст (тот же выбор, что на daemon-refresh,
// где Notice тоже не печатается). Если скелет однажды обзаведётся
// не-owned outbound-тегом — добавить печать notice здесь и пин на
// subscribe-слое.
func printPassthroughReport(res subscribe.PassthroughResult) {
	if len(res.Kept) > 0 {
		fmt.Printf("passthrough: операторские аутбаунды сохранены (%d): %q\n", len(res.Kept), res.Kept)
	}
	for _, tg := range res.Refreshed {
		fmt.Printf("passthrough: аутбаунд %q — kgate-рендер обновился на роутере, тело взято из живого конфига (копия отстала)\n", tg)
	}
	if len(res.SkippedUnchanged) > 0 {
		fmt.Printf("passthrough: kgate-owned аутбаунды заменены штатно, тело живого без изменений (%d): %q\n", len(res.SkippedUnchanged), res.SkippedUnchanged)
	}
	for _, tg := range res.SkippedChanged() {
		fmt.Printf("WARN: аутбаунд %q живого конфига kgate-owned — не перенесён (заменён свежим парсом/скелетом); ручная правка по этому тегу потеряна\n", tg)
	}
	for _, tg := range res.Detours {
		fmt.Printf("WARN: у операторского аутбаунда %q снесён висячий detour (ссылка на убывший тег) — проверьте конфиг\n", tg)
	}
	for _, tg := range res.Members {
		fmt.Printf("WARN: у операторского аутбаунда %q почищен member-список (умершие члены убраны) — проверьте конфиг\n", tg)
	}
}

// configCmd is the `kgate config` group: create/view/path/edit.
func configCmd() *cobra.Command {
	cfg := &cobra.Command{
		Use:   "config",
		Short: "работа с yaml-конфигом (create/view/path/edit/lint)",
		Long: `Конфиг по дефолтному пути: ~/.kgate/kgate.yaml (переопределяется -c и $KGATE_CONFIG).

  kgate config create — создать конфиг из встроенного шаблона и открыть редактор
  kgate config view   — показать текущий конфиг
  kgate config path   — напечатать путь к конфигу
  kgate config edit   — открыть конфиг в редакторе
  kgate config lint   — roundtrip-проверка рендера (потерянные/изменённые поля)`,
	}
	create := &cobra.Command{
		Use:   "create",
		Short: "создать конфиг из шаблона по дефолтному пути и открыть редактор",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("config") {
				cfgPath = canonicalCfgPath() // fresh setups target the canonical path, never the CWD
			}
			if cfgPath == "" {
				cfgPath = defaultCfgPath()
			}
			if _, err := os.Stat(cfgPath); err == nil {
				return fmt.Errorf("конфиг уже существует: %s — правь через `kgate config edit`", cfgPath)
			}
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(cfgPath, configTemplate, 0o600); err != nil {
				return err
			}
			fmt.Println("создан:", cfgPath)
			if err := runEditor(cfgPath); err != nil {
				fmt.Println("WARN:", err)
			}
			b, _ := os.ReadFile(cfgPath)
			var stale []string
			for _, m := range templateMarkers {
				if strings.Contains(string(b), m) {
					stale = append(stale, m)
				}
			}
			if len(stale) > 0 {
				fmt.Printf("ВНИМАНИЕ: в конфиге остались шаблонные значения (%s) — замени их реальными\n",
					strings.Join(stale, ", "))
			}
			fmt.Printf("конфиг готов: %s\nдальше: kgate deploy\n", cfgPath)
			return nil
		},
	}
	view := &cobra.Command{
		Use:   "view",
		Short: "показать содержимое конфига",
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(cfgPath)
			if err != nil {
				return fmt.Errorf("конфига нет (%s) — создай: kgate config create", cfgPath)
			}
			fmt.Println(string(b))
			return nil
		},
	}
	path := &cobra.Command{
		Use:   "path",
		Short: "напечатать путь к конфигу",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(cfgPath)
		},
	}
	edit := &cobra.Command{
		Use:   "edit",
		Short: "открыть конфиг в редакторе ($VISUAL/$EDITOR)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := os.Stat(cfgPath); err != nil {
				return fmt.Errorf("конфига нет (%s) — создай: kgate config create", cfgPath)
			}
			return runEditor(cfgPath)
		},
	}
	// config lint — roundtrip-гарантия рендера (wishlist №3, тикет 68a885ef
	// п.3): рендер дважды терял декларации молча (detour — DNS мимо туннеля;
	// mtu — откат на 1500). lint исполняет прод-конвейер рендера офлайн и
	// репортит каждое поле декларации, не доехавшее до конфига движка, и
	// каждый лист скелета, потерянный rebuild-степами.
	lintSkeletonPath := ""
	lintJSON := false
	lint := &cobra.Command{
		Use:   "lint",
		Short: "roundtrip-проверка рендера: yaml → конфиг движка, репорт потерянных/изменённых полей",
		Long: `Roundtrip-гарантия рендера (класс молчаливых потерь detour/mtu).

parse текущего yaml → тот же рендер, что у тика демона на роутере
(блоклист-аугмент + генерация + dns-инвариант) → diff → репорт:
  ПОТЕРЯНО — поле декларации не доехало до конфига движка (или лист
             скелета снёс rebuild-степ);
  ИЗМЕНЕНО — доехало, но со значением, отличным от декларации/скелета.

Проверяются поля декларации, за которые отвечает рендер: tun.mtu,
dns.upstreams[] (server/port/sni/spki/detour), dns.blocklist.domains;
остальное — обход листьев скелета вне зон собственности рендера
(outbounds, experimental, …). Матрица tun — синтетический lint-сегмент:
политики устройств/сегментов требуют живой таблицы ndm и проверяются
демоном на роутере.

Скелет (вход рендера):
  --skeleton <path>          — явный путь (напр. копия /opt/etc/sing-box/config.json);
  иначе daemon.singbox_config с диска — на роутере это живой конфиг;
  на ноутбуке скопируй живой конфиг: ssh router 'cat /opt/etc/sing-box/config.json' > /tmp/config.json.

Код возврата 1 = есть находки (годится в CI/пре-деплой-проверку).`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			c := load()
			if err := c.Validate(); err != nil {
				return fmt.Errorf("конфиг %s не прошёл валидацию — lint отклонён: %v", cfgPath, err)
			}
			skel, src, err := lintSkeletonBytes(c, lintSkeletonPath)
			if err != nil {
				return err
			}
			bridgeHost, bridgeErr := c.DNSBridgeHost()
			if bridgeErr != nil {
				bridgeHost = "" // fail-closed рендера скажет сам, если детур-режим требует мост
			}
			rep, err := daemon.LintRender(daemon.LintInput{
				Skeleton: skel,
				// ЭФФЕКТИВНОЕ множество (декларация + ноги dns.fallback):
				// демон рендерит dns-блок из него (healthyDNSUpstreams), и
				// lint обязан предсказывать рендер демона ЦЕЛИКОМ — дефект
				// 23.12 (dot_direct → detour:"direct" → FATAL старта движка)
				// жил именно в ноге, которой lint декларации не видел.
				Upstreams:         c.DNS.EffectiveUpstreams(),
				MTU:               c.Tun.MTU,
				BlocklistDomains:  c.DNS.Blocklist.Domains,
				BlocklistDeclared: c.DNS.Blocklist.Declared(),
				BridgeHost:        bridgeHost,
				PrivateThrows:     c.Tun.PrivateThrows, // route-loop leg: покрытие throw-декларации
			})
			if err != nil {
				return fmt.Errorf("config lint: %v", err)
			}
			rep.Skeleton = src
			if lintJSON {
				b, jerr := json.MarshalIndent(rep, "", "  ")
				if jerr != nil {
					return fmt.Errorf("config lint: json: %v", jerr)
				}
				fmt.Println(string(b))
			} else {
				fmt.Printf("скелет: %s\n%s\n", src, rep.Note)
				fmt.Printf("проверено: деклараций %d, листьев скелета %d\n", rep.Checked, rep.Leaves)
				if len(rep.Findings) == 0 {
					fmt.Println("OK: потерь/изменений не найдено")
				}
				for _, f := range rep.Findings {
					fmt.Printf("%s  %s\n    %s\n", lintKindLabel(f.Kind), f.Path, f.Detail)
				}
			}
			if len(rep.Findings) > 0 {
				return fmt.Errorf("config lint: %d находок (потеряно/изменено) — рендер не гарантирован", len(rep.Findings))
			}
			return nil
		},
	}
	lint.Flags().StringVar(&lintSkeletonPath, "skeleton", "", "путь к config.json движка (скелет рендера; дефолт: daemon.singbox_config с диска)")
	lint.Flags().BoolVar(&lintJSON, "json", false, "репорт в JSON (для скриптов/CI)")
	for _, c := range []*cobra.Command{create, view, path, edit, lint} {
		cfg.AddCommand(c)
	}
	return cfg
}

// lintSkeletonBytes — вход рендера lint: явный --skeleton, иначе путь
// daemon.singbox_config с диска (на роутере это живой конфиг). На ноутбуке
// файла нет — громкая подсказка вместо молчаливой подмены скелета.
func lintSkeletonBytes(c *model.Config, flagPath string) ([]byte, string, error) {
	path := flagPath
	if path == "" {
		path = c.Daemon.SingBoxConfig
	}
	if path == "" {
		return nil, "", fmt.Errorf("скелет рендера не найден: ни --skeleton, ни daemon.singbox_config в конфиге — укажи путь к config.json движка")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("скелет %s не читается (%v) — на ноутбуке скопируй живой конфиг с роутера: ssh <router> 'cat /opt/etc/sing-box/config.json' > /tmp/config.json и передай --skeleton /tmp/config.json", path, err)
	}
	return b, path, nil
}

// lintKindLabel — человекочитаемая метка находки.
func lintKindLabel(kind string) string {
	if kind == "lost" {
		return "ПОТЕРЯНО"
	}
	return "ИЗМЕНЕНО"
}

func policyCmd() *cobra.Command {
	policy := &cobra.Command{
		Use:   "policy",
		Short: "политики трафика (policy-v2): привязка устройств/сегментов к VPN или напрямую",
		Long: `Политика решает, ЧЕРЕЗ ЧТО ходит устройство: VPN — через туннель (Proxy0),
NO-VPN — напрямую через провайдера (ISP). Устройство БЕЗ привязки идёт напрямую —
это честный дефолт policy-v2: дефолтный маршрут дома = ISP, туннель включается
только явной привязкой (kgate policy set … или all-vpn). Таблица привязок живая
(ndm show ip hotspot); политики VPN/NO-VPN создаёт deploy (ndm-commands.sh v2).

  kgate policy list                                        — устройства + сегменты + политики (live)
  kgate policy drift                                       — дрейф живых привязок vs декларации (read-only, rc=0)
  kgate policy devices                                     — только устройства
  kgate policy segments                                    — только сегменты (и число устройств)
  kgate policy set device <MAC|hostname> <VPN|NO-VPN|none> — none = снять привязку
  kgate policy set segment <Bridge|имя>  <VPN|NO-VPN|none> — на весь сегмент
  kgate policy all-vpn                                     — ВСЕ активные устройства → VPN
  kgate policy all-direct                                  — снять все привязки (всё напрямую)

MAC надёжнее hostname: имена могут повторяться. Привязка сегмента перекрывается
привязкой устройства. Всё через mTLS API демона; изменения сохраняются в ndm (save).`,
		SilenceUsage: true,
	}

	list := &cobra.Command{Use: "list", Short: "таблица: hostname/ip/mac/сегмент/политика + сегменты",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicyList(load()); return nil }}
	// drift (area-6, Т-1Б): read-only таблица дрейфа — ничего не чинит; rc=0
	// при любом дрейфе, ненулевой только на сломанном транспорте/демоне.
	drift := &cobra.Command{Use: "drift", Short: "дрейф живых привязок vs декларации + baseline (read-only, rc=0)",
		RunE: func(cmd *cobra.Command, args []string) error { return client.PolicyDrift(load()) }}
	devices := &cobra.Command{Use: "devices", Short: "только устройства",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicyDevices(load()); return nil }}
	segments := &cobra.Command{Use: "segments", Short: "сегменты с их политиками и числом устройств",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicySegments(load()); return nil }}

	validPol := func(pol string) error {
		switch pol {
		case "VPN", "NO-VPN", "none":
			return nil
		}
		return fmt.Errorf("политика %q не поддерживается — разрешены VPN|NO-VPN|none (none = снять привязку)", pol)
	}
	set := &cobra.Command{Use: "set", Short: "привязать устройство или сегмент к политике"}
	setDev := &cobra.Command{
		Use:   "device <MAC|hostname> <VPN|NO-VPN|none>",
		Args:  cobra.ExactArgs(2),
		Short: "привязать устройство (MAC надёжнее) или снять привязку (none) — OSC-круг: PV + sync-откат",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validPol(args[1]); err != nil {
				return err
			}
			if rc := client.PolicySet(load(), "device", args[0], args[1]); rc != 0 {
				os.Exit(rc) // OSC-4: не-зелёный конверт (ROLLED BACK/keep) = rc≠0
			}
			return nil
		},
	}
	setSeg := &cobra.Command{
		Use:   "segment <Bridge|имя> <VPN|NO-VPN|none>",
		Args:  cobra.ExactArgs(2),
		Short: "привязать весь сегмент (Bridge0/Home) или снять (none) — OSC-круг",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validPol(args[1]); err != nil {
				return err
			}
			if rc := client.PolicySet(load(), "segment", args[0], args[1]); rc != 0 {
				os.Exit(rc)
			}
			return nil
		},
	}
	set.AddCommand(setDev, setSeg)

	allVpn := &cobra.Command{Use: "all-vpn", Short: "ВСЕ активные устройства → VPN (offline не трогаем)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.PolicyAllVPN(load()); rc != 0 {
				os.Exit(rc) // OSC-4: не-зелёный конверт фазы-1 (список прежних значений) = rc≠0
			}
			return nil
		}}
	allDirect := &cobra.Command{Use: "all-direct", Short: "снять ВСЕ привязки (дефолт = напрямую)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.PolicyAllDirect(load()); rc != 0 {
				os.Exit(rc)
			}
			return nil
		}}

	policy.AddCommand(list, devices, segments, set, allVpn, allDirect, drift)
	return policy
}

// runCerts — исполнение kgate certs с guard'ом инцидента x509 (спека OSC §2
// строка certs + TL §8.4): pre-flight ДО любых записей — генерация при пустом
// локальном каталоге отминтила бы корень; если у живого роутера есть СВОЙ
// /opt/etc/kgate/ca.crt — отказ; без роутера и без каталога — только явный
// --offline. Guard-by-refusal: отката не нужно, CA откатом не восстанавливается.
// probe — сеам «роутер доступен и несёт свой корень» (прод — ssh-проба).
func runCerts(dir, routerIP string, offline bool, probe func() (present, reachable bool)) error {
	guard, why := certs.PreFlight(dir, offline, probe)
	if guard != certs.Proceed {
		return fmt.Errorf("certs: %s", why)
	}
	created, err := certs.Ensure(dir, routerIP)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("certs: корень СОЗДАН: %s/ca.crt (+ ca.key, server/client пары) — доверие демону появится только после deploy\n", dir)
	} else {
		fmt.Printf("certs: корень ПЕРЕИСПОЛЬЗОВАН: %s/ca.crt — генерация не требовалась\n", dir)
	}
	return nil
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
	r.SetConfigPath(cfgPath)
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
		fmt.Printf("deploy завершён С ОШИБКАМИ (%d стадий/шагов) — см. лог выше\n", r.Failures())
		os.Exit(1)
	}
	if gateErr != nil {
		// наследник wave-1 MINOR-4: недоказанный туннель невидим для скриптов
		// быть не должен — гейт всегда оканчивается вердиктом и rc != 0
		var gf *deploy.DeployGateFailure
		if errors.As(gateErr, &gf) {
			fmt.Println("=== DEPLOY-АВТОГЕЙТ НЕ ПРОЙДЕН ===")
			fmt.Println(gateErr.Error())
		} else {
			fmt.Println("deploy завершён с ошибкой автогейта:", gateErr)
		}
		os.Exit(1)
	}
	if !dryRun && onlyStage == "all" {
		fmt.Println("=== туннель подтверждён автогейтом — финальная верификация ===")
		time.Sleep(3 * time.Second)
		client.Status(c)
		client.Verify(c)
	}
	return nil
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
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
	status/verify/toggle/ru/ruexit/logs/reboot — mTLS-клиент с ноутбука`,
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
     netlink, без ip-бинаря): снять правила 7850/7900/8000 (v4+v6), flush
     таблиц 5401-5404. Выполняется ТОЛЬКО при исполнении на роутере (поле
     16.12: Entware busybox ip table-семантики не имеет — ip-вербы из скрипта
     убраны вовсе);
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

	deployCmd := &cobra.Command{
		Use:     "deploy",
		Aliases: []string{"apply"},
		Short:   "деплой стека на роутер по ssh (с нуля до рабочего состояния)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDeployStages(loadOrSetupPointer(), nil)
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
			c := load()
			r := deploy.New(c, dryRun)
			fmt.Println(deploy.DestroyPlan(c)) // план всегда первым — и в dry-run, и перед подтверждением
			if dryRun {
				fmt.Println("DRY-RUN — изменений не будет.")
				return nil
			}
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
			c := load()
			fmt.Println(deploy.PurgePlan(c)) // полный план всегда первым — и в dry-run, и перед подтверждением
			if dryRun {
				fmt.Println("DRY-RUN — изменений не будет (план не сверялся с живым состоянием роутера).")
				return nil
			}
			r := deploy.New(c, false)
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
			c := load()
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

	manCmd := &cobra.Command{
		Use:   "man",
		Short: "man-страница kgate(1) (roff; в терминале рендерится через man)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if stdoutIsTTY() {
				if manBin, err := exec.LookPath("man"); err == nil {
					tmp := filepath.Join(os.TempDir(), "kgate.1")
					if err := os.WriteFile(tmp, manPage, 0o644); err == nil {
						defer os.Remove(tmp)
						viewer := exec.Command(manBin, "-l", tmp)
						viewer.Stdin, viewer.Stdout, viewer.Stderr = os.Stdin, os.Stdout, os.Stderr
						if err := viewer.Run(); err == nil {
							return nil
						}
					}
				}
			}
			os.Stdout.Write(manPage)
			if stdoutIsTTY() {
				fmt.Println("\n(hint: выше roff-исходник; man недоступен — `kgate man | man -l -` для рендера)")
			}
			return nil
		},
	}
	root.AddCommand(manCmd)

	homeDir, _ := os.UserHomeDir()
	subStatePath := subscribe.StatePath() // имя файла состояния — один источник
	// absent → (nil, nil); нечитаемый/битый → ошибка (не «не настроена»):
	// тихий fallback на yaml-URL при битом состоянии — это wave-1 MINOR-3
	readSubState := func() (map[string]any, error) {
		b, err := os.ReadFile(subStatePath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil, fmt.Errorf("файл состояния %s не читается как JSON — разберитесь вручную или удалите его", subStatePath)
		}
		return m, nil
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
			return fmt.Errorf("состояние подписки роутера недоступно: %w — пины hostname→IP не проверить, apply отменён", err)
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
		merged, res, err := subscribe.MergeLive(live, subscribeSkeleton, nodes, prevNodes)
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
			return applySubscription(load(), args[0])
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
				u = load().Subscription.URL
			}
			if u == "" {
				return fmt.Errorf("подписка не добавлена: kgate subscribe add <url>")
			}
			return applySubscription(load(), u)
		},
	}
	subRemove := &cobra.Command{
		Use:   "remove",
		Short: "убрать подписку (возврат в статический дом: rm /opt/etc/sing-box/config.json && kgate deploy --only files)",
		RunE: func(cmd *cobra.Command, args []string) error {
			os.Remove(subStatePath)
			// и локальную копию merged-конфига — иначе следующий deploy
			// воскресит удалённую подписку (wave-1 review MAJOR-6)
			os.Remove(filepath.Join(homeDir, "subscribe-config.json"))
			fmt.Println("подписка удалена (subscribe.json + локальная копия конфига);")
			fmt.Println("вернуть статический конфиг на роутер: rm /opt/etc/sing-box/config.json && kgate deploy --only files")
			return nil
		},
	}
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
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(b))
			// Роутерное состояние (вишлист №6, частичное — закрытие полей
			// feed_fp/last_attempt/last_result + вердикта конвергенции):
			// источник истины о ПОСЛЕДНЕМ подтверждённом поколении живёт на
			// роутере (его пишет CLI apply и демон после каждого цикла).
			// Недоступный роутер — честный WARN, не «поколения нет».
			body, rerr := deploy.New(load(), false).FetchSubscriptionState()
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

	root.AddCommand(configCmd())

	root.AddCommand(&cobra.Command{
		Use:   "update",
		Short: "самобновление: GitHub Releases → проверка версии → атомарная замена (+ рестарт сервиса на роутере)",
		RunE: func(cmd *cobra.Command, args []string) error {
			os.Exit(update.Run(build.Version))
			return nil
		},
	})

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
			c := load()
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
			c := load()
			offline, _ := cmd.Flags().GetBool("offline")
			return runCerts(filepath.Dir(c.API.CA), c.Host, offline, func() (bool, bool) {
				return deploy.New(c, false).ProbeRouterCA()
			})
		},
	}
	certsCmd.Flags().Bool("offline", false, "осознанный обход guard'а: генерация без опроса роутера (окружение без деплоя)")
	root.AddCommand(certsCmd)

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
		Short: "список устройств российского выхода (переключатель RU-узел ↔ direct)",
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
	ruDevicesList := &cobra.Command{Use: "list", Short: "показать список", RunE: ruDevices.RunE}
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
