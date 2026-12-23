package deploy

// changelog_citations_test — механическая нога пина CHANGELOG-цитат вида
// «файл.go:N» (мр-10 W12b, P3: цитата «dnshosts.go:315» трижды попадала в
// TL-копилку «заявлен — не доставлен», реальный вызов readStateValidated
// уехал на :382 — строки выше выросли, цитата молча устарела).
//
// Минимально-работающая версия (обоснование): скан ВСЕХ цитат
// имя.go:N в секции [Unreleased] (незакрытые буллеты описывают ТЕКУЩЕЕ
// пин-дерево); после легального ФРИЗА [Unreleased] пустеет (буллеты уезжают
// в релизную секцию, поезд v1.18.2 — verify-гейт GWS), и источником до
// первого буллета следующего цикла становится МЛАДШАЯ релизная секция —
// её цитаты описывают то же замороженное дерево; каждая обязанность:
//  (а) состоять в пин-таблице ниже — новая цитата красит с инструкцией
//      «добавь (файл, строка, код-токен) после проверки на диске»
//      (fail-closed против неконтролируемого роста);
//  (б) резолвиться: файл с таким basename существует в репо и строка NNN
//      несёт ожидаемый код-токен (дрейф строк/переименование красит).
// Полнотекстовая семантика «цитата указывает ровно на то, о чём буллет»
// потребовала бы AST-пина на каждый вызов — таблица (basename, строка,
// подстрока) ловит тот же класс дрейфа дешевле и детерминированно;
// скобочный пин ranged-цитаты lifecycle-карты (что ВСЕ сайты внутри
// N-M) остаётся за AST-ногой micro_w6_test.go — здесь проверяется только
// якорь начала.
//
// Исторические цитаты (entry_failover.go:280-445 / :280-454) — значения,
// НАМЕРЕННО сохранённые по старым деревьям (волна-5 и раунд-7; раунд-8
// буллет после мр-10 честно помечает их устаревание) — в таблице помечены
// historical и с диска не резолвятся; актуальная граница 304-478 пинится
// отдельно.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// changelogCitePin — пин-таблица цитат текущего дерева: basename → строка →
// обязательная подстрока этой строки. АКТИВНАЯ поверхность — цитаты ТЕКУЩЕГО
// цикла (скан идёт по [Unreleased], при фризе — по младшей релизной секции;
// обратная нога ждёт каждую запись в отсканированной секции). Цитаты ПРОШЛЫХ
// циклов заморожены в своих релизных секциях (секции релизов не
// редактируются — чинить их при дрейфе строк нельзя), поэтому при фризе
// очередного релиза они уходят в changelogHistoricalCites (честная
// аннотация цикла): класс «цитата молча устарела» остаётся защищённым на
// живой поверхности — весь текущий цикл запинен и резолвится с диска.
var changelogCitePin = map[string]map[int]string{
	// ---- цикл v1.19.0-batch (первая цитирующая нога на дереве после фриза
	// v1.18.11, база cca6b89; переход цикла: v1.18.11-набор -> historical ниже
	// с drift-нотами ноги L7 feed-convergence; дедуп/гармонизация — за
	// финализатором поезда, прецедент de17032/39f1b9c) ----
	"converge.go": {
		62: "func GenerationFp(body []byte) string {",                                      // generation-fp = sha256(raw body)+len (L7 п.7)
		97: "func ConvergeWith(locator string, do func() ([]byte, error)) ([]byte, error)", // протокол пары проб (L7 п.7)
	},
	"subscribe.go": {
		1319: "if len(body) > maxFetchBytes {", // fail-loud переполнения капа (L7, Security п.7)
	},
	"subscribe_refresh.go": {
		858: "func (d *Daemon) subscribeDivergedCycle(", // divergent: не применяем, backoff пар, старое поколение активно (L7)
	},
	"healthgate.go": {
		304: "func (r *Runner) commitConfirm(", // commit-confirm-revert окно 15с (L7, инвариант 2 8d94ea2a)
	},
	"main.go": {
		106: "func checkRUExpectFp(uri, expect string) error", // --expect-fp reject-до-записи (L7, урок 97c7481b)
	},
}

// changelogHistoricalCites — исторические значения, намеренно не с
// текущего дерева (см. шапку): ranged-цитата волны-5/раунда-7 и цитаты
// цикла v1.18.3, замороженные в релизной секции [1.18.3] (жизненный цикл
// пин-таблицы — комментарий над changelogCitePin).
var changelogHistoricalCites = map[string]string{
	"entry_failover.go:280": "историческая ranged-цитата lifecycle-карты (дерево волны-5 / раунда-7; актуальная 304-478 пинится отдельно)",
	// ---- цикл v1.18.11 hotfix-train (ноги A ru-cred-sync + B gate-boot-subscribe
	// + C status-coherence): заморожены в [1.18.11], перевод в historical —
	// нога L7 feed-convergence (в [Unreleased] приехали её цитаты, скан
	// переключился); значения пересверены с диском cca6b89+L7, дрейф
	// строк — от вставок L7 (сеамы daemon.go, RouterState/fetch-кап
	// subscribe.go, commit-confirm блок healthgate.go); дедуп поезда —
	// за финализатором ----
	"config.go:216":      "цитата цикла v1.18.11 (frozen в [1.18.11]; MergeRUExitFrom credential-preserve, нога A; строка не смещена)",
	"deploy.go:528":      "цитата цикла v1.18.11 (frozen в [1.18.11]; merge и при частичной декларации, нога A; строка не смещена)",
	"deploy.go:582":      "цитата цикла v1.18.11 (frozen в [1.18.11]; managedRenderTags, нога A; строка не смещена)",
	"ru_bind.go:560":     "цитата цикла v1.18.11 (frozen в [1.18.11]; persistRU до памяти, нога A; строка не смещена)",
	"ru_failover.go:584": "цитата цикла v1.18.11 (frozen в [1.18.11]; augmentRUExitOutbound, нога A; строка не смещена)",
	"healthgate.go:65":   "цитата цикла v1.18.11 (frozen в [1.18.11]; subGateProbeAttempts=12, нога B; строка не смещена, ниже вставлен блок commit-confirm L7)",
	"healthgate.go:139":  "цитата цикла v1.18.11 (frozen в [1.18.11]; ApplyConfigWithGate, нога B; сигнатуру расширил commit-confirm L7 (параметр confirm) -> 168)",
	"healthgate.go:192":  "цитата цикла v1.18.11 (frozen в [1.18.11]; PostSwapHealthGate, нога B; сигнатуру расширил commit-confirm L7 -> 221)",
	"daemon.go:1569":     "цитата цикла v1.18.11 (frozen в [1.18.11]; bootAutoup intent re-check, нога B; строку сдвинул сеам subFetchConvergedFn ноги L7 (+5 выше) -> 1574)",
	"daemon.go:1714":     "цитата цикла v1.18.11 (frozen в [1.18.11]; рендер Proxy0/Stack/Debug, нога C; строку сдвинул L7 (+5 выше) -> 1719)",
	"relay.go:142":       "цитата цикла v1.18.11 (frozen в [1.18.11]; relayAlive tracked-liveness, нога C; relay.go ногой L7 не тронут)",
	"subscribe.go:1284":  "цитата цикла v1.18.11 (frozen в [1.18.11]; cache-busting no-cache, нога B; строку сдвинули RouterState-поля и fail-loud кап L7 -> 1296)",
	// ---- цикл v1.18.6: заморожены в [1.18.6], значения пересверены с диском
	// main @ 8065de6 при переводе в historical (переход цикла: [Unreleased]
	// получил цитаты capacity-слайса — скан switched на [Unreleased]) ----
	"main.go:490":   "цитата цикла v1.18.6 (frozen в [1.18.6]; CLI деплоя, потребитель Compare)",
	"main.go:876":   "цитата цикла v1.18.6 (frozen в [1.18.6]; CLI самообновления, потребитель Compare)",
	"deploy.go:512": "цитата цикла v1.18.6 (frozen в [1.18.6]; до-мердж ru_exit из роутерного yaml)",
	"update.go:124": "цитата цикла v1.18.6 (frozen в [1.18.6]; semver prerelease-порядок Compare)",
	// ---- цикл v1.18.3: заморожены в [1.18.3], значения сверены с диском
	// на ветке release/v1.18.4 @ aaff288 при переводе в historical ----
	"main.go:171":           "цитата цикла v1.18.3 (frozen в [1.18.3]; printPassthroughReport)",
	"dnshosts.go:382":       "цитата цикла v1.18.3 (frozen в [1.18.3]; DNSHosts-дельта readStateValidated)",
	"dnsupstreams.go:202":   "цитата цикла v1.18.3 (frozen в [1.18.3]; DNSUpstreams-дельта readStateValidated)",
	"policies.go:249":       "цитата цикла v1.18.3 (frozen в [1.18.3]; policyState)",
	"policies.go:402":       "цитата цикла v1.18.3 (frozen в [1.18.3]; baseline-пост)",
	"dnshealth.go:461":      "цитата цикла v1.18.3 (frozen в [1.18.3]; dnsHealthMonitor.warnOnce)",
	"routes.go:278":         "цитата цикла v1.18.3 (frozen в [1.18.3]; routeEngine.warnOnce)",
	"entry_failover.go:304": "цитата цикла v1.18.3 (frozen в [1.18.3]; якорь ranged-цитаты 304-478)",
	// ---- цикл v1.18.4: заморожены в [1.18.4], значения пересверены с диском
	// на ветке release/v1.18.5 @ 8acd4a2 при переводе в historical (все 7
	// несут свои токены и на текущем дереве) ----
	"ru_failover.go:168": "цитата цикла v1.18.4 (frozen в [1.18.4]; prodRUProbeDial)",
	"ru_failover.go:181": "цитата цикла v1.18.4 (frozen в [1.18.4]; гистерезис step)",
	"ru_failover.go:448": "цитата цикла v1.18.4 (frozen в [1.18.4]; ruFlipResolve)",
	"ru_failover.go:564": "цитата цикла v1.18.4 (frozen в [1.18.4]; augmentRUExitOutbound)",
	"configgen.go:673":   "цитата цикла v1.18.4 (frozen в [1.18.4]; tunGranuleRules)",
	"tun_apply.go:67":    "цитата цикла v1.18.4 (frozen в [1.18.4]; скелет-аугментация в тике)",
	"config.go:74":       "цитата цикла v1.18.4 (frozen в [1.18.4]; RUExit-декларация)",
	// ---- цикл v1.18.5: заморожены в [1.18.5], значения пересверены с диском
	// на ветке release/v1.18.6 @ 92ecb6b при переводе в historical (все 7
	// несут свои токены и на текущем дереве) ----
	"main.go:912":    "цитата цикла v1.18.5 (frozen в [1.18.5]; командная поверхность kgate ru)",
	"select.go:19":   "цитата цикла v1.18.5 (frozen в [1.18.5]; AccountMissing вербатим)",
	"select.go:109":  "цитата цикла v1.18.5 (frozen в [1.18.5]; SelectInterface)",
	"select.go:137":  "цитата цикла v1.18.5 (frozen в [1.18.5]; SelectNode)",
	"select.go:185":  "цитата цикла v1.18.5 (frozen в [1.18.5]; NormalizeAccount)",
	"ru_bind.go:65":  "цитата цикла v1.18.5 (frozen в [1.18.5]; prodDirectHealth)",
	"ru_bind.go:206": "цитата цикла v1.18.5 (frozen в [1.18.5]; ruTransitionOff)",
	// ---- цикл v1.18.8: заморожены в [1.18.8], значения пересверены с диском
	// main @ 6ef52aa при переводе в historical (переход цикла v1.18.9;
	// configgen.go:777 цикла v1.18.8 перекочевал в активный 781 при src-fix
	// resolveExitDeviceHosts -> routes_exit.go, нога C) ----
	"limits.go:35":     "цитата цикла v1.18.8 (frozen в [1.18.8]; границы limits)",
	"daemon.go:617":    "цитата цикла v1.18.8 (frozen в [1.18.8]; GOMEMLIMIT движку)",
	"daemon.go:1840":   "цитата цикла v1.18.8 (frozen в [1.18.8]; SetMemoryLimit себе)",
	"config.go:95":     "цитата цикла v1.18.8 (frozen в [1.18.8]; ExitDevices-декларация)",
	"config.go:751":    "цитата цикла v1.18.8 (frozen в [1.18.8]; ValidExitDeviceNames)",
	"yaml.go:136":      "цитата цикла v1.18.8 (frozen в [1.18.8]; SetExitDevices писатель)",
	"configgen.go:669": "цитата цикла v1.18.8 (frozen в [1.18.8]; гео-ветка списочного)",
	"tun_apply.go:100": "цитата цикла v1.18.8 (frozen в [1.18.8]; applyRUDirect в on-ветке)",
	"configgen.go:777": "цитата цикла v1.18.8 (frozen в [1.18.8]; ruExitOn, строку сместил src-fix ноги C -> 781)",
	// ---- цикл v1.18.9: заморожены в [1.18.9], значения пересверены с диском
	// в wt/dot-direct-fix-v11810 при переводе в historical (переход цикла
	// v1.18.10: [Unreleased] получил цитаты dot_direct-фикса; строки
	// config.go 923->936 и 1143->1179 (dot_direct-фикс L1 + daemon-секция L4), configgen.go 781->818, configlint.go
	// 101->104, main.go 423->428 сдвинул фикс — токены живы на диске) ----
	"routes_exit.go:76":     "цитата цикла v1.18.9 (frozen в [1.18.9]; kernel exit-rules, нога C; строку сместил no-masq L2 header -> 86)",
	"ridethrough.go:51":     "цитата цикла v1.18.9 (frozen в [1.18.9]; RideThroughOpen, нога B; строку сдвинул ridethrough-live L3 -> 79)",
	"ridethrough.go:118":    "цитата цикла v1.18.9 (frozen в [1.18.9]; RideThroughClose, нога B; строку сдвинул ridethrough-live L3 -> 167)",
	"configgen.go:781":      "цитата цикла v1.18.9 (frozen в [1.18.9]; ruExitOn резолв списка, нога C; строку сдвинул dot_direct-фикс -> 818)",
	"main.go:423":           "цитата цикла v1.18.9 (frozen в [1.18.9]; kgate ru devices, нога C; строку сдвинул dot_direct-фикс -> 428)",
	"main.go:293":           "цитата цикла v1.18.9 (frozen в [1.18.9]; kgate config lint, нога е3)",
	"configlint.go:101":     "цитата цикла v1.18.9 (frozen в [1.18.9]; LintRender roundtrip-гарантия, нога е3; строку сдвинул dot_direct-фикс -> 104)",
	"config.go:923":         "цитата цикла v1.18.9 (frozen в [1.18.9]; DotDirect декларация, нога A; строки сдвинули dot_direct-фикс L1 и daemon-секция L4 -> 936)",
	"config.go:1143":        "цитата цикла v1.18.9 (frozen в [1.18.9]; DNSFallbackDotDirectLeg синтетика, нога A; строки сдвинули dot_direct-фикс L1 и daemon-секция L4 -> 1179)",
	"deploy_ndm_test.go:30": "цитата цикла v1.18.9 (frozen в [1.18.9]; mu-арбитраж журнала, нога е1)",
	"ru_bind_test.go:189":   "цитата цикла v1.18.9 (frozen в [1.18.9]; callsMu, нога е1)",
	"dnsfilter.go:76":       "цитата цикла v1.18.9 (frozen в [1.18.9]; пин порта анти-петли, нога е1)",
	"subscribe.go:88":       "цитата цикла v1.18.9 (frozen в [1.18.9]; managed-тег ru-exit, нога D)",
	"healthgate.go:43":      "цитата цикла v1.18.9 (frozen в [1.18.9]; gateGreenStreak, нога D)",
	// ---- цикл v1.18.10: заморожены в [1.18.10], дедуп при гармонизации поезда
	// v1.18.11 (наборы A и B идентичны по ключам; drift-ноты объединены:
	// config.go:1090 сдвинул ru-cred-sync MergeRUExitFrom +25 -> 1115;
	// daemon.go:1567 сдвинул intent re-check gate-boot-subscribe +2 -> 1569;
	// status-coherence вставляет только ПОСЛЕ daemon.go:1691 — пины цикла
	// не задевает; более старые historical-строки daemon.go (напр. :1840)
	// поезд сдвигает: B +15 до :1691, C +13 после — токены живы, номера
	// информационные, historical не резолвится с диска) ----
	"configgen.go:437":   "цитата цикла v1.18.10 (frozen в [1.18.10]; dnsDetourOf direct-форма без detour, нога L1)",
	"config.go:146":      "цитата цикла v1.18.10 (frozen в [1.18.10]; BootAutoup default-up *bool, нога L4)",
	"config.go:1090":     "цитата цикла v1.18.10 (frozen в [1.18.10]; IsFallbackLeg декларация первична, нога L1; строку сдвинул ru-cred-sync MergeRUExitFrom +25 -> 1115)",
	"configlint.go:315":  "цитата цикла v1.18.10 (frozen в [1.18.10]; lintNoDirectDetour fail-loud, нога L1)",
	"ridethrough.go:148": "цитата цикла v1.18.10 (frozen в [1.18.10]; CaptureRideThrough чистая модель, нога L3)",
	"ridethrough.go:102": "цитата цикла v1.18.10 (frozen в [1.18.10]; rideThroughOpen daemon-исполнитель, нога L3)",
	"ridethrough.go:79":  "цитата цикла v1.18.10 (frozen в [1.18.10]; RideThroughOpen deploy CLI-исполнитель, нога L3)",
	"exit_nat.go:157":    "цитата цикла v1.18.10 (frozen в [1.18.10]; applyExitNat no-masq KGEXITNAT, нога L2)",
	"routes_exit.go:86":  "цитата цикла v1.18.10 (frozen в [1.18.10]; resolveExitDeviceHosts единый резолв, нога L2)",
	"tun_apply.go:228":   "цитата цикла v1.18.10 (frozen в [1.18.10]; applyExitNat вайринг в тике, нога L2)",
	"autogate.go:123":    "цитата цикла v1.18.10 (frozen в [1.18.10]; waitDaemonBoot окно бута API, нога L4)",
	"autogate.go:151":    "цитата цикла v1.18.10 (frozen в [1.18.10]; PostDeployGate сеам daemonUp, нога L4)",
	"client.go:117":      "цитата цикла v1.18.10 (frozen в [1.18.10]; PingDaemon мягкая проба API, нога L4)",
	"daemon.go:1567":     "цитата цикла v1.18.10 (frozen в [1.18.10]; bootAutoup intent-драйв, нога L4; строку сдвинул intent re-check gate-boot-subscribe -> 1569)",
	"ru_failover.go:452": "цитата цикла v1.18.10 (frozen в [1.18.10]; ruModeStatusField effective-словарь, нога L4)",
}

func TestChangelogGoLineCitationsResolve(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "CHANGELOG.md"))
	if err != nil {
		t.Fatalf("CHANGELOG.md не читается: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, "## [Unreleased]")
	if start < 0 {
		t.Fatal("секция [Unreleased] не найдена")
	}
	rest := text[start:]
	if end := strings.Index(rest[1:], "\n## ["); end >= 0 {
		rest = rest[:end+1]
	}
	citeRE := regexp.MustCompile(`([A-Za-z0-9_]+\.go):(\d+)`)
	// НОГА ФРИЗА: если в [Unreleased] цитат нет (легальный фриз — все буллеты
	// уехали в релизную секцию), источником становится МЛАДШАЯ релизная
	// секция. UNION обеих секций не годится: замороженные цитаты прошлых
	// релизов перестанут резолвиться после дрейфа строк следующего цикла,
	// а чинить их было бы нельзя — релизные секции заморожены. Пока в
	// [Unreleased] есть хоть одна цитата, сканируется только она (буллеты
	// текущего цикла).
	if len(citeRE.FindAllStringSubmatch(rest, -1)) == 0 {
		tail := text[start+len(rest):]
		rel := ""
		switch {
		case strings.HasPrefix(tail, "## ["):
			rel = tail // [Unreleased] был последним до фриза: заголовок релиза идёт сразу
		case strings.Index(tail, "\n## [") >= 0:
			rel = tail[strings.Index(tail, "\n## [")+1:]
		}
		if rel != "" {
			if end := strings.Index(rel[1:], "\n## ["); end >= 0 {
				rel = rel[:end+1]
			}
			rest = rel
		}
	}
	seen := map[string]int{}
	for _, m := range citeRE.FindAllStringSubmatch(rest, -1) {
		key := m[1] + ":" + m[2]
		seen[key]++
		if _, hist := changelogHistoricalCites[key]; hist {
			continue
		}
		lines, ok := changelogCitePin[m[1]]
		if !ok {
			t.Fatalf("цитата %s в [Unreleased] не в пин-таблице — проверь на диске и добавь (basename → строка → код-токен) в changelogCitePin (или в historical)", key)
		}
		want, ok := lines[atoi(m[2])]
		if !ok {
			t.Fatalf("цитата %s: строка не запинена в changelogCitePin — проверь на диске, обнови таблицу", key)
		}
		if !changelogLineCarries(t, m[1], atoi(m[2]), want) {
			t.Fatalf("цитата %s не резолвится: строка %s не несёт %q — цитата устарела (класс «dnshosts.go:315→:382»), обнови CHANGELOG", key, m[2], want)
		}
	}
	if len(seen) == 0 {
		t.Fatal("цитат имя.go:N не найдено ни в [Unreleased], ни в младшей релизной секции — скан слеп (регресс формата)")
	}
	// обратная нога: каждая не-историческая запись таблицы обязана
	// реально цитироваться (молча исчезнувшая цитата = дрейф буллета)
	for base, lines := range changelogCitePin {
		for n := range lines {
			key := base + ":" + strconv.Itoa(n)
			if seen[key] == 0 {
				t.Fatalf("пин-таблица ждёт цитату %s — в отсканированной секции ([Unreleased], при фризе — младшая релизная) её нет (молча исчезла?)", key)
			}
		}
	}
}

// changelogLineCarries — резолв basename по всему репо (цитаты в
// CHANGELOG пишутся без путей): цитата засчитана, если ХОТЯ бы один
// файл с таким basename несёт want на строке n (1-based).
func changelogLineCarries(t *testing.T, base string, n int, want string) bool {
	t.Helper()
	root := filepath.Join("..", "..")
	found := false
	matched := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // нечитаемое место — не повод ронять резолв
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != base {
			return nil
		}
		found = true
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		ls := strings.Split(string(raw), "\n")
		if n <= len(ls) && strings.Contains(ls[n-1], want) {
			matched = true
			return fs.SkipAll // WalkDir вернёт nil — matched несёт исход
		}
		return nil
	})
	if err != nil {
		t.Fatalf("обход репо для %s сорвался: %v", base, err)
	}
	if !found {
		t.Fatalf("файл %s в репо не найден — цитаты CHANGELOG указывают в пустоту", base)
	}
	return matched
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1 // регулярка гарантирует цифры; -1 уйдёт в «не резолвится»
	}
	return n
}
