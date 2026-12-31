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
	"config.go": {
		1579: "if c.SSHPort == 0 {", // C18: ssh_port default (bullet круга 14)
	},
	// ---- цикл v1.19.x-train (union ног pty-robust-v119x + obs-cli-v119x +
	// route-loop-v119x; абсолютные номера пересверены финализатором поезда с
	// финального дерева accept/v119x-train; переход цикла: v1.19.0-набор ->
	// changelogHistoricalCites, дедуп независимых переводов — прецедент
	// quad de17032) ----
	// ---- переход цикла v1.19.x-train -> v1.19.2-fix (ноги F1+P1 24.12,
	// живой инцидент «check отвергает пересобранный конфиг на 1.14.10»):
	// [Unreleased] цитат .go:N не несёт (буллеты binding-persist/F1 — без
	// цитат), скан остаётся на младшей релизной секции [1.19.1]; строки,
	// сдвинутые ногами F1 (причинные формы summarizeTunGuard, apply-маркеры
	// applyGeneratedConfig) и P1 (capability-зонд sbcaps.go, NoDestIP
	// легаси-рендер, поля Daemon sbDestIP/sbVersionFn), переведены в
	// historical — токены живы на диске, номера информационные. Drift-ноты
	// с дерева 57283b8+P1: configgen.go 879->889 (NoDestIP-даунгрейд после
	// легаси-раннего возврата, +10), 911->927 (поле NoDestIP в
	// tunGuardInput, ещё +6), 1080->1096, 1123->1139 (суммарно +16);
	// configgen.go:203 не сдвинут (даунгрейд внутри тела) — остаётся
	// активным; tun_apply.go 185->190 (NoDestIP-вайринг тика +5);
	// daemon.go 1684->1691, 2034->2041, 2042->2049, 2138->2145 (+7, поля
	// sbDestIP/sbVersionFn в структуре) ----
	// ---- переход v1.19.2-fix -> K4 OSC-чистки (срез K4 поезда v1.19.2,
	// поле 24.12: ручное dest-only правило пережило рендер-цикл): configgen.go
	// 203->207 (шапка +4 — K4-доктрина dest-only в комментарии), 889->954,
	// 927->992, 1096->1161, 1139->1204 (дельта K4 +65 ниже зоны rebuild:
	// ноги K4 — расширенная чистка rebuildRouteRules + driftStripLine +8
	// caller-блока); configgen.go:203 ушёл в historical (цитата [1.19.1]
	// заморожена на старом номере) ----
	// ---- переход K4 -> K6 guard-ip_cidr (срез K6 поезда v1.19.2, пробы
	// 24.12: dest_ip не существует upstream на трёх ядрах): guard-эмиссия
	// переведена на ip_cidr, верси-гейт P1 с пути рендера снят — снесены
	// NoDestIP-ветка buildTunSingBoxConfigGuarded (-10 выше зоны guard) и
	// поле NoDestIP tunGuardInput (-6); буллет К6 в [Unreleased] БЕЗ
	// цитат .go:N (без новых активных пинов), активный tun_apply.go:170 не
	// сдвинут (снос ниже него); historical-ноты 4 configgen-цитат +
	// tun_apply.go:185 получили K6-хвосты (номера информационные) ----
	// ---- переход K6 -> фриз v1.19.2 (цитат-слепой цикл): весь цикл
	// v1.19.2 (К1-К6, К5-core/hardening) написан БЕЗ цитат .go:N по
	// решению К6, поэтому после фриза слепы ОБЕ поверхности — и
	// [Unreleased], и младшая релизная секция [1.19.2]. Источник цитат
	// скана продвинут на первую СЕКЦИЮ, НЕСУЩУЮ цитаты (сейчас [1.19.1],
	// цикл v1.19.x-train): её пины остаются АКТИВНЫМИ и резолвятся с
	// диска текущего дерева (активный tun_apply.go:170 не сдвинут ногами
	// К5/К6); переходы в historical — по факту дрейфа строк следующими
	// ногами, как прежде (текст цитат в замороженной секции не чинится) ----
	// ---- переход скана на [Unreleased] (нога E4 волны-Е, 28.12): первые
	// цитаты цикла добавлены в [Unreleased], скан переключился с младшей
	// цитатоносной секции [1.19.1] на [Unreleased]; прежний активный набор
	// (route-loop/pty-robust/obs-cli) переведён в changelogHistoricalCites
	// дрейф-нотами без правок замороженных секций (прецедент de17032;
	// обратная нога иначе красит merger'у) ----
	// ---- переход C3 -> C4 (нога C4c, 29.12): фикс-срез C4a/C4b раздвинул
	// строки [Unreleased]-цитат; перепин по ФАКТУ финального дерева b86ff13
	// (deploy.go 588->660, 726->798, 1611->1683 — +72 все три, вставки C4a
	// выше зоны; engine_pin.go 266->364 — +98, проба/решение C4b выше
	// стадии; purge.go 1387->1397 (+10), 1545->1555 (+10); purge.go:238,
	// client.go:523, doctor.go:492 — без дрейфа, сверено на диске. Круг 12 C16
	// сдвинул +1: purge.go 1397->1398, 1555->1556; client.go 523->524; daemon/
	// routes.go 1323->1324 (A17 свип-комментарии выше якорей) — ре-пины в
	// таблице и docs-хвосте этим же актом) ----
	// ---- волна-G close: [Unreleased] цитат-слепа, скан на младшей цитатоносной
	// секции [1.19.6]; ноги B/C/D сдвинули пин doctor.go 492->529 (+37, G5-2
	// hygiene-секция ноги D) — ре-пин таблицы и CHANGELOG одним финальным актом.
	// Класс ADR/proposals тем же актом: daemon.go 635->658/2042->2065/5053->5129,
	// routes.go 296->301/460->465 (ноги B/D), doctor.go 414->451/493->530 (+37
	// ноги D); dns_tun_test.go 344 — токен обновлён на живой комментарий
	// герметичного тела P26 (нога C переписала блок; строка та же, смысл пина —
	// адресация прод-seam пробы detour'а — сохранён) ----
	// ---- волна-H L4 (v1.19.8, гейты H1/H2): deploy.go сдвинут +1 (import),
	// +9 (standby-verify усиление), +347 (гейт-нога перед Preflight):
	// 499->500 (+1), 847->1283, 985->1421, 1870->2315 (+436/+436/+445);
	// [Unreleased] цитат-слеп, скан на [1.19.6] — токены секции перепинуты
	// тем же актом (прецедент C4a/C4b и волны-G close) ----
	// ---- волна-H close (ФИНАЛЬНЫЙ ре-пин по merged-дереву 2628c7d, один акт,
	// координаты grep-verified): мерж H5 добавил deploy.go +10 выше якорей —
	// 1283->1293, 1421->1431, 2315->2325 (500 без дрейфа); в [1.19.6] обе
	// версии ре-пинов (свежая ноги + до-слияния 857/995/1870/1880/1329)
	// схлопнуты в одну строку фактом merged-дерева. Purge-пины 291/1864/2022
	// живы; daemon/security_chains/engine_pin/tun_apply/client/doctor — без
	// дрейфа. Тем же актом возвращены и перепинуты пины ADR-0007 из
	// main@4993dc0, потерянные «theirs»-разрешением (daemon.go 577->606,
	// deploy.go 611->621/859->1305/1185->1636, purge.go 537->633,
	// 923->624 (busybox del-once снят H5-netlink-вербом — жив сайт записи
	// гэпа), 1176->1711, 1354->1889, 2298->3174, routes.go 465->471/1069->1078,
	// routes_exit.go 94->116, update.go 187->249/909->1110/948->1148; затем P3-трио (Ф2 honest-branch +11 строки выше якорей 1096+): deploy.go 1293->1304/1305->1316/1431->1442/1447->1458/1636->1647/1972->1983/2056->2067/2105->2116/2108->2119/2325->2336, purge.go ЧИСТО-строка 3174->3184 (M7 стражник +15 выше неё),
	// policy_set 82->85, internal/daemon/routes.go 301->307,
	// policies_drift 169->170) ----
	"deploy.go": {
		516:  "func printStepEcho(out string) {",    // N3: эх шага через stripRouterControl [wave-e C4b N3; wave-H +1 import; L6 +7 (payloadSel/preflight-селектор выше)] merge-H13+H14 507->516
		1353: "r.enginePinStep()",                   // engine.pin на deploy-пути — hook в Files() [wave-e E4-F1; C4a/C4b 588->660; wave-H L4 847->1283; close +10/+11 ->1304; L6 +25 (Files() ветка выбранной payload) ->1330; H7 +2 (рамки/перенос Ф0 выше)] merge-H13+H14 1332->1353
		1493: "r.gateRouterYamlRewrite(yml)",        // loud diff-at-apply + волновой бэкап перед выкатом kgate.yaml [wave-e E4-F4 726->798; wave-H L4 985->1421, close ->1442; W2-A/L7 1442->1470 + токен (warnRouterYamlLosses → gateRouterYamlRewrite, router_yaml_backup.go); H7 +2] merge-H13+H14 1472->1493
		2452: "kgatePolicyRevertVerbs(polExisting)", // destroy-близнец: data-driven policy-вербы [wave-e E4-F2; C4a 1611->1683; wave-H L4 1870->2315; close ->2336; L6/L7 +28 ->2364; H7 +9 (adopted построчно выше); H14 2373->2413 (+40: страховка NDM-стадии + destroy-врезки выше)] merge-H13+H14 2413->2452
	},
	"engine_pin.go": {
		192: "func enginePinProbeScript() string {",  // sha256+nonce одной пробы пина [wave-e C4b F-3; C5b const→func 96->147; C6 F-3 сентинелы 147->160]
		733: "func (r *Runner) enginePinStep() {",    // стадия пина: sha из payload + проба + решение [wave-e E4-F1; C4b 266->364; C6 F-3 364->510->578; L6: sha с ВЫБРАННОЙ ветки (r.payload()) — сайт функции не сдвинут]
		829: "func pinVerDisplay(v string) string {", // S1-санитайзер версии пина до sh/терминала [wave-e C2, сводка; C6 дрейф 585->657; L6 +3 (коммент sha-ветки выше) 826->829]
	},
	"purge.go": {
		291: "ПРЕДУПРЕЖДЕНИЕ · КАНАЛ :2222", // план purge: снос канала :2222 предупреждён [wave-e E4-F6; волна-H H5 239->291 (+52, шапка/реестр/H5-секции выше якоря); H15 без сдвига (якорь выше зоны рендеров)]
		// purge.go 1870/2028 ушли в changelogHistoricalCites (H15: +13 выше
		// якорей — снос мёртвого --for-purge из рендеров INC 31.12; секция
		// [1.19.8] заморожена, текст не чинится — прецедент переходов циклов)
	},
	"daemon.go": {
		2521: "func (d *Daemon) quietRecheckHalt() bool {",                            // SIGTERM-остановка отложенной сверки [wave-e C8a W4q-2; волна-G +23; волна-H L5 2492->2521 (+29)]
		2207: "func windowMTLive(mtAge, ttl time.Duration) bool {",                    // общая mtime-граница readers↔survivor [wave-e C8a design-F1; волна-G +23; волна-H L5 2178->2207 (+29)]
		2440: "const quietRecheckMaxRearms = 3",                                       // граница тихого skip: bounded re-arm [wave-e C5a design-1; волна-G +23; волна-H L5 2411->2440 (+29)]
		870:  "onEngineSpawn func()",                                                  // хук спавна: собственные перезапуски взводят прогрев [wave-e C1 design F-2, сводка; волна-G +23; волна-H L5 841->870 (+29)]
		2155: "func readWindowStamp(path string, ttl time.Duration, body windowBody,", // общий примитив читателей окна с mtime-границей [wave-e C4a D2-F2; волна-G +23; волна-H L5 2126->2155 (+29)]
		2454: "func (d *Daemon) armQuietSkipRecheck(logger func(string)) {",           // граница тихого skip: отложенная сверка [wave-e C4a D2-F1; волна-G +23; волна-H L5 2425->2454 (+29)]
		4058: "func (d *Daemon) killSwitchObservedField(now time.Time) string {",      // observed-формы: scope + per-family возраст [wave-e C4a F-7/W2-5; волна-G +23; волна-H L5 3694->4058 (+364, секция dead-egress выше)]
	},
	"security_chains.go": {
		582:  "func (r ksRuleLine) ksDerivedMod(mod string) bool {",                            // модуль из опций вербы, печатный алиас незначим [wave-e C5a print-canon]
		209:  "--hashlimit-srcmask",                                                            // N6: имя опции эмиттера rate-верба [wave-e C4a N6]
		332:  "func killProbeFamilies(out string) (f4, f6 string, ok4, ok6 bool) {",            // per-family rc пробы: нечитаемо≠снос [wave-e C1 F-1, сводка]
		531:  "func (r ksRuleLine) key() string {",                                             // канон ключа под фактическую -S печать [wave-e C4a N1]
		758:  "func ksFields(line string) (fields []string, quoted []bool, unbalanced bool) {", // backslash-экран кавычек xtables [wave-e C4a N2]
		1049: "func (b ksFamilyBits) good(kill ksKill) bool {",                                 // set-сверка desired-вербов (content-completeness) [wave-e C1 F-2, сводка]
	},
	"tun_apply.go": {
		545: "st.scopeV4Only = ok4 && !bad4 && !ok6 && !d.v6KillApplicable()", // scope-форма observed (v6 вне обязанности) [wave-e C4a F-7; волна-G 536->545 (+9, щеколды G5 ноги D выше)]
		389: "d.ksClearWarn(\"sig-unknown\")",                                 // снятие sig-unknown на scope-форме [wave-e C4a N4/design-F7; волна-G 380->389 (+9)]
	},
	"reinstall_survivor.go": {
		648: "ОТКАТ НЕ ИСПОЛНЯЕТСЯ", // снятие владения будущим штампом без отката [wave-e C8a design-F1]
	},
	"client.go": {
		539: "func toggleHeartbeat(c *model.Config, k, n int) {", // heartbeat-пробы ожидания OSC-круга toggle [wave-e E4-F5; C16 +1 (A17 свип client.go выше); H7 +15 (dns-таблица/секции выше)]
	},
	"doctor.go": {
		529: "func kgateChannelArtifactsAbsent(deps doctorDeps) (bool, error) {", // У9 N/A по факту артефактов канала [wave-e E4-F5b; волна-G 492->529 (+37, G5-2 hygiene-секция ноги D)]
	},
}

// proposalsCitePin — ВТОРАЯ таблица того же гейта (фикс-волна W10 design
// F-4, системное закрытие класса «реестр отстаёт от кода»): координаты
// file:line внутри строк KGATE/P15–P18 реестра docs/proposals-kgate.md.
// Прежняя дыра: CHANGELOG-скан резолвит только [Unreleased]-цитаты, а
// предложения (долги с условиями возврата) цитируют код свободно и молча
// устаревали уже на круге 10 (P17 drift +66 — находка quality/docs ног).
// Ключ — путь ЦИТАТОЙ как в документе (basename или internal/.../file.go);
// значение — строка → обязательный токен строки на ФИНАЛЬНОМ дереве.
// Репин таблицы — только вместе с репином документа (docs-хвост после
// кода, финальный акт: координаты пинуются фактом пост-код-дерева).
// Номера вписаны ФАКТИЧЕСКИЕ под финальное дерево C14 (бриф п.8): P17
// цитирует deploy.go:758–761/1428/1512/1561 — устарели дважды: +66 мержем
// C13 (на 5aa8d5e это 824–827/1494/1578/1627 — находка quality/docs ног) и
// +34/+46 волной C14 (швы бюджета/гейты выше якорей) → факт финального
// дерева: deploy.go:858–861/1528/1612/1661; routes.go/backup.go не
// затронуты; routes.go 1323->1324 C16 (1324/160/511/530 с диска). docs-хвост ре-пинит реестр по
// таблице одним финальным актом ПОСЛЕ кода — порядок (не как в круге 10,
// где ре-пин сделался до кода и снова устарел).
var proposalsCitePin = map[string]map[int]string{
	"deploy.go": {
		1365: "mv -f kgate-arm64 /opt/sbin/kgate",       // P17: бинарь-своп Files() (якорь ranged 1305–1308; wave-H L4 859->1295 гейтами H1/H2; close +10/+11 ->1316; L6 +26 (Files() селектор ветки + хвост-коммент) ->1342; H7 +2) merge-H13+H14 1344->1365
		2075: "mv -f /opt/etc/sing-box/config.json.new", // P17: конфиг-своп (mv rc=0 ≠ опубликовано); wave-H L4 1517->1962; close +10; L6/L7 +28 ->2011; H7 +9; H14 2020->2043 (+23: страховка NDM-стадии выше) merge-H13+H14 2043->2075
		2159: "swap состояния: 0600 до mv",              // P17: subscribe-state-своп; wave-H L4 1601->2046; close +10; L6/L7 +28 ->2095; H7 +9; H14 2104->2127 (+23) merge-H13+H14 2127->2159
		2208: "swapped`); err != nil {",                 // P17: конфиг-своп rollback-близнеца; wave-H L4 1650->2095; close +10; L6/L7 +28 ->2144; H7 +9; H14 2153->2176 (+23) merge-H13+H14 2176->2208
	},
	"internal/daemon/routes.go": {
		1338: "if mv %s %s; then", // P17: mv-эмиссия route-скрипта (демон); C16 +1, волна-G +5 (fdbeaec); волна-H H5 1329->1332 (+3); close +6 (нога H8 live-guard выше якоря) 1332->1338
	},
	"backup.go": {
		183: "backupStatePath",    // P17: digest-state .new публикация; волна-H H5 160->183 (+23, subscription.recovery-блок выше)
		553: `mv -f "$p.restore"`, // P17: .restore публикация (passwd-мир); H5 +42
		572: `mv -f "$g.restore"`, // P17: .restore публикация (группы); H5 +42
	},
	// Круг 12 addendum A13: после обобщения фильтра (был коридор P15–P18)
	// в активный скан попали строки P4 и P26 — их координаты запинены здесь.
	"internal/daemon/selfstop_stamps_c2_test.go": {
		172: "func TestSelfStop_DeployInFlight_FailOpenPinned(t *testing.T) {", // P4: fail-open-пин штампа
	},
	"dns_tun_test.go": {
		// P26: негерметичная цель детекта (KNOWN-LIMITS, KGATE/P26). Волна-G
		// нога C герметизировала блок (closedPort/in-process listener): прежний
		// якорь «проба detour-апстрима в прод-seam должна идти на» переписан
		// легитимно; строка та же (:344), токен — живой комментарий нового тела
		// с тем же смыслом пина (адресация прод-seam пробы detour-апстрима).
		344: "Прод-seam монитора: detour-апстрим пробуется на",
	},
	// R16 (D4-арбитраж TL в S6): строка реестра KGATE/P31 (docs/proposals-kgate.md)
	// цитирует сайты живого ребра deployer→cli — таблица догоняет документ
	// ЭТИМ же актом («ре-пинь документ/таблицу ОДНИМ финальным актом»).
	"deployer/main.go": {
		20: `"kgate/internal/cli"`, // P31: сайт ребра deployer→cli (импорт)
	},
	"deployer/internal/deployer/stages.go": {
		19: `"kgate/internal/cli"`, // P31: сайт ребра (stages)
	},
	"deployer/internal/deployer/deployer.go": {
		29: `"kgate/internal/cli"`, // P31: сайт ребра (deployer)
	},
}

// TestProposalsGoLineCitationsResolve_C14 — механический гейт координат
// реестра предложений (W10 design F-4): краснеет на ЛЮБОМ дрейфе —
// цитата документа не в таблице / таблица не резолвится с диска /
// таблица ждёт цитату, которой в документе нет (молча исчезла). Legs:
//  1. таблица→диск (самовалидация таблицы — работает всегда, независимо
//     от свежести документа);
//  2. документ→таблица (каждая file:line-цитата СТРОК РЕЕСТРА обязана
//     стоять в таблице и резолвиться);
//  3. обратная (каждая запись таблицы обязана цитироваться — класс
//     «ре-пиннули документ, забыли таблицу»).
//
// Круг 12 addendum A13: фильтр был захардкожен коридором P15–P18 — из-за
// этого уже существующая P19 (и новые P20+) были гейту НЕВИДИМЫ: ложная
// go-координата в строке P19+ не красила. Скоуп обобщён до KGATE/P\d+
// (обе ноги скана идут через тот же фильтр); P4/P9-цитаты ре-пиннуты
// документом того же акта (main.go:22 из P9 выведена как историческая,
// selfstop_stamps_c2_test.go:172 запинена); регресс-пруфа детектора — ниже
// внутренней синтетикой (реальный реестр не трогается).
func TestProposalsGoLineCitationsResolve_C14(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "proposals-kgate.md"))
	if err != nil {
		t.Fatalf("docs/proposals-kgate.md не читается: %v", err)
	}
	// A13: любые строки реестра, не коридор.
	pRowRE := regexp.MustCompile(`\| KGATE/P[0-9]+ \|`)
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		if pRowRE.MatchString(l) {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		t.Fatal("ни одной строки KGATE/P\\d+ в реестре — гейт ослеп (формат реестра изменился, обнови скан)")
	}
	// «deploy.go:758–761/1428/1512/1561» — хвост диапазона (–NNNN) снимается
	// до скана (резолвится якорь начала — прецедент ranged-цитаты
	// changelog-гейта), продолжения «/NNNN» цитируют тот же файл и разбираются
	// из той же группы.
	dashRange := regexp.MustCompile(`[–—-]\d+`)
	// Класс basename — [A-Za-z0-9._-] (круг 11 quality P3-4): дефисные и
	// точечные имена файлов (scripts/build-feed.sh и т.п.) прежде молча
	// сканировались как «feed.sh» — цитата резолвилась не на тот файл либо
	// не резолвилась вовсе. Каталогная часть остаётся без дефиса: каталоги
	// цитируемых .go/.sh дефисов не носят (дефисный каталог в репо есть —
	// examples/etc/sing-box, — но он вне цитируемого класса .go/.sh);
	// при появлении дефисного каталога в цитируемой зоне расширять нужно
	// ОБЕ части класса осознанно, синхронно с синтетикой ниже.
	citeRE := regexp.MustCompile(`((?:[A-Za-z0-9_]+/)*[A-Za-z0-9._-]+\.(?:go|sh)):(\d+(?:/\d+)*)`)
	// C16 A9: в текущем корпусе P15–P18 дефисных цитат нет, поэтому откат
	// basename-класса к [A-Za-z0-9._] был бы ЗЕЛЁНЫМ на живых данных.
	// Синтетическая таблица пинит само поведение регулярной: дефисное имя
	// обязано захватываться ПОЛНЫМ базнеймом (иначе «build-feed.sh:12»
	// резолвится как «feed.sh:12» — та же дыра, что закрыта кругом 11).
	for _, tc := range []struct {
		line, path, num string
	}{
		{"scripts/build-feed.sh:12", "scripts/build-feed.sh", "12"},
		{"scripts/build-ipk.sh:203/247", "scripts/build-ipk.sh", "203/247"},
		{"internal/deploy/setup_rotate.go:568", "internal/deploy/setup_rotate.go", "568"},
		{"docs-less.go:9", "docs-less.go", "9"},
	} {
		m := citeRE.FindStringSubmatch(tc.line)
		if m == nil {
			t.Fatalf("citeRE не поймал синтетическую цитату %q", tc.line)
		}
		if m[1] != tc.path || m[2] != tc.num {
			t.Fatalf("синтетика basename-класса разошлась: citeRE(%q) = (%q, %q), want (%q, %q) — класс [A-Za-z0-9._-] деградировал (дефис выпал из базнейма)", tc.line, m[1], m[2], tc.path, tc.num)
		}
	}
	seen := map[string]int{}
	for _, l := range lines {
		n := dashRange.ReplaceAllString(l, "")
		for _, m := range citeRE.FindAllStringSubmatch(n, -1) {
			for _, num := range strings.Split(m[2], "/") {
				key := m[1] + ":" + num
				seen[key]++
				want, ok := proposalsCitePin[m[1]][atoi(num)]
				if !ok {
					t.Errorf("цитата %s в строках реестра KGATE/P\\d+ не запинена в proposalsCitePin — проверь диск: документ опередил таблицу или устарел (класс P17 +66); ре-пинь документ/таблицу ОДНИМ финальным актом", key)
					continue
				}
				if !proposalsLineCarries(t, m[1], atoi(num), want) {
					t.Errorf("цитата %s не резолвится: строка не несёт %q — документ отстаёт от кода, ре-пинь docs-хвостом", key, want)
				}
			}
		}
	}
	// leg 1: таблица→диск — самовалидация, независима от документа.
	for base, ls := range proposalsCitePin {
		for n, want := range ls {
			if !proposalsLineCarries(t, base, n, want) {
				t.Errorf("proposalsCitePin: %s:%d не несёт %q — код сдвинулся ПОСЛЕ репина таблицы, обнови таблицу и docs-хвост", base, n, want)
			}
		}
	}
	// leg 3: каждая запись таблицы обязана цитироваться документом.
	for base, ls := range proposalsCitePin {
		for n := range ls {
			key := base + ":" + strconv.Itoa(n)
			if seen[key] == 0 {
				t.Errorf("proposalsCitePin ждёт цитату %s — ни в одной строке реестра KGATE/P\\d+ её нет (молча исчезла?)", key)
			}
		}
	}

	// C18 P2-6: самовалидация proposalsCitePin — пустой токен запрещён.
	for base, ls := range proposalsCitePin {
		for n, w := range ls {
			if strings.TrimSpace(w) == "" {
				t.Errorf("proposalsCitePin[%q][%d] пуст — вакуум-грин (C18 P2-6)", base, n)
			}
		}
	}
	// A13 (addendum круга 12): регресс-пруфа детектора внутренней
	// синтетикой — (а) расширенный фильтр видит строку P19+; (б) citeRE
	// вытаскивает из неё координату; (в) заведомо неверный want НЕ
	// резолвится (иначе гейт — вакуумная зелень, урок helpdiff из F2).
	// Реальный реестр при этом не трогается.
	synthRow := "| KGATE/P19 | 2026-12-29 | синтетика гейта | src | registered | backup.go:160 |"
	if !pRowRE.MatchString(synthRow) {
		t.Fatal("фильтр P\\d+ не видит синтетическую P19-строку — скан снова ослеп (A13)")
	}
	if mm := citeRE.FindStringSubmatch(synthRow); mm == nil || mm[1] != "backup.go" || mm[2] != "160" {
		t.Fatalf("citeRE не поймал координату из синтетической P19-строки: %v", mm)
	}
	if proposalsLineCarries(t, "backup.go", 160, "заведомо-ложный-токен-A13-нет-на-диске") {
		t.Fatal("детектор резолвит заведомо неверный want — регресс-пруфа A13 не работает (vacuum-green)")
	}
}

// proposalsLineCarries — резолв координаты предложения: ключ с "/" — путь от
// корня репо (цитата «internal/daemon/routes.go:1324»); basename — тот же
// обход, что changelogLineCarries (прецедент).
func proposalsLineCarries(t *testing.T, base string, n int, want string) bool {
	t.Helper()
	if strings.TrimSpace(want) == "" {
		return false // C18 P2-6: вакуум-грин запрещён
	}
	if !strings.Contains(base, "/") {
		return changelogLineCarries(t, base, n, want)
	}
	// C18 P3: path-форма тоже обязана жить в ls-files-скоупе (pre-commit
	// untracked-обманщик по точному пути не должен спасать цитату;
	// единообразие с adrLineCarries).
	inScope := false
	for _, rel := range c16TrackedFiles(t, base) {
		if filepath.ToSlash(rel) == filepath.ToSlash(base) {
			inScope = true
			break
		}
	}
	if !inScope {
		t.Errorf("%s вне ls-files-скоупа — реестровая цитата указывает в неигнорируемый/неотслеживаемый файл", base)
		return false
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(base)))
	if err != nil {
		t.Errorf("%s не читается: %v", base, err)
		return false
	}
	ls := strings.Split(string(raw), "\n")
	return n >= 1 && n <= len(ls) && strings.Contains(ls[n-1], want)
}

// changelogHistoricalCites — исторические значения, намеренно не с
// текущего дерева (см. шапку): ranged-цитата волны-5/раунда-7 и цитаты
// цикла v1.18.3, замороженные в релизной секции [1.18.3] (жизненный цикл
// пин-таблицы — комментарий над changelogCitePin).
var changelogHistoricalCites = map[string]string{
	// ---- переход скана на [Unreleased] (нога E4, 28.12): прежний активный
	// набор цикла v1.19.x-train заморожен в релизных секциях; токены живы на
	// диске, номера информационные (резолв с текущего дерева не требуется) ----
	"config.go:341":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; tun.private_throws — декларация throw-пулов)",
	"config.go:729":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; Validate: форма пула на границе конфига)",
	"tun_apply.go:170": "цитата цикла v1.19.x-train (frozen в [1.19.1]; wiring тика guard)",
	"ndmread.go:85":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; bounded-ретрай PTY-чтения)",
	"quality.go:69":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; ClassifyInterfaceRender)",
	"pty.go:31":        "цитата цикла v1.19.x-train (frozen в [1.19.1]; ptySessionsOpen gauge)",
	"pty_test.go:209":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; TestPtyRunFdMonotonic)",
	"converge.go:172":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; pre-decode %3A userinfo)",
	"relay.go:203":     "цитата цикла v1.19.x-train (frozen в [1.19.1]; udpCloseReason-классификатор)",
	// C19-3: "tun_apply.go:182" удалён — orphan: в CHANGELOG целиком живёт только форма :170/:185,
	// историчность без цитаты не бывает живой (нога orphan ниже).
	// ---- переход цикла v1.19.x-train -> волна B (нога B1 wave-b-quiet 26.12,
	// rebirth-гвард + тихое логирование relay): буллеты B1 в [Unreleased]
	// БЕЗ цитат .go:N (по прецеденту К6 — без новых активных пинов), скан
	// остаётся на младшей релизной секции [1.19.4]; вставки ноги B1 в
	// relayHandle (гейт + тихие ветки исходов) сместили d.relayUDPSessions.Add(1)
	// +44 -> :850 — токен жив на диске, номер информационный; relay.go:73/:203
	// и прочие активные пины нога B1 не сдвинула ----
	"relay.go:806": "цитата цикла v1.19.x-train (frozen в [1.19.4]; gauge UDP-ассоциаций от BND-ответа; строку сместила нога B1 wave-b -> 850)",
	// ---- срез К5-core (фиксы каскад-ревью, import osc в autogate.go для
	// матрицы было/стало D-1 + самоверификации отката D-5, +1 строка):
	// цитаты [1.19.1] autogate.go :95/:120/:287 — токены живы на диске на
	// :96/:121/:288, номера информационные, с диска не резолвятся ----
	"autogate.go:95":  "цитата [1.19.1] (gateReadQuality; строку сместила нога К5-core import osc D-1/D-5 -> 96)",
	"autogate.go:120": "цитата [1.19.1] (gateProxy0Read; строку сместила та же нога -> 121)",
	"autogate.go:287": "цитата [1.19.1] (accurate-атрибуция FAIL «НЕ «proxy0 down»», была 259->287 ногой К2; К5-core import osc -> 288)",
	// ---- переход цикла v1.19.x-train -> v1.19.2-fix (ноги F1+P1 24.12;
	// дрейф-ноты в комментарии над changelogCitePin): токены живы на диске,
	// номера информационные, с диска не резолвятся ----
	"configgen.go:879":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; uplinkDirectTag uplink-нога; строку сместила нога P1 NoDestIP-даунгрейд -> 889, нога K4 drift-чистки -> 954, нога K6 guard-ip_cidr без сдвига)",
	"configgen.go:911":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; privateLiteralUplinks; строку сместила нога P1 -> 927, нога K4 drift-чистки -> 992, нога K6 guard-ip_cidr -> 986)",
	"configgen.go:1080": "цитата цикла v1.19.x-train (frozen в [1.19.1]; guardPrivateCatchAll; строку сместила нога P1 -> 1096, нога K4 drift-чистки -> 1161, нога K6 guard-ip_cidr -> 1159)",
	"configgen.go:1123": "цитата цикла v1.19.x-train (frozen в [1.19.1]; summarizeTunGuard; строку сместила нога P1 -> 1139, нога K4 drift-чистки -> 1204, нога K6 guard-ip_cidr -> 1206)",
	"configgen.go:203":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; buildTunSingBoxConfigGuarded; строку сместила нога K4 drift-чистки (шапка +4, доктрина dest-only) -> 207, нога K6 guard-ip_cidr (шапка ip_cidr, снос NoDestIP-ветки) -> 213)",
	"tun_apply.go:185":  "цитата цикла v1.19.x-train (frozen в [1.19.1]; sum-Store guard'а в тике; строку сместила нога P1 NoDestIP-вайринг -> 190, нога K6 сняла вайринг (зонд отвязан) -> 189)",
	"daemon.go:1684":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; proxyState; строку сместила нога P1 поля Daemon -> 1691)",
	"daemon.go:2034":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; RelayStats; строку сместила нога P1 -> 2041)",
	"daemon.go:2042":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; RouteGuard статус-поле; строку сместила нога P1 -> 2049)",
	"daemon.go:2138":    "цитата цикла v1.19.x-train (frozen в [1.19.1]; debugStatusField; строку сместила нога P1 -> 2145)",
	// ---- цикл v1.19.0-batch (семь кодовых ног, union-пины пересверены с
	// финального дерева accept/v1190-train при фризе): заморожены в [1.19.0],
	// переведены в historical ногами цикла независимо (переход цикла v1.19.x —
	// прецедент conntrack-obs для v1.18.11, дедуп независимых переводов —
	// прецедент quad de17032); финализатор поезда оставил ОДНУ копию.
	// Historical с диска не резолвится — номера информационные (как было в
	// [1.19.0] на момент фриза), дрейф ног — в нот above/below ----
	"config.go:998":            "цитата цикла v1.19.0 (frozen в [1.19.0]; коррекция stubby ×6 полевая, 4b)",
	"conntrack_obs.go:60":      "цитата цикла v1.19.0 (frozen в [1.19.0]; пороги верба 50/70/90, п.2)",
	"conntrack_obs.go:155":     "цитата цикла v1.19.0 (frozen в [1.19.0]; loud-триггер count>10000 ≥30м, п.2)",
	"conntrack_obs.go:185":     "цитата цикла v1.19.0 (frozen в [1.19.0]; recycleSnapshot-строка, п.2)",
	"converge.go:62":           "цитата цикла v1.19.0 (frozen в [1.19.0]; generation-fp, L7 п.7)",
	"converge.go:97":           "цитата цикла v1.19.0 (frozen в [1.19.0]; протокол пары проб, L7 п.7)",
	"daemon.go:1425":           "цитата цикла v1.19.0 (frozen в [1.19.0]; adoption never-up, п.6)",
	"daemon.go:1488":           "цитата цикла v1.19.0 (frozen в [1.19.0]; deployInFlightWindow=270, п.3a)",
	"daemon.go:1527":           "цитата цикла v1.19.0 (frozen в [1.19.0]; markProxyUp, п.6)",
	"daemon.go:1862":           "цитата цикла v1.19.0 (frozen в [1.19.0]; writeAutoupMarker, M6.1)",
	"daemon.go:1884":           "цитата цикла v1.19.0 (frozen в [1.19.0]; autoupLadder, M6.1)",
	"daemon.go:2000":           "цитата цикла v1.19.0 (frozen в [1.19.0]; Status.Conntrack в хвосте, п.2)",
	"daemon.go:2016":           "цитата цикла v1.19.0 (frozen в [1.19.0]; Status.RelayStats в хвосте, п.1)",
	"daemon.go:2094":           "цитата цикла v1.19.0 (frozen в [1.19.0]; dnsState/dnsChain кэш в status(), leg-5)",
	"daemon.go:2114":           "цитата цикла v1.19.0 (frozen в [1.19.0]; autoup-поле статуса, п.6-г)",
	"daemon.go:2524":           "цитата цикла v1.19.0 (frozen в [1.19.0]; conntrackTick в тике, п.2)",
	"daemon.go:2527":           "цитата цикла v1.19.0 (frozen в [1.19.0]; reconfigRecycleTick перед tunTick, п.3c)",
	"daemon.go:2566":           "цитата цикла v1.19.0 (frozen в [1.19.0]; rotateLogTick, 4d)",
	"daemon.go:2626":           "цитата цикла v1.19.0 (frozen в [1.19.0]; rotateLogCopies, 4d)",
	"deploy.go:734":            "цитата цикла v1.19.0 (frozen в [1.19.0]; ClearDeployEpoch deploy-путь, п.3b)",
	"dns_failover.go:116":      "цитата цикла v1.19.0 (frozen в [1.19.0]; since-метка флипа, leg-5)",
	"dnschain.go:242":          "цитата цикла v1.19.0 (frozen в [1.19.0]; machine() dns_state, leg-5)",
	"dnshealth.go:181":         "цитата цикла v1.19.0 (frozen в [1.19.0]; dwell-гейт healthy, leg-5)",
	"healthgate.go:191":        "цитата цикла v1.19.0 (frozen в [1.19.0]; defer ClearDeployEpoch, п.3b)",
	"healthgate.go:314":        "цитата цикла v1.19.0 (frozen в [1.19.0]; commitConfirm окно 15с, L7)",
	"main.go:106":              "цитата цикла v1.19.0 (frozen в [1.19.0]; checkRUExpectFp reject-до-записи, L7)",
	"main.go:721":              "цитата цикла v1.19.0 (frozen в [1.19.0]; deploy-команда снимает epoch, п.3b)",
	"memguard.go:39":           "цитата цикла v1.19.0 (frozen в [1.19.0]; seam MemStatsFn, 4a)",
	"memguard.go:58":           "цитата цикла v1.19.0 (frozen в [1.19.0]; memGuardTick на тике, 4a)",
	"relay.go:73":              "цитата цикла v1.19.0 (frozen в [1.19.0]; relayKeepAlivePeriod, п.1)",
	"relay.go:81":              "цитата цикла v1.19.0 (frozen в [1.19.0]; relayTCPFinGrace, п.1)",
	"relay.go:98":              "цитата цикла v1.19.0 (frozen в [1.19.0]; tcpKeeper шов, п.1)",
	"relay.go:116":             "цитата цикла v1.19.0 (frozen в [1.19.0]; relayDial, п.1)",
	"relay.go:567":             "цитата цикла v1.19.0 (frozen в [1.19.0]; причина по первому copy, п.1)",
	"subscribe.go:1319":        "цитата цикла v1.19.0 (frozen в [1.19.0]; maxFetchBytes fail-loud, L7 п.7)",
	"subscribe_refresh.go:861": "цитата цикла v1.19.0 (frozen в [1.19.0]; subscribeDivergedCycle, L7)",
	"tun_apply.go:414":         "цитата цикла v1.19.0 (frozen в [1.19.0]; requestReconfigRecycle, п.3c)",
	"tun_apply.go:439":         "цитата цикла v1.19.0 (frozen в [1.19.0]; reconfigRecycleTick, п.3c)",
	"entry_failover.go:280":    "историческая ranged-цитата lifecycle-карты (дерево волны-5 / раунда-7; актуальная 304-478 пинится отдельно)",
	// ---- цикл v1.18.11 hotfix-train (ноги A ru-cred-sync + B gate-boot-subscribe
	// + C status-coherence): заморожены в [1.18.11], переведены в historical
	// ногой v1.19.0-leg-1 (переход цикла; гармонизацию/дедуп нот делает
	// финализатор поезда). Drift-ноты с дерева leg-1: deploy.go 528->535 и
	// 582->589 (+7, поле deployEpochStamped), healthgate.go 65->68 (+3,
	// арифметика п.3a), 139->142 (+3), 192->202 (+10, defer п.3b),
	// daemon.go 1569->1599 и 1714->1744 (+30: deployInFlightWindow +
	// reconfigRecycle-поля/wiring); config.go:216, ru_bind.go:560,
	// ru_failover.go:584, relay.go:142->244 (relay-ka), subscribe.go:1284 — без дрейфа.
	// Токены живы на диске; historical с диска не резолвится ----
	"config.go:216":      "цитата цикла v1.18.11 (frozen в [1.18.11]; MergeRUExitFrom credential-preserve, нога A)",
	"deploy.go:528":      "цитата цикла v1.18.11 (frozen в [1.18.11]; merge при частичной декларации, нога A; строку сдвинул leg-1 +7 -> 535)",
	"deploy.go:582":      "цитата цикла v1.18.11 (frozen в [1.18.11]; managedRenderTags, нога A; строку сдвинул leg-1 +7 -> 589)",
	"ru_bind.go:560":     "цитата цикла v1.18.11 (frozen в [1.18.11]; персистентность ДО памяти, нога A)",
	"ru_failover.go:584": "цитата цикла v1.18.11 (frozen в [1.18.11]; augmentRUExitOutbound no-op-следствие, нога A)",
	"healthgate.go:65":   "цитата цикла v1.18.11 (frozen в [1.18.11]; subGateProbeAttempts=12, нога B; строку сдвинула арифметика п.3a -> 68)",
	"healthgate.go:139":  "цитата цикла v1.18.11 (frozen в [1.18.11]; ApplyConfigWithGate baseline+сеамы, нога B; строку сдвинул clear-on-done -> 142)",
	"healthgate.go:192":  "цитата цикла v1.18.11 (frozen в [1.18.11]; PostSwapHealthGate окно бута, нога B; строку сдвинул defer п.3b -> 202)",
	"daemon.go:1569":     "цитата цикла v1.18.11 (frozen в [1.18.11]; bootAutoup intent re-check, нога B; строку сдвинул leg-1 +30 -> 1599)",
	"daemon.go:1714":     "цитата цикла v1.18.11 (frozen в [1.18.11]; один рендер Proxy0/Stack/Debug, нога C; строку сдвинул leg-1 +30 -> 1744)",
	"relay.go:142":       "цитата цикла v1.18.11 (frozen в [1.18.11]; relayAlive tracked-liveness, нога C)",
	"subscribe.go:1284":  "цитата цикла v1.18.11 (frozen в [1.18.11]; cache-busting no-cache, нога B)",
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
	// ---- цикл v1.18.11 hotfix-train: заморожены в [1.18.11], токены
	// пересверены с диском ветки feat/conntrack-obs-v1190 @ базы cca6b89 при
	// переводе в historical (переход цикла v1.19.0-batch ногой conntrack-obs;
	// drift-ноты: daemon.go:1569 -> 1575 (+6, поле ctObs в Daemon-структуре),
	// daemon.go:1714 -> 1727 (+13, ctObs + Conntrack + строка status());
	// прочие 10 пинов не сдвинуты — нога их файлы не трогает сверх
	// supervisorTick-хука ниже :2175) ----
	// ---- нога H15 (fix/h15-verb-contract, INC 31.12): purge.go +13 выше
	// якорей (H15-заметка о сносе мёртвого --for-purge из рендеров
	// purgeVerbSweepScript/purgeVerbFixDefaultScript); секция [1.19.8]
	// заморожена, текст не чинится — обе цитаты в historical (токены живы
	// на диске, номера информационные) ----
	"purge.go:1870": "цитата [1.19.8] (frozen; общий помощник вербов purge↔destroy kgatePolicyRevertVerbs; строку сместила нога H15 (INC 31.12, снос --for-purge из рендеров, +13 выше якоря) -> 1883)",
	"purge.go:2028": "цитата [1.19.8] (frozen; flat-классификатор dns-proxy dnsProxyFlatUpstream; строку сместила нога H15 (INC 31.12, снос --for-purge из рендеров, +13 выше якоря) -> 2041)",
}

func TestChangelogGoLineCitationsResolve(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "CHANGELOG.md"))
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
	// ЦИТАТ-СЛЕПОЙ ЦИКЛ (фриз v1.19.2 — см. переход-комментарий над
	// changelogCitePin): слепой может оказаться и младшая релизная секция
	// (весь цикл без .go:N). Скан продвигается по ПОДРЯД ИДУЩИМ слепым
	// секциям до ПЕРВОЙ, несущей цитаты; замороженные цитаты тех секций,
	// что остались за сканом, по-прежнему не резолвятся с диска. Если не
	// несёт ни одна — «скан слеп» честно красит как прежде.
	if len(citeRE.FindAllStringSubmatch(rest, -1)) == 0 {
		scan := rest
		scanEnd := start + len(rest)
		for {
			tail := text[scanEnd:]
			rel := ""
			switch {
			case strings.HasPrefix(tail, "## ["):
				rel = tail // [Unreleased] был последним до фриза: заголовок релиза идёт сразу
			case strings.Index(tail, "\n## [") >= 0:
				rel = tail[strings.Index(tail, "\n## [")+1:]
			}
			if rel == "" {
				break // секций больше нет (футеры): скан остаётся на последней просмотренной
			}
			if end := strings.Index(rel[1:], "\n## ["); end >= 0 {
				rel = rel[:end+1]
			}
			scan = rel
			scanEnd += len(rel)
			if len(citeRE.FindAllStringSubmatch(rel, -1)) > 0 {
				break // источник найден: первая секция, несущая цитаты
			}
		}
		rest = scan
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
	// C18 P2-6: самовалидация таблицы — вакуумный (пустой) токен запрещён
	// и в changelogCitePin (прецедент adrCitePin self-validation).
	for base, ls := range changelogCitePin {
		for n, w := range ls {
			if strings.TrimSpace(w) == "" {
				t.Errorf("changelogCitePin[%q][%d] пуст — вакуум-грин (C18 P2-6)", base, n)
			}
		}
	}
	// C19-3: симметрия с adrHistoricalCites — historical-записи CHANGELOG
	// обязаны нести provenance-маркер (HEAD/@sha, релизная секция [N.N.N],
	// волна/раунд, до/после-F2, KGATE/PN), цитироваться в CHANGELOG целиком
	// и не ссылаться на несуществующие id реестра. Plant «живой пин ->
	// historical без объяснения» красит именно здесь.
	histNote := regexp.MustCompile(`(?i)(HEAD [0-9a-f]{7,40}|@ ?[0-9a-f]{7,40}|release/v|\[\d+\.\d+\.\d+|волны[- ]?\d+|раунда[- ]?\d+|до[- ]?F2|после[- ]?F2|KGATE/P\d+|историче|заморожен|frozen|переход цикла|жизненный цикл)`)
	kgateRef := regexp.MustCompile(`(?i)KGATE/P\d+`)
	regRaw, rgerr := os.ReadFile(filepath.Join("..", "..", "..", "docs", "proposals-kgate.md"))
	if rgerr != nil {
		t.Fatalf("docs/proposals-kgate.md не читается: %v", rgerr)
	}
	regAll := string(regRaw)
	for key, note := range changelogHistoricalCites {
		if !histNote.MatchString(note) {
			t.Errorf("changelogHistoricalCites[%s]: аннотация без provenance-маркера (@sha/секция [N.N.N]/волна/раунд/до-F2/KGATE/PN) — живой пин нельзя спасать переездом в historical (C19-3)", key)
		}
		if !strings.Contains(text, key) {
			t.Errorf("changelogHistoricalCites[%s] не цитируется в CHANGELOG целиком — orphan-аннотация, убери осознанно (C19-3)", key)
		}
		for _, pm := range kgateRef.FindAllString(note, -1) {
			if !strings.Contains(regAll, "| "+pm+" |") {
				t.Errorf("changelogHistoricalCites[%s] ссылается на %s, которого нет в реестре — надуманная отсылка (C19-3)", key, pm)
			}
		}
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

// changelogLineCarries — резолв basename по СКОУПУ c16TrackedFiles
// (отслеживаемые+неигнорируемые; цитаты в CHANGELOG пишутся без путей):
// цитата засчитана, если ХОТЯ бы один файл скоупа с таким basename несёт
// want на строке n (1-based). Круг 13 C17 A25: прежний обход WalkDir по
// всему дереву спасал мёртвую цитату НЕОТСЛЕЖИВАЕМЫМ обманщиком в wt/**
// (тот же A5-класс, но для резолвера — ложная зелень вместо ре-пина);
// скоуп = git ls-files, wt/ к которому игнор-закрыт (.gitignore).
func changelogLineCarries(t *testing.T, base string, n int, want string) bool {
	t.Helper()
	// C18 P2-6: пустой want запрещён (contains("") == true на любой строке —
	// вакуум-грин класса helpdiff F2); тот же guard, что adrLineCarries.
	if strings.TrimSpace(want) == "" {
		return false
	}
	root := filepath.Join("..", "..", "..")
	found := false
	for _, rel := range c16TrackedFiles(t, "*"+base) {
		if filepath.Base(filepath.ToSlash(rel)) != base {
			continue
		}
		found = true
		raw, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if rerr != nil {
			continue // нечитаемое место — не повод ронять резолв
		}
		ls := strings.Split(string(raw), "\n")
		if n >= 1 && n <= len(ls) && strings.Contains(ls[n-1], want) {
			return true
		}
	}
	if !found {
		t.Fatalf("файл %s в скоупе (отслеживаемые+неигнорируемые) не найден — цитаты CHANGELOG указывают в пустоту", base)
	}
	return false
}

// TestChangelogResolverScopeDecoy_C17 — регресс A25 (прецедент A13-синтетики,
// но на живом диске): обманщик в gitignored wt/** НЕ должен спасать
// заведомо мёртвую цитату. На старом резолвере (WalkDir по всему дереву)
// тест КРАСЕН — decoy находился и matched=true; на скоуп-резолвере — зелёен.
func TestChangelogResolverScopeDecoy_C17(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	relDir := filepath.Join(root, "wt", "c17-decoy", "internal", "deploy")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.Join(root, "wt", "c17-decoy")) })
	decoy := filepath.Join(relDir, "deploy.go")
	body := "// package deploy — обманщик A25\n\n\n\nMARKER-C17-DECOY\n" // маркер на строке 5
	if err := os.WriteFile(decoy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if changelogLineCarries(t, "deploy.go", 5, "MARKER-C17-DECOY") {
		t.Fatal("обманщик в wt/** спас цитату — резолвер выпал из ls-files-скоупа (A25); проверь .gitignore (wt/) и скоуп c16TrackedFiles")
	}
	// контроль скоупа (C17 A24, зеркальный): свежий НЕИГНОРИРУЕМЫЙ untracked-
	// файл в internal/ обязан попадать в c16TrackedFiles (урок C16b — гейт
	// не должен слепнуть на собственный новый файл до коммита).
	probeDir := filepath.Join("..", "..", "internal", "deploy") // модуль kgate/deployer (F3)
	probe := filepath.Join(probeDir, "c17_scope_probe_gen.go")
	if err := os.WriteFile(probe, []byte("package deploy\n\n// c17 scope probe\nfunc c17ScopeProbe() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(probe) })
	in := false
	for _, f := range c16TrackedFiles(t, "*.go") {
		if filepath.Base(filepath.ToSlash(f)) == "c17_scope_probe_gen.go" {
			in = true
			break
		}
	}
	if !in {
		t.Fatal("untracked-неигнорируемый файл не попал в скоуп (A24) — ls-files --others не объединён; гейты снова слепы к свежим файлам до коммита")
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1 // регулярка гарантирует цифры; -1 уйдёт в «не резолвится»
	}
	return n
}

// ---- круг 13 C17 A22: координатные цитаты ADR ----

// adrCitePin — «файл:NN»-цитаты docs/adr/*.md → строка → подстрока (1-based).
// Механика 1:1 с changelog/proposals-гейтами: leg1 таблица→диск, leg2
// документ→таблица, leg3 обратная (каждая запись цитируется). Резолв — по
// СКОУПУ c16TrackedFiles (отслеживаемые+неигнорируемые), не WalkDir по
// дереву: obманщик в wt/** не спасает мёртвую цитату (урок A25).
// adrCitePin — координатные цитаты docs/adr/*.md «файл(.go|.sh):NN» → строка →
// обязательная подстрока строки (1-based). Механика та же, что changelog/proposals
// (круг 13 C17 A22): гейт краснеет на дрейфе строк/переименовании; исторические
// координаты — adrHistoricalCites (не резолвятся с диска, честная аннотация).
var adrCitePin = map[string]map[int]string{
	"certs.go": {
		19: "// создаётся ТОЛЬКО если его нет — существующий корень НИКОГДА не пере",
	},
	"config.go": {
		1579: "if c.SSHPort == 0 {",
	},
	"configgen.go": {
		1279: "// подсети (show interface <bridge>), MAC→IP оверрайдов по live host-т",
	},
	"daemon.go": {
		606:  "func (d *Daemon) warnPlaceholders(logger func(string)) {",         // ADR-0007: прецедент громкого вердикта (H1); волна-H L5 577->606 (+29 dead-egress секция выше), close
		687:  "// ветвь таймаута select'а выходит по нему, спавн-горутина после", // волна-G 635->658 (+23 ноги B), волна-H L5 +29, ADR-0004
		5501: "ClientAuth:   tls.RequireAndVerifyClientCert,",                    // волна-G 5053->5129 (+76 ноги B/D), волна-H L5 5129->5500 (+371) ->5501 (+1 комм. хвост), ADR-0004
	},
	"deploy.go": {
		335:  "// месте, без дубля 1800 в ассерте.",                                          // merge-H13+H14 326->335
		341:  "const opkgDepsScript = `opkg update >/dev/null 2>&1; for p in iptables",       // merge-H13+H14 332->341
		514:  "// роутера в терминал не едут) была закрыта только для yaml-notice",           // merge-H13+H14 505->514
		517:  "for _, line := range strings.Split(strings.TrimRight(out, \"\\n\"), \"\\n\")", // merge-H13+H14 508->517
		637:  "const standbyVerifyScript = `set -e",                                          // ADR-0007: presence-only verify (И2/Ф2); волна-H L4 611->621 (усиление), close: без дальнейшего дрейфа (вставки H5 ниже якоря); W2-A/L7 +7 (payloadSel/preflight-селектор выше) ->628 merge-H13+H14 628->637
		1365: "mv -f kgate-arm64 /opt/sbin/kgate",                                            // ADR-0004/0007 бинарь-своп: L4 859->1295, close +10 (H5 merge); ADR-0007 deploy.go:859 → сюда же; W2-A/L6 +26 (Files() выбранная ветка) ->1342; H7 +2 merge-H13+H14 1344->1365
		1509: "if err := r.OscCAPreflight(certDir + \"/ca.crt\"); err != nil {",              // H7 +2 merge-H13+H14 1488->1509
		1722: "ndm-commands.sh идемпотентным прогоном",                                       // ADR-0007: сайт переноса Ф0-гейта (И2); close: L4 гейт-секция + H5 сдвиги, факт merged-дерева; W2-A +28 (волновой бэкап выше) ->1675; H7 +9; H14 1684->1701 (+17: страховка NDM-стадии перед шагом) merge-H13+H14 1701->1722
		2211: "// 4. restart — &&-цепочка с проверкой rc (cascade wave-2 QA): прежняя",       // H7 +9; H14 2156->2179 (+23: страховка NDM-стадии выше) merge-H13+H14 2179->2211
		// wave-H L4 re-pin (гейты H1/H2 в deploy.go): 318->319/324->325 (+1 import),
		// 497->498/500->501 (+1), 859->1295/1001->1437 (+436), 1653->2098 (+445);
		// docs-хвост (ADR-0004/0005) ре-пиннут тем же актом, координаты сверены grep.
		// волна-H close: мерж H5 добавил +10 выше якорей 1295/1437/2098 (1305/1447/2108);
		// 621 — standbyVerifyScript (presence-контракт L4-ноги цел, токен с той же строки).
	},
	// R16 (D4-арбитраж TL; ADR-0006 Phase 3 + KGATE/P31): ребро deployer→cli
	// жива, цитаты сайтов запинены тем же актом, что и правка ADR (нога X2).
	"deployer/main.go": {
		20: `"kgate/internal/cli"`, // ADR-0006 F3-строка: сайт ребра (импорт)
	},
	"examples/assets.go": {
		10: "//go:embed kgate.yaml.example", // ADR-0006:112: embed-носитель шаблона после F3
	},
	"doctor.go": {
		451: "if strings.HasPrefix(l, decl.KgateUserName+\":\") {", // волна-G 414->451 (+37 ноги D), ADR-0006
		530: "for _, art := range decl.KgateChannelArtifacts() {",  // волна-G 493->530 (+37 ноги D), ADR-0006
	},
	"internal/bindings/bindings.go": {
		199: "return r.Class != ClassC0 && r.Class != ClassC1",
	},
	"internal/cli/load.go": {
		26: "Запустите `kgate setup`", // ADR-0004 п.6 прецедент (ре-пин C18: был client.go:32-40 по старому дереву)
	},
	"internal/client/client.go": {
		26: "func httpc(c *model.Config) *http.Client {",
	},
	"internal/client/doctor.go": {
		451: "if strings.HasPrefix(l, decl.KgateUserName+\":\") {", // волна-G 414->451, ADR-0006 twin
	},
	"internal/client/policy_set.go": {
		85: "fmt.Fprintf(wErr, \"[WARN] декларация ноутбука (%s) НЕ усыновлена: %v —", // волна-H close +3 (H5/H8 выше), ADR-0003
	},
	"internal/client/stackhealth.go": {
		27: "func StackHealth(c *model.Config) decl.StackHealth {",
	},
	"internal/daemon/configgen.go": {
		203: "// K6 24.12: guard-правила (pin/throw) рендерятся назначением через",
	},
	"internal/daemon/daemon.go": {
		687:  "// ветвь таймаута select'а выходит по нему, спавн-горутина после",       // волна-G 635->658, волна-H L5 +29, ADR-0004
		2094: "// Формулировки (windowTexts) остаются у вызывающих: pin-строки статус", // волна-G 2042->2065, волна-H L5 +29, ADR-0002
	},
	"internal/daemon/routes.go": {
		307: "segs = append(segs, routeSegment{Name: s.Name, Id: s.Id})", // волна-G 296->301 (+5 fdbeaec), ADR-0003; волна-H close +6 (H5/H8 выше якоря) 301->307
	},
	"deployer/internal/deploy/deploy.go": {
		335: "// месте, без дубля 1800 в ассерте.", // wave-H L4: 318->319 (+1 import); W2-A +7 (payloadSel выше) ->326 H10 326->335
	},
	"deployer/internal/deploy/healthgate.go": {
		180: "return fmt.Errorf(\"health-gate: сеамы daemonUp/waitUp/probe/confirm не",
	},
	"deployer/internal/deploy/policies.go": {
		122: "func buildPolicyPlan(rows []bindings.Row, ipPolicy string, warn func(s",
		330: "drift := bindings.DecisionRows(rows)",
	},
	"deployer/internal/deploy/policies_drift.go": {
		170: "// прежнему поведению: маркер обязан быть доказан, а не предположен).", // волна-H close +1 (H8 adopt-секция выше), ADR-0003
	},
	"deployer/internal/deploy/ssh.go": {
		45: "if home, err := os.UserHomeDir(); err == nil {",
	},
	"deployer/internal/deployer/deployer.go": {
		29:  `"kgate/internal/cli"`,                                                   // ADR-0006 F3-строка (R16): сайт ребра deployer→cli (импорт)
		321: "r.SetStackHealthProbe(func() deploy.StackHealth { return client.StackH", // H10 313->321
	},
	"deployer/internal/deployer/stages.go": {
		19:  `"kgate/internal/cli"`, // ADR-0006 F3-строка (R16): сайт ребра deployer→cli (импорт)
		286: "r.SetStackHealthProbe(func() deploy.StackHealth { return client.StackH",
	},
	"internal/model/config.go": {
		341:  "PrivateThrows []string `yaml:\"private_throws,omitempty\"`",
		1579: "if c.SSHPort == 0 {",
	},
	"internal/update/update.go": {
		1148: "// &&-дисциплина: прежняя", // волна-H close (нога H6: arch-aware селектор/ipk-ветки выше якоря) 948->1148, ADR-0004
	},
	"ndm-commands.sh": {
		4:  "# ЧЕСТНЫЙ ДЕФОЛТ: Proxy0 в глобальной цепочке НИЖЕ провайдера (1200 > 700) →", // ADR-0007: декларация honest-default (И1)
		26: "ndmc -c \"interface Proxy0 description \\\"HYST VPN (sing-box)\\\"\"",
		30: "policy-v2: 1200 (было 800). Дефолт забирает интерфейс с МЕНЬШИМ приоритетом:", // ADR-0007: схема приоритетов 700<1200 (И1)
		39: "ndmc -c \"interface Proxy0 ip global 1200\"",                                  // ADR-0007: установка Proxy0 ниже ISP (И1)
	},
	"backup.go": {
		34: "// DIGEST-ПИН (класс OWNERKEY sha256, прецедент purge.go collectPurgeState):", // ADR-0007 H1 re-supply вето
	},
	"osc_deploy.go": {
		129: "type StackHealth = decl.StackHealth",
	},
	"policies.go": {
		335: "// E3-A (волна E, поле 28.12): отличаем «baseline отсутствует/бит»",
	},
	"policy.go": {
		52: "validPol := func(pol string) error {",
	},
	"purge.go": {
		624: "// `ip route show table 5401 … || true` ронял ошибку в подавленный stderr и", // ADR-0007: ГЭП-3 busybox-ложный ноль — код удалён H5-netlink-вербом, жив сайт записи гэпа (close 923->624; H15 без сдвига)
		633: "func purgeKernelCountScript(redirectPorts []string, ndmTorn bool) string {",  // ADR-0007: ГЭП-2 — счётчик видел только utkg (close 537->633; t2s0/hev добавлены H5 в этой же функции; H15 без сдвига)
		790: "case strings.HasPrefix(l, \"OWNERKEY:\"):",
		// 1613/1717/1895/3263 ушли в adrHistoricalCites (H15: +13 выше якорей —
		// заметка о сносе мёртвого --for-purge из рендеров INC 31.12;
		// ADR-0007-текст заморожен [1.19.8] — прецедент adrHistoricalCites)
	},
	"rollback.go": {
		127: "if err := r.stepErr(\"deploy-маркер: супервизор/автообновление молчат ≤",
	},
	"routes.go": {
		87:   "prefExitLAN = 96",                                                       // ADR-0007: дизайн pref 96 v1.18.9 (отказ H8-б)
		88:   "prefExitTun = 97",                                                       // ADR-0007: дизайн pref 97 v1.18.9 (отказ H8-б)
		471:  "// downgradeKillChains — призраки KILLSWITCH4/6, INPUT-accept и KGEXIT", // волна-G 460->465 (+5 fdbeaec), ADR-0004; волна-H close +6 (H5 док rollbackRoutes выше)
		1078: "flush таблиц 5401-5404",                                                 // ADR-0007: rollbackRoutes без 96/97 — расширяется H5 (close 1069->1078)
	},
	"routes_exit.go": {
		50:  "// Приоритеты 96/97: выше ndm-марок (ADR: 100–105; живое поле 22.12 читает", // ADR-0007: замысел v1.18.9 (отказ H8-б)
		116: "pol := exitDevicePolicy(cfg.Policies, h.MAC, h.Segment)",                    // ADR-0007: guard читает декларацию — корень дрейфа 31.12 (close 94->116, H8 live-guard секция выше)
	},
	"routes_netlink.go": {
		13: "// netlinkTransport — прод-транспорт route-engine (kgate-017):",
	},
	"routes_sh.go": {
		9: "// shTransport — легаси-транспорт route-engine: sh-вербы /opt/sbin/ip одним", // ADR-0007: sh-путь не busybox-safe (H5 netlink-only)
	},
	"scripts/deploy-keenetic.sh": {
		36: "# KGATE/P9 (архком 2026-12-29; с волны F Phase 3 — ТРИПВАЙР, mipsel возвращён:",
	},
	"scripts/tests/mips-native.test.sh": {
		329: "grep -q 'build-ipk-mipsel.sh' Makefile && fail \"Makefile: sed-костыль ",
	},
	"setup.go": {
		1011: "func (s *setupRun) stepClientKit() error {",
	},
	"setup_revision.go": {
		61:  "KgateUserName = decl.KgateUserName",
		104: "var kgateKeysFile = decl.KgateKeysFile",
	},
	"ssh.go": {
		45:  "if home, err := os.UserHomeDir(); err == nil {",
		156: "keyPath := transportKeyPath(s.cfg.SSHKey)",
	},
	"stackhealth.go": {
		27: "func StackHealth(c *model.Config) decl.StackHealth {",
	},
	"sysctls.go": {
		65: "if iptablesApplyFailed(out) {",
	},
	"update.go": {
		249:  "func (r *Release) pickAsset(goos, goarch string) *Asset {", // ADR-0007: role-mix — селектор по GOOS/GOARCH сборки (H6) (close 187->249, arch-aware ветки выше)
		1110: "for _, a := range rel.Assets {",                            // волна-H close (нога H6) 909->1110, ADR-0004
		1148: "// &&-дисциплина: прежняя",                                 // волна-H close (нога H6) 948->1148, ADR-0004
	},
}

// adrHistoricalCites — координаты, явно привязанные текстом ADR к старым
// деревьям (main.go-обвязка/глаголы — состояние до F2; selfkey.go —
// факт-база ADR-0004 HEAD f081b83 до рефакторинга волн C/E). С диска НЕ
// резолвятся; чинить их «под current» без семантической сверки нельзя —
// прецедент changelogHistoricalCites. Re-пин семантики selfkey- ranges —
// docs-нога (KGATE/P28).
var adrHistoricalCites = map[string]string{
	"main.go:22":                             "до-F2 комментарий-шов в main (ныне на :22 — docstring configTemplate; шов-атрибуция — пакетный докстринг internal/deployer/deployer.go); ADR-0006 «Ссылки», ре-пин C17",
	"main.go:711":                            "глагол-обвязка до F2 (ADR-0003 факт-база HEAD 4995d7e)",
	"main.go:842":                            "обвязка до F2",
	"main.go:846":                            "обвязка до F2 (ranged :846–848)",
	"main.go:879":                            "SetStackHealthProbe-связка до F2 → internal/deployer/stages.go:286 (влит join-7)",
	"main.go:1075":                           "deploy-глагол до F2 → семья internal/deployer/deployer.go (8 глаголов, состояние в «Ссылках»)",
	"main.go:1096":                           "setup-глагол до F2 → internal/deployer/deployer.go",
	"main.go:1160":                           "destroy-глагол до F2 → internal/deployer/deployer.go",
	"main.go:1197":                           "purge-глагол до F2 → internal/deployer/deployer.go",
	"main.go:1337":                           "OscSetAxes-связка до F2 → internal/deployer/deployer.go:313 (влит join-7)",
	"selfkey.go:26":                          "ключевые примитивы по HEAD f081b83 (ADR-0004 :14); после рефакторинга волн C/E строка — import-секция; семантика — «25519 в чистом Go» (ныне generateKeyPair ~:97); re-пин docs-ногой (KGATE/P28)",
	"selfkey.go:43":                          "факт-база HEAD f081b83; coordinate drift, см. selfkey.go:26 (тот же блок)",
	"selfkey.go:81":                          "У1–У8/keyboard-interactive-проверка по f081b83; ныне строка внутри ensureKeyPair — семантику сверяет docs-нога (KGATE/P28)",
	"selfkey.go:85":                          "HostKeyCallback-дыра по HEAD f081b83; закрыта волной C (PasswordHostKeyCallback, hostkey.go/selfkey.go :162/:202) — исторично",
	"selfkey.go:104":                         "append-only установка (grep -qF) по f081b83; ныне скрипт-контур :226 — re-пин docs-ногой (KGATE/P28)",
	"selfkey.go:147":                         "never-clobber по HEAD f081b83; ныне installMarkedKey :191+ — re-пин docs-ногой (KGATE/P28)",
	"deployer/internal/deploy/selfkey.go:26": "то же, path-форма ADR-0004 :118; факт-база HEAD f081b83 (26.12), ре-пин семантики — KGATE/P28",
	// ---- нога H15 (fix/h15-verb-contract, INC 31.12): purge.go +13 выше
	// якорей (заметка о сносе мёртвого --for-purge из рендеров верба);
	// ADR-текст заморожен [1.19.8], координаты в historical — токены живы на
	// диске, номера информационные (прецедент selfkey-класса) ----
	"purge.go:1613": "md5-инвариант purgeAccountScript (ADR-0005 :143, ADR-0007 :114) по HEAD cea864b; строку сместила нога H15 (INC 31.12, +13 выше якоря) -> 1626",
	"purge.go:1717": "снос Proxy0 без предшествующего возврата дефолта (ADR-0007 L1) по HEAD cea864b; строку сместила нога H15 (INC 31.12, +13 выше якоря) -> 1730",
	"purge.go:1895": "вердикт ndm-only checkPurgeCleanliness (ADR-0007 ГЭП-1/6) по HEAD cea864b; строку сместила нога H15 (INC 31.12, +13 выше якоря) -> 1908",
	"purge.go:3263": "ложный чистый вердикт без kernel-фактов (ADR-0007 ГЭП-1/6) по HEAD cea864b; строку сместила нога H15 (INC 31.12, +13 выше якоря) -> 3276",
}

// adrLineCarries — резолв координаты ADR-цитаты по ls-files-скоупу:
// ключ с «/» — путь от корня репо; basename — хотя бы один файл скоупа с
// таким именем несёт want на строке n. Пустой want не легален (вакуум).
func adrLineCarries(t *testing.T, base string, n int, want string) bool {
	t.Helper()
	if strings.TrimSpace(want) == "" {
		return false
	}
	root := filepath.Join("..", "..", "..")
	wantRel := filepath.ToSlash(base)
	wantBase := filepath.Base(wantRel)
	found := false
	for _, rel := range c16TrackedFiles(t, "*"+wantBase) {
		if strings.Contains(wantRel, "/") {
			if filepath.ToSlash(rel) != wantRel {
				continue // path-форма — строго свой путь, не одноимённый двойник
			}
		} else if filepath.Base(filepath.ToSlash(rel)) != wantBase {
			continue
		}
		found = true
		raw, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if rerr != nil {
			continue
		}
		ls := strings.Split(string(raw), "\n")
		if n >= 1 && n <= len(ls) && strings.Contains(ls[n-1], want) {
			return true
		}
	}
	if !found {
		t.Errorf("файл %s не найден в ls-files-скоупе — ADR-цитата указывает в пустоту", base)
	}
	return false
}

// TestAdrAnchorCitationsResolve_C17 — гейт живучести ADR-координат (круг 13
// A22): краснеет на ЛЮБОМ дрейфе — цитата docs/adr/*.md не в таблице /
// таблица не резолвится с диска / запись таблицы никем не цитируется /
// historical-аннотация осиротела. Дисциплина (C18 P2-7): сдвиг якоря без
// сверки «утверждение документа ↔ содержимое нового сайта» запрещён —
// механическая живучесть строки не делает цитату истинной (прецедент
// config.go:1557 «ssh_port»: строка резолвилась, утверждение — нет).
// Скоуп ADR-документов — тоже
// ls-files-скоуп: свежий untracked ADR-файл виден гейту ДО коммита
// (урок C16b). Регресс-пруфа внутренней синтетикой: заведомо ложная
// ADR-координата не резолвится и не прячется таблицей/historical.
func TestAdrAnchorCitationsResolve_C17(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var docs []string
	for _, f := range c16TrackedFiles(t, "*.md") {
		if strings.HasPrefix(f, "docs/adr/") {
			docs = append(docs, f)
		}
	}
	if len(docs) < 5 {
		t.Fatalf("ADR-документов в скоупе %d (<5) — путь/расширение реестра изменились, обнови скан осознанно", len(docs))
	}
	dashRange := regexp.MustCompile(`[–—-]\d+`)
	citeRE := regexp.MustCompile(`((?:[A-Za-z0-9_]+/)*[A-Za-z0-9._-]+\.(?:go|sh)):(\d+(?:/\d+)*)`)
	seen := map[string]int{}
	for _, doc := range docs {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(doc)))
		if err != nil {
			t.Fatalf("%s не читается: %v", doc, err)
		}
		for _, l := range strings.Split(string(raw), "\n") {
			for _, m := range citeRE.FindAllStringSubmatch(dashRange.ReplaceAllString(l, ""), -1) {
				for _, num := range strings.Split(m[2], "/") {
					key := m[1] + ":" + num
					seen[key]++
					if _, hist := adrHistoricalCites[key]; hist {
						continue
					}
					want, ok := adrCitePin[m[1]][atoi(num)]
					if !ok {
						t.Errorf("ADR-цитата %s (%s) не запинена в adrCitePin и не объявлена historical — проверь диск: документ опередил таблицу или устарел; ре-пинь документ/таблицу ОДНИМ финальным актом (C17 A22)", key, doc)
						continue
					}
					if !adrLineCarries(t, m[1], atoi(num), want) {
						t.Errorf("ADR-цитата %s (%s) не резолвится: строка не несёт %q — код сдвинулся ПОСЛЕ репина таблицы, обнови таблицу и docs-хвост", key, doc, want)
					}
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("ни одной .go/.sh-цитаты в docs/adr/*.md — скан слеп (формат цитат изменился?)")
	}
	for base, ls := range adrCitePin {
		for n := range ls {
			if seen[base+":"+strconv.Itoa(n)] == 0 {
				t.Errorf("adrCitePin ждёт цитату %s:%d — в ADR-документах её нет (молча исчезла/переехала?)", base, n)
			}
		}
	}
	histNote := regexp.MustCompile(`(?i)(HEAD [0-9a-f]{7,40}|до[- ]?F2|после[- ]?F2|KGATE/P\d+)`)
	regAdr, arerr := os.ReadFile(filepath.Join("..", "..", "..", "docs", "proposals-kgate.md"))
	if arerr != nil {
		t.Fatalf("docs/proposals-kgate.md не читается: %v", arerr)
	}
	for key, note := range adrHistoricalCites {
		if seen[key] == 0 {
			t.Errorf("adrHistoricalCites: аннотация %s никем не цитируется — ADR-хвост переписан, убери запись осознанно", key)
		}
		// C18 P3 (plant A22-p3): формат-кламп — «живой» пин нельзя спасти
		// переездом в historical без provenance-маркера (HEAD-хэш/до-F2/P-id).
		if !histNote.MatchString(note) {
			t.Errorf("adrHistoricalCites[%s]: аннотация без provenance-маркера (HEAD <sha>/до-F2/KGATE/PN) — историчность не обоснована (C18 P3)", key)
		}
		// C19-3: симметрия с changelog-ногой — KGATE/PN из аннотации обязан
		// жить в реестре.
		for _, pm := range regexp.MustCompile(`(?i)KGATE/P\d+`).FindAllString(note, -1) {
			if !strings.Contains(string(regAdr), "| "+pm+" |") {
				t.Errorf("adrHistoricalCites[%s] ссылается на %s, которого нет в реестре — надуманная отсылка (C19-3)", key, pm)
			}
		}
	}
	// самовалидация таблицы: вакуумный пин (пустая подстрока) запрещён.
	for base, ls := range adrCitePin {
		for n, w := range ls {
			if strings.TrimSpace(w) == "" {
				t.Errorf("adrCitePin[%q][%d] — пустой токен (вакуум-грин класса helpdiff F2), впиши содержательную подстроку", base, n)
			}
		}
	}
	// Регресс-пруфа A22: ложная координата ловится, а не проходит зелёной.
	synth := "см. `deploy.go:999999` — синтетика C17 (bare, стабильна к пути)"
	m := citeRE.FindStringSubmatch(dashRange.ReplaceAllString(synth, ""))
	if m == nil || m[1] != "deploy.go" || m[2] != "999999" {
		t.Fatalf("citeRE не поймал синтетическую ADR-координату: %v", m)
	}
	if _, ok := adrCitePin[m[1]][999999]; ok {
		t.Fatal("заведомо ложная координата обнаружилась в adrCitePin — прufa битая")
	}
	if _, hist := adrHistoricalCites["deploy.go:999999"]; hist {
		t.Fatal("ложная координата спрятана в historical — прufa битая")
	}
	if adrLineCarries(t, "deploy.go", 999999, "синтетика") {
		t.Fatal("резолвер резолвит строку за EOF — вакуум-грин")
	}
}
