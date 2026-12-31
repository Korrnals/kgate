package deploy

// deploy_default_isp_gate_test — v1.19.8 H1 (deploy-never-placeholder) + H2
// (default=ISP исполнение). Инцидент 30.12: purge→install→deploy поднял
// Proxy0 на плейсхолдере hy2.example.com при живом ISP — деплой «успешен»,
// роутер без интернета. Гейт Ф0 (gateF0NeverPlaceholder) обязан КРАСНОМУ
// абортить ДО первой ndm-мутации (пин — ПОРЯДКОМ журнала транспорта, не
// только фактом ошибки; лестница прецедента deploy_standby_race_test.go),
// гейт Ф2 (gateISPPostSave) ловит флип main-default после мутаций и
// ремедиит по прецеденту toggle-down.
//
// Мок-транспорт: fakeTransport + поле gate (перехват гейт-скриптов до
// базового respond, см. deploy_ndm_test.go); fatal-сеам deployExitFn —
// panic-sentinel fakeExit (канон filesQuiet: recover ВНУТРИ captureStdout,
// иначе баннер печатается мимо пайпа).

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- фикстуры фактов ----

// gateGreenFacts — здоровый роутер на входе: конфиг туннеля чист, подписка
// настроена, kernel default dev eth1 (gw 192.168.1.1, little-endian hex),
// пинг шлюза жив.
const gateGreenFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=0 host=0\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=0 host=0\n" +
	"KGATE_ISPGATE_SUBSTATE=present\n" +
	"KGATE_ISPGATE_SUBURL=present\n" +
	"KGATE_ISPGATE_KDEF dev=eth1 gw=0101A8C0 metric=3000\n" +
	"KGATE_ISPGATE_PING=ok\n" +
	"KGATE_ISPGATE_END\n"

// gatePlaceholderFacts — конфигурация инцидента: config.json живой туннель
// несёт оба плейсхолдера (fresh purge→install, kgate.yaml шаблоном тоже).
const gatePlaceholderFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=2 host=1\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=1 host=1\n" +
	"KGATE_ISPGATE_SUBSTATE=absent\n" +
	"KGATE_ISPGATE_SUBURL=absent\n" +
	"KGATE_ISPGATE_KDEF dev=eth1 gw=0101A8C0 metric=3000\n" +
	"KGATE_ISPGATE_PING=ok\n" +
	"KGATE_ISPGATE_END\n"

// gateSubAbsentFacts — конфиг туннеля отсутствует/пуст И подписки нет ни на
// одном слое (ни subscribe-state, ни url на роутере; локальный URL пуст —
// ndmTestRunner конфиг не заполняет).
const gateSubAbsentFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json ABSENT_OR_EMPTY\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=0 host=0\n" +
	"KGATE_ISPGATE_SUBSTATE=absent\n" +
	"KGATE_ISPGATE_SUBURL=absent\n" +
	"KGATE_ISPGATE_KDEF dev=eth1 gw=0101A8C0 metric=3000\n" +
	"KGATE_ISPGATE_PING=ok\n" +
	"KGATE_ISPGATE_END\n"

// gateYamlMarkedFacts — роутерный kgate.yaml шаблона, но живой конфиг туннеля
// чистый (ручной/подписочный) — предупреждение, не аборд.
const gateYamlMarkedFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=0 host=0\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=1 host=2\n" +
	"KGATE_ISPGATE_SUBSTATE=absent\n" +
	"KGATE_ISPGATE_SUBURL=absent\n" +
	"KGATE_ISPGATE_KDEF dev=eth1 gw=0101A8C0 metric=3000\n" +
	"KGATE_ISPGATE_PING=ok\n" +
	"KGATE_ISPGATE_END\n"

// gateFlipT2s0Facts — G-ISP-A красный: kernel main default уже в туннельном
// устройстве (t2s0 — класс инцидента 30.12).
const gateFlipT2s0Facts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=0 host=0\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=0 host=0\n" +
	"KGATE_ISPGATE_SUBSTATE=present\n" +
	"KGATE_ISPGATE_SUBURL=present\n" +
	"KGATE_ISPGATE_KDEF dev=t2s0 gw=00000000 metric=50\n" +
	"KGATE_ISPGATE_KDEF dev=eth1 gw=0101A8C0 metric=3000\n" +
	"KGATE_ISPGATE_PING=skip\n" +
	"KGATE_ISPGATE_END\n"

// gateNoDefaultFacts — default-маршрута в main-таблице нет вовсе (WAN не
// поднят): инвариант И1 не выполнен ещё до деплоя.
const gateNoDefaultFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=0 host=0\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=0 host=0\n" +
	"KGATE_ISPGATE_SUBSTATE=present\n" +
	"KGATE_ISPGATE_SUBURL=present\n" +
	"KGATE_ISPGATE_PING=skip\n" +
	"KGATE_ISPGATE_END\n"

// gateFlipUtkgFacts — G-ISP-B красный: после мутаций kernel default ушёл в
// utkg (был eth1).
const gateFlipUtkgFacts = "KGATE_ISPGATE_BEGIN\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/sing-box/config.json password=0 host=0\n" +
	"KGATE_ISPGATE_MARKS /opt/etc/kgate/kgate.yaml password=0 host=0\n" +
	"KGATE_ISPGATE_SUBSTATE=present\n" +
	"KGATE_ISPGATE_SUBURL=present\n" +
	"KGATE_ISPGATE_KDEF dev=utkg gw=00000000 metric=100\n" +
	"KGATE_ISPGATE_PING=skip\n" +
	"KGATE_ISPGATE_END\n"

// gateGreenRouteTable — композиция здорового дома: 0/0 ISP + standby 0/0
// Proxy0 (tabular show ip route, форма fieldRouteTable + маркер rc).
const gateGreenRouteTable = "0.0.0.0/0           198.51.100.1     ISP      U  1000\n" +
	"0.0.0.0/0           0.0.0.0          Proxy0     U  1200\n" +
	"NDMC_RC=0\n"

// gateFlipRouteTable — дефолтных строк меньше нет, только Proxy0.
const gateFlipRouteTable = "0.0.0.0/0           0.0.0.0          Proxy0     U  1000\n" +
	"NDMC_RC=0\n"

// gateAnswerGreen — дефолт ndmTestRunner: оба гейта зелёные.
func gateAnswerGreen(script string) (string, error) {
	switch {
	case strings.Contains(script, "KGATE_ISPGATE_BEGIN"):
		return gateGreenFacts, nil
	case strings.Contains(script, "show ip route"):
		return gateGreenRouteTable, nil
	}
	return "", nil
}

// gateAnswerFacts — фикстура с фиксированным набором фактов пробы (route —
// зелёная композиция).
func gateAnswerFacts(facts string) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "KGATE_ISPGATE_BEGIN") {
			return facts, nil
		}
		return gateGreenRouteTable, nil
	}
}

// gateAnswerAfterSaveFlip — stateful фикстура Ф2 БЕЗ внешнего флага
// (ndmStep гонит транспорт на горутине — флаг был бы data race под -race):
// триггер переворота читает mutex-защищённый журнал — с момента, когда
// `system configuration save` уже в нём, гейт-чтения отвечают флипом
// (utkg + 0/0 только Proxy0), до него — зелёной линией.
func gateAnswerAfterSaveFlip(tr *fakeTransport) func(string) (string, error) {
	return func(script string) (string, error) {
		if firstScriptIndex(tr, "system configuration save") >= 0 {
			if strings.Contains(script, "KGATE_ISPGATE_BEGIN") {
				return gateFlipUtkgFacts, nil
			}
			return gateFlipRouteTable, nil
		}
		return gateAnswerGreen(script)
	}
}

// ndmHealthyRespond — базовый респондер стадии NDM при зелёных гейтах
// (Proxy0 up, standby present, save ok) — полная зелёная линия до Ф2.
func ndmHealthyRespond(script string) (string, error) {
	switch {
	case strings.Contains(script, `show interface Proxy0`):
		return "Interface: Proxy0\n State: up\n", nil
	case strings.Contains(script, `grep -c "0.0.0.0/0.*Proxy0"`):
		return "standby default via Proxy0 present (активный дефолт = ISP по приоритетам)", nil
	case strings.Contains(script, "system configuration save"):
		return "saved\n", nil
	}
	return "", nil
}

// fatalGuard — перехват fatal-сеама: rc=1-выход фиксируется флагом, паника
// recover-ится ВНУТРИ captureStdout (канон filesQuiet — иначе текст fatal
// уходит мимо пайпа). Возвращает console-вывод и факт выхода.
func fatalGuard(t *testing.T, fn func()) (string, bool) {
	t.Helper()
	saved := deployExitFn
	exited := false
	deployExitFn = func(int) {
		exited = true
		panic(fakeExit{})
	}
	defer func() { deployExitFn = saved }()
	out := captureStdout(t, func() {
		defer func() {
			if rec := recover(); rec != nil {
				if _, ok := rec.(fakeExit); !ok {
					panic(rec)
				}
			}
		}()
		fn()
	})
	return out, exited
}

// firstScriptIndex — индекс первого скрипта журнала, содержащего подстроку
// (-1 нет). Порядок — контракт «abort ДО ndm-вербов», не только факт.
func firstScriptIndex(tr *fakeTransport, sub string) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for i, s := range tr.scripts {
		if strings.Contains(s, sub) {
			return i
		}
	}
	return -1
}

// mutationSigs — сигнатуры мутирующих ndm-вербов стадии NDM (состав по
// examples/ndm-commands.sh и скриптам NDM()): при красном Ф0 НИ ОДНА не
// имеет права появиться в журнале транспорта — «состояние роутера НЕ
// тронуто» проверяется фактом вызовов, не строкой баннера. intent — только
// в save-скрипте (мутация флеша); read-only чтения (show/probe) исключаем.
var mutationSigs = []string{
	"ndm-commands.sh",
	`interface Proxy0 up`,
	`interface Proxy0 ip global`,
	`ip route 0.0.0.0/0 Proxy0`,
	`ip policy`,
	"components install",
	"system configuration save",
}

func assertNoMutations(t *testing.T, tr *fakeTransport) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, s := range tr.scripts {
		if strings.Contains(s, "show interface Proxy0") || strings.Contains(s, "show ip route") {
			continue // read-only surface
		}
		for _, sig := range mutationSigs {
			if strings.Contains(s, sig) {
				t.Fatalf("мутация «%s» ушла в транспорт при красном гейте Ф0:\n%s", sig, s)
			}
		}
	}
}

// H1 (а): плейсхолдеры в конфиге туннеля → ГРОМКИЙ аборд rc=1, НИ ОДНОЙ
// ndm-мутации (пин порядком: гейт-проба — ПЕРВЫЙ скрипт журнала, мутирующих
// вербов — ноль), баннер с маршрутами восстановления (subscribe update /
// backup.state digest) и строкой «состояние роутера НЕ тронуто».
func TestGateF0_PlaceholderAbortsBeforeAnyNDMVerb(t *testing.T) {
	tr := &fakeTransport{gate: gateAnswerFacts(gatePlaceholderFacts)}
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited {
		t.Fatalf("плейсхолдер обязан r.fatal (rc≠0), а не failures++:\n%s", out)
	}
	for _, want := range []string{
		"ДЕПЛОЙ ЗАБЛОКИРОВАН",
		"HY2_PASSWORD",
		"kgate subscribe update",
		"backup.state",
		"НЕ тронуто",
		"НИ ОДНОЙ ndm-мутации",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("баннер Ф0 не содержит %q:\n%s", want, out)
		}
	}
	if idx := firstScriptIndex(tr, "KGATE_ISPGATE_BEGIN"); idx != 0 {
		t.Fatalf("гейт-проба обязана быть ПЕРВЫМ чтением NDM-стадии (порядок — контракт), индекс %d", idx)
	}
	assertNoMutations(t, tr)
}

// H1 (б): ни конфига туннеля, ни подписки на всех слоях → аборд до мутаций
// (критерий H1: «громкий отказ, не мёртвый туннель»).
func TestGateF0_SubscriptionAbsentAbortsBeforeMutations(t *testing.T) {
	tr := &fakeTransport{gate: gateAnswerFacts(gateSubAbsentFacts)}
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited {
		t.Fatalf("пустой конфиг + отсутствие подписки обязаны ронять деплой rc≠0:\n%s", out)
	}
	for _, want := range []string{"ДЕПЛОЙ ЗАБЛОКИРОВАН", "подписка не настроена", "НЕ тронуто"} {
		if !strings.Contains(out, want) {
			t.Fatalf("баннер не содержит %q:\n%s", want, out)
		}
	}
	assertNoMutations(t, tr)
}

// G-ISP-A красный (флип kernel default в t2s0 ещё ДО деплоя) → аборд, ноль
// мутаций. Минимальный metric решает (multi-WAN standby-строки не вердикт).
func TestGateF0_KernelDefaultOnTunnelAbortsZeroMutations(t *testing.T) {
	tr := &fakeTransport{gate: gateAnswerFacts(gateFlipT2s0Facts)}
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited {
		t.Fatalf("kernel default на туннельном устройстве обязан ронять деплой rc≠0:\n%s", out)
	}
	if !strings.Contains(out, "G-ISP-A") || !strings.Contains(out, "t2s0") {
		t.Fatalf("баннер G-ISP-A не называет причину (dev t2s0):\n%s", out)
	}
	assertNoMutations(t, tr)
}

// G-ISP-A: default в main-таблице отсутствует — И1 не выполнен до деплоя →
// аборд (ndm-пины ставятся через шлюз дефолта — без дефолта полуконфиг).
func TestGateF0_NoKernelDefaultAborts(t *testing.T) {
	tr := &fakeTransport{gate: gateAnswerFacts(gateNoDefaultFacts)}
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited || !strings.Contains(out, "НЕТ default") {
		t.Fatalf("отсутствие default обязан ронять деплой с вербатимом: exited=%v\n%s", exited, out)
	}
	assertNoMutations(t, tr)
}

// Fail-closed форма: проба без маркерных границ (обрыв/мусор) — не «плейсхолдеров
// нет», а отказ:继续阅读 mutации запрещено.
func TestGateF0_UnreadableProbeFailsClosed(t *testing.T) {
	tr := &fakeTransport{gate: func(string) (string, error) { return "мусор без границ", nil }}
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited || !strings.Contains(out, "НЕ ПРОЧИТАНО") {
		t.Fatalf("нечитаемая проба = fail-closed аборд, получили exited=%v:\n%s", exited, out)
	}
	assertNoMutations(t, tr)
}

// kgate.yaml шаблона при чистом конфиге туннеля — ГРОМКОЕ предупреждение
// (ГЭП-5), НЕ аборд: живой туннель чист, H1 не нарушен; деплой идёт дальше
// (мутации штатно исполняются).
func TestGateF0_YamlMarksOnlyWarnsAndProceeds(t *testing.T) {
	tr := &fakeTransport{
		gate:    gateAnswerFacts(gateYamlMarkedFacts),
		respond: ndmHealthyRespond,
	}
	r := ndmTestRunner(t, tr)
	out := captureStdout(t, func() { r.NDM() })
	if strings.Contains(out, "ДЕПЛОЙ ЗАБЛОКИРОВАН") {
		t.Fatalf("чистый конфиг туннеля при шаблонном kgate.yaml не повод блокировать:\n%s", out)
	}
	if !strings.Contains(out, "kgate.yaml несёт плейсхолдеры") || !strings.Contains(out, "kgate subscribe update") {
		t.Fatalf("громкая warn-строка (ГЭП-5) отсутствует:\n%s", out)
	}
	if r.Failures() != 0 {
		t.Fatalf("warn не имеет права растить failures (%d)", r.Failures())
	}
	if idx := firstScriptIndex(tr, "ndm-commands.sh"); idx < 0 {
		t.Fatalf("деплой обязан продолжиться после warn (ndm-commands.sh не исполнен):\n%v", tr.scripts)
	}
}

// Гейт Ф2, красный: после save kernel default ушёл в utkg (G-ISP-A был
// зелёный) → ремедиация по прецеденту toggle-down (intent=down ДО верба +
// interface Proxy0 down — ПРАВИЛЬНЫЙ порядок в журнале: после save,
// перед fatal) + останов rc≠0.
func TestGateF2_FlipAfterSaveRemediatesAndStops(t *testing.T) {
	tr := &fakeTransport{respond: ndmHealthyRespond}
	tr.gate = gateAnswerAfterSaveFlip(tr)
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited {
		t.Fatalf("флип main-default после мутаций обязан останавливать деплой rc≠0:\n%s", out)
	}
	if !strings.Contains(out, "MAIN-DEFAULT-FLIP") || !strings.Contains(out, "utkg") {
		t.Fatalf("вердикт Ф2 не называет флип/dev:\n%s", out)
	}
	saveIdx := firstScriptIndex(tr, "system configuration save")
	remedIdx := firstScriptIndex(tr, `interface Proxy0 down`)
	if saveIdx < 0 || remedIdx < 0 {
		t.Fatalf("save=%d ремедиация=%d — оба обязаны исполниться (журнал %v)", saveIdx, remedIdx, tr.scripts)
	}
	if remedIdx <= saveIdx {
		t.Fatalf("ремедиация обязана идти ПОСЛЕ save (факт переворота известен только после мутаций): save=%d remed=%d", saveIdx, remedIdx)
	}
	remScript := tr.scripts[remedIdx]
	iIntent := strings.Index(remScript, "echo down > /opt/etc/kgate/intent")
	iDown := strings.Index(remScript, `interface Proxy0 down`)
	if iIntent < 0 || iDown < 0 || iIntent > iDown {
		t.Fatalf("intent=down обязан писаться ДО верба снятия (discipline toggleHandler):\n%s", remScript)
	}
	if !strings.Contains(out, "kgate toggle on") {
		t.Fatalf("баннер не указывает путь возврата:\n%s", out)
	}
}

// P3 честность (wave-H close, оговорка подписи L4): «Proxy0 снят» обязан
// следованием за фактом шага, а не за флипом: (а) шаг с REMEDIATION-OK —
// утверждение «Proxy0 снят (intent=down)»; (б) шаг без подтверждения
// (пустой вывод мок-транспорта = rc не доказан) — честная форма
// «запрошено, не подтверждено», фатал тот же, останов тот же.
func TestGateF2_RemediationClaimTracksStepConfirmation(t *testing.T) {
	// (а) подтверждённый шаг
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `interface Proxy0 down`) {
			return "REMEDIATION-OK: Proxy0 снят с активности, intent=down (прецедент toggle-down)\n", nil
		}
		return ndmHealthyRespond(script)
	}}
	tr.gate = gateAnswerAfterSaveFlip(tr)
	r := ndmTestRunner(t, tr)
	out, exited := fatalGuard(t, func() { r.NDM() })
	if !exited {
		t.Fatal("флип обязан стопать деплой и при подтверждённой ремедиации")
	}
	if !strings.Contains(out, "Proxy0 снят (intent=down)") {
		t.Fatalf("подтверждённый шаг даёт утвердительную форму вердикта:\n%s", out)
	}
	// (б) неподтверждённый шаг (базовый мок пустой вывод — rc не доказан)
	tr2 := &fakeTransport{respond: ndmHealthyRespond}
	tr2.gate = gateAnswerAfterSaveFlip(tr2)
	r2 := ndmTestRunner(t, tr2)
	out2, exited2 := fatalGuard(t, func() { r2.NDM() })
	if !exited2 {
		t.Fatal("флип стопает деплой и при неподтверждённой ремедиации")
	}
	if strings.Contains(out2, " — Proxy0 снят (intent=down)") {
		t.Fatalf("без REMEDIATION-OK утверждать снятие запрещено (ложный факт):\n%s", out2)
	}
	if !strings.Contains(out2, "НЕ подтверждено rc шага") || !strings.Contains(out2, "Снятие Proxy0 НЕ ПОДТВЕРЖДЕНО") {
		t.Fatalf("вердикт/баннер не честной формы «запрошено, не подтверждено»:\n%s", out2)
	}
}

// Гейт Ф2, зелёный: композиция цела (ISP-дефолт + standby), kernel default
// вне туннеля → вердикт-блок фактов, failures не растут, деплой не тронут.
func TestGateF2_GreenRendersVerdictBlockNoFailures(t *testing.T) {
	tr := &fakeTransport{
		gate:    gateAnswerGreen,
		respond: ndmHealthyRespond,
	}
	r := ndmTestRunner(t, tr)
	out := captureStdout(t, func() { r.NDM() })
	if r.Failures() != 0 {
		t.Fatalf("зелёная линия не имеет права растить failures (%d):\n%s", r.Failures(), out)
	}
	for _, want := range []string{
		"вердикт — база/туннель",
		"main-default = ISP ✓",
		"dev eth1",
		"standby 0/0 via Proxy0 есть",
		"конфиг без плейсхолдеров ✓",
		"egress — финальный автогейт",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("вердикт-блок не содержит %q:\n%s", want, out)
		}
	}
}

// Усиление standby-verify: MAIN-DEFAULT-FLIP — собственный маркер БЕЗ
// MISSING-подстроки → честный красный (failures++), окно материализации
// E3-B его НЕ глотает (ровно одно чтение, «повтор через» нет).
func TestStandbyVerify_FlipVerdictNotSwallowedByWindow(t *testing.T) {
	restore := zeroStandbyLadder(t, 3)
	defer restore()
	tr := &fakeTransport{
		gate: gateAnswerGreen,
		respond: func(script string) (string, error) {
			if strings.Contains(script, `show interface Proxy0`) {
				return "Interface: Proxy0\n State: up\n", nil
			}
			if strings.Contains(script, `grep -c "0.0.0.0/0.*Proxy0"`) {
				return "MAIN-DEFAULT-FLIP: kernel default смотрит в туннельное устройство — активный дефолт не ISP\n", errTestSSH{}
			}
			return "", nil
		},
	}
	r := ndmTestRunner(t, tr)
	out := captureStdout(t, func() {
		_ = r.ndmVerifyStandby("verify standby 0/0 via Proxy0 (пин flip-ветки)", standbyVerifyScript, 10*time.Millisecond)
	})
	if r.Failures() != 1 {
		t.Fatalf("флип — честный красный, ровно один учёт, получили %d:\n%s", r.Failures(), out)
	}
	if n := countStandbyReads(tr); n != 1 {
		t.Fatalf("окно материализации не имеет права ретраить флип (чтений %d): флип — не гонка", n)
	}
	if strings.Contains(out, "повтор через") {
		t.Fatalf("консоль окном материализации прикрыла флип:\n%s", out)
	}
}

// Прецедент pin-подстрок: усиление НЕ сломало контракт MISSING/grep presence.
func TestStandbyVerify_PinsSurviveHardening(t *testing.T) {
	if !strings.Contains(standbyVerifyScript, `grep -c "0.0.0.0/0.*Proxy0"`) {
		t.Fatalf("pin-подстрока presence-ноги потеряна (контракт E3-B/deploy_ndm)")
	}
	if !strings.Contains(standbyVerifyScript, standbyMissingVerdict) {
		t.Fatalf("MISSING-маркер потерян")
	}
	if !strings.Contains(standbyVerifyScript, "/proc/net/route") || !strings.Contains(standbyVerifyScript, "MAIN-DEFAULT-FLIP") {
		t.Fatalf("усиление v1.19.8 (kernel-нога композиции) потеряно")
	}
	if strings.Contains(standbyVerifyScript, "ip route show table") {
		t.Fatalf("busybox-safe нарушение: числа/таблицы ip в verify-скрипте (урок ГЭП-3)")
	}
}

// Dry-run: гейты ничего не читают и не решают (транспорта ноль).
func TestGateDryRunTouchesNoTransport(t *testing.T) {
	tr := &fakeTransport{gate: gateAnswerGreen}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, true)
	r.ssh = tr
	out := captureStdout(t, func() { r.NDM() })
	if !strings.Contains(out, "гейт Ф0 (dry-run") || !strings.Contains(out, "гейт Ф2 (dry-run") {
		t.Fatalf("dry-run обязан явно объявлять пропуск обоих гейтов:\n%s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.scripts) != 0 {
		t.Fatalf("dry-run тронул транспорт (%d скриптов): %v", len(tr.scripts), tr.scripts)
	}
}

// Парсер фактов: границы обязательны; active default — минимальный metric
// (multi-WAN форма), gw little-endian; маркеры>0 засчитываются только
// положительными счётчиками.
func TestParseISPGateFacts(t *testing.T) {
	f := parseISPGateFacts(gateFlipT2s0Facts)
	if !f.readable {
		t.Fatalf("фикстура с границами не прочитана: %s", f.reason)
	}
	d, ok := f.activeDefault()
	if !ok || d.dev != "t2s0" || d.metric != 50 {
		t.Fatalf("active default обязан выбираться по минимальному metric: %+v", d)
	}
	if onT, bad := f.activeDevOnTunnel(); !bad || onT.dev != "t2s0" {
		t.Fatalf("t2s0 обязан классифицироваться туннельным dev")
	}
	if gwHexToIP("0101A8C0") != "192.168.1.1" {
		t.Fatalf("little-endian hex → IP сломан: %s", gwHexToIP("0101A8C0"))
	}
	// обрезанный хвост (END потерян) — не полный набор фактов
	if p := parseISPGateFacts("KGATE_ISPGATE_BEGIN\nKGATE_ISPGATE_SUBSTATE=present\n"); p.readable {
		t.Fatalf("обрыв без END не обязан читаться")
	}
	// нулевые счётчики — ноль маркеров
	g := parseISPGateFacts(gateGreenFacts)
	if len(g.configMarks) != 0 || len(g.yamlMarks) != 0 || !g.subState || !g.subURLRouter {
		t.Fatalf("зелёная фикстура разобрана неверно: %+v", g)
	}
	p := parseISPGateFacts(gatePlaceholderFacts)
	if len(p.configMarks) != 2 {
		t.Fatalf("плейсхолдеры не засчитаны: %+v", p.configMarks)
	}
}

// Кросс-модульный пин синхронности: маркер-сет гейта ОБЯЗАН совпадать с
// warnPlaceholders демона (internal/daemon/daemon.go) — расхождение молча
// разъезжается при правке любой стороны.
func TestGatePlaceholderMarkersSyncDaemon(t *testing.T) {
	src, err := os.ReadFile("../../../internal/daemon/daemon.go")
	if err != nil {
		t.Fatalf("читаем warnPlaceholders из репо (%v) — пин-прецедент content_guard", err)
	}
	re := regexp.MustCompile(`(?s)func \(d \*Daemon\) warnPlaceholders.*?for _, m := range \[\]string\{([^}]*)\}`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatalf("warnPlaceholders/маркер-сет не найден в daemon.go — пин рассинхронизирован по структуре")
	}
	var daemonMarkers []string
	for _, q := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(string(m[1]), -1) {
		daemonMarkers = append(daemonMarkers, q[1])
	}
	gate := append([]string(nil), gatePlaceholderMarkers...)
	sort.Strings(daemonMarkers)
	sort.Strings(gate)
	if strings.Join(daemonMarkers, ",") != strings.Join(gate, ",") {
		t.Fatalf("маркер-сет гейта (%v) ≠ warnPlaceholders (%v)", gate, daemonMarkers)
	}
	for _, marker := range gatePlaceholderMarkers {
		if !strings.Contains(ispGateProbeScript, marker) {
			t.Fatalf("проба %q не грепает маркер %s (сет разъехается с парсером)", "ispGateProbeScript", marker)
		}
	}
}

// P3 (wave-H close, оговорка подписи L4): egress-пробник — busybox-safe.
// `-W` на сборках busybox ping не обязана поддерживаться: с флагом проба
// давала бы ложный fail ровно там, где она INFO-ная (TSPU-класс). Пин формы
// держит и обратное: без -W, ровно один пакет.
func TestGateF0_PingBusyboxSafe(t *testing.T) {
	if strings.Contains(ispGateProbeScript, " -W ") {
		t.Fatalf("пинг egress-пробы не должен нести -W (busybox-несовместимость = ложный fail):\n%s", ispGateProbeScript)
	}
	if !strings.Contains(ispGateProbeScript, `ping -c 1 "$DEFVIA"`) {
		t.Fatal("форма пинга разъехалась (ожидался `ping -c 1 \"$DEFVIA\"` без флага таймаута)")
	}
}
