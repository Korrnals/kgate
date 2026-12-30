package deployer

// stages_test.go — wiring-пины choke-порядка runDeployStages (перенос из
// main_test.go волны F Phase 2): lease → window → epoch → стадии, и
// хвостовой порядок clear-on-done (круг 11 security P3-1: CLI-обвязка
// переехала из main.go без пина — восстановлен TestClearOnDoneOrderPin_C15).
// Сеамы (deployLeaseBusyFn/deployWindowRefusalFn/deployEpochStampFn) и
// флаги-состояние (dryRun/onlyStage) живут в этом пакете — тесты идут за кодом.

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"kgate/deployer/internal/deploy"
	"kgate/internal/model"
)

// TestDeployLeaseRejectBeforeStages — deploy при BUSY-lease purge отклоняется
// ДО любых стадий, свободный lease стадии пропускает (wiring dispatch-порядка
// runDeployStages; волна-3 P3 — wiring не был тестирован; зеркало destroy-
// ветки purge_test.go). Сухой прогон (конвенция deploy: dry не контактирует) —
// детерминированно и без сети; lease-сеам подменён детерминированным ответом.
func TestDeployLeaseRejectBeforeStages(t *testing.T) {
	savedBusy, savedDry, savedOnly := deployLeaseBusyFn, dryRun, onlyStage
	defer func() { deployLeaseBusyFn, dryRun, onlyStage = savedBusy, savedDry, savedOnly }()

	c := &model.Config{}
	c.Host = "emulated-router"
	dryRun = true
	onlyStage = "all"
	stages := []string{}
	rec := func(stage string) error {
		stages = append(stages, stage)
		return nil
	}

	deployLeaseBusyFn = func(*deploy.Runner) bool { return true }
	err := runDeployStages(c, rec)
	if err == nil || !strings.Contains(err.Error(), "kgate purge") {
		t.Fatalf("deploy при BUSY-lease обязан быть отклонён с lease-ошибкой до стадий: err=%v stages=%v", err, stages)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались при BUSY-lease: %v", stages)
	}

	// свободный lease: dispatch доходит до стадий (все четыре мутирующие
	// стадии исполняются dry-печатями) и lease-верб не отклоняет
	deployLeaseBusyFn = func(*deploy.Runner) bool { return false }
	stages = nil
	if err := runDeployStages(c, rec); err != nil {
		t.Fatalf("dry-деплой при свободном lease не должен падать: %v", err)
	}
	if got, want := stages, []string{"files", "config", "ndm", "services"}; !slices.Equal(got, want) {
		t.Fatalf("стадии после свободного lease: got %v want %v", got, want)
	}
}

// TestDeployWindowStampRejectBeforeStages — фикс-волна 4A design P2-1 (a):
// живой штамп reinstall.window отказывает деплой ДО любых стадий (тот же
// choke'up runDeployStages накрывает и делегирующий setup — DeployFn).
// Порядок диспатча пинится детерминированно: lease-проба идёт раньше
// window-гейта, window-гейт — раньше первой мутации; при отказе стадий ноль.
func TestDeployWindowStampRejectBeforeStages(t *testing.T) {
	savedBusy, savedWin, savedEpoch, savedDry, savedOnly := deployLeaseBusyFn, deployWindowRefusalFn, deployEpochStampFn, dryRun, onlyStage
	defer func() {
		deployLeaseBusyFn, deployWindowRefusalFn, deployEpochStampFn, dryRun, onlyStage = savedBusy, savedWin, savedEpoch, savedDry, savedOnly
	}()

	c := &model.Config{}
	c.Host = "emulated-router"
	dryRun = true
	onlyStage = "all"

	var calls []string
	deployLeaseBusyFn = func(*deploy.Runner) bool {
		calls = append(calls, "lease")
		return false
	}
	stages := []string{}
	rec := func(stage string) error {
		stages = append(stages, stage)
		return nil
	}

	deployWindowRefusalFn = func(*deploy.Runner) error {
		calls = append(calls, "window")
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall — деплой отказан ДО первой мутации (фикс-волна 4A design P2-1)")
	}
	deployEpochStampFn = func(*deploy.Runner) error {
		calls = append(calls, "epoch")
		return nil
	}
	err := runDeployStages(c, rec)
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЕ окно reinstall") {
		t.Fatalf("деплой при живом окне обязан быть отклонён до стадий: err=%v stages=%v", err, stages)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались под живым окном reinstall: %v", stages)
	}
	if len(calls) != 2 || calls[0] != "lease" || calls[1] != "window" {
		t.Fatalf("порядок гейтов сломан (lease → window → стадии; epoch при отказе окна не взводится): %v", calls)
	}

	// свободное окно: гейт не мешает диспатчу всех стадий; взвод epoch идёт
	// ПОСЛЕ window-гейта и ДО первой стадии (фикс-волна 5C design P2-1:
	// прежде штамп ставился только в Services, и минуты файлов/конфига/ndm
	// шли с пустым g1/g2 → reinstall входил параллельно).
	deployWindowRefusalFn = func(*deploy.Runner) error { return nil }
	stages = nil
	calls = nil
	deployEpochStampFn = func(*deploy.Runner) error {
		calls = append(calls, fmt.Sprintf("epoch@stages=%d", len(stages)))
		return nil
	}
	if err := runDeployStages(c, rec); err != nil {
		t.Fatalf("dry-деплой при свободном окне не должен падать: %v", err)
	}
	if got, want := stages, []string{"files", "config", "ndm", "services"}; !slices.Equal(got, want) {
		t.Fatalf("стадии после чистого window-гейта: got %v want %v", got, want)
	}
	if len(calls) != 2 || calls[0] != "lease" || calls[1] != "epoch@stages=0" {
		t.Fatalf("взвод epoch обязан идти сразу за choke'ом и до первой стадии: %v", calls)
	}

	// провал взвода epoch = отказ ДО стадий (инвариант «взвод до мутации»):
	// незаложированный вход без координации опаснее отказа.
	deployEpochStampFn = func(*deploy.Runner) error {
		return fmt.Errorf("deploy epoch stamp FAILED")
	}
	stages = nil
	if err := runDeployStages(c, rec); err == nil || !strings.Contains(err.Error(), "deploy epoch stamp FAILED") {
		t.Fatalf("провал взвода epoch обязан отклонять деплой: %v", err)
	}
	if len(stages) != 0 {
		t.Fatalf("стадии начались при непринятом штампе epoch: %v", stages)
	}
}

// TestClearOnDoneOrderPin_C15 — пин порядка хвоста runDeployStages (круг 11
// security P3-1): взвод epoch → автогейт → FINALLY-снятие → ride-through
// close → OscFinally; снятие обязано идти ДО выноса вердикта и до любого
// os.Exit — «деплой кончился = тик свободен» (v1.19.0 leg-1, архком 23.12
// п.3b; в main.go пин жил в старом round-тесте, после переезда в
// internal/deployer его не восстановили — дыра анти-регрессии, а не кода:
// порядок на диске верный). Source-order-форма — прецедент
// TestRoutesRollbackWiring_GateBeforeMutations (сеам-методы Runner
// подменить нельзя без прода-швов, а прода-швы для порядка не заводим:
// порядок — статический инвариант тела).
func TestClearOnDoneOrderPin_C15(t *testing.T) {
	raw, err := os.ReadFile("stages.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// C18 P2-3 (круг 14): маркерные индексы — по ЗАЧИЩЕННОМУ коду
	// (c18CleanGo: комментарии и содержимое строковых литералов → пробелы,
	// длина байт-в-байт сохранена, индексы бьют по обоим текстам).
	// Прежний поиск по raw читал ПЕРВОЕ СЫРОЕ вхождение: декои
	// `/* … r.ClearDeployEpoch() … */` или raw-string с маркером до
	// реального вызова давали ложно-зелёно (порядок/префикс/глубина
	// считались по декою).
	clean := c18CleanGo(s)
	// addendum A19 (круг 12): слайс от ТЕЛА runDeployStages — маркеры ищутся
	// в проводе, а не в любом месте файла (дубликат-упоминание в чужой
	// функции/секции не должен «зеркалить» порядок).
	iFn := strings.Index(clean, "func runDeployStages(")
	if iFn < 0 {
		t.Fatal("func runDeployStages( не найдена в stages.go — вход переехал/переименован, обнови пин осознанно")
	}
	bodyC := clean[iFn:]
	type mark struct{ name, needle string }
	marks := []mark{
		{"stamp", "deployEpochStampFn(r)"},
		{"gate", "r.PostDeployGate("},
		{"clear", "r.ClearDeployEpoch()"},
		{"ridethrough-close", "r.RideThroughClose()"},
		{"osc-finally", "r.OscFinally()"},
	}
	prev := -2
	prevName := ""
	for _, m := range marks {
		i := strings.Index(bodyC, m.needle)
		if i < 0 {
			t.Fatalf("маркер %q (%s) не найден в коде тела runDeployStages (комментарии/литералы зачищены) — проводка переименована/сокрыта, обнови пин осознанно", m.name, m.needle)
		}
		if prev >= 0 && i <= prev {
			t.Fatalf("порядок хвоста нарушен: %s@%d идёт раньше/на месте %s@%d", m.name, i, prevName, prev)
		}
		prev, prevName = i, m.name
	}
	// A19: снятие — БЕЗУСЛОВНЫЙ вызов: до маркера в его строке только
	// whitespace. `defer` на os.Exit вердикт-пути не исполнится (штамп
	// протечёт до TTL), `if` — ветвит снятие по условию; оба превращают
	// clear-on-done в «снятие на потом».
	iClear := strings.Index(bodyC, "r.ClearDeployEpoch()")
	if ls := strings.LastIndex(bodyC[:iClear], "\n"); ls >= 0 {
		if pre := strings.TrimSpace(bodyC[ls+1 : iClear]); pre != "" {
			t.Fatalf("перед r.ClearDeployEpoch() в строке стоит %q — снятие обязано оставаться безусловным вызовом (ни defer, ни if — A19)", pre)
		}
	}
	// A27 (круг 13, усиление C18): проверяются ВСЕ вхождения снятия в
	// реальном коде — глубина открытых скобок от начала runDeployStages на
	// уровне каждого обязана быть 1 (тело функции). Блочная форма
	// `if cond {\n\tr.ClearDeployEpoch()\n}` оставляет строку вызова
	// чистой, но даёт глубину 2 — красна; деко-вхождение не спрячется за
	// «первым» (первое больше не единственный источник истины).
	for off := 0; ; {
		k := strings.Index(bodyC[off:], "r.ClearDeployEpoch()")
		if k < 0 {
			break
		}
		depth, dok := c17DepthAt(s, iFn, iFn+off+k)
		if !dok {
			t.Fatal("скобочный скан не добрался до вхождения маркера снятия — обнови пин осознанно (A27)")
		}
		if depth != 1 {
			t.Fatalf("вхождение r.ClearDeployEpoch()@+%d: глубина скобок %d, want 1 — снятие уехало в условный блок/замыкание (A27/C18: блочный if-обход красен)", off+k, depth)
		}
		off += k + 1
	}
	// снятие — до выноса вердикта (gateErr разбирается после ClearDeployEpoch)
	// и до первого os.Exit (вердикт-пути не переносят снятие «на потом»).
	if iGateErr := strings.Index(bodyC, "if gateErr != nil {"); iGateErr < 0 {
		t.Fatal("разбор gateErr не найден — форма выноса вердикта изменилась, обнови пин осознанно")
	} else if iGateErr < prev {
		// gateErr-разбор обязан стоять ПОСЛЕ osc-finally/clear — иначе вердикт
		// выносится до снятия штампа.
		t.Fatalf("gateErr-разбор@%d идёт до снятия/вердикт-хвоста@%d — clear-on-done нарушен", iGateErr, prev)
	}
	if iExit := strings.Index(bodyC, "os.Exit(1)"); iExit < 0 || iExit < prev {
		t.Fatalf("первый os.Exit(1)@%d обязан идти после снятия epoch и OscFinally@%d", iExit, prev)
	}
}

// c18CleanGo — length-preserving зачистка Go-исходника: комментарии
// (// …, /* … */) и содержимое строковых литералов ("…", `…`, '…') →
// пробелы (переводы строк сохраняются). Кавычки/решётки остаются на месте.
// Назначение (C18 P2-3): искать маркеры только в РЕАЛЬНОМ коде — декои в
// комментариях и шелл-литералах не дают ни индексов, ни ложной зелени.
// Локальная копия механики c17GoFuncSpan из internal/deploy (тестовый код
// через пакетные границы не импортируется).
func c18CleanGo(src string) string {
	var b []byte
	for j := 0; j < len(src); j++ {
		c := src[j]
		switch {
		case c == '/' && j+1 < len(src) && src[j+1] == '/':
			for j < len(src) && src[j] != '\n' {
				b = append(b, ' ')
				j++
			}
			if j < len(src) {
				b = append(b, '\n')
			}
		case c == '/' && j+1 < len(src) && src[j+1] == '*':
			b = append(b, ' ', ' ')
			j += 2
			for j+1 < len(src) && !(src[j] == '*' && src[j+1] == '/') {
				if src[j] == '\n' {
					b = append(b, '\n')
				} else {
					b = append(b, ' ')
				}
				j++
			}
			b = append(b, ' ', ' ')
			j++ // закрывающий '/'
		case c == '`':
			b = append(b, '`')
			j++
			for j < len(src) && src[j] != '`' {
				if src[j] == '\n' {
					b = append(b, '\n')
				} else {
					b = append(b, ' ')
				}
				j++
			}
			b = append(b, '`')
		case c == '"':
			b = append(b, '"')
			j++
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' {
					b = append(b, ' ')
					j++
					if j >= len(src) {
						break
					}
				}
				if src[j] == '\n' {
					b = append(b, '\n')
				} else {
					b = append(b, ' ')
				}
				j++
			}
			b = append(b, '"')
		case c == '\'':
			b = append(b, '\'')
			j++
			for j < len(src) && src[j] != '\'' {
				if src[j] == '\\' {
					b = append(b, ' ')
					j++
					if j >= len(src) {
						break
					}
				}
				b = append(b, ' ')
				j++
			}
			b = append(b, '\'')
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// c17DepthAt — глубина открытых фигурных скобок на индексе target, считая
// от src[i:] («func…»): 1 = непосредственно тело функции (A27). Скан
// пропускает // и /* */ комментарии, "строки", `raw` и 'руны' — «{»/«}»
// внутри шелл-литералов глубину не двигают. Дублирует c17BraceDepth из
// internal/deploy/wavee_c16_deploy_test.go (кросс-пакетный импорт тестового
// кода недоступен; копии сходится поведению, расхождение красит оба теста
// на одном и том же дереве).
func c17DepthAt(src string, i, target int) (int, bool) {
	depth, started := 0, false
	for j := i; j < target && j < len(src); j++ {
		c := src[j]
		switch {
		case c == '/' && j+1 < len(src) && src[j+1] == '/':
			for j < target && src[j] != '\n' {
				j++
			}
		case c == '/' && j+1 < len(src) && src[j+1] == '*':
			j += 2
			for j+1 < target && !(src[j] == '*' && src[j+1] == '/') {
				j++
			}
			j++
		case c == '`':
			j++
			for j < target && src[j] != '`' {
				j++
			}
		case c == '"', c == '\'':
			q := c
			j++
			for j < target && src[j] != q {
				if src[j] == '\\' {
					j++
				}
				j++
			}
		case c == '{':
			depth++
			started = true
		case c == '}':
			depth--
		}
	}
	if !started {
		return 0, false
	}
	return depth, true
}
