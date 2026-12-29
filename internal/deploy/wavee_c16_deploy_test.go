package deploy

// wavee_c16_deploy_test.go — нога C16 (круг 12, синтез ТехЛида по находкам
// каскада CR-053): пин-дыра круга 11 (QA M1a) — гейт RunRotate вызывался,
// журнал писался, а проглот ошибки на call-site (`return cerr` удалён)
// оставался зелёным: прямой шаг-тест TestRotateEntryCoordination_C15 меряет
// coordinationStep, не проводку. Здесь — e2e через живые фикстуры входов
// (ротация — rotateFixture; setup — минимальный клиент-путь) + зеркальная
// дыра RunSetup (нет ни wiring-пина, ни e2e — база C14) + ассерт состава/
// позиции координационного шага в плане журнала RunSetup (мутант M8).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"kgate/internal/model"
)

// refusalShovErr — текст тест-шва: узнаваемый маркер «отказ отдал ГЕЙТ, а
// не последующий шаг». Дрейф формулировки прохода (A12) его не ломает:
// шов подменяет весь verdict.
const refusalShovErr = "тест-шов C16: живое окно reinstall — параллель доказана"

// planNames — разбор напечатанного плана журнала («=== kgate setup: план
// шагов ===» + нумерованные строки до пустой строки). Позиции 1-based в
// срезе 0-based.
func planNames(t *testing.T, out string) []string {
	t.Helper()
	i := strings.Index(out, "=== kgate setup: план шагов ===")
	if i < 0 {
		t.Fatalf("план журнала не напечатан:\n%s", out)
	}
	var names []string
	for _, l := range strings.Split(out[i:], "\n")[1:] {
		l = strings.TrimRight(l, " \t")
		if l == "" {
			break
		}
		j := strings.Index(l, ". ")
		if j <= 0 {
			t.Fatalf("строка плана не в формате «N. имя»: %q", l)
		}
		names = append(names, strings.TrimSpace(l[j+2:]))
	}
	return names
}

// TestRotateCoordinationRefusalE2E_C16 — [P1, находка QA M1a] проглот
// ошибки на call-site RunRotate: мутант «гейт вызывается, журнал пишется,
// return cerr удалён» обязан краснеть ЗДЕСЬ (в C15-шаге-тесте он жил
// зелёным). Е2е через rotateFixture: отказ шва → RunRotate вернул ошибку
// гейта наружу, журнал назвал останов, в реестре мутационных событий
// (rot-stagein/rot-swapout) — ноль; пароль/транспорт не тронуты.
func TestRotateCoordinationRefusalE2E_C16(t *testing.T) {
	saved := setupCoordinationFn
	defer func() { setupCoordinationFn = saved }()
	setupCoordinationFn = func(*model.Config) error { return fmt.Errorf(refusalShovErr) }

	f := newRotateFixture(t)
	pwCalled := 0
	out, err := f.run(t, SetupOptions{PasswordFn: func() ([]byte, error) {
		pwCalled++
		return []byte("sim-pass"), nil
	}})

	// 1. отказ отдан наружу (проглот = err==nil или чужая ошибка далее по флоу).
	if err == nil || !strings.Contains(err.Error(), "тест-шов C16") {
		t.Fatalf("RunRotate не отдал отказ координационного гейта наружу (класс M1a: `return cerr` удалён на call-site): %v\nжурнал:\n%s", err, out)
	}
	// 2. ноль мутационных событий роутера.
	for _, e := range f.rr.events {
		if e == "rot-stagein" || e == "rot-swapout" {
			t.Fatalf("под отказом гейта выпущена мутация канала %q (реестр: %v) — останов обязан стоять ДО первой мутации", e, f.rr.events)
		}
	}
	// 3. журнал назвал останов и шаг (гейт исполнен, а не проглочен тихо).
	if !strings.Contains(out, "rotate остановлен ДО генерации пары") {
		t.Fatalf("журнал ротации не назвал останов до генерации пары:\n%s", out)
	}
	if !strings.Contains(out, setupCoordinationStepName) {
		t.Fatalf("журнал ротации не зафиксировал шаг координации:\n%s", out)
	}
	// 4. мутационная механика дальше гейта не запущена (пароль не спрашивался).
	if pwCalled != 0 {
		t.Fatalf("под отказом гейта спрашивался админ-пароль (вызовов %d) — флоу продолжился после отказа", pwCalled)
	}
}

// TestSetupCoordinationRefusalE2E_C16 — [P1-класс, зеркальная дыра RunSetup
// (база C14: не было ни e2e, ни wiring-пина)] тот же класс M1a на входе
// RunSetup: отказ шва обязан доехать наружу ДО preflight/bootstrap. Фикстура
// минимальная (клиент-путь, мёртвый транспорт): если `return cerr` удалён,
// флоу доезжает до preflight и наружу идёт ЧУЖАЯ ошибка («preflight: ...») —
// маркер шва в err отличает одно от другого. Состав/позиция плана журнала
// (находка M8: строка setup.go:263 удалена — набор зелёным) запинена здесь
// же по напечатанному плану.
func TestSetupCoordinationRefusalE2E_C16(t *testing.T) {
	saved := setupCoordinationFn
	defer func() { setupCoordinationFn = saved }()
	setupCoordinationFn = func(*model.Config) error { return fmt.Errorf(refusalShovErr) }

	home := testHomeEnv(t)
	dead := closedPort(t)
	cfgPath := filepath.Join(home, ".kgate", "kgate.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, ".kgate", "id_ed25519")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("host: 127.0.0.1\nssh_port: %d\nssh_key: %s\n", dead, keyPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	deployCalls, pwCalled := 0, 0
	var buf strings.Builder
	err := RunSetup(SetupOptions{
		PathOverride: "client",
		ConfigPath:   cfgPath,
		ExistsFn:     func(string) bool { return false },
		PasswordFn: func() ([]byte, error) {
			pwCalled++
			return []byte("sim-pass"), nil
		},
		PromptConfirm: autoConfirm(),
		DeployFn: func(*model.Config, func(string) error) error {
			deployCalls++
			return nil
		},
		PingFn: func(*model.Config) bool { return false },
		Out:    &buf,
	})
	out := buf.String()

	// 1. отказ гейта — наружу, а не проглочен (мутант отдаёт preflight-ошибку).
	if err == nil || !strings.Contains(err.Error(), "тест-шов C16") {
		t.Fatalf("RunSetup не отдал отказ координационного гейта наружу (класс M1a): %v\nжурнал:\n%s", err, out)
	}
	// 2. останов назван в журнале.
	if !strings.Contains(out, "setup остановлен ДО bootstrap/ревизии") {
		t.Fatalf("журнал setup не назвал останов до bootstrap/ревизии:\n%s", out)
	}
	// 3. мутаций нет: ни пароля, ни deploy, ни генерации ключа за гейтом.
	if pwCalled != 0 || deployCalls != 0 {
		t.Fatalf("под отказом гейта флоу продолжился (password=%d deploy=%d)", pwCalled, deployCalls)
	}
	if _, kerr := os.Stat(keyPath); kerr == nil {
		t.Fatalf("под отказом гейта сгенерирован ssh-ключ %s — мутация до остановки", keyPath)
	}

	// 4. A2 (мутант M8 — удаление строки плана setupCoordinationStepName из
	// names RunSetup): план обязан НАЗЫВАТЬ координационный шаг строго
	// между «целью» и preflight. Прецедент — часть 3 TestRotateEntryCoordination_C15
	// для rotateStepNames.
	names := planNames(t, out)
	if len(names) < 3 {
		t.Fatalf("план журнала слишком короткий (%v) — структура names изменилась, обнови пин осознанно", names)
	}
	iT, iC, iP := -1, -1, -1
	for i, n := range names {
		switch n {
		case "цель: адрес роутера / локальный конфиг":
			iT = i
		case setupCoordinationStepName:
			if iC >= 0 {
				t.Fatalf("координационный шаг в плане дважды: %v", names)
			}
			iC = i
		case "preflight транспорта (:22 firmware / :222 Entware)":
			iP = i
		}
	}
	if iT != 0 || iC != 1 || iP != 2 {
		t.Fatalf("план RunSetup: координация обязана стоять строго между целью (0) и preflight (2), got target@%d coord@%d preflight@%d: %v", iT, iC, iP, names)
	}
}

// TestSetupGateWiring_C16 — wiring-пин RunSetup (дыра круга 11: такой пин
// был только у RunRotate): по исходнику setup.go гейт обязан вызываться
// после resolveTarget и ДО stepPreflight (bootstrap/ревизия живут ниже
// preflight). Плюс скоуп-пин состава names-литерала (прецедент M8 — та же
// строка, удалённая из literal, краснит и здесь, независимо от e2e).
func TestSetupGateWiring_C16(t *testing.T) {
	raw, err := os.ReadFile("setup.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	iBody := strings.Index(body, "func RunSetup(o SetupOptions) error {")
	if iBody < 0 {
		t.Fatalf("сигнатура `func RunSetup(o SetupOptions) error {` не найдена в setup.go — проводка переехала/переименована, обнови пин осознанно (маркер не найден, а не порядок нарушен)")
	}
	fn := body[iBody:]
	iResolve := strings.Index(fn, "s.resolveTarget()")
	iGate := strings.Index(fn, "s.stepCoordination()")
	iPre := strings.Index(fn, "s.stepPreflight()")
	if iResolve < 0 || iGate < 0 || iPre < 0 {
		t.Fatalf("маркеры проводки RunSetup не найдены (resolve=%d gate=%d preflight=%d) — перенос/переименование, обнови пин осознанно", iResolve, iGate, iPre)
	}
	if !(iResolve < iGate && iGate < iPre) {
		t.Errorf("гейт координации обязан идти после resolveTarget и ДО preflight/bootstrap: resolve@%d gate@%d preflight@%d", iResolve, iGate, iPre)
	}

	// names-литерал: координационный шаг стоит в самом literal плана, строго
	// между маркерами «цель» и «preflight» (M8-мутант: строка удалена → red).
	iNames := strings.Index(body, "names := []string{")
	if iNames < 0 {
		t.Fatal("литерал `names := []string{` в RunSetup не найден — план журнала переехал, обнови пин осознанно")
	}
	iEnd := strings.Index(body[iNames:], "\n\t}")
	if iEnd < 0 {
		t.Fatal("литерал names не закрыт в ожидаемой форме — обнови пин осознанно")
	}
	block := body[iNames : iNames+iEnd]
	iLitTarget := strings.Index(block, `"цель: адрес роутера / локальный конфиг",`)
	iLitCoord := strings.Index(block, "setupCoordinationStepName,")
	iLitPre := strings.Index(block, `"preflight транспорта (:22 firmware / :222 Entware)",`)
	if iLitTarget < 0 || iLitCoord < 0 || iLitPre < 0 {
		t.Fatalf("names-литерал потерял маркер шага (target=%d coord=%d preflight=%d) — план журнала больше не называет координацию или пересобран; обнови пин осознанно (прецедент M8)", iLitTarget, iLitCoord, iLitPre)
	}
	if !(iLitTarget < iLitCoord && iLitCoord < iLitPre) {
		t.Errorf("names-литерал: координация обязана стоять между целью и preflight: target@%d coord@%d preflight@%d", iLitTarget, iLitCoord, iLitPre)
	}
}

// ---- A15 (addendum круга 12): каталог мутирующих входов ↔ координация ----

// c16CoordinationSeamMarkers — узнаваемые вызовы координационного шва/гейта
// (символ-уровень, не строки-прозы: устойчиво к переезду тела в Phase 3).
var c16CoordinationSeamMarkers = []string{
	"stepCoordination(",                 // RunSetup (W10 design F-3)
	"coordinationStep(",                 // RunRotate (круг 11 security P2-1)
	"setupCoordinationFn(",              // прямой шов (зеркало на будущих входах)
	"deployWindowRefusalFn(",            // deploy-choke (strict reinstall.window)
	"deployLeaseBusyFn(",                // deploy-choke (purge-lease)
	"ReinstallWindowRefusal",            // strict-гейт пары
	"purgeWindowRefusal",                // fail-closed гейт purge
	"destroyDeployEpochRefusal(",        // гейт destroy
	"purgeDeployEpochRefusal(",          // гейт purge
	"RoutesRollbackCoordinationRefusal", // гейт routes rollback
}

// c16ExemptMarker — явная exemption-строка: вход без гейта обязан НОСИТЬ её
// при себе (иначе «забытый гейт» молча зелён — класс находки A15).
const c16ExemptMarker = "// coordination: exempt —"

// c16CoordinationCatalog — мутирующие входы, требующие координации. Третий
// слот — wave-F embed (router-бинарь без деплой-семьи после фаз 3–5): при
// появлении нового мутирующего входа каталог расширяется ЭТИМ же коммитом.
var c16CoordinationCatalog = []struct {
	fn string // имя функции-входа (определение ищется сканом)
}{
	{"RunSetup"},        // bootstrap/ревизия (мутирует учётку/канал/ключ)
	{"RunRotate"},       // ротация ключа учётки (мутирует kgate_authorized_keys)
	{"runDeployStages"}, // деплой/apply/rollback-ядро (мутирует ndm/файлы стека)
	// TODO(wave-F Phase 3): embed-носитель роутер-бинаря — слот третьего
	// мутирующего входа; при открытии — запись в каталог + гейт exempt-или-шов.
}

// TestCoordinationCatalog_C16 — класс «забытый гейт» (addendum A15): каждый
// мутирующий вход из каталога обязан либо вызывать координационный шов,
// либо нести явную exemption-строку с причиной. Скан по ОПРЕДЕЛЕНИЯМ (func
// NAME( ищется во всех отслеживаемых non-test .go, тело вырезается до
// закрытия на нулевом столбце) — переезд тела в другой пакет (ADR-0006
// Phase 3) не ломает пин; пропажа/переименование входа — красит.
func TestCoordinationCatalog_C16(t *testing.T) {
	root := filepath.Join("..", "..")
	var sources []string // путь + содержимое отслеживаемых non-test .go internal/**
	for _, rel := range c16TrackedFiles(t, "*.go") {
		if !strings.HasPrefix(rel, "internal/") || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, rel+"\x00"+string(raw))
	}
	for _, e := range c16CoordinationCatalog {
		var foundIn string
		var body string
		for _, src := range sources {
			sep := strings.Index(src, "\x00")
			path, s := src[:sep], src[sep+1:]
			i := strings.Index(s, "func "+e.fn+"(")
			if i < 0 {
				continue
			}
			rest := s[i:]
			j := strings.Index(rest, "\n}") // тело до закрытия функции на нулевом столбце
			if j < 0 {
				t.Fatalf("func %s в %s не закрыта в ожидаемой форме — обнови скан осознанно", e.fn, path)
			}
			foundIn, body = path, rest[:j+2]
			break
		}
		if foundIn == "" {
			t.Fatalf("мутирующий вход %q не найден среди отслеживаемых internal/** non-test .go — переехал/переименован/удалён: каталог (и координация) требуют ревизии осознанно", e.fn)
		}
		seam := ""
		for _, m := range c16CoordinationSeamMarkers {
			if strings.Contains(body, m) {
				seam = m
				break
			}
		}
		if seam == "" && !strings.Contains(body, c16ExemptMarker) {
			t.Fatalf("вход %s (%s) не вызывает координационный шов и не несёт %q — класс «забытый гейт» (A15): либо прикрути гейт, либо подпиши exempt с причиной", e.fn, foundIn, c16ExemptMarker)
		}
	}
}

// ---- A17 (addendum круга 12): ноль present-tense main.go-носителя ----

// TestMainGoCarrierSweep_C16 — недобитый свип F2 (addendum A17). Ловит
// строки, претендующие, будто в НАСТОЯЩЕМ времени мутирующий шов/глагол/
// баннер размещён в корневом мейне (present-tense carrier-claim): после
// волны F Phase 2 такие утверждения — иллюстративный класс мёртвых якорей
// (ср. requirements:128 про до-F2-якорь «единый …» строки 22). Фактические
// носители — internal/deployer и internal/cli. Прошлые утверждения
// (перенос/переезд/«раньше жил»/ре-пин-пометки) легальны; истинные present-
// факты сборки корня (main собирает root из cli+deployer; embed держится в
// мейне до фазы 3) — в allow-списке ниже. Гейт сканирует отслеживаемые .go
// под internal/, тесты включены: тестовый комментарий — тот же дрейф-класс.
// Замечание приёмки C16b: до коммита 50b391f этот файл был untracked и не
// попадал в ls-files-скоуп собственной проверки (тот же A5-класс слепоты,
// зеркально); после коммита гейт видит и свой докстринг — текст здесь
// намеренно без carrier-форм.
func TestMainGoCarrierSweep_C16(t *testing.T) {
	root := filepath.Join("..", "..")
	// Глаголы-претенденты с пробельной границей (носитель/носитЕЛЬ не ловится).
	carrier := regexp.MustCompile(`(?i)[\s("»'` + "`](" +
		strings.Join([]string{
			"носит", "несёт", "несут", "живёт", "живет", "живут", "линкует",
			"импортирует", "вызывает", "печатает", "печатается", "подаёт", "подает",
			"используется", "замыкание", "замыкания", "замыканием", "шов", "швы", "шва",
			"стоит", "стоят", "рядом с", "вызывающий",
		}, "|") + `)[\s.,:!?)"'` + "`]")
	historical := regexp.MustCompile(`(?i)(раньше|прежн|до F2|после F2|после волны F|после экстракции|до волны|до Phase|до фазы|до main|до cli-экстракции|перенос|переез|переех|жил |жили |ушли|висели|заморожен|не меняется|остается|остаётся|истор|был |была |было |смещ|ре-пин|мёртв|мертв|верен дате|состояние до|на момент|не менялся|вышел из|убрана|убит|ушла|переезда)`)
	allow := []string{
		"main.go собирает корень",      // true: main собирает root (cli+deployer)
		"main.go обязан передать",      // true: embed-байты передаёт main до фазы 3
		"main.go embed",                // true: локация payload-эмбеда
		"main.go вызывает обязательно", // true: root-мейн зовёт NewRootCmd/RegisterCommands
	}
	hits := 0
	for _, rel := range c16TrackedFiles(t, "*.go") {
		if !strings.HasPrefix(rel, "internal/") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, "main.go") {
				continue
			}
			if !carrier.MatchString(line) {
				continue
			}
			if historical.MatchString(line) {
				continue
			}
			skip := false
			for _, a := range allow {
				if strings.Contains(line, a) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			hits++
			t.Errorf("%s:%d: present-tense «main.go-носитель» без ре-пина (класс F2-свипа, A17) — назови фактический носитель (internal/deployer|internal/cli) или подпиши историчность: %.140q", rel, i+1, strings.TrimSpace(line))
		}
	}
	if hits != 0 {
		t.Fatalf("недобитых present-tense main.go-носителей: %d — свип F2 incomplete (A17)", hits)
	}
}
