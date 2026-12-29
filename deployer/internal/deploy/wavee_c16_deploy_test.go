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
	"stepCoordination(",                  // RunSetup (W10 design F-3)
	"coordinationStep(",                  // RunRotate (круг 11 security P2-1)
	"setupCoordinationFn(",               // прямой шов (зеркало на будущих входах)
	"deployWindowRefusalFn(",             // deploy-choke (strict reinstall.window)
	"deployLeaseBusyFn(",                 // deploy-choke (purge-lease)
	"ReinstallWindowRefusal(",            // strict-гейт пары (вызовная форма, C19-2)
	"purgeWindowRefusal(",                // fail-closed гейт purge (вызовная форма, C19-2)
	"destroyDeployEpochRefusal(",         // гейт destroy
	"purgeDeployEpochRefusal(",           // гейт purge
	"RoutesRollbackCoordinationRefusal(", // гейт routes rollback (вызовная форма, C19-2)
}

// c16ExemptMarker — явная exemption-строка: вход без гейта обязан НОСИТЬ её
// при себе (иначе «забытый гейт» молча зелён — класс находки A15).
const c16ExemptMarker = "// coordination: exempt —"

// c18Scrub — length-preserving зачистка СОДЕРЖИМОГО строковых литералов
// ("…", `…`, '…' → пробелы; кавычки сохранены). Комментарии не трогает
// (для каталога они уже зачищены c17GoFuncSpan; композиция даёт code-only).
// Копия механики c18CleanGo из internal/deployer/stages_test.go (тестовый
// код через пакетные границы не импортируется).
func c18Scrub(src string) string {
	var b []byte
	for j := 0; j < len(src); j++ {
		c := src[j]
		switch {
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

// c16CoordinationCatalog — мутирующие входы, требующие координации
// (функции и методы; поиск по определению с receiver-формой). Слот wave-F
// embed закрыт в R16 D9 записью Files (payload embed после фазы 3 живёт в
// kgate/deployer); при появлении нового мутирующего входа запись
// добавляется ЭТИМ же коммитом (гейт exempt-или-шов ниже).
var c16CoordinationCatalog = []struct {
	fn  string // имя функции/метода-входа (определение ищется сканом)
	why string
}{
	{"RunSetup", "bootstrap/ревизия (мутирует учётку/канал/ключ)"},
	{"RunRotate", "ротация ключа учётки (мутирует kgate_authorized_keys)"},
	{"runDeployStages", "деплой/apply/rollback-ядро (мутирует ndm/файлы стека)"},
	{"Purge", "purge (снос состояния; гейты окна/lease/epoch)"},
	{"Destroy", "destroy (rm -rf /opt/etc/kgate + ndm-снос)"},
	{"Reinstall", "reinstall (overlap-окно ADR-0005)"},
	// R16 D9 (design P2-6): TODO(wave-F Phase 3) закрыт ЭТИМ актом — payload
	// embed после фазы 3 живёт в kgate/deployer (deploy_real.go:14 /
	// deploy_stub.go:12, go:embed), мутирующий вход-носитель — Files()
	// (upload Payload на роутер). Формат записи прежний: exempt-или-шов.
	{"Files", "embed-носитель: upload go:embed payload (payload.tgz/payload.embed.tgz) на роутер; только из-под choke'а runDeployStages (lease→window→epoch, deployer/stages.go:177-190), отдельным глаголом не открыт — exempt в теле Files"},
}

// c17GoFuncSpan — скобочный скан Go-исходника от индекса «func»: индекс
// сразу за закрытием тела + текст функции с зачищенными комментариями
// (длина байт-в-байт сохранена; строки/руны/raw-строки пропускаются
// целиком). Прежний срез Index("\n}") резался на «}» внутри raw-string
// (вакуум-грин A15-деликтов, круг 13 C17).
func c17GoFuncSpan(src string, i int) (end int, code string, ok bool) {
	var b []byte
	depth, started := 0, false
	for j := i; j < len(src); j++ {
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
			b = append(b, c)
			j++
			for j < len(src) && src[j] != '`' {
				b = append(b, src[j])
				j++
			}
			if j >= len(src) {
				return 0, "", false
			}
			b = append(b, '`')
		case c == '"':
			b = append(b, c)
			j++
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' {
					b = append(b, '\\')
					j++
					if j >= len(src) {
						break
					}
				}
				b = append(b, src[j])
				j++
			}
			if j >= len(src) {
				return 0, "", false
			}
			b = append(b, '"')
		case c == '\'':
			b = append(b, c)
			j++
			for j < len(src) && src[j] != '\'' {
				if src[j] == '\\' {
					b = append(b, '\\')
					j++
					if j >= len(src) {
						break
					}
				}
				b = append(b, src[j])
				j++
			}
			if j >= len(src) {
				return 0, "", false
			}
			b = append(b, '\'')
		case c == '{':
			depth++
			started = true
			b = append(b, c)
		case c == '}':
			depth--
			b = append(b, c)
			if started && depth == 0 {
				return j + 1, string(b), true
			}
		default:
			b = append(b, c)
		}
	}
	return 0, "", false
}

// c17BraceDepth — глубина открытых скобок на target (считаем от «func» в
// src[i:]): 1 = непосредственно тело функции, >1 = внутри блока if/func.
func c17BraceDepth(src string, i, target int) (int, bool) {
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

// TestCoordinationCatalog_C16 — класс «забытый гейт» (addendum A15,
// усиление C17): каждый мутирующий вход из каталога обязан либо вызывать
// координационный шов/гейт, либо нести явную exemption-строку с причиной.
// Скан по ОПРЕДЕЛЕНИЯМ (func с receiver-формой во всех отслеживаемых
// non-test .go); тело ограничивается скобочным сканером, seam-маркеры
// ищутся вне comment-сегментов (комментарий про гейт — не вызов),
// exemption ищется в исходном тексте (это комментарий). Пропажа/
// переименование входа — красит; floor каталога >=5 запрещает молчаливое
// ужатие списка.
func TestCoordinationCatalog_C16(t *testing.T) {
	if len(c16CoordinationCatalog) < 5 {
		t.Fatalf("каталог мутирующих входов ужался до %d (<5) — floor C17: записи удаляться молча не могут", len(c16CoordinationCatalog))
	}
	root := filepath.Join("..", "..", "..")
	var sources []string // путь + содержимое отслеживаемых non-test .go internal/**
	for _, rel := range c16TrackedFiles(t, "*.go") {
		// Волна F F3: деплой переехал в модуль kgate/deployer — оба дерева в скоупе.
		if !(strings.HasPrefix(rel, "internal/") || strings.HasPrefix(rel, "deployer/internal/")) || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, rel+"\x00"+string(raw))
	}
	for _, e := range c16CoordinationCatalog {
		sig := regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?` + regexp.QuoteMeta(e.fn) + `\(`)
		foundIn, rawBody, codeBody := "", "", ""
		for _, src := range sources {
			sep := strings.Index(src, "\x00")
			path, s := src[:sep], src[sep+1:]
			loc := sig.FindStringIndex(s)
			if loc == nil {
				continue
			}
			end, code, ok := c17GoFuncSpan(s, loc[0])
			if !ok {
				t.Fatalf("func %s в %s не закрыта корректно (скобочный скан) — обнови пин осознанно", e.fn, path)
			}
			foundIn, rawBody, codeBody = path, s[loc[0]:end], code
			break
		}
		if foundIn == "" {
			t.Fatalf("мутирующий вход %q (%s) не найден среди отслеживаемых internal/** non-test .go — переехал/переименован/удалён: каталог (и координация) требуют ревизии осознанно", e.fn, e.why)
		}
		// C18 P2-5 (круг 14): seam ищется по КОДУ БЕЗ СТРОК (c18Scrub —
		// комментарии уже пусты в codeBody, теперь гасятся и содержимые
		// литералов): `_ = "purgeWindowRefusal()"` в строковом литерале
		// больше не засчитывается как вызов. Exemption-маркер, наоборот,
		// обязан жить в комментарий-сегменте: присутствует в rawBody, но
		// отсутствует в codeBody (который без комментариев) — строковый
		// литерал с маркером не спасает.
		seam := ""
		codeOnly := c18Scrub(codeBody)
		for _, m := range c16CoordinationSeamMarkers {
			if strings.Contains(codeOnly, m) {
				seam = m
				break
			}
		}
		exemptInComment := strings.Contains(rawBody, c16ExemptMarker) && !strings.Contains(codeBody, c16ExemptMarker)
		if seam == "" && !exemptInComment {
			t.Fatalf("вход %s (%s) не вызывает координационный шов (в коде, не в литерале) и не несёт %q в комментарии — класс «забытый гейт» (A15/C18): либо прикрути гейт, либо подпиши exempt с причиной", e.fn, foundIn, c16ExemptMarker)
		}
	}
}

// ---- A17 (addendum круга 12; границы усилены в круге 14): ноль present-tense
// carrier-форм про main.go — ре-пин C18 (заголовок секции) ----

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
	root := filepath.Join("..", "..", "..")
	// Глаголы-претенденты, именные формы и EN-носители (круг 13 A26; круг 14
	// C18 P2-4: граница начала/конца строки, префикс-слэш, resides/lives/
	// carrier/holds/hosts/links/imports). Иллюстративная именная форма
	// (ре-пин C18) «носител… [main.go]» — тоже утверждение; составное
	// слово без хвостовой границы
	// не токен; дефисное начало («прод-шов») — токен.
	carrier := regexp.MustCompile(`(?mi)(?:^|[\s("»«'` + "`" + `\-,;:/*#])(` +
		strings.Join([]string{
			"носител[а-яё]*", "носит", "несёт", "несут", "живёт", "живет", "живут",
			"линкует", "импортирует", "вызывает", "печатает", "печатается",
			"подаёт", "подает", "используется", "замыкание", "замыкания", "замыканием",
			"шов", "швы", "шва", "стоит", "стоят", "рядом с", "вызывающий",
			// C18 P2-4: EN carrier-формы (plant «the mutation seam resides in
			// main.go», «main.go — carrier»).
			`\bresides?\b`, `\bliv(?:e|es)\b`, `\bcarrier\b`, `\bhold(?:s)?\b`, `\bhost(?:s)?\b`,
			`\blink(?:s|ed)?\b`, `\bimports?\b`,
		}, "|") + `)(?:$|[\s.,:!?)"'` + "`" + `/,;:\-—])`)
	// Маркеры прошлого/документированной конвенции. Круг 13 A21: present-state
	// лексемы («остается/остаётся», «не меняется», «был/была/было») из списка
	// УБРАНЫ — это перефраз мёртвого якоря, а не историчность: форма «шов
	// остаётся в main.go» обязана краснеть. Круг 14 C18 их случайно вернул
	// вместе с дефисными формами; круг 15 находка C19-1: «до[- ]?main» и
	// «до[- ]?cli-экстракции» УДАЛЕНЫ окончательно (escape вида «доходит до»
	// + координата мейна) — регресс-пруфа ниже. Сайтов, опирающихся на
	// удалённые альтернативы, в репозитории нет (grep сверен на акте C19).
	historical := regexp.MustCompile(`(?i)(раньше|прежн|до[- ]?F2|после[- ]?F2|до[- ]?волны|до[- ]?Phase|до[- ]?фазы|перенос|переез|переех|жил|ушли|висели|мёртв|мертв|ре-пин|смещ|заморожен|верен дате|состояние до|на момент|вышел из|убрана|убит|истор)`)
	norm := func(s string) string { return strings.Join(strings.Fields(strings.TrimSpace(s)), " ") }
	// allow — ПОЛНЫЕ trimmed-строки (круг 13 A21): подстрока-соседство больше
	// не экземпирует. Ключ собран конкатенацией, чтобы литерал не ловился
	// собственным Contains(line,"main."+"go").
	allow := map[string]bool{
		// true-факт сборки корня: root-мейн вызывает RegisterCommands (не шов).
		norm("// cli.NewRootCmd (main." + "go вызывает обязательно — иначе бинарь теряет"): true,
	}
	claimLine := func(line string) bool {
		if !strings.Contains(line, "main."+"go") {
			return false
		}
		if !carrier.MatchString(line) {
			return false
		}
		if historical.MatchString(line) {
			return false
		}
		return !allow[norm(line)]
	}
	// Регресс-пруфы C17 (прецедент A13 synthRow) — классификатор прямо:
	// обе дыры обхода (present-state маркер, allow-соседство) + именная форма.
	for _, synth := range []struct{ desc, line string }{
		{"A21: «остаётся» больше не историчность", "// c17mut-allowless: шов остаётся в main." + "go."},
		{"A26: именная форма носителя", "// c17mut-noun: носитель: main." + "go"},
		{"A21: allow-запись в одной строке с ложным claim не спасает",
			"// cli.NewRootCmd (main." + "go вызывает обязательно — иначе бинарь теряет" +
				" // плюс ложный: баннер печатается main." + "go всегда"},
		{"C18 P2-4: «//носител» без пробела (префикс-слэш)", "//носител: main." + "go"},
		{"C18 P2-4: col-0 в block-comment", "*носит шов в себе main." + "go"},
		{"C18 P2-4: EOL без хвостового пробела", "// носитель main." + "go"},
		{"C18 P2-4: EN resides", "// the mutation seam resides in main." + "go"},
		{"C18 P2-4: EN carrier", "// main." + "go — carrier of the deploy seam"},
		{"C19 P2-1: escape «до main» возвращён в список быть не может",
			"// вызов шва доходит до main." + "go"},
	} {
		if !claimLine(synth.line) {
			t.Fatalf("классификатор пропустил регресс «%s»: %q (C17 A21/A26)", synth.desc, synth.line)
		}
	}
	// Контроли: прошлое легально; легальная allow-строка экземпирована.
	if claimLine("// перенос из main." + "go, волна F Phase 2") {
		t.Fatal("классификатор поймал историчную форму — маркер-список сломан")
	}
	if claimLine("// cli.NewRootCmd (main." + "go вызывает обязательно — иначе бинарь теряет") {
		t.Fatal("легальная allow-строка не экземпирована — allow-матчинг сломан (A21)")
	}
	hits := 0
	allowUsed := map[string]bool{}
	for _, rel := range c16TrackedFiles(t, "*.go") {
		// Круг 13 (унификация с A20): скоуп — internal/**, корневые *.go и cmd/**.
		if !(strings.HasPrefix(rel, "internal/") || strings.HasPrefix(rel, "deployer/") || !strings.Contains(rel, "/") || strings.HasPrefix(rel, "cmd/")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			// P3 (круг 14): учёт расхода allow-карты — прецедент расходуемых
			// освобождений TestHeadPortability_C13.
			if strings.Contains(line, "main.go") && carrier.MatchString(line) && // ре-пин C18: self-строка
				// (счёт расхода allow, не claim).
				!historical.MatchString(line) && allow[norm(line)] {
				allowUsed[norm(line)] = true
			}
			if !claimLine(line) {
				continue
			}
			hits++
			t.Errorf("%s:%d: present-tense утверждение-носительство про main.go без ре-пина (класс F2-свипа, A17) — назови фактический пакет (internal/deployer|internal/cli) или подпиши историчность: %.140q", rel, i+1, strings.TrimSpace(line))
		}
	}
	if hits != 0 {
		t.Fatalf("недобитых утверждений-носительства про main.go: %d — свип F2 incomplete (A17, ре-пин C18)", hits)
	}
	for k := range allow {
		if !allowUsed[k] {
			t.Errorf("allow-запись свипа более не расходуется (%.80q…) — сайт переписан/переехал, убери экземпцию осознанно (C18 P3)", k)
		}
	}
}
