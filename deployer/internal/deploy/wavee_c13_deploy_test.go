package deploy

// wavee_c13_deploy_test.go — каскад-Е фикс-волна колесо-9 (нога C13-code).
// Карта id брифа колеса-9 (TL-верифицированные находки design/security ног):
//   п.1 [W9 design P2-3]: opkg-шаг Files() под СВОИМ бюджетом opkgStepBudget
//     (единственный легитимно долгоживущий не-PTY шаг вне ndm-контура —
//     WAN-зависимый update/install); seam stepBudget→runWithBudget, floor
//     stepExecBudget его не касается.
//   п.2 [W9 security P3-1]: Go-зеркало loud — write-клетки enginePinStep
//     (pinWriteFirst/pinWriteSame) при неизмеренной sha живого движка
//     печатают warn в стиле ipk write-ветки (build-ipk.sh), НЕ гром-keep;
//     множество pin-write loud-строк enginePinScript↔postinst не затронут
//     (step-контур, гейт parity TestBuildIpk_EvidenceParity_C9 жив).
//   п.3 [W9 security P3-2]: compile-time assert optional-швов sshRunner
//     (runWithBudget/discardTransport) — молча деградирующий ndmCall
//     ловится сборкой, не полем (сам assert — deploy.go).
//   п.4 [W9 design P3-3]: роутерный shell пакета — только `head -n N`
//     (head -N obsolescent; сайты-долги KGATE/P15 закрыты, скоуп перечисления
//     в engine_pin.go сокращён до оставшегося examples/ndm-commands.sh).
//   п.5 [W9 security P3-5]: взаимный гейт purge↔deploy.epoch — живой штамп
//     деплоя отказывает purge ДО фаз (fail-closed, форма purgeWindowRefusal;
//     протухший/мусорный/снятый clear-on-done — проходит).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/engineguard"
	"kgate/internal/model"
)

// c16TrackedFiles — ЕДИНЫЙ скоуп статических пинов (круг 12 C16 A5;
// объединение со «свежими» файлами — круг 13 C17 A24): ОТСЛЕЖИВАЕМЫЕ git-
// файлы + untracked-неигнорируемые (`--others --exclude-standard`).
// Прежний WalkDir от корня ловил СОСЕДНИЕ git-worktrees под wt/ (на этой
// машине — 52 копии hostRecordRE) и gitignored артефакты (lab/work, dist/,
// build/, local/): ложнокрасный из main-checkout при зелёном изолированном
// worktree. Чистый ls-files (только tracked) дал зеркальную слепоту — урок
// C16b: гейт не видел СОБСТВЕННЫЙ свежий тест-файл до коммита и рапортовал
// ложное «зелено». A5-защита при этом сохраняется ignore-механикой: wt/
// игнорируется (.gitignore), вложенные worktree-дерева — тоже.
// N-git окружение (ре-пин волны F F3b; скоуп и режимы отказов поправлены
// R16 A1/A3): кластерный pretag = `git archive` БЕЗ .git, где прежний
// fail-loud красил все consumer-пины (exit 128). Область эквивалентности —
// git-archive-дерево: в нём лежат ровно отслеживаемые+неигнорируемые файлы
// (git archive выкидывает и ignored, и служебные слоты), поэтому полный
// файловый обход с тем же паттерн-матчинг даёт то же множество (проверка
// R16: comm ls-files↔walk на *.go+*.sh пуст, 397=397). Это НЕ ослабление:
// фолбэк анонсируется громко (t.Logf), анти-вакуум (пустой список =
// красный) сохранён, и в git-окружении поведение побайтно прежнее.
// A1/R16: обход отсекает служебные каталоги (.git/wt/vendor/node_modules/
// build/dist/local) ТОЛЬКО на первом уровне от root. Прежняя резка по имени
// на любой глубине выкидывала source-носители: tracked
// internal/build/version.go выпадал из не-git скоупа молча (plant R16 A1:
// нарушение в нём → non-git зелёный / git красный). Граница честности: в
// ГРЯЗНОЙ копии (cp -a, не архив) ignored-деревья глубже первого уровня
// (класс lab/work) попадают в скоуп лишним материалом — consumer-ассерты
// (known-состав/floor) красят такой рассинх с направлением, побайтовая
// эквивалентность ls-files гарантирована только для archive-окружения.
// A3/R16: режимы отказов разнесены — git нечитаем целиком (вне checkout) =
// легитимный fallback; ЧАСТИЧНЫЙ сбой ls-files (одна нога читается, другая
// нет) = отдельный красный с своей причиной (это не F3b-окружение, молча
// прятать его под fallback нельзя); ошибка самого обхода = третий текст.
func c16TrackedFiles(t *testing.T, patterns ...string) []string {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	run := func(extra ...string) ([]byte, error) {
		args := append([]string{"-C", root, "ls-files", "-z"}, extra...)
		args = append(args, patterns...)
		return exec.Command("git", args...).Output()
	}
	seen := map[string]bool{}
	var files []string
	add := func(out []byte) {
		for _, f := range strings.Split(string(out), "\x00") {
			if f != "" && !seen[f] {
				seen[f] = true
				files = append(files, f)
			}
		}
	}
	tracked, terr := run()
	others, oerr := run("--others", "--exclude-standard")
	fallback := false
	switch {
	case terr == nil && oerr == nil:
		add(tracked)
		add(others)
	case terr != nil && oerr != nil:
		// Оба вызова нечитаемы — окружение без git-checkout (git-archive
		// pretag / git отсутствует): легитимный F3b-фолбэк.
		fallback = true
		t.Logf("c16TrackedFiles: git нечитаем (оба ls-files: tracked=%v; others=%v) — дерево вне git-checkout (F3b), файловый обход %s; область эквивалентности — git-archive-дерево (см. docstring)", terr, oerr, root)
	default:
		// Одна нога читается — это НЕ archive-окружение; частичный сбой
		// git обязан быть назван своей строкой, а не спрятан под
		// «вне checkout» или «скоуп пуст» (A3/R16).
		t.Fatalf("частичный сбой git ls-files (tracked err=%v, --others err=%v): индекс/дерево частично читаемы — это НЕ окружение git-archive (там нечитаемы ОБА вызова); почини git-окружение, молча заменять его файловым обходом нельзя", terr, oerr)
	}
	if fallback {
		if werr := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// A1/R16: исключения якорятся к depth-1 от root.
				if p == root {
					return nil
				}
				top, trerr := filepath.Rel(root, p)
				if trerr != nil {
					return trerr
				}
				if !strings.ContainsRune(top, os.PathSeparator) {
					switch d.Name() {
					case ".git", "wt", "vendor", "node_modules", "build", "dist", "local":
						return filepath.SkipDir
					}
				}
				return nil
			}
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(rel)
			for _, pat := range patterns {
				m := false
				if strings.Contains(pat, "/") {
					m, _ = filepath.Match(pat, rel)
					if !m && !strings.ContainsAny(pat, "*?[") {
						m = rel == pat
					}
				} else {
					m, _ = filepath.Match(pat, filepath.Base(rel))
				}
				if m {
					if !seen[rel] {
						seen[rel] = true
						files = append(files, rel)
					}
					break
				}
			}
			return nil
		}); werr != nil {
			t.Fatalf("файловый обход (вне git) не смог пройти дерево: %v — это сбой чтения, а не «скоуп пуст»/частичный сбой git", werr)
		}
	}
	if len(files) == 0 {
		if fallback {
			t.Fatalf("скоуп пуст: файловый обход (вне git) не дал ни одного файла по паттернам %v — checkout пуст или паттерны разъехались, обнови скоуп осознанно", patterns)
		}
		t.Fatalf("скоуп пуст: git ls-files (tracked+others) не дал ни одного файла по паттернам %v — паттерны разъехались, обнови скоуп осознанно", patterns)
	}
	return files
}

// ---- п.1: opkg-шаг под своим бюджетом ----

// c13BudgetProbe — транспорт-зонд stepBudget: пишет каждый budget из
// runWithBudget; прямой run (путь floor) — регресс-сигнал.
type c13BudgetProbe struct {
	mu      sync.Mutex
	budgets []time.Duration
	runs    int
}

func (p *c13BudgetProbe) run(string) (string, error) {
	p.mu.Lock()
	p.runs++
	p.mu.Unlock()
	return "", nil
}
func (p *c13BudgetProbe) ptyRun(string) (string, error) { return "", nil }
func (p *c13BudgetProbe) upload([]byte, string) error   { return nil }
func (p *c13BudgetProbe) runWithBudget(_ string, b time.Duration) (string, error) {
	p.mu.Lock()
	p.budgets = append(p.budgets, b)
	p.mu.Unlock()
	return "", nil
}

// TestOpkgStepBudget_C13 — поведенческий пин seam'а (W9 design P2-3):
// opkg-шаг доезжает до транспорта с opkgStepBudget, а НЕ с floor'ом
// stepExecBudget (прежде — единственный не-PTY долгожив на floor 300s:
// 3G/satellite update/install краснели штатно). Floor на время теста ставится
// ЗАВЕДОМО меньше бюджета — если бы шаг шёл через run/floor, ассерт поймал бы
// это и по журналу (run-вызов), и по значению.
func TestOpkgStepBudget_C13(t *testing.T) {
	p := &c13BudgetProbe{}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	r.ssh = p
	setBudgetSeams(t, 1*time.Millisecond, 30*time.Second) // floor мал: «дёргается/не дёргается» различим

	r.opkgDepsStep()

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.budgets) != 1 {
		t.Fatalf("opkg-шаг пошёл не единственным runWithBudget-вызовом: budgets=%v runs=%d", p.budgets, p.runs)
	}
	if p.budgets[0] != opkgStepBudget {
		t.Fatalf("opkg-шаг вызван с бюджетом %v, want opkgStepBudget %v (без своего бюджета шаг снова под floor — регресс W9 P2-3)", p.budgets[0], opkgStepBudget)
	}
	if p.runs != 0 {
		t.Fatalf("opkg-шаг тронул безбюджетный путь (run/floor): runs=%d", p.runs)
	}
	// бюджет обязан покрывать «штатные минуты» WAN-ветки: 1800s = 30 мин
	// (комментарий opkgStepBudget); ассерт от значения, не от литерала.
	if opkgStepBudget < 1500*time.Second || opkgStepBudget > 86400*time.Second {
		t.Fatalf("opkgStepBudget %v вне обоснованного коридора (десятки минут, но не больше клампа env-ручки)", opkgStepBudget)
	}
	// dry — ноль обращений транспорта (семантика step сохранена делегированием).
	dry := New(c, true)
	dp := &c13BudgetProbe{}
	dry.ssh = dp
	dry.opkgDepsStep()
	dp.mu.Lock()
	defer dp.mu.Unlock()
	if dp.runs != 0 || len(dp.budgets) != 0 {
		t.Fatal("dry-run opkg-шага контактировал с транспортом")
	}
}

// TestOpkgDepsScriptForm_C13 — форматный пин: скрипт извлечён в константу
// (пиннуется точкой истины), head — portable-форма, budget-шов не «съел»
// содержимое.
func TestOpkgDepsScriptForm_C13(t *testing.T) {
	for _, want := range []string{"opkg update", "opkg list-installed", "opkg install", `head -n 2`} {
		if !strings.Contains(opkgDepsScript, want) {
			t.Fatalf("opkgDepsScript потеряла %q:\n%s", want, opkgDepsScript)
		}
	}
	if strings.Contains(opkgDepsScript, "head -2") {
		t.Fatal("opkg-скрипт остался на obsolescent head -2 (W9 P3-3)")
	}
}

// TestStepBudgetFallbackFake_C13 — фик транспорта без runWithBudget
// (fakeTransport — консьюеры Files()/ndm-тестов) получает plain run: шов
// stepBudget не обязан знать про бюджет (паттерн ndmCall), иначе все
// существующие Files()-пины покраснели бы на голом type-assert'е.
func TestStepBudgetFallbackFake_C13(t *testing.T) {
	tr := &fakeTransport{}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	r.ssh = tr
	r.stepBudget("fallback", "echo x", 123*time.Second)
	if !ranScriptContaining(tr, "echo x") {
		t.Fatalf("фик без runWithBudget не получил plain-run фоллбек: %v", tr.scripts)
	}
}

// ---- п.3: compile-time assert ----

// TestSshRunnerSeamAssertPresent_C13 — страховка от удаления assert'а:
// compile-time пин optional-швов обязан стоять в deploy.go рядом с ndmCall
// (сам факт соответствия проверяет компилятор; здесь — факт наличия
// строки-гейда, чтобы «оптимизатор» не снял его как «мёртвый код»).
// Форма правлена волной C14 (W10 quality П2-2): анонимный литерал заменён
// именованным budgetTransport — ассерт обязан ссылаться на НЁГО (полный
// контур), иначе молча вернутся «половинчатые» type-assert'ы; факт
// наличия строки-гейда пинится как прежде.
func TestSshRunnerSeamAssertPresent_C13(t *testing.T) {
	src, err := os.ReadFile("deploy.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		"type budgetTransport interface {",
		"runWithBudget(script string, budget time.Duration) (string, error)",
		"discardTransport()",
		"var _ budgetTransport = (*sshRunner)(nil)",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("deploy.go потеряла фрагмент compile-time assert (%q) — W9 security P3-2 / W10 П2-2", want)
		}
	}
	if strings.Contains(s, "} = (*sshRunner)(nil)") {
		t.Fatal("deploy.go вернулась к анонимному литералу assert'а — именованный шов budgetTransport (W10 П2-2) обойдён")
	}
}

// ---- п.2: Go-зеркало loud write-клеток при неизмеренной sha ----

// c13RunPinStep — enginePinStep на подменённом Payload с заданной формой
// пробы; возвращает консоль и журнал скриптов транспорта.
func c13RunPinStep(t *testing.T, engineBody []byte, pinLine, verLine, shaLine string) (string, []string) {
	t.Helper()
	old := Payload
	Payload = buildTestPayload(t, engineBody)
	t.Cleanup(func() { Payload = old })

	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			return c5ProbeRender(t, script, pinLine, verLine, shaLine), nil
		}
		return "", nil
	}
	out := captureStdout(t, func() { r.enginePinStep() })
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return out, append([]string(nil), tr.scripts...)
}

// TestEnginePinStep_UnmeasuredWriteCellsLoud_C13 — W9 security P3-1: обе
// write-клетки при неизмеренной sha живого движка ГРОМКИ в консоли
// (зеркало ipk write-ветки build-ipk.sh: стиль, причины, «сверь руками»);
// измеренная write-клетка — тише (нет шума на штатном круге); pinKeep
// неизмеренной ветки говорит СВОЮ форму (keep), без дубля write-строки.
func TestEnginePinStep_UnmeasuredWriteCellsLoud_C13(t *testing.T) {
	body := []byte("c13-engine")
	sha := wantEngineSHA(body)
	const loud = "sha живого движка не замерена"

	// (а) pinWriteFirst (пина нет) + неизмеренная sha → loud.
	out, scripts := c13RunPinStep(t, body, "", "sing-box version 1.14.10", "")
	if !strings.Contains(out, loud) {
		t.Fatalf("первая запись при неизмеренной sha молчит (Go-зеркало ipk write-ветки мертво):\n%s", out)
	}
	for _, want := range []string{"детект чужого не работоспособен", "декларацией payload", "сверь руками", engineguard.PinPath} {
		if !strings.Contains(out, want) {
			t.Fatalf("loud-строка потеряла элемент %q:\n%s", want, out)
		}
	}
	// write всё равно произошла (fail-open сохранён — гарду нужен пин).
	if !strings.Contains(strings.Join(scripts, "\n"), "sha256="+sha) {
		t.Fatalf("первая запись не написала пин декларацией: %v", scripts)
	}

	// (б) pinWriteSame (декларация == живой пин) + неизмеренная sha → loud
	// (тот же класс W8 security P3-1: seed бэкапа из непроверенных байров).
	livePin := "version=1.14.10 sha256=" + sha
	out2, _ := c13RunPinStep(t, body, livePin, "sing-box version 1.14.10", "")
	if !strings.Contains(out2, loud) {
		t.Fatalf("та же декларация при неизмеренной sha молчит (write-once seed из непроверенных байров не назван):\n%s", out2)
	}

	// (в) измеренная sha (== payload) — тишина: штатный круг не шумит.
	out3, _ := c13RunPinStep(t, body, livePin, "sing-box version 1.14.10", sha+"  "+engineguard.EnginePath)
	if strings.Contains(out3, loud) {
		t.Fatalf("loud при ИЗМЕРЕННОЙ sha — ложный шум на штатном круге:\n%s", out3)
	}

	// (г) pinKeep при неизмеренной sha (ветка смены версии) — говорит
	// keep-форму, НЕ write-loud (иначе две «ГРОМКИЙ» строки на один вердикт).
	otherPin := "version=1.14.11 sha256=" + strings.Repeat("ab", 32)
	out4, _ := c13RunPinStep(t, body, otherPin, "sing-box version 1.14.12", "")
	if strings.Contains(out4, loud) {
		t.Fatalf("keep-ветка подхватила write-loud строку (двойная громкость):\n%s", out4)
	}
	if !strings.Contains(out4, "живой пин НЕ перезаписан") {
		t.Fatalf("keep-форма потеряна:\n%s", out4)
	}

	// Паритет не затронут: write-loud — консоль fmt.Printf, НЕ генерируемый
	// скрипт; множество pin-write loud-строк enginePinScript не меняется.
	scr := enginePinScript(enginePinDecision{
		Action: pinWriteSame,
		Line:   livePin,
		Reason: "c13",
	})
	if strings.Contains(scr, "не замерена") {
		t.Fatal("write-loud просочился в enginePinScript (step-контур ≠ postinst — parity-гейт бы покраснел)")
	}
	if n := len(c11PinWriteLouds(scr)); n != 3 {
		t.Fatalf("множество pin-write loud-строк изменилось (n=%d, want 3) — parity Go↔ipk сломан", n)
	}
}

// ---- п.5: взаимный гейт purge↔deploy.epoch ----

// TestPurgeDeployEpochGate_C13 — поведенческий пин (W9 security P3-5):
// живой штамп → отказ с честным «идёт deploy — purge отложен (окно ≤TTL)»;
// истёкший/мусорный/ABSENT → проходит (паритет daemon.deployInFlight:
// мусор/истёкшее ≠ окно); транспорт-ошибка → отказ (fail-closed, форма
// purgeWindowRefusal); dry — ноль обращений.
func TestPurgeDeployEpochGate_C13(t *testing.T) {
	live := fmt.Sprintf("%d", time.Now().Add(-30*time.Second).Unix())
	stale := fmt.Sprintf("%d", time.Now().Add(-2*DeployInFlightTTL).Unix())
	cases := []struct {
		name     string
		body     string
		failTr   bool
		wantErr  string // "" = пропуск
		wantFail int
	}{
		{"живой штамп", live, false, "идёт deploy — purge отложен", 1},
		{"истёкший (≥TTL)", stale, false, "", 0},
		{"мусорное тело", "не-число-вовсе", false, "", 0},
		{"пусто = ABSENT", "", false, "", 0},
		{"будущий штамп (clock skew)", fmt.Sprintf("%d", time.Now().Add(time.Hour).Unix()), false, "идёт deploy", 1},
		{"транспорт мёртв", "", true, "не прочитан", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := newPurgeRouter(t)
			rr.deployEpochBody = tc.body
			rr.failEpochprobe = tc.failTr
			r := newPurgeTestRunner(t, rr, seedClientConfig())
			err := r.purgeDeployEpochRefusal()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("гейт отказал там, где окно не доказано живым: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ожидался отказ (%s), got: %v", tc.wantErr, err)
			}
			if !strings.Contains(err.Error(), "purge") {
				t.Errorf("отказ обязан называть операцию: %v", err)
			}
			if tc.failTr && !strings.Contains(err.Error(), "повтори kgate purge") {
				t.Errorf("fail-closed-отказ потерял хинт повтора (форма purgeWindowRefusal): %v", err)
			}
			if r.Failures() != tc.wantFail {
				t.Fatalf("failures=%d, want %d", r.Failures(), tc.wantFail)
			}
			if !rr.saw("epoch-probe") {
				t.Error("проба штампа не выполнена")
			}
		})
	}
	// dry — ноль контактов.
	rr := newPurgeRouter(t)
	dry := &Runner{c: seedClientConfig(), dry: true, color: false, ssh: rr}
	if err := dry.purgeDeployEpochRefusal(); err != nil {
		t.Fatalf("dry не контактирует: %v", err)
	}
	if len(rr.events) != 0 {
		t.Fatalf("dry произвёл события: %v", rr.events)
	}
}

// TestPurge_EntrySelfGateEpoch_C13 — самогейт на входе Purge (паритет
// 3B-решения «гейт живёт внутри Purge, не только на call-site»): живой
// deploy.epoch = отказ ДО фаз — lease не захвачен, платформа не детектилась,
// бэкап не создан.
func TestPurge_EntrySelfGateEpoch_C13(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.deployEpochBody = fmt.Sprintf("%d", time.Now().Add(-10*time.Second).Unix())
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	err := r.Purge()
	if err == nil || !strings.Contains(err.Error(), "идёт deploy — purge отложен") {
		t.Fatalf("Purge() не самогейтится по живому deploy.epoch: %v", err)
	}
	for _, e := range rr.events {
		if e != "window-probe" && e != "epoch-probe" {
			t.Fatalf("отказ произошёл не ДО фаз (события: %v)", rr.events)
		}
	}
	if rr.saw("lock-acquired") || rr.saw("backup") {
		t.Fatalf("под живым деплоем взяты lease/бэкап: %v", rr.events)
	}
}

// TestPurge_AfterClearOnDonePasses_C13 — легитимный сценарий «purge сразу
// после успешного deploy»: clear-on-done (deployEpochClearScript, снимающий
// маркер по любому вердикту) оставляет пробу в ABSENT — гейт молча
// пропускает. Форменная привязка к тому же скрипту снятия, которым живёт прод.
func TestPurge_AfterClearOnDonePasses_C13(t *testing.T) {
	if !strings.Contains(deployEpochClearScript, "rm -f /opt/etc/kgate/deploy.epoch") {
		t.Fatal("clear-on-done больше не снимает deploy.epoch — гейт purge закирпичит пост-deploy снос")
	}
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// штамп снят (ABSENT) — Purge доходит дальше гейта; обрываемся на
	// дешёвом проверочном прогоне метода (полный Purge-круг — TestPurge_FullRun).
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.purgeDeployEpochRefusal(); err != nil {
		t.Fatalf("снятый clear-on-done штамп заблокировал purge: %v", err)
	}
}

// ---- п.4: head -n статика ----

// TestHeadPortability_C13 — portable-форма `head -n N` (head -N obsolescent;
// KGATE/P15). Круг 11 quality P3-4: обход расширен с одного internal/deploy
// на весь класс носителей: рекурсивно internal/** нетестовые *.go (генерируемый
// роутерный shell живёт в строковых литералах) + scripts/**.sh (обвязка и
// тест-риги) + lab/run.sh (конверт head -40→head -n 40 в том же акте, долг
// круга 11 quality P3-3/QA P3-1). Исключения класса — ОБА данные, не вызовы:
//   - examples/ndm-commands.sh — pinned-долг KGATE/P15 (перечисление —
//     комментарий enginePinProbeScript в engine_pin.go); чинится отдельным
//     актом вместе со снятием долга;
//   - scripts/tests/mips-native.test.sh — sed-литерал, байтово сверяемый с
//     obsolescent-формой examples/ (исключение ПОПОСТРОЧНОЕ и расходуемое:
//     неиспользованное освобождение красит тест; снимается вместе с долгом
//     examples, комментарий у строки-парсера).
//
// Круг 12 quality C16 A5: скоуп — отслеживаемые git-файлы (c16TrackedFiles),
// тот же правила, что у TestHostRegexSingleSource_C15: прежний WalkDir от
// корня ловил gitignored lab/work/**/*.sh и соседние worktrees под wt/ →
// ложнокрасный из main-checkout при зелёном изолированном worktree.
func TestHeadPortability_C13(t *testing.T) {
	re := regexp.MustCompile(`head -\d`)
	root := filepath.Join("..", "..", "..")
	var files []string
	for _, f := range c16TrackedFiles(t, "*.go", "*.sh") {
		switch {
		case (strings.HasPrefix(f, "internal/") || strings.HasPrefix(f, "deployer/internal/")) && strings.HasSuffix(f, ".go") && !strings.HasSuffix(f, "_test.go"),
			strings.HasPrefix(f, "scripts/") && strings.HasSuffix(f, ".sh"),
			strings.HasPrefix(f, "lab/") && strings.HasSuffix(f, ".sh"),
			// addendum A20 (круг 12): корневые неплейтестовые *.go и cmd/**
			// — класс носителей роутерного шелла тот же (ре-пин C17: main.go держит
			// embed-обвязку, cmd — будущие бинари).
			!strings.Contains(f, "/") && strings.HasSuffix(f, ".go") && !strings.HasSuffix(f, "_test.go"),
			strings.HasPrefix(f, "cmd/") && strings.HasSuffix(f, ".go"):
			files = append(files, f)
		}
	}
	if len(files) < 10 {
		t.Fatalf("обход не накрыл класс (файлов %d) — структура дерева изменилась, обнови скоуп осознанно", len(files))
	}
	// Единственное попострочное освобождение — см. docstring теста.
	type exemption struct {
		pathPart, lineNeedle string
	}
	// addendum A20: игла — полная sed-форма освобождения (не хвост «| head
	// -1)»), иначе любая случайная строка с «| head -1)» расходовала бы
	// исключение и прятала реальное нарушение.
	exemptions := []exemption{{"scripts/tests/mips-native.test.sh", `| sed "s/' | head -1)\$//"`}}
	used := make([]bool, len(exemptions))
	hits := 0
	for _, f := range files {
		raw, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if rerr != nil {
			t.Fatal(rerr)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !re.MatchString(line) {
				continue
			}
			excused := false
			for ei, ex := range exemptions {
				if strings.Contains(f, ex.pathPart) && strings.Contains(line, ex.lineNeedle) {
					used[ei] = true
					excused = true
					break
				}
			}
			if excused {
				continue
			}
			hits++
			t.Errorf("%s:%d: obsolescent head -N на строке %.160q (класс W9 P3-3 / круг 11 quality P3-4: только head -n N)", f, i+1, strings.TrimSpace(line))
		}
	}
	for ei, ex := range exemptions {
		if !used[ei] {
			t.Errorf("освобождение %s более не расходуется (строка-парсер удалась/переименована?) — убери исключение осознанно", ex.pathPart)
		}
	}
	// C16 A8: hits читается — итог по неосвобождённым попаданиям (освобождения
	// исчерпаны; детали уже в Errorf выше).
	if hits != 0 {
		t.Fatalf("итого неосвобождённых попаданий head -N: %d — класс W9 P3-3 вернулся, см. строки Errorf выше", hits)
	}
}

// TestHostRegexSingleSource_C15 — анти-ре-пинг grammar dns-hosts regex
// (круг 11 quality Q11-P2-2 / QA P3-1 — дыра класса «drift-пин против
// дрейфа, которого не существует»: копия в internal/daemon/dnsapi.go
// жила до W10 quality П2-1, и до этого фикса ничто не мешало ей
// воскреснуть). Статика: дефиниция `(dns)?hostRecordRE = regexp.MustCompile`
// — ровно одна на репозиторий, и стоит она в internal/decl (единый дом
// шва F1, ADR-0006 Phase 1). Скан включает *_test.go: тестовая «временная»
// копия — тот же класс дрейфа.
//
// Круг 12 quality C16: A5 — скоуп отслеживаемых git-файлов (c16TrackedFiles,
// тот же, что у TestHeadPortability_C13: соседние worktrees под wt/ больше
// не красят пин ложно); A6 — формы попадания расширены: package-`var`,
// function-local `:=` и `const` (задел на будущее), плюс простая
// ре-присваивающая форма `=` — прежний пин ловил только `=`-форму, и
// копия `hostRecordRE := regexp.MustCompile(...)` в _test.go проходила
// незамеченной.
func TestHostRegexSingleSource_C15(t *testing.T) {
	// (?i) — имя носителя дрейфует по регистру (decl: hostRecordRE;
	// воскресшая копия из daemon-истории: dnsHostRecordRE); регистронезависимый
	// класс имени — часть анти-ре-пинга, а не опечатка.
	defRE := regexp.MustCompile(`(?mi)^\s*(?:(?:var|const)\s+)?(?:dns)?hostRecordRE\s*:?=\s*regexp\.MustCompile`)
	// Синтетика форм (C16 A6): без этих кейсов откат регулярки к `=`-версии
	// зелён на живом дереве (таковых копий сейчас нет — пин против будущего
	// дрейфа). Конкатенация разрывает литерал в исходнике, чтобы скан этого
	// файла сам себя не поймал.
	if !defRE.MatchString("func drill() {\n\thostRecordRE :" + "= regexp.MustCompile(`x`)\n}") {
		t.Fatal("анти-ре-пинг упустил function-local форму `:=` (копия в _test.go прошла бы незамеченной — C16 A6)")
	}
	if !defRE.MatchString("const hostRec" + "ordRE = regexp.MustCompile(`x`)\n") {
		t.Fatal("анти-ре-пинг упустил `const`-форму (задел C16 A6)")
	}
	// Нога ТЕЛА (addendum A14, круг 12): имя можно переименовать — тело
	// грамматики переименовать нельзя. Любой regexp.MustCompile с литералом,
	// содержащим маркер грамматики host-записей ndm, обязан стоять в доме
	// internal/decl/dnshostplan.go. Ловит именованную копию под ДРУГИМ именем
	// и inline-копию без именования вовсе (регулярка-литерал прямо в месте
	// вызова) — мутант «переименованная копия в daemon» на имя-ноге проходил
	// зелёным (находка круга 12). Примеры маркера в комментариях НЕ пишутся
	// рядом с literal-вызовом: докстринг-жертва, пойманная собственной
	// иглой, — уже воспроизведённый класс (осколок design-ноги, круг 12).
	litRE := regexp.MustCompile("(?s)regexp\\.MustCompile\\(\\s*(`[^`]*`|\"(?:[^\"\\\\\\n]|\\\\.)*\")")
	// Маркер собирается конкатенацией: собственный литерал/комментарий этого
	// файла не должен попадать под его же скан (прецедент-ошибка осколка
	// design-ноги: докстринг с примером кода красил гейт сам на себе).
	grammarNeedle := "ip" + " host "
	grammarHome := "internal/decl/dnshostplan.go"
	// Круг 13 C17 (design): вторая нога той же механики — анти-рекопье
	// канона dns.hosts-формы (dnsFqdnRE). Дом литерала — internal/model/
	// config.go; копия чарсета под любым именем вне дома = дрейф барьера
	// (класс twin-расхождения writer/validator/unbind, закрытый C16-A11).
	// Игла — префикс литерала регулярки ДОМА, байт-в-байт с production
	// (config.go: `…)?(\.` — одна скобка перед слэшем; круг 14 C18 P2-2:
	// прежняя склейка давала «((\.» и нога не ловила ни точную копию, ни
	// дом). Конкатенация разрывает иглу в исходнике этого файла, runtime-
	// строка полна и сверяется с диском ниже — не круговой синтетикой.
	fqdnNeedle := "^[a-z0-9]([a-z0-9-]*[a-z0-9])?" + "(\\."
	fqdnHome := "internal/model/config.go"

	root := filepath.Join("..", "..", "..")
	var found []string
	var gramHits []string
	var fqdnHits []string
	for _, f := range c16TrackedFiles(t, "*.go") {
		raw, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if rerr != nil {
			t.Fatal(rerr)
		}
		if defRE.Match(raw) {
			found = append(found, f)
		}
		if f != grammarHome {
			for _, m := range litRE.FindAllStringSubmatch(string(raw), -1) {
				if strings.Contains(m[1], grammarNeedle) {
					gramHits = append(gramHits, f)
					break
				}
			}
		}
		if f != fqdnHome {
			for _, m := range litRE.FindAllStringSubmatch(string(raw), -1) {
				if strings.Contains(m[1], fqdnNeedle) {
					fqdnHits = append(fqdnHits, f)
					break
				}
			}
		}
	}
	// Живучесть fqdn-иглы (C18 P2-2): проба читает ЛИТЕРАЛ ДОМА с диска —
	// прежняя синтетика собиралась из самой иглы (круговая) и маскировала
	// рассинхрон с production-литералом. Конкатенационный байпас — НЕТ
	// (честная граница litRE, KGATE/P27).
	homeRaw, herr := os.ReadFile(filepath.Join(root, filepath.FromSlash(fqdnHome)))
	if herr != nil {
		t.Fatalf("%s не читается: %v", fqdnHome, herr)
	}
	diskHit := false
	for _, m := range litRE.FindAllStringSubmatch(string(homeRaw), -1) {
		if strings.Contains(m[1], fqdnNeedle) {
			diskHit = true
			break
		}
	}
	if !diskHit {
		t.Fatalf("fqdn-игла %q не матчит литерал дома %s — нога мертва (C18 P2-2)", fqdnNeedle, fqdnHome)
	}
	bypass := "re := regexp.MustCompile(\"^\" + \"" + "[a-z0-9]([a-z0-9-]*[a-z0-9])?" + "(\\." + "\")"
	for _, m := range litRE.FindAllStringSubmatch(bypass, -1) {
		if strings.Contains(m[1], fqdnNeedle) {
			t.Fatal("конкатенация НЕ байпасит litRE — аннотацию KGATE/P27 пора пересматривать осознанно")
		}
	}
	if len(found) != 1 {
		t.Fatalf("дефиниций host-record regex: %d (%v), want ровно 1 в internal/decl — воскресшая копия = дрейф-класс F1; единый дом: internal/decl/dnshostplan.go", len(found), found)
	}
	if !strings.Contains(found[0], "internal/decl/") {
		t.Fatalf("единственная дефиниция вне единого дома decl: %s", found[0])
	}
	if len(gramHits) != 0 {
		t.Fatalf("грамматика host-записей (`ip`+` host ` внутри MustCompile) вне %s: %v — копия грамматики (именованная или inline, под любым именем) = дрейф-класс F1; перенеси её на decl.ParseHostRecords", grammarHome, gramHits)
	}
	if len(fqdnHits) != 0 {
		t.Fatalf("канон dnsFqdnRE (fqdn-charset литерал) скопирован вне %s: %v — барьеры writer/validator/unbind держатся ОДНИМ источником; копия = дрейф twin-класса (C16-A11/C17)", fqdnHome, fqdnHits)
	}
}
