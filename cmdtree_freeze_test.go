// cmdtree_freeze_test.go — KGATE/P32 (волна G, нога E): root-side снимок
// (freeze-золото) КОМПОЗИЦИИ дерева команд роутерного артефакта — ровно того,
// что возвращает buildRoot(): состав глаголов из cli.NewRootCmd() плюс
// заглушки деплой-семьи из deployFamily.
//
// Почему снимок дерева, а не floor таблицы (выбор варианта по KGATE/P32):
//   - floor «len(deployFamily)==8» и равенство тест-реестру УЖЕ держатся
//     main_test.go (len(deployFamily) != len(wantDeployVerbs)) и
//     scripts/tests/verbs-parity.test.sh (≥8 + парити 1:1 трёх домов);
//   - ни то ни другое НЕ ловит команду, добавленную НАПРЯМУЮ в buildRoot()
//     (root.AddCommand мимо обеих таблиц) — тот самый сценарий QA-F5 из реестра.
//     Ловит только срез фактического дерева после композиции (этот тест).
//
// Freeze-рецепт (как обновлять снимок ОСОЗНАННО, прецедент c16 floor в
// deployer/internal/deploy/wavee_c16_deploy_test.go):
//  1. убедись, что изменение состава — намеренное и принято с ревью;
//  2. KGATE_FREEZE_CMDTREE=1 go test . -run TestRootCommandTreeFreeze_P32G -count=1
//     — перезапишет testdata/root-command-tree.golden;
//  3. проверь дифф.golden'а глазами (команда/алиас/hidden только те, что ожидаешь);
//  4. если команд стало МЕНЬШЕ cmdTreeFloor — правка константы floor обязательна
//     вторым, отдельным осознанным актом: молчаливое сжатие поверхности красит
//     тест и без golden-диффа (анти-вакуум).
//
// Параллельные ноги, трогающие internal/cli (состав глаголов роутера), при
// слиянии КРАСЯТ этот гейт намеренно — это и есть сигнал переморозки, а не
// дефект теста.
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

const cmdTreeGoldenPath = "testdata/root-command-tree.golden"

// cmdTreeFloor — нижняя граница числа top-level команд роутерного артефакта.
// Задана по composition на момент заморозки (KGATE/P32, 2026-12-30). Уменьшать
// её можно только вторым осознанным актом (freeze-рецепт п.4): удаление глагола
// из состава root не должно проходить «молча, вместе с перемороженным golden».
const cmdTreeFloor = 29

// TestRootCommandTreeFreeze_P32G пинит состав top-level команд buildRoot():
// имя, алиасы, hidden-флаг. Plant-доказательство (red-green по приёмке P32):
// команда, добавленная прямо в buildRoot(), попадает в срез и красит
// сравнение с golden до сознательной переморозки.
func TestRootCommandTreeFreeze_P32G(t *testing.T) {
	root := buildRoot()

	var got []string
	for _, c := range root.Commands() {
		// cobra по умолчанию добавляет help/completion лениво при Execute;
		// на не-исполняемом дереве их тут нет, но страховка от будущей
		// инициализации — исключаем явно, композиция — наши команды.
		switch c.Name() {
		case "help", "completion":
			continue
		}
		aliases := append([]string(nil), c.Aliases...)
		sort.Strings(aliases)
		line := c.Name()
		if len(aliases) > 0 {
			line += "\taliases=" + strings.Join(aliases, ",")
		}
		if c.Hidden {
			line += "\thidden"
		}
		got = append(got, line)
	}
	sort.Strings(got)

	if len(got) < cmdTreeFloor {
		t.Fatalf("floor P32: surface root-дерева сжался до %d команд (<%d) — глаголы из состава артефакта молча не удаляются; переморозка + правка cmdTreeFloor вторым актом (freeze-рецепт в шапке файла)", len(got), cmdTreeFloor)
	}

	if os.Getenv("KGATE_FREEZE_CMDTREE") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("freeze: mkdir testdata: %v", err)
		}
		var sb strings.Builder
		sb.WriteString("# testdata/root-command-tree.golden — freeze-снимок состава top-level команд\n")
		sb.WriteString("# роутерного артефакта (root buildRoot() = cli.NewRootCmd() + deployFamily-заглушки).\n")
		sb.WriteString("# Формат: <имя>[\taliases=a1,a2][\thidden], сортировка по имени. Композиция, не help-текст.\n")
		sb.WriteString("# Обновление — ТОЛЬКО осознанно: KGATE_FREEZE_CMDTREE=1 go test . -run TestRootCommandTreeFreeze_P32G\n")
		sb.WriteString("# + глазами на дифф + floor cmdTreeFloor отдельно (рецепт в cmdtree_freeze_test.go). KGATE/P32.\n")
		for _, l := range got {
			fmt.Fprintln(&sb, l)
		}
		if err := os.WriteFile(cmdTreeGoldenPath, []byte(sb.String()), 0o644); err != nil {
			t.Fatalf("freeze: запись %s: %v", cmdTreeGoldenPath, err)
		}
		t.Logf("freeze: %s перезаписан (%d команд) — проверь дифф глазами", cmdTreeGoldenPath, len(got))
		return
	}

	wantRaw, err := os.ReadFile(cmdTreeGoldenPath)
	if err != nil {
		t.Fatalf("golden %s не читается — гейт не «пропускаем», а красим (переморозка по рецепту в шапке): %v", cmdTreeGoldenPath, err)
	}
	var want []string
	for _, l := range strings.Split(string(wantRaw), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		want = append(want, l)
	}
	if len(want) < cmdTreeFloor {
		t.Fatalf("golden %s содержит %d команд (<floor %d) — фикстура испорчена/ужата, переморозка по рецепту", cmdTreeGoldenPath, len(want), cmdTreeFloor)
	}

	if len(got) != len(want) {
		t.Fatalf("состав дерева команд != freeze-золото: %d против %d; diff:\n%s",
			len(got), len(want), cmdTreeDiff(want, got))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("команда #%d рассинхрон: got %q, golden %q; diff:\n%s",
				i, got[i], want[i], cmdTreeDiff(want, got))
		}
	}
}

// cmdTreeDiff — линейный diff двух отсортированных списков (golden/now),
// строки с "-" только в золоте (удалено), "+" только сейчас (добавлено).
func cmdTreeDiff(want, got []string) string {
	wset := map[string]int{}
	for _, l := range want {
		wset[l]++
	}
	gset := map[string]int{}
	for _, l := range got {
		gset[l]++
	}
	var sb strings.Builder
	for _, l := range want {
		if gset[l] == 0 {
			fmt.Fprintf(&sb, "  - %s\n", l)
			continue
		}
		gset[l]--
	}
	for _, l := range got {
		if wset[l] == 0 {
			fmt.Fprintf(&sb, "  + %s\n", l)
			continue
		}
		wset[l]--
	}
	if sb.Len() == 0 {
		return "  (пустой diff при разной длине — повторы в списке?)"
	}
	return sb.String()
}
