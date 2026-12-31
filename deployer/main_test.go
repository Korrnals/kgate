package main

// main_test.go — поведенческий гейт волны F Phase 2 (ADR-0006 п.3,
// «CLI-экстракция»): реестр команд, собранный из cli.NewRootCmd +
// deployer.RegisterCommands (тот же buildRoot, что у main()), обязан быть
// идентичен дереву команд package main ДО экстракции.
//
// Golden (testdata/golden_commands.txt) снят с базы ветки (5aa8d5e)
// обходом newRootCmd(): строка на команду —
//
//	kgate <путь>|aliases=…|flags=…|run=Run|RunE|-
//
// (aliases/flags отсортированы, строки отсортированы). Тест сверяет дерево
// 1:1 (никаких «допустимых расхождений») — перенос обязан был быть чистым;
// плюс резолв и непустой help каждой команды (гейт приёмки (г): все
// подкоманды `--help` резолвятся).

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"kgate/internal/cli"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// dumpCommandTree — детерминированный снимок реестра (тот же формат, что у
// генератора golden на базе 5aa8d5e).
func dumpCommandTree(root *cobra.Command) string {
	var lines []string
	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		names := append([]string{}, c.Aliases...)
		sort.Strings(names)
		var flags []string
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f.Name) })
		sort.Strings(flags)
		run := "-"
		if c.Run != nil {
			run = "Run"
		} else if c.RunE != nil {
			run = "RunE"
		}
		lines = append(lines, fmt.Sprintf("%s|aliases=%s|flags=%s|run=%s", path, strings.Join(names, ","), strings.Join(flags, ","), run))
		for _, sub := range c.Commands() {
			walk(sub, path+" "+sub.Name())
		}
	}
	walk(root, "kgate")
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// TestCommandRegistryGolden — golden (testdata/golden_commands.txt) ЗАМОРОЖЕН:
// тест сверяет 1:1 и никогда не обновляет файл сам. Рецепт снятия нового
// golden (круг 11 quality P3-1: provenance был описан, а regen-пути не было):
//  1. git worktree add wt/golden-regen <BASE> — BASE есть утверждённое дерево,
//     на котором реестр должен быть ровно новым (обычно — база волны правок;
//     для текущего golden это 5aa8d5e);
//  2. в ЭТОМ worktree — временный golden_regen_test.go (package main) поверх
//     существующего main_test.go:
//     func TestGoldenRegen(t *testing.T) {
//     os.WriteFile("golden.new.txt", []byte(dumpCommandTree(buildRoot())), 0o644)
//     }
//     (на базе до волны F вместо buildRoot() — newRootCmd(); если на старой
//     базе нет самого dumpCommandTree, копируется helper из текущего
//     main_test.go — формат снимка фиксирован: «kgate <путь>|aliases=…|
//     flags=…|run=…», всё сортировано, менять его = переснять golden);
//  3. go test -run TestGoldenRegen . — golden.new.txt сверяется с текущим
//     golden (cmp); отличия — только осознанные изменения реестра, дрейфа
//     быть не должно;
//  4. осознанное изменение: golden.new.txt переносится в основной tree как
//     testdata/golden_commands.txt, временный тест удаляется, на финальном
//     дереве перепрогоняются TestCommandRegistryGolden и
//     TestAllCommandsResolveAndHelp;
//  5. worktree снимается (git worktree remove — гигиена CR-037).
//
// Переморозка волны-H H5 (директива архкома, docs/plan-v1198.md): +1 строка
// «kgate routes purge-kernel» (новый глагол роутерного kernel-движка purge).
// Дифф переморозки проверен самим тестом: не хватает 0 / лишние 1 — иного
// дрейфа реестра нет; порядок п.3-4 штатного рецепта соблюдён (на базе
// 5aa8d5e дельта отсутствует by construction — глагол добавлен волной-H).
func TestCommandRegistryGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/golden_commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := dumpCommandTree(buildRoot())
	if got != string(want) {
		g, w := strings.Split(strings.TrimSpace(got), "\n"), strings.Split(strings.TrimSpace(string(want)), "\n")
		diff := make(map[string]int)
		for _, l := range g {
			diff[l]++
		}
		for _, l := range w {
			diff[l]--
		}
		var missing, extra []string
		for l, n := range diff {
			if n > 0 {
				extra = append(extra, l)
			}
			if n < 0 {
				missing = append(missing, l)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		t.Fatalf("реестр команд после экстракции отличается от дерева ДО (base 5aa8d5e):\nне хватает (%d):\n%s\nлишние (%d):\n%s",
			len(missing), strings.Join(missing, "\n"), len(extra), strings.Join(extra, "\n"))
	}
}

// TestAllCommandsResolveAndHelp — гейт приёмки (г): каждая команда
// golden-дерева резолвится через Find, исполняема там, где была исполнима
// раньше (run= пинит TestCommandRegistryGolden), и печатает непустой help.
func TestAllCommandsResolveAndHelp(t *testing.T) {
	golden, err := os.ReadFile("testdata/golden_commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(golden)), "\n") {
		path := strings.Split(line, "|")[0]
		tokens := strings.Fields(path)
		if len(tokens) > 0 && tokens[0] == "kgate" {
			tokens = tokens[1:] // Find принимает argv БЕЗ имени бинаря
		}
		t.Run(path, func(t *testing.T) {
			root := buildRoot()
			var buf bytes.Buffer
			root.SetOut(&buf)
			root.SetErr(&buf)
			cmd, remaining, ferr := root.Find(tokens)
			if ferr != nil || cmd == nil {
				t.Fatalf("Find(%q): %v", path, ferr)
			}
			if len(remaining) != 0 {
				t.Fatalf("Find(%q) не дошёл до команды, остаток argv: %v", path, remaining)
			}
			cmd.HelpFunc()(cmd, []string{})
			h := buf.String()
			if !strings.Contains(h, "Usage:") || !strings.Contains(h, path) {
				t.Fatalf("help %q пуст или без каретки пути: %q", path, firstRunes(h, 120))
			}
		})
	}
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// Спутник ADR-0004 (C1b), хвост TestSetupPointerSingleText, переехавший на
// composite-корень: деплой-вербы существуют и исполнимы только при полном
// составе (cli + deployer) — именно так их собирает main().
func TestDeployFamilyAttachedToCliRoot(t *testing.T) {
	root := buildRoot()
	// leaf-глаголы исполнимы (RunE); subscribe — родитель (ни Run, ни RunE,
	// исполняются его sub add/update/remove/status — пин формы в golden)
	for _, path := range [][]string{{"deploy"}, {"setup"}, {"destroy"}, {"purge"}, {"reinstall"}, {"rollback"}, {"certs"}} {
		cmd, _, err := root.Find(path)
		if err != nil || cmd == nil || cmd.RunE == nil {
			t.Fatalf("деплой-глагол %v отсутствует или не исполним: %v", path, err)
		}
	}
	sub, _, err := root.Find([]string{"subscribe"})
	if err != nil || sub == nil || sub.Run != nil || sub.RunE != nil {
		t.Fatalf("subscribe должен быть родителем без Run/RunE (как в дереве ДО): %v", err)
	}
	// обратная сторона шва: чистый корень internal/cli (без
	// deployer.RegisterCommands) не знает НИ одного деплой-глагола —
	// инвариант ADR-0006 п.3 (роутерный каркас не линкует deploy)
	bare := cli.NewRootCmd(cli.Assets{})
	for _, name := range []string{"deploy", "setup", "destroy", "purge", "reinstall", "subscribe", "rollback", "certs"} {
		for _, c := range bare.Commands() {
			if c.Name() == name {
				t.Fatalf("internal/cli протёк деплой-глаголом %q (реестр обязан достраиваться только deployer.RegisterCommands)", name)
			}
		}
	}
}
