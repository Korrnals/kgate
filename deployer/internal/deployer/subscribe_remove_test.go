package deployer

// subscribe_remove_test.go — KGATE/P34 (ночной полигон F-2): `subscribe
// remove` обязан соблюдать контракт destroy-класса (прецеденты purge/
// destroy/reinstall): вызов без аргументов — отказ, а не ложный успех
// «подписка удалена» при rc=0; не-tty без --yes — отказ; состояние
// отсутствует — честная констатация; имя не совпало — «не найдена» с
// rc≠0; точечное удаление — только совпавшей подписки и только после
// подтверждения. Plant-проверка: маскированный вывод (G3/P36 сквозная
// часть) — фейковый токен не течёт ни в одну печать.

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantFeedURL — фикстура с фейковым токеном (PLANT-строка никогда не
// настоящая; ассерты «токена нет в выводе» ловят открытый уток).
const plantFeedURL = "https://cdn.plantfeed.example/sub/PLANTtok-773c1f04a?keys=x"
const plantToken = "PLANTtok-773c1f04a"

// writePlantState — состояние подписки + копия merged-конфига в tmp HOME;
// возвращает (statePath, cfgCopyPath).
func writePlantState(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	statePath := filepath.Join(home, "subscribe.json")
	st := map[string]any{
		"url":        plantFeedURL,
		"updated_at": "2026-12-30T00:00:00Z",
		"nodes":      []string{"sub-node-1"},
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgCopy := filepath.Join(home, "subscribe-config.json")
	if err := os.WriteFile(cfgCopy, []byte(`{"outbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return statePath, cfgCopy
}

func mustExist(t *testing.T, p string, want bool) {
	t.Helper()
	_, err := os.Stat(p)
	if want && err != nil {
		t.Fatalf("файл %s обязан остаться на месте: %v", p, err)
	}
	if !want && err == nil {
		t.Fatalf("файл %s обязан быть удалён", p)
	}
}

// Wiring: remove существует, Args точный (без имени — отказ на уровне
// валидации), --yes жив, help называет подтверждение.
func TestSubscribeRemoveWired(t *testing.T) {
	root := fullRoot()
	cmd, _, err := root.Find([]string{"subscribe", "remove"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("kgate subscribe remove отсутствует или не исполним: %v", err)
	}
	if cmd.Args == nil {
		t.Fatal("subscribe remove без Args-контракта (имя обязательно — P34)")
	}
	if verr := cmd.Args(cmd, []string{}); verr == nil {
		t.Error("вызов без имени обязан валидироваться отказом (обязательный аргумент-имя, P34)")
	}
	if verr := cmd.Args(cmd, []string{"cdn.plantfeed.example"}); verr != nil {
		t.Errorf("вызов с именем отвергнут валидатором: %v", verr)
	}
	if cmd.Flags().Lookup("yes") == nil {
		t.Fatal("нет флага --yes (скриптовый режим destroy-класса, P34)")
	}
	for _, want := range []string{"подтверждени", "имен", "--yes"} {
		if !strings.Contains(cmd.Short+cmd.Long, want) {
			t.Errorf("help subscribe remove без %q", want)
		}
	}
}

// Пустой вызов через Execute (не-tty без имени) — отказ и НИКАКОГО
// «подписка удалена»: это ровно репро F-2 (polygon subscribe-remove-noarg).
func TestSubscribeRemoveNoArgRefusedNoFakeSuccess(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	root := fullRoot()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"subscribe", "remove"})
	err := root.Execute()
	if err == nil {
		t.Fatal("subscribe remove без имени обязан отказывать (ExactArgs), а не «успешно» завершаться")
	}
	// ложный успех недопустим ни в stdout, ни в отпечатанных файлах
	if _, serr := os.Stat(statePath); serr != nil {
		t.Fatalf("отказ не должен трогать состояние: %v", serr)
	}
	mustExist(t, cfgCopy, true)
}

// Пустое состояние → честный текст и rc=0 (прецедент purge «уже чисто»),
// без ложного «подписка удалена».
func TestSubscribeRemoveEmptyStateHonest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	statePath := filepath.Join(home, "subscribe.json")
	cfgCopy := filepath.Join(home, "subscribe-config.json")
	out := captureStdout(t, func() {
		if err := subRemoveFlow(statePath, cfgCopy, "cdn.plantfeed.example", true, false, strings.NewReader("")); err != nil {
			t.Errorf("пустое состояние — идемпотентный no-op rc=0 (прецедент purge), got err: %v", err)
		}
	})
	if !strings.Contains(out, "нет подписок") {
		t.Errorf("нет честной констатации «нет подписок»: %q", out)
	}
	if !strings.Contains(out, "не найдена") || !strings.Contains(out, "ничего не изменено") {
		t.Errorf("пустое состояние без %q/%q: %q", "не найдена", "ничего не изменено", out)
	}
	if strings.Contains(out, "подписка удалена") {
		t.Errorf("ложный успех на пустом состоянии (ровно класс P34): %q", out)
	}
}

// Не-tty без --yes при живом состоянии → отказ (подтверждение невозможно),
// файлы целы.
func TestSubscribeRemoveNonTTYWithoutYesRefuses(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	err := subRemoveFlow(statePath, cfgCopy, "cdn.plantfeed.example", false, false, strings.NewReader(""))
	if err == nil {
		t.Fatal("не-tty без --yes обязан отказывать (контракт destroy-класса)")
	}
	if !strings.Contains(err.Error(), "stdin — не терминал") {
		t.Errorf("отказ не про подтверждение (прецедент destroy/purge): %v", err)
	}
	mustExist(t, statePath, true)
	mustExist(t, cfgCopy, true)
}

// TTY-отказ (ответ «n») → отменено, rc=0, файлы целы.
func TestSubscribeRemoveTypedCancelKeeps(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	out := captureStdout(t, func() {
		if err := subRemoveFlow(statePath, cfgCopy, "cdn.plantfeed.example", false, true, strings.NewReader("n\n")); err != nil {
			t.Errorf("typed-отказ — отмена rc=0 (прецедент destroy), got: %v", err)
		}
	})
	if !strings.Contains(out, "отменено — ничего не изменено") {
		t.Errorf("нет строки отмены: %q", out)
	}
	mustExist(t, statePath, true)
	mustExist(t, cfgCopy, true)
}

// TTY «да» → точечное удаление обоих артефактов.
func TestSubscribeRemoveTypedYesDeletes(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	out := captureStdout(t, func() {
		if err := subRemoveFlow(statePath, cfgCopy, "cdn.plantfeed.example", false, true, strings.NewReader("да\n")); err != nil {
			t.Fatalf("typed-подтверждение (да) обязан удалять: %v", err)
		}
	})
	mustExist(t, statePath, false)
	mustExist(t, cfgCopy, false)
	if !strings.Contains(out, "подписка удалена") {
		t.Errorf("успешное удаление без подтверждения текстом: %q", out)
	}
	// план — ДО решения и при --yes тоже (прецедент purge/destroy):
	// здесь проверяется, что путь вообще называет удаляемые файлы
	if !strings.Contains(out, "будут удалены локальные артефакты") {
		t.Errorf("план не напечатан до решения: %q", out)
	}
}

// --yes со СОВПАВШИМ именем → удаление; stdout — маскированный: plant-
// токен не светится ни в плане, ни в успехе (G3/P36 сквозная проверка).
func TestSubscribeRemoveYesDeletesAndMasksToken(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	out := captureStdout(t, func() {
		if err := subRemoveFlow(statePath, cfgCopy, "cdn.plantfeed.example", true, false, strings.NewReader("")); err != nil {
			t.Fatalf("--yes путь обязан удалять: %v", err)
		}
	})
	mustExist(t, statePath, false)
	mustExist(t, cfgCopy, false)
	if strings.Contains(out, plantToken) || strings.Contains(out, "/sub/") {
		t.Errorf("токен фида утёк в stdout remove-пути (P36): %q", out)
	}
	if !strings.Contains(out, "https://cdn.plantfeed.example/…") {
		t.Errorf("успех без маскированной формы подписки: %q", out)
	}
}

// Несовпавшее имя → «подписка X не найдена», rc≠0, файлы целы (точечное
// удаление не сносит чужое).
func TestSubscribeRemoveWrongNameNotFound(t *testing.T) {
	statePath, cfgCopy := writePlantState(t)
	captureStdout(t, func() {
		err := subRemoveFlow(statePath, cfgCopy, "other.provider.example", true, false, strings.NewReader(""))
		if err == nil {
			t.Fatal("несовпавшее имя обязано возвращать ошибку (rc≠0)")
		}
		if !strings.Contains(err.Error(), `подписка "other.provider.example" не найдена`) {
			t.Errorf("отказ не в форме «не найдена»: %v", err)
		}
		if strings.Contains(err.Error(), plantToken) {
			t.Errorf("в отказе замечен токен фида: %v", err)
		}
	})
	mustExist(t, statePath, true)
	mustExist(t, cfgCopy, true)
}

// Состояние без url (нечитаемая идентичность) — громкая подавка, а не
// «не найдена» вслепую и не удаление.
func TestSubscribeRemoveEmptyURLStateHonest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	statePath := filepath.Join(home, "subscribe.json")
	if err := os.WriteFile(statePath, []byte(`{"nodes":["x"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := subRemoveFlow(statePath, filepath.Join(home, "subscribe-config.json"), "cdn.plantfeed.example", true, false, strings.NewReader(""))
	if err == nil {
		t.Fatal("пустой url в состоянии — удалить нечего по имени: обязано отказать")
	}
	if !strings.Contains(err.Error(), "url в состоянии пуст") {
		t.Errorf("отказ не в честной форме: %v", err)
	}
	mustExist(t, statePath, true)
}

// Нечитаемое (битый JSON) состояние — ошибка с указанием файла (прецедент
// readSubState wave-1 MINOR-3), никакого ложного успеха.
func TestSubscribeRemoveBrokenState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	statePath := filepath.Join(home, "subscribe.json")
	if err := os.WriteFile(statePath, []byte("{ не json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := subRemoveFlow(statePath, filepath.Join(home, "subscribe-config.json"), "x", true, false, strings.NewReader(""))
	if err == nil {
		t.Fatal("битое состояние обязано отказывать (не «не настроена», не успех)")
	}
	if !strings.Contains(err.Error(), "не читается как JSON") {
		t.Errorf("битое состояние без честного текста: %v", err)
	}
	mustExist(t, statePath, true)
}

// Таблица сверки имени (подсказка help: имя — хост; принимает видимые
// формы, токен в argv не требуется).
func TestSubNameMatchesTable(t *testing.T) {
	for _, tc := range []struct {
		url, name string
		want      bool
	}{
		{plantFeedURL, "cdn.plantfeed.example", true},
		{plantFeedURL, "CDN.PlantFeed.Example", true},
		{plantFeedURL, "https://cdn.plantfeed.example/…", true},
		{plantFeedURL, "http://cdn.plantfeed.example", true}, // схема в имени не участвует
		{plantFeedURL, "cdn.plantfeed.example/sub", true},
		{plantFeedURL, "other.example", false},
		{plantFeedURL, "", false},
		{"https://cdn.plantfeed.example:8443/sub", "cdn.plantfeed.example", false},
		{"https://cdn.plantfeed.example:8443/sub", "cdn.plantfeed.example:8443", true},
		{"", "cdn.plantfeed.example", false},
		{"не url", "x", false},
	} {
		if got := subNameMatches(tc.url, tc.name); got != tc.want {
			t.Errorf("subNameMatches(%q, %q) = %v, want %v", tc.url, tc.name, got, tc.want)
		}
	}
}
