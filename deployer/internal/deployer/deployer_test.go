package deployer

// deployer_test.go — структурные пины деплой-семейства (перенос из
// main_test.go волны F Phase 2, ассерты без ослабления): гейты подтверждения
// purge/reinstall (баннер ВСЕГДА, --yes жив), флаги/состав help, --rotate у
// setup. Корень собирается полным (cli.NewRootCmd + RegisterCommands) —
// ровно как main.go.

import (
	"io"
	"os"
	"strings"
	"testing"

	"kgate/deployer/internal/deploy"
	"kgate/internal/cli"

	"github.com/spf13/cobra"
)

// fullRoot — тот же состав, что у buildRoot() в main.go (ассеты тестам не
// нужны: RunE деплой-вербов в этих тестах не исполняются до embed-байтов).
func fullRoot() *cobra.Command {
	root := cli.NewRootCmd(cli.Assets{})
	RegisterCommands(root, Assets{})
	return root
}

// captureStdout — перехват stdout на время fn (паттерн main_test.go/internal).
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		io.Copy(&sb, r) //nolint:errcheck // читаем до закрытия writer
		done <- sb.String()
	}()
	fn()
	w.Close()
	os.Stdout = orig
	return <-done
}

// Спутник ноги C2: `kgate setup --rotate` существует, help описывает ротацию
// (recovery-класс: новый ключ, verify-окно, never-clobber, админ-пароль один
// раз) — флаг без описанной семантики = недокументированный деструктив.
func TestSetupRotateFlagWired(t *testing.T) {
	root := fullRoot()
	cmd, _, err := root.Find([]string{"setup"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("kgate setup отсутствует или не исполним: %v", err)
	}
	f := cmd.Flags().Lookup("rotate")
	if f == nil {
		t.Fatal("нет флага --rotate (C2: ротация ключа учётки)")
	}
	for _, want := range []string{"--rotate", "не append", "never-clobber", "root-канал :222"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("help setup без %q", want)
		}
	}
	// Круг 12 quality C16 A4 (класс recurrence F2 — именно так фразу и
	// потеряли в cdc8a60: vacuum help-diff не заметил изъятие из Long, а
	// man docs/kgate.1:77 осталась). Подстрока контрактная: код бэкает
	// непустое прошлое на swap-out, справка обязана это называть.
	const bakPhrase = "непустое прошлое — в .bak"
	if !strings.Contains(cmd.Long, bakPhrase) {
		t.Errorf("help setup без %q (F2-класс: recovery-семантика .bak снова молчит в справке)", bakPhrase)
	}
	// И в РЕНДЕЕРЕ help — поле Long живёт, но печататься может уже иначе
	// (стиль пинов ReinstallOutageBannerLines: меряется напечатанное).
	var hb strings.Builder
	cmd.SetOut(&hb)
	cmd.SetErr(&hb)
	if herr := cmd.Help(); herr != nil {
		t.Fatalf("рендер help setup: %v", herr)
	}
	if rendered := hb.String(); !strings.Contains(rendered, bakPhrase) {
		t.Fatalf("kgate setup --help не печатает %q (релapse F2 проходит мимо golden-сверки):\n%s", bakPhrase, rendered)
	}
}

// TestPurgeFlagWired — прежний сосед setup-теста в main_test.go: флаги и
// контрактный help purge.
func TestPurgeFlagWired(t *testing.T) {
	root := fullRoot()
	cmd, _, err := root.Find([]string{"purge"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("kgate purge отсутствует или не исполним: %v", err)
	}
	for _, flag := range []string{"yes", "dry-run"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Fatalf("нет флага --%s (C7: скриптовый режим / план без контакта)", flag)
		}
	}
	for _, want := range []string{"data-driven", "md5-инвариантом", "Бэкап-тар", "do-not-touch", "Идемпотентно"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("help purge без %q", want)
		}
	}
	// каскад P3-24: HELP раскрывает аварийную политику (что продолжается при
	// провале ndm-фазы и что прерывает прогон)
	for _, want := range []string{"Аварийная политика", "доводятся", "бэкап"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("help purge без аварийной политики %q (каскад P3-24)", want)
		}
	}
	// волна 3B quality P3-4: retention-политика в help — из единой константы
	// deploy (литеральные копии разошлись в 5 сайтах — пин против возврата)
	if !strings.Contains(cmd.Long, deploy.BackupRetentionPolicyText) {
		t.Error("help purge потерял интерполяцию retention из deploy.BackupRetentionPolicyText")
	}
}

// TestPurgeYesSkipsConfirm — каскад P1: purge-RunE вызывал PurgeConfirm
// БЕЗУСЛОВНО, флаг --yes был мёртв (скриптовый прогон всегда падал с
// «stdin — не терминал»). Гейт обязан вызываться ТОЛЬКО без --yes.
func TestPurgeYesSkipsConfirm(t *testing.T) {
	saved := purgeConfirmFn
	defer func() { purgeConfirmFn = saved }()
	called := false
	purgeConfirmFn = func(bool, io.Reader) (bool, error) {
		called = true
		return false, nil
	}
	// --yes ⇒ гейт не вызывается, прогон разрешён (не-TTY не мешает)
	ok, err := purgeConfirmGate(true, false, strings.NewReader("y\n"))
	if err != nil || !ok {
		t.Fatalf("--yes обязан пропускать confirm: ok=%v err=%v", ok, err)
	}
	if called {
		t.Fatal("purgeConfirm вызван при --yes — флаг скриптового режима мёртв (каскад P1)")
	}
	// без --yes ⇒ гейт вызывается; решение — за гейтом (stub: отказ ⇒
	// прогон не начинается). Не-TTY-отказ реального PurgeConfirm покрыт
	// в deploy TestPurge_ConfirmGate — здесь проверяется ВИРИНГ флага.
	ok, err = purgeConfirmGate(false, false, strings.NewReader("y\n"))
	if err != nil || ok {
		t.Fatalf("без --yes прогон не должен начинаться без подтверждения гейта: ok=%v err=%v", ok, err)
	}
	if !called {
		t.Fatal("гейт подтверждения не вызван без --yes")
	}
	// без --yes с TTY ⇒ решение за гейтом (stub говорит «нет» — отмена)
	ok, err = purgeConfirmGate(false, true, strings.NewReader("n\n"))
	if err != nil || ok {
		t.Fatalf("typed-отказ гейта должен пробиваться: ok=%v err=%v", ok, err)
	}
}

// Волна D P0 (ADR-0005, архком KGATE/P3): banner громкого предупреждения в
// confirm-пути purge печатается ВСЕГДА, включая --yes (ночная фактура 27.12:
// purge с --yes обесточил туннель на ~5 часов, оператор не видел
// предупреждения). Пины: печатается на обеих ветках гейта, ДО решения
// (banner раньше typed-промпта); напечатанное — рендер сеама
// deploy.PurgeOutageBannerLines (литеральных копий нет); liveness-гейт —
// banner информационный, решение/flow/rc не меняет.
func TestPurgeBannerAlwaysPrintedInConfirmPath(t *testing.T) {
	joinedSeam := strings.Join(deploy.PurgeOutageBannerLines(), "\n")

	// --yes: banner напечатан, гейт пропущен (ok=true — flow не изменён)
	out := captureStdout(t, func() {
		ok, err := purgeConfirmGate(true, false, strings.NewReader(""))
		if err != nil || !ok {
			t.Fatalf("--yes: ok=%v err=%v — banner изменил flow (liveness-гейт)", ok, err)
		}
	})
	if !strings.Contains(out, joinedSeam) {
		t.Fatal("--yes: banner не напечатан или расходится с сеамом deploy.PurgeOutageBannerLines")
	}

	// без --yes (TTY, typed-отказ «n»): banner ДО промпта, решение пробивается
	out = captureStdout(t, func() {
		ok, err := purgeConfirmGate(false, true, strings.NewReader("n\n"))
		if err != nil || ok {
			t.Fatalf("typed-отказ пробился иначе: ok=%v err=%v — banner изменил flow", ok, err)
		}
	})
	if !strings.Contains(out, joinedSeam) {
		t.Fatal("без --yes banner не напечатан или расходится с сеамом")
	}
	bi := strings.Index(out, "ТРИ ПЛОСКОСТИ СВЯЗИ")
	pi := strings.Index(out, "Введи y для продолжения")
	if bi < 0 || pi < 0 || bi > pi {
		t.Fatalf("banner обязан печататься ДО typed-промпта confirm (banner@%d, prompt@%d)", bi, pi)
	}
}

// Тот же wiring счётчиком: ровно один вызов печати banner на гейт, на обеих
// ветках (не продублирован в PurgeConfirm и не потерян на --yes).
func TestPurgeBannerEmittedOncePerGateCall(t *testing.T) {
	calls := 0
	saved := purgeOutageBannerFn
	defer func() { purgeOutageBannerFn = saved }()
	purgeOutageBannerFn = func() { calls++ }

	ok, err := purgeConfirmGate(true, false, strings.NewReader(""))
	if !ok || err != nil || calls != 1 {
		t.Fatalf("--yes: ok=%v err=%v вызовов=%d (ожидается 1, flow без изменений)", ok, err, calls)
	}
	calls = 0
	ok, err = purgeConfirmGate(false, true, strings.NewReader("n\n"))
	if ok || err != nil || calls != 1 {
		t.Fatalf("typed-отказ: ok=%v err=%v вызовов=%d (ожидается 1, flow без изменений)", ok, err, calls)
	}
}

// TestReinstallYesSkipsConfirm — волна D P2 (ADR-0005): гейт подтверждения
// reinstall вызывается ТОЛЬКО без --yes (зеркало TestPurgeYesSkipsConfirm).
func TestReinstallYesSkipsConfirm(t *testing.T) {
	saved := reinstallConfirmFn
	defer func() { reinstallConfirmFn = saved }()
	called := false
	reinstallConfirmFn = func(bool, io.Reader) (bool, error) {
		called = true
		return false, nil
	}
	ok, err := reinstallConfirmGate(true, false, strings.NewReader("y\n"))
	if err != nil || !ok {
		t.Fatalf("--yes обязан пропускать confirm: ok=%v err=%v", ok, err)
	}
	if called {
		t.Fatal("reinstallConfirm вызван при --yes — флаг скриптового режима мёртв")
	}
	ok, err = reinstallConfirmGate(false, false, strings.NewReader("y\n"))
	if err != nil || ok {
		t.Fatalf("без --yes прогон не должен начинаться без подтверждения гейта: ok=%v err=%v", ok, err)
	}
	if !called {
		t.Fatal("гейт подтверждения reinstall не вызван без --yes")
	}
}

// Волна D P2 (ADR-0005): banner reinstall печатается ВСЕГДА, включая --yes,
// ДО решения гейта; напечатанное — рендер сеама deploy.ReinstallOutageBannerLines
// (литеральных копий нет); liveness-гейт — решение/flow/rc не меняет.
func TestReinstallBannerAlwaysPrintedInConfirmPath(t *testing.T) {
	joinedSeam := strings.Join(deploy.ReinstallOutageBannerLines(), "\n")

	out := captureStdout(t, func() {
		ok, err := reinstallConfirmGate(true, false, strings.NewReader(""))
		if err != nil || !ok {
			t.Fatalf("--yes: ok=%v err=%v — banner изменил flow (liveness-гейт)", ok, err)
		}
	})
	if !strings.Contains(out, joinedSeam) {
		t.Fatal("--yes: banner reinstall не напечатан или расходится с сеамом deploy.ReinstallOutageBannerLines")
	}

	out = captureStdout(t, func() {
		ok, err := reinstallConfirmGate(false, true, strings.NewReader("n\n"))
		if err != nil || ok {
			t.Fatalf("typed-отказ пробился иначе: ok=%v err=%v — banner изменил flow", ok, err)
		}
	})
	if !strings.Contains(out, joinedSeam) {
		t.Fatal("без --yes banner reinstall не напечатан или расходится с сеамом")
	}
	bi := strings.Index(out, "BLUE ЖИВ ДО ПОДТВЕРЖДЁННОГО GREEN")
	pi := strings.Index(out, "Введи y для продолжения")
	if bi < 0 || pi < 0 || bi > pi {
		t.Fatalf("banner reinstall обязан печататься ДО typed-промпта confirm (banner@%d, prompt@%d)", bi, pi)
	}
}

// Тот же wiring счётчиком: ровно один вызов печати banner reinstall на гейт.
func TestReinstallBannerEmittedOncePerGateCall(t *testing.T) {
	calls := 0
	saved := reinstallOutageBannerFn
	defer func() { reinstallOutageBannerFn = saved }()
	reinstallOutageBannerFn = func() { calls++ }

	ok, err := reinstallConfirmGate(true, false, strings.NewReader(""))
	if !ok || err != nil || calls != 1 {
		t.Fatalf("--yes: ok=%v err=%v вызовов=%d (ожидается 1, flow без изменений)", ok, err, calls)
	}
	calls = 0
	ok, err = reinstallConfirmGate(false, true, strings.NewReader("n\n"))
	if ok || err != nil || calls != 1 {
		t.Fatalf("typed-отказ: ok=%v err=%v вызовов=%d (ожидается 1, flow без изменений)", ok, err, calls)
	}
}

// TestReinstallCommandWired — команда зарегистрирована, флаги на месте,
// help несёт контракт ADR-0005 P2 честно (формула, MustReuse, путь возврата).
func TestReinstallCommandWired(t *testing.T) {
	root := fullRoot()
	cmd, _, err := root.Find([]string{"reinstall"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("kgate reinstall отсутствует или не исполним: %v", err)
	}
	for _, flag := range []string{"yes", "dry-run"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("нет флага --%s у reinstall", flag)
		}
	}
	for _, want := range []string{"swap-after-confirm", "MustReuse", "СЛОМАННАЯ ЗАМЕНА", "zero-delta", "фаза P3 (survivor на роутере)", ":222"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("help reinstall без %q", want)
		}
	}
	// волна 3B design P3-5: help обязан нести ФАКТИЧЕСКИЙ порядок фаз после
	// 852e04c (каскад A1 #6) — system configuration save ДО сноса blue-aside,
	// текст «снос → save» был ложным.
	si, ti := strings.Index(cmd.Long, "system configuration save"), strings.Index(cmd.Long, "снос blue-aside")
	if si < 0 || ti < 0 || si > ti {
		t.Errorf("help reinstall врёт о порядке фаз: save@%d, снос@%d (ожидается save→снос)", si, ti)
	}
	// волна 3B quality P3-4: retention — из единой константы deploy
	if !strings.Contains(cmd.Long, deploy.BackupRetentionPolicyText) {
		t.Error("help reinstall потерял интерполяцию retention из deploy.BackupRetentionPolicyText")
	}
}
