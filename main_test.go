package main

// CLI-структурные тесты фикса-волн каскада (P1-1, волна 2 P3-6/P3-8):
// команда `kgate routes rollback` существует и несёт rollback-семантику;
// serve отказывает на битом конфиге НА СЛОЕ RunE (до daemon.New);
// исполнение rollback без --print на не-роутере — громкий отказ.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kgate/internal/deploy"
	"kgate/internal/model"
	"kgate/internal/subscribe"
)

func TestRoutesRollbackCommandExists(t *testing.T) {
	root := newRootCmd()
	cmd, _, err := root.Find([]string{"routes", "rollback"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("команда kgate routes rollback отсутствует или не исполняема: %v", err)
	}
	if cmd.Flags().Lookup("print") == nil {
		t.Error("у kgate routes rollback нет флага --print (пайп | ssh router sh)")
	}
	for _, want := range []string{"rollback", "tun"} {
		if !strings.Contains(cmd.Short+cmd.Long, want) {
			t.Errorf("краткое описание rollback без %q", want)
		}
	}
}

// serve — точка валидации конфига (каскад P2 Code-F5); волна 2 P3-8: тест
// ходит НА СЛОЕ RunE (newRootCmd → serve → RunE), а не валидатором напрямую —
// битый конфиг обязан отказать ДО daemon.New с валидационным текстом.
func TestServeRunE_RejectsBrokenConfigBeforeDaemon(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(cfgFile, []byte("dns:\n  aaaa: nonsense\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := newRootCmd()
	cmd, _, err := root.Find([]string{"serve"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("serve не найден/неисполним: %v", err)
	}
	old := cfgPath
	cfgPath = cfgFile // флаг-дефолт уже привязан newRootCmd: RunE читает var
	defer func() { cfgPath = old }()

	err = cmd.RunE(cmd, nil)
	if err == nil {
		t.Fatal("serve RunE обязан отказать на невалидном конфиге (до daemon.New)")
	}
	if !strings.Contains(err.Error(), "не прошёл валидацию") {
		t.Errorf("отказ не валидационного слоя RunE: %v", err)
	}
}

// волна 2 P3-6: исполнение rollback БЕЗ --print при отсутствии
// /opt/sbin/iptables — это не роутер (ноутбук): громкий отказ до /bin/sh.
func TestRoutesRollbackRunE_RouterGuardRefusesNonRouterHost(t *testing.T) {
	dir := t.TempDir()
	singboxCfg := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(singboxCfg, skel, 0600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(cfgFile, []byte("daemon:\n  singbox_config: "+singboxCfg+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := newRootCmd()
	cmd, _, err := root.Find([]string{"routes", "rollback"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("rollback не найден/неисполним: %v", err)
	}
	oldCfg, oldIpt := cfgPath, routerIptablesPath
	cfgPath = cfgFile
	routerIptablesPath = filepath.Join(dir, "iptables") // отсутствует = не роутер
	defer func() { cfgPath, routerIptablesPath = oldCfg, oldIpt }()

	err = cmd.RunE(cmd, nil)
	if err == nil {
		t.Fatal("исполнение rollback на не-роутере обязано отказывать (router-guard)")
	}
	if !strings.Contains(err.Error(), "это не роутер") {
		t.Errorf("отказ без честной причины: %v", err)
	}

	// --print не обязан быть роутером: скрипт печатается без исполнения.
	// Колесо 6 security P3-2: печать обязана сопровождать вывод предупреждением
	// об обходе гейта — В STDERR (stdout под пайп-контрактом «ТОЛЬКО sh-хвост»
	// остаётся чистым; строка предупреждения, уехавшая в ssh, исполнилась бы
	// как команда).
	if err := cmd.Flags().Set("print", "true"); err != nil {
		t.Fatal(err)
	}
	defer cmd.Flags().Set("print", "false") //nolint:errcheck — сброс флага
	out := captureStdout(t, func() {
		if err := cmd.RunE(cmd, nil); err != nil {
			t.Errorf("--print на не-роутере обязан печатать скрипт без отказа: %v", err)
		}
	})
	if !strings.HasPrefix(out, "#!/bin/sh") {
		t.Errorf("stdout --print обязан начинаться с хвоста (пайп в ssh), got %q", firstChars(out))
	}
	warn := captureStderr(t, func() {
		_ = cmd.RunE(cmd, nil)
	})
	for _, want := range []string{"В ОБХОД координационного гейта", "только вручную, зная окно"} {
		if !strings.Contains(warn, want) {
			t.Errorf("в предупреждении --print нет %q: %q", want, warn)
		}
	}
}

// captureStderr — перехват stderr (паттерн captureStdout); нужен пинам
// предупреждений, которым нельзя занимать stdout.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		io.Copy(&sb, r) //nolint:errcheck // читаем до закрытия writer
		done <- sb.String()
	}()
	fn()
	w.Close()
	os.Stderr = orig
	return <-done
}

// firstChars — усечённый срез для диагностики в Errorf.
func firstChars(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// serve — контракт валидатора на структурном слое (модель без yaml): отказ на
// неизвестном dns.aaaa/дубликате MAC/битой оси.
func TestServeConfigValidationContract(t *testing.T) {
	c := &model.Config{}
	c.DNS.AAAA = "nonsense"
	c.Policies.Devices = []model.DevicePolicy{
		{MAC: "aa:bb:cc:dd:ee:01", Policy: "VPN"},
		{MAC: "aa:bb:cc:dd:ee:01", Policy: "VPN"},
	}
	err := c.Validate()
	if err == nil {
		t.Fatal("битый конфиг обязан отклоняться валидацией (serve отказывает в старте)")
	}
}

// captureStdout — перехват stdout на время fn (ассерты консольного UX);
// паттерн internal/deploy/deploy_ndm_test.go.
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

// TestPrintPassthroughReport_Form — пин формы отчёта CLI-пути apply
// (printPassthroughReport, deployCmd RunE): канон микро-раунда-10,
// эталоны internal/daemon (TestSubscribeRefresh_PassthroughReportLogged)
// и internal/deploy (Files). Kept и агрегат штатных замен — %q-экранированы
// (log-spoofing-гигиена); per-tag «потеря» ровно для SkippedChanged
// (кри-волф канала потери: тег из SkippedUnchanged не кричит); Detours/
// Members — per-tag. Ноги дискриминации тел (идентичное/правленое) пиннуты
// на subscribe-слое (TestPassthrough_SkippedUnchangedDiscriminated) —
// здесь пинится только форма вывода третьего прод-потребителя.
func TestPrintPassthroughReport_Form(t *testing.T) {
	res := subscribe.PassthroughResult{
		Kept:             []string{"reality-out"},
		Skipped:          []string{"direct", "sub-old", "sub-proxy"},
		SkippedUnchanged: []string{"direct"},
		Detours:          []string{"dead-ref"},
		Members:          []string{"sub-proxy"},
	}
	out := captureStdout(t, func() { printPassthroughReport(res) })
	if !strings.Contains(out, `операторские аутбаунды сохранены (1): ["reality-out"]`) {
		t.Fatalf("Kept-строка без %q-экранирования (log-spoofing-гигиена): %q", "reality-out", out)
	}
	if !strings.Contains(out, `kgate-owned аутбаунды заменены штатно, тело живого без изменений (1): ["direct"]`) {
		t.Fatalf("агрегатная строка штатных замен отсутствует или не %q-экранирована: %q", "direct", out)
	}
	if n := strings.Count(out, "потеряна"); n != 2 {
		t.Fatalf("per-tag «потеря» ожидается ровно для SkippedChanged (sub-old, sub-proxy), в выводе %d: %q", n, out)
	}
	if !strings.Contains(out, `"sub-old"`) || !strings.Contains(out, `"sub-proxy"`) {
		t.Fatalf("настоящие потери не %q-экранированы: %q", "sub-old/sub-proxy", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "потеряна") && strings.Contains(l, `"direct"`) {
			t.Fatalf("кри-волф: «потеря» для неизменённого тела direct: %s", l)
		}
	}
	if !strings.Contains(out, `снесён висячий detour`) || !strings.Contains(out, `"dead-ref"`) {
		t.Fatalf("Detours-строка потеряна или без %q: %q", "dead-ref", out)
	}
	if !strings.Contains(out, `почищен member-список`) || !strings.Contains(out, `"sub-proxy"`) {
		t.Fatalf("Members-строка потеряна или без %q: %q", "sub-proxy", out)
	}

	// пустой отчёт обязан молчать (спам = кри-волф; эталон NoKeptNoSpam)
	if empty := captureStdout(t, func() { printPassthroughReport(subscribe.PassthroughResult{}) }); empty != "" {
		t.Fatalf("пустой PassthroughResult обязан печатать ноль строк: %q", empty)
	}

	// Kept == 0 (QA-находка волны-13): агрегат штатных замен печатается и
	// БЕЗ Kept-строки — агрегат про SkippedUnchanged, а не про Kept.
	// Мутация «связать агрегат с len(Kept)>0» обязана краситься.
	onlyUnchanged := captureStdout(t, func() {
		printPassthroughReport(subscribe.PassthroughResult{
			Skipped:          []string{"direct"},
			SkippedUnchanged: []string{"direct"},
		})
	})
	if !strings.Contains(onlyUnchanged, `kgate-owned аутбаунды заменены штатно, тело живого без изменений (1): ["direct"]`) {
		t.Fatalf("агрегат штатных замен пропал при пустом Kept: %q", onlyUnchanged)
	}
	if strings.Contains(onlyUnchanged, "операторские аутбаунды сохранены") {
		t.Fatalf("Kept-строка напечатана при пустом Kept: %q", onlyUnchanged)
	}
}

// Спутник ревизии ADR-0004 (C1b): status/status dns/deploy без конфига
// обязаны печатать ЕДИНЫЙ громкий указатель на `kgate setup` (прецедент
// fatal-строк client.go), а не Connection refused из глубины клиента.
// Текст — одна функция (setupEntryPointer); оба верба грузят конфиг только
// через loadOrSetupPointer → гвард.
func TestSetupPointerSingleText(t *testing.T) {
	root := newRootCmd()
	for _, path := range [][]string{{"status"}, {"deploy"}} {
		cmd, _, err := root.Find(path)
		if err != nil || cmd == nil || cmd.RunE == nil {
			t.Fatalf("верб %v отсутствует или не исполним: %v", path, err)
		}
	}
	txt := setupEntryPointer("/opt/etc/kgate/kgate.yaml")
	for _, want := range []string{"kgate setup", "ADR-0004", "/opt/etc/kgate/kgate.yaml", "FAIL"} {
		if !strings.Contains(txt, want) {
			t.Errorf("указатель без %q:\n%s", want, txt)
		}
	}
	if n := strings.Count(txt, "kgate setup"); n != 1 {
		t.Errorf("указатель называет вход %d раз (ожидается один): %s", n, txt)
	}
}

// Спутник ноги C2: `kgate setup --rotate` существует, help описывает ротацию
// (recovery-класс: новый ключ, verify-окно, never-clobber, админ-пароль один
// раз) — флаг без описанной семантики = недокументированный деструктив.
func TestPurgeFlagWired(t *testing.T) {
	root := newRootCmd()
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
	root := newRootCmd()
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

func TestSetupRotateFlagWired(t *testing.T) {
	root := newRootCmd()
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
}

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

// TestRoutesRollbackWiring_GateBeforeMutations — фикс-волна 5C quality P10:
// на роутерном (не --print) пути `kgate routes rollback` координационный
// гейт штампов обязан стоять ДО netlink-очистки и sh-хвоста (wiring-пин по
// исходнику runE: порядок строк в main.go). --print — выше гейта (read-only).
func TestRoutesRollbackWiring_GateBeforeMutations(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	iGate := strings.Index(s, "RoutesRollbackCoordinationRefusal")
	iNetlink := strings.Index(s, "daemon.RouteRollback(load()")
	iSh := strings.Index(s, `exec.Command("/bin/sh", "-s")`)
	if iGate < 0 || iNetlink < 0 || iSh < 0 {
		t.Fatalf("маркеры не найдены (gate=%d netlink=%d sh=%d) — проводка переименована, обнови пин осознанно", iGate, iNetlink, iSh)
	}
	if iGate > iNetlink || iGate > iSh {
		t.Errorf("гейт штампов обязан идти до netlink-очистки и sh-хвоста: gate@%d netlink@%d sh@%d", iGate, iNetlink, iSh)
	}
	if iPrint := strings.Index(s, "if rollbackPrint {"); iPrint < 0 || iPrint > iGate {
		t.Errorf("--print обязан возвращаться ДО гейта (read-only вывод не кирпичим): print@%d gate@%d", iPrint, iGate)
	}
}
