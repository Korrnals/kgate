package cli

// cli_test.go — CLI-структурные тесты фикса-волн каскада (P1-1, волна 2
// P3-6/P3-8): команда `kgate routes rollback` существует и несёт
// rollback-семантику; serve отказывает на битом конфиге НА СЛОЕ RunE (до
// daemon.New); исполнение rollback без --print на не-роутере — громкий
// отказ. Перенесены из main_test.go волной F Phase 2 (cli-экстракция) без
// ослабления ассертов; тесты деплой-семейства уехали в internal/deployer,
// полный реестр команд пинит golden в main (package main) — ADR-0006
// Phase 2 гейт.

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

func TestRoutesRollbackCommandExists(t *testing.T) {
	root := NewRootCmd(Assets{})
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
// ходит НА СЛОЕ RunE (NewRootCmd → serve → RunE), а не валидатором напрямую —
// битый конфиг обязан отказать ДО daemon.New с валидационным текстом.
func TestServeRunE_RejectsBrokenConfigBeforeDaemon(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(cfgFile, []byte("dns:\n  aaaa: nonsense\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := NewRootCmd(Assets{})
	cmd, _, err := root.Find([]string{"serve"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("serve не найден/неисполним: %v", err)
	}
	old := cfgPath
	cfgPath = cfgFile // флаг-дефолт уже привязан NewRootCmd: RunE читает var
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
	skel, err := os.ReadFile(filepath.Join("..", "..", "examples", "etc", "sing-box", "config.json"))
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
	root := NewRootCmd(Assets{})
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

// Спутник ревизии ADR-0004 (C1b): status/status dns/deploy без конфига
// обязаны печатать ЕДИНЫЙ громкий указатель на `kgate setup` (прецедент
// fatal-строк client.go), а не Connection refused из глубины клиента.
// Текст — одна функция (setupEntryPointer); оба верба грузят конфиг только
// через loadOrSetupPointer → гвард.
//
// Волна F Phase 2: проверка «верб deploy зарегистрирован и исполним»
// переехала в golden-тест полного реестра (package main:
// cli.NewRootCmd + deployer.RegisterCommands); здесь — текст указателя и
// роутерный верб status (deploy в кликовом корне сознательно отсутствует:
// cli не знает про deploy-семейство).
func TestSetupPointerSingleText(t *testing.T) {
	root := NewRootCmd(Assets{})
	for _, path := range [][]string{{"status"}} {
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

// TestRoutesRollbackWiring_GateBeforeMutations — фикс-волна 5C quality P10:
// на роутерном (не --print) пути `kgate routes rollback` координационный
// гейт штампов обязан стоять ДО netlink-очистки и sh-хвоста (wiring-пин по
// исходнику runE: порядок строк в исходнике команды). --print — выше гейта
// (read-only).
//
// Волна F Phase 2: исходник переехал из main.go в internal/cli/cli.go
// (routes остаётся роутерным глаголом); пин порядка — тот же.
func TestRoutesRollbackWiring_GateBeforeMutations(t *testing.T) {
	src, err := os.ReadFile("cli.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	// Круг 11 quality P3-4 (comment-якорь): скобка в хвосте иглы обязательна —
	// первое вхождение ИДЕНТИФИКАТОРА стоит в комментарии :145
	// («Daemon.RoutesRollbackCoordinationRefusal,») и пин молча якорился на
	// него, а не на строку вызова; форма «Идентификатор(» — вызов.
	iGate := strings.Index(s, "RoutesRollbackCoordinationRefusal(")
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
