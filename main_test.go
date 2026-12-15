package main

// CLI-структурные тесты фикса-волн каскада (P1-1, волна 2 P3-6/P3-8):
// команда `kgate routes rollback` существует и несёт rollback-семантику;
// serve отказывает на битом конфиге НА СЛОЕ RunE (до daemon.New);
// исполнение rollback без --print на не-роутере — громкий отказ.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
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

	// --print не обязан быть роутером: скрипт печатается без исполнения
	if err := cmd.Flags().Set("print", "true"); err != nil {
		t.Fatal(err)
	}
	defer cmd.Flags().Set("print", "false") //nolint:errcheck — сброс флага
	if err := cmd.RunE(cmd, nil); err != nil {
		t.Errorf("--print на не-роутере обязан печатать скрипт без отказа: %v", err)
	}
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
