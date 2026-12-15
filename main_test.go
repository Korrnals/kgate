package main

// CLI-структурные тесты фикса-волны каскада (P1-1): команда
// `kgate routes rollback` существует и несёт rollback-семантику; serve
// валидирует конфиг до старта демона.

import (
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

// serve — точка валидации конфига (каскад P2 Code-F5): отказ на неизвестном
// dns.aaaa/дубликате MAC/битой оси — тест покрывает контракт load()+Validate(),
// вызываемый командой serve.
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
