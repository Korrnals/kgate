package daemon

// routes_rollback_gate_test — фикс-волна 5C quality P10: `kgate routes
// rollback` гейтится durable-штампами (живой reinstall.window/deploy.epoch →
// отказ; протухший без материала → WARN-pass; битый/нечитаемый → fail-closed).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRoutesRollbackGate_Table(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		window  string // "" = нет файла; "_dir" = каталог вместо файла
		epoch   string // "" = нет
		blue    bool   // живой материал в aside
		wantErr string
		wantLog string
	}{
		{"чисто", "", "", false, "", ""},
		{"живой strict", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-1\n", now.Add(-time.Minute).Unix()), "", false, "ЖИВОЕ окно reinstall", ""},
		{"живой LEGACY", fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-time.Minute).Unix()), "", false, "ЖИВОЕ окно reinstall", ""},
		{"протухший strict без материала", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-none\n", now.Add(-2*reinstallSurvivorTTL).Unix()), "", false, "", "ПРОТУХШИЙ"},
		{"протухший strict с материалом", "_material", "", false, "ЖИВОЙ", ""}, // окно строится ниже (нужен путь blue в t.TempDir)
		{"битая форма", "opened=не-число\n", "", false, "НЕПАРСИРУЕМЫЙ", ""},
		{"чужой op", fmt.Sprintf("opened=%d\nop=deploy\nblue=/x\n", now.Add(-time.Hour).Unix()), "", false, "НЕПАРСИРУЕМЫЙ", ""},
		{"нечитаемый штамп (fail-closed)", "_dir", "", false, "не прочитан", ""},
		{"живой deploy.epoch", "", fmt.Sprintf("%d", now.Add(-60*time.Second).Unix()), false, "ЖИВОЙ штамп deploy.epoch", ""},
		{"протухший deploy.epoch", "", fmt.Sprintf("%d", now.Add(-10*time.Minute).Unix()), false, "", ""},
		{"мусорный deploy.epoch (не окно)", "", "junk", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			blue := filepath.Join(dir, "blue-rb")
			d := &Daemon{intentPath: filepath.Join(dir, "intent")}
			var logs []string
			if tc.window == "_dir" {
				if err := os.Mkdir(d.reinstallWindowStampPath(), 0o755); err != nil {
					t.Fatal(err)
				}
			} else if tc.window != "" {
				if tc.window == "_material" {
					// blue-путь обязан быть ASCII (safeReinstallWindowPath),
					// а t.TempDir несёт имя сабтеста (кириллица) — отдельный
					// MkdirTemp с cleanup.
					bd, err := os.MkdirTemp("", "kgate-rb-blue-*")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.RemoveAll(bd) })
					blue = bd
					tc.window = fmt.Sprintf("opened=%d\nop=reinstall\nblue=%s\n", now.Add(-2*reinstallSurvivorTTL).Unix(), blue)
				}
				if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(tc.window), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "протухший strict с материалом" {
				if err := os.MkdirAll(blue, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(blue, reinstallSwapPairs[0][1]), []byte("BIN"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.epoch != "" {
				if err := os.WriteFile(d.deployEpochPath(), []byte(tc.epoch+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) })
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("неожиданный отказ: %v", err)
				}
				if tc.wantLog != "" {
					if len(logs) == 0 || !strings.Contains(logs[0], tc.wantLog) {
						t.Fatalf("WARN не напечатан (%q): %v", tc.wantLog, logs)
					}
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ожидался отказ (%s), got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestRoutesRollbackRefusalTextNamesMutatingSurface(t *testing.T) {
	// честность текста: отказ обязан называть команду и «ДО первой мутации»
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	body := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-2\n", time.Now().Add(-time.Minute).Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	err := d.RoutesRollbackCoordinationRefusal(func(string) {})
	if err == nil {
		t.Fatal("ожидался отказ")
	}
	for _, want := range []string{"routes rollback", "ЖИВОЕ окно reinstall", "ДО первой мутации"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("в тексте отказа нет %q: %v", want, err)
		}
	}
}
