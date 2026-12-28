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
		window  string        // "" = нет файла; "_dir" = каталог вместо файла
		epoch   string        // "" = нет
		blue    bool          // живой материал в aside
		mtAgo   time.Duration // C4 (security N4): форсированный возраст mtime window-слота
		wantErr string
		wantLog string
	}{
		{"чисто", "", "", false, 0, "", ""},
		{"живой strict", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-1\n", now.Add(-time.Minute).Unix()), "", false, 0, "ЖИВОЕ окно reinstall", ""},
		{"живой LEGACY", fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-time.Minute).Unix()), "", false, 0, "ЖИВОЕ окно reinstall", ""},
		{"протухший strict без материала", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-none\n", now.Add(-2*reinstallSurvivorTTL).Unix()), "", false, 0, "", "ПРОТУХШИЙ"},
		{"протухший LEGACY (parity-строка, колесо 6 QA-nit)", fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-2*reinstallSurvivorTTL).Unix()), "", false, 0, "", "LEGACY"},
		{"протухший strict с материалом", "_material", "", false, 0, "ЖИВОЙ", ""}, // окно строится ниже (нужен путь blue в t.TempDir)
		{"битая форма", "opened=не-число\n", "", false, 0, "НЕПАРСИРУЕМЫЙ", ""},
		{"чужой op", fmt.Sprintf("opened=%d\nop=deploy\nblue=/x\n", now.Add(-time.Hour).Unix()), "", false, 0, "НЕПАРСИРУЕМЫЙ", ""},
		{"нечитаемый штамп (fail-closed)", "_dir", "", false, 0, "не прочитан", ""},
		{"живой deploy.epoch", "", fmt.Sprintf("%d", now.Add(-60*time.Second).Unix()), false, 0, "ЖИВОЙ штамп deploy.epoch", ""},
		{"протухший deploy.epoch", "", fmt.Sprintf("%d", now.Add(-10*time.Minute).Unix()), false, 0, "", ""},
		{"мусорный deploy.epoch (не окно)", "", "junk", false, 0, "", ""},
		// C4 N4 (security): НЕпарсируемый/будущий штамп с ДРЕВНИМ mtime —
		// вечный отказ rollback был (нарушение паритета MtimeBounded
		// reinstall/self-stop): mtime-граница снимает окно, откат проходит
		// ГРОМКО.
		{"битая форма + mtime>TTL → паритет MtimeBounded", "opened=не-число\n", "", false, reinstallSurvivorTTL + 5*time.Minute, "", "ГРОМКО"},
		{"будущий strict + mtime>TTL → паритет", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-none\n", now.Add(time.Hour).Unix()), "", false, reinstallSurvivorTTL + 5*time.Minute, "", "ГРОМКО"},
		{"будущий LEGACY + mtime>TTL → паритет", fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(time.Hour).Unix()), "", false, reinstallSurvivorTTL + 5*time.Minute, "", "ГРОМКО"},
		{"битая форма + mtime свежий → fail-closed отказ", "opened=не-число\n", "", false, time.Minute, "НЕПАРСИРУЕМЫЙ", ""},
		{"будущий strict + mtime свежий → fail-closed отказ", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-rb-blue-none\n", now.Add(time.Hour).Unix()), "", false, time.Minute, "ЖИВОЕ окно", ""},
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
				if tc.mtAgo > 0 {
					ts := now.Add(-tc.mtAgo)
					if err := os.Chtimes(d.reinstallWindowStampPath(), ts, ts); err != nil {
						t.Fatal(err)
					}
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
				if tc.mtAgo > 0 {
					ts := now.Add(-tc.mtAgo)
					if err := os.Chtimes(d.reinstallWindowStampPath(), ts, ts); err != nil {
						t.Fatal(err)
					}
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

// TestRoutesRollbackGate_StaleWithUnreadableAside — колесо 6 design P3-2:
// протухший strict-штамп с НЕЧИТАЕМЫМ blue-асайдом (stat-ошибка ≠ ENOENT)
// обязан отказывать, а не проходить WARN'ом «членов нет»: отсутствие
// материала отката должно быть ДОКАЗАНО (паритет CLI-side windowGate, где
// неклассифицированная проба асайда = отказ с 5C security P3). Грань —
// EACCES на chmod-000 каталоге; контроль тем же телом: читаемый пустой
// асайд остаётся WARN-pass (различение живёт в ошибке stat, не в теле).
func TestRoutesRollbackGate_StaleWithUnreadableAside(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root обходит chmod 000 — грань EACCES требует непривилегированного пользователя (env-skip)")
	}
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	// blue обязан быть ASCII (safeReinstallWindowPath) — отдельный MkdirTemp
	// (урок 5C: t.TempDir несёт имя сабтеста).
	bd, err := os.MkdirTemp("", "kgate-rb-eacces-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(bd, 0o755) // иначе RemoveAll под 000 не проходит
		_ = os.RemoveAll(bd)
	})
	if err := os.Chmod(bd, 0o000); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("opened=%d\nop=reinstall\nblue=%s\n", time.Now().Add(-2*reinstallSurvivorTTL).Unix(), bd)
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	err = d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) })
	if err == nil || !strings.Contains(err.Error(), "НЕ читается") {
		t.Fatalf("нечитаемый асайд обязан давать отказ (fail-closed), got err=%v logs=%v", err, logs)
	}
	for _, l := range logs {
		if strings.Contains(l, "продолжаю") {
			t.Fatalf("WARN-pass просочился вместе с отказом: %v", logs)
		}
	}
	// контроль: тот же штамп с читаемым ПУСТЫМ асайдом — WARN-pass как пинено
	if err := os.Chmod(bd, 0o755); err != nil {
		t.Fatal(err)
	}
	logs = nil
	if err := d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatalf("читаемый пустой асайд обязан проходить с WARN: %v", err)
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "ПРОТУХШИЙ") {
		t.Fatalf("WARN-лента отсутствия материала не напечатана: %v", logs)
	}
}

// Колесо 7 QA nit-1: unconditional-грань «неразрешимого асайда», не зависящая
// от uid (root-CI не слепнет, где chmod-000 ветка выше skip'ается): blue
// указывает на путь, РОДИТЕЛЬСКИЙ компонент которого — обычный файл →
// stat членов даёт ENOTDIR при любом пользователе → fail-closed отказ.
func TestRoutesRollbackGate_StaleWithUnresolvableAside(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	// отдельный MkdirTemp (урок 5C) + файл-родитель: blue=/.../blocker/aside
	bd, err := os.MkdirTemp("", "kgate-rb-notdir-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bd) })
	blocker := filepath.Join(bd, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("opened=%d\nop=reinstall\nblue=%s/aside\n", time.Now().Add(-2*reinstallSurvivorTTL).Unix(), blocker)
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if err := d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) }); err == nil ||
		!strings.Contains(err.Error(), "НЕ читается") {
		t.Fatalf("ENOTDIR-асайд обязан давать fail-closed отказ при любом uid, got err=%v logs=%v", err, logs)
	}
	for _, l := range logs {
		if strings.Contains(l, "продолжаю") {
			t.Fatalf("WARN-pass просочился вместе с отказом: %v", logs)
		}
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
