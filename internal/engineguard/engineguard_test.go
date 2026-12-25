package engineguard

// Тесты гарда полевого движка (k8-план v1.19.4 P1-2, приёмка код-уровня:
// юнит-тесты на mismatch/match). Инцидент 25.12: ipk 1.19.3 подменил
// полевой движок 1.14.11 на 1.14.10 — гард обязан сделать подмену ГРОМКОЙ
// (WARN + restore-подсказка), а совпадение — тихо-зелёным. Никакой сети и
// реальных /opt-путей: пин/движок/бэкап — временные файлы; exec версии —
// сеам engineVersionFn.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	sha1_1411 = "64063d77aa00000000000000000000000000000000000000000000000000aaaa" // полевой движок (префикс 64063d77 — из брифа)
	sha2_1410 = "fa6859910000000000000000000000000000000000000000000000000000bbbb" // чужой движок ipk 1.19.3 (префикс из Makefile)
)

// engineFixture — файл-«движок» с детерминированным содержимым; возвращает
// путь и sha256 этого файла (чек Check честно пересчитает).
func engineFixture(t *testing.T, body string) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := SHA256File(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, sum
}

func pinFixture(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "engine.pin")
	if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func pinAbsent(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "absent", "engine.pin") // каталога нет = файла нет
}

func withVersionFn(t *testing.T, fn func(string) (string, error)) {
	t.Helper()
	old := engineVersionFn
	engineVersionFn = fn
	t.Cleanup(func() { engineVersionFn = old })
}

// ---- ReadPin ----

func TestReadPin_Table(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		ver     string
		sha     string
		wantErr bool
	}{
		{"full", "version=1.14.11 sha256=" + sha1_1411, "1.14.11", sha1_1411, false},
		{"reordered", "sha256=" + sha1_1411 + " version=1.14.11", "1.14.11", sha1_1411, false},
		{"only version", "version=1.14.11", "1.14.11", "", false},
		{"only sha", "sha256=" + sha1_1411, "", sha1_1411, false},
		{"trailing newline + spaces", "  version=1.14.11 sha256=" + sha1_1411 + "  \n", "1.14.11", sha1_1411, false},
		{"uppercase hex lowered", "sha256=" + strings.ToUpper(sha1_1411[:8]) + sha1_1411[8:], "", sha1_1411, false},
		{"empty file", "", "", "", true},
		{"no keys", "sing-box 1.14.11", "", "", true},
		{"short sha", "sha256=64063d77", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := pinFixture(t, dir, tc.content)
			got, err := ReadPin(p)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("пин %q обязан быть нечитаемым", tc.content)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadPin: %v", err)
			}
			if got.Version != tc.ver || got.SHA256 != tc.sha {
				t.Fatalf("pin = %+v, want ver=%q sha-prefix=%q", got, tc.ver, ShortSHA(tc.sha))
			}
		})
	}
}

// ---- Check: match / mismatch / аномалии окружения ----

func TestCheck_Match(t *testing.T) {
	withVersionFn(t, func(string) (string, error) { return "1.14.11", nil })
	engine, sum := engineFixture(t, "#!/bin/sh\nexit 0\n")
	pin := pinFixture(t, t.TempDir(), "version=1.14.11 sha256="+sum)
	res := Check(engine, pin)
	if !res.Match() {
		t.Fatalf("совпадение обязано быть Match: %+v", res)
	}
	if res.FoundSHA != sum || res.FoundVersion != "1.14.11" {
		t.Fatalf("вердикт не несёт находки: %+v", res)
	}
}

func TestCheck_Mismatch_SHA(t *testing.T) {
	// Точный класс инцидента 25.12: пин поля = 1.14.11 (64063d77…),
	// пришедший движок = чужой (fa685991…). Громкий вердикт с атрибуцией.
	withVersionFn(t, func(string) (string, error) { return "1.14.10", nil })
	engine, _ := engineFixture(t, "foreign engine binary")
	pin := pinFixture(t, t.TempDir(), "version=1.14.11 sha256="+sha1_1411)
	res := Check(engine, pin)
	if res.Match() {
		t.Fatal("чужой движок обязан быть Mismatch")
	}
	if res.Status != StatusMismatch || res.Reason == "" {
		t.Fatalf("вердикт без причины: %+v", res)
	}
	lines := strings.Join(res.Loud(), "\n")
	for _, sub := range []string{"ГРОМКИЙ WARN", "sha256=" + ShortSHA(sha1_1411) + "…", "version=1.14.11", RestoreHint} {
		if !strings.Contains(lines, sub) {
			t.Fatalf("громкий WARN не содержит %q:\n%s", sub, lines)
		}
	}
}

func TestCheck_Mismatch_VersionLabelOnlyPin(t *testing.T) {
	// Пин без sha256 (слабая форма): единственный критерий — version-label.
	withVersionFn(t, func(string) (string, error) { return "1.14.10", nil })
	engine, _ := engineFixture(t, "binary")
	pin := pinFixture(t, t.TempDir(), "version=1.14.11")
	res := Check(engine, pin)
	if res.Status != StatusMismatch || !strings.Contains(res.Reason, "версия расходится") {
		t.Fatalf("version-only пин обязан мэтчить по версии: %+v", res)
	}
}

func TestCheck_Match_SHAWithStaleVersionLabel(t *testing.T) {
	// sha совпал, version-label пина устарел: движок = тот же артефакт →
	// Match (sha авторитетнее), причина несёт честную ноту про пин.
	withVersionFn(t, func(string) (string, error) { return "1.14.11", nil })
	engine, sum := engineFixture(t, "binary")
	pin := pinFixture(t, t.TempDir(), "version=1.14.9 sha256="+sum)
	res := Check(engine, pin)
	if !res.Match() {
		t.Fatalf("sha-совпадение обязано быть Match: %+v", res)
	}
	if !strings.Contains(res.Reason, "version-label") {
		t.Fatalf("Match обязан нести ноту об устаревшем пине: %+v", res)
	}
}

func TestCheck_NoPin_QuietSkip(t *testing.T) {
	withVersionFn(t, func(string) (string, error) { return "", nil })
	engine, _ := engineFixture(t, "binary")
	res := Check(engine, pinAbsent(t)) // файла пина нет
	if res.Status != StatusNoPin {
		t.Fatalf("легаси-инсталляция без пина = NoPin, got %+v", res)
	}
	if strings.Join(res.Loud(), "\n") == "" {
		t.Fatal("Loud() от NoPin не должен паниковать")
	}
}

func TestCheck_BadPin(t *testing.T) {
	withVersionFn(t, func(string) (string, error) { return "", nil })
	engine, _ := engineFixture(t, "binary")
	res := Check(engine, pinFixture(t, t.TempDir(), "мусор без ключей"))
	if res.Status != StatusBadPin {
		t.Fatalf("нечитаемый пин = BadPin, got %+v", res)
	}
}

func TestCheck_NoEngine(t *testing.T) {
	res := Check(filepath.Join(t.TempDir(), "absent"), pinFixture(t, t.TempDir(), "version=1.14.11"))
	if res.Status != StatusNoEngine {
		t.Fatalf("отсутствующий движок = NoEngine, got %+v", res)
	}
}

func TestCheck_VersionExecFails_SHAOnlyPinMismatch(t *testing.T) {
	// Пин без sha256: единственный критерий — версия; движок не исполнился →
	// тождество не подтверждено (fail-loud), а не тихий Match.
	withVersionFn(t, func(string) (string, error) { return "", os.ErrPermission })
	engine, _ := engineFixture(t, "binary")
	pin := pinFixture(t, t.TempDir(), "version=1.14.11")
	res := Check(engine, pin)
	if res.Status != StatusMismatch {
		t.Fatalf("неисполняемый движок при version-only пине обязан быть Mismatch: %+v", res)
	}
}

// ---- EnsureBackup ----

func TestEnsureBackup_CreatesRefreshesPreservesMode(t *testing.T) {
	engine, _ := engineFixture(t, "declared engine v2")
	backup := filepath.Join(t.TempDir(), "engine-backup", "sing-box")
	if err := os.MkdirAll(filepath.Dir(backup), 0o755); err != nil {
		t.Fatal(err)
	}
	// устаревший бэкап (v1) — обязан быть заменён только что подтверждённым
	if err := os.WriteFile(backup, []byte("declared engine v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBackup(engine, backup); err != nil {
		t.Fatalf("EnsureBackup: %v", err)
	}
	b, err := os.ReadFile(backup)
	if err != nil || string(b) != "declared engine v2" {
		t.Fatalf("бэкап не равен подтверждённому движку: %q (%v)", b, err)
	}
	st, err := os.Stat(backup)
	if err != nil || st.Mode()&0o100 == 0 {
		t.Fatalf("бэкап обязан остаться исполняемым: %v (%v)", st, err)
	}
	if _, err := os.Stat(backup + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("tmp-артефакт обязан быть убран (rename)")
	}
}

func TestEnsureBackup_MissingEngine_NoHalfState(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "engine-backup", "sing-box")
	if err := EnsureBackup(filepath.Join(t.TempDir(), "absent"), backup); err == nil {
		t.Fatal("EnsureBackup отсутствующего движка обязан вернуть ошибку")
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("полусохранённый бэкап недопустим")
	}
}

// ---- громкий рендер ----

func TestLoudWarn_MultiLineWithHint(t *testing.T) {
	var emitted []string
	for _, line := range (Result{
		Status: StatusMismatch,
		Pin:    Pin{Version: "1.14.11", SHA256: sha1_1411},
		Reason: "sha256 расходится",
	}).Loud() {
		emitted = append(emitted, line)
	}
	joined := strings.Join(emitted, "\n")
	if !strings.Contains(joined, RestoreHint) || !strings.Contains(joined, "engine-backup") {
		t.Fatalf("WARN обязан нести restore-подсказку с бэкап-путём:\n%s", joined)
	}
}
