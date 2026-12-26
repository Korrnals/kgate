package daemon

// Тесты гарда движка при старте демона (k8-план v1.19.4 P1-2, инцидент
// 25.12: ipk 1.19.3 подменил полевой движок 1.14.11 → 1.14.10). Громкие
// каналы — logger (stdout → boot.log + kgate.log), пин/движок/бэкап —
// временные каталоги (сеамы enginePinPath/engineBackupPath). «Движок» —
// настоящий shell-скрипт, отвечающий на `version` (exec-путь Check
// проверяется по-настоящему); sha — честный SHA256File.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/engineguard"
	"kgate/internal/model"
)

// testSHAField — пин «полевого движка 1.14.11» (sha-префикс 64063d77 из
// брифа P1-2); заведомо не равен sha ни одной тестовой фикстуры.
const testSHAField = "64063d77aa00000000000000000000000000000000000000000000000000aaaa"

// engineScriptFixture — «движок»: shell-скрипт с честным ответом на version
// (путь exec-парсинга engineguard) и вычисленным sha256.
func engineScriptFixture(t *testing.T, dir, reportedVersion string) (string, string) {
	t.Helper()
	engine := filepath.Join(dir, "sing-box")
	body := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"version " + reportedVersion + "\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(engine, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := engineguard.SHA256File(engine)
	if err != nil {
		t.Fatal(err)
	}
	return engine, sum
}

func guardDaemon(t *testing.T, dir, engine string) *Daemon {
	t.Helper()
	cfg := &model.Config{}
	cfg.Daemon.SingBoxBin = engine
	return &Daemon{
		cfg:              cfg,
		enginePinPath:    filepath.Join(dir, "engine.pin"),
		engineBackupPath: filepath.Join(dir, "engine-backup", "sing-box"),
		engineStatePath:  filepath.Join(dir, "engine.guard-state"),
	}
}

func TestEngineGuardBoot_Match_BackupRefreshed(t *testing.T) {
	dir := t.TempDir()
	engine, sum := engineScriptFixture(t, dir, "1.14.11")
	d := guardDaemon(t, dir, engine)
	if err := os.WriteFile(d.enginePinPath, []byte("version=1.14.11 sha256="+sum+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	d.engineGuardBoot(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "движок соответствует пину") {
		t.Fatalf("match обязан быть одной тихой строкой: %v", lines)
	}
	if strings.Contains(joined, "ГРОМКИЙ WARN") {
		t.Fatalf("match не должен шуметь: %v", lines)
	}
	b, err := os.ReadFile(d.engineBackupPath)
	if err != nil {
		t.Fatalf("бэкап обязан быть создан при match: %v", err)
	}
	want, _ := os.ReadFile(engine)
	if string(b) != string(want) {
		t.Fatal("бэкап не равен подтверждённому движку")
	}
}

// Точный класс инцидента 25.12: пин поля 1.14.11 (64063d77…), пришедший
// движок — чужой (1.14.10, другой sha). Обязан быть ГРОМКИЙ WARN с пином,
// находкой и restore-подсказкой; бэкап при mismatch не трогается.
func TestEngineGuardBoot_Mismatch_LoudWarn(t *testing.T) {
	dir := t.TempDir()
	engine, _ := engineScriptFixture(t, dir, "1.14.10")
	d := guardDaemon(t, dir, engine)
	if err := os.WriteFile(d.enginePinPath, []byte("version=1.14.11 sha256="+testSHAField+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	d.engineGuardBoot(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{
		"engine-guard: ГРОМКИЙ WARN",
		"version=1.14.11 sha256=64063d77",
		"restore: cp /opt/etc/kgate/engine-backup/sing-box",
	} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("громкий WARN не содержит %q:\n%s", sub, joined)
		}
	}
	if _, err := os.Stat(d.engineBackupPath); !os.IsNotExist(err) {
		t.Fatal("mismatch обязан НЕ трогать бэкап (он — restore-источник прежнего пина)")
	}
}

func TestEngineGuardBoot_NoPin_QuietSkip(t *testing.T) {
	dir := t.TempDir()
	engine, _ := engineScriptFixture(t, dir, "1.14.11")
	d := guardDaemon(t, dir, engine)
	var lines []string
	d.engineGuardBoot(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "чек пропущен") || strings.Contains(joined, "ГРОМКИЙ WARN") {
		t.Fatalf("легаси-инсталляция без пина — тихая строка, got: %v", lines)
	}
}

func TestEngineGuardBoot_BadPin_Loud(t *testing.T) {
	dir := t.TempDir()
	engine, _ := engineScriptFixture(t, dir, "1.14.11")
	d := guardDaemon(t, dir, engine)
	if err := os.WriteFile(d.enginePinPath, []byte("мусор без ключей\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	d.engineGuardBoot(func(s string) { lines = append(lines, s) })
	if !strings.Contains(strings.Join(lines, "\n"), "пин движка нечитаем") {
		t.Fatalf("нечитаемый пин обязан быть громким: %v", lines)
	}
}

// B3 (v1.19.5): log-once-семантика тика гарда. Два старта демона над одним и
// тем же mismatch: первый — полный ГРОМКИЙ WARN-блок, второй — ОДНА строка-
// повтор (раньше каждый старт клал полный блок в kgate.log заново — «дубль»).
// Смена состояния (другой чужой движок) и Match→снова-чужой — re-arm: полный
// блок с первого тика.
func TestEngineGuardBoot_Mismatch_LogOnceThenRepeatSingleLine(t *testing.T) {
	dir := t.TempDir()
	engine, _ := engineScriptFixture(t, dir, "1.14.10")
	d := guardDaemon(t, dir, engine)
	if err := os.WriteFile(d.enginePinPath, []byte("version=1.14.11 sha256="+testSHAField+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	collect := func() string {
		var lines []string
		d.engineGuardBoot(func(s string) { lines = append(lines, s) })
		return strings.Join(lines, "\n")
	}
	first := collect()
	if !strings.Contains(first, "ГРОМКИЙ WARN") {
		t.Fatalf("первый старт обязан дать полный блок:\n%s", first)
	}
	second := collect()
	if strings.Contains(second, "ГРОМКИЙ WARN") || strings.Count(second, "\n") != 0 {
		t.Fatalf("второй старт над тем же mismatch обязан быть одной строкой-повтором, got:\n%s", second)
	}
	if !strings.Contains(second, "повтор") || !strings.Contains(second, "restore: ") {
		t.Fatalf("строка-повтор обязана нести состояние и restore-подсказку: %q", second)
	}
}

func TestEngineGuardBoot_ReArmOnEngineChangeAndAfterMatch(t *testing.T) {
	dir := t.TempDir()
	pinVer := "1.14.11"
	d := guardDaemon(t, dir, "")
	// «движок» — один и тот же путь с перезаписываемым содержимым (fixture):
	// смена содержимого = смена состояния гарда (другой sha/версия).
	writeEngine := func(ver string) string {
		e, _ := engineScriptFixture(t, dir, ver)
		d.cfg.Daemon.SingBoxBin = e
		return e
	}
	if err := os.WriteFile(d.enginePinPath, []byte("version="+pinVer+" sha256="+testSHAField+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeEngine("1.14.10") // первый чужой движок — состояние mismatch №1
	collect := func() string {
		var lines []string
		d.engineGuardBoot(func(s string) { lines = append(lines, s) })
		return strings.Join(lines, "\n")
	}
	if got := collect(); !strings.Contains(got, "НЕ соответствует объявленному пину") {
		t.Fatalf("чужой движок 1.14.10 обязан звать полным mismatch-блоком:\n%s", got)
	}
	if got := collect(); strings.Contains(got, "НЕ соответствует объявленному пину") || !strings.Contains(got, "повтор") {
		t.Fatalf("повтор того же mismatch обязан быть строкой-повтором:\n%s", got)
	}
	// движок сменили на ДРУГОЙ чужой — состояние изменилось: полный блок снова
	writeEngine("1.14.9")
	if got := collect(); !strings.Contains(got, "ГРОМКИЙ WARN") {
		t.Fatalf("смена чужого движка обязана перезвонить полным блоком (re-arm):\n%s", got)
	}
	// оператор восстановил полевой движок: Match снимает щеколду
	writeEngine("1.14.11")
	// sha фикстуры 1.14.11 ≠ testSHAField пина — для честного Match сеем пин
	// под фактический sha восстановленного движка
	e := d.cfg.Daemon.SingBoxBin
	sum, err := engineguard.SHA256File(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.enginePinPath, []byte("version="+pinVer+" sha256="+sum+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := collect(); !strings.Contains(got, "движок соответствует пину") {
		t.Fatalf("восстановленный движок обязан дать Match:\n%s", got)
	}
	if _, err := os.Stat(d.engineStatePath); !os.IsNotExist(err) {
		t.Fatalf("Match обязан снять щеколду: %v", err)
	}
	// и снова чужой: полный блок с первого тика (re-arm подтверждён)
	writeEngine("1.14.10")
	if err := os.WriteFile(d.enginePinPath, []byte("version="+pinVer+" sha256="+testSHAField+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := collect(); !strings.Contains(got, "ГРОМКИЙ WARN") {
		t.Fatalf("после Match новый mismatch обязан быть полным блоком с первого тика:\n%s", got)
	}
}
