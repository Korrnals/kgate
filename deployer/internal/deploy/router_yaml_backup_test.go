package deploy

// router_yaml_backup_test.go — L7/H9 (волна H, срез v1.19.8): находка
// ре-деплоя 31.12 — warnRouterYamlLosses ГОВОРИЛА про деликты, но писала
// поверх (dns.upstreams 2→1, dns.fallback.doh_tunnel 1→0 исчезли молча).
// Пины:
//   - скрипт бэкапа ИСПОЛНЯЕТСЯ локально (/bin/sh на машине сборки):
//     бэкап ДО записи, 0600, ABSENT/COLLIDE-ветки, ротация 4-го бэкапа
//     (последние 3);
//   - non-tty: loud WARN с путём бэкапа в каждой строке деликта + бэкап
//     без блокировки; ПОРЯДОК: скрипт бэкапа раньше upload kgate.yaml
//     («не для галочки» — и наоборот: без деликтов бэкапа нет);
//   - tty: [n] → деплой прерван, ноль мутаций стадии (ни бэкапа, ни
//     записи); [y] → бэкап + запись; закрытый pipe → [n]-ветка без зависания;
//   - отказ бэкапа / нечитаемый маркер → запись ОТМЕНЕНА (fail-loud);
//   - пины removedRouterSections/notice (E4-F4) не ослаблены — они в
//     router_yaml_diff_test.go, здесь только надстройка.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixWaveStamp — детерминированный UTC-штамп волнового бэкапа.
func fixWaveStamp(t *testing.T, stamp string) {
	t.Helper()
	tm, err := time.Parse("20060102T150405Z", stamp)
	if err != nil {
		t.Fatal(err)
	}
	saved := waveYamlBackupNow
	waveYamlBackupNow = func() time.Time { return tm }
	t.Cleanup(func() { waveYamlBackupNow = saved })
}

// runSh — исполнение скрипта бэкапа реальным /bin/sh (тот же скрипт, что
// уходит на роутер; пути параметризованы фикстурой).
func runSh(t *testing.T, script string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRouterYamlBackupScript_Basics(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(yamlPath, []byte("dns:\n  upstreams: [a, b]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bak := yamlPath + ".bak-wave-20261231T030405Z"
	out, err := runSh(t, routerYamlBackupScript(yamlPath, bak))
	if err != nil {
		t.Fatalf("зелёный бэкап: %v\n%s", err, out)
	}
	if !strings.Contains(out, "KGATE_YAML_BAK:OK "+bak) {
		t.Fatalf("нет маркер-строки OK: %s", out)
	}
	body, err := os.ReadFile(bak)
	if err != nil {
		t.Fatalf("бэкап не создан: %v", err)
	}
	if !strings.Contains(string(body), "upstreams: [a, b]") {
		t.Fatalf("бэкап не совпадает с затираемым: %q", body)
	}
	st, err := os.Stat(bak)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("бэкап обязан быть 0600, получил %v", st.Mode().Perm())
	}
	// COLLIDE: два выката в одну секунду — перезапись чужого бэкапа запрещена
	out2, err := runSh(t, routerYamlBackupScript(yamlPath, bak))
	if err == nil || !strings.Contains(out2, "KGATE_YAML_BAK:COLLIDE") {
		t.Fatalf("COLLIDE обязан краснеть rc=1: err=%v out=%s", err, out2)
	}
	// ABSENT: затираемого файла нет — не ошибка, бэкапа нет
	if err := os.Remove(yamlPath); err != nil {
		t.Fatal(err)
	}
	out3, err := runSh(t, routerYamlBackupScript(yamlPath, yamlPath+".bak-wave-20261231T030406Z"))
	if err != nil || !strings.Contains(out3, "KGATE_YAML_BAK:ABSENT") {
		t.Fatalf("ABSENT — зелёная ветка без бэкапа: err=%v out=%s", err, out3)
	}
	if _, err := os.Stat(yamlPath + ".bak-wave-20261231T030406Z"); err == nil {
		t.Fatal("при ABSENT бэкап-пустышка создан (для галочки)")
	}
}

// Ротация: 4-й бэкап сносит самый старый, выживают последние 3 (mtime
// расставляется вручную — в тесте все файлы рождаются в одну секунду,
// ls -1dt без этого двусмысленен; на роутере секунды разные).
func TestRouterYamlBackupScript_RotationKeeps3(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "kgate.yaml")
	// прошлое: ls -1dt сортирует по mtime, свежий cp всегда «теперь»;
	// старые бэкапы принудительно старше новых (часовые шаг-разницы)
	base := time.Now().UTC().Add(-10 * time.Hour).Truncate(time.Second)
	for i := 1; i <= 4; i++ {
		if err := os.WriteFile(yamlPath, []byte("rev: "+string(rune('0'+i))), 0o644); err != nil {
			t.Fatal(err)
		}
		stamp := base.Add(time.Duration(i) * time.Hour).Format("20060102T150405Z")
		bak := yamlPath + ".bak-wave-" + stamp
		if out, err := runSh(t, routerYamlBackupScript(yamlPath, bak)); err != nil {
			t.Fatalf("бэкап %d: %v\n%s", i, err, out)
		}
		// свежий cp получил mtime «теперь» — возвращаем к детерминированной
		// шкале (следующий прогон увидит его СТАРШЕ нового)
		if err := os.Chtimes(bak, base.Add(time.Duration(i)*time.Hour), base.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	alive := map[string]bool{}
	for _, e := range mustGlob(t, yamlPath+".bak-wave-*") {
		alive[filepath.Base(e)] = true
	}
	if len(alive) != 3 {
		t.Fatalf("после 4-го выката должно остаться 3 бэкапа, осталось %d: %v", len(alive), alive)
	}
	bakBase := filepath.Base(yamlPath) + waveYamlBakInfix
	if alive[bakBase+base.Add(time.Hour).Format("20060102T150405Z")] {
		t.Fatalf("самый старый бэкап не снесён (ротация молчит): %v", alive)
	}
	for i := 2; i <= 4; i++ {
		if !alive[bakBase+base.Add(time.Duration(i)*time.Hour).Format("20060102T150405Z")] {
			t.Fatalf("пережил ротацию не тот набор: %v", alive)
		}
	}
}

func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	m, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// фикстура деликта из находки 31.12: dns.upstreams 2→1 + дох-туннель секция
// пропала (2→0).
const h9RouterYaml = `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
    - server: 8.8.8.8
      proto: dot
  fallback:
    doh_tunnel:
      - url: https://dns.example/dns-query
`

// laptop-декларация: upstream всего один, fallback нет → деликты dns.upstreams
// 2→1 и dns.fallback 1→0.
const h9LaptopYaml = `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
api:
  ca: PLACEHOLDER
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`

// h9Runner — раннер с деликт-фикстурой; respond бэкапа ставит сам тест.
func h9Runner(t *testing.T) (*Runner, *fakeTransport) {
	t.Helper()
	r, tr := deployRunner(t, strings.Replace(h9LaptopYaml, "PLACEHOLDER", trTempCA(t), 1))
	base := tr.respond
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return h9RouterYaml, nil
		}
		return base(script)
	}
	return r, tr
}

// scriptIndex (индекс первого журнала-скрипта с подстрокой; upload-команды
// fakeTransport кладёт в тот же журнал) — общий хелпер, healthgate_test.go.

// Non-tty: WARN с путём бэкапа + сам бэкап ДО записи, дальше штатный выкат.
func TestGateRouterYaml_NonTtyBackupBeforeWrite(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t) // respond бэкапа — дефолт fakeTransport (OK)
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	bak := "/opt/etc/kgate/kgate.yaml.bak-wave-20261231T030405Z"
	for _, want := range []string{
		`"dns.upstreams": 2 → 1`,
		"бэкап: " + bak,
		"вернуть: cp " + bak,
		"правка владельца исчезнет",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("WARN-строка обязана несть %q:\n%s", want, out)
		}
	}
	bi := scriptIndex(tr, "kgate.yaml.bak-wave-20261231T030405Z")
	ui := scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml")
	if bi < 0 || ui < 0 || bi > ui {
		t.Fatalf("порядок нарушен: бэкап=%d, запись=%d (бэкап обязан идти ДО записи)\n%s", bi, ui, out)
	}
}

// Без деликтов — бэкапа нет («не бэкапить для галочки»).
func TestGateRouterYaml_NoDelictNoBackup(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := deployRunner(t, strings.Replace(h9LaptopYaml, "PLACEHOLDER", trTempCA(t), 1))
	base := tr.respond
	routerSameAsLaptop := `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
`
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return routerSameAsLaptop, nil
		}
		return base(script)
	}
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if i := scriptIndex(tr, "kgate.yaml.bak-wave-"); i >= 0 {
		t.Fatalf("бэкап без деликтов не нужен (галочка): скрипт найден в журнале\n%s", out)
	}
}

// tty [n]: деплой прерван, НОЛЬ мутаций стадии — ни бэкапа, ни записи.
func TestGateRouterYaml_TtyNoAbortsZeroMutations(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader("n\n"), true)
	out, died := fatalQuiet(t, func() { r.ConfigAndCerts(r.c) })
	if !died {
		t.Fatalf("[n] обязан прерывать деплой: %s", out)
	}
	for _, sub := range []string{"kgate.yaml.bak-wave-", "cat > /opt/etc/kgate/kgate.yaml"} {
		if scriptIndex(tr, sub) >= 0 {
			t.Fatalf("[n]: мутация %q всё-таки исполнена:\n%s", sub, out)
		}
	}
	if !strings.Contains(out, "не записан") && !strings.Contains(out, "НЕ перезаписан") {
		t.Fatalf("отказ обязан называть сохранность yaml:\n%s", out)
	}
}

// tty [y]: бэкап (до записи) + штатный выкат.
func TestGateRouterYaml_TtyYesBacksUpThenWrites(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader("y\n"), true)
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	bi := scriptIndex(tr, "kgate.yaml.bak-wave-20261231T030405Z")
	ui := scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml")
	if bi < 0 || ui < 0 || bi > ui {
		t.Fatalf("[y]: порядок бэкап→запись нарушен (%d/%d):\n%s", bi, ui, out)
	}
}

// tty + закрытый pipe (CI-ловушка): ответ нечитаем → [n]-ветка, без зависания
// и без записи (шов PurgeConfirm: closed stdin = безопасная ветка).
func TestGateRouterYaml_TtyClosedPipeSafeBranch(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader(""), true)
	out, died := fatalQuiet(t, func() { r.ConfigAndCerts(r.c) })
	if !died {
		t.Fatalf("закрытый stdin обязан вести в [n] (запись не угадывается):\n%s", out)
	}
	if scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml") >= 0 {
		t.Fatalf("закрытый stdin, но yaml записан:\n%s", out)
	}
	if !strings.Contains(out, "stdin закрыт") {
		t.Fatalf("ветка должна назвать причину:\n%s", out)
	}
}

// --yes: не спрашиваем, бэкап + loud WARN без блокировки (автоматизация).
func TestGateRouterYaml_YesFlagNoPromptBackupStillMandatory(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader("n\n"), true) // tty есть, но --yes старше
	r.SetAutoYes(true)
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if strings.Contains(out, "[y] перезаписать") {
		t.Fatalf("--yes не обязан спрашивать:\n%s", out)
	}
	bi := scriptIndex(tr, "kgate.yaml.bak-wave-20261231T030405Z")
	ui := scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml")
	if bi < 0 || ui < 0 || bi > ui {
		t.Fatalf("--yes: бэкап всё равно обязателен и ДО записи (%d/%d)", bi, ui)
	}
}

// Отказ бэкапа (rc) → запись ОТМЕНЕНА (fail-loud), kgate.yaml не тронут.
func TestGateRouterYaml_BackupFailureAbortsWrite(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader(""), false)
	base := tr.respond
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "kgate.yaml.bak-wave-") {
			return "cp: /opt/etc/kgate: Read-only file system", os.ErrPermission
		}
		return base(script)
	}
	out, died := fatalQuiet(t, func() { r.ConfigAndCerts(r.c) })
	if !died {
		t.Fatalf("отказ бэкапа обязан r.fatal: %s", out)
	}
	if !strings.Contains(out, "НЕ подтверждён") || !strings.Contains(out, "ОТМЕНЕНА") {
		t.Fatalf("отказ обязан назвать неотменённую запись:\n%s", out)
	}
	if scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml") >= 0 {
		t.Fatalf("запись случилась без бэкапа:\n%s", out)
	}
}

// Зелёный шаг без маркера (обрезанный вывод транспорта) — тоже отказ:
// подтверждение бэкапа — часть контракта.
func TestGateRouterYaml_BackupUnconfirmedAbortsWrite(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader(""), false)
	base := tr.respond
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "kgate.yaml.bak-wave-") {
			return "шум без маркеров", nil
		}
		return base(script)
	}
	out, died := fatalQuiet(t, func() { r.ConfigAndCerts(r.c) })
	if !died {
		t.Fatalf("нечитаемый маркер бэкапа обязан r.fatal: %s", out)
	}
	if !strings.Contains(out, "не подтверждён маркером") {
		t.Fatalf("причина обязана быть названа:\n%s", out)
	}
	if scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml") >= 0 {
		t.Fatalf("запись без подтверждения бэкапа:\n%s", out)
	}
}

// ABSENT (гонка с purge): не ошибка — запись идёт по плану, бэкап-пустышка
// не создаётся.
func TestGateRouterYaml_AbsentProceeds(t *testing.T) {
	fixWaveStamp(t, "20261231T030405Z")
	r, tr := h9Runner(t)
	r.SetPolicyStdin(strings.NewReader(""), false)
	base := tr.respond
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "kgate.yaml.bak-wave-") {
			return "KGATE_YAML_BAK:ABSENT", nil
		}
		return base(script)
	}
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if scriptIndex(tr, "cat > /opt/etc/kgate/kgate.yaml") < 0 {
		t.Fatalf("ABSENT не обязан блокировать выкат:\n%s", out)
	}
}

// Пин ротационной константы в скриптовом тексте (мутационный страж: смена
// keep без теста красит).
func TestRouterYamlBackupScript_RotationConstant(t *testing.T) {
	s := routerYamlBackupScript("/x/kgate.yaml", "/x/kgate.yaml.bak-wave-S")
	if !strings.Contains(s, "-gt") && !strings.Contains(s, "-gt 3") {
		t.Fatalf("ротация последних 3 не запинена в скрипте:\n%s", s)
	}
	if !strings.Contains(s, "chmod 600") || !strings.Contains(s, "ls -1dt") {
		t.Fatalf("0600/busybox-safe ls -1dt потеряны:\n%s", s)
	}
}
