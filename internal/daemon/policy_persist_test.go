package daemon

// policy_persist_test — фиксация daemon policy set-* (v1.19.2 D1, аудит
// 7711424d): baseline change-only + adopt строки в роутерный kgate.yaml на
// ОБЕИХ ветках set (включая already), отказ записи громкий и не откатывает
// применённый верб, отказ верба НЕ фиксирует, yaml переживает adopt'ы как
// model.Load (roundtrip — контракт секции policies), комментарийный
// discard-тест: правка adopt'ом не перетирает чужие секции.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// adopts-ключи fixtures (тот же конструктор, что у писателя: нормализация
// MAC в lower идёт самим prod-путём)
var bindsDeviceKey = bindings.DeviceKey("AA:BB:CC:DD:EE:FF")

func segK(name string) bindings.Key { return bindings.SegmentKey(name) }

func fixtureBaselinePath(t *testing.T, d *Daemon) string {
	t.Helper()
	return filepath.Join(filepath.Dir(d.cfg.SourcePath), "policy-baseline.json")
}

func readFixtureFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("чтение %s: %v", path, err)
	}
	return string(b)
}

// Первая команда утилиты = действие в обоих слоях: baseline-запись +
// adopt-строка в kgate.yaml + память, ПЛЮС штатный ndmc-верб.
func TestPersistSetDevice_BindsBaselineAndDeclaration(t *testing.T) {
	d, fake := policyTestDaemon(t) // pixel-phone bound VPN; set NO-VPN — не already
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if out["already"] == true {
		t.Fatal("ожидался применённый верб, получила already")
	}
	bp := fixtureBaselinePath(t, d)
	if b := readFixtureFile(t, bp); !strings.Contains(b, `"5c:eb:f6:aa:bb:01":"NO-VPN"`) {
		t.Fatalf("baseline не зафиксирован: %s", b)
	}
	yml := readFixtureFile(t, d.cfg.SourcePath)
	if !strings.Contains(yml, "policy: NO-VPN") || !strings.Contains(yml, "5c:eb:f6:aa:bb:01") {
		t.Fatalf("adopt-строка не в kgate.yaml:\n%s", yml)
	}
	if out["baseline"] != "записан" || !strings.Contains(out["declaration"].(string), "kgate.yaml") {
		t.Fatalf("статусы фиксации: %v / %v", out["baseline"], out["declaration"])
	}
	if _, ok := out["persist_error"]; ok {
		t.Fatalf("persist_error при успешной фиксации: %v", out["persist_error"])
	}
	// память = диск (configgen читает cfg.Policies)
	if len(d.cfg.Policies.Devices) != 1 || d.cfg.Policies.Devices[0].Policy != "NO-VPN" {
		t.Fatalf("in-memory policies не обновлены: %v", d.cfg.Policies.Devices)
	}
	// roundtrip: записанный yaml грузится моделью
	cfg, err := model.Load(d.cfg.SourcePath)
	if err != nil {
		t.Fatalf("model.Load после adopt: %v", err)
	}
	if len(cfg.Policies.Devices) != 1 || cfg.Policies.Devices[0].MAC != "5c:eb:f6:aa:bb:01" {
		t.Fatalf("roundtrip devices: %v", cfg.Policies.Devices)
	}
	_ = fake
}

// already-ветка (wave-1 C6): ноль ndmc-записей — НО фиксация обязана
// состояться: утилита вызвана успехом, намерение владельца переезжает в
// baseline и декларацию. Повтор той же команды — «без изменений» (flash).
func TestPersistAlreadyBranchFixesAndStaysQuiet(t *testing.T) {
	d, fake := policyTestDaemon(t)
	out, err := d.policySetDevice("pixel-phone", "VPN") // fixture: уже VPN
	if err != nil {
		t.Fatalf("already set: %v", err)
	}
	if out["already"] != true {
		t.Fatalf("ожидалась already-ветка: %v", out)
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot", "show running-config", "show ip policy",
	}, "already: ни bind-верба, ни save")
	bp := fixtureBaselinePath(t, d)
	if b := readFixtureFile(t, bp); !strings.Contains(b, `"5c:eb:f6:aa:bb:01":"VPN"`) {
		t.Fatalf("already-ветка не записала baseline: %s", b)
	}
	if !strings.Contains(readFixtureFile(t, d.cfg.SourcePath), "policy: VPN") {
		t.Fatal("already-ветка не усыновила строку в kgate.yaml")
	}

	// второй вызов: содержимое файлов то же — change-only дисциплина
	cmdsBefore := len(fake.cmds)
	out2, err := d.policySetDevice("pixel-phone", "VPN")
	if err != nil {
		t.Fatalf("повтор: %v", err)
	}
	for _, c := range fake.cmds[cmdsBefore:] {
		if strings.Contains(c, "ip hotspot host") || strings.Contains(c, "system configuration save") {
			t.Fatalf("повтор wrote ndmc: %v", fake.cmds[cmdsBefore:])
		}
	}
	if out2["baseline"] != "без изменений (flash не тронут)" {
		t.Fatalf("повтор baseline: %v", out2["baseline"])
	}
	if !strings.Contains(out2["declaration"].(string), "уже задекларировано") {
		t.Fatalf("повтор declaration: %v", out2["declaration"])
	}
}

// set none = unbind: ndm-верб no-формы, ключ УХОДИТ из baseline
// (Ø кодируется отсутствием), в декларации остаётся сентинел none
// (unbind-интент, зеркало adopt U4).
func TestPersistUnbindDropsBaselineKeepsSentinel(t *testing.T) {
	d, _ := policyTestDaemon(t)
	if _, err := d.policySetDevice("pixel-phone", "none"); err != nil {
		t.Fatalf("unbind: %v", err)
	}
	b := readFixtureFile(t, fixtureBaselinePath(t, d))
	if strings.Contains(b, "5c:eb:f6:aa:bb:01") {
		t.Fatalf("unbind оставил ключ в baseline: %s", b)
	}
	yml := readFixtureFile(t, d.cfg.SourcePath)
	if !strings.Contains(yml, "policy: none") {
		t.Fatalf("нет сентинела none в декларации:\n%s", yml)
	}
	if _, err := model.Load(d.cfg.SourcePath); err != nil {
		t.Fatalf("none-сентинел ломает Load: %v", err)
	}
}

// Отказ ndm-верба — фиксацию НЕ пишем: baseline = «что kgate ЗАПИСАЛ»,
// не «что просили»; полувбитое утверждение авторства хуже отсутствия.
func TestPersistBindFailureWritesNothing(t *testing.T) {
	d, fake := policyTestDaemon(t)
	fake.failOn = map[string]bool{"ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN": true}
	if _, err := d.policySetDevice("pixel-phone", "NO-VPN"); err == nil {
		t.Fatal("отказ верба обязан возвращать ошибку")
	}
	if _, err := os.Stat(fixtureBaselinePath(t, d)); !os.IsNotExist(err) {
		t.Fatalf("baseline создан при отказавшем вербе: %v", err)
	}
	if strings.Contains(readFixtureFile(t, d.cfg.SourcePath), "policies") {
		t.Fatal("декларация изменена при отказавшем вербе")
	}
}

// Битый baseline = «B неизвестен» (спека S1): писатель его НЕ перезатирает
// — иначе частичная запись выдумала бы kgate-авторство остальных ключей.
func TestPersistCorruptBaselineLoudNoClobber(t *testing.T) {
	d, _ := policyTestDaemon(t)
	bp := fixtureBaselinePath(t, d)
	if err := os.WriteFile(bp, []byte("{мусор"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err) // ndm применён — ответ не ошибка
	}
	if !strings.HasPrefix(out["baseline"].(string), "ОШИБКА") {
		t.Fatalf("битый baseline промолчан: %v", out["baseline"])
	}
	if !strings.Contains(out["persist_error"].(string), "baseline") {
		t.Fatalf("persist_error нет: %v", out["persist_error"])
	}
	if readFixtureFile(t, bp) != "{мусор" {
		t.Fatal("битый baseline перезаписан")
	}
}

// Отказ записи файлов (read-only каталог) — ГРОМКО в ответе, верб при этом
// остался применён (честная картинка, не откат и не молчание).
func TestPersistWriteFailureIsLoud(t *testing.T) {
	d, _ := policyTestDaemon(t)
	dir := filepath.Dir(d.cfg.SourcePath)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	out := map[string]any{}
	d.persistPolicySet(out, bindings.DeviceKey("5c:eb:f6:aa:bb:01"), "NO-VPN", "NO-VPN")
	if !strings.Contains(out["baseline"].(string), "ОШИБКА") {
		t.Fatalf("baseline-отказ молчит: %v", out["baseline"])
	}
	if !strings.Contains(out["declaration"].(string), "ОШИБКА") {
		t.Fatalf("declaration-отказ молчит: %v", out["declaration"])
	}
	pe, ok := out["persist_error"].(string)
	if !ok || !strings.Contains(pe, "фиксация не полная") {
		t.Fatalf("persist_error нет: %v", out["persist_error"])
	}
}

// ---- adoptPolicyLine: форма файла и roundtrip ----

const persistAdoptFixture = `host: 192.0.2.1
server_ip: 203.0.113.10
# комментарий владельца к секции — обязан пережить adopt
policies:
  segments:
    Home: VPN
  devices:
    - mac: aa:bb:cc:dd:ee:ff
      policy: VPN
      protocols: tcp
daemon:
  log_level: info
`

func writeAdoptFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Существующая device-строка: policy меняется НА МЕСТЕ, оси исключающей
// политики удаляются (иначе следующая загрузка kgate.yaml красная),
// комментарий и соседние секции сохраняются.
func TestAdoptPolicyLine_DeviceExistingRoundtrip(t *testing.T) {
	p := writeAdoptFile(t, persistAdoptFixture)
	changed, err := adoptPolicyLine(p, bindsDeviceKey, "NO-VPN")
	if err != nil || !changed {
		t.Fatalf("adopt: changed=%v err=%v", changed, err)
	}
	body := readFixtureFile(t, p)
	if !strings.Contains(body, "# комментарий владельца") || !strings.Contains(body, "log_level: info") {
		t.Fatalf("комментарий/соседняя секция потеряны:\n%s", body)
	}
	cfg, err := model.Load(p)
	if err != nil {
		t.Fatalf("model.Load после adopt: %v", err)
	}
	if len(cfg.Policies.Devices) != 1 {
		t.Fatalf("devices: %v", cfg.Policies.Devices)
	}
	dv := cfg.Policies.Devices[0]
	if dv.MAC != "aa:bb:cc:dd:ee:ff" || dv.Policy != "NO-VPN" || dv.Protocols != "" {
		t.Fatalf("устройство после adopt: %+v", dv)
	}
	if cfg.Policies.Segments["Home"] != "VPN" {
		t.Fatalf("чужая строка сегмента задета: %v", cfg.Policies.Segments)
	}
}

// Повтор того же adopt: changed=false, файл байт-в-байт тот же (flash и
// churn комментариев — не наш).
func TestAdoptPolicyLine_Idempotent(t *testing.T) {
	p := writeAdoptFile(t, persistAdoptFixture)
	if _, err := adoptPolicyLine(p, bindsDeviceKey, "VPN"); err != nil {
		t.Fatal(err)
	}
	before := readFixtureFile(t, p)
	changed, err := adoptPolicyLine(p, bindsDeviceKey, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	if changed || readFixtureFile(t, p) != before {
		t.Fatalf("идемпотентный adopt тронул файл: changed=%v", changed)
	}
}

// Строки нет — добавляется {mac, policy}; новый ключ попадает в roundtrip.
func TestAdoptPolicyLine_DeviceAppended(t *testing.T) {
	p := writeAdoptFile(t, persistAdoptFixture)
	if _, err := adoptPolicyLine(p, bindings.DeviceKey("11:22:33:44:55:66"), "VPN"); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Policies.Devices) != 2 {
		t.Fatalf("append не доехал: %v", cfg.Policies.Devices)
	}
}

// Сегмент: скалярная форма меняется скаляром; объектная (матрица) — правит
// policy и ЧИСТИТ оси при исключающей политике; новый сегмент добавляется
// скаляром. Все три формы переживают model.Load.
func TestAdoptPolicyLine_SegmentForms(t *testing.T) {
	p := writeAdoptFile(t, `host: 192.0.2.1
server_ip: 203.0.113.10
policies:
  segments:
    Home: VPN
    Bridge1:
      policy: VPN
      split: geo
`)
	if _, err := adoptPolicyLine(p, segK("Home"), "NO-VPN"); err != nil {
		t.Fatal(err)
	}
	if _, err := adoptPolicyLine(p, segK("Bridge1"), "NO-VPN"); err != nil {
		t.Fatal(err)
	}
	if _, err := adoptPolicyLine(p, segK("New"), "VPN"); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Policies.Segments["Home"] != "NO-VPN" || cfg.Policies.Segments["New"] != "VPN" {
		t.Fatalf("сегменты: %v", cfg.Policies.Segments)
	}
	sp := cfg.Policies.SegmentBindings["Bridge1"]
	if sp.Policy != "NO-VPN" || sp.Split != "" {
		t.Fatalf("объектная форма не зачищена: %+v", sp)
	}
}

// Сегментная память: set сегмента обновляет Segments И SegmentBindings
// (configgen читает полное матричное представление).
func TestApplyPolicyToMemorySegment(t *testing.T) {
	d, _ := policyTestDaemon(t)
	d.cfg.Policies = model.Policies{
		Segments:        map[string]string{"Home": "VPN"},
		SegmentBindings: map[string]model.SegmentPolicy{"Home": {Policy: "VPN", Split: "geo"}},
	}
	d.applyPolicyToMemory(segK("Home"), "NO-VPN")
	if d.cfg.Policies.Segments["Home"] != "NO-VPN" {
		t.Fatal("Segments не обновлён")
	}
	if sp := d.cfg.Policies.SegmentBindings["Home"]; sp.Policy != "NO-VPN" || sp.Split != "" {
		t.Fatalf("SegmentBindings не зачищен: %+v", sp)
	}
}
