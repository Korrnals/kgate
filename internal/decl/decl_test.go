package decl

// decl_test — форма файла и roundtrip ЕДИНОГО дома декларации (K7-B). Тесты
// переехали из internal/daemon/policy_persist_test.go вместе с телом
// AdoptPolicyLine: демон, клиент и deploy ходят в один API — контракт
// закрепляется здесь, у кода (владелец comment-дисциплины: fce7aeb).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// adopts-ключ fixtures (тот же конструктор, что у писателей: нормализация
// MAC в lower идёт самим prod-путём)
var declDeviceKey = bindings.DeviceKey("AA:BB:CC:DD:EE:FF")

const declAdoptFixture = `host: 192.0.2.1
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

func writeDeclFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readDeclFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("чтение %s: %v", path, err)
	}
	return string(b)
}

// Существующая device-строка: policy меняется НА МЕСТЕ, оси исключающей
// политики удаляются (иначе следующая загрузка kgate.yaml красная),
// комментарий и соседние секции сохраняются.
func TestAdoptPolicyLine_DeviceExistingRoundtrip(t *testing.T) {
	p := writeDeclFile(t, declAdoptFixture)
	changed, err := AdoptPolicyLine(p, declDeviceKey, "NO-VPN")
	if err != nil || !changed {
		t.Fatalf("adopt: changed=%v err=%v", changed, err)
	}
	body := readDeclFile(t, p)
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
	p := writeDeclFile(t, declAdoptFixture)
	if _, err := AdoptPolicyLine(p, declDeviceKey, "VPN"); err != nil {
		t.Fatal(err)
	}
	before := readDeclFile(t, p)
	changed, err := AdoptPolicyLine(p, declDeviceKey, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	if changed || readDeclFile(t, p) != before {
		t.Fatalf("идемпотентный adopt тронул файл: changed=%v", changed)
	}
}

// Строки нет — добавляется {mac, policy}; новый ключ попадает в roundtrip.
// Секции policies нет вовсе — она СОЗДАЁТСЯ (первый adopt там, где
// декларации не было — контракт дома, не ошибка).
func TestAdoptPolicyLine_DeviceAppendedAndSectionCreated(t *testing.T) {
	p := writeDeclFile(t, declAdoptFixture)
	if _, err := AdoptPolicyLine(p, bindings.DeviceKey("11:22:33:44:55:66"), "VPN"); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Policies.Devices) != 2 {
		t.Fatalf("append не доехал: %v", cfg.Policies.Devices)
	}
	empty := writeDeclFile(t, "host: 192.0.2.1\n")
	if _, err := AdoptPolicyLine(empty, bindings.DeviceKey("11:22:33:44:55:66"), "VPN"); err != nil {
		t.Fatalf("первый adopt без секции policies обязан создать её: %v", err)
	}
	if _, err := model.Load(empty); err != nil {
		t.Fatalf("созданная секция не грузится: %v", err)
	}
}

// Сегмент: скалярная форма меняется скаляром; объектная (матрица) — правит
// policy и ЧИСТИТ оси при исключающей политике; новый сегмент добавляется
// скаляром. Все три формы переживают model.Load.
func TestAdoptPolicyLine_SegmentForms(t *testing.T) {
	p := writeDeclFile(t, `host: 192.0.2.1
server_ip: 203.0.113.10
policies:
  segments:
    Home: VPN
    Bridge1:
      policy: VPN
      split: geo
`)
	if _, err := AdoptPolicyLine(p, bindings.SegmentKey("Home"), "NO-VPN"); err != nil {
		t.Fatal(err)
	}
	if _, err := AdoptPolicyLine(p, bindings.SegmentKey("Bridge1"), "NO-VPN"); err != nil {
		t.Fatal(err)
	}
	if _, err := AdoptPolicyLine(p, bindings.SegmentKey("New"), "VPN"); err != nil {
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

// RemovePolicyLine снимает строку цели, чужие записи и комментарии не трогает;
// запись restore возвращает поддерево ЦЕЛИКОМ (revert-путь демона).
func TestRemoveAndRestorePolicyNode_Roundtrip(t *testing.T) {
	p := writeDeclFile(t, declAdoptFixture)
	root, err := ReadYamlRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	captured := DeepCopyNode(FindDeclNode(root.Content[0], declDeviceKey))
	if captured == nil {
		t.Fatal("FindDeclNode не нашёл существующую запись")
	}
	if _, err := RemovePolicyLine(p, declDeviceKey); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := model.Load(p); err != nil {
		t.Fatalf("Load после remove: %v", err)
	}
	rootAfter, err := ReadYamlRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	if again := FindDeclNode(rootAfter.Content[0], declDeviceKey); again != nil {
		t.Fatal("строка не снята")
	}
	if _, err := RestorePolicyNode(p, declDeviceKey, captured); err != nil {
		t.Fatalf("restore: %v", err)
	}
	cfg, err := model.Load(p)
	if err != nil {
		t.Fatalf("Load после restore: %v", err)
	}
	dv := cfg.Policies.Devices[0]
	if dv.MAC != "aa:bb:cc:dd:ee:ff" || dv.Policy != "VPN" || dv.Protocols != "tcp" {
		t.Fatalf("поддерево возвращено не целиком: %+v", dv)
	}
}
