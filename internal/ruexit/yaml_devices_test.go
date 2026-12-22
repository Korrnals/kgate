package ruexit

// Per-device RU-EXIT v1.18.8: писатель exit_devices. Урок ef28ffc7 —
// продукт писателя обязан перевариваться model.Load ЦЕЛИКОМ (теги скаляров
// !!str, соседние bool/int не ломаются); WriteFile список никогда не трогает
// (нет пути стирания владельческого opt-in списка).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

// базовый yaml с tun-секцией: exit_devices без tun.segments валит Validate
// (поверхности рендера нет) — roundtrip гоняем на реалистичной форме.
const exitDevicesBase = "tun:\n  segments:\n    - Home\n"

func exitDevicesFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadValidate(t *testing.T, path string) model.Config {
	t.Helper()
	cfg, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate после писателя: %v", err)
	}
	return *cfg
}

// SetExitDevices → model.Load+Validate: список читается как []string,
// соседние скаляры сохраняют типы (enabled bool, port int — тег-гигиена).
func TestSetExitDevices_ModelLoadRoundtrip(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := WriteFile(path, State{Enabled: true, Node: NodeCloud}); err != nil {
		t.Fatal(err)
	}
	if err := SetExitDevices(path, []string{"abyss", "My-Host1.example"}); err != nil {
		t.Fatal(err)
	}
	cfg := loadValidate(t, path)
	rx := cfg.Subscription.RUExit
	if !rx.Enabled {
		t.Fatal("enabled соседа потерял тип bool после правки списка")
	}
	if rx.Node != NodeCloud {
		t.Fatalf("node = %q, want cloud.ru", rx.Node)
	}
	if len(rx.Fronts) != 2 || rx.Fronts[0].Port != 443 {
		t.Fatalf("fronts потеряли int-тип порта: %+v", rx.Fronts)
	}
	if len(rx.ExitDevices) != 2 || rx.ExitDevices[0] != "abyss" || rx.ExitDevices[1] != "My-Host1.example" {
		t.Fatalf("exit_devices прочитались неверно: %v", rx.ExitDevices)
	}
}

// Повторная правка заменяет предыдущий список (узел по ключу), а не
// дописывает второй.
func TestSetExitDevices_ReplacesPreviousList(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := SetExitDevices(path, []string{"abyss"}); err != nil {
		t.Fatal(err)
	}
	if err := SetExitDevices(path, []string{"laptop", "phone"}); err != nil {
		t.Fatal(err)
	}
	cfg := loadValidate(t, path)
	got := cfg.Subscription.RUExit.ExitDevices
	if len(got) != 2 || got[0] != "laptop" || got[1] != "phone" {
		t.Fatalf("повторная правка: %v, want [laptop phone]", got)
	}
}

// Пустой список — явная пустая последовательность: правило «дефолт ПУСТОЙ =
// ru-exit-правила НЕ рендерятся вовсе» читается из файла буквально.
func TestSetExitDevices_EmptyRendersExplicitSeq(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := SetExitDevices(path, []string{"abyss"}); err != nil {
		t.Fatal(err)
	}
	if err := SetExitDevices(path, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "exit_devices: []") {
		t.Fatalf("пустой список обязан рендериться явным []: %s", b)
	}
	cfg := loadValidate(t, path)
	if len(cfg.Subscription.RUExit.ExitDevices) != 0 {
		t.Fatalf("пустой список прочитался не пустым: %v", cfg.Subscription.RUExit.ExitDevices)
	}
}

// WriteFile (ru on/off/node) никогда не стирает exit_devices — узел
// проходит сквозь разбор WriteFile как есть (нет пути стирания списка).
func TestWriteFile_DoesNotTouchExitDevices(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := SetExitDevices(path, []string{"abyss"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, State{Enabled: false, Node: NodeBeget}); err != nil {
		t.Fatal(err)
	}
	cfg := loadValidate(t, path)
	rx := cfg.Subscription.RUExit
	if rx.Enabled {
		t.Fatal("WriteFile не выключил режим")
	}
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "abyss" {
		t.Fatalf("WriteFile стёр владельческий список: %v", rx.ExitDevices)
	}
}

// Секция ru_exit отсутствует (tun есть) — писатель строит путь
// subscription.ru_exit.exit_devices сам (клон формы WriteFile).
func TestSetExitDevices_CreatesMissingSection(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := SetExitDevices(path, []string{"abyss"}); err != nil {
		t.Fatal(err)
	}
	cfg := loadValidate(t, path)
	got := cfg.Subscription.RUExit.ExitDevices
	if len(got) != 1 || got[0] != "abyss" {
		t.Fatalf("список не создан с нуля: %v", got)
	}
}

// Мусор в списке писатель отвергает ДО записи (файл байт-в-байт прежний) —
// единый барьер model.ValidExitDeviceNames, та же форма отказа, что Validate.
func TestSetExitDevices_RejectsGarbage_NoPartialWrite(t *testing.T) {
	path := exitDevicesFile(t, exitDevicesBase)
	if err := SetExitDevices(path, []string{"abyss"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string][]string{
		"empty":     {""},
		"spaces":    {"   "},
		"shell":     {"a$(reboot)"},
		"colon":     {"1.2.3.4:4443"},
		"duplicate": {"abyss", "abyss"},
	} {
		if err := SetExitDevices(path, list); err == nil {
			t.Fatalf("%s: мусорное имя принято: %v", name, list)
		} else if !strings.Contains(err.Error(), "exit_devices") {
			t.Fatalf("%s: ошибка не называет поверхность: %v", name, err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("отказ писателя изменил файл (частичная запись)")
	}
	cfg := loadValidate(t, path)
	if len(cfg.Subscription.RUExit.ExitDevices) != 1 || cfg.Subscription.RUExit.ExitDevices[0] != "abyss" {
		t.Fatalf("после отказов список не прежний: %v", cfg.Subscription.RUExit.ExitDevices)
	}
}
