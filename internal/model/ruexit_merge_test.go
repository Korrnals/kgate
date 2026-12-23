package model

// ru-cred-sync (поле 23.12, карточка 27fe5bdd): deploy merge ru_exit не должен
// затирать роутерную учётку частичной локальной декларацией. Контракты:
//   - локальный блок БЕЗ uri (enabled/node/exit_devices) сохраняет роутерные
//     uri/account_ref; режим остаётся локальным;
//   - локальный uri — осознанная замена учёта, побеждает целиком;
//   - wholesale-ветка (локальный блок не декларирован) спасает локальный
//     exit_devices, когда роутерный блок списка не несёт;
//   - roundtrip через Load обязателен (класс ef28ffc7: писатель/merge обязан
//     производить форму, которую парсер переваривает целиком).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const mergeTestRouterURI = "hysteria2://acct:not-a-secret@cdn.example:443,20000-50000/?sni=ru.example"

func mergeTestRouter() *Config {
	r := &Config{}
	r.Subscription.RUExit.Enabled = true
	r.Subscription.RUExit.URI = mergeTestRouterURI
	r.Subscription.RUExit.Node = "auto"
	r.Subscription.RUExit.AccountRef = "sub:60147712cdea"
	r.Subscription.RUExit.Fronts = []RUExitFront{{Name: "cloud.ru", Address: "192.0.2.10", Port: 443}}
	return r
}

// roundtripRUExit — merge-результат маршалится и читается Load целиком
// (тег-гигиена скаляров, ef28ffc7): только так тест ловит форму, которую
// демон не переварит на рестарте.
func roundtripRUExit(t *testing.T, c *Config) *Config {
	t.Helper()
	yb, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "merged.yaml")
	if err := os.WriteFile(path, yb, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load merge-конфига: %v", err)
	}
	return loaded
}

// Field-repro 23.12: ноутбучный yaml несёт enabled+exit_devices БЕЗ uri —
// прежний block-level merge считал это полной декларацией и перетирал
// роутерный кред пустым (RU-выход умирал после deploy).
func TestMergeRUExitFrom_PartialDeclarationPreservesRouterCredential(t *testing.T) {
	laptop := &Config{}
	laptop.Subscription.RUExit.Enabled = true
	laptop.Subscription.RUExit.ExitDevices = []string{"abyss"}
	router := mergeTestRouter()

	laptop.MergeRUExitFrom(router)

	rx := laptop.Subscription.RUExit
	if rx.URI != mergeTestRouterURI {
		t.Fatalf("роутерный uri затёрт частичной декларацией: %q", rx.URI)
	}
	if rx.AccountRef != "sub:60147712cdea" {
		t.Fatalf("account_ref не сохранён из роутерного блока: %q", rx.AccountRef)
	}
	if !rx.Enabled {
		t.Fatal("локальный режим (enabled) должен остаться локальным")
	}
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "abyss" {
		t.Fatalf("локальный opt-in список потерян: %v", rx.ExitDevices)
	}
	// roundtrip: форма переживает парсер демона целиком
	loaded := roundtripRUExit(t, laptop)
	lrx := loaded.Subscription.RUExit
	if lrx.URI != mergeTestRouterURI || !lrx.Enabled || len(lrx.ExitDevices) != 1 {
		t.Fatalf("roundtrip потерял поля: enabled=%v uri=%q devices=%v", lrx.Enabled, lrx.URI, lrx.ExitDevices)
	}
}

// Локальный uri — осознанная замена учёта: побеждает вместе с локальным
// режимом; роутерные креды не подмешиваются.
func TestMergeRUExitFrom_LocalURIWins(t *testing.T) {
	laptop := &Config{}
	laptop.Subscription.RUExit.Enabled = false
	laptop.Subscription.RUExit.URI = "hysteria2://local:not-a-secret@laptop.example:443/"
	router := mergeTestRouter()

	laptop.MergeRUExitFrom(router)

	rx := laptop.Subscription.RUExit
	if !strings.Contains(rx.URI, "laptop.example") {
		t.Fatalf("локальный uri должен побеждать: %q", rx.URI)
	}
	if rx.Enabled {
		t.Fatal("локальный осознанный off должен побеждать")
	}
	if rx.AccountRef != "" {
		t.Fatalf("роутерный account_ref не подмешивается к локальному uri: %q", rx.AccountRef)
	}
}

// Недекларированный локальный блок (только exit_devices — поле не учитывается
// в RUExitDeclared): wholesale-принятие роутерного блока не должно терять
// opt-in список владельца, когда роутерный блок списка не несёт.
func TestMergeRUExitFrom_UndeclaredRescuesLocalExitDevices(t *testing.T) {
	laptop := &Config{}
	laptop.Subscription.RUExit.ExitDevices = []string{"abyss"}
	router := mergeTestRouter() // списка нет

	laptop.MergeRUExitFrom(router)

	rx := laptop.Subscription.RUExit
	if rx.URI != mergeTestRouterURI || !rx.Enabled {
		t.Fatalf("wholesale-принятие не состоялось: enabled=%v uri=%q", rx.Enabled, rx.URI)
	}
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "abyss" {
		t.Fatalf("локальный exit_devices потерян при wholesale-merge: %v", rx.ExitDevices)
	}
	loaded := roundtripRUExit(t, laptop)
	if len(loaded.Subscription.RUExit.ExitDevices) != 1 {
		t.Fatalf("roundtrip потерял exit_devices: %v", loaded.Subscription.RUExit.ExitDevices)
	}
}

// Роутерный список (писатель ru devices add/remove живёт на роутере)
// побеждает в wholesale-ветке: локальный список не подмешивается.
func TestMergeRUExitFrom_UndeclaredRouterDevicesWin(t *testing.T) {
	laptop := &Config{}
	laptop.Subscription.RUExit.ExitDevices = []string{"abyss"}
	router := mergeTestRouter()
	router.Subscription.RUExit.ExitDevices = []string{"tv"}

	laptop.MergeRUExitFrom(router)

	rx := laptop.Subscription.RUExit
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "tv" {
		t.Fatalf("роутерный список должен побеждать в wholesale-ветке: %v", rx.ExitDevices)
	}
}

// Роутерного блока нет (новая установка) — merge no-op, локальный не меняется.
func TestMergeRUExitFrom_NoRouterBlockNoop(t *testing.T) {
	laptop := &Config{}
	laptop.Subscription.RUExit.Enabled = true
	laptop.MergeRUExitFrom(nil)
	laptop.MergeRUExitFrom(&Config{})
	rx := laptop.Subscription.RUExit
	if rx.URI != "" || !rx.Enabled {
		t.Fatalf("merge без роутерного блока изменил локальный: enabled=%v uri=%q", rx.Enabled, rx.URI)
	}
}
