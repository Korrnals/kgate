package deploy

// Поле: deploy из локального конфига БЕЗ блока ru_exit перетёр включение на
// роутере (uri остался, enabled пропал — демон стартовал off). Контракт:
// блок ru_exit живёт на роутере; отсутствующий локальный блок не гасит
// включение, задекларированный локальный побеждает осознанно.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/subscribe"
)

const routerYamlWithRUExit = `host: 192.0.2.1
server_ip: 192.0.2.10
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://acct:not-a-secret@cdn.example:443,20000-50000/?sni=ru.example
    node: auto
    account_ref: sub:60147712cdea
    fronts:
      - name: cloud.ru
        address: 176.109.101.84
        port: 443
      - name: beget
        address: 45.147.176.185
        port: 443
        cdn_hy2: down
        note: прямой адрес жив, через cdn hy2 нет
`

func deployRunner(t *testing.T, laptopYaml string) (*Runner, *fakeTransport) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(path, []byte(laptopYaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := model.Load(path)
	if err != nil {
		t.Fatalf("Load ноутбука: %v", err)
	}
	c.API.CA = filepath.Join(dir, "ca.crt") // серты — в temp, не в $HOME
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return routerYamlWithRUExit, nil
		}
		// OSC CA-preflight (фаза-1 К2): фейковый роутер тестов — чистая
		// установка (роутерного ca.crt нет) — preflight проходит без конфликта
		if strings.Contains(script, "sha256sum") {
			return "KGATE_CA=absent", nil
		}
		return "", nil
	}}
	r.ssh = tr
	return r, tr
}

func TestConfigAndCerts_MergesRouterRUExit(t *testing.T) {
	// ноутбучный конфиг вообще без блока ru_exit
	laptop := "host: 192.0.2.1\nserver_ip: 192.0.2.10\napi:\n  ca: PLACEHOLDER\n"
	r, tr := deployRunner(t, strings.Replace(laptop, "PLACEHOLDER", trTempCA(t), 1))
	captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if len(tr.uploads) == 0 {
		t.Fatal("yaml не загружен на роутер")
	}
	// roundtrip через model.Load: включение пережило deploy
	dir := t.TempDir()
	out := filepath.Join(dir, "rendered.yaml")
	if err := os.WriteFile(out, tr.uploads[0], 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := model.Load(out)
	if err != nil {
		t.Fatalf("model.Load отрендеренного yaml: %v", err)
	}
	rx := merged.Subscription.RUExit
	if !rx.Enabled {
		t.Fatal("enabled потерян при deploy — включение не переживает deploy")
	}
	if !strings.Contains(rx.URI, "443,20000-50000") {
		t.Fatalf("uri потерян/обрезан: %q", rx.URI)
	}
	if rx.Node != "auto" || rx.AccountRef == "" || len(rx.Fronts) != 2 {
		t.Fatalf("хвост блока потерян: node=%q ref=%q fronts=%d", rx.Node, rx.AccountRef, len(rx.Fronts))
	}
	if !strings.Contains(string(tr.uploads[0]), "cdn hy2 нет") {
		t.Fatalf("декларация фронтов (пометка beget) потеряна; payload:\n%s", tr.uploads[0])
	}
	if merged.API.CA != "/opt/etc/kgate/ca.crt" {
		t.Fatalf("router-вариант api-путей потерян: %q", merged.API.CA)
	}
}

func TestConfigAndCerts_DeclaredRUExitWins(t *testing.T) {
	// локальный блок задекларирован (осознанный off на ноутбуке) — побеждает
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
subscription:
  ru_exit:
    enabled: false
    uri: hysteriaia2://not-a-real-scheme-placeholder@laptop.example:443/
`
	r, tr := deployRunner(t, laptop)
	captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if len(tr.uploads) == 0 {
		t.Fatal("yaml не загружен на роутер")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "rendered.yaml")
	if err := os.WriteFile(out, tr.uploads[0], 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := model.Load(out)
	if err != nil {
		t.Fatalf("model.Load: %v", err)
	}
	rx := merged.Subscription.RUExit
	if rx.Enabled {
		t.Fatal("задекларированный локальный off должен побеждать")
	}
	if !strings.Contains(rx.URI, "laptop.example") {
		t.Fatalf("локальный uri должен побеждать: %q", rx.URI)
	}
}

func trTempCA(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "ca.crt")
}

// Field-repro 23.12 (27fe5bdd): ноутбучный yaml несёт enabled+exit_devices
// БЕЗ uri — deploy обязан сохранить роутерную учётку (uri/account_ref),
// режим и opt-in список остаются локальными. Roundtrip через model.Load.
func TestConfigAndCerts_PartialDeclarationPreservesRouterURI(t *testing.T) {
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
subscription:
  ru_exit:
    enabled: true
    exit_devices:
      - abyss
`
	r, tr := deployRunner(t, laptop)
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if !strings.Contains(out, "учётка ru_exit сохранена") {
		t.Fatalf("нет честной строки о сохранении учёта:\n%s", out)
	}
	if len(tr.uploads) == 0 {
		t.Fatal("yaml не загружен на роутер")
	}
	rendered := filepath.Join(t.TempDir(), "rendered.yaml")
	if err := os.WriteFile(rendered, tr.uploads[0], 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := model.Load(rendered)
	if err != nil {
		t.Fatalf("model.Load отрендеренного yaml: %v", err)
	}
	rx := merged.Subscription.RUExit
	if !strings.Contains(rx.URI, "443,20000-50000") {
		t.Fatalf("роутерный uri затёрт частичной декларацией: %q", rx.URI)
	}
	if rx.AccountRef != "sub:60147712cdea" {
		t.Fatalf("account_ref не сохранён: %q", rx.AccountRef)
	}
	if !rx.Enabled {
		t.Fatal("локальный enabled потерян")
	}
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "abyss" {
		t.Fatalf("локальный exit_devices потерян: %v", rx.ExitDevices)
	}
}

// Полная локальная декларация (ru_exit со своим uri + своя секция policies)
// читает роутерный yaml РОВНО ОДИН раз — и только union-merge policies
// (каскад P1-3: ключи роутерной фиксации доезжают даже при полной локальной
// декларации); ru_exit-merge НЕ читает (локальный блок полон). Кэш на прогон:
// второй merge (стадия Policies) в транспорт не ходит.
func TestConfigAndCerts_DeclaredWithURI_NoRouterRead(t *testing.T) {
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
policies:
  segments:
    Home: VPN
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`
	r, tr := deployRunner(t, laptop)
	captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	reads := 0
	for _, s := range tr.scripts {
		if strings.Contains(s, "cat /opt/etc/kgate/kgate.yaml") {
			reads++
		}
	}
	if reads != 1 {
		t.Fatalf("роутерный yaml при полной локальной декларации читается ровно один раз (union policies), прочитан %d", reads)
	}
}

// managed-набор passthrough стадии Files(): ЭФФЕКТИВНАЯ декларация ru_exit —
// локальная ИЛИ роутерная. Laptop без uri (поле 23.12) не делает ru-exit
// операторским: после ротации кредов деплой не должен падать fail-loud
// «расхождение версий» (класс самострела f1e759e8).
func TestManagedRenderTags_EffectiveDeclaration(t *testing.T) {
	// локального uri нет, роутерный yaml несёт учётку → managed
	laptop := "host: 192.0.2.1\nserver_ip: 192.0.2.10\napi:\n  ca: PLACEHOLDER\n"
	r, _ := deployRunner(t, strings.Replace(laptop, "PLACEHOLDER", trTempCA(t), 1))
	if m := r.managedRenderTags(); !m[subscribe.RuntimeTagRUExit] {
		t.Fatal("роутерная декларация не сделала ru-exit managed — ротация уронит деплой")
	}

	// локальный uri есть → managed без чтения роутерного yaml
	laptopFull := laptop + "subscription:\n  ru_exit:\n    uri: hysteria2://local:not-a-secret@laptop.example:443/\n"
	r2, tr2 := deployRunner(t, strings.Replace(laptopFull, "PLACEHOLDER", trTempCA(t), 1))
	if m := r2.managedRenderTags(); !m[subscribe.RuntimeTagRUExit] {
		t.Fatal("локальная декларация не сделала ru-exit managed")
	}
	for _, s := range tr2.scripts {
		if strings.Contains(s, "cat /opt/etc/kgate/kgate.yaml") {
			t.Fatal("роутерный yaml прочитан при локальном uri — не нужен")
		}
	}

	// роутерный yaml не прочитан → managed пуст (тег операторский, защита в силе)
	r3, tr3 := deployRunner(t, strings.Replace(laptop, "PLACEHOLDER", trTempCA(t), 1))
	tr3.respond = func(string) (string, error) { return "", os.ErrNotExist }
	if m := r3.managedRenderTags(); len(m) != 0 {
		t.Fatalf("без декларации managed должен быть пуст: %v", m)
	}
}
