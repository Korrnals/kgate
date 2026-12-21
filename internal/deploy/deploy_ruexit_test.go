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
