package cli

// config_mask_test.go — KGATE/P36 (ночной полигон F-3): `kgate config view`
// — stdout-путь, а в yaml живёт subscription.url с токеном фида. Водим
// командный RunE (не только хелпер): plant-токен не должен появляться ни в
// stdout, ни в тексте отказа; маскированная форма — обязана; нечитаемые/
// складные формы url — громкая подавка печати (fail-closed), не открытый
// секрет и не тихая пустота.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	viewPlantURL   = "https://cdn.plantfeed.example/sub/PLANTtok-773c1f04a?keys=x"
	viewPlantToken = "PLANTtok-773c1f04a"
)

// runConfigView — `kgate config view` на данном тексте конфига через
// реальный RunE; возвращает перехваченный stdout и ошибку команды.
func runConfigView(t *testing.T, yamlText string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(cfgFile, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	root := NewRootCmd(Assets{})
	cmd, _, ferr := root.Find([]string{"config", "view"})
	if ferr != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("config view не найден/неисполним: %v", ferr)
	}
	old := cfgPath
	cfgPath = cfgFile // паттерн cli_test.go: флаг-дефолт привязан, RunE читает var
	defer func() { cfgPath = old }()
	var rerr error
	out := captureStdout(t, func() { rerr = cmd.RunE(cmd, nil) })
	return out, rerr
}

// Основной путь: валидный yaml с plain url → печать маскирована, всё
// остальное (комментарии, соседние ключи) — как было.
func TestConfigView_MasksFeedURL(t *testing.T) {
	src := `# владельцевский комментарий
host: 192.168.1.1
subscription:
  url: ` + viewPlantURL + `
  auto_refresh:
    enabled: true
daemon:
  singbox_config: /opt/etc/sing-box/config.json
`
	out, err := runConfigView(t, src)
	if err != nil {
		t.Fatalf("валидный конфиг обязан печататься: %v", err)
	}
	if strings.Contains(out, viewPlantToken) || strings.Contains(out, "/sub/PLANT") {
		t.Fatalf("токен фида утёк в stdout config view:\n%s", out)
	}
	if !strings.Contains(out, "https://cdn.plantfeed.example/…") {
		t.Fatalf("url не в маскированной форме:\n%s", out)
	}
	for _, keep := range []string{"# владельцевский комментарий", "host: 192.168.1.1", "auto_refresh", "singbox_config"} {
		if !strings.Contains(out, keep) {
			t.Errorf("маскирование съело %q (view обязан оставаться верным дампом):\n%s", keep, out)
		}
	}
}

// Валидный yaml, но url складкой (>-) — parsed-значение не литерал текста:
// fail-closed, печать подавлена с честной причиной; stdout пуст.
func TestConfigView_FoldedURLFailClosed(t *testing.T) {
	src := `host: 192.168.1.1
subscription:
  url: >-
    https://cdn.plantfeed.example/sub/PLANTtok-
    773c1f04a
`
	out, err := runConfigView(t, src)
	if err == nil {
		t.Fatalf("складной url не обязан печататься непроверенным; stdout:\n%s", out)
	}
	if !strings.Contains(err.Error(), "печать подавлена") {
		t.Errorf("отказ не в форме «печать подавлена»: %v", err)
	}
	if strings.Contains(err.Error(), viewPlantToken) {
		t.Errorf("в тексте отказа замечен plant-токен: %v", err)
	}
	if strings.Contains(out, viewPlantToken) || out != "" {
		t.Errorf("на отказе что-то напечатано в stdout: %q", out)
	}
}

// Нечитаемый yaml + plain url в блоке subscription — строчный скаут всё
// равно маскирует (view остаётся диагностикой битого конфига).
func TestConfigView_UnparseableYamlScouted(t *testing.T) {
	src := `host: 192.168.1.1
	bad-indent: [
subscription:
  url: "` + viewPlantURL + `"
`
	out, err := runConfigView(t, src)
	if err != nil {
		t.Fatalf("нечитаемый yaml с plain url обязан печататься маскированно: %v", err)
	}
	if strings.Contains(out, viewPlantToken) {
		t.Fatalf("токен утёк через строчный скаут:\n%s", out)
	}
	if !strings.Contains(out, "https://cdn.plantfeed.example/…") {
		t.Fatalf("скаут не замаскировал url:\n%s", out)
	}
}

// Нечитаемый yaml + block-scalar url — маскировать строчно нечем: подавка.
func TestConfigView_UnparseableYamlBlockScalar(t *testing.T) {
	src := `host: 192.168.1.1
	bad-indent: [
subscription:
  url: |
    ` + viewPlantURL + `
`
	out, err := runConfigView(t, src)
	if err == nil {
		t.Fatalf("block-scalar url в нечитаемом yaml обязан подавать печать (fail-closed); stdout:\n%s", out)
	}
	if strings.Contains(err.Error(), viewPlantToken) || strings.Contains(out, viewPlantToken) {
		t.Errorf("plant-токен замечен в отказе/выводе: %v / %q", err, out)
	}
}

// Нечитаемый yaml + inline-flow subscription — тот же класс: подавка.
func TestConfigView_UnparseableYamlFlow(t *testing.T) {
	src := `host: 192.168.1.1
subscription: {url: "` + viewPlantURL + `"}
	bad-indent: [
`
	out, err := runConfigView(t, src)
	if err == nil {
		t.Fatalf("flow-форма в нечитаемом yaml обязана подавать печать; stdout:\n%s", out)
	}
	if !strings.Contains(err.Error(), "inline-flow") {
		t.Errorf("отказ не называет причину (inline-flow): %v", err)
	}
	if strings.Contains(out, viewPlantToken) {
		t.Errorf("токен утёк в stdout на flow-пути: %q", out)
	}
}

// Конфиг без subscription — дамп идентичен файлу (round-trip инвариант
// полигона: view до/после идентичен).
func TestConfigView_NoSubscriptionUnchanged(t *testing.T) {
	src := `host: 192.168.1.1
policy:
  ru: direct
`
	out, err := runConfigView(t, src)
	if err != nil {
		t.Fatalf("конфиг без subscription обязан печататься: %v", err)
	}
	if !strings.Contains(out, "host: 192.168.1.1") || !strings.Contains(out, "ru: direct") {
		t.Fatalf("дамп без subscription изменён:\n%s", out)
	}
	if strings.Contains(out, "…") {
		t.Fatalf("без подписки маска не должна появляться:\n%s", out)
	}
}
