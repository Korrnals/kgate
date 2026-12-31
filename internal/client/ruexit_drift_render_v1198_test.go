package client

// H8 v1.19.8 — клиентские поверхности ru-exit-дрейфа (И3): `ru devices
// list`/`ru` статус печатают loud-строки демона; `policy drift` — блок
// ДРЕЙФ ru-exit даже при пустой таблице привязок; policy set NO-VPN
// синхронизирует НОУТБУЧНУЮ секцию ru_exit.exit_devices (единый писатель).

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

const ruDriftBody = `{"mode":"on","node":"auto","exit_devices":["phone","tv"],` +
	`"exit_devices_drift":["ru-exit: устройство \"phone\" исключено из рендера — живая политика NO-VPN, правило 97 перебило бы её (декларация: VPN); согласуй kgate policy set device phone none или пересмотри exit_devices"]}`

func TestFormatRUDevices_DriftBlock(t *testing.T) {
	out := formatRUDevices([]byte(ruDriftBody))
	if !strings.Contains(out, "phone") || !strings.Contains(out, "tv") {
		t.Fatalf("список пропал: %s", out)
	}
	if !strings.Contains(out, "ДРЕЙФ") || !strings.Contains(out, "исключено из рендера") {
		t.Fatalf("drift-блок не напечатан: %s", out)
	}
}

func TestFormatRU_DriftBlock(t *testing.T) {
	out := formatRU([]byte(ruDriftBody))
	if !strings.Contains(out, "ДРЕЙФ") || !strings.Contains(out, "перебило бы") {
		t.Fatalf("родительский view без drift-блока: %s", out)
	}
}

// Легаси-демон без поля — вывод побайтно прежний (тихая подмена пустотой и
// фантомный блок недопустимы).
func TestFormatRUDevices_LegacyDaemonUnchanged(t *testing.T) {
	legacy := `{"mode":"off","exit_devices":["tv"]}`
	if got := formatRUDevices([]byte(legacy)); strings.Contains(got, "ДРЕЙФ") {
		t.Fatalf("фантомный drift-блок: %s", got)
	}
}

func TestFormatRUDevices_DriftErrorRendered(t *testing.T) {
	body := `{"mode":"on","exit_devices":["phone"],"exit_devices_drift_error":"ndmc не ответил"}`
	out := formatRUDevices([]byte(body))
	if !strings.Contains(out, "[WARN]") || !strings.Contains(out, "ndmc не ответил") {
		t.Fatalf("нечитаемый live не оглашён: %s", out)
	}
}

func TestDriftReport_RuExitBlockWithEmptyTable(t *testing.T) {
	var out, errOut bytes.Buffer
	rep := policyDriftReply{
		ExitDevicesDrift: []string{"ru-exit: устройство \"phone\" исключено из рендера — живая политика NO-VPN"},
	}
	driftReport(&out, &errOut, nil, rep)
	o := out.String()
	if !strings.Contains(o, "ДРЕЙФ ru-exit") || !strings.Contains(o, "phone") {
		t.Fatalf("пустая таблица проглотила ru-exit-дрейф: %s", o)
	}
	if !strings.Contains(o, "привязок нет ни в декларации") {
		t.Fatalf("прежняя констатация пустой таблицы сломана: %s", o)
	}
}

// policy set device NO-VPN (зелёный конверт) — устройство снимается и с
// НОУТБУЧНОЙ декларации exit_devices; сбой записи — WARN, список жив.
func TestSetDeclAdopt_NovpnUnlistsLaptopExitDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	seed := "host: 192.0.2.1\npolicies:\n  devices:\n    - mac: aa:bb:cc:dd:ee:02\n      policy: VPN\nsubscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - phone\n      - tv\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &model.Config{}
	c.SourcePath = path
	c.Subscription.RUExit.ExitDevices = []string{"phone", "tv"}
	body := []byte(`{"osc":"green","resolved":{"mac":"aa:bb:cc:dd:ee:02","hostname":"phone","ip":"192.168.1.51","segment":"Home"},"policy":"NO-VPN"}`)
	var errBuf bytes.Buffer
	out := captureStdout(t, func() { setDeclAdopt(c, "device", body, &errBuf) })
	if errBuf.Len() != 0 {
		t.Fatalf("WARN при зелёном конверте: %s", errBuf.String())
	}
	if !strings.Contains(out, "exit_devices") || !strings.Contains(out, "phone снято") {
		t.Fatalf("автоснятие ноутбука не оглашено: %s", out)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "- phone") {
		t.Errorf("phone остался в ноутбуочном списке:\n%s", raw)
	}
	if !strings.Contains(string(raw), "- tv") {
		t.Errorf("tv потерян зря:\n%s", raw)
	}
	if len(c.Subscription.RUExit.ExitDevices) != 1 || c.Subscription.RUExit.ExitDevices[0] != "tv" {
		t.Errorf("память клиента не синхронна: %v", c.Subscription.RUExit.ExitDevices)
	}
}

// Не-зелёный конверт — декларацию ноутбука не трогаем (иначе клиент сам
// породил бы расхождение).
func TestSetDeclAdopt_NonGreenKeepsExitDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	seed := "host: 192.0.2.1\nsubscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - phone\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &model.Config{}
	c.SourcePath = path
	c.Subscription.RUExit.ExitDevices = []string{"phone"}
	body := []byte(`{"osc":"rolled_back","resolved":{"mac":"aa:bb:cc:dd:ee:02","hostname":"phone"},"policy":"NO-VPN"}`)
	var errBuf bytes.Buffer
	captureStdout(t, func() { setDeclAdopt(c, "device", body, &errBuf) })
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "- phone") {
		t.Errorf("не-зелёный конверт снял запись: %s", raw)
	}
}
