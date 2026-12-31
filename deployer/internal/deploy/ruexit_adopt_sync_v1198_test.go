package deploy

// H8 v1.19.8 (И3) — deploy-adopt синхронизирует ru_exit.exit_devices с
// итогом дрейф-решений: устройство с разрешённой живой NO-VPN не переживает
// deploy в списке (инцидент core-51: yaml VPN + exit_devices при живом
// NO-VPN законсервировал deployed-расхождение). Источник правды — живая
// политика ∩ декларация; конфликт loud, молчаливого adopt списка нет.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// exitHotspotMock — policyMock с раздачей `show ip hotspot` (sync-мост
// имя→MAC); всё остальное — прежняя стадийная механика.
type exitHotspotMock struct {
	*policyMock
	hotspot string
}

func (m *exitHotspotMock) run(script string) (string, error) {
	if strings.Contains(script, policy.ShowHotspotCmd) {
		return m.hotspot, nil
	}
	return m.policyMock.run(script)
}

func exitDriftYaml(t *testing.T, extra string) string {
	t.Helper()
	path := t.TempDir() + "/kgate.yaml"
	src := "host: 192.168.1.1\npolicies:\n  devices:\n    - mac: " + fixtureMAC + "\n      policy: VPN\n" + extra
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	fixtureLaptopMAC = "54:ae:bc:9c:de:bf" // = fixtureMAC (drift-фикстура)
	fixtureTvMAC     = "aa:bb:cc:dd:ee:99"
)

func laptopHotspotRender() string {
	return fmt.Sprintf(`          interface: Bridge0
             description: "Home"
                  active: yes

              hostname: "laptop"
                   mac: %s
                    ip: 192.168.1.86
                 policy:
                  active: yes

              hostname: "tv"
                   mac: %s
                    ip: 192.168.1.90
                 policy:
                  active: yes
`, fixtureLaptopMAC, fixtureTvMAC)
}

func syncFixture(t *testing.T, decision policyDecision) (*Runner, *exitHotspotMock, string, []bindings.Row, bindings.Snapshot) {
	t.Helper()
	cfg := driftConfig()
	cfg.Subscription.RUExit.Enabled = true
	cfg.Subscription.RUExit.ExitDevices = []string{"laptop", "tv"}
	path := exitDriftYaml(t, "subscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - laptop\n      - tv\n")
	m := &exitHotspotMock{policyMock: newPolicyMock(), hotspot: laptopHotspotRender()}
	r := New(cfg, false)
	r.ssh = m
	r.SetConfigPath(path)
	row := bindings.Row{Key: bindings.DeviceKey(fixtureLaptopMAC), D: "VPN", B: "VPN", L: "NO-VPN", Class: bindings.ClassU1}
	live := bindings.Snapshot{row.Key: "NO-VPN"}
	return r, m, path, []bindings.Row{row}, live
}

// keep-user (живое NO-VPN сохранено — РОВНО инцидентный класс): laptop
// снимается из exit_devices в yaml+памяти, loud-строка; tv не тронут.
func TestSyncExitDevicesAfterDrift_KeepsNovpnUnlists(t *testing.T) {
	r, _, path, rows, live := syncFixture(t, decisionKeep)
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionKeep}
	out := captureStdout(t, func() { r.syncExitDevicesAfterDrift(rows, decisions, live) })
	if !strings.Contains(out, "ru-exit") || !strings.Contains(out, "laptop") || !strings.Contains(out, "снято из exit_devices") {
		t.Fatalf("loud-строка автоснятия отсутствует: %s", out)
	}
	if len(r.c.Subscription.RUExit.ExitDevices) != 1 || r.c.Subscription.RUExit.ExitDevices[0] != "tv" {
		t.Fatalf("память: %v", r.c.Subscription.RUExit.ExitDevices)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "- laptop") {
		t.Errorf("kgate.yaml сохранил дрейфовую запись:\n%s", raw)
	}
	if !strings.Contains(string(raw), "- tv") {
		t.Errorf("tv потерян зря:\n%s", raw)
	}
	// roundtrip-гигиена (урок ef28ffc7): файл читается моделью целиком
	if _, err := model.Load(path); err != nil {
		t.Fatalf("model.Load после синхрона: %v", err)
	}
}

// adopt (живое усыновлено) — тот же результат (truth = live NO-VPN).
func TestSyncExitDevicesAfterDrift_AdoptUnlists(t *testing.T) {
	r, _, path, rows, live := syncFixture(t, decisionAdopt)
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionAdopt}
	out := captureStdout(t, func() { r.syncExitDevicesAfterDrift(rows, decisions, live) })
	if !strings.Contains(out, "снято из exit_devices") {
		t.Fatalf("adopt-ветка без синхрона: %s", out)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "- laptop") {
		t.Errorf("adopt не синхронизировал список:\n%s", raw)
	}
}

// revert к декларации VPN — живое станет VPN, запись в списке ЗАКОННА:
// список не трогаем (pet: поведение честно-VPN-устройств не меняется).
func TestSyncExitDevicesAfterDrift_RevertToVpnKeepsList(t *testing.T) {
	r, _, path, rows, live := syncFixture(t, decisionRevert)
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionRevert}
	out := captureStdout(t, func() { r.syncExitDevicesAfterDrift(rows, decisions, live) })
	if strings.Contains(out, "снято из exit_devices") {
		t.Fatalf("revert к VPN породил снятие: %s", out)
	}
	if len(r.c.Subscription.RUExit.ExitDevices) != 2 {
		t.Errorf("список распадется на revert: %v", r.c.Subscription.RUExit.ExitDevices)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "- laptop") {
		t.Errorf("yaml изменён без права: %s", raw)
	}
}

// revert к декларации NO-VPN — truth NO-VPN → снятие (декларация
// противоречит списку по построению).
func TestSyncExitDevicesAfterDrift_RevertToNovpnUnlists(t *testing.T) {
	r, _, _, rows, live := syncFixture(t, decisionRevert)
	rows[0].D = "NO-VPN" // декларация сама NO-VPN
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionRevert}
	out := captureStdout(t, func() { r.syncExitDevicesAfterDrift(rows, decisions, live) })
	if !strings.Contains(out, "снято из exit_devices") {
		t.Fatalf("revert→NO-VPN без синхрона: %s", out)
	}
}

// Живая таблица нечитаема — дрейф НЕ угадывается: список остаётся,
// ГРОМКИЙ warn (молчаливый skip запрещён).
func TestSyncExitDevicesAfterDrift_UnreadableHotspotLoudKeep(t *testing.T) {
	r, m, path, rows, live := syncFixture(t, decisionKeep)
	m.hotspot = "" // ReadEmpty → не-ok
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionKeep}
	out := captureStdout(t, func() { r.syncExitDevicesAfterDrift(rows, decisions, live) })
	if !strings.Contains(out, "ru-exit-сверка не выполнена") {
		t.Fatalf("нечитаемая таблица промолчала: %s", out)
	}
	if len(r.c.Subscription.RUExit.ExitDevices) != 2 {
		t.Errorf("список снят на нечитаемом live: %v", r.c.Subscription.RUExit.ExitDevices)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "- laptop") {
		t.Errorf("yaml тронут при нечитаемом live: %s", raw)
	}
}

// no-NO-VPN дрейфа (device-строки с truth VPN/пусто) — файл не трогается
// вообще (ни записей, ни flash-шума в yaml-правке).
func TestSyncExitDevicesAfterDrift_NoNovpnRowsNoop(t *testing.T) {
	r, _, path, rows, _ := syncFixture(t, decisionKeep)
	rows[0].L = "VPN"
	live := bindings.Snapshot{rows[0].Key: "VPN"}
	before, _ := os.ReadFile(path)
	out := captureStdout(t, func() {
		r.syncExitDevicesAfterDrift(rows, map[bindings.Key]policyDecision{rows[0].Key: decisionKeep}, live)
	})
	if strings.Contains(out, "exit_devices") {
		t.Fatalf("VPN-строка породила правку списка: %s", out)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("yaml изменён без NO-VPN-дрейфа")
	}
}

// Сквозной сценарий инцидента: non-tty keep (руки пользователя: живое
// NO-VPN сохранено) — deployed-расхождение не переживает deploy: запись
// laptop уходит из ru_exit.exit_devices yaml+памяти, стадия остаётся
// зелёной (0 failures, вербов живому нет).
func TestPoliciesKeepUserStageSyncsExitDevices(t *testing.T) {
	cfg := driftConfig()
	cfg.Subscription.RUExit.Enabled = true
	cfg.Subscription.RUExit.ExitDevices = []string{"laptop"}
	path := exitDriftYaml(t, "subscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - laptop\n")
	m := &exitHotspotMock{policyMock: newPolicyMock(), hotspot: laptopHotspotRender()}
	m.runCfg = "ip hotspot\n    host " + fixtureLaptopMAC + " policy NO-VPN\n"
	m.baseline = `{"devices":{"` + fixtureLaptopMAC + `":"VPN"},"segments":{}}`
	r := New(cfg, false)
	r.ssh = m
	r.SetConfigPath(path)
	r.SetPolicyStdin(strings.NewReader(""), false) // non-tty → auto keep-user
	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("стадия с отказами: %d\n%s", r.failures, out)
	}
	if !strings.Contains(out, "снято из exit_devices") {
		t.Fatalf("keep-user не синхронизировал список (инцидент core-51):\n%s", out)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "- laptop") {
		t.Errorf("kgate.yaml сохранил дрейфовую запись:\n%s", raw)
	}
	if len(m.verbCalls) != 0 {
		t.Errorf("keep не обязан писать ndm-вербы: %v", m.verbCalls)
	}
}
