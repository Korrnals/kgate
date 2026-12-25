package client

// policy_set_test — тест-матрица ЕДИНОГО АВТОРИТЕТА ДЕКЛАРАЦИИ (K7-B, полевой
// факт Т-4): set-верб → декларация ноутбука → drift СОГЛАСНЫ (три поверхности,
// одно значение). До К7-B set писал только роутерные слои, drift читал
// ноутбучный yaml — только что сделанный верб классифицировался C1 «применится
// тихо». MAC в фикстурах вымышленные (RFC 7084-стиль, дисциплина policy_drift_test).

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// setMatrixConfig — ноутбучный конфиг: SourcePath = временный kgate.yaml,
// секция policies с фикстурным устройством (VPN) и сегментом (VPN).
func setMatrixConfig(t *testing.T, body string) *model.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := model.Load(p)
	if err != nil {
		t.Fatalf("фикстура не грузится: %v", err)
	}
	return c
}

const setMatrixFixture = `host: 192.0.2.1
policies:
  segments:
    Home: VPN
  devices:
    - mac: 5c:eb:f6:aa:bb:01
      policy: VPN
`

// greenSetReply — ответ демона на успешный set-верб (форма policySetDevice):
// resolved-ключ (hostname→MAC резолвит демон), API-политика, зелёный конверт.
func greenSetReply(kind string) []byte {
	if kind == "segment" {
		return []byte(`{"resolved":{"name":"Home","description":"Home segment"},"policy":"none","osc":"green"}`)
	}
	return []byte(`{"resolved":{"hostname":"tv","mac":"5c:eb:f6:aa:bb:01","ip":"192.168.1.40","segment":"Home"},"policy":"none","osc":"green"}`)
}

// МАТРИЦА «set → decl → drift СОГЛАСНЫ», device-нога: до adopt ноутбучная
// декларация несёт VPN (старое значение) при live=Ø, baseline=Ø (set none
// снял ключ) → дрейф C1; после adoptSetDeclaration декларация несет none
// (D=Ø после нормализации) → строк дрейфа НЕТ — три поверхности об одном
// значении. Это ровно полевой хвост Т-4, закрытый на корню.
func TestSetDeclAdopt_DeviceSetThenDriftAgrees(t *testing.T) {
	c := setMatrixConfig(t, setMatrixFixture)
	setDeclAdopt(c, "device", greenSetReply("device"), &bytes.Buffer{})

	// decl-поверхность: ноутбучный yaml теперь несёт none (sentinel),
	body, err := os.ReadFile(c.SourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "policy: none") {
		t.Fatalf("декларация ноутбука не усыновлена:\n%s", body)
	}
	cfg, err := model.Load(c.SourcePath)
	if err != nil {
		t.Fatalf("усыновлённый yaml не грузится: %v", err)
	}
	// drift-поверхность: классификация клиента с Б/L от set-семантики
	// (baseline-ключ снят Ø, live binding снят Ø) — строк нет вовсе.
	rows := policyDriftRows(cfg.Policies, policyDriftReply{
		Live:          bindings.Snapshot{}, // set none = привязки нет
		Baseline:      bindings.Snapshot{}, // Baseline.Set("") удалил ключ
		BaselineKnown: true,
	})
	for _, r := range rows {
		if r.Key.Raw() == "5c:eb:f6:aa:bb:01" {
			t.Fatalf("ключ %s остался в дрейфе после set+adopt (класс %s) — поверхности разошлись: %+v", r.Key.Raw(), r.Class.String(), r)
		}
	}
	// и контроль обратного: БЕЗ adopt тот же снимок давал C1 (регресс Т-4).
	stale := policyDriftRows(mustPolicies(t, setMatrixFixture), policyDriftReply{
		Baseline:      bindings.Snapshot{},
		BaselineKnown: true,
	})
	found := false
	for _, r := range stale {
		if r.Key.Raw() == "5c:eb:f6:aa:bb:01" && r.Class == bindings.ClassC1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("контроль не сошёлся: неусыновлённая декларация обязана давать C1 (Т-4): %+v", stale)
	}
}

// МАТРИЦА «set → decl → drift СОГЛАСНЫ», segment-нога: то же через
// resolved.name.
func TestSetDeclAdopt_SegmentSetThenDriftAgrees(t *testing.T) {
	c := setMatrixConfig(t, setMatrixFixture)
	var errBuf bytes.Buffer
	setDeclAdopt(c, "segment", greenSetReply("segment"), &errBuf)
	if errBuf.Len() != 0 {
		t.Fatalf("зелёный adopt не должен писать в stderr: %s", errBuf.String())
	}
	cfg, err := model.Load(c.SourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policies.Segments["Home"] != "none" {
		t.Fatalf("сегмент не усыновлён: %v", cfg.Policies.Segments)
	}
	rows := policyDriftRows(cfg.Policies, policyDriftReply{
		Baseline:      bindings.Snapshot{},
		BaselineKnown: true,
	})
	for _, r := range rows {
		if r.Key.Raw() == "Home" {
			t.Fatalf("сегмент Home остался в дрейфе (класс %s) — поверхности разошлись", r.Class.String())
		}
	}
}

// Откаченный конверт (ROLLED BACK): роутерные слои вернулись к pre —
// ноутбучная декларация ОБЯЗАНА остаться прежней (клиент не порождает C1 сам).
func TestSetDeclAdopt_NonGreenSkipped(t *testing.T) {
	c := setMatrixConfig(t, setMatrixFixture)
	before := mustRead(t, c.SourcePath)
	body := []byte(`{"resolved":{"mac":"5c:eb:f6:aa:bb:01"},"policy":"none","osc":"rolled_back","osc_report":"..."}`)
	var errBuf bytes.Buffer
	setDeclAdopt(c, "device", body, &errBuf)
	if !strings.Contains(errBuf.String(), "конверт не зелёный") {
		t.Fatalf("нет громкой строки пропуска:\n%s", errBuf.String())
	}
	if mustRead(t, c.SourcePath) != before {
		t.Fatal("не-зелёный конверт тронул ноутбучную декларацию")
	}
}

// Старый демон без osc-поля (легаси): верб применён — adopt выполняется.
func TestSetDeclAdopt_LegacyDaemonAdopts(t *testing.T) {
	c := setMatrixConfig(t, setMatrixFixture)
	body := []byte(`{"resolved":{"mac":"5c:eb:f6:aa:bb:01"},"policy":"NO-VPN"}`)
	setDeclAdopt(c, "device", body, &bytes.Buffer{})
	cfg, err := model.Load(c.SourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policies.Devices[0].Policy != "NO-VPN" {
		t.Fatalf("легаси-adopt не выполнен: %+v", cfg.Policies.Devices)
	}
}

// Ответ без resolved (чужой/битый) и пустой SourcePath — громкий WARN без
// мутаций (fail-loud честный, не молчание).
func TestSetDeclAdopt_LoudSkips(t *testing.T) {
	c := setMatrixConfig(t, setMatrixFixture)
	var errBuf bytes.Buffer
	setDeclAdopt(c, "device", []byte(`{"policy":"none","osc":"green"}`), &errBuf)
	if !strings.Contains(errBuf.String(), "resolved-ключа") {
		t.Fatalf("нет WARN про отсутствующий resolved:\n%s", errBuf.String())
	}

	noSrc := &model.Config{SourcePath: ""}
	errBuf.Reset()
	setDeclAdopt(noSrc, "device", greenSetReply("device"), &errBuf)
	if !strings.Contains(errBuf.String(), "SourcePath пуст") {
		t.Fatalf("нет WARN про пустой SourcePath:\n%s", errBuf.String())
	}
}

// --- вспомогательные ---

func mustPolicies(t *testing.T, body string) model.Policies {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := model.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return c.Policies
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
