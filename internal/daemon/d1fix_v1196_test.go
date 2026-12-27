package daemon

// d1fix_v1196_test — пины волны D1-фиксов 1.19.6 (аудит интеграционных
// контрактов, карточка a9903148). serveAPI строит mux инлайн и требует
// WebRoot-сертов — handler-формы пинятся source-scan'ом (прецедент
// micro_w13_test.go / TestAPIReboot_NdmcBypassPin).

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/ruexit"
)

// TestAPIReboot_NdmcFail500Pin — ndmc-отказ «system reboot» обязан вернуть
// HTTP 500 ДО sleep/exit (аудит P2): при отклонённом reboot роутер НЕ
// ребутается, os.Exit уронил бы демон без перезагрузки; клиент же раньше
// получал 200 с телом ERR и ложно докладывал «команда принята».
func TestAPIReboot_NdmcFail500Pin(t *testing.T) {
	s := w13DaemonSource(t)
	iReboot := strings.Index(s, `d.ndmc("system reboot")`)
	if iReboot < 0 {
		t.Fatal("reboot-handler не найден: d.ndmc(\"system reboot\")")
	}
	tail := s[iReboot:]
	iFail := strings.Index(tail, `ndmcFailed(out)`)
	i500 := strings.Index(tail, `http.Error(w, "ndmc отклонил reboot: `)
	iStatus := strings.Index(tail, `http.StatusInternalServerError`)
	iExit := strings.Index(tail, `os.Exit(0)`)
	if iFail < 0 || i500 < 0 || iStatus < 0 || iExit < 0 {
		t.Fatalf("якоря reboot-handler не найдены: fail=%d 500=%d status=%d exit=%d", iFail, i500, iStatus, iExit)
	}
	if iFail > iExit || i500 > iExit {
		t.Fatalf("500 при ndmcFailed обязан стоять ДО sleep/exit (ответ обязан успеть уйти): fail=%d 500=%d exit=%d", iFail, i500, iExit)
	}
}

// TestRUStatus_Err500NoSecrets — err Apply в GET-ветке статуса обязан
// ответить 500 с sanitizeRUErr-текстом: без фикса err глотался и публичный
// статус собирался из zero-value (молчаливая ложь «всё выключено»), а тело
// ошибки могло бы унести URI учётки (в нём креда) на клиента (аудит P2).
func TestRUStatus_Err500NoSecrets(t *testing.T) {
	// URI фейковый, структура как у креды hysteria/vless — НЕ настоящий секрет
	const fakeURI = "hysteria2://op:SEKRIT-PASS@ru-node.example:443/?mport=20000-50000"
	d, _ := testDaemon(t, "203.0.113.10")
	d.cfg.Subscription.RUExit.URI = fakeURI
	d.ruStatusFn = func() (ruexit.Result, error) {
		// форма ошибки как у RewriteServer: входной account в тексте
		return ruexit.Result{}, errors.New("RewriteServer: не распарсить account " + fakeURI + " (bad port)")
	}
	rec := httptest.NewRecorder()
	d.handleRU(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ru", nil), nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("err Apply в GET-ветке обязан 500, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), fakeURI) || strings.Contains(rec.Body.String(), "SEKRIT-PASS") {
		t.Fatalf("тело 500 светит URI/креду учётки: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "статус ru не собран") {
		t.Fatalf("тело 500 потеряло контекст: %s", rec.Body.String())
	}

	// зелёная ветка не порвана: err nil → 200 с публичным статусом
	d2, _ := testDaemon(t, "203.0.113.10")
	d2.ruStatusFn = func() (ruexit.Result, error) {
		return ruexit.Result{Mode: "on", Node: "auto", Account: "op"}, nil
	}
	rec2 := httptest.NewRecorder()
	d2.handleRU(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/ru", nil), nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("err=nil обязан 200, got %d (body: %s)", rec2.Code, rec2.Body.String())
	}
	var m map[string]any
	if json.Unmarshal(rec2.Body.Bytes(), &m) != nil || m["mode"] != "on" {
		t.Fatalf("публичный статус 200 потерял mode: %s", rec2.Body.String())
	}
}

// TestRespondRUDevices_Err500 — respondRUDevices живёт по тому же
// контракту: err Apply → 500 (не zero-value статус с пометкой операции).
func TestRespondRUDevices_Err500(t *testing.T) {
	const fakeURI = "hysteria2://op:SEKRIT-PASS@ru-node.example:443/?mport=20000-50000"
	d, _ := testDaemon(t, "203.0.113.10")
	d.cfg.Subscription.RUExit.URI = fakeURI
	d.ruStatusFn = func() (ruexit.Result, error) {
		return ruexit.Result{}, errors.New("select: фронт недоступен для " + fakeURI)
	}
	rec := httptest.NewRecorder()
	d.respondRUDevices(rec, "devices-add phone")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("err Apply в respondRUDevices обязан 500, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), fakeURI) || strings.Contains(rec.Body.String(), "SEKRIT-PASS") {
		t.Fatalf("тело 500 светит URI/креду учётки: %s", rec.Body.String())
	}
}

// TestStatePaths_EqualityWithBindings — единый источник путей state-файлов
// (аудит 1.19.6 D1-5): на роутерном раскладе (SourcePath = /opt/etc/kgate/
// kgate.yaml или пуст) пути демона совпадают с deploy-константами БУКВАЛЬНО
// (deploy пишет константами bindings.* — policies.go); при кастомном
// SourcePath пути производны, а расхождение каталогов кричит
// stateDirDivergence (слепота drift/UB/K1 больше не молчаливая).
func TestStatePaths_EqualityWithBindings(t *testing.T) {
	// роутерный расклад: буквальное равенство с константами deploy
	d, _ := testDaemon(t, "203.0.113.10")
	d.cfg.SourcePath = "/opt/etc/kgate/kgate.yaml"
	if got := d.policyBaselineFilePath(); got != bindings.BaselinePath {
		t.Fatalf("baseline путь = %q, deploy пишет %q — два разных множества state", got, bindings.BaselinePath)
	}
	if got := d.policyDeployResultPath(); got != bindings.DeployResultPath {
		t.Fatalf("deploy.result путь = %q, deploy пишет %q", got, bindings.DeployResultPath)
	}
	if w := d.stateDirDivergence(); w != "" {
		t.Fatalf("роутерный расклад не должен предупреждать о расхождении: %s", w)
	}
	// SourcePath пуст — прод-константы как дефолт
	d2, _ := testDaemon(t, "203.0.113.10")
	d2.cfg.SourcePath = ""
	if d2.policyBaselineFilePath() != bindings.BaselinePath || d2.policyDeployResultPath() != bindings.DeployResultPath {
		t.Fatalf("пустой SourcePath обязан давать прод-константы: %q / %q", d2.policyBaselineFilePath(), d2.policyDeployResultPath())
	}
	// кастомный SourcePath: производные пути + честный WARN
	d3, _ := testDaemon(t, "203.0.113.10")
	d3.cfg.SourcePath = filepath.Join(t.TempDir(), "kgate.yaml")
	if got, want := d3.policyBaselineFilePath(), filepath.Join(filepath.Dir(d3.cfg.SourcePath), "policy-baseline.json"); got != want {
		t.Fatalf("кастомный SourcePath: baseline = %q, want %q", got, want)
	}
	if got, want := d3.policyDeployResultPath(), filepath.Join(filepath.Dir(d3.cfg.SourcePath), "deploy.result"); got != want {
		t.Fatalf("кастомный SourcePath: deploy.result = %q, want %q", got, want)
	}
	if w := d3.stateDirDivergence(); w == "" || !strings.Contains(w, "деплой пишет константами") {
		t.Fatalf("кастомный SourcePath обязан кричать о расхождении каталогов, got: %q", w)
	}
}

// TestPolicyDriftSnapshot_StateDirWarn — drift-снапшот несёт state_dir_warn:
// кастомный SourcePath → непустой WARN в ответе (оператор видит слепоту K1);
// роутерный расклад → пустой.
func TestPolicyDriftSnapshot_StateDirWarn(t *testing.T) {
	d, fake, _ := driftTestDaemon(t) // SourcePath = temp → расхождение
	fake.responses = map[string]string{"show running-config": driftFixtureRunningConfig}
	out, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("policyDriftSnapshot: %v", err)
	}
	if w, _ := out["state_dir_warn"].(string); w == "" {
		t.Fatalf("кастомный SourcePath: state_dir_warn пуст — слепота снова молчаливая")
	}
	d.cfg.SourcePath = "/opt/etc/kgate/kgate.yaml"
	out2, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("policyDriftSnapshot (роутерный): %v", err)
	}
	if w, _ := out2["state_dir_warn"].(string); w != "" {
		t.Fatalf("роутерный расклад: лишний WARN: %s", w)
	}
}
