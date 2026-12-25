package daemon

// area-6 (Т-1Б): read-only снапшот дрейфа /api/v1/policy/drift. Проверки:
// три снимка (live/baseline/rejected) с fake-транспорт ndm + temp-файлы
// baseline/deploy.result (та же дисциплина путей, что policyTestDaemon);
// fail-soft битых слоёв (baseline_error/result_error, known=false);
// ndmc-сбой = ошибка (500-поверхность, wave-1 C1); mux-регистрация GET.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
)

// driftFixtureRunningConfig — живой running-config: kgate-писанная привязка
// (baseline знает), ПАНЕЛЬНАЯ привязка сегмента (Т-1Б: ни baseline, ни
// декларации), host-биндинг второй машины.
const driftFixtureRunningConfig = `
ip hotspot
  policy Bridge2 NO-VPN
  host 5c:eb:f6:aa:bb:01 policy VPN
  host aa:bb:cc:dd:ee:ff policy NO-VPN
  policy Home VPN
`

func driftTestDaemon(t *testing.T) (*Daemon, *fakeNDM, string) {
	t.Helper()
	d, fake := testDaemon(t, "203.0.113.10")
	sp := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(sp, []byte("host: 192.0.2.1\nserver_ip: 203.0.113.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.cfg.SourcePath = sp
	fake.responses = map[string]string{
		"show running-config": driftFixtureRunningConfig,
	}
	return d, fake, filepath.Dir(sp)
}

func TestPolicyDriftSnapshot_ThreeShots(t *testing.T) {
	d, fake, dir := driftTestDaemon(t)
	if err := os.WriteFile(filepath.Join(dir, "policy-baseline.json"),
		[]byte(`{"devices":{"aa:bb:cc:dd:ee:ff":"NO-VPN"},"segments":{"Home":"VPN"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "deploy.result"),
		[]byte(`{"rejected":{"seg:Home":"ndmc отклонил верб: system failed"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("policyDriftSnapshot: %v", err)
	}
	// ровно одно ndmc-чтение (running-config) — снапшот дешевле policy/list
	assertCmds(t, fake.cmds, []string{"show running-config"}, "drift-snapshot")
	live, ok := out["live"].(bindings.Snapshot)
	if !ok {
		t.Fatalf("live: не Snapshot: %T", out["live"])
	}
	wantLive := bindings.Snapshot{
		bindings.DeviceKey("5c:eb:f6:aa:bb:01"): "VPN",
		bindings.DeviceKey("aa:bb:cc:dd:ee:ff"): "NO-VPN",
		bindings.SegmentKey("Bridge2"):          "NO-VPN",
		bindings.SegmentKey("Home"):             "VPN",
	}
	if len(live) != len(wantLive) {
		t.Fatalf("live = %v, want %v", live, wantLive)
	}
	for k, v := range wantLive {
		if live[k] != v {
			t.Errorf("live[%s] = %q, want %q", k, live[k], v)
		}
	}
	baseline := out["baseline"].(bindings.Snapshot)
	if baseline[bindings.DeviceKey("aa:bb:cc:dd:ee:ff")] != "NO-VPN" || baseline[bindings.SegmentKey("Home")] != "VPN" {
		t.Fatalf("baseline = %v", baseline)
	}
	if out["baseline_known"] != true {
		t.Errorf("baseline_known = %v, want true", out["baseline_known"])
	}
	rejected := out["rejected"].(bindings.Snapshot)
	if rejected[bindings.SegmentKey("Home")] != "ndmc отклонил верб: system failed" {
		t.Fatalf("rejected = %v", rejected)
	}
	if out["baseline_error"] != "" || out["result_error"] != "" {
		t.Errorf("битых слоёв не ожидалось: %v / %v", out["baseline_error"], out["result_error"])
	}
	// JSON-схема: ключи верхнего уровня и строковые ключи карт (bindings.Key
	// с префиксами) — контракт клиента (decodePolicyDrift).
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"live":`, `"baseline":`, `"baseline_known":`, `"rejected":`, `"baseline_error":`, `"result_error":`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("в JSON снапшота нет %s: %s", key, raw)
		}
	}
	if !strings.Contains(string(raw), `"dev:aa:bb:cc:dd:ee:ff"`) || !strings.Contains(string(raw), `"seg:Bridge2"`) {
		t.Errorf("ключи карт без префиксов dev:/seg: ломают классификацию клиента: %s", raw)
	}
}

func TestPolicyDriftSnapshot_NoFiles_FirstDeploy(t *testing.T) {
	d, _, _ := driftTestDaemon(t)
	out, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("policyDriftSnapshot: %v", err)
	}
	if out["baseline_known"] != false {
		t.Errorf("без файла baseline_known = %v, want false", out["baseline_known"])
	}
	if out["baseline_error"] != "" {
		t.Errorf("отсутствие файла — не ошибка (первый деплой): %q", out["baseline_error"])
	}
	if len(out["rejected"].(bindings.Snapshot)) != 0 {
		t.Errorf("rejected = %v, want пусто", out["rejected"])
	}
}

func TestPolicyDriftSnapshot_BrokenLayers_FailSoft(t *testing.T) {
	d, _, dir := driftTestDaemon(t)
	if err := os.WriteFile(filepath.Join(dir, "policy-baseline.json"), []byte("{битый"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "deploy.result"), []byte(`{"rejected":{"мусор без префикса":"x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("битые слои не должны ронять снапшот (fail-soft, как в deploy): %v", err)
	}
	if out["baseline_known"] != false {
		t.Errorf("битый baseline_known = %v, want false", out["baseline_known"])
	}
	if !strings.Contains(out["baseline_error"].(string), "baseline") {
		t.Errorf("baseline_error = %q", out["baseline_error"])
	}
	if out["rejected"].(bindings.Snapshot)["seg:Home"] != "" {
		t.Errorf("K1 от битого deploy.result не должен учитываться: %v", out["rejected"])
	}
	if !strings.Contains(out["result_error"].(string), "deploy.result") {
		t.Errorf("result_error = %q", out["result_error"])
	}
	// live при этом остаётся живым — классификация продолжается как UB
	if len(out["live"].(bindings.Snapshot)) == 0 {
		t.Error("live пуст при битом baseline — снапшот потерял L")
	}
}

func TestPolicyDriftSnapshot_NdmcDown_FailLoud(t *testing.T) {
	d, fake, _ := driftTestDaemon(t)
	fake.failOn = map[string]bool{"show running-config": true}
	if _, err := d.policyDriftSnapshot(); err == nil {
		t.Fatal("ndmc-сбой должен быть громким (500-поверхность, wave-1 C1), а не пустым снимком")
	}
}

func TestPolicyDriftHandler_GET_ServesSnapshot(t *testing.T) {
	d, _, _ := driftTestDaemon(t)
	mux := http.NewServeMux()
	d.registerPolicyHandlers(mux, func(string) {})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/api/v1/policy/drift")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("ответ не JSON: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET code = %d", resp.StatusCode)
	}
	if _, ok := out["live"].(map[string]any); !ok {
		t.Errorf("в ответе нет live-карты: %v", out)
	}
	if out["baseline_known"] != false {
		t.Errorf("baseline_known = %v, want false (файлов нет)", out["baseline_known"])
	}
}
