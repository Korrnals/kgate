package daemon

// Тесты ride-through окна демона (v1.18.9 б1): mock-симуляция окна рестарта
// через toggle-хендлер + тиковое восстановление. Хост-независимость
// (шов-правило 433ae78c): t.TempDir + fakeNDM, никакого реального ndm/сети.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/policy"
)

// rtHotspot — live-рендер `show ip hotspot`: policy: пуст (поле E2E), истину
// несёт running-config (см. шапку internal/daemon/policy.go).
const rtHotspot = `
          interface: Bridge0
             description: "Home"
                  active: yes

                hostname: "laptop"
                     mac: aa:bb:cc:dd:ee:01
                      ip: 192.168.1.10
                  policy:
                   active: yes

                hostname: "tv"
                     mac: aa:bb:cc:dd:ee:02
                      ip: 192.168.1.20
                  policy:
                   active: yes
`

// rtRunCfgVPN — laptop привязан к VPN (клас поля: SNX-транспорт), TV — нет.
const rtRunCfgVPN = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
!`

// rtRunCfgClear — окно открыто: laptop unbound (unbind-верб исполнен).
const rtRunCfgClear = `!
ip hotspot
 policy Home VPN
!`

// rtRunCfgOperator — оператор перевязал laptop В окне на NO-VPN.
const rtRunCfgOperator = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
!`

// rtTestDaemon — демон с intentPath в t.TempDir (rideThroughPath рядом),
// scripted ndm. proxy0 — состояние Proxy0 для tick-проб.
func rtTestDaemon(t *testing.T, proxy0 string) (*Daemon, *fakeNDM, string) {
	t.Helper()
	d, fake := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	fake.responses = map[string]string{
		policy.ShowHotspotCmd:       rtHotspot,
		policy.ShowRunningConfigCmd: rtRunCfgVPN,
		"show interface Proxy0":     proxy0,
	}
	return d, fake, dir
}

func rtLogger(logs *[]string) func(string) {
	return func(s string) { *logs = append(*logs, s) }
}

func rtVerbCount(fake *fakeNDM, sub string) int {
	n := 0
	for _, c := range fake.cmds {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func TestRideThroughOpen_CapturesVPNAndUnbinds(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "ridethrough.json"))
	if err != nil {
		t.Fatalf("стейт-файл окна не записан: %v", err)
	}
	state, err := policy.ParseRideThroughState(b)
	if err != nil {
		t.Fatalf("стейт не разбирается: %v", err)
	}
	if state.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN || len(state.Captured) != 1 {
		t.Fatalf("захват неверен: %+v (только host-биндинги VPN)", state.Captured)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:01 policy") != 1 {
		t.Fatalf("unbind-верб для VPN-устройства не исполнен: %v", fake.cmds)
	}
	if rtVerbCount(fake, "aa:bb:cc:dd:ee:02") != 0 {
		t.Fatalf("не-VPN устройство тронуто: %v", fake.cmds)
	}
	if rtVerbCount(fake, policy.SaveCmd) == 0 {
		t.Fatalf("running-config не сохранён после мутаций")
	}
}

func TestRideThroughOpen_IdempotentNoRecapture(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("первое открытие: %v", err)
	}
	before := rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:01 policy")
	// окно открыто: в running-config устройство уже unbound — повторный capture
	// записал бы direct как исходное состояние и потерял бы привязку
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("второе открытие: %v", err)
	}
	state, err := policy.ParseRideThroughState(rtMustRead(t, filepath.Join(dir, "ridethrough.json")))
	if err != nil {
		t.Fatalf("стейт после второго открытия: %v", err)
	}
	if state.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN {
		t.Fatalf("повторный capture перезаписал захват: %+v", state.Captured)
	}
	if got := rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:01 policy"); got != before {
		t.Fatalf("повторное открытие выпустило вербы: было %d, стало %d", before, got)
	}
}

func TestRideThroughOpen_NoVPNNoWindow(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("без VPN-привязок файла окна быть не должно")
	}
	if rtVerbCount(fake, "no ip hotspot host") != 0 {
		t.Fatalf("unbind-вербы без VPN-устройств: %v", fake.cmds)
	}
}

// окно рестарта: крах после файла и до/посреди вербов оставляет восстановимый
// след — restore идемпотентен и возвращает привязку даже «уже привязанному»
// устройству (ndm set-to-bound не пишет).
func TestRideThroughClose_RestoresFromStateFile(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("открытие: %v", err)
	}
	// unbind «исполнился»: running-config больше не несёт привязку устройства
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
	before := rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN")
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") <= before {
		t.Fatalf("возвратный верб не исполнен: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят после закрытия")
	}
}

func TestRideThroughClose_SkipsOperatorRebind(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("открытие: %v", err)
	}
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgOperator // оператор перевязал в окне
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if rtVerbCount(fake, "host aa:bb:cc:dd:ee:01 policy VPN") != 0 {
		t.Fatalf("правка оператора перебита окном: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят")
	}
}

func TestRideThroughTick_HoldsWhileProxyDown(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"))
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 0 {
		t.Fatalf("возврат при Proxy0 down: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatal("файл окна снят при ещё не поднявшемся туннеле")
	}
}

func TestRideThroughTick_RecoversWhenProxyUp(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"))
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("тик не вернул привязку при Proxy0 up: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("тик не снял файл окна")
	}
}

// deploy-крах посреди окна: файл остался, deploy.epoch свеж — тик НЕ лезет в
// чужое окно (закроет CLI после автогейта или этот тик после окна).
func TestRideThroughTick_RespectsDeployEpoch(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"))
	if err := os.WriteFile(filepath.Join(dir, "deploy.epoch"), []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host") != 0 {
		t.Fatalf("тик вмешался в deploy-окно: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatal("файл окна снят в deploy-окне")
	}
}

// MOCK-СИМУЛЯЦИЯ ОКНА РЕСТАРТА (бриф б1): toggle off → VPN-устройство уходит
// на direct ДО опускания Proxy0; toggle on → возврат в VPN. Чрез хендлер —
// интеграция хука проверяется на прод-пути.
func TestToggleRideThroughWindow_MockRestartSimulation(t *testing.T) {
	d, fake, dir := rtTestDaemon(t, "state: up")

	post := func(state string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/toggle", strings.NewReader(`{"state":"`+state+`"}`))
		rec := httptest.NewRecorder()
		d.toggleHandler()(rec, req)
		return rec
	}

	if rec := post("off"); rec.Code != http.StatusOK {
		t.Fatalf("toggle off: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatalf("окно не открыто при toggle off: %v", err)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:01 policy") != 1 {
		t.Fatalf("VPN-устройство не ушло на direct при toggle off: %v", fake.cmds)
	}
	// unbind «исполнился»: running-config больше не несёт привязку устройства
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear

	if rec := post("on"); rec.Code != http.StatusOK {
		t.Fatalf("toggle on: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("окно не закрыто при toggle on")
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("VPN-устройство не возвращено при toggle on: %v", fake.cmds)
	}
}

// ---- helpers ----

func rtMustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWriteRideState(t *testing.T, path string) {
	t.Helper()
	b, err := json.Marshal(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
		OpenedAt: "2026-12-23T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
}
