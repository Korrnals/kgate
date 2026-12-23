package daemon

// Тесты ride-through окна демона (v1.18.9 б1; v1.18.10 — живые биндинги):
// mock-симуляция окна рестарта через toggle-хендлер + тиковое восстановление.
// Урок поля 23.12: live-биндинг ≠ декларация — сегментно-наследованное
// устройство (iPhone-класс) обязано попасть в окно, временный верб окна —
// NO-VPN (unbind под VPN-сегментом падал обратно в наследование).
// Хост-независимость (шов-правило 433ae78c): t.TempDir + fakeNDM, никакого
// реального ndm/сети.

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

// rtHotspot — design-рендер `show ip hotspot` (policy: пуст — поле E2E
// 11.11): эффективная принадлежность laptop/tv выводится из сегментного
// биндинга Home=VPN (Segmen-прикрепление парсера).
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

// rtHotspotAssoc — association-рендер (полевая форма 23.12: эффективный
// policy: заполнен, iphone наследует VPN без host-биндинга и без сегментной
// декларации — живой биндинг из рендера).
const rtHotspotAssoc = `
             host:
                  mac: aa:bb:cc:dd:ee:03
                   ip: 192.168.1.5
             hostname: iPhone
                 name: iPhone

            interface:
                       id: Bridge0
                     name: Home
              description: WLAN

           registered: yes
               policy: VPN
               active: yes
`

// rtRunCfgVPN — laptop привязан явно (класс поля: SNX-транспорт); tv — без
// host-биндинга, но Home=VPN (сегментное наследование — iPhone-класс урока
// 23.12).
const rtRunCfgVPN = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
!`

// rtRunCfgWindowed — окно открыто: временные NO-VPN-привязки на обоих
// захваченных устройствах (отпечаток окна v1.18.10).
const rtRunCfgWindowed = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
 host aa:bb:cc:dd:ee:02 policy NO-VPN
!`

// rtRunCfgClear — легаси-состояние v1.18.9: окно открыто старым unbind-вербом
// (host-биндингов нет). Сегмент Home остаётся VPN.
const rtRunCfgClear = `!
ip hotspot
 policy Home VPN
!`

// rtRunCfgNoVPN — VPN нет нигде: ни явных биндингов, ни сегментных.
const rtRunCfgNoVPN = `!
ip hotspot
 policy Bridge2 NO-VPN
!`

// rtRunCfgOperator — оператор перевязал tv (наследованный класс) В окне на
// явный VPN — его воля сильнее окна (возврат = снятие временной привязки —
// не делается).
const rtRunCfgOperator = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
 host aa:bb:cc:dd:ee:02 policy VPN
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

// Захват ЖИВОЙ эффективной принадлежности: явный биндинг (laptop) + сегментно-
// наследованное устройство (tv — вне деклараций и вне host-биндингов).
// Временный верб окна — NO-VPN на обоих (unbind под Home=VPN был пустышкой).
func TestRideThroughOpen_CapturesLiveVPNAndBindsNoVPN(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	state, err := policy.ParseRideThroughState(rtMustRead(t, filepath.Join(dir, "ridethrough.json")))
	if err != nil {
		t.Fatalf("стейт не разбирается: %v", err)
	}
	if len(state.Captured) != 2 ||
		state.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN ||
		state.Captured["aa:bb:cc:dd:ee:02"] != policy.PolicyNone {
		t.Fatalf("захват неверен: %+v (want laptop=VPN явно, tv=none наследование)", state.Captured)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN") != 1 {
		t.Fatalf("временный NO-VPN-верб для явно-VPN устройства не исполнен: %v", fake.cmds)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:02 policy NO-VPN") != 1 {
		t.Fatalf("сегментно-наследованное устройство НЕ защищено окном (урок 23.12): %v", fake.cmds)
	}
	if rtVerbCount(fake, "no ip hotspot host") != 0 {
		t.Fatalf("окно не должно снимать привязки unbind-вербом (под VPN-сегментом это пустышка): %v", fake.cmds)
	}
	if rtVerbCount(fake, policy.SaveCmd) == 0 {
		t.Fatalf("running-config не сохранён после мутаций")
	}
}

// association-рендер (полевая форма): эффективный policy: VPN без host-
// биндинга и без сегментного биндинга — живой биндинг из рендера захвачен.
func TestRideThroughOpen_AssociationRenderEffectiveVPN(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	fake.responses[policy.ShowHotspotCmd] = rtHotspotAssoc
	fake.responses[policy.ShowRunningConfigCmd] = "!\nip hotspot\n!\n"
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	state, err := policy.ParseRideThroughState(rtMustRead(t, filepath.Join(dir, "ridethrough.json")))
	if err != nil {
		t.Fatalf("стейт: %v", err)
	}
	if len(state.Captured) != 1 || state.Captured["aa:bb:cc:dd:ee:03"] != policy.PolicyNone {
		t.Fatalf("захват association-рендера неверен: %+v", state.Captured)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:03 policy NO-VPN") != 1 {
		t.Fatalf("live-устройство из рендера не защищено: %v", fake.cmds)
	}
}

func TestRideThroughOpen_IdempotentNoRecapture(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("первое открытие: %v", err)
	}
	before := rtVerbCount(fake, "policy NO-VPN")
	// окно открыто: в running-config временные NO-VPN-привязки — повторный
	// capture записал бы их как исходное состояние и потерял бы классы
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("второе открытие: %v", err)
	}
	state, err := policy.ParseRideThroughState(rtMustRead(t, filepath.Join(dir, "ridethrough.json")))
	if err != nil {
		t.Fatalf("стейт после второго открытия: %v", err)
	}
	if state.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN || state.Captured["aa:bb:cc:dd:ee:02"] != policy.PolicyNone {
		t.Fatalf("повторный capture перезаписал захват: %+v", state.Captured)
	}
	if got := rtVerbCount(fake, "policy NO-VPN"); got != before {
		t.Fatalf("повторное открытие выпустило вербы: было %d, стало %d", before, got)
	}
}

func TestRideThroughOpen_NoVPNNoWindow(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	// ни явных VPN-биндингов, ни VPN-сегментов; рендер — без эффективного VPN
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgNoVPN
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("без VPN-устройств файла окна быть не должно")
	}
	if rtVerbCount(fake, "ip hotspot host") != 0 {
		t.Fatalf("вербы без VPN-устройств: %v", fake.cmds)
	}
}

// Закрытие окна v1.18.10: явный класс → rebind VPN, наследованный → снятие
// временной привязки (наследование сегмента возвращается само).
func TestRideThroughClose_RestoresByClass(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("открытие: %v", err)
	}
	// временные вербы «исполнились»: running-config несёт NO-VPN-привязки
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	beforeVPN := rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN")
	beforeUnbind := rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:02 policy")
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") <= beforeVPN {
		t.Fatalf("возвратный rebind VPN не исполнен: %v", fake.cmds)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:02 policy") <= beforeUnbind {
		t.Fatalf("временная привязка наследованного класса не снята: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят после закрытия")
	}
}

// Легаси-окно v1.18.9 (стейт только "VPN", временный верб был unbind —
// биндинга в окне нет): новый исполнитель закрывает его тем же rebind VPN
// (апгрейд посреди окна не теряет привязки).
func TestRideThroughClose_LegacyV1189State(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgClear
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("легаси-возврат не исполнен: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят")
	}
}

// Оператор в окне сильнее окна (регресс): tv (наследованный класс) перевязан
// оператором на явный VPN — возврат-снятие не делается, laptop возвращается.
func TestRideThroughClose_SkipsOperatorRebind(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("открытие: %v", err)
	}
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgOperator // оператор перевязал tv в окне
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:02 policy") != 0 {
		t.Fatalf("правка оператора перебита окном (возврат-снятие временной привязки исполнено): %v", fake.cmds)
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("laptop не возвращён: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят")
	}
}

// Исчезнувшее устройство снимается с окна один раз (ретрай никогда не
// поможет): tv пропал из hotspot, ndm отклоняет возврат — строка снята,
// окно закрыто.
func TestRideThroughClose_DroppedDeviceGone(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&logs)); err != nil {
		t.Fatalf("открытие: %v", err)
	}
	// tv исчез из рендера; его временная привязка осталась, ndm отклоняет возврат
	fake.responses[policy.ShowHotspotCmd] = strings.Replace(rtHotspot, `
                hostname: "tv"
                     mac: aa:bb:cc:dd:ee:02
                      ip: 192.168.1.20
                  policy:
                   active: yes
`, "", 1)
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	fake.failOn = map[string]bool{"no ip hotspot host aa:bb:cc:dd:ee:02 policy": true}
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("rideThroughClose: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("файл окна не снят (исчезнувшее устройство обязано сниматься с окна)")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "исчез") {
		t.Fatalf("снятие исчезнувшего устройства не освещено: %v", logs)
	}
}

// Битый стейт не удаляется (молча потерять захваченные привязки недопустимо).
func TestRideThroughClose_CorruptStateKept(t *testing.T) {
	var logs []string
	d, _, dir := rtTestDaemon(t, "state: up")
	path := filepath.Join(dir, "ridethrough.json")
	if err := os.WriteFile(path, []byte("не-JSON мусор"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := d.rideThroughClose(rtLogger(&logs)); err == nil {
		t.Fatal("битый стейт обязан быть громким")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("битый стейт удалён вместе с захваченными привязками")
	}
}

func TestRideThroughTick_HoldsWhileProxyDown(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: down")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN, "aa:bb:cc:dd:ee:02": policy.PolicyNone})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 0 {
		t.Fatalf("возврат при Proxy0 down: %v", fake.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); err != nil {
		t.Fatal("файл окна снят при ещё не поднявшемся туннеле")
	}
}

// Тик-восстановление осиротевших окон (регресс): файл есть, Proxy0 up —
// возврат по классам за один тик.
func TestRideThroughTick_RecoversWhenProxyUp(t *testing.T) {
	var logs []string
	d, fake, dir := rtTestDaemon(t, "state: up")
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN, "aa:bb:cc:dd:ee:02": policy.PolicyNone})
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	d.rideThroughTick(rtLogger(&logs))
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("тик не вернул привязку при Proxy0 up: %v", fake.cmds)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:02 policy") != 1 {
		t.Fatalf("тик не снял временную привязку наследованного класса: %v", fake.cmds)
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
	mustWriteRideState(t, filepath.Join(dir, "ridethrough.json"),
		map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN})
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

// MOCK-СИМУЛЯЦИЯ ОКНА РЕСТАРТА (бриф б1): toggle off → VPN-устройства (явные
// И сегментно-наследованные) уходят на direct ДО опускания Proxy0; toggle on
// → возврат по классам. Чрез хендлер — интеграция хука проверяется на
// прод-пути.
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
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN") != 1 ||
		rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:02 policy NO-VPN") != 1 {
		t.Fatalf("VPN-устройства (явное + наследованное) не ушли на direct при toggle off: %v", fake.cmds)
	}
	// временные вербы «исполнились»: running-config несёт NO-VPN-привязки окна
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed

	if rec := post("on"); rec.Code != http.StatusOK {
		t.Fatalf("toggle on: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "ridethrough.json")); !os.IsNotExist(err) {
		t.Fatal("окно не закрыто при toggle on")
	}
	if rtVerbCount(fake, "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") != 1 {
		t.Fatalf("явное VPN-устройство не возвращено при toggle on: %v", fake.cmds)
	}
	if rtVerbCount(fake, "no ip hotspot host aa:bb:cc:dd:ee:02 policy") != 1 {
		t.Fatalf("временная привязка наследованного устройства не снята при toggle on: %v", fake.cmds)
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

func mustWriteRideState(t *testing.T, path string, captured map[string]string) {
	t.Helper()
	b, err := json.Marshal(policy.RideThroughState{
		Captured: captured,
		OpenedAt: "2026-12-23T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
}
