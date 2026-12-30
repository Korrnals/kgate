package daemon

// Тесты kernel exit-правил per-device RU-EXIT (v1.18.9, routes_exit.go,
// тик 3560b9ca): exit-устройства заводятся в tun-in (utkg) парой ip-rule
// 96/97 ВЫШЕ ndm-марок per-device политик — sing-box видит реальный src,
// /32-гранулы match'ятся; релейный путь (hev → mixed-in, src=127.0.0.1)
// перестаёт быть путём exit-устройства.

import (
	"errors"
	"strconv"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// exitTestConfig — ландшафт владельца: сегмент Home в VPN-политике
// (живое ndm: весь Wi-Fi в VPN), opt-in список из переданных имён.
func exitTestConfig(t *testing.T, devices ...string) *model.Config {
	t.Helper()
	cfg := routeTestConfig(t, model.KillSwitchStrict, model.IPv6Block, "Home")
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{
		"Home": {Policy: policy.PolicyVPN},
	}
	cfg.Subscription.RUExit.Enabled = true
	cfg.Subscription.RUExit.ExitDevices = devices
	return cfg
}

// Армирование: VPN-политика + exit_devices → пара 96/97 из IP устройства
// (реальный src), идемпотентный второй rebuild.
func TestRouteExitRules_ArmVPNExitDevice(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return policy.ParseHotspot(hotspotRender), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitLAN, "from 192.168.1.51/32 to 192.168.1.0/24 lookup main") {
		t.Error("нет 96 LAN-carve-out exit-устройства (паттерн 7850)")
	}
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Error("нет 97 tun-lookup exit-устройства — src останется 127.0.0.1 на релее")
	}
	// устройство ВНЕ списка не армируется (per-device точность)
	if f.rulePresent(famV4, prefExitTun, "192.168.1.50/32") {
		t.Error("устройство вне списка получило exit-правила")
	}
	n := f.opCount()
	e.rebuild(logs.add)
	if f.opCount() != n {
		t.Errorf("повторный rebuild не идемпотентен: +%d операций", f.opCount()-n)
	}
}

// off перекрывает список на уровне ядра тоже: правил нет, host-таблица не
// зовётся (ноль ndmc-вызовов — типичный ландшафт без opt-in).
func TestRouteExitRules_OffAndEmptyList(t *testing.T) {
	build := func(enabled bool, devices []string) (*fakeTransport, *routeEngine, *logcap, *int) {
		f := newFakeTransport()
		f.addrs["Bridge0"] = testAddrs
		cfg := exitTestConfig(t, devices...)
		cfg.Subscription.RUExit.Enabled = enabled
		e := testEngine(cfg, f)
		calls := 0
		e.hosts = func() (policy.Table, error) {
			calls++
			return policy.ParseHotspot(hotspotRender), nil
		}
		logs := &logcap{}
		return f, e, logs, &calls
	}
	f, e, logs, calls := build(false, []string{"phone"})
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "") || f.rulePresent(famV4, prefExitLAN, "") {
		t.Error("off армирует exit-правила — запрещено (off = правил нет независимо от списка)")
	}
	if *calls != 0 {
		t.Error("off зовёт host-таблицу — ndmc-вызов не нужен")
	}

	f, e, logs, calls = build(true, nil)
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "") {
		t.Error("пустой список армировал exit-правила")
	}
	if *calls != 0 {
		t.Error("пустой список зовёт host-таблицу")
	}
}

// Громкие строки вместо молчаливого пропуска: NO-VPN политика и фантомное
// имя — правил нет, шум сворачивается щеколдой тик-повторов (loudroll.go,
// волна G нога D G5-1: первое звучание полное, повтор — окно + «повторено
// ×M»), базовые правила сегмента живы.
func TestRouteExitRules_NotVPNAndPhantomLoud(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	cfg := exitTestConfig(t, "phone")
	cfg.Policies.Devices = []model.DevicePolicy{{MAC: "aa:bb:cc:dd:ee:02", Policy: policy.PolicyNoVPN}}
	e := testEngine(cfg, f)
	e.hosts = func() (policy.Table, error) { return policy.ParseHotspot(hotspotRender), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "") {
		t.Error("NO-VPN устройство списка армировало exit-правила")
	}
	if !logs.has("phone") || !logs.has("политика") {
		t.Errorf("хочу громкую строку о не-VPN политике: %v", logs.lines)
	}
	// test-change: v1.19.7 волна G нога D G5-1 (ре-пин снимка, cause A —
	// пин переведён на другое свойство того же класса наблюдаемости, а не
	// снят): прежняя дисциплина «шум обязан повторяться на каждой
	// пересборке» ровно тот механизм, который G5 сворачивает (поле v1.19.6:
	// 1479 строк/400 КБ за окно дрейфа). Наблюдаемость состояния сохранена:
	// второй тик — тихо (1-я полная строка уже в логе), до конца окна —
	// свёртка «повторено ×M»; молчаливый пропуск (инцидент 2e7193f4) по-
	//прежнему запрещён — без обеих строк тест красен.
	e.rebuild(logs.add)
	if got := logs.count("exit_devices"); got != 1 {
		t.Errorf("повтор того же состояния обязан сворачиваться (одна полная строка), строк: %d (%v)", got, logs.lines)
	}
	for i := 0; i < loudRollWindow; i++ {
		e.rebuild(logs.add)
	}
	if !logs.has("повторено ×" + strconv.Itoa(loudRollWindow)) {
		t.Errorf("нет периодической свёртки «повторено ×M» на окне: %v", logs.lines)
	}

	f2 := newFakeTransport()
	f2.addrs["Bridge0"] = testAddrs
	e2 := testEngine(exitTestConfig(t, "ghost"), f2)
	e2.hosts = func() (policy.Table, error) { return policy.ParseHotspot(hotspotRender), nil }
	logs2 := &logcap{}
	e2.rebuild(logs2.add)
	if f2.rulePresent(famV4, prefExitTun, "") {
		t.Error("фантомное имя армировало exit-правила")
	}
	if !logs2.has("ghost") || !logs2.has("не резолвится") {
		t.Errorf("хочу громкую строку с именем фантома: %v", logs2.lines)
	}
	if f2.table(tableKey(famV4, tblTunV4)) != tunSignature {
		t.Error("фантом в списке должен оставлять базовые правила сегмента живыми")
	}
}

// Вывод устройства из списка: sweep снимает пару 96/97 (собственность kgate).
func TestRouteExitRules_SweepOnListRemove(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	cfg := exitTestConfig(t, "phone")
	e := testEngine(cfg, f)
	e.hosts = func() (policy.Table, error) { return policy.ParseHotspot(hotspotRender), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "192.168.1.51/32") {
		t.Fatal("первый rebuild не армировал exit-правила")
	}
	cfg.Subscription.RUExit.ExitDevices = nil
	e.rebuild(logs.add)
	if !f.hasOpDel(prefExitTun, "192.168.1.51/32") || !f.hasOpDel(prefExitLAN, "192.168.1.51/32") {
		t.Error("вывод устройства из списка не снял пару 96/97")
	}
	if f.rulePresent(famV4, prefExitTun, "") {
		t.Error("правило 97 живо после снятия из списка")
	}
}

// Нечитаемая host-таблица: fail-closed (правил нет), базовый data-path жив,
// строка громкая.
func TestRouteExitRules_HostsSeamFailure(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return policy.Table{}, errors.New("ndmc down") }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "") {
		t.Error("нечитаемая host-таблица не должна армировать правила")
	}
	if !logs.has("host-таблица не читается") {
		t.Errorf("хочу громкую строку: %v", logs.lines)
	}
	if !f.rulePresent(famV4, prefTun, "from 192.168.1.0/24 lookup 5401") {
		t.Error("базовая 7900 пропала при отказе host-таблицы — деградация не должна валить data-path")
	}
}

// Nudge: nil-безопасность (тесты конструируют демон без движка) и
// non-blocking коалесинг.
func TestRouteExitRules_NudgeNilSafe(t *testing.T) {
	var e *routeEngine
	e.Nudge() // nil-receiver — не паникует
	e2 := &routeEngine{}
	e2.Nudge() // eventCh nil (Start не звался) — no-op
	ch := make(chan struct{}, 16)
	e3 := &routeEngine{eventCh: ch}
	e3.Nudge()
	if len(ch) != 1 {
		t.Error("Nudge не доставил сигнал пересборки")
	}
	for i := 0; i < 20; i++ {
		e3.Nudge() // переполнение буфера — не блокирует
	}
}

// Не-v4 хост списка: правила не ставятся, громкая строка с именем
// (/32-форма v4-only; молчаливый пропуск запрещён).
func TestRouteExitRules_V6HostLoud(t *testing.T) {
	render := `          interface: Bridge0
             description: "Home"
                  active: yes

              hostname: "v6only"
                   mac: aa:bb:cc:dd:ee:09
                    ip: fd00::51
                 policy:
                  active: yes
`
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "v6only"), f)
	e.hosts = func() (policy.Table, error) { return policy.ParseHotspot(render), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "") || f.rulePresent(famV4, prefExitLAN, "") {
		t.Error("не-v4 хост армировал v4-правила")
	}
	if !logs.has("v6only") || !logs.has("не v4") {
		t.Errorf("хочу громкую строку о не-v4 хосте: %v", logs.lines)
	}
}
