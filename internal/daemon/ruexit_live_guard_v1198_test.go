package daemon

// H8 v1.19.8 — «ru-exit не перебивает живую NO-VPN» (инцидент core-51,
// 31.12, docs/plan-v1198.md H8 + коррективы архкома H8-2/H8-5).
//
// Инцидент→код→тест:
//   - корень: deployed kgate.yaml (декларация) сказал core-51=VPN при живой
//     политике NO-VPN; resolveExitDeviceHosts гейтился только декларацию
//     (guard v1.18.9) — правило 97 (priority < ndm-марки 1150–1153) форсило
//     весь трафик в utkg, где sing-box терминирует те же сервера → петля.
//   - код (в): routes_exit.go — живой гард по overlay running-config
//     (exitLivePolicy) + ядро-проба (exitKernelNovpnIPs, netlink-снапшот
//     transport.ReadLive) в exitDeviceHosts; loud-строка одной семьёй
//     через щеколду (loudTracker/ksLoudPass, прецедент ksWarnOnce/loudroll).
//   - код (а): ru_bind.go — devices-add guard на входе; policy.go —
//     policySetDevice NO-VPN автоснятие из exit_devices.
//   - дрейф: exitDevicesDrift → ruPublic/`ru devices list` (attachExitDrift)
//     и /api/v1/policy/drift (policyDriftSnapshot).
//   - тесты: этот файл (route-engine/resolve/статусы) + set/add (policy_*,
//     ruexit_src_*), client-рендеры (internal/client), deploy-adopt
//     (deployer/internal/deploy).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
	"kgate/internal/ruexit"
)

// exitLiveTable — host-таблица с раздельно управляемыми ЖИВЫМИ политиками
// pc/phone (Home ∈ tun.segments). phone — цель тестов (192.168.1.51).
func exitLiveTable(pcPol, phonePol, segPol string) policy.Table {
	return policy.Table{
		Hosts: []policy.Host{
			{Hostname: "pc", MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.50", Policy: pcPol, Segment: "Home", Active: true},
			{Hostname: "phone", MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.1.51", Policy: phonePol, Segment: "Home", Active: true},
		},
		Segments: []policy.Segment{{Name: "Home", Id: "Bridge0", Policy: segPol, Active: true}},
	}
}

const exitDriftRunCfg = "ip hotspot\n policy Home VPN\n host aa:bb:cc:dd:ee:02 policy NO-VPN\n!\n"

// (в)+архком H8-5: declared VPN ∩ live NO-VPN (overlay running-config) —
// правил 96/97 НЕТ, одна loud-строка, базовый data-path жив, щеколда
// сворачивает повтор. Имитация ландшафта core-51: yaml/декларация — VPN
// (сегментная), живая host-привязка — NO-VPN.
func TestRouteExitRules_LiveNovpnNotArmed(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", policy.PolicyNoVPN, ""), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "192.168.1.51/32") || f.rulePresent(famV4, prefExitLAN, "192.168.1.51/32") {
		t.Error("live NO-VPN армировал 96/97 — ru-exit перебил бы живую политику (инцидент core-51)")
	}
	if !f.rulePresent(famV4, prefTun, "from 192.168.1.0/24 lookup 5401") {
		t.Error("базовая 7900 пропала — гард не должен валить data-path")
	}
	// форма loud-строки: имя, живая NO-VPN, декларация, remedy-подсказка
	if !logs.has("ru-exit") || !logs.has("исключено из рендера") || !logs.has("перебило бы") ||
		!logs.has("(декларация: VPN)") || !logs.has("kgate policy set device phone none") ||
		!logs.has("пересмотри exit_devices") {
		t.Errorf("loud-строка живого гарда неполная: %v", logs.lines)
	}
	// семья щеколды: повтор того же состояния — одна полная строка
	e.rebuild(logs.add)
	if got := logs.count("ru-exit: устройство \"phone\" исключено"); got != 1 {
		t.Errorf("повтор живого дрейфа обязан сворачиваться (одна полная строка), строк: %d (%v)", got, logs.lines)
	}
}

// Pet-тест приёмки («ничего не просочилось»): live VPN (явная хост-привязка)
// рендерится ровно как до H8 — 96/97 на месте, дрейф-строк нет.
func TestRouteExitRules_LiveVpnUnchanged(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", policy.PolicyVPN, ""), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Error("честно-VPN устройство списка потеряло правило 97 — поведение менять нельзя")
	}
	if logs.has("исключено из рендера") {
		t.Errorf("ложный дрейф на live VPN: %v", logs.lines)
	}
}

// Наследование: host без явной привязки, ЖИВАЯ сегментная политика NO-VPN
// (running-config `policy Home NO-VPN`) — тоже дрейф-класс, глушим.
func TestRouteExitRules_LiveInheritedSegmentNoVpn(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", "", policy.PolicyNoVPN), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "192.168.1.51/32") {
		t.Error("живая сегментная NO-VPN перебита правилом 97")
	}
	if !logs.has("исключено из рендера") {
		t.Errorf("нет loud-строки по наследованной NO-VPN: %v", logs.lines)
	}
}

// Явная host-привязка VPN сильнее сегментной NO-VPN (та же доктрина
// «явное > сегмент > дефолт», что и на декларации) — рендер жив: гард
// глушит именно ЖИВУЮ эффективную NO-VPN, а не любую несостыковку.
func TestRouteExitRules_ExplicitLiveVpnBeatsSegmentNoVpn(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", policy.PolicyVPN, policy.PolicyNoVPN), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Error("явная live VPN подавлена сегментной NO-VPN — доктрина нарушена")
	}
}

// Архком H8-2/H8-5 (live ip-правила/марки, netlink-проба): running-config
// слеп (host-строки нет, сегмент не помечен), НО в ядре читается ndm-полоса
// 1152 «from <IP> lookup main» — эскейп на провайдера = живая NO-VPN.
// Правила не армятся, loud-строка несёт ядро-доказательство.
func TestRouteExitRules_KernelMarkNovpnNotArmed(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	// мок живых марок (архком item 5): ndm-полоса, from-IP, lookup main.
	f.rules = append(f.rules, liveRule{fam: famV4, pref: 1152, tail: "from 192.168.1.51 lookup main"})
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", "", ""), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if f.rulePresent(famV4, prefExitTun, "192.168.1.51/32") {
		t.Error("ядро кричит NO-VPN-эскейп (1152 lookup main), а 97 армится — гард архкома не исполнен")
	}
	if !logs.has("[ядро: правило 1152 from 192.168.1.51 lookup main]") {
		t.Errorf("loud-строка без ядро-доказательства: %v", logs.lines)
	}
}

// Консерватизм ядро-пробы: fwmark-форма без IP-атрибуции устройствам не
// приписывается (mark→device — поле-проба), правило рендерится как раньше.
func TestRouteExitRules_KernelFwmarkFormNotSuppressed(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	f.rules = append(f.rules, liveRule{fam: famV4, pref: 100, tail: "from all fwmark 0x7000000 lookup 1004"})
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", policy.PolicyVPN, ""), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Errorf("fwmark-форма без IP подавила честно-VPN правило — консерватизм нарушен: %v", logs.lines)
	}
}

// lookup не-main туннельной формы (VPN ndm-правило) ядром не читается как
// NO-VPN — рендер жив.
func TestRouteExitRules_KernelLookupTunnelNotSuppressed(t *testing.T) {
	f := newFakeTransport()
	f.addrs["Bridge0"] = testAddrs
	f.rules = append(f.rules, liveRule{fam: famV4, pref: 1150, tail: "from 192.168.1.51 lookup 5401"})
	e := testEngine(exitTestConfig(t, "phone"), f)
	e.hosts = func() (policy.Table, error) { return exitLiveTable("", policy.PolicyVPN, ""), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Error("lookup туннельной таблицы ложно прочитан как NO-VPN")
	}
}

// Единый резолв (конфиг/exit-nat сторона): live NO-VPN запись выпадает из
// hosts И из macs (KGEXITNAT-исключение не вооружается — третья поверхность
// того же резолва), loud-строка в warns; live VPN — обе записи на месте.
func TestResolveExitDeviceHosts_LiveGuard(t *testing.T) {
	// смешанный ландшафт: phone live NO-VPN выпадает (hosts+macs), pc live
	// VPN живёт в списке — per-device точность гарда
	hosts, macs, warns := resolveExitDeviceHosts(exitTestConfig(t, "phone", "pc"),
		exitLiveTable(policy.PolicyVPN, policy.PolicyNoVPN, ""))
	if len(hosts) != 1 || hosts[0].Name != "pc" {
		t.Errorf("live NO-VPN резолвится в hosts: %+v", hosts)
	}
	if macs[normMAC("aa:bb:cc:dd:ee:02")] || !macs[normMAC("aa:bb:cc:dd:ee:01")] {
		t.Errorf("macs не соответствует гарду (exit-nat исключение поехало бы за дрейфом): %v", macs)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "исключено из рендера") || !strings.Contains(warns[0], "phone") {
		t.Fatalf("warns: %v", warns)
	}
	// live VPN: обе записи резолвятся, warns нет
	hosts, macs, warns = resolveExitDeviceHosts(exitTestConfig(t, "phone", "pc"),
		exitLiveTable(policy.PolicyVPN, policy.PolicyVPN, ""))
	if len(hosts) != 2 || !macs[normMAC("aa:bb:cc:dd:ee:02")] {
		t.Errorf("live VPN резолв сломан: %+v", hosts)
	}
	if len(warns) != 0 {
		t.Errorf("консистентный ландшафт шумит: %v", warns)
	}
}

// Статусная поверхность дрейфа (И3): ruPublic/GET /api/v1/ru и
// /api/v1/policy/drift несут loud-строку exitDevicesDrift — оператор видит
// «yaml VPN при live NO-VPN» без чтения логов демона.
func TestExitDriftStatusSurfaces(t *testing.T) {
	cfg := exitTestConfig(t, "phone")
	d := &Daemon{cfg: cfg}
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspotRender // display: phone policy пустой
		case policy.ShowRunningConfigCmd:
			return exitDriftRunCfg // привязка host ee:02 = NO-VPN
		}
		return "ERR(mock: unexpected " + cmd + ")"
	}
	d.ruStatusFn = func() (ruexit.Result, error) { return ruexit.Result{Mode: "on"}, nil }

	rec := httptest.NewRecorder()
	d.handleRU(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ru", nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ru: %d %s", rec.Code, rec.Body.String())
	}
	var pub map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pub); err != nil {
		t.Fatal(err)
	}
	drift, _ := pub["exit_devices_drift"].([]any)
	if len(drift) != 1 || !strings.Contains(drift[0].(string), "phone") || !strings.Contains(drift[0].(string), "NO-VPN") {
		t.Fatalf("ruPublic без drift-строки: %s", rec.Body.String())
	}
	if _, bad := pub["exit_devices_drift_error"]; bad {
		t.Errorf("живая таблица читается, а поле ошибки выставлено: %s", rec.Body.String())
	}

	// policy drift endpoint — та же loud-строка (один источник)
	snap, err := d.policyDriftSnapshot()
	if err != nil {
		t.Fatalf("policyDriftSnapshot: %v", err)
	}
	lines, _ := snap["exit_devices_drift"].([]string)
	if len(lines) != 1 || !strings.Contains(lines[0], "исключено из рендера") {
		t.Fatalf("drift-снимок без exit_devices_drift: %+v", snap["exit_devices_drift"])
	}

	// консистентный ландшафт (live = декларация): поля нет (пустой дрейф
	// не печатаем, И4 чистота вывода)
	d2 := &Daemon{cfg: exitTestConfig(t, "phone")}
	d2.ndmcFn = func(cmd string) string {
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspotRender
		case policy.ShowRunningConfigCmd:
			return "ip hotspot\n policy Home VPN\n host aa:bb:cc:dd:ee:02 policy VPN\n!\n"
		}
		return "ERR(mock)"
	}
	d2.ruStatusFn = d.ruStatusFn
	rec2 := httptest.NewRecorder()
	d2.handleRU(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/ru", nil), nil)
	var pub2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &pub2)
	if _, has := pub2["exit_devices_drift"]; has {
		t.Errorf("живой VPN-ландшафт помечен дрейфом: %s", rec2.Body.String())
	}
}

// devices-add guard на входе (вариант «а»): живая host-привязка NO-VPN —
// 400 с loud-строкой, yaml/память НЕ тронуты; live VPN — add проходит.
func TestRUDevicesAddRefusedLiveNovpn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	seed := "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{}
	cfg, err := loadExitCfg(path)
	if err != nil {
		t.Fatal(err)
	}
	d.cfg = cfg
	d.cfg.SourcePath = path
	post := func(name string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ru",
			strings.NewReader(`{"op":"devices-add","device":"`+name+`"}`))
		rec := httptest.NewRecorder()
		d.handleRU(rec, req, func(string) {})
		return rec
	}

	// live NO-VPN (running-config host ee:02) — отказ
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspotRender
		case policy.ShowRunningConfigCmd:
			return exitDriftRunCfg
		}
		return "ERR(mock)"
	}
	rec := post("phone")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("add live NO-VPN: code %d (ожидался 400), body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "не добавлено") || !strings.Contains(rec.Body.String(), "NO-VPN") {
		t.Errorf("отказ без loud-контекста: %s", rec.Body.String())
	}
	cfg2, err := loadExitCfg(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg2.Subscription.RUExit.ExitDevices) != 0 {
		t.Errorf("отказной add записал список: %v", cfg2.Subscription.RUExit.ExitDevices)
	}
	if len(d.cfg.Subscription.RUExit.ExitDevices) != 0 {
		t.Error("отказной add сдвинул память демона")
	}

	// live без NO-VPN-привязки — ад проходит (политика-декларация решает)
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspotRender
		case policy.ShowRunningConfigCmd:
			return "ip hotspot\n policy Home VPN\n!\n"
		}
		return "ERR(mock)"
	}
	if rec := post("phone"); rec.Code != http.StatusOK {
		t.Fatalf("add live non-NO-VPN: code %d body %s", rec.Code, rec.Body.String())
	}
	cfg3, err := loadExitCfg(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg3.Subscription.RUExit.ExitDevices) != 1 {
		t.Errorf("легальный add не записан: %v", cfg3.Subscription.RUExit.ExitDevices)
	}
}

// devices-remove живёт и при живой NO-VPN (списание — безопасное направление)
func TestRUDevicesRemoveAllowedUnderNovpn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	seed := "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - phone\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{}
	cfg, err := loadExitCfg(path)
	if err != nil {
		t.Fatal(err)
	}
	d.cfg = cfg
	d.cfg.SourcePath = path
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspotRender
		case policy.ShowRunningConfigCmd:
			return exitDriftRunCfg
		}
		return "ERR(mock)"
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(`{"op":"devices-remove","device":"phone"}`))
	rec := httptest.NewRecorder()
	d.handleRU(rec, req, func(string) {})
	if rec.Code != http.StatusOK {
		t.Fatalf("remove при NO-VPN обязан проходить (снятие — безопасное направление): %d %s", rec.Code, rec.Body.String())
	}
}

func loadExitCfg(path string) (*model.Config, error) {
	return model.Load(path)
}

// Вариант «а» (config-гигиена): policy set device NO-VPN для устройства из
// exit_devices — АВТОСНЯТИЕ из списка + loud-строка в ответе (CLI печатает
// ответ вербатимом; в non-tty детерминированное снятие, интерактив [k/r/a]
// живёт на deploy-стороне). yaml и память синхронны.
func TestPolicySetDevice_NovpnAutoUnlistExitDevices(t *testing.T) {
	d, _ := policyTestDaemon(t)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pixel-phone", "other"}
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set device: %v", err)
	}
	line, _ := out["exit_devices"].(string)
	if !strings.Contains(line, "снято из exit_devices") || !strings.Contains(line, "pixel-phone") ||
		!strings.Contains(line, "ru-exit её не перебивает") {
		t.Errorf("ответ без loud-строки автоснятия: %v", out["exit_devices"])
	}
	if len(d.cfg.Subscription.RUExit.ExitDevices) != 1 || d.cfg.Subscription.RUExit.ExitDevices[0] != "other" {
		t.Errorf("память не синхронна: %v", d.cfg.Subscription.RUExit.ExitDevices)
	}
	cfgF, err := model.Load(d.cfg.SourcePath)
	if err != nil {
		t.Fatalf("model.Load после автоснятия: %v", err)
	}
	if len(cfgF.Subscription.RUExit.ExitDevices) != 1 || cfgF.Subscription.RUExit.ExitDevices[0] != "other" {
		t.Errorf("yaml не синхронизирован: %v", cfgF.Subscription.RUExit.ExitDevices)
	}
}

// Идемпотентная ветка set (уже привязан) — автоснятие тоже исполняется:
// живой NO-VPN заведён раньше рукой/панелью, декларация обязана доехать.
func TestPolicySetDevice_NovpnAlreadyBoundStillUnlists(t *testing.T) {
	d, sf := policyTestDaemon(t)
	sf.binds["5c:eb:f6:aa:bb:01"] = "NO-VPN"
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pixel-phone"}
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set device (already): %v", err)
	}
	if out["already"] != true {
		t.Fatalf("ветка не идемпотентная: %v", out)
	}
	if line, _ := out["exit_devices"].(string); !strings.Contains(line, "снято из exit_devices") {
		t.Errorf("идемпотентная ветка без автоснятия: %v", out["exit_devices"])
	}
	if len(d.cfg.Subscription.RUExit.ExitDevices) != 0 {
		t.Errorf("список жив после снятие: %v", d.cfg.Subscription.RUExit.ExitDevices)
	}
}

// VPN-сет по устройству автоснятие НЕ трогает (возврат в список легален).
func TestPolicySetDevice_VpnNoUnlist(t *testing.T) {
	d, sf := policyTestDaemon(t)
	d.cfg.Subscription.RUExit.ExitDevices = []string{"dup"}
	d.cfg.Subscription.RUExit.Enabled = true
	// "dup" — два host на один MAC (алиас ndm, см. TestPolicySetDevice_MissingHost)
	if _, err := d.policySetDevice("pixel-phone", "VPN"); err != nil {
		t.Fatalf("set VPN: %v", err)
	}
	_ = sf
	if len(d.cfg.Subscription.RUExit.ExitDevices) != 1 {
		t.Errorf("VPN-сет снял список: %v", d.cfg.Subscription.RUExit.ExitDevices)
	}
}
