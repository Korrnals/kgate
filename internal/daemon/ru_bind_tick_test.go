package daemon

// Сценарий ревью P1 через ПОЛНЫЙ порядок тика (не прямые вызовы reset):
// on при мёртвом прямом пути → off → правила обязаны оказаться на прямом
// пути (привязка) или в громком reject, но не на ru-exit; монитору
// возвращается честный direct, клиентский текст не врёт.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/ruexit"

	"gopkg.in/yaml.v3"
)

func ruTickScenario(t *testing.T, ifaceAlive bool) (*Daemon, *logcap, string, *ruFailoverMonitor) {
	t.Helper()
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)
	d, logs, _ := tunTickDriver(t, cfgFile)
	d.ruDirectArm()
	d.ruIfaceList = func() []string { return []string{"ppp0"} }
	d.ruIfaceProbe = func(string) (bool, string) {
		if ifaceAlive {
			return true, ""
		}
		return false, "TLS до ya.ru прошёл, живого сайта lenta.ru нет — открытый порт не значит живой сайт"
	}
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	d.cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443/"
	// стартовый refresh интерфейса — то же место, откуда его делает Run()
	// до первого тика (прод-виринг); без него кэш direct-исхода пуст
	d.refreshRUDirect(func(string) {})
	// живой эпизод флипа, каким его оставляет on-режим при мёртвом direct
	m := &ruFailoverMonitor{logger: logs.add, stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.target = ruExitTag
	m.mu.Unlock()
	d.ruFO = m
	return d, logs, cfgFile, m
}

func geoOutbounds(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("живой конфиг не читается: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []struct {
				Outbound     string   `json:"outbound"`
				RuleSet      []string `json:"rule_set"`
				Action       string   `json:"action"`
				SourceIPCIDR []string `json:"source_ip_cidr"`
			} `json:"rules"`
		} `json:"route"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	// только гранулы матрицы (source_ip_cidr): легаси-geo-правила shipped-
	// скелета тиком не перестраиваются и решением тика не являются
	var geo []string
	for _, r := range cfg.Route.Rules {
		if len(r.SourceIPCIDR) == 0 {
			continue
		}
		for _, rs := range r.RuleSet {
			if rs == geositeRURuleSet || rs == geoipRURuleSet {
				if r.Action != "" {
					geo = append(geo, "action:"+r.Action)
				} else {
					geo = append(geo, r.Outbound)
				}
				break
			}
		}
	}
	return geo
}

// geoRule — geo-правило матрицы с source: пер-девайс ассерты per-device
// RU-EXIT v1.18.8 (у /32-гранулы и сегментной гранулы source — одиночное
// значение; relay-гранула в ассерты матрицы не попадает).
type geoRule struct {
	Source string
	Target string // outbound или "action:reject"
}

func geoRulesWithSource(t *testing.T, path string) []geoRule {
	t.Helper()
	var cfg struct {
		Route struct {
			Rules []struct {
				Outbound     string   `json:"outbound"`
				RuleSet      []string `json:"rule_set"`
				Action       string   `json:"action"`
				SourceIPCIDR []string `json:"source_ip_cidr"`
			} `json:"rules"`
		} `json:"route"`
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("живой конфиг не читается: %v", err)
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatalf("живой конфиг не JSON: %s", b)
	}
	var out []geoRule
	for _, r := range cfg.Route.Rules {
		if len(r.SourceIPCIDR) != 1 {
			continue // только гранулы с одиночным source (матрица v1.18.8)
		}
		for _, rs := range r.RuleSet {
			if rs == geositeRURuleSet || rs == geoipRURuleSet {
				target := r.Outbound
				if r.Action != "" {
					target = "action:" + r.Action
				}
				out = append(out, geoRule{Source: r.SourceIPCIDR[0], Target: target})
				break
			}
		}
	}
	return out
}

func geoTarget(rules []geoRule, src string) (string, bool) {
	for _, r := range rules {
		if r.Source == src {
			return r.Target, true
		}
	}
	return "", false
}

// on при мёртвом direct: правила на ru-exit (принудительная цель, не NL).
// off: переход сбрасывает эпизод монитора, правила уходят в громкий reject
// с громкой строкой «включите auto или ru-node» — не молча ru-exit.
func TestTunTick_OnDeadDirectThenOff_RejectNotRUExit(t *testing.T) {
	d, logs, cfgFile, m := ruTickScenario(t, false)

	// ШАГ 1: продуктовый on при мёртвом direct, exit_devices ПУСТ (дефолт).
	// Per-device матрица v1.18.8 (решение владельца, инцидент 2e7193f4):
	// ru-exit-правил нет вовсе — RU-класс в громком reject (прямой путь мёртв;
	// не дефолтный WAN и не молча ru-exit). Прежний LAN-wide рендер
	// (source 192.168.1.0/24 → ru-exit, «правила 8/9») заменён.
	d.cfg.Subscription.RUExit.Enabled = true
	d.tunTick(logs.add)
	geo := geoOutbounds(t, cfgFile)
	if len(geo) == 0 {
		t.Fatal("geo-правила RU не найдены в применённом конфиге")
	}
	for _, out := range geo {
		if out == ruExitTag || out == ruFlipInterimTag {
			t.Fatalf("on с пустым exit_devices: geo-правило %q — LAN-wide ru-exit/NL запрещён (per-device v1.18.8); логи: %v", out, logs.lines)
		}
		if out != "action:reject" {
			t.Fatalf("on при мёртвом direct: geo-правило %q, хочу action:reject (не дефолтный WAN)", out)
		}
	}
	if !logs.has("RU-EXIT: выход с IP фронта cloud.ru") {
		t.Fatalf("нет строки пина фронта: %v", logs.lines)
	}

	// ШАГ 2: off — детерминированный direct невозможен (direct мёртв) → reject
	d.cfg.Subscription.RUExit.Enabled = false
	d.tunTick(logs.add)
	geo = geoOutbounds(t, cfgFile)
	for _, out := range geo {
		if out == ruExitTag || out == ruFlipInterimTag {
			t.Fatalf("off при мёртвом direct: geo-правило %q — молча ru-exit/NL запрещено", out)
		}
		if out != "action:reject" {
			t.Fatalf("off при мёртвом direct: geo-правило %q, хочу action:reject (не дефолтный WAN)", out)
		}
	}
	if !logs.has("прямой путь мёртв — RU в reject, не молча ru-exit; включите auto или ru-node") {
		t.Fatalf("нет громкой строки off-reject: %v", logs.lines)
	}
	if !logs.has("выключен — живого интерфейса нет") {
		t.Fatalf("нет громкой строки перехода off: %v", logs.lines)
	}
	// сброс эпизода монитора — наблюдаемый факт (не прямой вызов reset)
	if m.onState() || m.targetLocked() != "" {
		t.Fatalf("эпизод монитора пережил off: on=%v target=%q", m.onState(), m.targetLocked())
	}
	if d.ruPrevEnabled {
		t.Fatal("флаг перехода не снят")
	}
}

// off при живом интерфейсе: правила на привязке direct-ru, эпизод сброшен,
// клиентский текст (reject=false, iface) не врёт.
func TestTunTick_OffLiveIface_BoundNotRUExit(t *testing.T) {
	d, logs, cfgFile, m := ruTickScenario(t, true)

	// ШАГ 1: on с пустым exit_devices — RU-класс на прямой ноге (привязка
	// direct-ru); per-device матрица: списка нет, ru-exit-правил нет.
	d.cfg.Subscription.RUExit.Enabled = true
	d.tunTick(logs.add)
	for _, out := range geoOutbounds(t, cfgFile) {
		if out != ruDirectTag {
			t.Fatalf("on с пустым exit_devices: geo-правило %q, хочу %q (привязка к интерфейсу)", out, ruDirectTag)
		}
	}

	// ШАГ 2: off при живом прямом пути
	d.cfg.Subscription.RUExit.Enabled = false
	d.tunTick(logs.add)
	geo := geoOutbounds(t, cfgFile)
	if len(geo) == 0 {
		t.Fatal("geo-правила RU не найдены")
	}
	for _, out := range geo {
		if out == ruExitTag || out == ruFlipInterimTag {
			t.Fatalf("off: geo-правило %q — увод на ru-exit/sub-proxy запрещён", out)
		}
		if out != ruDirectTag {
			t.Fatalf("off при живом direct: geo-правило %q, хочу %q (привязка к интерфейсу)", out, ruDirectTag)
		}
	}
	if !logs.has("выключен — RU-сегмент вернулся на прямой исход через ppp0") {
		t.Fatalf("нет громкой строки возврата на direct: %v", logs.lines)
	}
	// привязка реальным outbound'ом в применённом конфиге
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "bind_interface") || !strings.Contains(string(b), "ppp0") {
		t.Fatal("outbound direct-ru без bind_interface в применённом конфиге")
	}
	if m.onState() || m.targetLocked() != "" {
		t.Fatalf("эпизод монитора пережил off: on=%v target=%q", m.onState(), m.targetLocked())
	}
	// клиентский статус честен: reject=false, iface назван
	pub := d.ruPublic(ruexit.Result{Mode: ruexit.ModeOff})
	if v, _ := pub["reject"].(bool); v {
		t.Fatal("reject=true при живом интерфейсе — текст клиента врёт")
	}
	if v, _ := pub["iface"].(string); v != "ppp0" {
		t.Fatalf("iface %q, хочу ppp0", v)
	}
	// P3-1: статус несёт exit_devices (пустой список легален — виден без
	// чтения yaml, без аларма)
	devs, ok := pub["exit_devices"].([]string)
	if !ok || len(devs) != 0 {
		t.Fatalf("exit_devices в статусе: %v, хочу пустой [] (списка нет)", pub["exit_devices"])
	}
}

// Поле: deploy из локального конфига БЕЗ блока ru_exit перетёр включение.
// Merge-семантика: laptop.MergeRUExitFrom(router) → roundtrip через
// model.Load → демон на merged-конфиге стартует on; per-device v1.18.8:
// opt-in список exit_devices переживает merge/roundtrip и тик держит
// ru-exit ТОЛЬКО на списочном устройстве (/32), остальной RU — на сегментной
// ноге (direct мёртв → reject).
func TestTunTick_MergedRUExitStaysOn(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0o600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t)

	// deploy merge: локальный конфиг без блока + роутерный с ru on и списком
	laptop := &model.Config{}
	router := &model.Config{}
	router.Subscription.RUExit.Enabled = true
	router.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443,20000-50000/?sni=ru.example"
	router.Subscription.RUExit.Node = ruexit.NodeAuto
	router.Subscription.RUExit.ExitDevices = []string{"pc"}
	laptop.MergeRUExitFrom(router)
	if !laptop.RUExitDeclared() {
		t.Fatal("merge не принёс блок ru_exit")
	}
	// roundtrip через model.Load: рендер-форма merge-конфига читается целиком
	yb, err := yaml.Marshal(laptop)
	if err != nil {
		t.Fatal(err)
	}
	mergedPath := filepath.Join(dir, "merged.yaml")
	if err := os.WriteFile(mergedPath, yb, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := model.Load(mergedPath)
	if err != nil {
		t.Fatalf("model.Load merged-конфига: %v", err)
	}
	rx := loaded.Subscription.RUExit
	if !rx.Enabled || !strings.Contains(rx.URI, "443,20000-50000") || rx.Node != ruexit.NodeAuto {
		t.Fatalf("roundtrip потерял включение: enabled=%v uri=%q node=%q", rx.Enabled, rx.URI, rx.Node)
	}
	if len(rx.ExitDevices) != 1 || rx.ExitDevices[0] != "pc" {
		t.Fatalf("roundtrip потерял opt-in список: %v", rx.ExitDevices)
	}

	// тик: демон на merged-конфиге держит RU на ru-exit ТОЛЬКО у списочного
	// устройства (direct мёртв — сегментная нога в reject, не меняет)
	d, logs, _ := tunTickDriverCfg(t, cfgFile, loaded)
	d.ruDirectArm()
	d.ruIfaceList = func() []string { return []string{"ppp0"} }
	d.ruIfaceProbe = func(string) (bool, string) { return false, "" }
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	d.tunTick(logs.add)
	rules := geoRulesWithSource(t, cfgFile)
	if len(rules) == 0 {
		t.Fatalf("geo-правила RU не найдены после deploy-merge; логи тика: %v", logs.lines)
	}
	devTarget, ok := geoTarget(rules, "192.168.1.50/32")
	if !ok {
		t.Fatalf("/32-гранула списочного устройства pc не найдена: %+v", rules)
	}
	if devTarget != ruExitTag {
		t.Fatalf("после deploy-merge: устройство pc (%s) → %q, хочу %q — opt-in не пережил deploy", "192.168.1.50/32", devTarget, ruExitTag)
	}
	segTarget, ok := geoTarget(rules, "192.168.1.0/24")
	if !ok {
		t.Fatalf("сегментная гранула не найдена: %+v", rules)
	}
	if segTarget != "action:reject" {
		t.Fatalf("сегментная гранула → %q, хочу reject (direct мёртв; LAN-wide ru-exit запрещён)", segTarget)
	}
	for _, r := range rules {
		if r.Source != "192.168.1.50/32" && r.Target == ruExitTag {
			t.Fatalf("geo-правило %s → %q: ru-exit допустим только для устройств из exit_devices", r.Source, r.Target)
		}
	}
}

// Пер-девайс матрица v1.18.8 (решение владельца, инцидент 2e7193f4) через
// ПОЛНЫЙ тик, живой direct: устройство из exit_devices → RU в ru-exit;
// VPN-устройства вне списка → RU напрямую (сегментная нога direct-ru,
// правила их не матчат по /32); off перекрывает список; пустой список —
// ноль ru-exit-правил; нерезолвленное имя — громкая строка, конфиг рендерится.
func TestTunTick_ExitDevices_PerDeviceMatrix(t *testing.T) {
	d, logs, cfgFile, _ := ruTickScenario(t, true)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pc"}
	d.tunTick(logs.add)
	rules := geoRulesWithSource(t, cfgFile)

	// устройство из списка: /32-гранула → ru-exit
	devTarget, ok := geoTarget(rules, "192.168.1.50/32")
	if !ok {
		t.Fatalf("/32-гранула устройства pc не собрана: %+v; логи: %v", rules, logs.lines)
	}
	if devTarget != ruExitTag {
		t.Fatalf("устройство pc из списка → %q, хочу %q", devTarget, ruExitTag)
	}
	// P3-1: статус несёт список (непустой — имена как в декларации)
	pub := d.ruPublic(ruexit.Result{Mode: ruexit.ModeOn})
	if devs, ok := pub["exit_devices"].([]string); !ok || len(devs) != 1 || devs[0] != "pc" {
		t.Fatalf("статус потерял opt-in список: %v", pub["exit_devices"])
	}
	// сегментная гранула (покрывает VPN-устройства ВНЕ списка, напр. phone):
	// RU напрямую через живой интерфейс
	segTarget, ok := geoTarget(rules, "192.168.1.0/24")
	if !ok {
		t.Fatalf("сегментная гранула не найдена: %+v", rules)
	}
	if segTarget != ruDirectTag {
		t.Fatalf("сегментная гранула → %q, хочу %q (VPN-устройства вне списка — RU напрямую)", segTarget, ruDirectTag)
	}
	for _, r := range rules {
		if r.Source != "192.168.1.50/32" && r.Target == ruExitTag {
			t.Fatalf("geo-правило %s → %q: ru-exit утёк за пределы списка", r.Source, r.Target)
		}
	}

	// off перекрывает список: правил нет независимо от него (списочные
	// устройства остаются на сегментной ноге, /32-гранулы нет)
	d.cfg.Subscription.RUExit.Enabled = false
	d.tunTick(logs.add)
	rules = geoRulesWithSource(t, cfgFile)
	if _, ok := geoTarget(rules, "192.168.1.50/32"); ok {
		t.Fatalf("off: /32-гранула списочного устройства осталась: %+v", rules)
	}
	for _, r := range rules {
		if r.Target == ruExitTag {
			t.Fatalf("off перекрывает список: geo-правило %s → %q", r.Source, r.Target)
		}
		if r.Source == "192.168.1.0/24" && r.Target != ruDirectTag {
			t.Fatalf("off: сегментная гранула → %q, хочу %q (привязка)", r.Target, ruDirectTag)
		}
	}

	// пустой список при on = дефолт владельца: ноль ru-exit-правил вовсе
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = nil
	d.tunTick(logs.add)
	for _, r := range geoRulesWithSource(t, cfgFile) {
		if r.Target == ruExitTag {
			t.Fatalf("пустой список: geo-правило %s → %q — ru-exit-правил быть не должно", r.Source, r.Target)
		}
	}
}

// Нерезолвленное имя из списка: громкая строка с именем на каждом тике
// (молчаливый пропуск запрещён), конфиг рендерится на сегментной ноге,
// гранулы у фантомного устройства нет.
func TestTunTick_ExitDevices_UnresolvedNameLoud(t *testing.T) {
	d, logs, cfgFile, _ := ruTickScenario(t, true)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"ghost-laptop"}
	d.tunTick(logs.add)
	if !logs.has("не резолвится в host-таблицу/IP") || !logs.has("ghost-laptop") {
		t.Fatalf("нет громкой строки о нерезолвленном имени: %v", logs.lines)
	}
	for _, r := range geoRulesWithSource(t, cfgFile) {
		if r.Target == ruExitTag {
			t.Fatalf("фантомное имя дало ru-exit-правило %s", r.Source)
		}
	}
	if _, ok := geoTarget(geoRulesWithSource(t, cfgFile), "192.168.1.0/24"); !ok {
		t.Fatal("сегментная гранула пропала — нерезолвленное имя не должно валить рендер")
	}
}
