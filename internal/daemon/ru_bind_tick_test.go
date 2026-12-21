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

// on при мёртвом direct: правила на ru-exit (принудительная цель, не NL).
// off: переход сбрасывает эпизод монитора, правила уходят на reject с
// громкой строкой «включите auto или ru-node» — не молча ru-exit.
func TestTunTick_OnDeadDirectThenOff_RejectNotRUExit(t *testing.T) {
	d, logs, cfgFile, m := ruTickScenario(t, false)

	// ШАГ 1: продуктовый on при мёртвом direct
	d.cfg.Subscription.RUExit.Enabled = true
	d.tunTick(logs.add)
	geo := geoOutbounds(t, cfgFile)
	if len(geo) == 0 {
		t.Fatal("geo-правила RU не найдены в применённом конфиге")
	}
	for _, out := range geo {
		if out != ruExitTag {
			t.Fatalf("on при мёртвом direct: geo-правило %q, хочу только %q; логи тика: %v", out, ruExitTag, logs.lines)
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

	// ШАГ 1: on
	d.cfg.Subscription.RUExit.Enabled = true
	d.tunTick(logs.add)
	for _, out := range geoOutbounds(t, cfgFile) {
		if out != ruExitTag {
			t.Fatalf("on: geo-правило %q, хочу %q", out, ruExitTag)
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
}

// Поле: deploy из локального конфига БЕЗ блока ru_exit перетёр включение.
// Merge-семантика: laptop.MergeRUExitFrom(router) → roundtrip через
// model.Load → демон на merged-конфиге стартует on и тик держит RU на ru-exit.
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

	// deploy merge: локальный конфиг без блока + роутерный с ru on
	laptop := &model.Config{}
	router := &model.Config{}
	router.Subscription.RUExit.Enabled = true
	router.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443,20000-50000/?sni=ru.example"
	router.Subscription.RUExit.Node = ruexit.NodeAuto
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

	// тик: демон на merged-конфиге держит RU на ru-exit (direct мёртв — не меняет)
	d, logs, _ := tunTickDriverCfg(t, cfgFile, loaded)
	d.ruDirectArm()
	d.ruIfaceList = func() []string { return []string{"ppp0"} }
	d.ruIfaceProbe = func(string) (bool, string) { return false, "" }
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	d.tunTick(logs.add)
	geo := geoOutbounds(t, cfgFile)
	if len(geo) == 0 {
		t.Fatalf("geo-правила RU не найдены после deploy-merge; логи тика: %v", logs.lines)
	}
	for _, out := range geo {
		if out != ruExitTag {
			t.Fatalf("после deploy-merge: geo-правило %q, хочу %q — включение не пережило deploy", out, ruExitTag)
		}
	}
}
