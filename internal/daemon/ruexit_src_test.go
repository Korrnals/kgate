package daemon

// Регресс v1.18.9 (тикеты 3560b9ca + 1c5b33c5): per-device RU-EXIT на
// VPN-политике. Поле v1.18.8: рендер /32-гранулы был корректен
// (192.168.1.86/32 → ru-exit в живом конфиге), но путь был src-теряющим
// (ndm-policy → Proxy0 → hev-socks5 → mixed-in, src=127.0.0.1) — гранула не
// матчилась, ру-класс ел loopback-гранулу direct-ru. Фикс — kernel exit-правила
// 96/97 в tun-in (routes_exit.go). Тест проверяет ОБЕ стороны одного резолва:
// (1) рендер: гранула таргетит РЕАЛЬНЫЙ src, loopback-гранула остаётся
//     сегментной (RU-direct), src 127.0.0.1 ни одну ru-exit-цель не несёт;
// (2) маршрут: пара ip-rule 96/97 заводит exit-устройство в tun-in выше
//     ndm-марок — src до sing-box доезжает живым.
// Урок ef28ffc7 применён к новому писателю: yaml после devices-операций
// обязан перевариваться model.Load ЦЕЛИКОМ.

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
)

func TestExitDevicesRealSrc_GranuleAndKernelRules(t *testing.T) {
	// ландшафт поля: сегмент Home в VPN-политике, abyss (тут phone) в списке,
	// режим on с валидной учёткой (тег exit-цели ставится тиком).
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"phone"}
	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("валидный список не должен шуметь: %v", warns)
	}
	// wiring тика (tun_apply.on-ветка): RU-нога всех гранул direct-ru,
	// гео-ветка списочных устройств перекрыта ru-exit.
	for i := range segs {
		segs[i].RUDirectTag = ruDirectTag
		segs[i].ExitDevicesTag = ruExitTag
	}
	gen, err := buildTunSingBoxConfig(testSkeleton(t), segs, model.TunDefaultMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	var view tunConfigView
	if err := json.Unmarshal(gen, &view); err != nil {
		t.Fatalf("рендер не разбирается: %v", err)
	}
	// (1) гранула РЕАЛЬНОГО src: гео-ветка → ru-exit
	realSrcGeo := 0
	for _, r := range view.Route.Rules {
		if len(r.SourceIPCIDR) != 1 || r.SourceIPCIDR[0] != "192.168.1.51/32" {
			continue
		}
		if len(r.RuleSet) > 0 {
			realSrcGeo++
			if r.Outbound != ruExitTag {
				t.Errorf("гранула реального src: гео-ветка outbound=%q, хочу %q: %+v", r.Outbound, ruExitTag, r)
			}
		}
	}
	if realSrcGeo == 0 {
		t.Fatalf("нет гео-веток на реальном src 192.168.1.51/32: %+v", view.Route.Rules)
	}
	// loopback-гранула остаётся сегментной (RU-direct): релейный путь других
	// VPN-устройств не переехал
	for _, r := range view.Route.Rules {
		if len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == relayLoopbackCIDR && len(r.RuleSet) > 0 {
			if r.Outbound != ruDirectTag {
				t.Errorf("loopback-гранула: outbound=%q, хочу %q (сегментная RU-нога): %+v", r.Outbound, ruDirectTag, r)
			}
		}
	}
	// ни одно ru-exit-правило не вешается на src релея
	for _, r := range view.Route.Rules {
		for _, s := range r.SourceIPCIDR {
			if strings.HasPrefix(s, "127.") && r.Outbound == ruExitTag {
				t.Errorf("ru-exit-цель на src релея %s — гранула не сматчилась бы: %+v", s, r)
			}
		}
	}
	// (2) kernel-сторона того же резолва: exit-устройство заведено в tun-in
	f := newFakeTransport()
	f.addrs["Bridge0"] = subnetRender
	e := testEngine(d.cfg, f)
	e.hosts = func() (policy.Table, error) { return policy.ParseHotspot(hotspotRender), nil }
	logs := &logcap{}
	e.rebuild(logs.add)
	if !f.rulePresent(famV4, prefExitTun, "from 192.168.1.51/32 lookup 5401") {
		t.Error("kernel-сторона: exit-устройство не заведено в tun-in (97) — src остался бы 127.0.0.1 на релее")
	}
	if !f.rulePresent(famV4, prefExitLAN, "from 192.168.1.51/32 to 192.168.1.0/24 lookup main") {
		t.Error("kernel-сторона: нет LAN-carve-out (96)")
	}
}

// Переключатель владельца (v1.18.9, тик 1c5b33c5): devices-add/remove —
// yaml переваривается model.Load ЦЕЛИКОМ (урок ef28ffc7), память демона
// синхронна с файлом, повторы — честные no-op без перезаписи, мусор — 400.
func TestHandleRU_DevicesAddRemoveRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	seed := "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load(seed): %v", err)
	}
	live := filepath.Join(dir, "config.json")
	if err := os.WriteFile(live, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: cfg}
	d.cfg.SourcePath = path
	d.cfg.Daemon.SingBoxConfig = live
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(body))
		rec := httptest.NewRecorder()
		d.handleRU(rec, req, func(string) {})
		return rec
	}
	// add
	if rec := post(`{"op":"devices-add","device":"abyss"}`); rec.Code != http.StatusOK {
		t.Fatalf("devices-add: code %d body %s", rec.Code, rec.Body.String())
	}
	cfg2, err := model.Load(path) // roundtrip: файл писателя грузится ЦЕЛИКОМ
	if err != nil {
		t.Fatalf("model.Load после devices-add: %v", err)
	}
	if len(cfg2.Subscription.RUExit.ExitDevices) != 1 || cfg2.Subscription.RUExit.ExitDevices[0] != "abyss" {
		t.Fatalf("yaml после add: %v", cfg2.Subscription.RUExit.ExitDevices)
	}
	if len(d.cfg.Subscription.RUExit.ExitDevices) != 1 {
		t.Fatal("память демона не синхронна с файлом — тик отрендерит старый список")
	}
	// повторный add — идемпотентный no-op, yaml байт-в-байт
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := post(`{"op":"devices-add","device":"abyss"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "уже в списке") {
		t.Fatalf("повторный add: code %d body %s", rec.Code, rec.Body.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("повторный add перезаписал yaml (ожидается no-op)")
	}
	// remove
	if rec := post(`{"op":"devices-remove","device":"abyss"}`); rec.Code != http.StatusOK {
		t.Fatalf("devices-remove: code %d body %s", rec.Code, rec.Body.String())
	}
	cfg3, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load после devices-remove: %v", err)
	}
	if len(cfg3.Subscription.RUExit.ExitDevices) != 0 {
		t.Fatalf("yaml после remove: %v", cfg3.Subscription.RUExit.ExitDevices)
	}
	// remove отсутствующего — честный no-op
	if rec := post(`{"op":"devices-remove","device":"abyss"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "в списке нет") {
		t.Fatalf("remove отсутствующего: code %d body %s", rec.Code, rec.Body.String())
	}
	// мусорное имя и пустое device — 400, файл не тронут
	if rec := post(`{"op":"devices-add","device":"bad name!"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("мусорное имя: code %d, хочу 400", rec.Code)
	}
	if rec := post(`{"op":"devices-add"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("пустое device: code %d, хочу 400", rec.Code)
	}
	cfg4, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load после отказов: %v", err)
	}
	if len(cfg4.Subscription.RUExit.ExitDevices) != 0 {
		t.Errorf("отказы мусором записали список: %v", cfg4.Subscription.RUExit.ExitDevices)
	}
}
