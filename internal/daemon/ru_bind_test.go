package daemon

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/ruexit"
)

func TestRUExitEnabled_FlipIsRUExitNotSubProxy(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	skel := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"sub-proxy","outbounds":["direct"]}]}`
	if err := os.WriteFile(cfgPath, []byte(skel), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Daemon.SingBoxConfig = cfgPath
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443/"
	var logs []string
	got := d.ruFlipResolve(func(s string) { logs = append(logs, s) })
	if got != ruExitTag {
		t.Fatalf("got %q, want ru-exit; logs %v", got, logs)
	}
	joined := strings.Join(logs, "\n")
	if strings.Contains(joined, "цель флипа — "+ruFlipInterimTag) {
		t.Fatal("флип ушёл на sub-proxy")
	}
	d.cfg.Subscription.RUExit.URI = ""
	got = d.ruFlipResolve(func(string) {})
	if got != "" {
		t.Fatalf("без учётки цель %q — это NL или пустой успех, хочу отказ без цели", got)
	}
}

func TestRUExitEnabled_RenderPinsFrontWithoutSubProxy(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.Node = ruexit.NodeCloud
	d.cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443/?sni=ru.example"
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	skel := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)
	cur := d.augmentRUExitOutbound(skel, func(string) {})
	pinned, err := d.pinRUExitFront(cur, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(pinned, []byte("ru-exit")) {
		t.Fatalf("нет цели ru-exit: %s", pinned)
	}
	if !bytes.Contains(pinned, []byte(ruexit.CloudAddr)) {
		t.Fatalf("фронт не подставлен: %s", pinned)
	}
	if bytes.Contains(pinned, []byte("sub-proxy")) {
		t.Fatal("sub-proxy не должен появиться")
	}
	if d.ruFlipTagFor(pinned, func(string) {}) != ruExitTag {
		t.Fatal("рендер не целится в ru-exit")
	}
}

func TestRUDirectReject_NotUnboundDirect(t *testing.T) {
	rules := tunGranuleRules([]string{"192.0.2.0/24"}, "all", "geo", "direct", "hy2-out", "", ruDirectReject)
	if len(rules) == 0 {
		t.Fatal("нет правил")
	}
	for _, r := range rules {
		if r["outbound"] == "direct" {
			t.Fatalf("молчаливый direct: %+v", r)
		}
		if r["action"] != "reject" {
			t.Fatalf("want reject, got %+v", r)
		}
	}
}

func TestAugmentRUDirectBind_SetsInterface(t *testing.T) {
	got := augmentRUDirectBind([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), "ppp0")
	if !bytes.Contains(got, []byte("ppp0")) || !bytes.Contains(got, []byte(ruDirectTag)) {
		t.Fatalf("bind не записан: %s", got)
	}
	again := augmentRUDirectBind(got, "ppp0")
	if !bytes.Equal(again, got) {
		t.Fatal("повторная привязка к тому же интерфейсу должна быть no-op")
	}
}

func TestHandleRU_RefusesWithoutURI(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(`{"op":"on","node":"auto"}`))
	rec := httptest.NewRecorder()
	d.handleRU(rec, req, func(string) {})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ruexit.AccountMissing) {
		t.Fatalf("body %s", rec.Body.String())
	}
	if d.cfg.Subscription.RUExit.Enabled {
		t.Fatal("отказ не включает режим")
	}
}

func TestHandleRU_OnDoesNotEchoSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(path, []byte("host: 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "config.json")
	liveBody := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"hysteria2","tag":"ru-exit","server":"10.9.9.9","server_port":1}]}`
	if err := os.WriteFile(live, []byte(liveBody), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.SourcePath = path
	d.cfg.Daemon.SingBoxConfig = live
	d.cfg.Tun.Segments = []string{"Home"}
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	const secret = "not-a-secret"
	body := `{"op":"on","node":"auto","uri":"hysteria2://acct:` + secret + `@cdn.example:443/"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(body))
	rec := httptest.NewRecorder()
	d.handleRU(rec, req, func(string) {})
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "hysteria2://") {
		t.Fatal("ответ содержит секрет")
	}
	yb, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(yb), secret) {
		t.Fatal("локальный yaml не получил учётку")
	}
	if !strings.Contains(string(yb), ruexit.CloudAddr) {
		t.Fatal("yaml не получил адрес выбранного фронта")
	}
	if strings.Contains(string(yb), ruexit.DeadBegetIP) {
		t.Fatal("мёртвый beget попал в yaml")
	}
}

// P2b: «включен» отдаётся только если в ПРИМЕНЁННОМ конфиге есть outbound
// ru-exit. Нет в живом конфиге — честный 500, не успех из памяти.
func TestHandleRU_OnRequiresAppliedRUExitOutbound(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	live := filepath.Join(dir, "config.json")
	if err := os.WriteFile(live, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.SourcePath = path
	d.cfg.Daemon.SingBoxConfig = live
	d.cfg.Tun.Segments = []string{"Home"}
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	body := `{"op":"on","node":"auto","uri":"hysteria2://acct:pw@cdn.example:443/"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(body))
	rec := httptest.NewRecorder()
	d.handleRU(rec, req, func(string) {})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d, want 500 (ru-exit нет в применённом конфиге); body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ru-exit") {
		t.Fatalf("body %s", rec.Body.String())
	}
}

// P2a: обе цели набора — полный TLS-handshake с SNI сайта. SYN-ACK без
// живого сайта (класс лжи поля 21.12) не считается здоровьем.
// Детерминированная синхронизация (тикет 6a7b5559, -race база): probeIfacePath
// гонит обе пробы в параллельных горутинах — журнал вызовов под мьютексом,
// не голый append из двух горутин.
func TestProbeIfacePath_TLSToBothSites(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	var callsMu sync.Mutex
	var calls []string
	recordProbe := func(sni string) {
		callsMu.Lock()
		calls = append(calls, sni)
		callsMu.Unlock()
	}
	d.ruProbeTLS = func(iface, addr, sni string, timeout time.Duration) error {
		recordProbe(sni)
		if sni == "ya.ru" {
			return nil // TCP+TLS к ya.ru прошёл
		}
		return errors.New("tls: handshake failure") // порт открыт, сайт не жив
	}
	d.ruProbeResolve = func(iface, name string, timeout time.Duration) (string, error) {
		return "203.0.113.10", nil
	}
	ok, detail := d.probeIfacePath("ppp0")
	if ok {
		t.Fatal("SYN-ACK lenta.ru без живого сайта не должен считаться здоровьем")
	}
	if !strings.Contains(detail, "открытый порт не значит живой сайт") {
		t.Fatalf("detail %q", detail)
	}
	callsMu.Lock()
	calls = nil
	callsMu.Unlock()
	d.ruProbeTLS = func(iface, addr, sni string, timeout time.Duration) error { return nil }
	ok, _ = d.probeIfacePath("ppp0")
	if !ok {
		t.Fatal("оба TLS зелёные — путь жив")
	}
}

// P1: off обязан вернуть RU на привязку к интерфейсу — bind ставится всегда,
// reject при отсутствии живого интерфейса.
func TestApplyRUDirect_BindsInOffMode(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.ruDirectArm()
	d.ruIfaceList = func() []string { return []string{"ppp0"} }
	d.ruIfaceProbe = func(string) (bool, string) { return true, "" }
	var logs []string
	d.refreshRUDirect(func(s string) { logs = append(logs, s) })
	if d.currentRUIface() != "ppp0" {
		t.Fatalf("iface %q", d.currentRUIface())
	}
	skel := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)
	segs := []tunSegmentInput{{Name: "Home"}}
	d.applyRUDirect(func(string) {}, &skel, segs)
	if segs[0].RUDirectTag != ruDirectTag {
		t.Fatalf("RUDirectTag %q, want %q", segs[0].RUDirectTag, ruDirectTag)
	}
	if !bytes.Contains(skel, []byte("ppp0")) {
		t.Fatal("bind_interface не записан в скелет")
	}
	// интерфейс умер → reject, не unbound direct (кэш-свежесть сброшена для теста)
	d.ruIfaceProbe = func(string) (bool, string) { return false, "" }
	d.ruPathMu.Lock()
	d.ruPathAt = time.Time{}
	d.ruPathMu.Unlock()
	d.refreshRUDirect(func(string) {})
	skel2 := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)
	segs2 := []tunSegmentInput{{Name: "Home"}}
	d.applyRUDirect(func(string) {}, &skel2, segs2)
	if segs2[0].RUDirectTag != ruDirectReject {
		t.Fatalf("RUDirectTag %q, want reject", segs2[0].RUDirectTag)
	}
}

// P1: переход ru on → off сбрасывает эпизод фейловера — устаревшая цель
// ru-exit/sub-proxy не держит правила после выключения.
func TestRUTransitionOff_ResetsMonitorEpisode(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	m := &ruFailoverMonitor{stopCh: make(chan struct{})}
	m.mu.Lock()
	m.on = true
	m.target = ruExitTag
	m.mu.Unlock()
	d.ruFO = m
	d.ruPrevEnabled = true
	var logs []string
	d.ruTransitionOff(func(s string) { logs = append(logs, s) })
	if m.onState() {
		t.Fatal("эпизод не сброшен")
	}
	if m.targetLocked() != "" {
		t.Fatalf("цель %q пережила off", m.targetLocked())
	}
	if d.ruPrevEnabled {
		t.Fatal("флаг перехода не снят")
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "выключен") {
		t.Fatalf("нет громкой строки off: %v", logs)
	}
	// повторный вызов — no-op
	d.ruTransitionOff(func(s string) { logs = append(logs, s) })
	if len(logs) != 1 {
		t.Fatalf("пере-лог вне перехода: %v", logs)
	}
}

// Пин трогает только host: hop-список server_ports (защита от DPI,
// ADR-0030/0033) и server_port едут из учётки как есть.
func TestPinRUExitServer_PreservesPortHopping(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.Node = ruexit.NodeCloud
	d.cfg.Subscription.RUExit.URI = "hysteria2://acct:not-a-secret@cdn.example:443,20000-50000/?sni=ru.example"
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	skel := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)
	cur := d.augmentRUExitOutbound(skel, func(string) {})
	pinned, err := d.pinRUExitFront(cur, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(pinned, []byte(ruexit.CloudAddr)) {
		t.Fatalf("host не подменён: %s", pinned)
	}
	if !bytes.Contains(pinned, []byte("20000:50000")) || !bytes.Contains(pinned, []byte("443:443")) {
		t.Fatalf("hop-список потерян при пине: %s", pinned)
	}
	if !bytes.Contains(pinned, []byte(`"server_port": 443`)) {
		t.Fatalf("server_port потерян при пине: %s", pinned)
	}
}

// ru-cred-sync (поле 23.12): персистентность ДО памяти. Отказ записи yaml не
// должен оставлять новое поколение в памяти демона — иначе следующий тик
// отрендерит в живой конфиг кред, которого нет на диске (рестарт потеряет).
// SourcePath-каталог: ReadFile падает EISDIR → persistRU отказывает до записи.
func TestHandleRU_PersistFailureKeepsMemory(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.SourcePath = t.TempDir() // каталог, не файл: запись yaml невозможна
	d.cfg.Tun.Segments = []string{"Home"}
	d.ruFrontProbe = func(f ruexit.Front) bool { return f.Name == ruexit.NodeCloud }
	body := `{"op":"on","node":"auto","uri":"hysteria2://acct:not-a-secret@cdn.example:443/"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ru", strings.NewReader(body))
	rec := httptest.NewRecorder()
	d.handleRU(rec, req, func(string) {})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d, want 500 (yaml не записан); body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "не записал локальный yaml") {
		t.Fatalf("body %s", rec.Body.String())
	}
	rx := d.cfg.Subscription.RUExit
	if rx.URI != "" || rx.Enabled || d.ruNodeSticky != "" {
		t.Fatalf("память изменилась при отказе персистентности: enabled=%v uri=%q sticky=%q", rx.Enabled, rx.URI, d.ruNodeSticky)
	}
}
