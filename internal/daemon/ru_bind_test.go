package daemon

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.SourcePath = path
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
