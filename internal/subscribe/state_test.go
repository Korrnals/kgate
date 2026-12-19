package subscribe

// state_test — состояние подписки НА РОУТЕРЕ и хэш фида (v1.17.0, слайс
// subscribe-autorefresh): round-trip с атомарной записью 0600, честная
// трактовка отсутствия/битого файла, детерминизм и чувствительность к
// контенту NodesFeedHash (ротация кредов при тех же тегах обязана менять
// хэш), политика https-only в HTTPSClient.

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRouterStateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "subscribe-state.json") // подкаталог: MkdirAll
	in := &RouterState{
		URL:         "https://sub.srwx.app/sub/<SUBID>",
		Nodes:       []string{"sub-a", "sub-b"},
		FeedHash:    "deadbeef",
		UpdatedAt:   "2026-12-19T12:00:00Z",
		LastSuccess: "2026-12-19T12:00:00Z",
		LastResult:  "adopted",
	}
	if err := WriteRouterState(p, in); err != nil {
		t.Fatalf("запись: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// состояние несёт URL с токеном (<SUBID>) — 0600 обязательно
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("права состояния %v — хочу 0600", fi.Mode().Perm())
	}
	out, err := ReadRouterState(p)
	if err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if out == nil || out.URL != in.URL || out.FeedHash != in.FeedHash ||
		!bytes.Equal([]byte(joinTags(out.Nodes)), []byte(joinTags(in.Nodes))) ||
		out.LastResult != in.LastResult {
		t.Fatalf("round-trip исказил состояние: %+v", out)
	}
}

func joinTags(tags []string) string {
	s := ""
	for _, t := range tags {
		s += t + ","
	}
	return s
}

func TestReadRouterStateAbsentIsNilNil(t *testing.T) {
	st, err := ReadRouterState(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("отсутствие состояния — НЕ ошибка (bootstrap degraded): %v", err)
	}
	if st != nil {
		t.Fatalf("отсутствие состояния — хочу nil, got %+v", st)
	}
}

func TestReadRouterStateCorruptIsError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "subscribe-state.json")
	if err := os.WriteFile(p, []byte("{битый"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := ReadRouterState(p); err == nil || st != nil {
		t.Fatalf("битый JSON обязан быть ошибкой (не «не настроена»): st=%+v err=%v", st, err)
	}
}

func TestWriteRouterStateAtomicNoLeftoverNew(t *testing.T) {
	p := filepath.Join(t.TempDir(), "subscribe-state.json")
	for i := 0; i < 2; i++ { // повторная запись поверх существующей (refresh-циклы)
		if err := WriteRouterState(p, &RouterState{URL: "u", LastResult: "adopted"}); err != nil {
			t.Fatalf("перезапись #%d: %v", i, err)
		}
	}
	if _, err := os.Stat(p + ".new"); !os.IsNotExist(err) {
		t.Fatalf("обломок .new остался после rename: %v", err)
	}
}

func TestNodesFeedHashDeterministicAndContentSensitive(t *testing.T) {
	a, err := Parse([]byte("hysteria2://pass1@203.0.113.20:443/?sni=a.example#Alpha\nvless://uuid-1@198.51.100.10:443?sni=b.example&security=tls#Beta"))
	if err != nil {
		t.Fatal(err)
	}
	// тот же фид, ДРУГОЙ порядок строк URI-листа — Parse сортирует узлы
	b, err := Parse([]byte("vless://uuid-1@198.51.100.10:443?sni=b.example&security=tls#Beta\nhysteria2://pass1@203.0.113.20:443/?sni=a.example#Alpha"))
	if err != nil {
		t.Fatal(err)
	}
	ha, err := NodesFeedHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := NodesFeedHash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha == "" || ha != hb {
		t.Fatalf("одинаковый фид в разном порядке обязан давать один хэш: %q vs %q", ha, hb)
	}
	// ротация креда при ТОМ ЖЕ теге обязана менять хэш (change detection)
	c, err := Parse([]byte("hysteria2://pass2@203.0.113.20:443/?sni=a.example#Alpha\nvless://uuid-1@198.51.100.10:443?sni=b.example&security=tls#Beta"))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := NodesFeedHash(c)
	if err != nil {
		t.Fatal(err)
	}
	if hc == ha {
		t.Fatal("ротация пароля при том же теге не изменила хэш — refresh не заметит перевыпуск (HYST-058)")
	}
}

func TestHTTPSClientPolicyAndTimeout(t *testing.T) {
	c := HTTPSClient(7 * time.Second)
	if c.Timeout != 7*time.Second {
		t.Fatalf("таймаут клиента %v — хочу поданный 7s", c.Timeout)
	}
	// политика редиректов та же, что у лаптопного fetchClient: https-only +
	// тот же host (утечка фида с credentials в редиректе недопустима) —
	// проверяем ЖИВЫМ вызовом политики, а не nil-чеком
	if c.CheckRedirect == nil {
		t.Fatal("HTTPSClient без redirect-политики — downgrade/чужой host не отклоняется")
	}
	first, err := url.Parse("https://sub.srwx.app/sub/x")
	if err != nil {
		t.Fatal(err)
	}
	down, _ := url.Parse("http://sub.srwx.app/sub/x")
	if err := c.CheckRedirect(&http.Request{URL: down}, []*http.Request{{URL: first}}); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("http-downgrade redirect обязан быть отклонён: %v", err)
	}
	foreign, _ := url.Parse("https://evil.example/sub/x")
	if err := c.CheckRedirect(&http.Request{URL: foreign}, []*http.Request{{URL: first}}); err == nil ||
		!strings.Contains(err.Error(), "host") {
		t.Fatalf("redirect на чужой host обязан быть отклонён: %v", err)
	}
	same, _ := url.Parse("https://sub.srwx.app/sub/x/2")
	if err := c.CheckRedirect(&http.Request{URL: same}, []*http.Request{{URL: first}}); err != nil {
		t.Fatalf("same-host https redirect легитимен: %v", err)
	}
}
