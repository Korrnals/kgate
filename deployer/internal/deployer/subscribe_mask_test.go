package deployer

// subscribe_mask_test.go — KGATE/P36 (ночной полигон F-3): stdout-пути
// subscribe не печатают feed-URL с токеном открыто. Plant-метод: в
// фикстурах фейковый токен (PLANT-подстрока); ассерты — «токена нет ни в
// stdout, ни в stderr» + «маскированная форма есть». Экспорт-пути со
// значением в CLI нет (по брифу новый не добавляем) — полный URL живёт в
// файле состояния, его печатает не CLI.

import (
	"encoding/json"
	"strings"
	"testing"

	"kgate/internal/subscribe"
)

// Локальный state (`kgate subscribe status`, ноутбучная часть): поле url
// маскируется до MarshalIndent; остальные поля — без потерь.
func TestMaskedSubStateForPrint_PlantToken(t *testing.T) {
	st := map[string]any{
		"url":        plantFeedURL,
		"updated_at": "2026-12-30T00:00:00Z",
		"nodes":      []string{"sub-1", "sub-2"},
	}
	masked := maskedSubStateForPrint(st)
	b, err := json.MarshalIndent(masked, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, plantToken) || strings.Contains(s, "/sub/PLANT") {
		t.Fatalf("токен утёк в печать state: %s", s)
	}
	if !strings.Contains(s, "https://cdn.plantfeed.example/…") {
		t.Fatalf("url не в маскированной форме: %s", s)
	}
	if !strings.Contains(s, "2026-12-30T00:00:00Z") || !strings.Contains(s, "sub-2") {
		t.Fatalf("маскирование съело полезные поля: %s", s)
	}
	// вход не мутируется (оригинал нужен write-путям/сверкам)
	if st["url"] != plantFeedURL {
		t.Fatal("maskedSubStateForPrint мутирует вход")
	}
	// пустой/отсутствующий url — без паники и без маркеров мусора
	if got := maskedSubStateForPrint(map[string]any{"nodes": []string{"x"}}); got["nodes"] == nil {
		t.Error("state без url потерял другие поля")
	}
}

// Роутерное поколение (renderRouterState): url маскирован (P36), пустой —
// «—», не «<url не разбирается>».
func TestRenderRouterState_PlantTokenMasked(t *testing.T) {
	rst := &subscribe.RouterState{
		URL:   plantFeedURL,
		Nodes: []string{"sub-1"},
	}
	out := renderRouterState(rst)
	if strings.Contains(out, plantToken) || strings.Contains(out, "/sub/PLANT") {
		t.Fatalf("токен утёк в renderRouterState: %s", out)
	}
	if !strings.Contains(out, "url:          https://cdn.plantfeed.example/…") {
		t.Fatalf("url не маскирован: %s", out)
	}
	empty := renderRouterState(&subscribe.RouterState{})
	if strings.Contains(empty, "url не разбирается") {
		t.Fatalf("пустой url обязан печататься «—», а не мусорным маркером: %s", empty)
	}
	if !strings.Contains(empty, "url:          —") {
		t.Fatalf("пустой url не «—»: %s", empty)
	}
}

// MaskedURLField (общий помощник internal/subscribe — используется и
// отсюда): пустое → «—», value → MaskedURL.
func TestMaskedURLFieldContract(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", "—"},
		{"   ", "—"},
		{plantFeedURL, "https://cdn.plantfeed.example/…"},
		{"мусор", "<url не разбирается — не печатаю>"},
	} {
		if got := subscribe.MaskedURLField(tc.raw); got != tc.want {
			t.Errorf("MaskedURLField(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
