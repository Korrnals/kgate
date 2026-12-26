package main

// main_subscribe_status_test — C4b (вишлист №6): полный state подписки
// роутера в человеко-виде (renderRouterState) — url/nodes/updated_at +
// feed_hash/feed_fp/resolved-пины/last_attempt/last_result/divergent.

import (
	"strings"
	"testing"

	"kgate/internal/subscribe"
)

func TestRenderRouterState_Full(t *testing.T) {
	rst := &subscribe.RouterState{
		URL:         "https://provider.example/sub",
		Nodes:       []string{"NL-1", "NL-2 hy2"},
		FeedHash:    "abc123def",
		FeedFp:      "fp0987654321",
		Resolved:    map[string]string{"cdn.example": "203.0.113.7", "edge.example": "203.0.113.9"},
		UpdatedAt:   "2026-12-26T10:00:00Z",
		LastAttempt: "2026-12-26T10:05:00Z",
		LastResult:  "applied-cli",
	}
	out := renderRouterState(rst)
	for _, want := range []string{
		"поколение на роутере:",
		"url:          https://provider.example/sub",
		"updated_at:   2026-12-26T10:00:00Z",
		"nodes:        2 (NL-1, NL-2 hy2)",
		"feed_hash:    abc123def",
		"feed_fp:      fp0987654321",
		"пины (2):",
		"cdn.example → 203.0.113.7",
		"edge.example → 203.0.113.9",
		"last_attempt: 2026-12-26T10:05:00Z",
		"last_result:  applied-cli",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render потерял %q:\n%s", want, out)
		}
	}
	// divergent-блок не печатается без пар divergence
	if strings.Contains(out, "divergent") {
		t.Fatalf("без divergence напечатан divergent-блок:\n%s", out)
	}
}

func TestRenderRouterState_EmptyAndDivergent(t *testing.T) {
	rst := &subscribe.RouterState{
		DivergedSince: "2026-12-26T09:00:00Z",
		DivergedPairs: 3,
		FeedFp:        "oldfp",
	}
	out := renderRouterState(rst)
	for _, want := range []string{
		"url:          —",
		"nodes:        0",
		"feed_hash:    —",
		"пины:         нет",
		"last_attempt: —",
		"feed=divergent(since=2026-12-26T09:00:00Z, attempts=3)",
		"feed_fp=oldfp (старое, активно)",
		"подозревай ротацию",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render потерял %q:\n%s", want, out)
		}
	}
}
