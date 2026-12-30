package deployer

// report_test.go — пины отчётных форм subscribe/certs-пути (перенос из
// main_test.go / main_subscribe_status_test.go / expect_fp_test.go волны F
// Phase 2): printPassthroughReport, renderRouterState, egressAuthRefused.

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/subscribe"
)

// TestPrintPassthroughReport_Form — пин формы отчёта CLI-пути apply
// (printPassthroughReport, deployCmd RunE): канон микро-раунда-10,
// эталоны internal/daemon (TestSubscribeRefresh_PassthroughReportLogged)
// и internal/deploy (Files). Kept и агрегат штатных замен — %q-экранированы
// (log-spoofing-гигиена); per-tag «потеря» ровно для SkippedChanged
// (кри-волф канала потери: тег из SkippedUnchanged не кричит); Detours/
// Members — per-tag. Ноги дискриминации тел (идентичное/правленое) пиннуты
// на subscribe-слое (TestPassthrough_SkippedUnchangedDiscriminated) —
// здесь пинится только форма вывода третьего прод-потребителя.
func TestPrintPassthroughReport_Form(t *testing.T) {
	res := subscribe.PassthroughResult{
		Kept:             []string{"reality-out"},
		Skipped:          []string{"direct", "sub-old", "sub-proxy"},
		SkippedUnchanged: []string{"direct"},
		Detours:          []string{"dead-ref"},
		Members:          []string{"sub-proxy"},
	}
	out := captureStdout(t, func() { printPassthroughReport(res) })
	if !strings.Contains(out, `операторские аутбаунды сохранены (1): ["reality-out"]`) {
		t.Fatalf("Kept-строка без %q-экранирования (log-spoofing-гигиена): %q", "reality-out", out)
	}
	if !strings.Contains(out, `kgate-owned аутбаунды заменены штатно, тело живого без изменений (1): ["direct"]`) {
		t.Fatalf("агрегатная строка штатных замен отсутствует или не %q-экранирована: %q", "direct", out)
	}
	if n := strings.Count(out, "потеряна"); n != 2 {
		t.Fatalf("per-tag «потеря» ожидается ровно для SkippedChanged (sub-old, sub-proxy), в выводе %d: %q", n, out)
	}
	if !strings.Contains(out, `"sub-old"`) || !strings.Contains(out, `"sub-proxy"`) {
		t.Fatalf("настоящие потери не %q-экранированы: %q", "sub-old/sub-proxy", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "потеряна") && strings.Contains(l, `"direct"`) {
			t.Fatalf("кри-волф: «потеря» для неизменённого тела direct: %s", l)
		}
	}
	if !strings.Contains(out, `снесён висячий detour`) || !strings.Contains(out, `"dead-ref"`) {
		t.Fatalf("Detours-строка потеряна или без %q: %q", "dead-ref", out)
	}
	if !strings.Contains(out, `почищен member-список`) || !strings.Contains(out, `"sub-proxy"`) {
		t.Fatalf("Members-строка потеряна или без %q: %q", "sub-proxy", out)
	}

	// пустой отчёт обязан молчать (спам = кри-волф; эталон NoKeptNoSpam)
	if empty := captureStdout(t, func() { printPassthroughReport(subscribe.PassthroughResult{}) }); empty != "" {
		t.Fatalf("пустой PassthroughResult обязан печатать ноль строк: %q", empty)
	}

	// Kept == 0 (QA-находка волны-13): агрегат штатных замен печатается и
	// БЕЗ Kept-строки — агрегат про SkippedUnchanged, а не про Kept.
	// Мутация «связать агрегат с len(Kept)>0» обязана краситься.
	onlyUnchanged := captureStdout(t, func() {
		printPassthroughReport(subscribe.PassthroughResult{
			Skipped:          []string{"direct"},
			SkippedUnchanged: []string{"direct"},
		})
	})
	if !strings.Contains(onlyUnchanged, `kgate-owned аутбаунды заменены штатно, тело живого без изменений (1): ["direct"]`) {
		t.Fatalf("агрегат штатных замен пропал при пустом Kept: %q", onlyUnchanged)
	}
	if strings.Contains(onlyUnchanged, "операторские аутбаунды сохранены") {
		t.Fatalf("Kept-строка напечатана при пустом Kept: %q", onlyUnchanged)
	}
}

// TestEgressAuthRefused — консервативный классификатор auth-отказа
// commit-confirm-пробы (перенос из expect_fp_test.go).
func TestEgressAuthRefused(t *testing.T) {
	if !egressAuthRefused(errors.New("socks5: remote error: authentication required")) {
		t.Fatal("явный auth-верб обязан классифицироваться")
	}
	if egressAuthRefused(errors.New("socks: connection refused")) || egressAuthRefused(nil) {
		t.Fatal("обычные ошибки — НЕ auth-вердикт (консервативный классификатор, board 7219a991)")
	}
}

// main_subscribe_status_test — C4b (вишлист №6): полный state подписки
// роутера в человеко-виде (renderRouterState) — url/nodes/updated_at +
// feed_hash/feed_fp/resolved-пины/last_attempt/last_result/divergent.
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
		// KGATE/P36: url — маскированная форма (токен живёт в пути/query,
		// stdout его не печатает); путь в выводе запрещён отдельным assert ниже.
		"url:          https://provider.example/…",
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
	// P36: открытая путь-форма url недопустима в stdout-печати
	if strings.Contains(out, "/sub") {
		t.Fatalf("renderRouterState напечатал путь подписки открыто (P36):\n%s", out)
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
