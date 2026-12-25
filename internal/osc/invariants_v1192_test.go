package osc

// invariants_v1192_test.go — К5-hardening п.2: НИ ОДНА ось не может вернуть
// FAIL с пустой причиной (поле 24.12, деплой №1.5: оси OSC падали с [FAIL]
// и ПУСТОЙ причиной ×3 — ndmc-таймауты под load). Контракт держит
// EnsureDetail на границе исполнителя (runAxis — здесь; oscGateAxes деплоя
// и живые поверхности проб — инвариант-тесты daemon/deploy).

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const ensureDetailMarker = "контракт OSC-2 нарушен"

// TestEnsureDetail — словарь границы: пустая/пробельная деталь красной оси =
// громкий маркер; осмысленная причина и зелёная ось проходят как есть.
func TestEnsureDetail(t *testing.T) {
	cases := []struct {
		name   string
		ok     bool
		detail string
		marker bool // true = хочу маркер, false = хочу байт-в-байт
	}{
		{"красная с пустой деталью", false, "", true},
		{"красная с пробельной деталью", false, " \n\t ", true},
		{"красная с причиной", false, "ndmc таймаут 25с", false},
		{"зелёная с пустой деталью (легальна)", true, "", false},
		{"зелёная с причиной", true, "delay=20ms", false},
	}
	for _, c := range cases {
		got := EnsureDetail(c.ok, c.detail)
		if c.marker && !strings.Contains(got, ensureDetailMarker) {
			t.Fatalf("%s: EnsureDetail=%q, хочу маркер %q", c.name, got, ensureDetailMarker)
		}
		if !c.marker && got != c.detail {
			t.Fatalf("%s: EnsureDetail=%q, хочу байт-в-байт %q", c.name, got, c.detail)
		}
	}
	// маркер не несёт sentinel-поверхностей ndm (AxisSentinel не должен его
	// съесть — «недоказуемо» и «причина потеряна» — разные классы)
	if AxisSentinel(EnsureDetail(false, "")) {
		t.Fatal("маркер OSC-2 распознан как sentinel ndm — классы смешаны")
	}
}

// TestKeptEnvelope — громкий keep (К5-hardening п.5, design/quality F7):
// красное было красным ДО мутации = осознанный keep. Отдельный вердикт
// словаря (kept) + KEPT-заголовок рендера: мониторинг по osc!=green больше
// не путает keep с провалом отката (поле: red→red рендерился
// RollbackFailed-формой → ложные тревоги). rc≠0 сохранён (OSC-4).
func TestKeptEnvelope(t *testing.T) {
	env := Kept("PV красный, но регрессии нет (OSC-6): red→red по оси dns-in",
		[]RollStep{{Desc: "откат НЕ выполнялся: громкий keep", Confirmed: true}},
		[]string{"kgate status / kgate verify — чини причину, не toggle"})
	if env.Verdict.String() != "kept" {
		t.Fatalf("String() = %q, хочу kept", env.Verdict.String())
	}
	if env.ExitCode() != 1 {
		t.Fatalf("keep обязан rc≠0 (OSC-4): %d", env.ExitCode())
	}
	out := env.Render()
	for _, want := range []string{
		"=== OSC: KEPT (причина не в мутации) ===",
		"причина: PV красный",
		"откат НЕ выполнялся",
		"проверить:",
		"kgate status",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("KEPT-конверт обязан нести %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ROLLBACK FAILED") {
		t.Fatalf("keep не должен рендерить ROLLBACK FAILED-заголовок:\n%s", out)
	}
	// пустой manual у keep легален (отката не было) — честный маркер, не
	// «нарушение контракта» (в отличие от ROLLBACK FAILED)
	empty := Kept("red→red", []RollStep{{Desc: "откат НЕ выполнялся", Confirmed: true}}, nil).Render()
	if !strings.Contains(empty, "отката не было — ручных шагов отката нет") {
		t.Fatalf("KEPT с пустым manual обязан нести честный маркер:\n%s", empty)
	}
	if strings.Contains(empty, "контракт OSC-4 нарушен") {
		t.Fatalf("пустой manual keep не является нарушением контракта:\n%s", empty)
	}
	// roundtrip в словаре (парный к TestVerdictJSONRoundtrip)
	var back Verdict
	if err := json.Unmarshal([]byte(`"kept"`), &back); err != nil || back != VerdictKept {
		t.Fatalf("unmarshal kept: %v, %v", back, err)
	}
}

// TestRunPV_AxisNeverFailsSilently — инвариант исполнителя: на всех путях
// runAxis (первая попытка, ретраи в окне, дедлайн) красный AxisResult несёт
// непустую причину.
func TestRunPV_AxisNeverFailsSilently(t *testing.T) {
	oldWin, oldGap, oldSleep := PVWindow, PVAttemptGap, PVSleep
	PVWindow, PVAttemptGap = 0, 0 // дедлайн наступил: ровно одна попытка на ось
	PVSleep = func(time.Duration) {}
	t.Cleanup(func() { PVWindow, PVAttemptGap, PVSleep = oldWin, oldGap, oldSleep })

	t.Run("пустая деталь красной пробы — маркер", func(t *testing.T) {
		res := RunPV([]string{AxisNDM}, PVProbes{NDM: func() Axis { return Axis{OK: false} }}, nil)
		ax := res.Axis(AxisNDM)
		if ax.OK || res.Green {
			t.Fatalf("пустая красная проба не может быть зелёной: %+v", res)
		}
		if !strings.Contains(ax.Detail, ensureDetailMarker) {
			t.Fatalf("FAIL с пустой причиной прошёл без маркера: %q", ax.Detail)
		}
	})
	t.Run("пробельная деталь красной пробы — маркер", func(t *testing.T) {
		res := RunPV([]string{AxisDNSIn}, PVProbes{DNSIn: func() Axis { return Axis{OK: false, Detail: "  \n"} }}, nil)
		if ax := res.Axis(AxisDNSIn); !strings.Contains(ax.Detail, ensureDetailMarker) {
			t.Fatalf("пробельная причина прошла молча: %q", ax.Detail)
		}
	})
	t.Run("осмысленная причина сохраняется байт-в-байт", func(t *testing.T) {
		res := RunPV([]string{AxisNDM}, PVProbes{NDM: func() Axis { return Axis{OK: false, Detail: "ndmc таймаут 25с"} }}, nil)
		if ax := res.Axis(AxisNDM); ax.Detail != "ndmc таймаут 25с" {
			t.Fatalf("причина искажена: %q", ax.Detail)
		}
	})
	t.Run("nil-сеам — своя причина исполнителя", func(t *testing.T) {
		res := RunPV([]string{AxisNDM}, PVProbes{}, nil)
		if ax := res.Axis(AxisNDM); ax.OK || !strings.Contains(ax.Detail, "сеам-проба не задана") {
			t.Fatalf("nil-сеам без причины: %+v", ax)
		}
	})

	// путь ретраев: окно живое, clock тикает по вызову (1с/вызов)
	oldWin = PVWindow
	PVWindow = 5 * time.Second
	t.Cleanup(func() { PVWindow = oldWin })
	newTickClock := func() func() time.Time {
		n := 0
		return func() time.Time { n++; return time.Unix(0, 0).Add(time.Duration(n) * time.Second) }
	}
	t.Run("fail-fail-ok — зелёная на третьей попытке", func(t *testing.T) {
		seq := []Axis{{OK: false}, {OK: false}, {OK: true, Detail: "delay=20ms"}}
		i := 0
		res := RunPV([]string{AxisEgress}, PVProbes{Egress: func() Axis {
			ax := seq[i]
			if i < len(seq)-1 {
				i++
			}
			return ax
		}}, newTickClock())
		ax := res.Axis(AxisEgress)
		if !ax.OK || ax.Attempts != 3 {
			t.Fatalf("Attempts=%d ok=%v, хочу 3/true", ax.Attempts, ax.OK)
		}
	})
	t.Run("все оси фейлят до дедлайна — ни одной пустой причины", func(t *testing.T) {
		res := RunPV(axisNames, PVProbes{
			DNSIn:    func() Axis { return Axis{OK: false} },
			NdnProxy: func() Axis { return Axis{OK: false} },
			Bindings: func() Axis { return Axis{OK: false, Detail: " "} },
			Egress:   func() Axis { return Axis{OK: false} },
			NDM:      func() Axis { return Axis{OK: false} },
			Proxy0:   func() Axis { return Axis{OK: false} },
		}, newTickClock())
		if res.Green {
			t.Fatal("все оси красные — Green невозможен")
		}
		for _, ax := range res.Axes {
			if ax.OK || ax.Attempts < 2 {
				t.Fatalf("ось %s: ok=%v attempts=%d — путь ретраев не пройден", ax.Name, ax.OK, ax.Attempts)
			}
			if !strings.Contains(ax.Detail, ensureDetailMarker) {
				t.Fatalf("ось %s красная с пустой причиной после окна ретраев: %q", ax.Name, ax.Detail)
			}
		}
	})
}
