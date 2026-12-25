package osc

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// update — пересборка golden-файлов: go test ./internal/osc -update
var update = flag.Bool("update", false, "переписать golden-файлы")

// goldenSnapshot — детерминированный снапшот для golden-схемы: все оси
// заполнены фиксированными значениями (включая обе ветки: bindings map +
// apply-маркер). Формат значений = прод-словарь daemon.snapshotHealth.
func goldenSnapshot() Snapshot {
	return Snapshot{
		Schema:   SnapshotSchema,
		Cmd:      "toggle",
		TakenAt:  "2026-12-24T12:00:00Z",
		Proxy0:   Axis{OK: true, Detail: "state: up (read=ok, attempts=1)"},
		DNSIn:    Axis{OK: true, Detail: "dns-in 192.168.1.1:5354: answers=yes, tick=ok, state=healthy"},
		NdnProxy: Axis{OK: true, Detail: "ndnproxy canary: healthy (p50=10ms, fails=0, tick=ok)"},
		Upstreams: []UpstreamAxis{
			{ID: "dot:1.1.1.1:853", State: "healthy"},
			{ID: "udp:77.88.8.8", State: "degraded"},
		},
		NDM: Axis{OK: true, Detail: "ndm отвечает (sentinel: show interface Proxy0, read=ok, attempts=1)"},
		Bindings: map[string]string{
			"aa:bb:cc:dd:ee:01": "VPN",
			"aa:bb:cc:dd:ee:02": "none",
		},
		Intent:       "up",
		ConfigSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		RouteGuard:   "throw=0 pin=1 iface=UsbLte0",
		ApplyMarker:  false,
	}
}

// Спека §6 Golden: health-snapshot JSON-схема пинена файлом — ЛЮБОЕ
// изменение набора/имён/порядка полей требует осознанного обновления golden
// (потребители: CLI фазы-2, rollback-исполнитель К2/К3, ParseSnapshot).
func TestSnapshotJSONGolden(t *testing.T) {
	got, err := MarshalSnapshot(goldenSnapshot())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	golden := filepath.Join("testdata", "golden-snapshot.json")
	if *update {
		if err := os.WriteFile(golden, append(got, '\n'), 0644); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("golden не читается (создай go test -update): %v", err)
	}
	if string(got)+"\n" != string(want) {
		t.Fatalf("схема снапшота разошлась с golden:\n--- хочу (golden)\n%s\n--- есть\n%s\n", want, got)
	}
}

// ParseSnapshot: schema-чек fail-loud — чужая/пустая схема не интерпретируется.
func TestParseSnapshot_SchemaFailLoud(t *testing.T) {
	b, err := MarshalSnapshot(goldenSnapshot())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := ParseSnapshot(b); err != nil {
		t.Fatalf("родная схема должна разбираться: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "kgate.osc-snapshot/2", "random"} {
		m["schema"] = wrong
		bad, _ := json.Marshal(m)
		if _, err := ParseSnapshot(bad); err == nil {
			t.Fatalf("схема %q должна быть отвергнута", wrong)
		}
	}
	if _, err := ParseSnapshot([]byte("не json")); err == nil {
		t.Fatalf("битый JSON должен быть отвергнут")
	}
}

// SnapshotFresh: границы TTL и fail-closed — битый/из будущего taken_at = несвеж.
func TestSnapshotFresh_TTLBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ttl := 270 * time.Second
	mk := func(taken time.Time) Snapshot {
		s := goldenSnapshot()
		s.TakenAt = taken.UTC().Format(time.RFC3339)
		return s
	}
	if !SnapshotFresh(mk(now.Add(-270*time.Second)), now, ttl) {
		t.Fatalf("возраст ровно TTL = свеж")
	}
	if !SnapshotFresh(mk(now.Add(-269*time.Second)), now, ttl) {
		t.Fatalf("возраст < TTL = свеж")
	}
	if SnapshotFresh(mk(now.Add(-271*time.Second)), now, ttl) {
		t.Fatalf("возраст > TTL = несвеж")
	}
	if SnapshotFresh(mk(now.Add(10*time.Second)), now, ttl) {
		t.Fatalf("taken_at из будущего = fail-closed несвеж")
	}
	s := mk(now.Add(-10 * time.Second))
	s.TakenAt = "мусор"
	if SnapshotFresh(s, now, ttl) {
		t.Fatalf("битый taken_at = fail-closed несвеж")
	}
}

// OscStateFileName: каноничная форма + path-traversal guard.
func TestOscStateFileName(t *testing.T) {
	name, err := OscStateFileName("toggle")
	if err != nil || name != "osc-state-toggle.json" {
		t.Fatalf("toggle → %q, %v; хочу osc-state-toggle.json", name, err)
	}
	for _, bad := range []string{"", "../intent", "a/b", "с фе", "UPPER", "cmd;rm"} {
		if _, err := OscStateFileName(bad); err == nil {
			t.Fatalf("cmd %q должен быть отвергнут (guard, не санитизация)", bad)
		}
	}
}

// ---- конверт §1.3 ----

// Инвариант OSC-4/§6: зелёный = РОВНО одна строка «✓ PV», без блоков отката,
// rc=0.
func TestEnvelopeGreen_ExactlyOnePV(t *testing.T) {
	res := VerifyResult{Green: true, Axes: []AxisResult{
		{Name: AxisDNSIn, OK: true},
		{Name: AxisNdnProxy, OK: true},
		{Name: AxisBindings, OK: true},
	}}
	env := GreenEnvelope(res)
	out := env.Render()
	if n := strings.Count(out, "✓ PV"); n != 1 {
		t.Fatalf("«✓ PV» в зелёном = %d, хочу ровно 1:\n%s", n, out)
	}
	if strings.Contains(out, "ROLLED BACK") || strings.Contains(out, "ROLLBACK FAILED") {
		t.Fatalf("зелёный не должен содержать блоков отката:\n%s", out)
	}
	if !strings.Contains(out, AxisDNSIn) || !strings.Contains(out, AxisBindings) {
		t.Fatalf("зелёный должен перечислить оси:\n%s", out)
	}
	if rc := env.ExitCode(); rc != 0 {
		t.Fatalf("ExitCode зелёного = %d, хочу 0", rc)
	}
}

// Инвариант §1.3: ROLLED BACK — блок с причиной, что сделано (каждый шаг с
// подтверждением), проверить, вручную; rc≠0; «✓ PV» НЕ встречается.
func TestEnvelopeRolledBack_Block(t *testing.T) {
	env := RolledBack(
		"после toggle on dns-in перестал отвечать (кэш монитора: answers=no)",
		[]RollStep{
			{Desc: "обратный toggle-верб (down)", Confirmed: true},
			{Desc: "re-assert моста ndnproxy→dns-in", Confirmed: false},
		},
	)
	out := env.Render()
	for _, must := range []string{
		"=== OSC: ROLLED BACK ===",
		"причина: после toggle on dns-in перестал отвечать",
		"что сделано:",
		"- обратный toggle-верб (down) (подтверждено)",
		"- re-assert моста ndnproxy→dns-in (НЕ подтверждено)",
		"проверить: " + defaultCheck,
		"вручную (если откат неполный):",
	} {
		if !strings.Contains(out, must) {
			t.Fatalf("в блоке ROLLED BACK нет %q:\n%s", must, out)
		}
	}
	if strings.Contains(out, "✓ PV") {
		t.Fatalf("не-зелёный не должен нести «✓ PV»:\n%s", out)
	}
	if rc := env.ExitCode(); rc != 1 {
		t.Fatalf("ExitCode ROLLED BACK = %d, хочу 1 (rc≠0, OSC-4)", rc)
	}
}

// §1.3: ROLLBACK FAILED — та же форма; «что вернуть руками» обязательно и
// конкретно. Пустой manual = громкий маркер нарушения контракта в рендере
// (не молчаливый пропуск).
func TestEnvelopeRollbackFailed_ManualContract(t *testing.T) {
	env := RollbackFailed(
		"биндинги снесены, baseline бит — восстановить нечем",
		[]RollStep{{Desc: "auto-RESTORE из baseline: не выполнен (baseline не читается)", Confirmed: false}},
		[]string{"docs/recovery-manual.md §4 (восстановление биндингов из декларации)"},
	)
	out := env.Render()
	for _, must := range []string{
		"=== OSC: ROLLBACK FAILED ===",
		"причина: биндинги снесены, baseline бит",
		"- docs/recovery-manual.md §4 (восстановление биндингов из декларации)",
		"вручную (если откат неполный):",
	} {
		if !strings.Contains(out, must) {
			t.Fatalf("в блоке ROLLBACK FAILED нет %q:\n%s", must, out)
		}
	}
	if rc := env.ExitCode(); rc != 1 {
		t.Fatalf("ExitCode ROLLBACK FAILED = %d, хочу 1", rc)
	}

	empty := RollbackFailed("причина есть", nil, nil)
	outEmpty := empty.Render()
	if !strings.Contains(outEmpty, "что вернуть руками НЕ УКАЗАНО — контракт OSC-4 нарушен") {
		t.Fatalf("пустой manual обязан громко нарушать контракт:\n%s", outEmpty)
	}
	// D-3 (каскад): пустая секция «вручную» у ROLLED BACK ЛЕГАЛЬНА — рендер
	// несёт явный маркер отсутствия (не «нарушение контракта», полевой
	// случай с пустым блоком), единый блок сохраняется; шаги есть (секция
	// «что сделано» заполнена — нарушен только manual-маркер запрещён)
	rbEmpty := RolledBack("откат сошёлся с pre", []RollStep{{Desc: "стадии подтверждены", Confirmed: true}})
	outRB := rbEmpty.Render()
	if !strings.Contains(outRB, "ручных шагов не требуется — откат полный") {
		t.Fatalf("ROLLED BACK с пустым manual обязан нести маркер отсутствия:\n%s", outRB)
	}
	if strings.Contains(outRB, "контракт OSC-4 нарушен") {
		t.Fatalf("полный откат не должен рендерить нарушение контракта:\n%s", outRB)
	}
	// зелёный с дефолтом «проверить»: конструктор не задан — ROLLED BACK с
	// пустым Check получает дефолтную строку
	rb := RolledBack("x", nil)
	if !strings.Contains(rb.Render(), "проверить: "+defaultCheck) {
		t.Fatalf("пустой Check обязан подставить дефолт %q", defaultCheck)
	}
}

// Verdict: JSON живёт строкой словаря; чужая строка = ошибка.
func TestVerdictJSONRoundtrip(t *testing.T) {
	cases := map[Verdict]string{VerdictGreen: "green", VerdictRolledBack: "rolled_back", VerdictRollbackFailed: "rollback_failed", VerdictKept: "kept", VerdictRolledBackDegraded: "rolled_back_degraded"}
	for v, s := range cases {
		b, err := json.Marshal(v)
		if err != nil || string(b) != `"`+s+`"` {
			t.Fatalf("marshal %v = %s, %v; хочу %q", v, b, err, s)
		}
		var back Verdict
		if err := json.Unmarshal(b, &back); err != nil || back != v {
			t.Fatalf("roundtrip %q: %v, %v", s, back, err)
		}
	}
	var v Verdict
	if err := json.Unmarshal([]byte(`"magic"`), &v); err == nil {
		t.Fatalf("чужая строка вердикта должна быть отвергнута")
	}
}

// ---- классификация было/стало (OSC-5/OSC-6) ----

func TestClassifyTransition_Matrix(t *testing.T) {
	green := Axis{OK: true, Detail: "ok"}
	red := Axis{Detail: "answers=no"}
	cases := []struct {
		pre, post Axis
		want      Transition
	}{
		{green, green, TransitionStableGreen},
		{red, green, TransitionRecovered},
		{green, red, TransitionRegressed},
		{red, red, TransitionStableRed},
	}
	for _, c := range cases {
		if got := ClassifyTransition(c.pre, c.post); got != c.want {
			t.Fatalf("ClassifyTransition(%v→%v) = %v, хочу %v", c.pre.OK, c.post.OK, got, c.want)
		}
	}
}

// Матрица решений: авто-откат ТОЛЬКО green→red; red→red — НЕ регрессия
// (громкий keep с диагнозом OSC-6); правило несёт человеческую причину.
func TestDecide_Matrix(t *testing.T) {
	green := Axis{OK: true, Detail: "answers=yes"}
	red := Axis{Detail: "answers=no"}

	if d := Decide(AxisDNSIn, green, red); !d.Rollback || !strings.Contains(d.Rule, "авто-откат") || !strings.Contains(d.Rule, red.Detail) {
		t.Fatalf("green→red: %+v, хочу rollback с причиной в правиле", d)
	}
	d := Decide(AxisDNSIn, red, red)
	if d.Rollback {
		t.Fatalf("red→red не должен откатывать (OSC-6): %+v", d)
	}
	for _, must := range []string{"red→red", "не откатывать причину", "OSC-6"} {
		if !strings.Contains(d.Rule, must) {
			t.Fatalf("правило red→red обязано нести %q: %s", must, d.Rule)
		}
	}
	if d := Decide(AxisNDM, red, green); d.Rollback {
		t.Fatalf("red→green — исправление, не откат: %+v", d)
	}
	if d := Decide(AxisEgress, green, green); d.Rollback {
		t.Fatalf("green→green — не откат: %+v", d)
	}
}

// ---- PV-исполнитель с сеамами (probeFn/ndmFn/clockFn) ----

// pvTestClock — часы теста: +1s на каждый вызов (детерминированное движение
// окна без горутин).
func pvTestClock(base time.Time, calls *int) func() time.Time {
	return func() time.Time { *calls++; return base.Add(time.Duration(*calls) * time.Second) }
}

// Boot-tolerant окно: ось моргает красным N попыток → зелёная, Attempts>1,
// PVSleep вызывался между попытками (никаких реальных sleep в тестах).
func TestRunPV_FlakyAxisRecoversWithinWindow(t *testing.T) {
	oldWin, oldGap, oldSleep := PVWindow, PVAttemptGap, PVSleep
	PVWindow, PVAttemptGap = 5*time.Second, time.Second
	sleeps := 0
	PVSleep = func(time.Duration) { sleeps++ }
	defer func() { PVWindow, PVAttemptGap, PVSleep = oldWin, oldGap, oldSleep }()

	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	calls := 0
	clock := pvTestClock(base, &calls)

	tries := 0
	res := RunPV([]string{AxisNdnProxy}, PVProbes{
		NdnProxy: func() Axis {
			tries++
			if tries < 3 {
				return Axis{Detail: "canary: yet warm-up"}
			}
			return Axis{OK: true, Detail: "ndnproxy canary: healthy"}
		},
	}, clock)

	if !res.Green {
		t.Fatalf("ось, зазеленевшая в окне, обязана дать зелёный PV: %+v", res)
	}
	ax := res.Axis(AxisNdnProxy)
	if ax.OK == false || ax.Attempts != 3 {
		t.Fatalf("Attempts = %d, хочу 3 (ретрай внутри окна): %+v", ax.Attempts, ax)
	}
	if sleeps == 0 {
		t.Fatalf("между попытками обязан быть сеам паузы (никаких реальных sleep)")
	}
}

// Ось красная дольше окна → красный вердикт с ПОСЛЕДНЕЙ причиной (OSC-2:
// «не доказано» ≠ молчание) и ограниченным числом попыток (нет горячего
// спина на застывших часах).
func TestRunPV_AxisRedAfterWindow(t *testing.T) {
	oldWin, oldGap, oldSleep := PVWindow, PVAttemptGap, PVSleep
	PVWindow, PVAttemptGap = 3*time.Second, time.Second
	PVSleep = func(time.Duration) {}
	defer func() { PVWindow, PVAttemptGap, PVSleep = oldWin, oldGap, oldSleep }()

	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	calls := 0
	clock := pvTestClock(base, &calls)

	res := RunPV([]string{AxisDNSIn}, PVProbes{
		DNSIn: func() Axis { return Axis{Detail: "answers=no, tick=ok"} },
	}, clock)

	if res.Green {
		t.Fatalf("красная в окне ось обязана дать красный PV: %+v", res)
	}
	ax := res.Axis(AxisDNSIn)
	if ax.OK || !strings.Contains(ax.Detail, "answers=no") {
		t.Fatalf("красная ось обязана нести последнюю причину: %+v", ax)
	}
	if ax.Attempts > pvMaxAttempts {
		t.Fatalf("потолок попыток пробит: %d > %d (горячий спин)", ax.Attempts, pvMaxAttempts)
	}
}

// OSC-5: частичный успех — не успех. Заявлены две оси, одна красная → PV
// красный; порядок осей в результате — канонический словарь осей.
func TestRunPV_PartialIsNotSuccess(t *testing.T) {
	oldWin, oldGap := PVWindow, PVAttemptGap
	PVWindow, PVAttemptGap = time.Second, time.Second
	defer func() { PVWindow, PVAttemptGap = oldWin, oldGap }()
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	calls := 0
	clock := pvTestClock(base, &calls)

	res := RunPV([]string{AxisProxy0, AxisDNSIn}, PVProbes{
		DNSIn:  func() Axis { return Axis{OK: true, Detail: "answers=yes"} },
		Proxy0: func() Axis { return Axis{Detail: "state: down"} },
	}, clock)

	if res.Green {
		t.Fatalf("частичный успех — не успех (OSC-5): %+v", res)
	}
	if len(res.Axes) != 2 || res.Axes[0].Name != AxisDNSIn || res.Axes[1].Name != AxisProxy0 {
		t.Fatalf("порядок осей = канонический словарь: %+v", res.Axes)
	}
}

// Инверсия оси (toggle off / ru off — ожидаемо красный egress) кодируется
// САМИМ сеамом; незаявленная ось не пробуется вообще (ноль лишних проб);
// заявленная без сеама = красная с честной причиной (mis-wire не тихий).
func TestRunPV_InversionAndMissingProbe(t *testing.T) {
	oldWin, oldGap := PVWindow, PVAttemptGap
	PVWindow, PVAttemptGap = time.Second, time.Second
	defer func() { PVWindow, PVAttemptGap = oldWin, oldGap }()
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	calls := 0
	clock := pvTestClock(base, &calls)

	egressProbed := false
	res := RunPV([]string{AxisEgress}, PVProbes{
		Egress: func() Axis {
			egressProbed = true
			// off-команда: ожидаемо красный egress + зелёный ndnproxy —
			// инверсия = «наблюдение совпало с ожиданием»
			return Axis{OK: true, Detail: "egress красный, как и ожидает toggle off"}
		},
	}, clock)
	if !res.Green || !egressProbed {
		t.Fatalf("инвертированная ось зелёная через сеам: %+v", res)
	}

	res = RunPV([]string{AxisNDM}, PVProbes{}, clock)
	if res.Green {
		t.Fatalf("заявленная ось без сеама обязана быть красной: %+v", res)
	}
	if ax := res.Axis(AxisNDM); strings.Contains(ax.Detail, "не задана") == false {
		t.Fatalf("причина mis-wire честна: %+v", ax)
	}
}
