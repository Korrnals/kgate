package deploy

// purge_marker_drift_test — E3-A (волна E, поле 28.12 Netcraze): `kgate
// deploy --yes` вне tty после свежего purge на keep-дефолте консервировал
// РАЗРУШЕННОЕ purge состояние (живое пусто, baseline снесён вместе с
// /opt/etc/kgate): полный цикл purge→deploy оставлял сеть без политик
// (8 объектов дрейфа, devices 0; восстановлено вручную enforce за 14с).
// Фикс: post-purge маркер (писатель — чистый финальный свип purge,
// purgeMarkerWriteScript) различает «baseline отсутствует/бит» и «пусто
// сразу после purge»; при свежем маркере авто-дефолт = enforce-декларации
// (non-tty/--yes — громко), в tty — Enter=revert; без маркера — бит-в-бит
// прежнее поведение (прецедентные тесты дрейфа не тронуты).

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"kgate/internal/bindings"
)

// ---- parsePurgeMarker: вердикт по содержимому ----

func TestParsePurgeMarkerTable(t *testing.T) {
	now := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		out     string
		present bool
		fresh   bool
		reason  string // подстрока reason ("" = не проверяем)
	}{
		{"пусто = файла нет", "", false, false, ""},
		{"пробелы = файла нет", "  \n", false, false, ""},
		{"свежий (5 мин)", fmt.Sprintf("purged-at: %s\n", now.Add(-5*time.Minute).Format(time.RFC3339)), true, true, ""},
		{"на границе TTL", fmt.Sprintf("purged-at: %s\n", now.Add(-purgeMarkerTTL+time.Minute).Format(time.RFC3339)), true, true, ""},
		// C1 QA-Q8: ТОЧНАЯ граница (прежний вектор — TTL−1мин, сам факт
		// включительности окна [0, TTL] не пинан). age==TTL — свежий
		// (сност: age > TTL), TTL+1с — протух. now без подсекунд, RFC3339
		// точен до секунды — векторы детерминированы.
		{"ровно TTL (age==purgeMarkerTTL)", fmt.Sprintf("purged-at: %s\n", now.Add(-purgeMarkerTTL).Format(time.RFC3339)), true, true, ""},
		{"TTL+1с", fmt.Sprintf("purged-at: %s\n", now.Add(-purgeMarkerTTL-time.Second).Format(time.RFC3339)), true, false, "протух"},
		{"протух", fmt.Sprintf("purged-at: %s\n", now.Add(-2*time.Hour).Format(time.RFC3339)), true, false, "протух"},
		{"будущее (skew часов)", fmt.Sprintf("purged-at: %s\n", now.Add(10*time.Minute).Format(time.RFC3339)), true, false, "будущего"},
		{"битый штамп", "purged-at: 28.12.2026", true, false, "RFC3339"},
		{"мусор без строки", "hello от кейгена", true, false, "purged-at"},
		{"ANSI-грязь + свежий", fmt.Sprintf("\x1b[Kpurged-at: %s\x1b[0K\n", now.Add(-time.Minute).Format(time.RFC3339)), true, true, ""},
	}
	for _, c := range cases {
		present, fresh, reason := parsePurgeMarker(c.out, now)
		if present != c.present || fresh != c.fresh {
			t.Fatalf("[%s] present=%v fresh=%v, хочу present=%v fresh=%v (reason %q)", c.name, present, fresh, c.present, c.fresh, reason)
		}
		if !fresh && c.reason != "" && !strings.Contains(reason, c.reason) {
			t.Fatalf("[%s] reason %q не содержит %q", c.name, reason, c.reason)
		}
	}
}

// ---- resolveDrift/promptDecision: матрица маркер × флаг × tty ----

func markerRows() []bindings.Row {
	return []bindings.Row{
		{Key: bindings.DeviceKey(fixtureMAC), D: "VPN", L: "", Class: bindings.ClassUB},
	}
}

func TestResolveDriftPurgeMarkerMatrix(t *testing.T) {
	cases := []struct {
		name     string
		fresh    bool
		res      PolicyResolution
		tty      bool
		autoYes  bool
		want     policyDecision
		wantOut  string // подстрока вывода вердиктной строки
		dontWant string // подстрока, которой в выводе быть не должно
	}{
		{"маркер, non-tty, без флага → enforce", true, ResolveInteractive, false, false, decisionRevert, "ВОЗВРАЩАЮТСЯ К ДЕКЛАРАЦИИ", "--enforce-declaration: "},
		{"маркер, --yes → enforce громко", true, ResolveInteractive, false, true, decisionRevert, "post-purge маркер", ""},
		{"маркер + --keep-user → флаг старше", true, ResolveKeepUser, false, false, decisionKeep, "--keep-user", "ВОЗВРАЩАЮТСЯ К ДЕКЛАРАЦИИ"},
		{"маркер + --enforce → флаг-текст без маркерного", true, ResolveEnforceDeclaration, false, false, decisionRevert, "--enforce-declaration:", "post-purge маркер"},
		{"маркер + --adopt → усыновление", true, ResolveAdoptUser, false, false, decisionAdopt, "--adopt-user", "ВОЗВРАЩАЮТСЯ"},
		{"без маркера, non-tty → keep бит-в-бит", false, ResolveInteractive, false, false, decisionKeep, "keep-user", "ВОЗВРАЩАЮТСЯ"},
		{"без маркера, --yes → keep бит-в-бит", false, ResolveInteractive, false, true, decisionKeep, "не терминал (или --yes)", "ВОЗВРАЩАЮТСЯ"},
	}
	for _, c := range cases {
		r := New(driftConfig(), false)
		r.SetPolicyStdin(strings.NewReader(""), c.tty)
		r.SetPolicyResolution(c.res)
		r.SetAutoYes(c.autoYes)
		r.SetConfigPath("/tmp/kgate.yaml")
		r.purgeFresh = c.fresh
		var got map[bindings.Key]policyDecision
		out := captureStdout(t, func() { got = r.resolveDrift(markerRows()) })
		if got[bindings.DeviceKey(fixtureMAC)] != c.want {
			t.Fatalf("[%s] решение = %v, хочу %v\n%s", c.name, got[bindings.DeviceKey(fixtureMAC)], c.want, out)
		}
		if c.wantOut != "" && !strings.Contains(out, c.wantOut) {
			t.Fatalf("[%s] в выводе нет %q:\n%s", c.name, c.wantOut, out)
		}
		if c.dontWant != "" && strings.Contains(out, c.dontWant) {
			t.Fatalf("[%s] вывод содержит запрещённое %q:\n%s", c.name, c.dontWant, out)
		}
	}
}

// tty + маркер: Enter (пустой ответ) = REVERT (прежде — keep); явные k/r/a
// работают как всегда; баннер маркера напечатан ДО вопросов.
func TestPromptDecisionPurgeMarkerEnterRevert(t *testing.T) {
	cases := []struct {
		stdin string
		want  policyDecision
	}{
		{"\n", decisionRevert},
		{"k\n", decisionKeep},
		{"r\n", decisionRevert},
		{"a\n", decisionAdopt},
	}
	for _, c := range cases {
		r := New(driftConfig(), false)
		r.SetPolicyStdin(strings.NewReader(c.stdin), true)
		r.purgeFresh = true
		var got policyDecision
		out := captureStdout(t, func() { got = r.promptDecision(markerRows()[0]) })
		if got != c.want {
			t.Fatalf("[%q] = %v, хочу %v", c.stdin, got, c.want)
		}
		if !strings.Contains(out, "Enter = вернуть декларацию — post-purge") {
			t.Fatalf("[%q] вопрос не отражает post-purge дефолт Enter:\n%s", c.stdin, out)
		}
	}
}

// Без маркера формулировка вопроса бит-в-бит прежняя (прецедент Enter=keep).
func TestPromptDecisionNoMarkerTextUnchanged(t *testing.T) {
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader("\n"), true)
	var got policyDecision
	out := captureStdout(t, func() { got = r.promptDecision(markerRows()[0]) })
	if got != decisionKeep {
		t.Fatalf("без маркера Enter обязан оставаться keep, получили %v", got)
	}
	if !strings.Contains(out, "Enter = оставить как есть") {
		t.Fatalf("прежняя формулировка вопроса изменена без маркера:\n%s", out)
	}
}

// ---- стадия Policies: пост-пурдж сценария поля (живое пусто, baseline нет) ----

// postPurgeMock — мок «роутера сразу после purge»: привязок нет, baseline
// снесён, декларация живая (cfg). markerFresh — содержимое маркера.
func postPurgeMock(markerContent string) *policyMock {
	m := newPolicyMock()
	m.runCfg = "ip hotspot\n"
	m.baseline = ""
	m.purgeMarker = markerContent
	return m
}

func freshStamp() string {
	return "purged-at: " + time.Now().UTC().Add(-5*time.Minute).Format(time.RFC3339) + "\n"
}

func TestPolicies_PostPurgeMarker_EnforcesAndConsumes(t *testing.T) {
	m := postPurgeMock(freshStamp())
	r := New(driftConfig(), false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false) // non-tty, как `kgate deploy --yes`
	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("enforce-прогон после purge с отказами: %d\n%s", r.failures, out)
	}
	if !strings.Contains(out, "ВОЗВРАЩАЮТСЯ К ДЕКЛАРАЦИИ") {
		t.Fatalf("маркер не переключил дефолт на enforce:\n%s", out)
	}
	if !containsVerb(m.verbCalls, "host "+fixtureMAC+" policy VPN") {
		t.Fatalf("декларация не применена после purge: %v", m.verbCalls)
	}
	if m.saves == 0 {
		t.Fatal("enforce без save — привязки воскреснут на ребуте")
	}
	if !strings.Contains(m.baseline, `"`+fixtureMAC+`":"VPN"`) {
		t.Fatalf("baseline после реставрации не записан: %s", m.baseline)
	}
	if m.markerCuts != 1 {
		t.Fatalf("маркер обязан потребиться ровно один раз (read-once), снятий %d", m.markerCuts)
	}
	// второй деплой на восстановленном состоянии: C0-тихо, маркер не
	// перечитывается (baseline известен — чтения нет вовсе)
	r2 := New(driftConfig(), false)
	r2.ssh = m
	r2.SetPolicyStdin(strings.NewReader(""), false)
	readsBefore := m.markerReads
	out2 := captureStdout(t, func() { r2.Policies() })
	if r2.failures != 0 {
		t.Fatalf("повторный прогон с отказами: %d\n%s", r2.failures, out2)
	}
	if m.markerReads != readsBefore {
		t.Fatalf("при известном baseline маркер читаться не должен")
	}
	if !strings.Contains(out2, "состояние сходится") {
		t.Fatalf("повтор не сходится (после enforce должен быть no-op):\n%s", out2)
	}
}

// Без маркера (первый деплой / старый мир) — прежнее поведение бит-в-бит:
// keep-дефолт, живое не тронуто, вербов нет, маркер не снимается.
func TestPolicies_NoMarker_KeepBehaviorBitForBit(t *testing.T) {
	m := postPurgeMock("")
	r := New(driftConfig(), false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("keep-прогон с отказами: %d\n%s", r.failures, out)
	}
	if len(m.verbCalls) != 0 {
		t.Fatalf("без маркера живое трогано нельзя: %v", m.verbCalls)
	}
	if !strings.Contains(out, "keep") || !strings.Contains(out, "не терминал") {
		t.Fatalf("нет прежней auto-keep строки:\n%s", out)
	}
	if m.markerCuts != 0 {
		t.Fatal("несуществующий маркер не «снимается»")
	}
	if !strings.Contains(out, "baseline ("+baselinePath+") неизвестен") {
		t.Fatalf("прежняя baseline-WARN строка потеряна:\n%s", out)
	}
}

// Маркер есть, но baseline ИЗВЕСТЕН — маркер не читается и не влияет:
// различение «ручное vs снесённое» уже делает baseline (U1/U4 матрица).
func TestPolicies_KnownBaseline_MarkerNotRead(t *testing.T) {
	m := newPolicyMock()
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}` // известен
	m.purgeMarker = freshStamp()
	r := New(driftConfig(), false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	captureStdout(t, func() { r.Policies() })
	if m.markerReads != 0 {
		t.Fatalf("при известном baseline чтение маркера запрещено (%d)", m.markerReads)
	}
	if m.markerCuts != 0 {
		t.Fatalf("маркер не должен сниматься без чтения (%d)", m.markerCuts)
	}
}

// Протухший маркер: громкая строка + снятие + дефолт прежний (keep, ноль
// вербов). Битый — тот же путь.
func TestPolicies_StaleMarker_WarnDeleteKeep(t *testing.T) {
	stale := "purged-at: " + time.Now().UTC().Add(-24*time.Hour).Format(time.RFC3339) + "\n"
	for _, content := range []string{stale, "мусор без штампа\n"} {
		m := postPurgeMock(content)
		r := New(driftConfig(), false)
		r.ssh = m
		r.SetPolicyStdin(strings.NewReader(""), false)
		out := captureStdout(t, func() { r.Policies() })
		if !strings.Contains(out, "не годен") {
			t.Fatalf("[%q] нет громкой строки негодного маркера:\n%s", content, out)
		}
		if m.markerCuts != 1 {
			t.Fatalf("[%q] негодный маркер обязан сниматься (мусор не живёт вечно), снятий %d", content, m.markerCuts)
		}
		if len(m.verbCalls) != 0 {
			t.Fatalf("[%q] негодный маркер не имеет права enforce-ить: %v", content, m.verbCalls)
		}
		if !strings.Contains(out, "keep") {
			t.Fatalf("[%q] дефолт без свежего маркера — прежний keep:\n%s", content, out)
		}
	}
}

// Отказ применения при маркере: enforce-вербы отбиты ndm → маркер НЕ
// потребляется (следующий прогон обязан enforce-ить дальше; TTL гасит).
func TestPolicies_MarkerKeptOnApplyFailure(t *testing.T) {
	m := postPurgeMock(freshStamp())
	m.verbalFail["ndmc -c 'ip hotspot host "+fixtureMAC+" policy VPN'"] = true
	r := New(driftConfig(), false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if r.failures == 0 {
		t.Fatalf("отказ верба не покрасил стадию:\n%s", out)
	}
	if m.markerCuts != 0 {
		t.Fatalf("при незавершённом enforce маркер обязан выживать (retry-семантика), снятий %d", m.markerCuts)
	}
	if m.purgeMarker == "" {
		t.Fatal("содержимое маркера на роутере потеряно при отказе")
	}
}

func containsVerb(calls []string, sub string) bool {
	for _, c := range calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}
