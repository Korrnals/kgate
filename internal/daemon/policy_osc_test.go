package daemon

// Хаос-тесты §6 спеки OSC для policy set (срез К3): хаос = последовательность
// ответов сеамов (policySetFake.stuck / failOn — паттерн oscFakeNDM), никаких
// живых проб. Инварианты конверта: зелёный = ровно одна «✓ PV» (пин osc_test),
// не-зелёный = блок ROLLED BACK / ROLLBACK FAILED + rc≠0 (OSC-4, клиент
// маппит osc-поле), pre-flight отказ = ноль мутаций (прежние тесты).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

// noPVGap — PV-перечитка без реальных пауз (тесты: bounded-ретрай по счётчику).
func noPVGap(t *testing.T) {
	t.Helper()
	old := policySetPVGap
	policySetPVGap = 0
	t.Cleanup(func() { policySetPVGap = old })
}

// oscVerdictOf — словарное значение поля osc ответа.
func oscVerdictOf(t *testing.T, out map[string]any) osc.Verdict {
	t.Helper()
	v, ok := out["osc"].(osc.Verdict)
	if !ok {
		t.Fatalf("osc-поля нет или не Verdict: %v", out["osc"])
	}
	return v
}

// Хаос §6 «policy set перечитка разошлась»: верб «принят», running-config НЕ
// изменился → ОБРАТНЫЙ верб прежней явной формы РОВНО ОДИН + конверт ROLLED
// BACK + rc≠0-семантика. pixel-phone в рендере VPN без явного биндинга
// (наследование) — откат обязан вернуться К ОТСУТСТВИЮ явного биндинга
// (no-форма), а не прижимать явный VPN.
func TestPolicySetDevice_PV_Diverged_RollsBackExactlyOneReverseVerb(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	fake.stuck = true
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v (sync-откат не ошибка HTTP-слоя)", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v, want rolled_back; report:\n%s", v, out["osc_report"])
	}
	report, _ := out["osc_report"].(string)
	if !strings.Contains(report, "=== OSC: ROLLED BACK ===") {
		t.Fatalf("нет блока ROLLED BACK:\n%s", report)
	}
	if strings.Contains(report, "✓ PV") {
		t.Fatalf("не-зелёный несёт «✓ PV»:\n%s", report)
	}
	if env := (osc.Envelope{Verdict: oscVerdictOf(t, out)}).ExitCode(); env != 1 {
		t.Fatalf("ExitCode не-зелёного = %d, want 1 (OSC-4)", env)
	}
	// ровно один прямой + ровно один обратный верб (шторм недопустим)
	var fwd, rev int
	for _, c := range fake.cmds {
		switch c {
		case "ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN":
			fwd++
		case "no ip hotspot host 5c:eb:f6:aa:bb:01 policy":
			rev++
		}
	}
	if fwd != 1 || rev != 1 {
		t.Fatalf("вербы: forward=%d reverse=%d, want 1/1 (all: %v)", fwd, rev, fake.cmds)
	}
	// обратная форма = ОТСУТСТВИЕ явного биндинга (pre был наследованием):
	// эффективный «VPN» НЕ прижимается явным вербом — форма видна в журнале
	// вербов выше и в шаге конверта
	if !strings.Contains(report, "no ip hotspot host 5c:eb:f6:aa:bb:01 policy") {
		t.Fatalf("шаг отката не называет прежнюю явную форму:\n%s", report)
	}
}

// Хаос: pre-состояние было ЯВНЫМ биндингом NO-VPN → обратный верб возвращает
// именно явный NO-VPN (форма источника отката — явная, не эффективная).
func TestPolicySetDevice_PV_Diverged_ExplicitPre_RestoresExplicit(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	fake.binds["aa:bb:cc:dd:ee:ff"] = "NO-VPN" // smart-tv: явный NO-VPN (рендер пуст)
	fake.stuck = true
	out, err := d.policySetDevice("smart-tv", "VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v; report:\n%s", v, out["osc_report"])
	}
	// откат = прежний явный NO-VPN, ровно один
	var rev int
	for _, c := range fake.cmds {
		if c == "ip hotspot host aa:bb:cc:dd:ee:ff policy NO-VPN" {
			rev++
		}
	}
	if rev != 1 {
		t.Fatalf("обратных вербов прежней формы = %d, want 1 (%v)", rev, fake.cmds)
	}
	if strings.Count(fake.renderRunCfg(), "host aa:bb:cc:dd:ee:ff") != 1 {
		t.Fatalf("синтетический running-config побит: %s", fake.renderRunCfg())
	}
}

// Обратный верб отклонён ndm — но повторная перечитка доказала живое
// состояние = pre (форвардный верб в этот хаос тоже не доехал): вердикт
// ROLLED BACK честен, непроблемованный шаг помечен «НЕ подтверждено»,
// manual едет в конверте (§1.3 «вручную, если откат неполный»).
func TestPolicySetDevice_PV_ReverseVerbRejected_StepUnconfirmedManualRides(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	fake.stuck = true
	fake.failOn = map[string]bool{"no ip hotspot host 5c:eb:f6:aa:bb:01 policy": true}
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v, want rolled_back (PV2 доказал состояние = pre); report:\n%s", v, out["osc_report"])
	}
	report, _ := out["osc_report"].(string)
	if !strings.Contains(report, "НЕ подтверждено") {
		t.Fatalf("отклонённый шаг не помечен:\n%s", report)
	}
	if !strings.Contains(report, "kgate policy set") {
		t.Fatalf("manual без строки ручного восстановления:\n%s", report)
	}
	// попыток отката ровно одна (ретрай — тик/следующая команда, не шторм)
	var rev int
	for _, c := range fake.cmds {
		if c == "no ip hotspot host 5c:eb:f6:aa:bb:01 policy" {
			rev++
		}
	}
	if rev != 1 {
		t.Fatalf("reverse-вербов = %d, want 1", rev)
	}
}

// И обратный сценарий: форвард доехал до running-config ПОЗЖЕ окна PV (после
// двух попыток), reverse-верб отклонён ndm, перечитка после отката видит
// живое отклонённое значение → ROLLBACK FAILED с «что вернуть руками».
// Сеанс: скриптованная последовательность running-config (паттерн §6 —
// хаос = последовательность ответов сеамов).
func TestPolicySetDevice_PV_RollbackFailed_WhenStateStaysWrong(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	rcCalls := 0
	d.ndmcFn = func(cmd string) string {
		switch {
		case cmd == "ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN":
			return "OK" // форвард принят
		case cmd == "no ip hotspot host 5c:eb:f6:aa:bb:01 policy":
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]" // reverse отклонён
		case cmd == policy.ShowRunningConfigCmd:
			rcCalls++
			if rcCalls <= 3 { // pre-чтение + PV×2: биндинг ещё не проявился
				return ""
			}
			return "ip hotspot\n host 5c:eb:f6:aa:bb:01 policy NO-VPN\n!\n" // доехал после
		default:
			return fake.fakeNDM.run(cmd)
		}
	}
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRollbackFailed {
		t.Fatalf("verdict = %v, want rollback_failed; report:\n%s", v, out["osc_report"])
	}
	report, _ := out["osc_report"].(string)
	if !strings.Contains(report, "=== OSC: ROLLBACK FAILED ===") || !strings.Contains(report, "kgate policy set") {
		t.Fatalf("ROLLBACK FAILED без manual-строки:\n%s", report)
	}
}

// Счастливый путь: перечитка сошлась → зелёный конверт, РОВНО одна «✓ PV»,
// ноль блоков отката.
func TestPolicySetDevice_PV_Converged_GreenEnvelopePins(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictGreen {
		t.Fatalf("verdict = %v, want green; report:\n%s", v, out["osc_report"])
	}
	report, _ := out["osc_report"].(string)
	if n := strings.Count(report, "✓ PV"); n != 1 {
		t.Fatalf("«✓ PV» = %d, хочу ровно 1:\n%s", n, report)
	}
	if strings.Contains(report, "ROLLED BACK") || strings.Contains(report, "ROLLBACK FAILED") {
		t.Fatalf("зелёный несёт блок отката:\n%s", report)
	}
	if strings.Count(fake.renderRunCfg(), "host 5c:eb:f6:aa:bb:01 policy NO-VPN") != 1 {
		t.Fatalf("перечитка должна видеть применённый биндинг: %s", fake.renderRunCfg())
	}
	// ExitCode зелёного = 0 (OSC-4)
	if env := (osc.Envelope{Verdict: osc.VerdictGreen}).ExitCode(); env != 0 {
		t.Fatalf("ExitCode зелёного = %d", env)
	}
}

// Сегментный круг: явный pre-биндинг Home=VPN, верб «не доехал» → откат
// прежней ЯВНОЙ формы `ip hotspot policy Home VPN`, ровно один.
func TestPolicySetSegment_PV_Diverged_RollsBackExplicitSegment(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	fake.segs["Home"] = "VPN"
	fake.stuck = true
	out, err := d.policySetSegment("Home", "NO-VPN")
	if err != nil {
		t.Fatalf("set segment: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v; report:\n%s", v, out["osc_report"])
	}
	var rev int
	for _, c := range fake.cmds {
		if c == "ip hotspot policy Home VPN" {
			rev++
		}
	}
	if rev != 1 {
		t.Fatalf("обратных сегментных вербов = %d, want 1 (%v)", rev, fake.cmds)
	}
}

// ---- all-vpn / all-direct: фаза-1 (TL §8.5) ----

// Хаос all-direct: unbind-верб не доехал до running-config → конверт со
// списком прежних значений, БЕЗ массовых обратных вербов (бюджет
// ndmBudgetPerTick=32 не жечь), rc≠0-семантика.
func TestPolicyAllDirect_Diverged_ListsPrevValues_NoMassVerbs(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	fake.binds["5c:eb:f6:aa:bb:01"] = "VPN" // pixel-phone: явный VPN
	fake.stuck = true
	out, err := d.policyAllDirect()
	if err != nil {
		t.Fatalf("all-direct: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRollbackFailed {
		t.Fatalf("verdict = %v, want rollback_failed (откат НЕ выполнялся); report:\n%s", v, out["osc_report"])
	}
	report, _ := out["osc_report"].(string)
	if !strings.Contains(report, "без массовых обратных вербов") {
		t.Fatalf("фаза-1 не названа:\n%s", report)
	}
	if !strings.Contains(report, "kgate policy set device 5c:eb:f6:aa:bb:01 VPN") {
		t.Fatalf("manual без прежнего значения:\n%s", report)
	}
	// pre-список в ответе
	prev, _ := out["prev"].([]string)
	if len(prev) != 1 || !strings.Contains(prev[0], "5c:eb:f6:aa:bb:01 → VPN") {
		t.Fatalf("prev = %v, want pixel → VPN", prev)
	}
	// массовых обратных вербов нет: unbind был ровно один
	var unbind int
	for _, c := range fake.cmds {
		if c == "no ip hotspot host 5c:eb:f6:aa:bb:01 policy" {
			unbind++
		}
	}
	if unbind != 1 {
		t.Fatalf("unbind-вербов = %d, want ровно 1 (%v)", unbind, fake.cmds)
	}
}

// Счастливый all-vpn: конверт зелёный + prev-список всех перевязанных.
func TestPolicyAllVPN_Converged_GreenEnvelopeAndPrev(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	out, err := d.policyAllVPN()
	if err != nil {
		t.Fatalf("all-vpn: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictGreen {
		t.Fatalf("verdict = %v; report:\n%s", v, out["osc_report"])
	}
	prev, _ := out["prev"].([]string)
	if len(prev) != 3 {
		t.Fatalf("prev = %v, want 3 перевязанных", prev)
	}
	for _, p := range prev {
		if !strings.Contains(p, "→ нет (наследование/дефолт)") {
			t.Fatalf("prev-форма не явная pre-форма: %q", p)
		}
	}
	if n := strings.Count(out["osc_report"].(string), "✓ PV"); n != 1 {
		t.Fatalf("«✓ PV» = %d, хочу ровно 1", n)
	}
	_ = fake
}

// ---- revert фиксации (D1) при sync-откате ----

// Pre-декларация с осями + pre-baseline: откат возвращает ОБА слоя к прежнему
// (поддерево целиком — оси не теряются), baseline несёт pre-значение.
func TestPolicySetRollback_RevertsBaselineAndDeclaration(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	// pre-декларация: pixel VPN с осями (оси при adopt NO-VPN стираются —
	// revert обязан вернуть их поддеревом целиком)
	sp := d.cfg.SourcePath
	preYaml := `host: 192.0.2.1
server_ip: 203.0.113.10
policies:
  devices:
    - mac: 5c:eb:f6:aa:bb:01
      policy: VPN
      protocols: tcp
`
	if err := os.WriteFile(sp, []byte(preYaml), 0o600); err != nil {
		t.Fatal(err)
	}
	// pre-baseline: pixel → VPN (kgate записал ранее)
	bp := filepath.Join(filepath.Dir(sp), "policy-baseline.json")
	if err := os.WriteFile(bp, []byte(`{"devices":{"5c:eb:f6:aa:bb:01":"VPN"},"segments":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.stuck = true
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v; report:\n%s", v, out["osc_report"])
	}
	// baseline возвращён к pre (VPN)
	b := readFixtureFile(t, bp)
	if !strings.Contains(b, `"5c:eb:f6:aa:bb:01":"VPN"`) || strings.Contains(b, "NO-VPN") {
		t.Fatalf("baseline не возвращён к pre:\n%s", b)
	}
	// декларация возвращена поддеревом ЦЕЛИКОМ — оси на месте
	yml := readFixtureFile(t, sp)
	if !strings.Contains(yml, "policy: VPN") || !strings.Contains(yml, "protocols: tcp") {
		t.Fatalf("декларация не возвращена поддеревом (оси потеряны?):\n%s", yml)
	}
	if strings.Contains(yml, "NO-VPN") {
		t.Fatalf("в декларации осталось отклонённое значение:\n%s", yml)
	}
	// память = диск
	if len(d.cfg.Policies.Devices) != 1 || d.cfg.Policies.Devices[0].Policy != "VPN" || d.cfg.Policies.Devices[0].Protocols != "tcp" {
		t.Fatalf("in-memory policies не возвращены: %+v", d.cfg.Policies.Devices)
	}
	report, _ := out["osc_report"].(string)
	if !strings.Contains(report, "baseline возвращён к прежнему") || !strings.Contains(report, "декларация возвращена к прежнему поддереву") {
		t.Fatalf("шаги возврата фиксации не в конверте:\n%s", report)
	}
}

// Записи декларации/baseline до команды НЕ БЫЛО: откат снимает строку и файл,
// созданные командой (фантомов не остаётся).
func TestPolicySetRollback_RemovesCreatedFixation(t *testing.T) {
	noPVGap(t)
	d, fake := policyTestDaemon(t)
	sp := d.cfg.SourcePath
	fake.stuck = true
	out, err := d.policySetDevice("smart-tv", "NO-VPN") // smart-tv: рендер пуст → явного не было
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if v := oscVerdictOf(t, out); v != osc.VerdictRolledBack {
		t.Fatalf("verdict = %v; report:\n%s", v, out["osc_report"])
	}
	yml := readFixtureFile(t, sp)
	if strings.Contains(yml, "policies") {
		t.Fatalf("строка декларации, созданная командой, не снята:\n%s", yml)
	}
	bp := fixtureBaselinePath(t, d)
	if _, serr := os.Stat(bp); !os.IsNotExist(serr) {
		t.Fatalf("baseline-файл, созданный командой, не снят: %v", serr)
	}
	if len(d.cfg.Policies.Devices) != 0 {
		t.Fatalf("память не возвращена: %+v", d.cfg.Policies.Devices)
	}
}
