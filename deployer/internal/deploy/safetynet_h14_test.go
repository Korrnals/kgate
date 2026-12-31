package deploy

// safetynet_h14_test.go — H14 (волна H): страховка rollback-or-revert
// связей-рвущих операций. Регресс-батарея по брифу ноги:
//  1. пробы зелёные → revert НЕ исполнялся (журналы обоих транспортов без
//     revert-скрипта), вердикт confirmed;
//  2. пробы красные → revert исполнен через ВТОРОЙ transport (журнал второго
//     фейка; мутационный журнал чист — доказательство независимого канала),
//     повторные пробы зелёные → вердикт rolled_back + строка «связь
//     восстановлена»;
//  3. revert не помог → fail-loud вердикт rollback_channel_dead;
//  4. disarm-семантика (подтверждение пост-пробами, повторный disarm без
//     паники), single-flight (второй arm при живом первом — отказ), инертный
//     сет на легаси-фик-транспорте без оверрайда;
//  5. прод-дефолты T=60s/проба 5s/таймаут 10s/revert 30s + интервалы как
//     поля структуры (тесты гоняют сторожа с сокращёнными — без sleep 60s).
// Деструктивность окаймлена транспортными журналами fakeTransport (прецедент
// purge_stale_rules_h12_test.go).

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// h14TestTiming — сокращённые тайминги (поля структуры — тестируемость без
// sleep 60s; прод-дефолты проверяются отдельным тестом).
func h14TestTiming() h14Timing {
	return h14Timing{
		probeInterval: 10 * time.Millisecond,
		probeTimeout:  500 * time.Millisecond,
		confirmBudget: 400 * time.Millisecond,
		revertBudget:  300 * time.Millisecond,
		redRounds:     2,
		maxWatch:      2 * time.Second,
	}
}

// h14WithTestTiming — сеам таймингов на время теста.
func h14WithTestTiming(t *testing.T) {
	t.Helper()
	prev := h14TimingFor
	h14TimingFor = func() h14Timing { return h14TestTiming() }
	t.Cleanup(func() { h14TimingFor = prev })
}

// h14WithNetTransport — сеам канала страховки: ВТОРОЙ фик-транспорт (канал
// проб/отката независим от мутационного — его журнал и есть доказательство).
func h14WithNetTransport(t *testing.T, tr transport) {
	t.Helper()
	prev := h14NetTransportFor
	h14NetTransportFor = func(r *Runner) transport { return tr }
	t.Cleanup(func() { h14NetTransportFor = prev })
}

// h14ReleaseSlot — гигиена single-flight: падение теста не должно травить
// последующие (прод-снятие делает finish; тут — форс-клиран на Cleanup).
func h14ReleaseSlot(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		h14NetMu.Lock()
		h14NetActive = nil
		h14NetMu.Unlock()
	})
}

// h14NetRunner — Runner с мутационным фик-транспортом (прецедент h12Runner).
func h14NetRunner(t *testing.T, respond func(script string) (string, error)) (*Runner, *fakeTransport) {
	t.Helper()
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: respond}
	r.ssh = tr
	return r, tr
}

// h14ProbeFake — респондер канала страховки по маркерам проб. egress: база
// (первый вызов) зелёная, далее — по сценарию (redUntilRevert); после
// revert-скрипта в СВОЁМ журнале — восстановление (greenAfterRevert).
type h14ProbeFake struct {
	mu             sync.Mutex
	egressCalls    int
	dnsCalls       int
	revertRuns     int
	redUntilRevert bool   // egress красный до отката
	everGreen      bool   // восстанавливаться ли после отката (тест 2) или нет (тест 3)
	staleBase      string // KSN_STALE претест-базы ("" = без stale-пробы)
	staleAfter     string // KSN_STALE после мутации (teardown-сценарии)
	dnsRed         bool   // DNS-only регресс (egress жив)
}

func (f *h14ProbeFake) respond(script string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(script, "KSN-REVERT-BEGIN"):
		f.revertRuns++
		if f.everGreen {
			f.redUntilRevert = false
			f.dnsRed = false
		}
		return "KSN-REVERT-BEGIN\nKSN-REVERT-END\n", nil
	case strings.Contains(script, "KSN_CTRL"):
		return "KSN_CTRL=green", nil
	case strings.Contains(script, "KSN_EGRESS="):
		f.egressCalls++
		if f.egressCalls == 1 || !f.redUntilRevert {
			return "KSN_EGRESS=green", nil
		}
		return "KSN_EGRESS=red", nil
	case strings.Contains(script, "KSN_STALE="):
		if f.egressCalls <= 1 {
			return "KSN_STALE=" + f.staleBase, nil
		}
		if f.revertRuns > 0 {
			return "KSN_STALE=" + f.staleBase, nil
		}
		return "KSN_STALE=" + f.staleAfter, nil
	case strings.Contains(script, "KSN_DNS="):
		f.dnsCalls++
		if f.dnsCalls == 1 || !f.dnsRed || f.revertRuns > 0 {
			// раунд 1 = претест-база (зелёная); далее — по сценарию
			return "KSN_DNS=green", nil
		}
		return "KSN_DNS=red", nil
	case strings.Contains(script, "KSN_FWD="):
		return "KSN_FWD=1", nil
	}
	return "", nil
}

// TestH14_TaxonomyVerdicts — пин таксономии вердиктов (строки попадают в лог
// операции и в ошибки вызывающего; смена формы — осознанный ре-пин).
func TestH14_TaxonomyVerdicts(t *testing.T) {
	if string(VerdictConfirmed) != "confirmed" {
		t.Fatalf("вердикт confirmed искажён: %q", VerdictConfirmed)
	}
	if string(VerdictRolledBack) != "rolled_back" {
		t.Fatalf("вердикт rolled_back искажён: %q", VerdictRolledBack)
	}
	if string(VerdictRollbackChannelDead) != "rollback_channel_dead" {
		t.Fatalf("вердикт rollback_channel_dead искажён: %q", VerdictRollbackChannelDead)
	}
}

// TestH14_GreenProbesNoRevert — (1) брифа: пробы зелёные → revert НЕ
// исполнялся (ни в журнале канала страховки, ни в мутационном), disarm даёт
// confirmed.
func TestH14_GreenProbesNoRevert(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{}
	netTr := &fakeTransport{respond: fake.respond}
	h14WithNetTransport(t, netTr)
	r, mutTr := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: зелёная мутация", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм на зелёной базе обязан пройти: %v", err)
	}
	if v := sn.Disarm(); v != VerdictConfirmed {
		t.Fatalf("зелёные пост-пробы обязаны дать confirmed, получено %v", v)
	}
	for _, s := range netTr.scripts {
		if strings.Contains(s, "KSN-REVERT-BEGIN") {
			t.Fatal("зелёные пробы обязаны пройти БЕЗ отката — revert-скрипт в журнале канала страховки")
		}
	}
	if len(mutTr.scripts) != 0 {
		t.Fatalf("канал страховки обязан быть независимым: мутационный транспорт получил %d скриптов страховки", len(mutTr.scripts))
	}
}

// TestH14_RedProbesRevertViaSecondTransport — (2) брифа: пробы красные →
// revert исполнен через ВТОРОЙ transport, повторные пробы зелёные → вердикт
// rolled_back + строка «связь восстановлена».
func TestH14_RedProbesRevertViaSecondTransport(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{redUntilRevert: true, everGreen: true}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, mutTr := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: чёрная мутация", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	v := sn.Disarm()
	if v != VerdictRolledBack {
		t.Fatalf("потеря живости с удавшимся откатом обязана дать rolled_back, получено %v", v)
	}
	if fake.revertRuns != 1 {
		t.Fatalf("revert обязан исполниться ровно один раз: %d", fake.revertRuns)
	}
	if len(mutTr.scripts) != 0 {
		t.Fatalf("откат обязан идти по независимому каналу: мутационный транспорт получил %d скриптов", len(mutTr.scripts))
	}
}

// TestH14_RolledBackConsoleLine — строка «связь восстановлена» печатается
// громко при rolled_back (журнал операции обязан объяснять откат).
func TestH14_RolledBackConsoleLine(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{redUntilRevert: true, everGreen: true}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	var out string
	func() {
		sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: консоль", RevertScript: "echo KSN-REVERT-BEGIN"})
		if err != nil {
			t.Fatalf("арм обязан пройти: %v", err)
		}
		// печати сетов асинхронны, но терминальный вердикт печатается ДО
		// close(doneCh) — к возврату Disarm все строки уже в трубе
		out = captureStdout(t, func() { sn.Disarm() })
	}()
	if !strings.Contains(out, "rolled_back") || !strings.Contains(out, "связь восстановлена") {
		t.Fatalf("консоль обязана содержать rolled_back + «связь восстановлена», получено: %q", out)
	}
}

// TestH14_RevertDoesNotHelpFailLoud — (3) брифа: revert не восстановил живость
// за revertBudget → терминальный fail-loud rollback_channel_dead.
func TestH14_RevertDoesNotHelpFailLoud(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	// everGreen=false: пробы красные и ПОСЛЕ отката — восстановление не
	// подтверждается, сторож обязан честно сдаться с терминальной линией
	fake := &h14ProbeFake{redUntilRevert: true, everGreen: false}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: откат не помогает", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	v := sn.Disarm()
	if v != VerdictRollbackChannelDead {
		t.Fatalf("неудавшийся откат обязан дать rollback_channel_dead, получено %v", v)
	}
	if fake.revertRuns != 1 {
		t.Fatalf("revert обязан исполниться один раз и не зациклиться: %d", fake.revertRuns)
	}
}

// TestH14_RevertFailLoudConsole — терминальная линия печатается громко
// (rollback_channel_dead + «ручного вмешательства»), не молча.
func TestH14_RevertFailLoudConsole(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{redUntilRevert: true, everGreen: false}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: громкий фейл", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	var out string
	out = captureStdout(t, func() { sn.Disarm() })
	if !strings.Contains(out, "rollback_channel_dead") || !strings.Contains(out, "ручного вмешательства") {
		t.Fatalf("консоль обязана содержать rollback_channel_dead + «ручного вмешательства», получено: %q", out)
	}
}

// TestH14_DisarmSemantics — (4) брифа: disarm после успешных пост-проб даёт
// confirmed; повторный disarm не паникует и возвращает тот же вердикт.
func TestH14_DisarmSemantics(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: disarm", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	v1 := sn.Disarm()
	v2 := sn.Disarm()
	if v1 != VerdictConfirmed || v2 != VerdictConfirmed {
		t.Fatalf("disarm обязан быть идемпотентным confirmed: %v затем %v", v1, v2)
	}
	if sn.Verdict() != VerdictConfirmed {
		t.Fatalf("Verdict() после disarm обязан вернуть confirmed")
	}
}

// TestH14_SingleFlightRefusal — (бриф-дополнение): не более одного
// вооружённого сета; второй arm при живом первом = fail-loud отказ
// (прецедент uci apply: один pending rollback).
func TestH14_SingleFlightRefusal(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	first, err := r.armSafetyNetH14(SafetyNetSpec{Title: "первая", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("первый arm обязан пройти: %v", err)
	}
	_, err = r.armSafetyNetH14(SafetyNetSpec{Title: "вторая", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err == nil || !strings.Contains(err.Error(), "single-flight") {
		t.Fatalf("второй arm при живом первом обязан быть отказом single-flight: %v", err)
	}
	if v := first.Disarm(); v != VerdictConfirmed {
		t.Fatalf("первый сет обязан disarm'иться в confirmed: %v", v)
	}
	// после терминала слот свободен — третий arm проходит
	third, err := r.armSafetyNetH14(SafetyNetSpec{Title: "третья", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("после терминала первого сета arm обязан пройти: %v", err)
	}
	third.Disarm()
}

// TestH14_ArmFailsWhenProbeChannelDead — канал проб мёртв ДО мутации:
// arm обязан отказать fail-loud (страховка невозможна — операция не
// выполняется), мутационный журнал остаётся чистым.
func TestH14_ArmFailsWhenProbeChannelDead(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	dead := &fakeTransport{respond: func(script string) (string, error) {
		return "", errors.New("channel dead")
	}}
	h14WithNetTransport(t, dead)
	r, mutTr := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	_, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: мёртвый канал", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err == nil || !strings.Contains(err.Error(), "претест-раунд") {
		t.Fatalf("мёртвый канал проб ДО мутации обязан отказать арм: %v", err)
	}
	if len(mutTr.scripts) != 0 {
		t.Fatalf("отказ арма обязан случиться до мутаций: журнал мутационного транспорта содержит %d скриптов", len(mutTr.scripts))
	}
}

// TestH14_InertNetOnLegacyFake — легаси-фик-транспорт без оверрайда → инертный
// сет: пробы не гоняются (журнал мутационного фейка чист), вердикт confirmed.
// Активное поведение страховки доказывается оверрайдом в остальных тестах.
func TestH14_InertNetOnLegacyFake(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	r, mutTr := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: инертный", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("инертный сет обязан армиться без ошибки: %v", err)
	}
	if v := sn.Disarm(); v != VerdictConfirmed {
		t.Fatalf("инертный сет обязан дать confirmed: %v", v)
	}
	if len(mutTr.scripts) != 0 {
		t.Fatalf("инертный сет не обязан гонять пробы по мутационному транспорту: %d скриптов", len(mutTr.scripts))
	}
}

// TestH14_DefaultsAreVendorNumbers — прод-дефолты: T=60s (число вендора
// OpenWrt/LuCI), проба 5s (12 циклов на бюджет), таймаут пробы 10s, revert
// 30s; интервалы — поля структуры (тест гоняет сторожа с сокращёнными).
func TestH14_DefaultsAreVendorNumbers(t *testing.T) {
	tm := h14DefaultTiming
	if tm.confirmBudget != 60*time.Second {
		t.Fatalf("бюджет T обязан быть 60s (число вендора LuCI): %v", tm.confirmBudget)
	}
	if tm.probeInterval != 5*time.Second {
		t.Fatalf("интервал проб обязан быть 5s: %v", tm.probeInterval)
	}
	if tm.probeTimeout != 10*time.Second {
		t.Fatalf("таймаут пробы обязан быть 10s: %v", tm.probeTimeout)
	}
	if tm.revertBudget != 30*time.Second {
		t.Fatalf("revert-бюджет обязан быть 30s: %v", tm.revertBudget)
	}
	if tm.redRounds != 2 {
		t.Fatalf("guard ложно-красных обязан быть 2 раунда: %d", tm.redRounds)
	}
	if tm.maxWatch != 30*time.Minute {
		t.Fatalf("TTL сторожа обязан быть 30m: %v", tm.maxWatch)
	}
	// интервалы — поля ЭКЗЕМПЛЯРА (сеам h14TimingFor подменяет именно их)
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: поля", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	if sn.probeInterval != 10*time.Millisecond || sn.confirmBudget != 400*time.Millisecond || sn.revertBudget != 300*time.Millisecond {
		t.Fatalf("тайминги обязаны быть полями экземпляра: interval=%v T=%v revert=%v", sn.probeInterval, sn.confirmBudget, sn.revertBudget)
	}
	sn.Disarm()
}

// TestH14_DNSOnlyRegressionReverts — (бриф-дополнение, проба №4): регресс
// только DNS (egress жив) в пост-проверке не проходит бессимптомно — откат
// подтверждается восстановлением DNS (30.12-класс DNS-bootstrap-блэкхола).
func TestH14_DNSOnlyRegressionReverts(t *testing.T) {
	h14WithTestTiming(t)
	h14ReleaseSlot(t)
	fake := &h14ProbeFake{dnsRed: true, everGreen: true}
	h14WithNetTransport(t, &fakeTransport{respond: fake.respond})
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: DNS-регресс", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	if v := sn.Disarm(); v != VerdictRolledBack {
		t.Fatalf("устойчивый DNS-регресс обязан дать rolled_back после отката: %v", v)
	}
	if fake.revertRuns != 1 {
		t.Fatalf("откат по DNS-регрессу обязан исполниться: %d", fake.revertRuns)
	}
}

// TestH14_ConfirmDeadlineReverts — дедлайн T в пост-проверке — бэкстоп: при
// redRounds, недостижимом за бюджет (конфигурация/будущее изменение набора
// проб), истечение T всё равно приводит к откату (правило владельца:
// «проверка не прошла в бюджет T — автоматический немедленный откат»).
func TestH14_ConfirmDeadlineReverts(t *testing.T) {
	h14ReleaseSlot(t)
	// redRounds=50 при T=300ms/интервал 10ms: стрик не собирается за бюджет —
	// дедлайн обязан выстрелить (устойчивый красный egress)
	prev := h14TimingFor
	tm := h14TestTiming()
	tm.confirmBudget = 300 * time.Millisecond
	tm.redRounds = 50
	h14TimingFor = func() h14Timing { return tm }
	t.Cleanup(func() { h14TimingFor = prev })
	revertSeen := false
	egressCalls := 0 // раунд 1 = претест-база (зелёная), далее устойчивый красный
	fake := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, "KSN-REVERT-BEGIN"):
			revertSeen = true
			return "KSN-REVERT-BEGIN\nKSN-REVERT-END\n", nil
		case strings.Contains(script, "KSN_CTRL"):
			return "KSN_CTRL=green", nil
		case strings.Contains(script, "KSN_EGRESS="):
			if revertSeen {
				return "KSN_EGRESS=green", nil
			}
			egressCalls++
			if egressCalls == 1 {
				return "KSN_EGRESS=green", nil
			}
			return "KSN_EGRESS=red", nil
		case strings.Contains(script, "KSN_FWD="):
			return "KSN_FWD=1", nil
		case strings.Contains(script, "KSN_DNS="):
			return "KSN_DNS=green", nil
		}
		return "", nil
	}}
	h14WithNetTransport(t, fake)
	r, _ := h14NetRunner(t, func(script string) (string, error) { return "", nil })
	sn, err := r.armSafetyNetH14(SafetyNetSpec{Title: "тест: дедлайн T", RevertScript: "echo KSN-REVERT-BEGIN"})
	if err != nil {
		t.Fatalf("арм обязан пройти: %v", err)
	}
	if v := sn.Disarm(); v != VerdictRolledBack {
		t.Fatalf("истечение бюджета T при регрессе обязан привести к откату (rolled_back): %v", v)
	}
	if !revertSeen {
		t.Fatal("дедлайн-путь обязан исполнить revert-скрипт")
	}
}

// TestH14_StaleGrowthIsRegression — stale-проба база-относительна: рост числа
// правил в 5401-5404 относительно претеста = красная (регресс 31.12),
// снижение/равенство — зелёная (норма teardown), нечитаемость — «не измерено».
func TestH14_StaleGrowthIsRegression(t *testing.T) {
	h14WithTestTiming(t)
	sn := &SafetyNet{probeKinds: h14ProbeSet{h14ProbeStale}, baseline: map[h14ProbeKind]string{h14ProbeStale: "2"}}
	rd := h14Round{ok: true, vals: map[h14ProbeKind]string{}}
	cases := []struct {
		val  string
		want string
	}{
		{"3", "red"},   // рост — регресс 31.12
		{"2", "green"}, // равенство — норма
		{"0", "green"}, // снятие — норма teardown
		{"unreadable", "unmeasured"},
		{"", "unmeasured"},
	}
	for _, c := range cases {
		rd.vals[h14ProbeStale] = c.val
		if got := sn.states(rd)[h14ProbeStale]; got != c.want {
			t.Fatalf("stale %q относительно базы 2 обязан быть %s, получено %s", c.val, c.want, got)
		}
	}
}

// TestH14_RepairRevertScriptTokens — откат ремонта возвращает ТОЧНО
// претест-строки дефолта ndm-формой; неканонизируемые строки НЕ
// интерполируются (инъекционный барьер), пустой претест-дефолт — снятие
// внесённого литерала ремонта.
func TestH14_RepairRevertScriptTokens(t *testing.T) {
	s := h14RevertRepairScript([]string{
		"default via 192.168.1.1 dev Eth0",
		"мусор без формы",
		"default dev Proxy0",
	}, "10.9.9.9", "Eth3")
	if !strings.Contains(s, "ip route 0.0.0.0/0 192.168.1.1 Eth0") {
		t.Fatalf("откат обязан вернуть via-строку претеста ndm-формой:\n%s", s)
	}
	if !strings.Contains(s, "ip route 0.0.0.0/0 Proxy0") {
		t.Fatalf("откат обязан вернуть dev-строку претеста (Proxy0-флип):\n%s", s)
	}
	if strings.Contains(s, "мусор") {
		t.Fatalf("неканонизируемая строка не должна интерполироваться в скрипт:\n%s", s)
	}
	if !strings.Contains(s, "interface Proxy0 up") {
		t.Fatalf("откат ремонта обязан поднимать Proxy0:\n%s", s)
	}
	if strings.Contains(s, "10.9.9.9") {
		t.Fatalf("литералы ремонта не должны применяться при непустом претест-дефолте:\n%s", s)
	}
	none := h14RevertRepairScript(nil, "10.9.9.9", "")
	if !strings.Contains(none, "no ip route 0.0.0.0/0 10.9.9.9") {
		t.Fatalf("пустой претест-дефолт (класс none) обязан откатываться снятием внесённого литерала:\n%s", none)
	}
}

// TestH14_DefaultRevertScriptForms — типовой откат: Proxy0 up + снятие
// туннельного дефолта всегда; netlink-верб при живом канале отката (purge),
// ndm-форма литералов при отсутствии верба, чистая ndm-only без литералов
// (destroy).
func TestH14_DefaultRevertScriptForms(t *testing.T) {
	verb := h14DefaultRevertScript("", "", purgeVerbFixDefaultScript(nil, nil, "192.168.1.1", "Eth0"))
	if !strings.Contains(verb, "--fix-default") || !strings.Contains(verb, "--default-via 192.168.1.1") || !strings.Contains(verb, "--default-dev Eth0") {
		t.Fatalf("откат purge-фазы обязан нести авторитетный netlink-верб с литералами:\n%s", verb)
	}
	if !strings.Contains(verb, "no ip route 0.0.0.0/0 Proxy0") || !strings.Contains(verb, "interface Proxy0 up") {
		t.Fatalf("типовой откат обязан снимать туннельный дефолт и поднимать Proxy0:\n%s", verb)
	}
	ndm := h14DefaultRevertScript("192.168.1.1", "", "")
	if !strings.Contains(ndm, "ip route 0.0.0.0/0 192.168.1.1") {
		t.Fatalf("ndm-форма литералов обязана присутствовать при отсутствии верба:\n%s", ndm)
	}
	bare := h14DefaultRevertScript("", "", "")
	if strings.Contains(bare, "ip route 0.0.0.0/0 1") {
		t.Fatalf("без литералов ndm-форма добавления дефолта не эмитится (destroy):\n%s", bare)
	}
	if !strings.Contains(bare, "KSN-REVERT-BEGIN") || !strings.Contains(bare, "KSN-REVERT-END") {
		t.Fatalf("revert-скрипт обязан нести маркерные границы:\n%s", bare)
	}
}

// TestH14_ISPLiteralsFromFacts — ISP-литералы из Ф0-фактов: туннельный дефолт
// литералов не даёт (И1), on-link даёт dev-форму, gw-форма — через IP.
func TestH14_ISPLiteralsFromFacts(t *testing.T) {
	// 192.168.1.1 в little-endian hex /proc/net/route = "0101a8c0"
	via, dev := h14ISPLiteralsFromFacts(ispGateFacts{defaults: []ispGateDefault{{dev: "Eth3", gwHex: "0101a8c0", metric: 700}}})
	if via != "192.168.1.1" || dev != "Eth3" {
		t.Fatalf("gw-форма обязана дать литералы ISP: via=%q dev=%q", via, dev)
	}
	via, dev = h14ISPLiteralsFromFacts(ispGateFacts{defaults: []ispGateDefault{{dev: "Eth3", gwHex: "00000000", metric: 700}}})
	if via != "" || dev != "Eth3" {
		t.Fatalf("on-link обязан дать только dev: via=%q dev=%q", via, dev)
	}
	via, dev = h14ISPLiteralsFromFacts(ispGateFacts{defaults: []ispGateDefault{{dev: "t2s0", gwHex: "00000000", metric: 1200}}})
	if via != "" || dev != "" {
		t.Fatalf("туннельный дефолт не база (И1) — литералов быть не должно: via=%q dev=%q", via, dev)
	}
}
