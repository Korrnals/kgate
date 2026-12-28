package daemon

// c1_obs_test — фикс-подсрез каскада-Е, нога C1 (наблюдаемость/корректность
// kill-обслуживания daemon). Находки колеса-1: quality F-1/F-2/F-3, security
// S3, design F-2, QA Q1/Q2/Q4/Q5/Q7. Каждый контур — КРАСНЫЙ до фикса
// (проверено TL по коду; фейк ksStateTables моделирует и СТАРУЮ форму пробы,
// чтобы красный был поведенческим, а не compile-only).
//
// F-1: combined-проба killProbeScript даёт ОДИН rc на две семьи. На KN-хосте
// без ip6tables (класс KN, IPv6 off) sh rc≠0 → sh() клеит ERR(...) на начало
// → вся проба «не читается» → downgradeKillChains обнуляет ghostStreak каждый
// тик (в4-призраки никогда не сносятся — РЕГРЕСС против поведения до волны),
// а maintainKillChains вечно loud-мычит и мутирует каждый тик (steady
// read-only сломан); симметрично v4-rc≠0 при живом v6 читается как ложный
// «absent». Фикс: per-family rc-маркеры; rc≠0 → unreadable(семья),
// rc=0+пусто → absent; ERR остаётся только транспорт-гейтом.
//
// F-2: good() сверяет структуру, не полноту: TCPMSS-клампы и DoS-лимиты вне
// предикатов → частичный снос читается зелёным (тихая MTU-дыра).
//
// S3: Contains-подстроки («-o utkg», «ksInputAccept», «-N KILLSWITCH4»)
// подделываются чужим -m comment текстом → observed врёт present / downgrade
// вентилирует несуществующих призраков.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- F-1 (a): downgrade — битый v6 НЕ обнуляет подтверждение v4-призрака ----

func TestC1_Downgrade_V6Broken_V4Ghost_ConfirmedTeardown(t *testing.T) {
	// KN-фикстура: ip6tables на хосте отсутствует (rc≠0 по своей семье),
	// v4-призраки tun-эпохи живы. Прежний код: ERR на всю пробу →
	// ghostStreak=0 каждый тик → снос никогда. Фикс: rc≠0 → unreadable(v6),
	// v4 подтверждается и сношен на тике ksGhostN.
	f := &ksStateTables{
		ip6Broken: true,
		chain4:    true,
		rules4:    []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"},
		in4:       true,
		fwd4:      []string{ksChain4},
	}
	e, logs := downgradeGhostEngine(t, f)
	for i := 1; i < ksGhostN; i++ {
		e.rebuild(logs.add)
		if n := f.count("-X KILLSWITCH4"); n != 0 {
			t.Fatalf("тик %d: снос без подтверждения (%d) — инвариант E1 сломан", i, n)
		}
	}
	e.rebuild(logs.add) // тик ksGhostN — подтверждено
	if n := f.count("-X KILLSWITCH4"); n != 1 {
		t.Fatalf("v6-не читаема → снос v4-призраков заблокирован навсегда (F-1, регресс сноса): прогонов %d, хочу 1: %v", n, logs.lines)
	}
	if !logs.has("сняты") {
		t.Fatalf("нет строки подтверждённого сноса: %v", logs.lines)
	}
	// честность вердикта: нечитаемая семья НЕ рапортуется снесённой
	if !logs.has("не проверяемы") {
		t.Errorf("v6-семья не озвучена как непроверенная (readable-scope вердикт): %v", logs.lines)
	}
}

// ---- F-1 (б): maintain — битый v6 не ломает steady read-only ----

func TestC1_Maintain_V6Broken_V4Green_SteadyNoMutation(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{ip6Broken: true}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // install-тик: v4 закладывается, v6 честно FAIL'ит
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	for _, s := range f.since(mark) {
		if strings.Contains(s, "-A KILLSWITCH4") || strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-I INPUT 1 -i utkg") {
			t.Fatalf("steady штормит мутациями: нечитаемая v6 читается как снос всей пробы (F-1): %s", firstLine(s))
		}
	}
	if c := logs.count("снос/дрейф"); c != 0 {
		t.Errorf("вечная loud-строка на KN-хосте с IPv6-off: %v", logs.lines)
	}
	got := d.killSwitchObservedField(d.entryNow())
	// C4 (design F-7) переписал KN-ожидание этого контура: при нечитаемой v6
	// с НЕдекларированной v6-осью семья вне применимости — статус подаёт
	// аддитивную present-форму со scope вместо вечного unknown (гард зелёный
	// в применимой области), а sig-unknown warn-once на каждый бут снят.
	// Tunnel-mode остаётся честным unknown — пин в
	// TestC4_Observed_KNIPv6Off_ScopePresent (c4_daemon_fix_test.go).
	if !strings.HasPrefix(got, "present") || !strings.Contains(got, "v6 off/undeclared") {
		t.Errorf("v4-зелёная + v6-неприменима: хочу present со scope (F-7), got %q", got)
	}
	if strings.Contains(got, "drift") {
		t.Errorf("v6-не читаема — не drift: %q", got)
	}
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 0 {
		t.Errorf("sig-unknown на неприменимой v6 — warn-storm вернулась (F-7): %v", logs.lines)
	}
	// badSince не двигается неизвестной пробой (F-3 тот же корень)
	if bs := oldestBadSince(d.ksBadSince4, d.ksBadSince6); !bs.IsZero() {
		t.Errorf("badSince сдвинут нечитаемой пробой: %v", bs)
	}
}

func TestC1_Maintain_V6Broken_SecondWipeAlsoLoud(t *testing.T) {
	// no-silent-teardown на KN-хосте: закрытие ЧИТАЕМОЙ части эпизода обязано
	// пере-вооружать sig-строку, даже если вторая семья нечитаема всегда
	// (иначе первый же снос v4 после install оглушает демон навсегда).
	hok, wok := true, true
	f := &ksStateTables{ip6Broken: true}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // install (v4 зелёный пост-факт, v6 unknown)
	f.wipeV4()
	d.tunTick(logs.add) // дрейф v4 — громко + ремонт того же тика
	if c := logs.count("снос/дрейф"); c != 1 {
		t.Fatalf("первый снос v4 озвучен %d раз(а), хочу 1: %v", c, logs.lines)
	}
	f.wipeV4()
	logs.lines = nil
	d.tunTick(logs.add)
	if c := logs.count("снос/дрейф"); c != 1 {
		t.Fatalf("второй снос v4 на KN-хосте молчит (залипший sig при нечитаемой v6): %v", logs.lines)
	}
}

func TestC1_Maintain_V4Broken_V6Green_NoFalseAbsent(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{ip4Broken: true, chain6: true, fwd6: []string{ksChain6}, in6: true,
		rules6: []string{"-A KILLSWITCH6 -o utkg -j TCPMSS --clamp-mss-to-pmtu"}}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // install: v6 закладывается, v4 FAIL'ит
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	for _, s := range f.since(mark) {
		if strings.Contains(s, "-A KILLSWITCH6 ") || strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH6") {
			t.Fatalf("v4-rc≠0 влечёт мутационный шторм по живой v6 (ложный absent, F-1 в): %s", firstLine(s))
		}
	}
	got := d.killSwitchObservedField(d.entryNow())
	if strings.Contains(got, ksChain4+"=absent") {
		t.Errorf("v4-бинарь не читается — вердикт absent ложный (нечто не равно снос): %q", got)
	}
	if !strings.Contains(got, ksChain6+"=present") {
		t.Errorf("v6-факт present потерян: %q", got)
	}
}

// ---- Q5: полная нечитаемость пробы — подтверждение СБРАСЫВАЕТСЯ (латч),
// снос на unreadable-тике не идёт; восстановление считает заново ----

func TestC1_Downgrade_FullUnreadable_ConfirmResetsNoTeardown(t *testing.T) {
	f := &ksStateTables{
		chain4: true,
		rules4: []string{"-A KILLSWITCH4 -o utkg -j TCPMSS --clamp-mss-to-pmtu"},
		in4:    true,
	}
	e, logs := downgradeGhostEngine(t, f)
	e.rebuild(logs.add) // тик 1 — подтверждение 1/3
	e.rebuild(logs.add) // тик 2 — подтверждение 2/3
	f.mu.Lock()
	f.transportDead = true
	f.mu.Unlock()
	e.rebuild(logs.add) // тик 3 «подтверждающий» — проба не читается: снос нельзя
	f.mu.Lock()
	f.transportDead = false
	f.mu.Unlock()
	if n := f.count("-X KILLSWITCH4"); n != 0 {
		t.Fatalf("разрушающий снос на нечитаемом тике: %d", n)
	}
	// после нечитаемого тика streak обнулён — нужны заново ksGhostN тиков
	e.rebuild(logs.add)
	e.rebuild(logs.add)
	if n := f.count("-X KILLSWITCH4"); n != 0 {
		t.Fatalf("нечитаемый тик НЕ сбросил подтверждение (снос на 2+восстановление): %d", n)
	}
	e.rebuild(logs.add)
	if n := f.count("-X KILLSWITCH4"); n != 1 {
		t.Fatalf("после трёх свежих подтверждений сноса нет (%d): %v", n, logs.lines)
	}
}

// ---- F-2: частичный снос clamp-верба обязан быть loud drift + ремонт ----

func TestC1_Maintain_ClampWipe_LoudMissingAndRepair(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // install
	d.tunTick(logs.add) // steady — read-only
	// внешний частичный снос: обе TCPMSS-клампы сняты, структура цела
	// (цепочка/джуп/INPUT-accept на месте) → прежний good() = зелёный
	f.mu.Lock()
	kept := f.rules4[:0]
	for _, r := range f.rules4 {
		if !strings.Contains(r, "TCPMSS") {
			kept = append(kept, r)
		}
	}
	f.rules4 = kept
	f.mu.Unlock()
	mark := f.mark()
	logs.lines = nil
	d.tunTick(logs.add)
	if !logs.has("KILLSWITCH4") || !logs.has("missing") {
		t.Errorf("частичный снос clamp'ов молчит (F-2: структура ≠ полнота — MTU-дыра без строки): %v", logs.lines)
	}
	if n := scriptedSince(f.since(mark), "-A KILLSWITCH4"); n == 0 {
		t.Errorf("drift не починен apply того же тика")
	}
	f.mu.Lock()
	clamps := 0
	for _, r := range f.rules4 {
		if strings.Contains(r, "TCPMSS") {
			clamps++
		}
	}
	f.mu.Unlock()
	if clamps != 2 {
		t.Errorf("клампов после ремонта %d, хочу 2: %v", clamps, logs.lines)
	}
	// следующий тик — эпизод закрыт, тишина
	logs.lines = nil
	d.tunTick(logs.add)
	if len(logs.lines) != 0 {
		t.Errorf("после починки steady штормит: %v", logs.lines)
	}
}

// ---- S3: comment-маска не подделывает ни observed, ни призраков ----

func TestC1_Maintain_CommentMaskGuardSpoof_FlaggedNotGreen(t *testing.T) {
	// Живых правил гарда НЕТ; в чужих правилах текст «-o utkg -j ACCEPT» /
	// «-i utkg -j ACCEPT» сидит внутри -m comment. Прежний Contains-парсер
	// рапортовал present; observed обязан врать перестать.
	hok, wok := true, true
	f := &ksStateTables{spoofGuard: true}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	got := d.killSwitchObservedField(d.entryNow())
	if strings.Contains(got, ksChain4+"=present") {
		t.Errorf("comment-маска подделала observed=present (S3): %q", got)
	}
	if !strings.Contains(got, "drift") {
		t.Errorf("поддельный гард должен читаться drift(guard/INPUT/missing), не зелёным: %q", got)
	}
	_ = logs
}

func TestC1_Downgrade_CommentMaskGhost_NoTeardown(t *testing.T) {
	// Цепочки/INPUT-accept на самом деле НЕТ — текст «-N KILLSWITCH4» и
	// «-A INPUT -i utkg -j ACCEPT» живёт в чужом -m comment. Прежний
	// Contains killGhostClasses видел призраков и после подтверждения шёл
	// их «сносить» (разрушающие вербы по фантому + вечная loud-строка).
	f := &ksStateTables{spoofGhost: true}
	e, logs := downgradeGhostEngine(t, f)
	for i := 0; i < ksGhostN+1; i++ {
		e.rebuild(logs.add)
	}
	if n := f.count("-X KILLSWITCH4"); n != 0 {
		t.Fatalf("снос ПРИДУМАННЫХ призраков (comment-подделка, S3): прогонов %d: %v", n, logs.lines)
	}
	if logs.has("kill-призраки") {
		t.Errorf("comment-текст раздул ghost-детект: %v", logs.lines)
	}
}

// ---- F-3: unknown-форма поля, badSince не двигается неизвестным ----

func TestC1_ObservedField_UnknownFromGood_NoBadSinceAdvance(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // зелёный факт
	if bs := oldestBadSince(d.ksBadSince4, d.ksBadSince6); !bs.IsZero() {
		t.Fatalf("precondition: badSince обязан быть нулевым: %v", bs)
	}
	f.mu.Lock()
	f.transportDead = true
	f.mu.Unlock()
	d.tunTick(logs.add) // проба не читается — НЕ «снос/дрейф»
	if bs := oldestBadSince(d.ksBadSince4, d.ksBadSince6); !bs.IsZero() {
		t.Errorf("storeKsObserved двинул badSince на нечитаемой пробе (F-3): %v", bs)
	}
	got := d.killSwitchObservedField(d.entryNow())
	if strings.Contains(got, "снос/дрейф") {
		t.Errorf("неизвестная проба подана как снос/дрейф (F-3): %q", got)
	}
	if !strings.Contains(got, "unknown (проба не читается") {
		t.Errorf("нет unknown-формы поля: %q", got)
	}
	f.mu.Lock()
	f.transportDead = false
	f.mu.Unlock()
	d.tunTick(logs.add)
	if got := d.killSwitchObservedField(d.entryNow()); !strings.HasPrefix(got, "present") {
		t.Errorf("после выздоровления — present: %q", got)
	}
}

// ---- design F-2: self-made рестарты взводят окно прогрева ----

func TestC1_Recycle_ArmsWarmupWindow(t *testing.T) {
	h := newCoalesceDaemon(t)
	if h.d.engineWarmAt(time.Now()) {
		t.Fatal("precondition: окно прогрева должно быть НЕ взведено")
	}
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if !h.d.engineWarmAt(time.Now()) {
		t.Fatal("recycle (штатная пересборка движка) не взвёл окно прогрева — dnsFO/ruGO ложно «не прогрет» после рестарта (design F-2)")
	}
}

func TestC1_FailedRecycle_DoesNotArmWindow(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.reconfigRestartFn = func() error {
		return errors.New("recycle не подтверждён (фикстура)")
	}
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if h.d.engineWarmAt(time.Now()) {
		t.Error("окно прогрева взведено на НЕподтверждённом recycle — спавна не было")
	}
}

func TestC1_EngineSpawnHook_ArmsWarmupWindow(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{}
	cfg.Daemon.SingBoxBin = "/bin/sleep" // спавн успешен, аргенты битые — мгновенно умрёт
	cfg.Daemon.SingBoxConfig = filepath.Join(dir, "config.json")
	d := New(cfg)
	d.markEngineStart(time.Time{}) // «boot давно» — как после живого аптайма
	p := d.mgr.procs[0]
	p.pidfile = filepath.Join(dir, "kgate-singbox.pid")
	p.logfile = filepath.Join(dir, "singbox.log")
	d.mgr.ensure()
	if !d.engineWarmAt(time.Now()) {
		t.Fatal("crash-spawn (ensure → start) не взвёл окно прогрева (design F-2: тот же stale кормит и adoption-гейт)")
	}
}

func TestC1_DNSFO_NoFlapAfterRecycle(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	logs := &logcap{}
	m := &dnsFailoverMonitor{
		logger:  logs.add,
		stopCh:  make(chan struct{}),
		warmFn:  h.d.engineWarm,
		probeFn: func() bool { return false },
	}
	for i := 0; i < dnsFOFailThreshold; i++ {
		m.probeRound()
	}
	if m.onState() {
		t.Fatal("dnsFO всхолмил после штатного recycle: окно прогрева не взведено (design F-2)")
	}
}

// ---- QA Q1: JSON-поверхность kill_switch_observed (per-field пин) ----

func TestC1_KillSwitchObserved_JSONPin(t *testing.T) {
	// ключ существует, значение проезжает как есть, позиция — в ХВОСТЕ
	// структуры (совместимость-канон, как RelayGuard)
	for _, v := range []string{
		"unknown (первый tun-тик не был)",
		"present (сверка 4s назад)",
		"KILLSWITCH4=absent KILLSWITCH6=present — снос/дрейф 12s, сверка 2s назад",
		"KILLSWITCH4=present KILLSWITCH6=unreadable — unknown (проба не читается, последний факт 7s назад)",
	} {
		b, err := json.Marshal(Status{KillSwitchObserved: v})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"kill_switch_observed":`) {
			t.Fatalf("json-ключ kill_switch_observed потерян: %s", b)
		}
		if !strings.Contains(string(b), `"`+v+`"`) {
			t.Fatalf("значение словаря исказилось: %s", b)
		}
		if !strings.HasSuffix(string(b), `"kill_switch_observed":"`+v+`"}`) {
			t.Fatalf("ключ обязан быть в хвосте структуры (аддитивность): %s", b)
		}
	}
	// легаси (tun.segments пуст → поле "") — ключ ОТСУТСТВУЕТ бит-в-бит
	// (omission пре-волновой структуры не трогается)
	b, err := json.Marshal(Status{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "kill_switch_observed") {
		t.Fatalf("легаси-omission сломан: %s", b)
	}
}

// ---- QA Q2: race-hammer окна прогрева (под -race) ----

func TestC1_Warmup_RaceHammer(t *testing.T) {
	// Временных ассертов нет сознательно: пин — отсутствие data race между
	// писателем штампа (markEngineStart) и читателями (engineWarmAt/
	// engineWarm + реальные probeRound-горуты мониторов на том же шве).
	d := &Daemon{}
	stop := make(chan struct{})
	// Реальные мониторы — по горутине на монитор (прод-топология: у каждого
	// монитора свой цикл), читатели/писатели штампа — свои горутины.
	dns := &dnsFailoverMonitor{
		logger:  func(string) {},
		stopCh:  stop,
		warmFn:  d.engineWarm,
		probeFn: func() bool { return true },
	}
	ru := &ruFailoverMonitor{
		logger:   func(string) {},
		stopCh:   stop,
		warmFn:   d.engineWarm,
		dialFn:   func(string, time.Duration) error { return nil },
		healthFn: func() bool { return true },
		rerender: func() {},
	}
	var wDone, mDone sync.WaitGroup
	for i := 0; i < 6; i++ {
		wDone.Add(1)
		go func() {
			defer wDone.Done()
			for j := 0; j < 150; j++ {
				d.markEngineStart(time.Now())
				_ = d.engineWarmAt(time.Now())
				_ = d.engineWarm()
			}
		}()
	}
	for _, round := range []func(){dns.probeRound, ru.probeRound} {
		mDone.Add(1)
		go func(round func()) {
			defer mDone.Done()
			for {
				select {
				case <-stop:
					return
				default:
					round()
				}
			}
		}(round)
	}
	// писатели конечны; мониторы гасятся после них — без временных ассертов
	wDone.Wait()
	close(stop)
	mDone.Wait()
}

// ---- QA Q4: составной TOCTOU-контур self-stop — «любой угон финально громкий» ----

func TestC1_SelfStop_TOCTOU_TickBeforeStamp_TheftEndsLoud(t *testing.T) {
	// Цепочка: тик попал в зазор ДО штампа (окна нет — adoption легитимен) →
	// intent угнан down; штамп появляется (медленный S99/легаси-бинарь),
	// демон рестартует → remedy обязан ГРОМКНУТЬ: угон не финален.
	// Прод-логику не менять (mtime/окно — территория C2) — это лок-тест.
	d, _, _ := flapAdoptionFixture(t)
	d.flapSelfHeal(func(string) {}) // штампа нет — прежний путь принимает down
	raw, err := os.ReadFile(d.intentPath)
	if err != nil || !strings.Contains(string(raw), "down") {
		t.Fatalf("precondition: без окна adoption обязан угнать intent (документированное поведение): %q (%v)", raw, err)
	}
	writeSelfStopStamp(t, d, time.Second) // штамп дописан ПОСЛЕ угона
	d.consumeSelfStopAtBoot(func(string) {})
	d.waitPortFn = func(string, time.Duration) bool { return true }
	d.cfg.Daemon.AutoupDelay = "1ms" // remedy-ветка немедленная (sleep 25s — пред-гейт подъёма, не ассерт)
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "ГРОМКО") || !strings.Contains(joined, "kgate toggle on") {
		t.Fatalf("угон стал финальным (тихий пропуск при живом штампе — P1-семья KN-F1): %v", lines)
	}
}

// ---- QA Q8: ksGhostN — прод-константа; фикс-шейп пин (по образцу
// TestStandbyVerify_FixedShapes: изменение значения требует осознанной
// правки пина, а не тихого разъезда теста и прод-числа) ----

func TestC1_GhostConfirm_FixedShape(t *testing.T) {
	if ksGhostN != ksGhostConfirmTicks {
		t.Fatalf("тест-алиас %d != прод %d (дублирование вернулось)", ksGhostN, ksGhostConfirmTicks)
	}
	if ksGhostConfirmTicks != 3 {
		t.Fatalf("ksGhostConfirmTicks=%d — значение 3 (поле 28.12: подряд три подтверждения, транзиент не легитимизирует разрушение) изменено; обнови пин осознанно", ksGhostConfirmTicks)
	}
}

// ---- QA Q6: relation-пин ритма entry-кольца vs окно прогрева (по образцу
// TestStandbyVerify_FixedShapes). E5 не гейтит entry-кольцо прогревом на
// предпосылке «цикл кольца сам не раньше окна доходит до свитча»:
// интервал×порог + cooldown ≥ engineWarmupGrace. ----

func TestC1_EntryRingCadence_CoversWarmupGrace(t *testing.T) {
	cycle := time.Duration(entryProbeEveryTicks)*supervisorTickDefault*time.Duration(entryFailThreshold) + entrySwitchCooldown
	if cycle < engineWarmupGrace {
		t.Fatalf("entry-кольцо (%v: %dт×%v×порог %d + cooldown %v) доходит до свитча раньше окна прогрева %v — предпосылка «кольцо не гейтится» сломана, требуется явный warmup-гейт кольца",
			cycle, entryProbeEveryTicks, supervisorTickDefault, entryFailThreshold, entrySwitchCooldown, engineWarmupGrace)
	}
}

// ---- F-3: тик-база статусных строк из КОНФИГУРАЦИИ (C4: N5 + design F-5) ----

// Переделан из TestC1_TickBase_FromConstant: живой тикер Run живёт на
// cfg.Daemon.Interval (model.Dur с фолбэком supervisorTickDefault), ETA
// статусной строки обязан выводиться из ЭФФЕКТИВНОГО интервала, а не из
// константного произведения ×15 (иначе при interval=60s строка врёт в 4 раза).
func TestC1_TickBase_FromConfigInterval(t *testing.T) {
	if supervisorTickDefault != 15*time.Second {
		t.Fatalf("supervisorTickDefault=%v (Run-тиккер живёт на дефолте 15с)", supervisorTickDefault)
	}
	cfg := &model.Config{}
	cfg.Tun.EntryFailover = []string{"hy2-a", "hy2-b"}
	d := &Daemon{cfg: cfg}
	if got := d.entryProbeETASeconds(); got != entryProbeEveryTicks*15 {
		t.Fatalf("entryProbeETASeconds=%d, хочу %d (недекларированный interval = дефолт %v)", got, entryProbeEveryTicks*int(supervisorTickDefault/time.Second), supervisorTickDefault)
	}
	got := d.failoverStatusField()
	if !strings.Contains(got, "~"+strconv.Itoa(entryProbeEveryTicks*int(supervisorTickDefault/time.Second))+"s)") {
		t.Errorf("pending-строка не выведена из тик-базы: %q", got)
	}
	// эффективный интервал из конфига (тот же шов, что у Run-тиккера)
	d60 := &Daemon{cfg: cfg}
	d60.cfg.Daemon.Interval = "60s"
	if got := d60.entryProbeETASeconds(); got != entryProbeEveryTicks*60 {
		t.Fatalf("entryProbeETASeconds при interval=60s: %d, хочу %d (N5/F-5)", got, entryProbeEveryTicks*60)
	}
	if got := d60.failoverStatusField(); !strings.Contains(got, "~"+fmt.Sprint(entryProbeEveryTicks*60)+"s)") {
		t.Errorf("pending-строка не следует cfg.Daemon.Interval: %q", got)
	}
}

// ---- F-1 unit: классификация секций combined-пробы ----

func TestC1_KillProbeFamilies_PerFamilyClassification(t *testing.T) {
	// транспорт мёртв → обе семьи нечитаемы
	if _, _, ok4, ok6 := killProbeFamilies("ERR(sh timeout 5s): мусор"); ok4 || ok6 {
		t.Error("ERR-префикс не прочитан как транспортный unknown")
	}
	// нет разделителя → нечитается всё
	if _, _, ok4, ok6 := killProbeFamilies("-N KILLSWITCH4\n"); ok4 || ok6 {
		t.Error("секция без KS-SPLIT — нечитается всё")
	}
	// v6 rc≠0 → v4 читается, v6 unreadable (не «пусто»)
	out4 := "-N KILLSWITCH4\n-A KILLSWITCH4 -o utkg -j ACCEPT\nKGFAM4-RC:0\n" + ksProbeSplitMark + "\nKGFAM6-RC:127\n"
	f4, f6, ok4, ok6 := killProbeFamilies(out4)
	if !ok4 || ok6 || f6 != "" {
		t.Fatalf("v6 rc=127: ok4=%v ok6=%v f6=%q", ok4, ok6, f6)
	}
	if !strings.Contains(f4, "-N KILLSWITCH4") || strings.Contains(f4, "KGFAM4-RC") {
		t.Errorf("rc-маркер не изнят из v4-листинга: %q", f4)
	}
	// rc=0 + пусто → читаемое «пусто» (absent — не unknown)
	_, _, ok4, ok6 = killProbeFamilies("KGFAM4-RC:0\n" + ksProbeSplitMark + "\n-A INPUT -i utkg -j ACCEPT\nKGFAM6-RC:0")
	if !ok4 {
		t.Fatal("rc=0+пусто обязан читаться (absent — факт, не unknown)")
	}
	// маркер потерян (обрыв вывода) — семья нечитаема
	if _, _, _, ok6 := killProbeFamilies(ksProbeSplitMark + "\nобрезок"); ok6 {
		t.Error("v6 без rc-маркера — нечитаема")
	}
}

// ---- S3 unit: разбор полями, не подстроками ----

func TestC1_KillParseFamily_FieldsNotContains(t *testing.T) {
	// comment-маски: тексты гарда/приёма внутри --comment, реальных полей нет
	spoof := strings.Join([]string{
		"-N KILLSWITCH4",
		`-A KILLSWITCH4 -m comment --comment "-o utkg -j ACCEPT" -p tcp -j DROP`,
		"-A FORWARD -j KILLSWITCH4",
		`-A INPUT -m comment --comment "-i utkg -j ACCEPT" -p udp -j DROP`,
	}, "\n")
	b := killParseFamily(spoof, ksChain4, ksKill{}, false, "")
	if b.guardOK || b.inputOK {
		t.Fatalf("comment-маска подделала поля (S3): guard=%v input=%v", b.guardOK, b.inputOK)
	}
	if b.good(ksKill{}) {
		t.Error("поддельный листинг good=true")
	}
	// настоящие поля читаются
	real := "-N KILLSWITCH4\n-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT\n-A FORWARD -j KILLSWITCH4\n-A INPUT -i utkg -j ACCEPT\n"
	r := killParseFamily(real, ksChain4, ksKill{}, false, "")
	if !r.chainPresent || !r.guardOK || !r.inputOK || !r.jumpPos1 || !r.good(ksKill{}) {
		t.Fatalf("настоящие поля не распознаны: %+v", r)
	}
	// kill-REJECT: маска «-o eth3» не считается, отдельное поле — считается
	maskKill := "-N KILLSWITCH4\n-A KILLSWITCH4 -m comment --comment \"kill -o eth3 \" -p tcp -j REJECT --reject-with icmp-host-prohibited\n-A INPUT -i utkg -j ACCEPT\n-A FORWARD -j KILLSWITCH4\n"
	mk := killParseFamily(maskKill, ksChain4, ksKill{Wan: "eth3"}, true, "")
	if mk.killOK {
		t.Fatal("kill-REJECT подделан comment-маской")
	}
	realKill := "-N KILLSWITCH4\n-A KILLSWITCH4 -s 10.54.1.0/24 -o eth3 -m mark ! --mark 0x7000000 -j REJECT --reject-with icmp-host-prohibited\n-A INPUT -i utkg -j ACCEPT\n-A FORWARD -j KILLSWITCH4\n"
	if !killParseFamily(realKill, ksChain4, ksKill{Wan: "eth3"}, true, "").killOK {
		t.Fatal("настоящий kill-REJECT не распознан")
	}
}

func TestC1_GhostClasses_FieldsNotContains(t *testing.T) {
	// текст призрака в чужом комментарии — не призрак
	spoof := `-A SBRAW -m comment --comment "was: -N KILLSWITCH4 + -A INPUT -i utkg -j ACCEPT" -j RETURN`
	if g := killGhostClasses(spoof, spoof, true, true); len(g) != 0 {
		t.Fatalf("comment-текст породил призраков: %v", g)
	}
	// настоящий призрак виден; нечитаемая семья не рапортуется ни как призрак,
	// ни как чисто
	g := killGhostClasses("-N KILLSWITCH4\n-A INPUT -i utkg -j ACCEPT\n", "", true, false)
	if len(g) != 2 || g[0] != ksChain4 || g[1] != "INPUT-accept v4" {
		t.Fatalf("читаемые классы не собраны: %v", g)
	}
	if g := killGhostClasses("-N KILLSWITCH4\n", "", false, true); len(g) != 0 {
		t.Fatalf("нечитаемая v4 вошла в детект: %v", g)
	}
}

// ---- F-2 unit: set-сверка desired-вербов против листинга ----

func TestC1_KillParseFamily_ContentCompleteness(t *testing.T) {
	segs := []tunSegmentInput{{Name: "Home", CIDR4s: []string{"10.54.1.0/24"}}}
	want := killswitchScript4(segs, ksKill{}, true) // backup-килл без WAN — набор clamp/лимитов
	desired := ksDesiredRules(want, ksChain4)
	if len(desired) == 0 {
		t.Fatal("desired-вербы не извлечены из скрипта")
	}
	var keep, all []string
	for _, r := range desired {
		all = append(all, r.norm)
		if !strings.Contains(r.norm, "TCPMSS") {
			keep = append(keep, r.norm)
		}
	}
	if len(keep) == len(all) {
		t.Fatal("фикстура: clamp-вербов нет")
	}
	// полный листинг → missing пуст
	if b := killParseFamily(strings.Join(append([]string{"-N KILLSWITCH4"}, all...), "\n"), ksChain4, ksKill{}, false, want); len(b.missing) != 0 {
		t.Fatalf("полный листинг дал missing: %v", b.missing)
	}
	// снос clamp-строк → drift(missing[...]) + good=false (F-2)
	listing := strings.Join(append([]string{"-N KILLSWITCH4"}, keep...), "\n")
	b := killParseFamily(listing, ksChain4, ksKill{}, false, want)
	if len(b.missing) != 2 {
		t.Fatalf("missing=%v, хочу обе TCPMSS-строки", b.missing)
	}
	if b.good(ksKill{}) {
		t.Error("частичный снос зелёный (структура ≠ полнота)")
	}
	if v := b.verdict(ksChain4, ksKill{}); !strings.Contains(v, "missing[") || !strings.Contains(v, "TCPMSS") {
		t.Errorf("verdict не называет отсутствующие вербы: %q", v)
	}
}
