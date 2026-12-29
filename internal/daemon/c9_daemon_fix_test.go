package daemon

// c9_daemon_fix_test — фикс-волна каскада-Е колесо-5, нога C9-DAEMON
// (находки design P3-1/P3-2, quality P3-1/P3-2 колеса-5, дельта 5ceb2e3..0d135eb).
// Каждый контур — КРАСНЫЙ до кода задачи на 0d135eb (проверялось прогоном
// до фиксов; фейки моделируют СТАРОЕ поведение — красный поведенческий).
//
// P3-1 [design] quietRecheck-квартет: (а) stopping-гейт на входе fire не
// покрывает колбэк, начатый до сигнала: между гейтом и печатью вердикта —
// ndmc-пробы (секунды), remedy печаталась посреди shutdown; фикс — re-check
// d.stopping непосредственно перед каждой печатью-вердиктом. (б) re-arm в
// замыкании не был гейтован stopping — таймер вооружался после halt; фикс —
// гейт в arm-пути, инвариант «после quietRecheckHalt вооружение невозможно».
// (в) мёртвый bool quietRecheckHalt — осмыслен в gracefulRestore (лог-строка
// «таймер снят») + обещанная строка в шапку про Stop()==false = выстрел уже
// в полёте.
//
// P3-2 [design] v6KillApplicable: непустой stale-снимок перекрывал более
// свежую cfg-декларацию tunnel-биндинга — ось смешивала источник-факт и
// источник-намерения. Фикс — OR (fail-toward-applicable); пустой cfg не
// добавляет ложных срабатываний (ни одна ветка не срабатывает без данных).
//
// P3-2 [quality] ksParseRules: mark(i,1) безусловно у одно-значных опций —
// висячий хвост (`-p` без значения) помечался обработанным и не попадал в
// rs=; фикс — mark только внутри успеха val(), висячий опционный токен
// остаётся не-обработанным и течёт в resid.

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- P3-1(а,г): remedy не печатается, если stopping встал во время проб ----

// TestC9_QuietRecheck_StoppingDuringProbe_SuppressesRemedy — колбэк,
// начатый ДО stopping=true (гейт на входе пройден), обязан молчать, если
// сигнал пришёл во время ndmc-проб: вердикт печатается после собственного
// re-check d.stopping, а не по снимку входа. На незамазанном коде — remedy
// в логах shutdown (красный).
func TestC9_QuietRecheck_StoppingDuringProbe_SuppressesRemedy(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake.responses["show interface Proxy0"] = "state: down" // подтверждённая дыра: без re-check печатается
	// SIGTERM посреди пробы: stopping=true встаёт ПОСЛЕ входного гейта
	// quietRecheckFire и ДО logger-вызова — та самая ms/сек-гонка.
	base := d.ndmcFn
	var flips int32
	d.ndmcFn = func(cmd string) string {
		if strings.Contains(cmd, "Proxy0") && atomic.CompareAndSwapInt32(&flips, 0, 1) {
			d.stopping.Store(true)
		}
		return base(cmd)
	}
	var lines []string
	if got := d.quietRecheckFire(func(s string) { lines = append(lines, s) }); got != recheckSettled {
		t.Fatalf("fire во время останова = %v, хочу settled (вердикт не выносится, шум/перевзвод нет)", got)
	}
	if c := atomic.LoadInt32(&flips); c != 1 {
		t.Fatalf("precondition: проба не состоялась (flips=%d) — фейк не смоделировал in-flight выстрел", c)
	}
	if joined := strings.Join(lines, "\n"); strings.Contains(joined, "ГРОМКО") {
		t.Fatalf("remedy напечатана посреди shutdown — вердикт-печать без re-check stopping (design P3-1а): %q", joined)
	}
}

// ---- P3-1(б,в,г): после halt вооружение невозможно ----

// TestC9_QuietRecheck_ArmAfterHaltImpossible — инвариант, а не гонка:
// ни прямой arm (путь bootAutoup), ни arm-шов замыкания (путь re-arm при
// живом окне/unknown) НЕ вооружают таймер после quietRecheckHalt.
// Проверка поведенческая: висит ли ПОСЛЕ попытки live-pending таймер
// (Stop()==true = выстрел ещё возможен), а не по флагу stopping.
func TestC9_QuietRecheck_ArmAfterHaltImpossible(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	d.shRunFn = func(string) string { return "" }
	// живое окно (deploy.epoch): arm ДО остановки обязан вооружить таймер —
	// иначе все нижние ассерты тривиальны.
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	d.armQuietSkipRecheck(log)
	d.quietRecheckMu.Lock()
	armed := d.quietRecheck != nil
	d.quietRecheckMu.Unlock()
	if !armed {
		t.Fatal("precondition: armQuietSkipRecheck при живом окне не вооружил таймер")
	}
	d.gracefulRestore(log)
	mu.Lock()
	joined := strings.Join(lines, "\n")
	mu.Unlock()
	// (в): осмысленный возврат quietRecheckHalt — снятие pending-таймера
	// названо в shutdown-логе одной строкой.
	if c := strings.Count(joined, "таймер отложенной сверки"); c != 1 {
		t.Fatalf("gracefulRestore не озвучил снятие pending-таймера ровно одной строкой (found=%d): %q", c, joined)
	}
	// Инвариант (б): любая последующая попытка вооружения — no-op.
	d.armQuietSkipRecheck(log)      // путь bootAutoup после сигнала
	d.armQuietSkipRecheckAt(log, 1) // тот же шов, что re-arm в замыкании (attempt < max)
	d.quietRecheckMu.Lock()
	pending := d.quietRecheck != nil && d.quietRecheck.Stop()
	d.quietRecheckMu.Unlock()
	if pending {
		t.Fatal("после quietRecheckHalt таймер отложенной сверки снова вооружён: выстрел напечатает вердикт после shutdown-вербов (design P3-1б)")
	}
	mu.Lock()
	joined = strings.Join(lines, "\n")
	mu.Unlock()
	if strings.Contains(joined, selfStopE6RemedyLine()) {
		t.Fatalf("remedy-строка в shutdown-пути: %q", joined)
	}
}

// ---- P3-2: v6KillApplicable — OR факта и намерения ----

// TestC9_V6KillApplicable_StaleSnapshot_FailTowardApplicable — снимок без
// tunnel + cfg с tunnel-биндингом → v6-ось ПРИМЕНИМА (обязана): предикат
// больше не решает «последний резолв сильнее конфига» (ось смешивала
// источник-факт и источник-намерения). Поведенчески: при v4-зелёной и
// нечитаемой v6 observed НЕ подаёт scope-форму «v6 off/undeclared» и
// sig-unknown-имена включают KILLSWITCH6 РОВНО ОДИН раз (ложного удвоения
// нет). Обратный край: пустой cfg + снимок без tunnel — KN-норма цела
// (scope-форма, пустой список unknown-имён).
func TestC9_V6KillApplicable_StaleSnapshot_FailTowardApplicable(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{ip6Broken: true}
	d, _ := tunTickKS4Daemon(t, f, &hok, &wok)
	d.cfg.Policies.IPv6.Mode = model.IPv6Block
	sb := d.cfg.Policies.SegmentBindings["Home"]
	sb.IPv6 = model.IPv6Tunnel // намерение свежее снимка: сегмент переведён в tunnel после последнего резолва
	d.cfg.Policies.SegmentBindings["Home"] = sb
	d.tunKsSegs = []tunSegmentInput{{Name: "Guest", Iface: "Bridge2", IPv6: model.IPv6Block, CIDR4s: []string{"10.54.2.0/24"}}}
	d.tunKsSegsAt = d.entryNow()

	if !d.v6KillApplicable() {
		t.Fatal("stale-снимок без tunnel перекрыл cfg-декларацию tunnel: v6-гард выпал из применимости (design P3-2)")
	}
	green4 := ksFamilyBits{chainPresent: true, guardOK: true, jumpPos1: true, inputOK: true, fwdSeen: true}
	d.storeKsObserved(green4, ksFamilyBits{}, true, false, c4Kill())
	got := d.killSwitchObservedField(d.entryNow())
	if strings.Contains(got, "v6 off/undeclared") {
		t.Fatalf("observed подал scope-форму при декларированном cfg tunnel — не та ось (P3-2): %q", got)
	}
	if !strings.Contains(got, "unknown (проба не читается") {
		t.Fatalf("обязательная по cfg v6-семья не рапортуется unknown: %q", got)
	}
	if u := d.ksUnknownApplicable(true, false); u != ksChain6 {
		t.Fatalf("unknown-имена при cfg-tunnel: %q, хочу ровно %q без удвоения", u, ksChain6)
	}

	// обратный край: ПУСТОЙ cfg (mode не декларирован, биндингов нет) +
	// снимок без tunnel — семантика «обязан» не добавляет ложных срабатываний.
	d2, _ := tunTickKS4Daemon(t, f, &hok, &wok)
	d2.cfg.Policies.IPv6.Mode = ""
	d2.cfg.Policies.SegmentBindings = nil
	d2.tunKsSegs = []tunSegmentInput{{Name: "Guest", Iface: "Bridge2", IPv6: model.IPv6Block, CIDR4s: []string{"10.54.2.0/24"}}}
	d2.tunKsSegsAt = d2.entryNow()
	if d2.v6KillApplicable() {
		t.Fatal("пустой cfg сделал v6 вечно применимой (fail-toward-applicable ≠ KN-норма)")
	}
	d2.storeKsObserved(green4, ksFamilyBits{}, true, false, c4Kill())
	if got := d2.killSwitchObservedField(d2.entryNow()); !strings.Contains(got, "v6 off/undeclared") {
		t.Fatalf("KN-норма при пустом cfg потеряла scope-форму: %q", got)
	}
	if u := d2.ksUnknownApplicable(true, false); u != "" {
		t.Fatalf("пустой cfg вооружил unknown-имена (ложное срабатывание): %q", u)
	}
}

// ---- P3-2 [quality]: висячий хвост одно-значной опции обязан течь в rs= ----

// TestC9_KeyTamper_DanglingProto_Flagged — к guard-вербе дописан висячий
// `-p` без значения (iptables -S так НЕ печатает — тампер-сигнатура того же
// класса, что ResidualD/Dport/F). До фикса mark(i,1) выполнялся безусловно
// и опционный токен помечался «обработанным» — rs= молчал, верба читалась
// present. После — `-p` остаётся неразобранным и попадает в resid.
func TestC9_KeyTamper_DanglingProto_Flagged(t *testing.T) {
	listing := strings.Replace(c4NFTListing4("10.54.1.0/24"),
		"-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT -p", 1)
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg -j ACCEPT") {
		t.Fatalf("висячий -p в хвосте guard-вербы читается present — mark() не различает успех/провал val() (quality P3-2): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("гранула: подменена только guard-верба: %v", b.missing)
	}
	if b.good(c4Kill()) {
		t.Fatal("good()=true при висячем -p на guard-вербе")
	}
	// обратный край: легитимная печать с полным `-p tcp` остаётся чистой —
	// фикс не должен выдумывать resid там, где опция обработана целиком.
	b2 := killParseFamily(c4NFTListing4("10.54.1.0/24"), ksChain4, c4Kill(), true, want)
	if len(b2.missing) != 0 {
		t.Fatalf("нелегитимный drift на нетронутом листинге (mark-инвариант сломан): %v", b2.missing)
	}
}
