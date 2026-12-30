package daemon

// ks_watch_test — приёмка KGATE/P33 (волна G, нога B; design-note — шапка
// ks_watch.go). Фикстурный контур — stateful-фейк iptables из
// ks4_teardown_test.go (прецедент моков iptables/ndmc):
//
//	W1 plant «ndm-пересборка» (полный снос v4 из живого состояния) →
//	   вотчер чинит ≤1с ПО ФАКТИЧЕСКОЙ ЗАДЕРЖКЕ (wall-time реального
//	   горутинного контура с прод-дефолтами лестницы; ассерт на замере,
//	   не sleep-гейт), v6-нога без надобности не трогается, loud-строка
//	   «вне тика» есть;
//	W2 plant «закрытие деплой-окна при мёртвых цепях» → внутри окна вотчер
//	   нем (взаимное исключение живое: ноль вербов), на переходе
//	   живое→закрыто — немедленный sweep + loud-вердикт + отражение в
//	   kill_switch_observed; закрытие при ЗЕЛЁНЫХ цепях тоже даёт вердикт
//	   («независимо от обнаружения») без мутаций;
//	W3 hybrid-нагрузка: в штатном стабильном поле — ровно одна проба за
//	   цикл, ноль мутаций, ноль строк; лестница деградирует к тик-ритму;
//	   событие сбрасывает на быстрый шаг; отсутствие дельты не чинит и не
//	   спамит;
//	W4 латч unknown: нечитаемый транспорт — ноль мутирующих вербов,
//	   деградация после потолка, выздоровление с планкой чинит снос;
//	W5 легаси/stopping гейты (байт-в-байт для tun-секции вне декларации,
//	   ноль вербов после сигнала).

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// watchFixtureDaemon — tunTickKS4Daemon + герметичный каталог штампов
// (intentPath → windowStateDir, чтобы deployInFlight не читал /opt на
// машине запуска).
func watchFixtureDaemon(t *testing.T, f *ksStateTables, hotspotOK *bool, wanOK *bool) (*Daemon, *logcap) {
	t.Helper()
	d, logs := tunTickKS4Daemon(t, f, hotspotOK, wanOK)
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	return d, logs
}

func isProbeScript(s string) bool {
	return strings.Contains(s, "-t filter -S") && strings.Contains(s, ksProbeSplitMark)
}

func mutatingSince(scripts []string) []string {
	var m []string
	for _, s := range scripts {
		if isProbeScript(s) {
			continue
		}
		if strings.Contains(s, "-N KILLSWITCH") || strings.Contains(s, "-A KILLSWITCH") ||
			strings.Contains(s, "-I FORWARD 1 -j KILLSWITCH") || strings.Contains(s, "-I INPUT 1 -i utkg") {
			m = append(m, firstLine(s))
		}
	}
	return m
}

// W1 — plant «ndm-пересборка» через ЖИВОЙ контур вотчера: прод-дефолты
// лестницы (fast=400мс), реальные таймеры, замер фактической задержки
// plant→ремонт с запасом на CI-джиттер (цель ≤1с; ассерт на измерении).
func TestKsWatch_NdmRebuildRepairedSubSecond(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := watchFixtureDaemon(t, f, &hok, &wok)
	d.tunTick(logs.add) // apply + снимок сегментов + baseline-готовность

	d.ksWatchStart(logs.add)
	defer d.ksWatchStop()

	// ждём baseline — первую пробу вотчера ПОСЛЕ start (stopping гейт
	// исключаем: цикл ставит ksWatchWant под tickMu, читаем только
	// через мьютекс фикстуры, чтобы не гонять с горутинным контуром):
	// иначе замер включит ожидание первого цикла
	found := false
	seen := f.mark()
	for i := 0; i < 1200 && !found; i++ {
		for _, s := range f.since(seen) {
			if isProbeScript(s) {
				found = true
				break
			}
		}
		if !found {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !found {
		t.Fatal("вотчер не выполнил ни одной пробы после старта (контур не жив?)")
	}

	mark := f.mark()
	t0 := time.Now()
	f.wipeV4() // plant: ndm-пересборка v4-фильтра (цепочка+джуп+INPUT в ноль)

	var latency time.Duration
	repaired := false
	watchDeadline := t0.Add(5 * time.Second)
	for time.Now().Before(watchDeadline) && !repaired {
		if scriptedSince(f.since(mark), "-N KILLSWITCH4") > 0 {
			latency = time.Since(t0)
			repaired = true
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !repaired {
		t.Fatalf("plant-снос не починен вотчером за 5с (ремонт не наступил вовсе): scripts-since-plant=%d", len(f.since(mark)))
	}
	t.Logf("P33 plant-снос: фактическая задержка детект+ремонт = %v (быстрый шаг лестницы %v, цель ≤1s)", latency, ksWatchLadder[0])
	if latency > time.Second {
		t.Errorf("задержка детект+ремонт %v > цели ≤1с (быстрый шаг лестницы %v)", latency, ksWatchLadder[0])
	}
	f.mu.Lock()
	chain4, fwd4, in4, chain6 := f.chain4, append([]string(nil), f.fwd4...), f.in4, f.chain6
	f.mu.Unlock()
	if !chain4 || len(fwd4) == 0 || fwd4[0] != ksChain4 || !in4 {
		t.Errorf("v4-гард не восстановлен свипом: chain=%v fwd=%v input=%v", chain4, fwd4, in4)
	}
	if !chain6 {
		t.Error("v6-цепочка пострадала при v4-only сносе (асимметрия поля нарушена)")
	}
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH6"); n != 0 {
		t.Errorf("v6 перезаложена без надобности (%d прогонов) — scoped apply нарушен", n)
	}
	if !logs.has("вне тика") {
		t.Error("внеочередной ремонт не озвучен loud-строкой вотчера")
	}
	if !logs.has("снос") {
		t.Error("каноническая sig-строка свёрки не прошла (ремонт должен идти существующим контуром)")
	}
}

// W2 — закрытие деплой-окна при мёртвых цепях: внутри окна вотчер нем,
// на закрытии — немедленный sweep + ГРОМКИЙ вердикт + статус-отражение;
// закрытие при зелёных — вердикт без мутаций («независимо от обнаружения»).
func TestKsWatch_WindowClosedForcesSweep(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := watchFixtureDaemon(t, f, &hok, &wok)
	epoch := d.deployEpochPath()
	base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)

	d.tunTick(logs.add)
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchBaseline {
		t.Fatalf("первый цикл: исход %v, хочу baseline", o)
	}

	// окно открыто (CLI-deploy пишет штамп): plant сноса ВНУТРИ окна —
	// вотчер нем (окно владеет машиной, замысел v1.19.6 сохранён)
	if err := os.WriteFile(epoch, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0644); err != nil {
		t.Fatal(err)
	}
	mark := f.mark()
	logs.lines = nil
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchSkipWindow {
		t.Fatalf("в окне: исход %v, хочу skip-window", o)
	}
	f.wipeV4()
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchSkipWindow {
		t.Fatalf("в окне (после сноса): исход %v, хочу skip-window", o)
	}
	if m := mutatingSince(f.since(mark)); len(m) != 0 {
		t.Errorf("ремонт ВНУТРИ деплой-окна нарушен (окно владеет машиной): %v", m)
	}
	if len(logs.lines) != 0 {
		t.Errorf("вотчер в окне шумит: %v", logs.lines)
	}

	// закрытие (CLI clear-on-done): немедленный sweep при мёртвых цепях
	if err := os.Remove(epoch); err != nil {
		t.Fatal(err)
	}
	logs.lines = nil
	mark = f.mark()
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchWindowClosed {
		t.Fatalf("закрытие окна: исход %v, хочу window-closed", o)
	}
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n == 0 {
		t.Errorf("пост-деплой sweep не починил мёртвые цепи: %v", logs.lines)
	}
	if !logs.has("деплой-окно закрыто") {
		t.Errorf("loud-вердикт закрытия окна отсутствует: %v", logs.lines)
	}
	if !logs.has("снос") {
		t.Errorf("свип не прошёл канонический sig-контур (снос озвучен family-строкой): %v", logs.lines)
	}
	if !logs.has("KILLSWITCH4=present") || !logs.has("зелёные") {
		t.Errorf("вердикт закрытия не в словаре статуса/не озеленён: %v", logs.lines)
	}
	// отражение в статусе: kill_switch_observed пересвежён свипом
	field := d.killSwitchObservedField(time.Now())
	if !strings.Contains(field, "present") || !strings.Contains(field, "сверка 0s назад") {
		t.Errorf("kill_switch_observed после закрытия окна не отражает свежую сверку: %q", field)
	}

	// повторное окно при ЗЕЛЁНЫХ цепях: свип-вердикт обязан быть и без
	// дельты, но мутирующих вербов — ноль
	mark = f.mark()
	logs.lines = nil
	if err := os.WriteFile(epoch, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0644); err != nil {
		t.Fatal(err)
	}
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchSkipWindow {
		t.Fatalf("второе окно: исход %v", o)
	}
	if err := os.Remove(epoch); err != nil {
		t.Fatal(err)
	}
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchWindowClosed {
		t.Fatalf("второе закрытие: исход %v", o)
	}
	if !logs.has("деплой-окно закрыто") {
		t.Errorf("вердикт при зелёных пропущен («независимо от обнаружения» нарушен): %v", logs.lines)
	}
	if m := mutatingSince(f.since(mark)); len(m) != 0 {
		t.Errorf("закрытие окна при зелёных штормит мутациями: %v", m)
	}
}

// W3 — адаптивный ритм + отсутствие ложного ремонта/spam в стабильном поле.
func TestKsWatch_AdaptiveRhythm(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := watchFixtureDaemon(t, f, &hok, &wok)
	base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
	d.tunTick(logs.add)
	d.ksWatchCycle(logs.add, base) // baseline

	mark := f.mark()
	logs.lines = nil
	// лестница: ksWatchCalmCycles спокойных на ступень → подъём; после
	// последней ступени — деградация к штатному тик-ритму
	for ph := 0; ph < len(ksWatchLadder); ph++ {
		for i := 0; i < ksWatchCalmCycles; i++ {
			if o := d.ksWatchCycle(logs.add, base); o != ksWatchSteady {
				t.Fatalf("steady-цикл ступени %d/%d: исход %v", ph, i, o)
			}
		}
		want := base
		if ph+1 < len(ksWatchLadder) {
			want = ksWatchLadder[ph+1]
		}
		if got := d.ksWatchDelay(base); got != want {
			t.Fatalf("после ступени %d: задержка %v, хочу %v", ph, got, want)
		}
	}
	stepsToTop := len(ksWatchLadder) * ksWatchCalmCycles
	scripts := f.since(mark)
	if got := len(scripts); got != stepsToTop {
		t.Errorf("штатное поле: sh-вызовов %d, хочу ровно по одной пробе за цикл (%d)", got, stepsToTop)
	}
	if m := mutatingSince(scripts); len(m) != 0 {
		t.Errorf("отсутствие дельты чинится молча (мутации без сноса): %v", m)
	}
	if len(logs.lines) != 0 {
		t.Errorf("steady-циклы спамуют лог: %v", logs.lines)
	}

	// событие → возврат на быстрый шаг + ремонт ровно один раз
	f.wipeV4()
	logs.lines = nil
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchFire {
		t.Fatalf("после сноса: исход %v, хочу fire", o)
	}
	if d.ksWatchDelay(base) != ksWatchLadder[0] {
		t.Errorf("fire не вернул быстрый шаг: %v", d.ksWatchDelay(base))
	}
	if c := logs.count("вне тика"); c != 1 {
		t.Errorf("fire-строка %d, хочу ровно 1 (warn-once на эпизод)", c)
	}
	// следующий чистый цикл — steady и снимает эпизод; повторный снос
	// обязан зазвучать СНОВА (no silent teardown второй волны)
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchSteady {
		t.Fatalf("пост-ремонт цикл: исход %v, хочу steady", o)
	}
	f.wipeV4()
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchFire {
		t.Fatalf("второй снос: исход %v, хочу fire", o)
	}
	if c := logs.count("вне тика"); c != 2 {
		t.Errorf("второй эпизод сноса молчит (warn-once не снимается после зелёного): %v", logs.lines)
	}
}

// W4 — транспортный unknown: латч (unknown ≠ снос), деградация после
// потолка, выздоровление с планкой чинит состояние.
func TestKsWatch_TransportUnknownLatched(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := watchFixtureDaemon(t, f, &hok, &wok)
	base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
	d.tunTick(logs.add)
	d.ksWatchCycle(logs.add, base)

	mark := f.mark()
	f.transportDead = true
	for i := 0; i < ksWatchUnknownCap; i++ {
		if o := d.ksWatchCycle(logs.add, base); o != ksWatchUnknown {
			t.Fatalf("unknown-цикл %d: исход %v", i, o)
		}
	}
	if d.ksWatchDelay(base) == ksWatchLadder[0] {
		t.Errorf("персистентный unknown не деградирует (риск sh-spawn storm на мёртвом iptables): %v", d.ksWatchDelay(base))
	}
	f.transportDead = false
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchSteady {
		t.Fatalf("транспорт ожил без сноса: исход %v, хочу steady (baseline не потерян)", o)
	}
	// unknown во время живого сноса: после выздоровления дельта видна и чинится
	f.transportDead = true
	for i := 0; i < ksWatchUnknownCap+1; i++ {
		d.ksWatchCycle(logs.add, base)
	}
	f.transportDead = false
	f.wipeV4()
	if o := d.ksWatchCycle(logs.add, base); o != ksWatchFire {
		t.Fatalf("снос поверх unknown-эпизода не обработан: исход %v, хочу fire", o)
	}
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n == 0 {
		t.Error("ремонт после unknown-эпизода не исполнен")
	}
	// мутирующих вербов на самих unknown-циклах не было: их число равно
	// числу apply-скриптовpost-fire (ровно один цикл ремонта на событие,
	// no ladder)
	if n := scriptedSince(f.since(mark), "-N KILLSWITCH4"); n != 1 {
		t.Errorf("прогонов apply %d, хочу 1 (unknown не легитимизирует лишние вербы)", n)
	}
}

// W5 — гейты: легаси без вотчера (байт-в-байт), stopping без вербов,
// stop идемпотентен до старта.
func TestKsWatch_LegacyAndStoppingGates(t *testing.T) {
	// легаси: tun-секции нет — старт no-op, цикл skip, stop nil-safe
	ld, llogs := watchFixtureDaemon(t, &ksStateTables{}, ptr(true), ptr(true))
	ld.cfg.Tun.Segments = nil
	ld.ksWatchStart(llogs.add)
	if ld.ksWatchDone != nil {
		t.Error("легаси завёл вотчер (behavior byte-identical требование))")
	}
	ld.ksWatchStop()
	ld.ksWatchStop() // идемпотентен
	if o := ld.ksWatchCycle(llogs.add, supervisorTickDefault); o != ksWatchSkipLegacy {
		t.Errorf("легаси-цикл: исход %v, хочу skip-legacy", o)
	}

	// stopping: после сигнала ни проб, ни вербов
	f := &ksStateTables{}
	d, logs := watchFixtureDaemon(t, f, ptr(true), ptr(true))
	d.tunTick(logs.add)
	mark := f.mark()
	d.stopping.Store(true)
	if o := d.ksWatchCycle(logs.add, supervisorTickDefault); o != ksWatchSkipStopped {
		t.Errorf("stopping-цикл: исход %v, хочу skip-stopped", o)
	}
	if n := len(f.since(mark)); n != 0 {
		t.Errorf("после stopping вотчер исполнил %d sh-скриптов", n)
	}
}

func ptr(b bool) *bool { return &b }

// W6 (follow-up лидер-подписи ноги B, 2026-12-30; бриф G5 п.4): рестарт
// демона ВНУТРИ живого деплой-окна. Контур вотчера заводится в Run() после
// стартового tunTick и мог впервые увидеть окно уже ПОСЛЕ его снятия CLI —
// переход живое→закрыто терялся, форс-свип не звучал (бэкстоп — только тик
// ≤15с). ksWatchArmOnStart читает штамп на старте; приёмка: старт в окне →
// закрытие → свип + loud-вердикт есть; старт вне окна — байт-идентично
// (baseline); прод-вайринг закреплён source-пином (прецедент
// TestAPIReboot_NdmcBypassPin).
func TestKsWatch_WinLiveOnStart(t *testing.T) {
	t.Run("старт в живом окне → закрытие → форс-свип есть", func(t *testing.T) {
		f := &ksStateTables{}
		d, logs := watchFixtureDaemon(t, f, ptr(true), ptr(true))
		epoch := d.deployEpochPath()
		base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
		d.tunTick(logs.add) // порядок Run(): стартовый tunTick → ksWatchStart
		if err := os.WriteFile(epoch, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0644); err != nil {
			t.Fatal(err)
		}
		d.ksWatchArmOnStart()
		if !d.ksWatchWinLive {
			t.Fatal("старт при живом deploy.epoch: WinLive не взведён — закрытие окна потеряет форс-свип")
		}
		// закрытие (CLI clear-on-done): первый же цикл после арма — свип,
		// независимо от того, что baseline вотчера ещё не построен
		if err := os.Remove(epoch); err != nil {
			t.Fatal(err)
		}
		logs.lines = nil
		if o := d.ksWatchCycle(logs.add, base); o != ksWatchWindowClosed {
			t.Fatalf("закрытие после рестарта в окне: исход %v, хочу window-closed", o)
		}
		if !logs.has("деплой-окно закрыто") {
			t.Errorf("закрытие окна промолчало (loud-вердикт отсутстует): %v", logs.lines)
		}
	})

	t.Run("старт вне окна — поведение байт-идентично (baseline)", func(t *testing.T) {
		f := &ksStateTables{}
		d, logs := watchFixtureDaemon(t, f, ptr(true), ptr(true))
		base := model.Dur(d.cfg.Daemon.Interval, supervisorTickDefault)
		d.tunTick(logs.add)
		d.ksWatchArmOnStart() // окна нет — no-op
		if d.ksWatchWinLive {
			t.Fatal("arm взвёл WinLive без живого deploy.epoch")
		}
		if o := d.ksWatchCycle(logs.add, base); o != ksWatchBaseline {
			t.Fatalf("первый цикл вне окна: исход %v, хочу baseline", o)
		}
	})

	t.Run("вайринг: ksWatchStart зовёт arm до спавна горутины", func(t *testing.T) {
		// мутационная устойчивость: удаление вызова из прод-пути (или перенос
		// ПОСЛЕ go-строки, где штамп окна мог уже уйти) — красные первые
		// два сабтеста + этот пин
		b, err := os.ReadFile("ks_watch.go")
		if err != nil {
			t.Fatalf("ks_watch.go не читается: %v", err)
		}
		src := string(b)
		i := strings.Index(src, "func (d *Daemon) ksWatchStart(")
		if i < 0 {
			t.Fatal("ksWatchStart не найден")
		}
		body := src[i : i+strings.Index(src[i:], "\n}")]
		a := strings.Index(body, "d.ksWatchArmOnStart()")
		g := strings.Index(body, "go d.ksWatchLoop(")
		if a < 0 {
			t.Fatal("ksWatchStart не зовёт ksWatchArmOnStart — форс-свип при рестарте в окне теряется")
		}
		if g < 0 || a > g {
			t.Fatalf("arm обязан быть ДО спавна горутины цикла (после — гонка со снятием штампа): arm=%d go=%d", a, g)
		}
	})
}
