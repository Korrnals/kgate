package daemon

// recycle_coalesce_test — v1.19.0 leg-1 (архком 23.12, протокол acf5144d п.3):
// (3a) окно deployInFlight 180→270с — граница TTL пинится на 260/280с
// (худший полевой гейт ~255с, позиция SRE c1b97885);
// (3b) clear-on-done — семантика «деплой кончился = тик свободен»: снятие
// маркера ОСВОБОЖДАЕТ потребителя (flapSelfHeal как представитель четырёх:
// subscribeRefresh/entry_failover/ridethroughTick запинены подавлением в
// subscribe_refresh_test / entry_failover_test / ridethrough_test; все они
// читают тот же deployInFlight());
// (3c) коалесинг целевых reconfig-рестартов: правки через 5с → ОДИН recycle,
// через 20с → ДВА; pending не переносится через deploy.epoch; движок,
// переспавненный после свопа (crash-путь ensure), повторно не
// рестартуется;
// провал recycle — pending жив (повтор тиком). Путь crash-restart
// супервизора (mgr.ensure) коалесингом НЕ подавляется — ensure не читает
// reconfigRecycle/deploy.epoch (структурно: diff leg-1 не трогает ensure).

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// fakeClock — детерминированное время для entryNowFn (паттерн entry-сеамов).
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

type coalesceHarness struct {
	t        *testing.T
	d        *Daemon
	clk      *fakeClock
	restarts *int
	logs     *[]string
	dir      string
}

func newCoalesceDaemon(t *testing.T) *coalesceHarness {
	t.Helper()
	dir := t.TempDir()
	clk := &fakeClock{t: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	restarts := 0
	logs := []string{}
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = filepath.Join(dir, "config.json")
	cfg.Daemon.SingBoxBin = "/bin/true"
	d := &Daemon{
		cfg:               cfg,
		mgr:               newProcManager(cfg),
		intentPath:        filepath.Join(dir, "intent"),
		entryNowFn:        clk.now,
		reconfigRestartFn: func() error { restarts++; return nil },
	}
	return &coalesceHarness{t: t, d: d, clk: clk, restarts: &restarts, logs: &logs, dir: dir}
}

func (h *coalesceHarness) l() func(string) {
	return func(s string) { *h.logs = append(*h.logs, s) }
}

// stampDeployNow — штамп deploy.epoch «сейчас». Реальные часы:
// deployInFlight читает время файла через time.Now (кросс-процессный маркер
// не умеет фейковых часов), окно коалесинга при этом живёт на entryNow-сеаме.
func (h *coalesceHarness) stampDeployNow() {
	h.t.Helper()
	e := time.Now().Unix()
	if err := os.WriteFile(filepath.Join(h.dir, "deploy.epoch"), []byte(fmt.Sprint(e)+"\n"), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// (3a) TTL-граница: 260с — окно живо (прежние 180с уже истекли — тот самый
// хвост гейта 23.12), 280с — истекло.
func TestDeployInFlight_Window270(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	ep := filepath.Join(dir, "deploy.epoch")
	if d.deployInFlight() {
		t.Fatal("без маркера окно не должно считаться открытым")
	}
	os.WriteFile(ep, []byte("мусор"), 0o644)
	if d.deployInFlight() {
		t.Fatal("нечитаемый штамп — fail-open (тик свободен), семантика прежняя")
	}
	os.Remove(ep)
	stamp := func(age time.Duration) {
		os.WriteFile(ep, []byte(fmt.Sprint(time.Now().Add(-age).Unix())+"\n"), 0o644)
	}
	stamp(10 * time.Second)
	if !d.deployInFlight() {
		t.Fatal("свежий штамп — окно открыто")
	}
	stamp(260 * time.Second)
	if !d.deployInFlight() {
		t.Fatal("260с < 270с: окно обязано быть живым (худший полевой гейт ~255с)")
	}
	stamp(280 * time.Second)
	if d.deployInFlight() {
		t.Fatal("280с > 270с: TTL обязан истечь")
	}
	// (3b) clear-on-done: CLI снял маркер по вердикту → тик свободен ДО TTL.
	stamp(5 * time.Second)
	if err := os.Remove(ep); err != nil {
		t.Fatal(err)
	}
	if d.deployInFlight() {
		t.Fatal("маркер снят — «деплой кончился = тик свободен»")
	}
}

// (3b) потребитель-представитель: в окне flapSelfHeal молчит, ПОСЛЕ снятия
// маркера (clear-on-done) adoption работает.
func TestFlapSelfHeal_MarkerCleared_TickFree(t *testing.T) {
	d, fake := policyTestDaemon(t)
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-10 * time.Minute) // давно жив — не warm-up
	// гармонизация поезда L1×L6: adoption после снятия маркера возможен
	// только для наблюдавшегося up (never-up окно закрыто лестницей autoup,
	// п.6). Деплой штатно идёт на поднятом туннеле — флаг ставим в фикстуре.
	d.proxyUpSeen.Store(true)
	fake.responses["show interface Proxy0"] = "state: down"
	os.WriteFile(d.intentPath, []byte("up\n"), 0o644)
	ep := filepath.Join(dir, "deploy.epoch")
	os.WriteFile(ep, []byte(fmt.Sprint(time.Now().Unix())+"\n"), 0o644)

	d.flapSelfHeal(func(string) {})
	if b, _ := os.ReadFile(d.intentPath); !strings.Contains(string(b), "up") {
		t.Fatalf("в deploy-окне adoption не должен трогать intent: %q", string(b))
	}

	os.Remove(ep) // CLI снял маркер по вердикту (clear-on-done)
	d.flapSelfHeal(func(string) {})
	if b, _ := os.ReadFile(d.intentPath); !strings.Contains(string(b), "down") {
		t.Fatalf("маркер снят — тик свободен, adoption внешнего дауна обязан сработать: %q", string(b))
	}
}

// (3c) две правки через 5с → ОДИН recycle (pending переставляется,
// «последняя декларация побеждает»).
func TestReconfigRecycle_TwoEditsIn5s_OneRestart(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(5 * time.Second)
	h.d.requestReconfigRecycle(h.l())
	h.d.reconfigRecycleTick(h.l())
	if *h.restarts != 0 {
		t.Fatalf("внутри окна тишины рестартов быть не должно: %d", *h.restarts)
	}
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if *h.restarts != 1 {
		t.Fatalf("две правки за 5с обязаны схлопнуться в ОДИН recycle, спавнов %d", *h.restarts)
	}
	if h.d.reconfigRecycle.pending {
		t.Fatal("после успешного recycle pending обязан быть снят")
	}
	joined := strings.Join(*h.logs, "\n")
	if !strings.Contains(joined, "2 слито") {
		t.Errorf("громкая строка свёртки (%d правок) обязательна: %v", 2, *h.logs)
	}
}

// (3c) правки через 20с (> окна) → ДВА recycle (коалесинг не копится).
func TestReconfigRecycle_Edits20sApart_TwoRestarts(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	h.clk.advance(20*time.Second - reconfigRecycleWindow - time.Second)
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if *h.restarts != 2 {
		t.Fatalf("правки через 20с (>15с окна) — два recycle, было %d", *h.restarts)
	}
}

// (3c) «не коалесить через deploy.epoch»: идёт деплой — pending ОТМЕНЯЕТСЯ
// (деплой рестартует движок сам; тик перезаявит при надобности), рестартов
// из окна — ноль.
func TestReconfigRecycle_NotCarriedAcrossDeployEpoch(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.requestReconfigRecycle(h.l())
	h.stampDeployNow()
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if *h.restarts != 0 {
		t.Fatalf("через deploy.epoch recycle не переносится: %d", *h.restarts)
	}
	if h.d.reconfigRecycle.pending {
		t.Fatal("pending при отмене обязан быть снят (иначе повторная отмена штормит логом)")
	}
	if !strings.Contains(strings.Join(*h.logs, "\n"), "идёт deploy") {
		t.Errorf("отмена обязана быть громкой: %v", *h.logs)
	}
}

// (3c) crash-путь не подавляется и не дублируется: движок переспавнен
// супервизором (ensure) ПОСЛЕ последней декларации — он уже на новом конфиге
// с диска, recycle не нужен.
func TestReconfigRecycle_SkipWhenEngineRespawned(t *testing.T) {
	h := newCoalesceDaemon(t)
	h.d.requestReconfigRecycle(h.l())
	h.d.mgr.procs[0].lastStart = h.clk.now().Add(2 * time.Second) // ensure переспавнил
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if *h.restarts != 0 {
		t.Fatalf("переспавненный после свопа движок повторно не рестартуется: %d", *h.restarts)
	}
	if h.d.reconfigRecycle.pending {
		t.Fatal("pending обязан быть закрыт (движок на новом конфиге)")
	}
}

// (3c) провал recycle — pending жив и повторяется следующим тиком (честный
// «НЕ ПОДТВЕРЖДЁН», не тихая потеря).
func TestReconfigRecycle_FailedRestartRetries(t *testing.T) {
	h := newCoalesceDaemon(t)
	attempts := 0
	h.d.reconfigRestartFn = func() error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("recycle не подтверждён (фикстура)")
		}
		return nil
	}
	h.d.requestReconfigRecycle(h.l())
	h.clk.advance(reconfigRecycleWindow + time.Second)
	h.d.reconfigRecycleTick(h.l())
	if !h.d.reconfigRecycle.pending {
		t.Fatal("провал recycle обязан сохранять pending (повтор следующим тиком)")
	}
	if !strings.Contains(strings.Join(*h.logs, "\n"), "НЕ ПОДТВЕРЖДЁН") {
		t.Errorf("провал recycle громкий: %v", *h.logs)
	}
	h.d.reconfigRecycleTick(h.l()) // следующий тик, окно уже истекло
	if attempts != 2 {
		t.Fatalf("повтор обязан быть на следующем тике, попыток %d", attempts)
	}
	if h.d.reconfigRecycle.pending {
		t.Fatal("успешный повтор закрывает pending")
	}
}

// (3c) end-to-end тикового шва: applyGeneratedConfig свапает конфиг СРАЗУ
// (последняя декларация на диске), recycle — ОДИН, по закрытии окна.
func TestApplyGeneratedConfig_CoalescesToSingleRestart(t *testing.T) {
	d, cfgPath := tunApplyDaemon(t, "/bin/true")
	clk := &fakeClock{t: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	restarts := 0
	d.intentPath = filepath.Join(filepath.Dir(cfgPath), "intent")
	d.entryNowFn = clk.now
	d.reconfigRestartFn = func() error { restarts++; return nil }
	var lines []string
	l := func(s string) { lines = append(lines, s) }

	cur, _ := os.ReadFile(cfgPath)
	gen1, err := buildTunSingBoxConfig(cur, []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatalf("генерация 1: %v", err)
	}
	d.applyGeneratedConfig(gen1, l)
	if len(lines) != 1 || !strings.Contains(lines[0], "пересобран") || !strings.Contains(lines[0], "окно коалесинга") {
		t.Fatalf("заявка — одна громкая строка про окно: %v", lines)
	}
	if restarts != 0 {
		t.Fatal("applyGeneratedConfig больше не рестартует синхронно")
	}
	// вторая правка через 5с: свой gen, swap сразу, pending переставлен
	clk.advance(5 * time.Second)
	gen2, err := buildTunSingBoxConfig(gen1, []tunSegmentInput{baseSeg()}, tunMTU-100)
	if err != nil {
		t.Fatalf("генерация 2: %v", err)
	}
	d.applyGeneratedConfig(gen2, l)
	onDisk, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(onDisk, gen2) {
		t.Fatal("последняя декларация обязана лежать на диске сразу (pending-цель = диск)")
	}
	if restarts != 0 {
		t.Fatalf("внутри окна рестартов ноль, было %d", restarts)
	}
	clk.advance(reconfigRecycleWindow + time.Second)
	d.reconfigRecycleTick(l)
	if restarts != 1 {
		t.Fatalf("две правки за 5с → ОДИН recycle, было %d", restarts)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "окно коалесинга закрыто") || !strings.Contains(joined, "recycle подтверждён") {
		t.Errorf("финальный recycle громкий и честный (BUG-S99 верификация сохранена): %v", lines)
	}
}

// Гейт-константа: окно коалесинга = 15с (архком п.3c; var — сеам тестов).
func TestReconfigRecycle_WindowIs15s(t *testing.T) {
	if reconfigRecycleWindow != 15*time.Second {
		t.Fatalf("прод-окно коалесинга 15с (позиция SRE c1b97885: пары 7-14с покрываются с запасом), сейчас %v", reconfigRecycleWindow)
	}
	if deployInFlightWindow != 270*time.Second {
		t.Fatalf("deployInFlight = 270с (архком п.3a: худший гейт ~255с), сейчас %v", deployInFlightWindow)
	}
}
