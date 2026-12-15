package daemon

// wave3_fix_test — микрофикс-волна 3 каскада (1 P2 + 3 P3):
//
//	P2-1 rollback-проба живости: pgrep -f "^/opt/sbin/kgate serve" — голое
//	     pgrep -x kgate матчило сам CLI-процесс rollback «kgate routes
//	     rollback» (регресс-ассерт — в wave2_fix_test.go
//	     TestRollbackScript_TailByDaemonLiveness);
//	P3-2 registerTID исчерпание: детерминированный фолбэк ограничен полным
//	     проходом (65536) — на исчерпании НЕзарегистрированный tid (честный
//	     dnsUDPTimeout exchange), не вечный цикл внутри pendMu;
//	P3-3 комментарий Status.AAAA: «deny (auto: probe down)» — как код и доки;
//	P3-4 verify-гонка: /api/v1/verify зовёт ensure под tickMu
//	     (verifySupervisor) — параллельно с тиком под -race.

import (
	"sync"
	"testing"
	"time"
)

// Полный registry (все 65536 tid в полёте): registerTID обязан ВЕРНУТЬСЯ за
// ограниченное время — прежний вечный for{} по lastTID внутри pendMu
// дедлокил фильтр (каждый новый exchange ждал pendMu навсегда). Контракт
// исчерпания: ch == nil и карта НЕ мутирует — при полном registry любой tid
// чужой, возврат «свободного» tid невозможен, а чужой канал снести/получить
// поддельный ответ недопустимо; exchangeUDP честно отвечает ошибкой
// (деградация вместо дедлока).
func TestRegisterTID_ExhaustionBounded(t *testing.T) {
	f := &dnsFilter{pending: make(map[uint16]chan []byte, 65536)}
	for i := 0; i < 65536; i++ {
		f.pending[uint16(i)] = make(chan []byte, 1)
	}

	done := make(chan chan []byte, 1)
	go func() {
		_, ch := f.registerTID()
		done <- ch
	}()
	select {
	case ch := <-done:
		if ch != nil {
			t.Fatal("исчерпание: ch != nil — контракт требует nil без мутации карты")
		}
		if len(f.pending) != 65536 {
			t.Fatalf("исчерпание: pending мутировал (%d записей вместо 65536)", len(f.pending))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("registerTID не вернулся за 5с при полном registry — вечный цикл внутри pendMu (дедлок фильтра)")
	}

	// освобождаем один tid — обычный контракт восстанавливается: свободный
	// tid регистрируется (chan вставлен в pending)
	delete(f.pending, uint16(0))
	tid, ch := f.registerTID()
	if ch == nil {
		t.Fatal("обычный путь: nil-канал")
	}
	if _, busy := f.pending[tid]; !busy {
		t.Fatalf("обычный путь: tid %d не зарегистрирован в pending", tid)
	}
}

// P3-4: путь /api/v1/verify (verifySupervisor) против тик-пути
// (tickMu+ensure, как в supervisorTick) — оба мутируют proc-поля
// (fastDeaths/backoff/nextRetryAt/deferLoggedFor). Состояние proc
// перезапраивается КАЖДУЮ итерацию ПОСЛЕ синхронизации горутин — записи
// идут в каждом раунде с обеих сторон, -race ловит рассинхрон. До фикса
// (голый ensure() из HTTP-горутины) этот тест падает под -race.
//
// Волна 4 P3, честный статус: структурно тест упасть не может — обе
// стороны держат один tickMu, раунд сериализуется целиком. Watchdog
// time.After(5s) вокруг wg.Wait — пинок дедлок-гарда (ensure без tickMu,
// потерянный wg.Done), паттерн — соседний TestRegisterTID_ExhaustionBounded.
// Wiring хендлера проверяется самим вызовом verifySupervisor — той же
// точки входа, что зовёт serveAPI; живой прогон — в deploy-окне M1.
func TestVerifySupervisor_RaceWithTick(t *testing.T) {
	p := &proc{name: "race-probe", pidfile: t.TempDir() + "/absent.pid"}
	mgr := &procManager{procs: []*proc{p}}
	d := &Daemon{mgr: mgr}

	for i := 0; i < 64; i++ {
		// перезаправка: alive=false (pidfile нет), fast-death путь — каждый
		// ensure ПИШЕТ поля; сброс только между раундами (wg.Wait выше)
		p.backoff = 0
		p.nextRetryAt = time.Time{}
		p.deferLoggedFor = time.Time{}
		p.lastStart = time.Now().Add(-10 * time.Second)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			d.verifySupervisor() // HTTP-горутина /api/v1/verify
		}()
		go func() {
			defer wg.Done()
			d.tickMu.Lock() // тик-путь: тот же кузов, что в supervisorTick
			d.mgr.ensure()
			d.tickMu.Unlock()
		}()
		wgDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(wgDone)
		}()
		select {
		case <-wgDone:
		case <-time.After(5 * time.Second):
			t.Fatal("раунд verify×tick не завершился за 5с — дедлок (ensure без tickMu / потерянный wg.Done)")
		}
	}
}
