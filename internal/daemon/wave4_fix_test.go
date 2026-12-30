package daemon

// wave4_fix_test — микрофикс-волна 4 каскада-2 (1 P3):
//
//	P3 гонка poisonLogged: alive() мутировал poisoned/poisonLogged из
//	HTTP-горутин (status() ← /api/v1/status и /api/v1/verify) без tickMu,
//	пока supervisorTick мутирует те же флаги под tickMu — потерянные
//	апдейты. Фикс: чистая aliveCheck + не-мутирующая aliveRead для
//	status-пути; мутации флагов — монополия ensure() под tickMu.

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// aliveRead — контракт не-мутирующего status-пути: при ЛЮБОМ исходе проверки
// poisoned/poisonLogged остаются как были (дифференциал с мутирующей alive()
// виден во втором субтесте: та же живая проверка там сбрасывает флаги).
func TestAliveRead_NeverMutatesFlags(t *testing.T) {
	dir := t.TempDir()
	p := &proc{name: "probe", logfile: dir + "/l.log", pidfile: dir + "/l.pid"}
	m := &procManager{procs: []*proc{p}}

	t.Run("мусорный pidfile — флаги эпизода не тронуты", func(t *testing.T) {
		if err := os.WriteFile(p.pidfile, []byte("мусор\n"), 0644); err != nil {
			t.Fatal(err)
		}
		p.poisoned, p.poisonLogged = true, true // эпизод уже открыт тиком
		if m.aliveRead(p) {
			t.Fatal("мусорный pidfile не может читаться живым")
		}
		if !p.poisoned || !p.poisonLogged {
			t.Fatal("aliveRead мутировал флаги эпизода — контракт status-пути нарушен")
		}
	})

	t.Run("читаемый pidfile живого pid — сброс НЕ происходит (монополия ensure)", func(t *testing.T) {
		if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
			t.Fatal(err)
		}
		p.poisoned, p.poisonLogged = true, true
		if !m.aliveRead(p) {
			t.Fatal("свой живой pid обязан читаться живым")
		}
		if !p.poisoned || !p.poisonLogged {
			t.Fatal("aliveRead сбросил флаги — статус-путь залез в монополию ensure() под tickMu")
		}
		// дифференциал: ensure-половина на том же pidfile сбрасывает флаги
		m.alive(p)
		if p.poisoned || p.poisonLogged {
			t.Fatal("alive() потерял мутацию сброса — ensure-семантика выхода из эпизода сломана")
		}
	})
}

// P3: status-путь (точка входа HTTP-горутин /api/v1/status и /api/v1/verify —
// d.status()) против тик-пути (ensure под tickMu — кузов supervisorTick).
// До фикса status() звал мутирующую alive(): записи poisoned/poisonLogged
// из HTTP-горутины concurrent с теми же записями под tickMu — -race ловит
// write/write. После фикса status() идёт через не-мутирующую aliveRead:
// единственный писатель флагов — ensure под tickMu.
//
// Честный статус (как в TestVerifySupervisor_RaceWithTick): после фикса
// структурно упасть не может — писатель один и под замком, status-путь
// только читает pidfile//proc. Watchdog 5с вокруг wg.Wait — дедлок-гард
// (паттерн — соседний TestRegisterTID_ExhaustionBounded). Поймать фикс
// до его применения: git stash фикса → тест краснеет под -race.
func TestStatus_RaceWithTick(t *testing.T) {
	cfg := &model.Config{}
	cfg.Daemon.RelayListen = "127.0.0.1:1" // мгновенный refuse — релей заведомо мёртв
	d := New(cfg)
	// Пустые пробы status() — волна 4A: uptime-поле после фикса нечитаемого
	// рендера честно («err»), прежняя форма status() на пустом рендере
	// паниковала (Fields(up)[0]); до перевода этого пина сюда был вынужденный
	// непустой заглушкой («x»).
	d.shFn = func(string) string { return "" }
	d.ndmcFn = func(string) string { return "state: up" }
	d.clashModeFn = func() string { return "unknown" }
	d.ifaceFn = func(string) string { return "up" }

	dir := t.TempDir()
	p := &proc{name: "race-probe", logfile: dir + "/l.log", pidfile: dir + "/l.pid"}
	// свой живой pid: alive=true на ОБЕИХ сторонах — записи :poisoned/:poisonLogged
	// (pidfile читаем) идут каждый вызов с каждой стороны, без спавна (alive-ветка
	// ensure дальше флагов не пишет — lastStart нулевой, crash-loop не сработает)
	if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
		t.Fatal(err)
	}
	d.mgr = &procManager{procs: []*proc{p}}

	for i := 0; i < 128; i++ {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { // HTTP-горутина /api/v1/status (serveAPI → d.status())
			defer wg.Done()
			_ = d.status()
		}()
		go func() { // тик-путь: тот же кузов, что в supervisorTick
			defer wg.Done()
			d.tickMu.Lock()
			d.mgr.ensure()
			d.tickMu.Unlock()
		}()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("раунд status×tick не завершился за 5с — дедлок (потерянный wg.Done / чужой замок)")
		}
	}

	// wiring: status() добрался до живого движка через aliveRead
	if st := d.status(); st.SingBox != "running" {
		t.Fatalf("status через aliveRead потерял живость: %s (ожидаю running)", st.SingBox)
	}
}

// ---- фикс-волна 4A (quality P3, паника): uptime-рендер в status() ----
//
// До фикса status() на пустом выводе `cat /proc/uptime` (sh()/seam отдают
// "" по таймауту — тот же отказ-класс, что уже закрыт для pins через
// «err») падал паникой index-out-of-range ВНУТРИ HTTP-хендлеров
// /api/v1/status и /api/v1/verify: «статус не должен умирать» —
// production-требование. После: пустое/нечитаемое тело = честное «err»,
// валидное число = прежнее «<сек>» + «s» (байт-пин daemon_test.go живёт).
func TestStatus_Uptime_UnreadableRenderNoPanic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		render string
		want   string
	}{
		{"пусто (таймаут sh)", "", "err"},
		{"переводы строк", "\n\n", "err"},
		{"мусор не-число", "not-a-number", "err"},
		{"валидный рендер", "1337.42 4321.00", "1337.42s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := statusTestDaemon(t)
			saved := d.shFn
			d.shFn = func(script string) string {
				if strings.HasPrefix(script, "cat /proc/uptime") {
					return tc.render
				}
				return saved(script)
			}
			st := d.status() // до фикса: panic на пустом рендере
			if st.Uptime != tc.want {
				t.Fatalf("uptime=%q, хочу %q", st.Uptime, tc.want)
			}
		})
	}
}

// Табличный пин фиксированной формы (no-panic на прямом вызове хелпера —
// дешёвый регресс на будущее переноса поля).
func TestUptimeStatusField_Table(t *testing.T) {
	if got := uptimeStatusField(""); got != "err" {
		t.Fatalf("пустой рендер: %q", got)
	}
	if got := uptimeStatusField("  "); got != "err" {
		t.Fatalf("пробелы: %q", got)
	}
	if got := uptimeStatusField("-3.5 0"); got != "-3.5s" {
		// форма числа НЕ переоценивается (роль «кто не читает — тот err»,
		// а не value-domain валидатор); регрессия формата пинится здесь
		t.Fatalf("формат валидного токена изменился: %q", got)
	}
}
