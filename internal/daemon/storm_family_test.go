package daemon

// storm_family_test — фиксы шторм-семейства (одна ночь, три тикета):
//
//	358c19ff — relay гибнет в connection-storm и не возрождается:
//	           (а) accept-горутина терпит временные ошибки accept
//	           (EMFILE-класс пика + churn фазы дрена) в пределах бюджета;
//	           (б) supervisorTick ловит смерть слушателя по dead-каналу и
//	           переподнявает, мгновенные повторные смерти — с бэкоффом;
//	6afc8f69 — panic close-of-closed-channel в procManager.start: reaper
//	           читал канал из ПОЛЯ в момент close, при crash-loop respawn
//	           поля перезаписывались — двойной close валил весь демон;
//	b83f0d40 — dual-engine гонка за cache-file: ensure спавнит кандидата
//	           sing-box, не проверив, что живой движок держит bbolt-lock
//	           и порт 1080. Живой+здоровый — adopt, живой без health —
//	           спавн отложен, второго держателя лока не будет.
//
// Фикстуры переиспользуются из соседних файлов: assertCfg (relay_assert),
// spawnCounter/readPidFileDirect (s99_recycle).

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- 6afc8f69: reaper без close-of-closed-channel ----

// TestProcStart_CrashLoopRespawn_NoDoubleClosePanic — серия спавнов без
// смерти кандидатов между ними: поле p.exitCh перезаписывается N раз, все
// N reaper'ов ещё висят в cmd.Wait. Убиваем всех: каждый reaper выходит из
// Wait и закрывает СВОЙ канал. До фикса каждый читал канал из поля — всем
// доставался последний, первый close успешен, остальные паниковали
// «close of closed channel» и валили процесс теста (в поле — весь демон,
// 01:10:13Z). Не течёт: каждый pid отрепан (зомби в /proc исчез), канал
// последнего спавна закрыт его reaper'ом.
func TestProcStart_CrashLoopRespawn_NoDoubleClosePanic(t *testing.T) {
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	p := m.procs[0]

	var cmds []*exec.Cmd
	for i := 0; i < 5; i++ {
		if err := m.start(p); err != nil {
			t.Fatalf("спавн %d: %v", i, err)
		}
		cmds = append(cmds, p.cmd)
	}
	for _, c := range cmds {
		_ = c.Process.Kill()
	}

	// нет течи зомби: kill(pid,0) возвращает успех, пока pid в /proc
	// (зомби); ESRCH — только после reapa. Каждый из 5 обязан доехать.
	deadline := time.Now().Add(5 * time.Second)
	for _, c := range cmds {
		for syscall.Kill(c.Process.Pid, 0) == nil {
			if time.Now().After(deadline) {
				t.Fatalf("pid %d не отрепан — течёт зомби", c.Process.Pid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// канал ПОСЛЕДНЕГО спавна закрыт его reaper'ом — сигнал «отрепан» жив
	select {
	case <-p.exitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("reaper последнего спавна не закрыл exitCh")
	}
}

// ---- 358c19ff: accept-луп терпит шторм, тик переподнявает слушателя ----

// flakyListener — подмена net.Listener: отдаёт K временных ошибок accept
// (*net.OpError с EMFILE внутри — реальная форма ошибки из Accept), затем
// опционально одно живое соединение, затем постоянную (net.ErrClosed).
type flakyListener struct {
	mu     sync.Mutex
	accept int      // всего вызовов Accept
	temps  int      // сколько ещё временных ошибок отдать
	conn   net.Conn // живое соединение после исчерпания temps (nil = нет)
	closed bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.accept++
	if l.closed {
		return nil, net.ErrClosed
	}
	if l.temps > 0 {
		l.temps--
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	if l.conn != nil {
		c := l.conn
		l.conn = nil
		return c, nil
	}
	l.closed = true
	return nil, net.ErrClosed
}

func (l *flakyListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	return nil
}

func (l *flakyListener) Addr() net.Addr { return stormAddr("127.0.0.1:1090") }

// stormAddr — минимальный net.Addr фикстурного листенера (интерфейс требует,
// accept-луп адрес сам по себе не использует).
type stormAddr string

func (a stormAddr) Network() string { return "tcp" }
func (a stormAddr) String() string  { return string(a) }

func stubAcceptSleep(t *testing.T) {
	t.Helper()
	relayAcceptSleep = func(time.Duration) {}
	t.Cleanup(func() { relayAcceptSleep = time.Sleep })
}

// waitDeadCh — детерминированное ожидание закрытия dead-канала (выход
// accept-горутины); иначе тест мерил бы планирование горутины.
func waitDeadCh(t *testing.T, ch chan struct{}, timeout time.Duration) {
	t.Helper()
	if ch == nil {
		t.Fatal("dead-канал не зарегистрирован")
	}
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-ch:
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("dead-сигнал не взведён — accept-горутина не вышла")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// registeredDead — dead-канал текущего слушателя демона (под relayMu).
func registeredDead(d *Daemon) chan struct{} {
	d.relayMu.Lock()
	defer d.relayMu.Unlock()
	return d.relayDead
}

// TestRelayAcceptLoop_TemporaryErrorsSurvive — масс-close burst (K подряд
// EMFILE) НЕ роняет модуль: бюджет временных ошибок расходуется, живое
// соединение после всплеска принимается и уходит в relayHandle. До фикса
// горутина выходила на ПЕРВОЙ ошибке — accept был бы ровно 1.
func TestRelayAcceptLoop_TemporaryErrorsSurvive(t *testing.T) {
	stubAcceptSleep(t)
	const burst = 8
	client, srv := net.Pipe()
	defer client.Close()
	l := &flakyListener{temps: burst, conn: srv}
	d := &Daemon{cfg: assertCfg("127.0.0.1:0")}
	dead := make(chan struct{})
	go d.relayAcceptLoop(l, dead, d.cfg.Daemon.RelayUpstream)

	waitDeadCh(t, dead, 2*time.Second) // выход — только на постоянной ошибке ПОСЛЕ всплеска

	l.mu.Lock()
	accepts := l.accept
	l.mu.Unlock()
	if want := burst + 2; accepts != want { // burst ошибок + соединение + ErrClosed
		t.Fatalf("Accept вызван %d раз, хочу %d — луп вышел раньше конца всплеска", accepts, want)
	}
	// принятое соединение отдано в relayHandle: клиентская нога получает
	// закрытие после отклонения «не SOCKS5»-потока
	buf := make([]byte, 4)
	copy(buf, "XXXX")
	_, _ = client.Write(buf) // мусор вместо приветствия
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(buf); err == nil {
		t.Fatal("relayHandle не получил принятое соединение (нет закрытия клиентской ноги)")
	}
}

// TestRelayAcceptLoop_TempBudgetExhausted — систематический отказ (сплошной
// EMFILE сверх бюджета): горутина выходит, dead-сигнал взведён — переподнять
// придёт relayHealthTick. Терминальный выход при исчерпании бюджета — так и
// задумано: вечный ретрай без надежды хуже честной смерти с переподнятием.
func TestRelayAcceptLoop_TempBudgetExhausted(t *testing.T) {
	stubAcceptSleep(t)
	l := &flakyListener{temps: relayAcceptTempBudget + 10}
	d := &Daemon{cfg: assertCfg("127.0.0.1:0")}
	dead := make(chan struct{})
	go d.relayAcceptLoop(l, dead, d.cfg.Daemon.RelayUpstream)

	waitDeadCh(t, dead, 2*time.Second)
	l.mu.Lock()
	accepts := l.accept
	l.mu.Unlock()
	if accepts != relayAcceptTempBudget+1 { // бюджет ошибок + одна сверх
		t.Fatalf("Accept вызван %d раз, хочу %d (бюджет+выход)", accepts, relayAcceptTempBudget+1)
	}
}

// TestRelayAcceptTemporary_Classifies — классификатор временных/постоянных.
func TestRelayAcceptTemporary_Classifies(t *testing.T) {
	temporary := []error{
		syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EINTR, syscall.EAGAIN, syscall.ECONNABORTED, syscall.ECONNRESET,
		&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}, // обёртка Accept
	}
	for _, err := range temporary {
		if !relayAcceptTemporary(err) {
			t.Errorf("%v должен считаться временным", err)
		}
	}
	permanent := []error{
		net.ErrClosed, // листенер закрыт — терминально
		syscall.EBADF,
		&net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed},
	}
	for _, err := range permanent {
		if relayAcceptTemporary(err) {
			t.Errorf("%v должен считаться постоянным", err)
		}
	}
}

// TestRelayAcceptDelay_GrowsCapped — экспонента с потолком, без переполнения.
func TestRelayAcceptDelay_GrowsCapped(t *testing.T) {
	if got := relayAcceptDelay(1); got != 2*time.Millisecond {
		t.Errorf("первая пауза %v, хочу 2ms", got)
	}
	if got := relayAcceptDelay(2); got != 4*time.Millisecond {
		t.Errorf("вторая пауза %v, хочу 4ms", got)
	}
	if got := relayAcceptDelay(100); got != relayAcceptDelayMax {
		t.Errorf("пауза за пределами экспоненты %v, хочу потолок %v (нет переполнения сдвига)", got, relayAcceptDelayMax)
	}
}

// TestRelayHealthTick_RebindAfterDeath — смерть слушателя (accept-горутина
// вышла, dead-канал закрыт) → тик переподнявает на ТОТ ЖЕ адрес; повторный
// тик при живом слушателе сбрасывает счётчик эпизода.
func TestRelayHealthTick_RebindAfterDeath(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("свободный порт: %v", err)
	}
	addr := free.Addr().String()
	free.Close()

	var lines []string
	logger := func(s string) { lines = append(lines, s) }
	d := &Daemon{cfg: assertCfg(addr)}
	if err := d.relayListen(addr, d.cfg.Daemon.RelayUpstream); err != nil {
		t.Fatalf("старт релея: %v", err)
	}
	d.relayLn.Close() // смерть слушателя: accept вернёт постоянную ошибку
	waitDeadCh(t, registeredDead(d), 2*time.Second)

	d.relayHealthTick(logger)
	if !d.relayAlive() {
		t.Fatal("после тика релей не переподнят на том же адресе")
	}
	if n := len(lines); n != 1 || !strings.Contains(lines[0], "переподнял") {
		t.Fatalf("хочу одну строку «переподнял», получил %v", lines)
	}
	d.relayMu.Lock()
	failsAfterRebind := d.relayFails
	d.relayMu.Unlock()
	if failsAfterRebind != 1 {
		t.Fatalf("сразу после переподнятия счётчик эпизода %d, хочу 1", failsAfterRebind)
	}

	// стабильно жив — счётчик обнулён
	d.relayHealthTick(logger)
	d.relayMu.Lock()
	failsAfterAlive := d.relayFails
	d.relayMu.Unlock()
	if failsAfterAlive != 0 {
		t.Fatalf("живой тик не сбросил счётчик эпизода: %d", failsAfterAlive)
	}
}

// TestRelayHealthTick_BackoffAfterFastAttempts — переподнятие, которое не
// приживается (bind занят чужим слушателем): первые relayRebindFastAttempts
// попыток идут каждый тик, затем взводится окно раз в минуту, внутри окна
// попыток нет.
func TestRelayHealthTick_BackoffAfterFastAttempts(t *testing.T) {
	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("holder порта: %v", err)
	}
	defer holder.Close()

	var lines []string
	logger := func(s string) { lines = append(lines, s) }
	d := &Daemon{cfg: assertCfg(holder.Addr().String())}
	// симуляция умершего слушателя: accept-горутина вышла (dead закрыт)
	d.relayMu.Lock()
	d.relayDead = make(chan struct{})
	close(d.relayDead)
	d.relayMu.Unlock()

	for i := 1; i <= relayRebindFastAttempts; i++ {
		d.relayHealthTick(logger)
		d.relayMu.Lock()
		scheduled := !d.relayNextRebind.IsZero()
		fails := d.relayFails
		d.relayMu.Unlock()
		if scheduled {
			t.Fatalf("попытка %d: окно бэкоффа взведено раньше быстрых попыток", i)
		}
		if fails != i {
			t.Fatalf("попытка %d: счётчик %d", i, fails)
		}
	}
	// (быстрые+1)-я неудача взводит окно раз в минуту
	d.relayHealthTick(logger)
	d.relayMu.Lock()
	scheduled := !d.relayNextRebind.IsZero()
	fails := d.relayFails
	d.relayMu.Unlock()
	if !scheduled {
		t.Fatal("после быстрых попыток окно бэкоффа не взведено")
	}
	if fails != relayRebindFastAttempts+1 {
		t.Fatalf("счётчик %d, хочу %d", fails, relayRebindFastAttempts+1)
	}
	if left := time.Until(d.relayNextRebind); left <= 0 || left > relayRebindSlowWindow {
		t.Fatalf("окно бэкоффа %v вне (0, %v]", left, relayRebindSlowWindow)
	}
	// тик внутри окна — попытки НЕТ
	d.relayHealthTick(logger)
	if n := strings.Count(strings.Join(lines, "\n"), "переподнятие слушателя не удалось"); n != relayRebindFastAttempts+1 {
		t.Fatalf("попыток переподнятия %d, хочу %d (внутри окна попыток быть не должно)", n, relayRebindFastAttempts+1)
	}
}

// ---- b83f0d40: adopt живого движка вместо спавна конкурента ----

// adoptFixture — procManager с конфигом, проходящим adopt-гейт: proc —
// сконфигурированный движок (p.bin == singbox_bin), health-проба смотрит на
// заданный адрес.
func adoptFixture(t *testing.T, dir, upstream string, pidFn func() int) (*procManager, *proc) {
	t.Helper()
	cfg := &model.Config{}
	cfg.Daemon.SingBoxBin = "/opt/sbin/sing-box"
	cfg.Daemon.RelayUpstream = upstream
	m := &procManager{cfg: cfg, liveEnginePIDFn: pidFn, procs: []*proc{{
		name: "sing-box", bin: "/opt/sbin/sing-box",
		logfile: filepath.Join(dir, "l.log"), pidfile: filepath.Join(dir, "p.pid"),
	}}}
	return m, m.procs[0]
}

// TestEnsure_LiveEngine_Adopted_NoSpawn — pidfile мёртв, но в /proc живой
// sing-box, health-порт отвечает: АДОПТ — pid под менеджмент (pidfile
// переписан), спавна нет, crash-loop состояние сброшено.
func TestEnsure_LiveEngine_Adopted_NoSpawn(t *testing.T) {
	stub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stub health-порта: %v", err)
	}
	defer stub.Close()
	dir := t.TempDir()
	m, p := adoptFixture(t, dir, stub.Addr().String(), func() int { return 4242 })
	// состояние crash-loop от предыдущих FATAL кандидата (поле: «start
	// service: initialize cache-file: timeout» → backoff-петля)
	p.lastStart = time.Now().Add(-time.Minute)
	p.fastDeaths = 2
	p.backoff = time.Minute
	p.nextRetryAt = time.Now().Add(time.Minute)

	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()
	report := m.ensure()

	if got := spawns(); got != 0 {
		t.Fatalf("живой движок: спавн конкурента запрещён, спавнов %d", got)
	}
	if got := readPidFileDirect(t, p.pidfile); got != 4242 {
		t.Fatalf("pidfile должен содержать pid принятого движка 4242, там %d", got)
	}
	if p.backoff != 0 || p.fastDeaths != 0 || !p.nextRetryAt.IsZero() || !p.deferLoggedFor.IsZero() {
		t.Fatal("crash-loop состояние после adopt не сброшено")
	}
	if !strings.Contains(strings.Join(report, "\n"), "принял уже работающий движок") {
		t.Fatalf("нет adopt-строки в отчёте: %v", report)
	}
}

// TestEnsure_LiveEngineUnhealthy_SpawnDeferred_LogOnce — движок жив, но
// health-порт не отвечает: спавн отложен (второго держателя bbolt-lock не
// будет), log-once per эпизод; pidfile чужому pid не отдаётся.
func TestEnsure_LiveEngineUnhealthy_SpawnDeferred_LogOnce(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("порт пробы: %v", err)
	}
	addr := dead.Addr().String()
	dead.Close() // никто не ответит

	dir := t.TempDir()
	m, p := adoptFixture(t, dir, addr, func() int { return 4243 })
	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()

	rep1 := m.ensure()
	if got := spawns(); got != 0 {
		t.Fatalf("живой движок без health: спавн отложен, спавнов %d", got)
	}
	if _, serr := os.Stat(p.pidfile); !os.IsNotExist(serr) {
		t.Fatal("pidfile не должен указывать на непринятый процесс")
	}
	if !p.adoptWaitLogged {
		t.Fatal("log-once метка эпизода не выставлена")
	}
	if !strings.Contains(strings.Join(rep1, "\n"), "не отвечает") {
		t.Fatalf("нет честной строки отложенного спавна: %v", rep1)
	}

	// повторный тик в том же эпизоде — молчит
	m.ensure()
}

// TestEnsure_AdoptGate_SkipsForeignProc — proc не сконфигурированный движок
// (p.bin != singbox_bin / cfg нет): adopt-ветка не активируется вовсе —
// поведение легаси (фикстурные ensure-тесты не должны ловить ложный adopt).
func TestEnsure_AdoptGate_SkipsForeignProc(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{}
	cfg.Daemon.SingBoxBin = "/opt/sbin/sing-box"
	cfg.Daemon.RelayUpstream = "127.0.0.1:1080"
	m := &procManager{cfg: cfg, liveEnginePIDFn: func() int { return 9999 }, procs: []*proc{{
		// фикстурный бинарь не равен singbox_bin — гейт закрыт
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"), pidfile: filepath.Join(dir, "p.pid"),
	}}}
	report := m.ensure()
	joined := strings.Join(report, "\n")
	if strings.Contains(joined, "принял уже работающий движок") || strings.Contains(joined, "не отвечает") {
		t.Fatalf("adopt-гейт пропустил чужой proc: %v", report)
	}
	// легаси-путь: нормальный спавн /bin/sleep, pidfile — его pid
	if got := readPidFileDirect(t, m.procs[0].pidfile); got != m.procs[0].cmd.Process.Pid {
		t.Fatalf("легаси spawn-путь сломан: pidfile %d, cmd pid %d", got, m.procs[0].cmd.Process.Pid)
	}
	_ = m.procs[0].cmd.Process.Kill()
}

// TestScanLiveEnginePID_FindsSelf — прод-скан на реальном /proc находит
// живой процесс по имени бинаря (собственный тестовый бинарь — гарантированно
// живой argv-кандидат).
func TestScanLiveEnginePID_FindsSelf(t *testing.T) {
	if pid := scanLiveEnginePID(filepath.Base(os.Args[0])); pid <= 0 {
		t.Fatalf("scan не нашёл живой процесс по имени %q", filepath.Base(os.Args[0]))
	}
}

// TestCmdlineHasArg_Table — точный argv-токен или путь с хвостом /name;
// подстроки («sing-box.json», аргумент с пробелом) НЕ матчатся.
func TestCmdlineHasArg_Table(t *testing.T) {
	ok := []struct {
		cmdline []byte
	}{
		{[]byte("/opt/sbin/sing-box\x00run\x00-c\x00cfg.json\x00")},
		{[]byte("sing-box\x00run")},
	}
	bad := []struct {
		cmdline []byte
	}{
		{[]byte("kgate\x00--config\x00sing-box.json\x00")}, // подстрока в аргументе
		{[]byte("sh\x00-c\x00/opt/sbin/sing-box run\x00")}, // внутри одного аргумента с пробелом
		{[]byte("sing-boxx\x00run\x00")},                   // префикс чужого имени
	}
	for _, c := range ok {
		if !cmdlineHasArg(c.cmdline, "sing-box") {
			t.Errorf("argv %q должен матчить sing-box", c.cmdline)
		}
	}
	for _, c := range bad {
		if cmdlineHasArg(c.cmdline, "sing-box") {
			t.Errorf("argv %q НЕ должен матчить sing-box", c.cmdline)
		}
	}
}

// TestIsZombieStatus_Table — зомби по строке State /proc/<pid>/status.
func TestIsZombieStatus_Table(t *testing.T) {
	zombie := "Name:\tsing-box\nState:\tZ (zombie)\nTgid:\t123\n"
	alive := "Name:\tsing-box\nState:\tS (sleeping)\nTgid:\t123\n"
	if !isZombieStatus([]byte(zombie)) {
		t.Error("State: Z должен распознаваться как зомби")
	}
	if isZombieStatus([]byte(alive)) {
		t.Error("State: S не должен считаться зомби")
	}
}

// TestEngineHealthy_DialProbe — проба «отвечает ли»: живой TCP-слушатель
// здоров, закрытый порт — нет.
func TestEngineHealthy_DialProbe(t *testing.T) {
	stub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stub: %v", err)
	}
	if !engineHealthy(stub.Addr().String()) {
		t.Error("живой слушатель должен считаться здоровым")
	}
	stub.Close()
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dead-порт: %v", err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	if engineHealthy(deadAddr) {
		t.Error("закрытый порт не должен считаться здоровым")
	}
}
