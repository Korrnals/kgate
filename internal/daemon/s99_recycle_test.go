package daemon

// s99_recycle_test.go — BUG-S99: верификация recycle в procManager.restart
// (старый pid → новый живой pid, 1 ретрай, честная ошибка) + wave-2: comm-
// сверка killOwner, счётчик попыток, ветка «pid не сменился». Паттерн
// фикстур — cascade_fix_test.go; бинарь фикстур /bin/sleep (НЕ /bin/sh -c):
// restart проверяет /proc/<pid>/comm против Base(bin), а sh -c 'sleep 30'
// exec-оптимизируется в comm=sleep — сверка бы отвалила.kill по pidfile.

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// startForeignCommFixture — живой процесс с comm, отличным от Base(bin)
// фикстуры («cat» против «sleep»): для comm-сверки killOwner.
func startForeignCommFixture(t *testing.T, dir string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("cat", "/dev/zero")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("фикстура чужого процесса (cat): %v", err)
	}
	return cmd
}

// shrinkStability ужимает stability-окно restart'а (прод 2s) до тестовых
// значений; возвращает restore-функцию.
func shrinkStability(t *testing.T, d time.Duration) func() {
	t.Helper()
	orig := recycleStability
	recycleStability = d
	return func() { recycleStability = orig }
}

// spawnCounter возвращает замыкание-счётчик спавнов + restore.
func spawnCounter(t *testing.T) (func() int32, func()) {
	t.Helper()
	var n atomic.Int32
	prev := spawnHook
	spawnHook = func() { n.Add(1) }
	return func() int32 { return n.Load() }, func() { spawnHook = prev }
}

func readPidFileDirect(t *testing.T, pidfile string) int {
	t.Helper()
	b, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatalf("pidfile %s не читается: %v", pidfile, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		t.Fatalf("pidfile %s мусор: %q", pidfile, string(b))
	}
	return pid
}

// TestProcRestart_RecycleVerified — счастливый путь: живой движок заменяется
// новым (pid сменился, ошибка nil, ровно ОДИН спавн — без лишнего ретрая).
func TestProcRestart_RecycleVerified(t *testing.T) {
	restore := shrinkStability(t, 200*time.Millisecond)
	defer restore()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		// /bin/sleep напрямую (см. заголовок файла): comm совпадает с Base(bin)
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	p := m.procs[0]
	if err := m.start(p); err != nil {
		t.Fatalf("первичный старт: %v", err)
	}
	// счётчик ПОСЛЕ фикстуры: считаем только спавны restart-цикла
	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()
	oldPID := readPidFileDirect(t, p.pidfile)

	if err := m.restart(p); err != nil {
		t.Fatalf("restart должен подтвердить recycle, получил ошибку: %v", err)
	}
	newPID := readPidFileDirect(t, p.pidfile)
	if newPID == oldPID {
		t.Fatalf("recycle не подтверждён: pid не сменился (%d)", newPID)
	}
	if got := spawns(); got != 1 {
		t.Fatalf("счастливый путь = 1 спавн, было %d", got)
	}
	// новый движок жив: exitCh открыт (не закрыт reaper'ом)
	select {
	case <-p.exitCh:
		t.Fatalf("новый движок (pid %d) умер сразу после рестарта", newPID)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestProcRestart_StartFails_OneRetry_HonestError — постоянный провал спавна:
// ровно ОДИН ретрай (2 попытки), затем честная ошибка вместо молчаливого
// расчёта на ensure() следующего тика. Раньше ошибка глоталась (_ = m.start).
func TestProcRestart_StartFails_OneRetry_HonestError(t *testing.T) {
	restore := shrinkStability(t, 200*time.Millisecond)
	defer restore()
	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()
	dir := t.TempDir()
	// logfile = каталог → OpenFile падает ДО спавна (ни одного процесса),
	// провал детерминированный и бесплатный
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: dir, // каталог, не файл
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	err := m.restart(m.procs[0])
	if err == nil {
		t.Fatal("постоянный провал спавна должен вернуть честную ошибку, получили nil")
	}
	if !strings.Contains(err.Error(), "спавн") {
		t.Fatalf("ошибка без причины провала: %v", err)
	}
	if got := spawns(); got != 2 {
		t.Fatalf("ретрай-цикл = ровно 2 попытки, было %d", got)
	}
	if _, e := os.Stat(filepath.Join(dir, "p.pid")); !os.IsNotExist(e) {
		t.Fatalf("после провала pidfile не должен существовать: %v", e)
	}
}

// TestProcRestart_EngineDiesImmediately_RetryThenHonest — спавн проходит,
// но новый движок умирает в stability-окне (порт занят, скрытый дефект):
// ретрай, после второго мгновенного спавна — честная ошибка «умер сразу»,
// а не тихое «перезапущен» на веру. Ровно 2 спавна (1 ретрай).
func TestProcRestart_EngineDiesImmediately_RetryThenHonest(t *testing.T) {
	restore := shrinkStability(t, 150*time.Millisecond)
	defer restore()
	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		// sleep с мусорным интервалом: мгновенный exit, comm корректный
		name: "dier", bin: "/bin/sleep", args: []string{"xx"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	err := m.restart(m.procs[0])
	if err == nil {
		t.Fatal("дважды умерший после спавна движок должен дать честную ошибку, получили nil")
	}
	if !strings.Contains(err.Error(), "умер сразу после спавна") {
		t.Fatalf("нужен вердикт «умер сразу после спавна»: %v", err)
	}
	if got := spawns(); got != 2 {
		t.Fatalf("движок умирает каждый раз = ровно 2 попытки, было %d", got)
	}
}

// TestProcRestart_StalePidfile_StillRecycles — граница: движок уже мёртв,
// pidfile протух (сирота с прошлой жизни). restart должен не споткнуться
// (killOwner по мёртвому comm — ESRCH-путь) и поднять новый движок.
func TestProcRestart_StalePidfile_StillRecycles(t *testing.T) {
	restore := shrinkStability(t, 200*time.Millisecond)
	defer restore()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	p := m.procs[0]
	// протухший pidfile с наверняка несуществующим pid (наш собственный pid
	// исключён kill-логикой; pid > 0 обязателен для честного oldPID-парса)
	stale := os.Getpid() + 4_194_304
	if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(stale)), 0644); err != nil {
		t.Fatalf("фикстура pidfile: %v", err)
	}
	if err := m.restart(p); err != nil {
		t.Fatalf("рестарт поверх протухшего pidfile должен пройти: %v", err)
	}
	newPID := readPidFileDirect(t, p.pidfile)
	if newPID == stale {
		t.Fatal("pid не сменился — recycle не было")
	}
	select {
	case <-p.exitCh:
		t.Fatalf("новый движок (pid %d) не жив", newPID)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestProcRestart_PidNotChanged_HonestRefuse — ветка newPID == oldPID
// (cascade wave-2 P3): readPidfile-seam форсит одинаковые pid'ы — restart
// обязан отказаться подтверждать recycle, отретраить и вернуть честную
// ошибку «pid не сменился» вместо тихого успеха.
func TestProcRestart_PidNotChanged_HonestRefuse(t *testing.T) {
	restore := shrinkStability(t, 150*time.Millisecond)
	defer restore()
	// фиксированный readPidfile: старый и новый pid «совпали»
	prev := readPidfile
	readPidfile = func(string) int { return 4_194_304 }
	defer func() { readPidfile = prev }()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	// живой pidfile для alive-гейта (aliveCheck читает файл напрямую, не seam)
	if err := m.start(m.procs[0]); err != nil {
		t.Fatalf("фикстура живого движка: %v", err)
	}
	// счётчик ПОСЛЕ фикстуры: считаем только спавны restart-цикла
	spawns, restoreHook := spawnCounter(t)
	defer restoreHook()
	err := m.restart(m.procs[0])
	if err == nil {
		t.Fatal("newPID == oldPID должен дать честную ошибку, получили nil")
	}
	if !strings.Contains(err.Error(), "pid 4194304 не сменился") {
		t.Fatalf("нужен вердикт «pid не сменился»: %v", err)
	}
	if got := spawns(); got != 2 {
		t.Fatalf("ветка «не сменился» тоже ретраит: ровно 2 попытки, было %d", got)
	}
}

// TestProcKillOwner_ForeignComm_Refuses — comm-сверка killOwner (cascade
// wave-2 P3): pidfile указывает на чужой процесс (живой cat) — kill
// ОТМЕНЯЕТСЯ с честной ошибкой, чужой процесс выживает.
func TestProcKillOwner_ForeignComm_Refuses(t *testing.T) {
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	p := m.procs[0]
	// чужой живой процесс: comm «cat» != ожидаемому «sleep»
	cmd := startForeignCommFixture(t, dir)
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	if err := os.WriteFile(p.pidfile, []byte(strconv.Itoa(cmd.Process.Pid)), 0644); err != nil {
		t.Fatalf("фикстура pidfile: %v", err)
	}
	err := m.killOwner(p, cmd.Process.Pid)
	if err == nil || !strings.Contains(err.Error(), "чужой процесс") {
		t.Fatalf("kill чужого процесса должен отменяться с ошибкой: %v", err)
	}
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("чужой процесс должен был выжить после отказа kill: %v", err)
	}
}

// TestProcKillOwner_DeadPid_ESRCHSilent — мёртвый pid: comm нечитаем,
// SIGKILL = ESRCH — путь безошибочный (рестарт поверх сироты работает).
func TestProcKillOwner_DeadPid_ESRCHSilent(t *testing.T) {
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sleep", args: []string{"30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	stale := os.Getpid() + 4_194_304 // несуществующий pid, >0
	if err := m.killOwner(m.procs[0], stale); err != nil {
		t.Fatalf("kill мёртвого pid (ESRCH) должен быть тихим: %v", err)
	}
}
