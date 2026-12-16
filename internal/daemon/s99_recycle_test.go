package daemon

// s99_recycle_test.go — BUG-S99 hotfix: верификация recycle в
// procManager.restart (старый pid → новый живой pid, 1 ретрай, честная
// ошибка). Паттерн фикстур — cascade_fix_test.go (sleeper на /bin/sh).

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// shrinkStability ужимает stability-окно restart'а (прод 2s) до тестовых
// значений; возвращает restore-функцию.
func shrinkStability(t *testing.T, d time.Duration) func() {
	t.Helper()
	orig := recycleStability
	recycleStability = d
	return func() { recycleStability = orig }
}

func readPid(t *testing.T, pidfile string) int {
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
// новым (pid сменился, ошибка nil). Это контракт «перезапущен» = ДОКАЗАНО,
// а не «start() вернул nil».
func TestProcRestart_RecycleVerified(t *testing.T) {
	restore := shrinkStability(t, 200*time.Millisecond)
	defer restore()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sh", args: []string{"-c", "sleep 30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "p.pid"),
	}}}
	p := m.procs[0]
	if err := m.start(p); err != nil {
		t.Fatalf("первичный старт: %v", err)
	}
	oldPID := readPid(t, p.pidfile)

	if err := m.restart(p); err != nil {
		t.Fatalf("restart должен подтвердить recycle, получил ошибку: %v", err)
	}
	newPID := readPid(t, p.pidfile)
	if newPID == oldPID {
		t.Fatalf("recycle не подтверждён: pid не сменился (%d)", newPID)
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
	dir := t.TempDir()
	// logfile = каталог → OpenFile падает ДО спавна (ни одного процесса),
	// провал детерминированный и бесплатный
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sh", args: []string{"-c", "sleep 30"},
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
	if _, e := os.Stat(filepath.Join(dir, "p.pid")); !os.IsNotExist(e) {
		t.Fatalf("после провала pidfile не должен существовать: %v", e)
	}
}

// TestProcRestart_EngineDiesImmediately_RetryThenHonest — спавн проходит,
// но новый движок умирает в stability-окне (порт занят / скрытый дефект):
// ретрай, после второго мгновенного спавна — честная ошибка «умер сразу»,
// а не тихое «перезапущен» на веру.
func TestProcRestart_EngineDiesImmediately_RetryThenHonest(t *testing.T) {
	restore := shrinkStability(t, 150*time.Millisecond)
	defer restore()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "dier", bin: "/bin/sh", args: []string{"-c", "exit 0"},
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
}

// TestProcRestart_StalePidfile_StillRecycles — граница: движок уже мёртв,
// pidfile протух (сирота с прошлой жизни). restart должен не споткнуться
// (kill по мёртвому pid — тихий no-op) и поднять новый движок с верификацией.
func TestProcRestart_StalePidfile_StillRecycles(t *testing.T) {
	restore := shrinkStability(t, 200*time.Millisecond)
	defer restore()
	dir := t.TempDir()
	m := &procManager{procs: []*proc{{
		name: "sleeper", bin: "/bin/sh", args: []string{"-c", "sleep 30"},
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
	newPID := readPid(t, p.pidfile)
	if newPID == stale {
		t.Fatal("pid не сменился — recycle не было")
	}
	select {
	case <-p.exitCh:
		t.Fatalf("новый движок (pid %d) не жив", newPID)
	case <-time.After(100 * time.Millisecond):
	}
}
