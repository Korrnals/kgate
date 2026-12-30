package daemon

// sh_ledger_test — зачистка сирот sh-деревьев после рестарта демона
// (TL-гейт слайса ndm-budget): валидированный групповой SIGKILL по журналу,
// pid-reuse защита (чужой процесс под pid мёртвого sh НЕ убивается).
//
// Форма нашей сироты воспроизводится в тесте тем же кодом, что в sh():
// /bin/sh -c <script> в собственной группе (Setsid) + запись журнала с
// отпечатком тела скрипта.
import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// spawnLedgerTree — живое дерево формы sh(): /bin/sh -c script в своей
// группе; возвращает команду (pid лидера = cmd.Process.Pid, пишется в журнал).
func spawnLedgerTree(t *testing.T, script string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("spawn tree: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_, _ = cmd.Process.Wait() // уже отрепано awaitCmdDeath — вернёт ErrProcessDone, игнорируем
	})
	return cmd
}

func writeLedger(t *testing.T, dir string, entries ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "tree.pids"), []byte(strings.Join(entries, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write ledger: %v", err)
	}
}

// procGone — процесс мёртв: нет в /proc ИЛИ зомби (SIGKILL доставлен, ждёт
// репа родителя — в тестах репает t.Cleanup, в проде init после смерти
// демона-родителя).
func procGone(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true // нет в /proc — мёртв
	}
	if i := strings.LastIndexByte(string(b), ')'); i >= 0 {
		f := strings.Fields(string(b)[i+1:])
		return len(f) > 0 && f[0] == "Z"
	}
	return false
}

// awaitProcGone — поллинг-ожидание для процессов, чей exec.Cmd нам недоступен
// (таймаут-ветка sh() хоронит своё дерево сама). Бюджет щедрый (15s) и НЕ
// ослабляет ассерт: смерть всё равно обязательна — просто не гонится с
// машинным часовым поясом доставки SIGKILL под параллельной нагрузкой
// (E3-улика fcbc90f4: 3s флейкал; класс D3-волны — бюджет/событие, не ассерт).
func awaitProcGone(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !procGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: pid %d жив спустя 15s после группового kill", what, pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// awaitCmdDeath — событийное ожидание смерти СВОЕГО ребёнка: SIGKILL доставлен
// группой, смерть наблюдаем по возврату Wait() (без поллинга /proc и без
// почасового бюджета доставки сигнала). Верхняя граница щедрая (30s) —
// ассерт «умереть обязан» не ослаблен (QA-хвост волны-Е, E3-улика fcbc90f4).
func awaitCmdDeath(t *testing.T, cmd *exec.Cmd, what string) {
	t.Helper()
	dead := make(chan error, 1)
	go func() { dead <- cmd.Wait() }()
	select {
	case <-dead:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: pid %d жив спустя 30s после группового kill (событие Wait не вернулось)", what, cmd.Process.Pid)
	}
}

// TestShLedger_SweepKillsValidatedOrphan — валидированная запись = групповой
// SIGKILL: сирота sh-дерева прошлой жизни демона умирает, журнал пуст.
func TestShLedger_SweepKillsValidatedOrphan(t *testing.T) {
	dir := t.TempDir()
	old := shLedgerPath
	shLedgerPath = filepath.Join(dir, "tree.pids")
	t.Cleanup(func() { shLedgerPath = old })

	// та же форма, что в sh(): тело с wrap-суффиксом (dash не вырождается
	// exec-оптимизацией последней команды — sh остаётся лидером группы)
	script := shWrapScript("sleep 60")
	orphan := spawnLedgerTree(t, script)
	pid := orphan.Process.Pid
	writeLedger(t, dir, fmt.Sprintf("%d %s", pid, shScriptHash(script)))

	logs := []string{}
	shLedgerSweep(func(s string) { logs = append(logs, s) })

	awaitCmdDeath(t, orphan, "валидированная сирота")
	if _, err := os.Stat(shLedgerPath); !os.IsNotExist(err) {
		t.Fatalf("журнал не вычищен после sweep: %v", err)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "подчищено сирот после рестарта: 1") {
		t.Fatalf("лог sweep без итога: %v", logs)
	}
}

// TestShLedger_StaleEntryNotKilled_PIDReuse — чужой процесс под pid из
// журнала (bogus hash / не-наша cmdline / не лидер группы) НЕ убивается:
// kill по угаданному pid запрещён, запись только выбрасывается.
func TestShLedger_StaleEntryNotKilled_PIDReuse(t *testing.T) {
	dir := t.TempDir()
	old := shLedgerPath
	shLedgerPath = filepath.Join(dir, "tree.pids")
	t.Cleanup(func() { shLedgerPath = old })

	// (а) наш собственный тестовый процесс — жив, НЕ sh, hash не совпадёт
	selfPID := os.Getpid()
	// (б) процесс-другой-sh с ДРУГИМ телом (hash записи не совпадёт)
	strangerScript := "sleep 60"
	strangerPID := spawnLedgerTree(t, strangerScript).Process.Pid
	otherScript := "sleep 999"
	writeLedger(t, dir,
		fmt.Sprintf("%d %s", selfPID, shScriptHash(otherScript)),     // наш pid, чужой hash
		fmt.Sprintf("%d %s", strangerPID, shScriptHash(otherScript)), // живой sh, но тело другое
	)

	shLedgerSweep(func(string) {})

	if procGone(selfPID) {
		t.Fatal("тестовый процесс убит sweep'ом — атрибуция сломана (pid-reuse)")
	}
	if procGone(strangerPID) {
		t.Fatal("чужое sh-дерево с другим телом убито sweep'ом — hash-атрибуция не работает")
	}
	if _, err := os.Stat(shLedgerPath); !os.IsNotExist(err) {
		t.Fatalf("журнал не вычищен (невалидные записи должны выбрасываться): %v", err)
	}
}

// TestShLedger_DeadPIDEntryDropped — запись с мёртвым pid выбрасывается
// молча (нечего убивать), журнал пуст, sweep не падает.
func TestShLedger_DeadPIDEntryDropped(t *testing.T) {
	dir := t.TempDir()
	old := shLedgerPath
	shLedgerPath = filepath.Join(dir, "tree.pids")
	t.Cleanup(func() { shLedgerPath = old })

	// короткоживущий процесс: pid существует в момент записи, умирает до sweep
	cmd := exec.Command("/bin/sh", "-c", "true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("spawn: %v", err)
	}
	pid := cmd.Process.Pid
	_, _ = cmd.Process.Wait()
	for !procGone(pid) { // дождаться исчезновения из /proc
		time.Sleep(10 * time.Millisecond)
	}
	writeLedger(t, dir, fmt.Sprintf("%d %s", pid, shScriptHash("true")))

	shLedgerSweep(func(string) {})
	if _, err := os.Stat(shLedgerPath); !os.IsNotExist(err) {
		t.Fatalf("журнал не вычищен после записи с мёртвым pid: %v", err)
	}
}

// TestShLedger_Lifecycle — sh() ведёт журнал сам: запись живёт в полёте
// дерева, исчезает по завершении; таймаут-путь снимает запись похоронным
// агентом.
func TestShLedger_Lifecycle(t *testing.T) {
	dir := t.TempDir()
	oldPath := shLedgerPath
	oldTimeout := shTimeout
	shLedgerPath = filepath.Join(dir, "tree.pids")
	shTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		// restore пути под shLedgerMu: похоронный агент таймаут-ветви читает
		// путь под этим же мьютексом (shLedgerRemove) — edge для race-детектора
		shLedgerMu.Lock()
		shLedgerPath = oldPath
		shLedgerMu.Unlock()
		shTimeout = oldTimeout
	})

	// (1) нормальное завершение: запись снята
	if out := sh("echo ok"); out != "ok" {
		t.Fatalf("sh нормальный путь: %q", out)
	}
	if _, err := os.Stat(shLedgerPath); !os.IsNotExist(err) {
		b, _ := os.ReadFile(shLedgerPath)
		t.Fatalf("запись после нормального завершения должна быть снята, журнал: %s", b)
	}

	// (2) в полёте медленного вызова запись ЖИВА (сирота рестарта
	// задокументирована), (3) таймаут: ERR-поверхность + запись снята
	// похоронным агентом + дерево умерло и отрепано
	done := make(chan string, 1)
	go func() { done <- sh("sleep 30") }()

	deadline := time.Now().Add(3 * time.Second)
	var pid int
	for {
		b, err := os.ReadFile(shLedgerPath)
		if err == nil && strings.TrimSpace(string(b)) != "" {
			pid, _ = strconv.Atoi(strings.Fields(strings.TrimSpace(string(b)))[0])
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("запись журнала не появилась у летящего вызова")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pid == 0 || procGone(pid) {
		t.Fatalf("запись в журнале не живой sh-процесс: pid=%d", pid)
	}

	out := <-done // ~shTimeout: ERR-поверхность таймаута
	if !strings.HasPrefix(out, "ERR(sh timeout") {
		t.Fatalf("таймаут-поверхность = %q", out)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(shLedgerPath); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("запись таймаут-вызова не снята похоронным агентом за 3s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	awaitProcGone(t, pid, "таймаут-вызов")
}

// TestShLedgerRemove_GarbageLineNoPanic — рваная whitespace-строка журнала
// не паникует в shLedgerRemove (sweep свой гард len(fields)!=2 имеет,
// remove — не имел; находка P3 волны-13) и не сносит запись живого дерева.
func TestShLedgerRemove_GarbageLineNoPanic(t *testing.T) {
	dir := t.TempDir()
	old := shLedgerPath
	shLedgerPath = filepath.Join(dir, "tree.pids")
	t.Cleanup(func() { shLedgerPath = old })

	script := shWrapScript("sleep 60")
	pid := spawnLedgerTree(t, script).Process.Pid
	live := fmt.Sprintf("%d %s", pid, shScriptHash(script))
	// мусор МЕЖДУ записями: с краёв его съел бы TrimSpace до цикла
	writeLedger(t, dir, live, "   ", "424242 deadbeef0000")

	shLedgerRemove(999999) // чужой pid: до фикса паниковало на мусорной строке

	b, err := os.ReadFile(shLedgerPath)
	if err != nil {
		t.Fatalf("журнал исчез после remove чужого pid: %v", err)
	}
	want := live + "\n424242 deadbeef0000\n"
	if got := string(b); got != want {
		t.Fatalf("журнал после remove = %q, want %q (живые записи целы, мусор выброшен)", got, want)
	}
}
