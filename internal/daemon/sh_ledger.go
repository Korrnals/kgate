// sh_ledger.go — журнал sh()-спавнов и валидированная зачистка сирот
// (слайс ndm-budget, поле 20.12; требование TL-гейта по сиротам рестарта).
//
// ПРОБЛЕМА: дети sh() живут в собственной процесс-группе (Setsid — групповой
// kill на таймауте) и УМИРАЮТ ВМЕСТЕ с демоном только если демон жив.
// При рестарте демона (S99 restart/деплой/ребут) уже висящее дерево
// sh+вложенный-процесс перезапускается под init как СИРОТА: pipe-концы и
// interaction с ndm core продолжаются без владельца. Setsid сам по себе
// сирот не чинит — нужен явный реапер на старте нового демона.
//
// Почему НЕ Pdeathsig: (а) сигнал ловится только прямым ребёнком — sh
// обязан был бы сам добивать свою группу по trap, НО шелл-трап НЕ
// срабатывает, пока sh ждёт foreground-внука в $(...) — wedged ndmc внутри
// подстановки откладывает трап навсегда (именно полевой сценарий клина);
// (б) Pdeathsig в Go привязан к нити, зафоркавшей процесс — ретиринг нити
// рантаймом даёт спонтанные убийства живых вызовов. Обе причины закрывают
// вариант «Pdeathsig + trap» как недостоверный; выбран журнал + внешний
// реапер с явной атрибуцией (дисциплина kill-правила 5b7830d2: никакой
// kill по угаданному pid).
//
// ДИСЦИПЛИНА ЗАЧИСТКИ (первый старт демона, до первого тика): каждая запись
// журнала `<pid> <sha256(script)[:16]>` обязана пройти ТРИ проверки до
// группового SIGKILL:
//  1. pid жив (/proc/<pid> существует);
//  2. форма наша: процесс — лидер группы (pgrp == pid, след Setsid в sh());
//  3. атрибуция точная: cmdline = "/bin/sh -c <script>" и sha256(script)
//     совпадает с записью (защита от pid-reuse: чужой процесс, занявший pid
//     мёртвого sh, НЕ убивается — запись просто выбрасывается).
//
// Любая проверка не сошлась → запись выбрасывается БЕЗ kill (fail-open для
// чужих процессов, fail-loud строкой в лог).
package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// shLedgerPath — файл журнала sh-спавнов (на одном носителе с pidfiles,
// /opt/var/run — переживает рестарт демона, не переживает ребут роутера —
// после ребута сирот нет, файл пуст/ отсутствует — sweep молча пуст).
// Тестовый шов: переопределяется на t.TempDir().
var shLedgerPath = "/opt/var/run/kgate-sh-tree.pids"

// shLedgerMu — сериализация чтения/записи журнала: sh() зовут из HTTP-горутин
// и тика параллельно.
var shLedgerMu sync.Mutex

// shScriptHash — атрибуционный отпечаток тела скрипта (pid-reuse защита).
func shScriptHash(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])[:16]
}

// shLedgerAdd — запись живого дерева (pid = лидер группы, Setsid в sh()).
func shLedgerAdd(pid int, script string) {
	shLedgerMu.Lock()
	defer shLedgerMu.Unlock()
	f, err := os.OpenFile(shLedgerPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return // журнал недоступен: зачистка сирот деградирует (loud при sweep), вызов не режется
	}
	defer f.Close()
	fmt.Fprintf(f, "%d %s\n", pid, shScriptHash(script))
}

// shLedgerRemove — дерево завершилось (нормально или по таймауту): запись
// снята, чтобы старт-свип не валидировал живой pid текущего демона зря.
func shLedgerRemove(pid int) {
	shLedgerMu.Lock()
	defer shLedgerMu.Unlock()
	b, err := os.ReadFile(shLedgerPath)
	if err != nil {
		return // нет файла — нет записи
	}
	key := strconv.Itoa(pid)
	var kept []string
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) == 0 {
			continue // whitespace-мусор (рваная строка) — выброшен, как в sweep
		}
		if fields[0] != key {
			kept = append(kept, ln) // чужая запись жива — не сносим
			continue
		}
		// fields[0] == key — запись снимаем
	}
	if len(kept) == 0 {
		_ = os.Remove(shLedgerPath)
		return
	}
	tmp := shLedgerPath + ".new"
	tf, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return // запись осталась — старт-свип отвалидирует и выбросит
	}
	_, _ = tf.WriteString(strings.Join(kept, "\n") + "\n")
	_ = tf.Close()
	_ = os.Rename(tmp, shLedgerPath)
}

// shLedgerSweep — зачистка сирот на старте демона (Run, до первого тика):
// валидированный групповой SIGKILL по каждой записи (контракт в шапке
// файла). Чужой/мёртвый/переиспользованный pid — запись выброшена, kill'а
// нет. True-D-state жертва получает kill по выходе из системного вызова —
// ядро решает, userspace дольше ничего не держит.
func shLedgerSweep(logger func(string)) {
	shLedgerMu.Lock()
	defer shLedgerMu.Unlock()
	b, err := os.ReadFile(shLedgerPath)
	if err != nil {
		return // нет журнала — нет сирот
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	killed := 0
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) != 2 {
			continue // мусорная строка — выброшена
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 {
			continue
		}
		if !shTreeIsOurs(pid, fields[1]) {
			logger("sh-ledger: сирота не подтверждена (pid " + fields[0] + ") — запись выброшена без kill")
			continue
		}
		// Атрибуция сошлась: групповой SIGKILL всей группе (sh + вложенные).
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
			logger("sh-ledger: групповой kill pid " + fields[0] + ": " + err.Error())
		} else {
			killed++
		}
	}
	_ = os.Remove(shLedgerPath)
	if killed > 0 {
		logger(fmt.Sprintf("sh-ledger: подчищено сирот после рестарта: %d", killed))
	}
}

// shTreeIsOurs — трёхчленная валидация записи (жив / лидер группы / наша
// cmdline+hash). Читает /proc напрямую — pid-reuse и чужие процессы
// отсекаются ДО kill.
func shTreeIsOurs(pid int, hash string) bool {
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/stat", pid)); err != nil {
		return false // pid мёртв
	}
	// (2) лидер группы: поле 5 stat (pgrp) == pid — след Setsid в sh().
	statB, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	stat := string(statB)
	// comm может содержать пробелы/скобки — pgrp идёт ЗА закрывающей скобкой
	if i := strings.LastIndexByte(stat, ')'); i >= 0 {
		f := strings.Fields(stat[i+1:])
		if len(f) < 3 { // после comm: state(1) ppid(2) pgrp(3)
			return false
		}
		if f[2] != strconv.Itoa(pid) {
			return false
		}
	}
	// (3) cmdline = /bin/sh -c <script> с совпавшим hash тела.
	cmdB, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	args := strings.Split(strings.TrimRight(string(cmdB), "\x00"), "\x00")
	if len(args) < 3 || args[0] != "/bin/sh" || args[1] != "-c" {
		return false
	}
	return shScriptHash(args[2]) == hash
}
