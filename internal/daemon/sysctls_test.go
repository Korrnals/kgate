package daemon

// sysctls_test — сценарии поля 16.12: применение при значениях ниже целевых,
// no-op при уже бо́льших («не понижать»), KGATE_FAIL при отказе записи.
// /proc/sys в тестах НЕ трогается: fakeProcFS — эмуляция procfs поверх map +
// запись скриптов без реального shell.

import (
	"regexp"
	"strings"
	"testing"
)

// sysctlReadLine — форма read-верба applySysctls: `echo "key=$(cat path 2>/dev/null)"`.
var sysctlReadLine = regexp.MustCompile(`echo "([^=]+)=\$\(cat (\S+) 2>/dev/null\)"`)

// sysctlWriteLine — форма write-верба: `printf 'value' > path || echo "KGATE_FAIL:i"`.
var sysctlWriteLine = regexp.MustCompile(`^printf '([^']*)' > (\S+) \|\| echo "KGATE_FAIL:(\d+)"$`)

// fakeProcFS — эмуляция /proc/sys + sh: read-фаза (скрипт с $(cat …))
// отвечает значениями files (непустой путь = пустое значение, как у
// нечитаемого пути), write-фаза (printf-вербы) применяет значения в files —
// или отказывает целиком при failWrite (мёртвый путь/не root).
type fakeProcFS struct {
	files     map[string]string
	writes    []string // write-скрипты по порядку (ассерты формы вербов)
	readErr   bool     // read-фаза возвращает ERR(...) — sh-поверхность отказа
	failWrite bool     // write-фаза возвращает KGATE_FAIL:0
	readCalls int
}

func (f *fakeProcFS) run(script string) string {
	if strings.Contains(script, "$(cat ") {
		f.readCalls++
		if f.readErr {
			return "ERR(exit status 1): sh: cat: I/O error"
		}
		var out []string
		for _, line := range strings.Split(script, "\n") {
			if m := sysctlReadLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				out = append(out, m[1]+"="+f.files[m[2]])
			}
		}
		return strings.Join(out, "\n")
	}
	f.writes = append(f.writes, script)
	if f.failWrite {
		return "sh: can't create /proc/sys/net/core/rmem_max: Permission denied\nKGATE_FAIL:0"
	}
	for _, line := range strings.Split(script, "\n") {
		if m := sysctlWriteLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			f.files[m[2]] = m[1]
		}
	}
	return ""
}

// routerDefaultProc — дефолты ядра на Ultra (поле 16.12): буферы на порядки
// ниже целевых 16MB. Triplets — TAB-разделённые, как печатает ядро.
func routerDefaultProc() map[string]string {
	return map[string]string{
		"/proc/sys/net/core/rmem_max": "212992",
		"/proc/sys/net/core/wmem_max": "212992",
		"/proc/sys/net/ipv4/tcp_rmem": "4096\t87380\t6291456",
		"/proc/sys/net/ipv4/tcp_wmem": "4096\t65536\t4194304",
	}
}

// Тест 1 поля: значения ниже целевых — одна write-фаза с четырьмя вербами
// printf-стиля (KGATE_FAIL-индексы стабильны), значения применились,
// лог молчит; повторный тик — write-фазы больше нет (idempotent).
func TestApplySysctls_BelowTargetsWrites(t *testing.T) {
	f := &fakeProcFS{files: routerDefaultProc()}
	logs := &logcap{}
	d := &Daemon{}
	d.applySysctls(logs.add, f.run)

	if len(f.writes) != 1 {
		t.Fatalf("write-фаз %d, хочу 1", len(f.writes))
	}
	wantVerbs := []string{
		`printf '16777216' > /proc/sys/net/core/rmem_max || echo "KGATE_FAIL:0"`,
		`printf '16777216' > /proc/sys/net/core/wmem_max || echo "KGATE_FAIL:1"`,
		`printf '4096 87380 16777216' > /proc/sys/net/ipv4/tcp_rmem || echo "KGATE_FAIL:2"`,
		`printf '4096 65536 16777216' > /proc/sys/net/ipv4/tcp_wmem || echo "KGATE_FAIL:3"`,
	}
	for i, want := range wantVerbs {
		if !strings.Contains(f.writes[0], want+"\n") && !strings.HasSuffix(f.writes[0], want) {
			t.Errorf("write-скрипт без верба %d в printf-форме:\nхочу %s\nесть %s", i, want, f.writes[0])
		}
	}
	if got := f.files["/proc/sys/net/core/rmem_max"]; got != "16777216" {
		t.Errorf("rmem_max = %q, хочу 16777216", got)
	}
	if got := f.files["/proc/sys/net/ipv4/tcp_rmem"]; got != "4096 87380 16777216" {
		t.Errorf("tcp_rmem = %q, хочу triplet целиком", got)
	}
	if len(logs.lines) != 0 {
		t.Errorf("чистый apply обязан молчать: %v", logs.lines)
	}
	// идемпотентность: значения теперь ≥ целевых — повторный тик не пишет
	d.applySysctls(logs.add, f.run)
	if len(f.writes) != 1 {
		t.Errorf("повторный тик сделал write-фаз (idempotency): %d > 1", len(f.writes))
	}
}

// Тест 2 поля: значения УЖЕ ≥ целевых — запись не начинается вовсе (ни один
// верб не генерится), ручные правки владельца не понижаются.
func TestApplySysctls_AlreadyGreaterNoOp(t *testing.T) {
	f := &fakeProcFS{files: map[string]string{
		"/proc/sys/net/core/rmem_max": "33554432",              // 32MB > 16MB
		"/proc/sys/net/core/wmem_max": "16777216",              // равен — не трогается
		"/proc/sys/net/ipv4/tcp_rmem": "4096\t87380\t16777216", // max равен
		"/proc/sys/net/ipv4/tcp_wmem": "4096\t65536\t33554432", // max больше
	}}
	logs := &logcap{}
	d := &Daemon{}
	d.applySysctls(logs.add, f.run)

	if len(f.writes) != 0 {
		t.Errorf("все значения ≥ целевых — write-скрипт не должен строиться: %q", strings.Join(f.writes, "\n---\n"))
	}
	if f.readCalls != 1 {
		t.Errorf("read-фаз %d, хочу 1", f.readCalls)
	}
	if len(logs.lines) != 0 {
		t.Errorf("steady state обязан молчать: %v", logs.lines)
	}
}

// Тест 2b: mixed-пакет — пишутся ТОЛЬКО нижестоящие таргеты, в порядке
// декларации (KGATE_FAIL-индексы стабильны и без пропущенных).
func TestApplySysctls_MixedWritesOnlyBelowTargets(t *testing.T) {
	f := &fakeProcFS{files: map[string]string{
		"/proc/sys/net/core/rmem_max": "212992",                // ниже — пишется
		"/proc/sys/net/core/wmem_max": "33554432",              // выше — нет
		"/proc/sys/net/ipv4/tcp_rmem": "4096\t87380\t16777216", // max равен — нет
		"/proc/sys/net/ipv4/tcp_wmem": "4096\t65536\t4194304",  // ниже — пишется
	}}
	logs := &logcap{}
	d := &Daemon{}
	d.applySysctls(logs.add, f.run)

	if len(f.writes) != 1 {
		t.Fatalf("write-фаз %d, хочу 1", len(f.writes))
	}
	if !strings.Contains(f.writes[0], `printf '16777216' > /proc/sys/net/core/rmem_max || echo "KGATE_FAIL:0"`) {
		t.Errorf("нижестоящий rmem_max не в скрипте: %s", f.writes[0])
	}
	if !strings.Contains(f.writes[0], `printf '4096 65536 16777216' > /proc/sys/net/ipv4/tcp_wmem || echo "KGATE_FAIL:1"`) {
		t.Errorf("нижестоящий tcp_wmem должен быть вторым вербом (KGATE_FAIL:1): %s", f.writes[0])
	}
	if strings.Contains(f.writes[0], "wmem_max") || strings.Contains(f.writes[0], "tcp_rmem") {
		t.Errorf("значения ≥ целевых не понижаются, а в скрипте: %s", f.writes[0])
	}
}

// Тест 3 поля: отказ записи — маркер KGATE_FAIL ловится, громкий log-once;
// значения не мутируют; повторный тик в том же состоянии молчит.
func TestApplySysctls_WriteFailureLoudOnce(t *testing.T) {
	f := &fakeProcFS{files: routerDefaultProc(), failWrite: true}
	logs := &logcap{}
	d := &Daemon{}
	d.applySysctls(logs.add, f.run)

	if !logs.has("С ОТКАЗАМИ") {
		t.Fatalf("отказ записи не пойман (нет громкого лога): %v", logs.lines)
	}
	if got := f.files["/proc/sys/net/core/rmem_max"]; got != "212992" {
		t.Errorf("фейл не должен мутировать значения: rmem_max = %q", got)
	}
	// log-once: повторный тик — та же аномалия шумит один раз
	d.applySysctls(logs.add, f.run)
	if c := logs.count("С ОТКАЗАМИ"); c != 1 {
		t.Errorf("log-once нарушен: %d громких логов на два тика", c)
	}
}

// Чтение не удалось — запись вслепую НЕ начата («не понижать» не проверить):
// громкий log-once, write-фазы нет.
func TestApplySysctls_ReadFailureNoBlindWrite(t *testing.T) {
	f := &fakeProcFS{files: routerDefaultProc(), readErr: true}
	logs := &logcap{}
	d := &Daemon{}
	d.applySysctls(logs.add, f.run)

	if !logs.has("не читаются") {
		t.Fatalf("отказ чтения должен быть громким: %v", logs.lines)
	}
	if len(f.writes) != 0 {
		t.Errorf("запись вслепую при нечитаемых текущих значениях: %q", f.writes[0])
	}
	d.applySysctls(logs.add, f.run)
	if c := logs.count("не читаются"); c != 1 {
		t.Errorf("log-once нарушен: %d громких логов на два тика", c)
	}
}

// Решение по triplet — по max-компоненту (3-й токен): непарсимое/короткое
// текущее значение → пишем; достаточный max → не трогаем (min/default ядро
// печатает TAB'ами).
func TestSysctlNeedsWrite_TripletMaxComponent(t *testing.T) {
	tgt := sysctlBufTargets[2] // tcp_rmem, triplet
	cases := []struct {
		name    string
		current string
		want    bool
	}{
		{"max ниже цели", "4096\t87380\t6291456", true},
		{"max равен цели", "2048\t16384\t16777216", false},
		{"max выше цели", "4096\t87380\t33554432", false},
		{"пустое", "", true},
		{"мусор", "abc def ghi", true},
		{"токенов меньше трёх", "4096 87380", true},
	}
	for _, tc := range cases {
		if got := sysctlNeedsWrite(tgt, tc.current); got != tc.want {
			t.Errorf("%s: sysctlNeedsWrite(tcp_rmem, %q) = %v, хочу %v", tc.name, tc.current, got, tc.want)
		}
	}
}
