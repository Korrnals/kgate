package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPtyHelperProcess — child-процесс для тестов PTY-читалки (pattern
// client_test.go: ре-экзек тестового бинаря под env-гейтом). Вывод идёт
// через pty-slave посимвольно-построчными Write — читатель обязан корректно
// дренировать частичные чтения и дожить до EIO/EOF мастера.
func TestPtyHelperProcess(t *testing.T) {
	if os.Getenv("KGATE_TEST_PTY_HELPER") != "1" {
		return
	}
	switch os.Getenv("KGATE_TEST_PTY_MODE") {
	case "large":
		// 3000 строк × ~100 байт ≈ 300 KB — на порядок больше pipe-буфера:
		// клипующая читалка или потерянный хвост видны сразу.
		for i := 0; i < 3000; i++ {
			fmt.Fprintf(os.Stdout, "cfg line %04d %s\x1b[K\r\n", i, strings.Repeat("p", 80))
		}
		fmt.Fprint(os.Stdout, "KGATE_PTY_TAIL_MARKER\r\n")
	case "ansi":
		fmt.Fprint(os.Stdout, "\x1b[Kip hotspot\r\n    \x1b[Khost aa:bb:cc:dd:ee:ff policy VPN\x1b[K\r\n\x1b[2J")
	case "fail":
		fmt.Fprint(os.Stdout, "partial stdout before death\r\n")
		fmt.Fprint(os.Stderr, "boom on stderr\r\n")
		os.Exit(3)
	case "hang":
		time.Sleep(30 * time.Second)
	case "empty":
		// полевой класс 23.12: ноль байт при нулевом exit (обрыв рендера)
	case "garbage":
		// репликация повреждённого рендера гейта v1.19.0: нулевые байты +
		// обрывок чужого вывода; парсер обязан видеть control-мусор
		fmt.Fprint(os.Stdout, "\x00\x00\x00priority: 1200\x1b[K\r\n")
	}
	os.Exit(0)
}

func ptyHelper(t *testing.T, mode string, timeout time.Duration) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestPtyHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		"KGATE_TEST_PTY_HELPER=1",
		"KGATE_TEST_PTY_MODE="+mode,
	)
	return ptyRun(cmd, timeout)
}

// TestPtyRunLargeOutputNoClip — ядро регрессии kgate-002: полный дренаж
// большого вывода через PTY (300 KB >> pipe-буфер 64 KB), хвост не теряется,
// ANSI/CR вычищены, длина побайтно совпадает с ожидаемой.
func TestPtyRunLargeOutputNoClip(t *testing.T) {
	out, err := ptyHelper(t, "large", 30*time.Second)
	if err != nil {
		t.Fatalf("ptyRun: %v", err)
	}
	if !strings.Contains(out, "cfg line 0000") {
		t.Errorf("голова вывода потеряна")
	}
	// хвост — единственное место, куда бьёт клип non-tty ndmc (kgate-001):
	if !strings.Contains(out, "KGATE_PTY_TAIL_MARKER") {
		t.Errorf("хвост вывода потерян — читалка клипует")
	}
	if strings.Contains(out, "\x1b[K") || strings.Contains(out, "\r") {
		t.Errorf("ANSI/CR мусор не вычищен")
	}
	// побайтная сверка: 3000 строк + хвост-маркер (после чистки — \n)
	var want strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&want, "cfg line %04d %s\n", i, strings.Repeat("p", 80))
	}
	want.WriteString("KGATE_PTY_TAIL_MARKER\n")
	if out != want.String() {
		t.Fatalf("вывод ≠ ожиданию: got %d bytes, want %d", len(out), want.Len())
	}
}

// TestPtyRunCapturesTailMarker — маркер в ПОСЛЕДНЕЙ строке выживает (контракт
// «парсеры видят хвост running-config»: привязки ip hotspot растут к концу
// конфига).
func TestPtyRunCapturesTailMarker(t *testing.T) {
	out, err := ptyHelper(t, "large", 30*time.Second)
	if err != nil {
		t.Fatalf("ptyRun: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := lines[len(lines)-1]
	if last != "KGATE_PTY_TAIL_MARKER" {
		t.Errorf("последняя строка = %q, want KGATE_PTY_TAIL_MARKER (хвост потерян)", last)
	}
}

// TestPtyRunCleansANSIAndCR — PTY-рендер (\x1b[K, \r, CSI) вычищается до
// возврата: парсеры демона работают по чистым строкам (truth table 08.11).
func TestPtyRunCleansANSIAndCR(t *testing.T) {
	out, err := ptyHelper(t, "ansi", 30*time.Second)
	if err != nil {
		t.Fatalf("ptyRun: %v", err)
	}
	want := "ip hotspot\n    host aa:bb:cc:dd:ee:ff policy VPN"
	if strings.TrimSpace(out) != want {
		t.Errorf("после чистки = %q, want %q", strings.TrimSpace(out), want)
	}
}

// TestPtyRunExitFailureSurface — не-нулевой exit: (out, err) пара сохраняется,
// err несёт "exit status 3" — вызывающий склеит sh()-совместимый "ERR(...)".
func TestPtyRunExitFailureSurface(t *testing.T) {
	out, err := ptyHelper(t, "fail", 30*time.Second)
	if err == nil {
		t.Fatal("ptyRun должен вернуть ошибку на не-нулевом exit")
	}
	if !strings.Contains(err.Error(), "exit status 3") {
		t.Errorf("err = %v, want 'exit status 3'", err)
	}
	if !strings.Contains(out, "partial stdout before death") {
		t.Errorf("вывод перед смертью потерян: %q", out)
	}
}

// TestPtyRunTimeout — зависший ребёнок: ptyRun отдаёт ошибку в пределах
// таймаута + грейса, процесс реквизируется (SIGHUP по закрытию мастера,
// SIGKILL-страховка), читатель не течёт.
func TestPtyRunTimeout(t *testing.T) {
	start := time.Now()
	_, err := ptyHelper(t, "hang", 500*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("ptyRun должен вернуть ошибку по таймауту")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("ptyRun висел %v — реквизиция не сработала", elapsed)
	}
}

// TestPtyRunGarbageAndEmptyRender — репликация полевого инцидента 23.12
// на живом PTY-механизме: нулевой-байтовый обрывок читается ЦЕЛИКО
// (читалка не клипует, control-байты доживают до классификатора —
// StripANSI их не снимает, и именно это ловит readGarbage), пустой вывод —
// readEmpty. Строка-позитив state: up рядом читается ok — калибровка.
func TestPtyRunGarbageAndEmptyRender(t *testing.T) {
	out, err := ptyHelper(t, "garbage", 30*time.Second)
	if err != nil {
		t.Fatalf("ptyRun(garbage): %v", err)
	}
	if !strings.ContainsRune(out, '\x00') {
		t.Fatalf("control-мусор не дошёл до классификатора: %q", out)
	}
	if state, cls := classifyInterfaceRender(out); cls != readGarbage || state != "" {
		t.Fatalf("рендер = (%q,%s), want garbage — полевой класс не пойман", state, cls)
	}
	out, err = ptyHelper(t, "empty", 30*time.Second)
	if err != nil {
		t.Fatalf("ptyRun(empty): %v", err)
	}
	if _, cls := classifyInterfaceRender(out); cls != readEmpty {
		t.Fatalf("пустой вывод = класс %s, want empty", cls)
	}
}

// TestPtyRunCountersNoLeak — аудит веток закрытия (ok / exit-fail / empty /
// timeout-SIGHUP / exec-fail): gauge возвращается к нулю, total считает
// РЕАЛЬНО запущенные сессии (exec-отказ — не сессия), peak ≥ 1.
func TestPtyRunCountersNoLeak(t *testing.T) {
	baseOpen, baseTotal, _ := PtyCounters()
	for _, mode := range []string{"ansi", "fail", "empty", "garbage"} {
		_, _ = ptyHelper(t, mode, 30*time.Second)
	}
	_, _ = ptyHelper(t, "hang", 500*time.Millisecond) // ветка таймаута: Close+SIGHUP/Kill
	// exec-отказ: команда, которой нет — Start проваливается ДО регистрации
	// сессии (creack закрывает мастер сам).
	bad := exec.Command("/nonexistent-ndmc-binary-kgate-test")
	if _, err := ptyRun(bad, time.Second); err == nil {
		t.Fatal("ptyRun на отсутствующем бинаре обязан ошибкой")
	}
	open, total, peak := PtyCounters()
	if open != baseOpen {
		t.Fatalf("открытых сессий %d ≠ baseline %d — утечка gauge по одной из веток", open, baseOpen)
	}
	if want := baseTotal + 5; total != want {
		t.Fatalf("total %d, want %d (5 сессий: 4 штатных + 1 таймаут; exec-отказ не считается)", total, want)
	}
	if peak < 1 {
		t.Fatalf("peak %d — счётчик пика не жив", peak)
	}
}

// countOpenFDs — снимок числа открытых fd процесса (Linux; /proc/self/fd).
func countOpenFDs(t *testing.T) int {
	t.Helper()
	des, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd недоступен: %v", err)
	}
	return len(des)
}

// TestPtyRunFdMonotonic — fd-монотонность на реальном PTY: N полных циклов
// (штатные, exit-fail, таймаут-реквизиция) НЕ поднимают floor процесса.
// Именно этот инвариант полевого «pty ли?» решал на роутере (/dev = 3 fd);
// здесь он проверяется детерминированно на фейк-нагрузке.
func TestPtyRunFdMonotonic(t *testing.T) {
	// прогреть: аллокатор Go может открыть свои fd на первых циклах
	if _, err := ptyHelper(t, "empty", 30*time.Second); err != nil {
		t.Fatalf("прогрев: %v", err)
	}
	base := countOpenFDs(t)
	for i := 0; i < 6; i++ {
		if _, err := ptyHelper(t, "garbage", 30*time.Second); err != nil {
			t.Fatalf("цикл %d: %v", i, err)
		}
	}
	if _, err := ptyHelper(t, "hang", 500*time.Millisecond); err == nil {
		t.Fatal("hang обязан дать ошибку по таймауту")
	}
	if got := countOpenFDs(t); got > base {
		t.Fatalf("fd floor вырос: base %d → %d — PTY-сессия не закрыла fd на одной из веток", base, got)
	}
}

// TestNdmcExecFailureSurface — склейка ERR-поверхности в ndmc(): на машине
// без /bin/ndmc (workstation) exec-провал обязан дать префикс "ERR(" —
// ndmExecFailed/ndmcFailed на этом стоят. Пропуск на роутере (ndmc есть —
// и трогать живой ndm из тестов нельзя).
func TestNdmcExecFailureSurface(t *testing.T) {
	if _, err := os.Stat("/bin/ndmc"); err == nil {
		t.Skip("/bin/ndmc существует (роутер?) — live-вызов из теста не делаем")
	}
	d := &Daemon{}
	out := d.ndmc("show running-config")
	if !strings.HasPrefix(out, "ERR(") {
		t.Fatalf("ndmc exec-fail = %q, want prefix ERR(", out)
	}
	if !ndmExecFailed(out) || !ndmcFailed(out) {
		t.Errorf("ndmExecFailed/ndmcFailed не увидели exec-провал: %q", out)
	}
}

// TestNdmcRejectsShellMetachars — defense-in-depth wave-1 D6 сохранён при
// переходе на прямой exec.
func TestNdmcRejectsShellMetachars(t *testing.T) {
	d := &Daemon{}
	for _, verb := range []string{"show running-config $(boom)", "show `boom`"} {
		out := d.ndmc(verb)
		if !strings.HasPrefix(out, "ERR(ndmc: cmd rejected") {
			t.Errorf("verb %q прошёл фильтр: %q", verb, out)
		}
	}
}
