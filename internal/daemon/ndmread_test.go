package daemon

// Тесты строгого чтения ndm-состояния (task:pty-robust-v119x): классы
// рендера (ok/empty/garbage/exec-отказ), bounded-ретрай свежей сессией,
// отсутствие ретрая на ERR-поверхности, seam-обнуление ретраев,
// Debug-диагностика чтения в status.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

func TestClassifyInterfaceRender(t *testing.T) {
	cases := []struct {
		name      string
		out       string
		wantState string
		wantCls   ndmReadClass
	}{
		{"up", "        state: up\n     connected: yes", "up", readOK},
		{"down", "interface Proxy0\n    state: down", "down", readOK},
		{"missing unable", "ndm: unable to find Proxy0", "missing", readOK},
		{"missing unsupported", "unsupported interface type Proxy", "missing", readOK},
		{"ansi up", "\x1b[K        state: up\x1b[K\r\n", "up", readOK},
		// полевой инцидент 23.12: нулевые байты + обрывок чужого рендера
		{"garbage nul fragment", "\x00\x00\x00priority: 1200", "", readGarbage},
		{"garbage fragment no marker", "priority: 1200", "", readGarbage},
		{"garbage mid-state", "state: whatever", "", readGarbage},
		{"empty string", "", "", readEmpty},
		{"empty ws", "  \n\t \n", "", readEmpty},
		{"nul only", "\x00\x00", "", readGarbage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, cls := classifyInterfaceRender(c.out)
			if state != c.wantState || cls != c.wantCls {
				t.Fatalf("classifyInterfaceRender(%q) = (%q,%s), want (%q,%s)",
					c.out, state, cls, c.wantState, c.wantCls)
			}
		})
	}
}

// readSeamDaemon — демон с фейковым ndmcFn, эмулирующим секвенцию рендеров;
// считает число сессий (каждый вызов = новая PTY-сессия в проде).
func readSeamDaemon(t *testing.T, seq func(attempt int) string) (*Daemon, *int) {
	t.Helper()
	d := New(&model.Config{})
	calls := 0
	d.ndmcFn = func(verb string) string {
		if strings.HasPrefix(verb, "show interface ") {
			calls++
			return seq(calls)
		}
		return ""
	}
	return d, &calls
}

func TestNdmInterfaceRead_RetriesGarbageThenUp(t *testing.T) {
	d, calls := readSeamDaemon(t, func(a int) string {
		if a == 1 {
			return "\x00\x00priority: 1200" // битый рендер полевого класса
		}
		return "        state: up\n"
	})
	r := d.ndmInterfaceRead("Proxy0")
	if r.Class != readOK || r.State != "up" {
		t.Fatalf("после ретрая = (%s,%q), want (ok,\"up\")", r.Class, r.State)
	}
	if r.Attempts != 2 || *calls != 2 {
		t.Fatalf("сессий %d (attempts %d), want 2 (garbage → одна свежая PTY)", *calls, r.Attempts)
	}
	if d.proxyState() == "state: unknown" {
		t.Fatal("proxyState обязан видеть up из ретрая")
	}
}

func TestNdmInterfaceRead_BoundedEmpty(t *testing.T) {
	d, calls := readSeamDaemon(t, func(int) string { return "" })
	r := d.ndmInterfaceRead("Proxy0")
	if r.Class != readEmpty {
		t.Fatalf("класс = %s, want empty", r.Class)
	}
	if *calls != 1+ndmReadRetries {
		t.Fatalf("сессий %d, want %d (bounded: первая + ретраи, без бесконечности)", *calls, 1+ndmReadRetries)
	}
	if r.proxyLine() != "state: unknown" {
		t.Fatalf("proxyLine = %q, want state: unknown", r.proxyLine())
	}
}

func TestNdmInterfaceRead_ExecErrNoRetry(t *testing.T) {
	// ERR-поверхность (клин/breaker) НЕ ретраится свежей PTY — лестница
	// breaker'а уже ведёт; иначе 30s вешания × 3 на каждый тик.
	d, calls := readSeamDaemon(t, func(int) string {
		return "ERR(ndm core недоступен: circuit-breaker открыт — вызов не выполнялся)"
	})
	r := d.ndmInterfaceRead("Proxy0")
	if r.Class != readExecErr {
		t.Fatalf("класс = %s, want err", r.Class)
	}
	if *calls != 1 {
		t.Fatalf("сессий %d, want 1 (ERR — без ретрая)", *calls)
	}
}

func TestNdmInterfaceRead_MissingIsNotGarbage(t *testing.T) {
	// presence-отказ — полный легитимный ответ: один вызов, класс ok
	// (fallback-семантика не должна провоцировать ретраи).
	d, calls := readSeamDaemon(t, func(int) string { return "ndm: unable to find Proxy0" })
	r := d.ndmInterfaceRead("Proxy0")
	if r.Class != readOK || r.State != "missing" || *calls != 1 {
		t.Fatalf("missing = (%s,%q,%d), want (ok,missing,1)", r.Class, r.State, *calls)
	}
}

func TestNdmInterfaceRead_SeamZero(t *testing.T) {
	old := ndmReadRetries
	ndmReadRetries = 0
	t.Cleanup(func() { ndmReadRetries = old })
	d, calls := readSeamDaemon(t, func(int) string { return "\x00junk" })
	d.ndmInterfaceRead("Proxy0")
	if *calls != 1 {
		t.Fatalf("сессий %d, want 1 (ретраи выключены сеамом)", *calls)
	}
}

// TestStatusDebugCarriesReadClass — «прочитали мусор» различим в статусе:
// read=garbage attempts=N + pty-счётчики; Proxy0 остаётся честным unknown.
func TestStatusDebugCarriesReadClass(t *testing.T) {
	d, _ := readSeamDaemon(t, func(int) string { return "\x00\x00priority: 1200" })
	d.shFn = func(script string) string {
		if strings.HasPrefix(script, "cat /proc/uptime") {
			return "1337.42 1"
		}
		return ""
	}
	d.clashModeFn = func() string { return "rule" }
	d.cfg.DNS.AAAA = "deny"
	d.cfg.Daemon.RelayListen = "127.0.0.1:1"
	st := d.status()
	if st.Proxy0 != "state: unknown" {
		t.Fatalf("Proxy0 = %q, want state: unknown", st.Proxy0)
	}
	if !strings.Contains(st.Debug, "read=garbage attempts=3") {
		t.Fatalf("Debug = %q, want read=garbage attempts=3", st.Debug)
	}
	if !strings.Contains(st.Debug, "pty_open=") || !strings.Contains(st.Debug, "pty_total=") {
		t.Fatalf("Debug = %q, want pty-счётчики", st.Debug)
	}
}
