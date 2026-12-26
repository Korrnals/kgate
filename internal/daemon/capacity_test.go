package daemon

// capacity_test — capacity-слайс v1.18.8 (кнопка памяти limits.memory_mb):
//  1. env-рендер движку при спавне — РЕАЛЬНЫЙ procManager.start (паттерн
//     TestProcStart_PidfileFailure_KillsProcess: /bin/sh гарантирован —
//     жёсткая зависимость самого демона), on/off ветки;
//  2. source-пины обеих точек приложения лимита (стиль micro_w13_test.go):
//     SetMemoryLimit в Run и cmd.Env в start() — рефактор «унификация» не
//     должен молча потерять точку;
//  3. S99-рендер GOMEMLIMIT — пин литералов (стиль s99_marker_pin_test.go)
//     + поведенческий прогон той же sed/case-механики локальным sh
//     (POSIX sh/sed есть на любом тестовом хосте — шов-правило 433ae78c:
//     роутерных поверхностей нет);
//  4. статус-поле memory_limit (число или off).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// spawnSleeper — реальный спавн через procManager.start (спящий ребёнок
// снимается defer'ом; exitCh ждёт репу — паттерн cascade_fix_test.go).
func spawnSleeper(t *testing.T, cfg *model.Config) *procManager {
	t.Helper()
	dir := t.TempDir()
	m := &procManager{cfg: cfg, procs: []*proc{{
		name: "sleeper", bin: "/bin/sh", args: []string{"-c", "sleep 30"},
		logfile: filepath.Join(dir, "l.log"),
		pidfile: filepath.Join(dir, "x.pid"),
	}}}
	p := m.procs[0]
	if err := m.start(p); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.exitCh:
		case <-time.After(3 * time.Second):
		}
	})
	return m
}

// on: cmd.Env несёт явный GOMEMLIMIT=256MiB (последний ключ — перебивает
// унаследованный, Go dedup env).
func TestProcStart_EngineEnvGOMEMLIMIT_On(t *testing.T) {
	cfg := &model.Config{}
	cfg.Limits.MemoryMB = 256
	m := spawnSleeper(t, cfg)
	env := m.procs[0].cmd.Env
	if !hasEnv(env, "GOMEMLIMIT=256MiB") {
		t.Fatalf("спавн с limits.memory_mb=256 не несёт GOMEMLIMIT=256MiB в cmd.Env (%d переменных)", len(env))
	}
	if !hasEnv(env, "PATH=") {
		t.Fatal("cmd.Env потерял унаследованный окружающий env (MemoryLimitEnv обязан аппендить к cur, а не заменять)")
	}
}

// off: GOMEMLIMIT движку не навязывается (легаси-поведение: если родительский
// env не содержит переменную — её нет и у ребёнка).
func TestProcStart_EngineEnvGOMEMLIMIT_Off(t *testing.T) {
	cfg := &model.Config{}
	cfg.Limits.MemoryMB = 0
	m := spawnSleeper(t, cfg)
	if hasEnv(m.procs[0].cmd.Env, "GOMEMLIMIT=") && !hasEnv(os.Environ(), "GOMEMLIMIT=") {
		t.Fatal("off: спавн навязал GOMEMLIMIT, которого не было даже в env демона")
	}
}

func hasEnv(env []string, prefix string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

// Source-пины обеих точек приложения лимита (стиль micro_w13_test.go).
func TestCapacity_WiringSourcePins(t *testing.T) {
	s, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatalf("daemon.go не читается: %v", err)
	}
	src := string(s)
	for _, pin := range []struct {
		frag string
		why  string
	}{
		{"debug.SetMemoryLimit(b)", "точка «демон стартует себя»: Run обязан применять лимит себе (иначе ручной serve без S99-env остаётся без кнопки)"},
		{"if b := d.cfg.MemoryLimitBytes(); b > 0 {", "гвард off: нулевой лимит не трогает рантайм (обратимость)"},
		{"cmd.Env = m.cfg.MemoryLimitEnv(os.Environ())", "точка «демон стартует sing-box»: лимит движку через cmd.Env (env-переменной у sing-box нет)"},
	} {
		if n := strings.Count(src, pin.frag); n != 1 {
			t.Errorf("daemon.go: %q встречается %d раз (want 1) — %s", pin.frag, n, pin.why)
		}
	}
}

// S99: пин литералов рендера + поведенческий прогон той же механики sh'ем.
func TestS99_CapacityEnvRender(t *testing.T) {
	s99raw, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	s99 := string(s99raw)
	const sedLine = `MEM_MB=$(sed -n 's/^[[:space:]]*memory_mb:[[:space:]]*"\{0,1\}\([0-9][0-9]*\)"\{0,1\}[[:space:]]*$/\1/p' $CFG 2>/dev/null | head -n 1)`
	const caseLine = `case "$MEM_MB" in ''|0) unset GOMEMLIMIT ;; *) export GOMEMLIMIT="${MEM_MB}MiB" ;; esac`
	for _, lit := range []string{sedLine, caseLine} {
		if !strings.Contains(s99, lit) {
			t.Errorf("examples/S99kgate потерял литерал capacity-рендера:\n  %s", lit)
		}
	}
	// порядок: рендер ДО спавна демона (иначе env не достаётся рантайму)
	if strings.Index(s99, sedLine) > strings.Index(s99, "$DAEMON serve") {
		t.Error("рендер GOMEMLIMIT должен стоять ДО $DAEMON serve (Go-рантайм читает env на старте процесса)")
	}

	// поведенческий прогон: та же sed/case-механика на локальном sh
	dir := t.TempDir()
	script := filepath.Join(dir, "render.sh")
	sh := "#!/bin/sh\nCFG=\"$1\"\n" + sedLine + "\n" + caseLine + "\n" +
		`if [ "${GOMEMLIMIT+x}" = "x" ]; then echo "set:$GOMEMLIMIT"; else echo "unset"; fi` + "\n"
	if err := os.WriteFile(script, []byte(sh), 0755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		yaml string
		want string
	}{
		{"host: r\nlimits:\n  memory_mb: 256\n", "set:256MiB"},
		{"host: r\nlimits:\n  memory_mb: 0\n", "unset"},
		{"host: r\n", "unset"},                                     // секции нет — легаси
		{"host: r\nlimits:\n  memory_mb: \"256\"\n", "set:256MiB"}, // кавычки (setScalar-стиль)
		// inline-коммент (P3-2 ревью 22.12): sed S99 не сматчит → S99-нога off;
		// лимит ДОЛЖЕН выживать через daemon-ноги — ассерт ниже (model.Load).
		{"host: r\nlimits:\n  memory_mb: 256 # x\n", "unset"},
	}
	for i, tc := range cases {
		cfgFile := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(cfgFile, []byte(tc.yaml), 0644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", script, cfgFile).CombinedOutput()
		if err != nil {
			t.Fatalf("case %d: sh: %v (%s)", i, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != tc.want {
			t.Errorf("case %d (%q): рендер %q, want %q", i, tc.yaml, got, tc.want)
		}
	}
	// inline-коммент: S99-нога off, daemon-ноги ON — model.Load парсит 256,
	// SetMemoryLimit/cmd.Env применяют лимит независимо от S99-экспорта.
	legacy := filepath.Join(dir, "inline.yaml")
	if err := os.WriteFile(legacy, []byte("host: r\nlimits:\n  memory_mb: 256 # x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(legacy)
	if err != nil {
		t.Fatalf("model.Load c inline-комментом: %v", err)
	}
	if cfg.Limits.MemoryMB != 256 || cfg.MemoryLimitField() != "256MiB" {
		t.Fatalf("inline-коммент: daemon-нога потеряла лимит (%d/%q), want 256/256MiB", cfg.Limits.MemoryMB, cfg.MemoryLimitField())
	}
}

// Статус-поле: число или off (контракт kgate status).
func TestStatus_MemoryLimitField(t *testing.T) {
	d := statusTestDaemon(t)
	if st := d.status(); st.MemoryLimit != "off" {
		t.Fatalf("легаси-конфиг: memory_limit = %q, want off", st.MemoryLimit)
	}
	d.cfg.Limits.MemoryMB = 256
	if st := d.status(); st.MemoryLimit != "256MiB" {
		t.Fatalf("limits.memory_mb=256: memory_limit = %q, want 256MiB", st.MemoryLimit)
	}
	// Хвост v1.19.0 (гармонизация поезда: dns_state п.5 → conntrack п.2 →
	// guard-поля leg-4 → relay_stats п.1; dns_chain omitempty при unmanaged)
	// + udp-поля ноги obs-cli-v119x внутри relay_stats + route_guard ноги
	// route-loop v1.19.x + osc (вердикт последнего OSC-круга toggle, фаза-1
	// К2, TL §8.1); правило «новые поля только в конец» сохранено байтово.
	if !strings.HasSuffix(statusJSON(t, d), `,"memory_limit":"256MiB","dns_state":"unmanaged","conntrack":"n/a","heap_mb":0,"mem":"ok","relay_stats":{"active":0,"close_idle":0,"close_eof":0,"close_reset":0,"udp_active":0,"close_udp_idle":0,"close_udp_timeout":0,"close_udp_eof":0},"route_guard":"off","osc":"","osc_taken_at":"","stack_since":"","osc_budget":"13m0s","relay_guard":"quiet (нет активных эпизодов)"}`+"\n") {
		t.Fatal("хвост Status-JSON: memory_limit → dns_state → conntrack → heap_mb/mem → relay_stats(+udp) → route_guard (новые поля — только в конец)")
	}
}
