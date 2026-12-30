package daemon

// policy_hscapture_k7b_test.go — B-3 (QA-лег К7): полнота HS-захвата +
// boot-drift. Улика Т-3: pre-HS после ребута видел 2/6 биндингов (ndm
// дочитывал таблицу hotspot) — до К7-B неполный захват уходил немо, и сверка
// биндингов / вердикты дрейфа строились на 2/6. Здесь: гейт полноты
// (ожидание = декларация ∪ baseline) с ретрай-окном и ГРОМКИМ WARN,
// boot-доклад дрейфа через единую матрицу авторазрешения — READ-ONLY
// (restore-вербы остаются домену deploy). MAC вымышленные (RFC 7084-стиль).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

const (
	hsDevU4 = "aa:bb:cc:00:00:04" // декларирован+baseline, живого нет → U4
	hsDevOK = "aa:bb:cc:00:00:01" // декларирован, живой → полнота
	hsSeg   = "Home"
)

// hsDeclYaml — декларация: два устройства VPN + сегмент VPN.
const hsDeclYaml = `host: 192.0.2.1
policies:
  segments:
    Home: VPN
  devices:
    - mac: aa:bb:cc:00:00:04
      policy: VPN
    - mac: aa:bb:cc:00:00:01
      policy: VPN
`

// hsRunCfgFull — running-config со ВСЕМИ явными биндингами ожидания.
const hsRunCfgFull = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:00:00:04 policy VPN
 host aa:bb:cc:00:00:01 policy VPN
!`

// hsRunCfgPartial — ТОЛЬКО 2/3 явных биндингов (улика Т-3: ndm дочитывает).
const hsRunCfgPartial = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:00:00:01 policy VPN
!`

func hsHotspot() string { return rtHotspot }

// hsTestDaemon — демон с temp-декларацией, baseline-файлом и счётным
// ndmc-фейком (порядок ответов running-config: script[0], script[1], ...,
// последний повторяется).
func hsTestDaemon(t *testing.T, decl, baseline string, runCfgScript []string, cmds *[]string) *Daemon {
	t.Helper()
	dir := t.TempDir()
	sp := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(sp, []byte(decl), 0o600); err != nil {
		t.Fatal(err)
	}
	if baseline != "" {
		if err := os.WriteFile(filepath.Join(dir, "policy-baseline.json"), []byte(baseline), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := model.Parse([]byte(decl))
	if err != nil {
		t.Fatalf("фикстура декларации не разбирается: %v", err)
	}
	cfg.SourcePath = sp
	d := &Daemon{cfg: cfg}
	calls := 0
	d.ndmcFn = func(cmd string) string {
		*cmds = append(*cmds, cmd)
		if cmd == policy.ShowRunningConfigCmd {
			i := calls
			calls++
			if i >= len(runCfgScript) {
				i = len(runCfgScript) - 1
			}
			return runCfgScript[i]
		}
		return hsHotspot()
	}
	return d
}

// hsFastGap — обнуляет паузу между попытками захвата (тесты не спят);
// число попыток считается по чтениям running-config в cmds.
func hsFastGap(t *testing.T) {
	t.Helper()
	hsCaptureGap = 0
	t.Cleanup(func() { hsCaptureGap = 2 * time.Second })
}

// hsRunCfgReads — сколько раз fake ходил в running-config (= число попыток
// захвата).
func hsRunCfgReads(cmds []string) int {
	n := 0
	for _, c := range cmds {
		if strings.Contains(c, policy.ShowRunningConfigCmd) {
			n++
		}
	}
	return n
}

func hsLogger(logs *[]string) func(string) {
	return func(s string) { *logs = append(*logs, s) }
}

// Ретрай-окно: первый захват 2/3, второй полный → полнота восстановлена,
// ноль WARN, ровно две попытки (одна пауза между ними).
func TestHSCaptureGate_RecoversOnRetry(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, hsDeclYaml, `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}`, []string{hsRunCfgPartial, hsRunCfgFull}, &cmds)
	var logs []string
	_, binds, segBinds, note, err := d.rideThroughLiveChecked(hsLogger(&logs), hsCaptureAttempts-1)
	if err != nil {
		t.Fatalf("захват: %v", err)
	}
	if note != "" {
		t.Fatalf("восстановленный захват несёт note: %q", note)
	}
	if len(binds) != 2 || segBinds[hsSeg] != "VPN" {
		t.Fatalf("полный захват не вернулся: binds=%v segs=%v", binds, segBinds)
	}
	if reads := hsRunCfgReads(cmds); reads != 2 {
		t.Fatalf("чтений running-config: %d, want 2 (одна повторная попытка)", reads)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "полнота восстановлена на попытке 2") {
		t.Fatalf("нет строки восстановления полноты: %v", logs)
	}
}

// Улика Т-3: таблица так и не дочиталась (2/3 во всех попытках) → потолок
// попыток, ГРОМКИЙ WARN в лог, честная note в ответе (не немые 2/6).
func TestHSCaptureGate_PersistentlyIncomplete_LoudWarn(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, hsDeclYaml, `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}`, []string{hsRunCfgPartial}, &cmds)
	var logs []string
	_, _, _, note, err := d.rideThroughLiveChecked(hsLogger(&logs), hsCaptureAttempts-1)
	if err != nil {
		t.Fatalf("захват: %v", err)
	}
	if !strings.Contains(note, "HS-захват неполный: 2/3") {
		t.Fatalf("note не несёт N/M: %q", note)
	}
	loud := false
	for _, l := range logs {
		if strings.Contains(l, "[WARN] HS-захват неполный: 2/3") && strings.Contains(l, "Т-3") {
			loud = true
		}
	}
	if !loud {
		t.Fatalf("нет громкого WARN с N/M и ссылкой на улику: %v", logs)
	}
	if reads := hsRunCfgReads(cmds); reads != hsCaptureAttempts {
		t.Fatalf("чтений running-config: %d, want %d (потолок попыток)", reads, hsCaptureAttempts)
	}
}

// Нулевое ожидание (нет декларации и baseline) — гейт мёртв: неполный на
// глаз захват проходит с первой попытки без WARN (поведение легаси).
func TestHSCaptureGate_NoExpectation_Legacy(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, "host: 192.0.2.1\n", "", []string{hsRunCfgPartial}, &cmds)
	var logs []string
	_, _, _, note, err := d.rideThroughLiveChecked(hsLogger(&logs), hsCaptureAttempts-1)
	if err != nil || note != "" {
		t.Fatalf("легаси-путь: note=%q err=%v", note, err)
	}
	if reads := hsRunCfgReads(cmds); reads != 1 {
		t.Fatalf("гейт обязан сделать ровно одну попытку без ожидания, чтений: %d", reads)
	}
	if len(logs) != 0 {
		t.Fatalf("гейт обязан молчать без ожидания: %v", logs)
	}
}

// BOOT-DRIFT: U4 (декларация+baseline знают, живого нет) виден в логе
// загрузки ГРОМКО, с решением из единой матрицы (реставрация) и честной
// оговоркой о неполной таблице. READ-ONLY: ни один байт baseline/декларации
// не изменён, ни одного мутационного верба.
func TestBootPolicyDrift_U4LoudReadOnly(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, hsDeclYaml, `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}`, []string{hsRunCfgPartial}, &cmds)
	declBefore, _ := os.ReadFile(d.cfg.SourcePath)
	baseBefore, _ := os.ReadFile(d.policyBaselineFilePath())

	var logs []string
	d.bootPolicyDrift(hsLogger(&logs))

	joined := strings.Join(logs, "\n")
	for _, want := range []string{
		"строк дрейфа",
		"U4",
		"устройство " + hsDevU4 + ": D=VPN B=VPN L=Ø [U4] — следующий deploy РЕСТАВРИРУЕТ из декларации",
		"device-явная → сегментная → дефолтная",
		"kgate policy set " + hsDevU4 + " none",
		"HS-захват неполный: 2/3",
		"могут быть ложными",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("в boot-докладе нет %q:\n%s", want, joined)
		}
	}
	// сегмент и живое устройство — C0, построчных решений не требуют
	if strings.Contains(joined, "сегмент "+hsSeg+":") {
		t.Fatalf("C0-строки не должны попадать в per-key доклад:\n%s", joined)
	}
	// READ-ONLY: файлы байт-в-байт те же, вербов мутации нет
	if string(declBefore) != hsDeclYaml || string(baseBefore) != `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}` {
		t.Fatal("boot-drift записал файлы (контракт read-only сломан)")
	}
	for _, c := range cmds {
		if strings.Contains(c, "system configuration save") || (strings.Contains(c, "ip hotspot") && !strings.Contains(c, "show")) {
			t.Fatalf("boot-drift сделал мутационный верб: %q", c)
		}
	}
	if reads := hsRunCfgReads(cmds); reads != hsCaptureAttempts {
		t.Fatalf("boot-drift обязан ходить через ретрай-окно полноты, попыток: %d, want %d", reads, hsCaptureAttempts)
	}
}

// Чистое поле: строки сходятся (C0) — одна честная строка без per-key
// решений.
func TestBootPolicyDrift_Clean(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, hsDeclYaml, `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}`, []string{hsRunCfgFull}, &cmds)
	var logs []string
	d.bootPolicyDrift(hsLogger(&logs))
	// кастомный SourcePath фикстуры → контракт 1.19.6 D1-5 добавляет ровно
	// одну строку-предупреждение о расхождении каталогов state (на роутерном
	// раскладе её нет); per-key решений это не добавляет
	var real []string
	warns := 0
	for _, l := range logs {
		if strings.Contains(l, "пути state производны от SourcePath") {
			warns++
			continue
		}
		real = append(real, l)
	}
	if warns != 1 {
		t.Fatalf("кастомный SourcePath обязан дать ровно один WARN о расхождении каталогов state: %v", logs)
	}
	if len(real) != 1 || !strings.Contains(real[0], "требующих решения, нет") {
		t.Fatalf("чистое поле обязано дать одну строку без решений: %v", real)
	}
}

// ndmc вниз: громкий пропуск, никакой классификации (boot не падает).
func TestBootPolicyDrift_NdmDown_SkipLoud(t *testing.T) {
	hsFastGap(t)
	dir := t.TempDir()
	sp := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(sp, []byte(hsDeclYaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Parse([]byte(hsDeclYaml))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SourcePath = sp
	d := &Daemon{cfg: cfg}
	d.ndmcFn = func(string) string { return "[C] ndm: Cli::Main: system failed [0xcffd00d9]" }
	var logs []string
	d.bootPolicyDrift(hsLogger(&logs))
	if len(logs) != 1 || !strings.Contains(logs[0], "классификация пропущена") {
		t.Fatalf("нет громкого пропуска:\n%v", logs)
	}
}

// snapshotHealth: неполный захват → честная note в снапшоте (без ретраев и
// сна — per-API latency недопустима).
func TestSnapshotHealth_BindingsNote(t *testing.T) {
	hsFastGap(t)
	var cmds []string
	d := hsTestDaemon(t, hsDeclYaml, `{"devices":{"aa:bb:cc:00:00:04":"VPN"}}`, []string{hsRunCfgPartial}, &cmds)
	d.dnsH = nil
	s := d.snapshotHealth("api", time.Now())
	if s.BindingsNote == "" || !strings.Contains(s.BindingsNote, "2/3") {
		t.Fatalf("снапшот не несёт note о неполноте: %q", s.BindingsNote)
	}
	if s.BindingsError != "" {
		t.Fatalf("неполный захват — не ошибка чтения: %q", s.BindingsError)
	}
	// snapshotHealth ходит БЕЗ ретрай-окна (per-API сон = latency статуса):
	// ровно одна попытка
	if n := hsRunCfgReads(cmds); n != 1 {
		t.Fatalf("snapshotHealth обязан делать ОДНУ попытку (per-API сон недопустим), чтений: %d", n)
	}
}
