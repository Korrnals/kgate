package deploy

// wavee_c12_deploy_test.go — каскад-Е фикс-волна колесо-8 (нога C12-code).
// Карта id брифа колеса-7 — в шапке wavee_c11_deploy_test.go (пункт 8б);
// здесь — находки колеса-8 (W8):
//   п.1 [W8 design D1 + security P2, ГЛАВНОЕ]: бюджет-рукопожатие — exec
//     принимает бюджет вызова (runWithBudget), ndmOnce/ndmStep прокидывают
//     СВОЙ budget+execBudgetGrace; вердикт hung на ndm-пути достижим,
//     фатал-лестница 3×budget жива (прежде stepExecBudget 300s рубил живую
//     ndm-команду раньше caller-таймера, ошибка съедалась step-семантикой).
//   п.2 [W8 security P3]: KGATE_SSH_STEP_BUDGET — кламп (0, 86400] +
//     переполнение int64 (n=9223372037 давал отрицательный Duration →
//     мгновенный kill каждого шага) — warn+дефолт.
//   п.3 [W8 security P3]: kill-путь не-PTY exec безусловно закрывает клиент
//     (fast-path: Run вернулся сразу после sess.Close — прежняя страховка
//     текла живой *ssh.Client при s.client=nil).
//   п.6 [W8 design D5]: tmp-свип НАЧАЛОМ enginePinScript (все ветки, keep в
//     том числе), семейство sing-box.tmp.* добавлено, свой $$ исключён.

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kgate/internal/engineguard"
	"kgate/internal/model"
)

// c12WedgeServer — in-process sshd класса C11-харнеса: exec-запрос получает
// reply, exit-status НЕ отправляется до release() («sleep 30»-клин).
// Возвращает подключённый sshRunner, канал закрытия TCP-соединения серверной
// стороной (ассерт п.3: budget-kill обязан рвать соединение, а не оставлять
// lingering-клиент) и release для t.Cleanup.
func c12WedgeServer(t *testing.T) (*sshRunner, <-chan struct{}, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliSigner, err := ssh.NewSignerFromKey(cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	var holdOnce sync.Once
	release := func() { holdOnce.Do(func() { close(hold) }) }
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	closed := make(chan struct{})
	var closeOnce sync.Once
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				sconn, chans, reqs, herr := ssh.NewServerConn(conn, srvCfg)
				if herr != nil {
					conn.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						newCh.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, inReqs, cerr := newCh.Accept()
					if cerr != nil {
						continue
					}
					go func(ch ssh.Channel, inReqs <-chan *ssh.Request) {
						defer ch.Close()
						for req := range inReqs {
							if req.Type == "exec" {
								req.Reply(true, nil)
								<-hold // клин: exit-status не отправляем
								return
							}
							if req.WantReply {
								req.Reply(false, nil)
							}
						}
					}(ch, inReqs)
				}
				// транспорт умер (любая сторона закрыла TCP) — сигнал в closed
				sconn.Close()
				closeOnce.Do(func() { close(closed) })
			}(conn)
		}
	}()
	cli, derr := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(cliSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if derr != nil {
		t.Fatalf("dial in-process sshd: %v", derr)
	}
	t.Cleanup(func() {
		release()
		cli.Close()
		ln.Close()
	})
	return &sshRunner{client: cli}, closed, release
}

// setBudgetSeams — временно меняет var-seam'ы бюджетов, восстанавливает в
// t.Cleanup.
func setBudgetSeams(t *testing.T, floor, grace time.Duration) {
	t.Helper()
	sf, sg := stepExecBudget, execBudgetGrace
	stepExecBudget, execBudgetGrace = floor, grace
	t.Cleanup(func() { stepExecBudget, execBudgetGrace = sf, sg })
}

// ---- п.1: бюджет-рукопожатие ----

// TestExecBudgetHandshake_C12 — ГЛАВНАЯ находка W8 (design D1 + security P2):
// на клинящей не-PTY команде вердикт ndmOnce обязан быть hung=true (caller-
// таймер выигрывает у exec-watchdog = budget+grace), а НЕ транспортная ошибка
// floor-бюджета. Пре-fix-репродукция: stepExecBudget (floor) заведомо МЕНЬШЕ
// caller-бюджета — старая форма рубила по floor и ndmOnce получал ошибку.
func TestExecBudgetHandshake_C12(t *testing.T) {
	s, _, _ := c12WedgeServer(t)
	// floor ниже caller-бюджета: именно этот порядок раньше делал hung
	// недостижимым (300s floor < 600s ndmScriptBudget на поле).
	setBudgetSeams(t, 300*time.Millisecond, 30*time.Second)
	r := &Runner{ssh: s}

	t0 := time.Now()
	_, err, hung := r.ndmOnce("sleep 30", 2*time.Second)
	el := time.Since(t0)
	if !hung {
		t.Fatalf("зависшая ndm-команда НЕ дала hung (вердикт err=%v) — бюджет-рукопожатие мёртво, лестница снова мертва", err)
	}
	if err != nil {
		t.Fatalf("hung-вердикт обязан идти БЕЗ транспортной ошибки: %v", err)
	}
	if el < time.Second || el > 5*time.Second {
		t.Fatalf("caller-таймер не выиграл гонку за бюджет (2s): %v", el)
	}
}

// c12BudgetProbe — транспорт-зонд: пишет каждый переданный budget, считает
// discardTransport, висит на blockRun (как fakeTransport).
type c12BudgetProbe struct {
	mu       sync.Mutex
	budgets  []time.Duration
	discards int
	block    chan struct{}
}

func (p *c12BudgetProbe) run(string) (string, error) { <-p.block; return "", nil }
func (p *c12BudgetProbe) ptyRun(string) (string, error) {
	<-p.block
	return "", nil
}
func (p *c12BudgetProbe) upload([]byte, string) error { return nil }
func (p *c12BudgetProbe) runWithBudget(_ string, budget time.Duration) (string, error) {
	p.mu.Lock()
	p.budgets = append(p.budgets, budget)
	p.mu.Unlock()
	<-p.block
	return "", nil
}
func (p *c12BudgetProbe) discardTransport() {
	p.mu.Lock()
	p.discards++
	p.mu.Unlock()
}

// TestExecBudgetHandshakeLadder_C12 — лестница ndmStep на транспортном
// шве: каждая попытка обязана дойти до транспорта с budget+grace
// (grace > 0 — caller выигрывает), между hung-попытками — смена транспорта
// (discard), финал — ошибка ×ndmcAttempts (ветка r.fatal достижима).
func TestExecBudgetHandshakeLadder_C12(t *testing.T) {
	p := &c12BudgetProbe{block: make(chan struct{})}
	defer close(p.block)
	setBudgetSeams(t, stepExecBudget, 50*time.Millisecond)
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	r.ssh = p
	budget := 300 * time.Millisecond
	_, err := r.ndmStep("c12 ladder", `ndmc -c "show interface Proxy0"`, budget)
	if err == nil {
		t.Fatal("лестница не вернула ошибку по исчерпании попыток — fatal недостижим")
	}
	if !strings.Contains(err.Error(), "×3 попыток") {
		t.Fatalf("ошибка не финальная hang-ветка: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.budgets) != ndmcAttempts {
		t.Fatalf("попыток транспорта %d, want %d", len(p.budgets), ndmcAttempts)
	}
	for i, b := range p.budgets {
		if b != budget+50*time.Millisecond {
			t.Fatalf("попытка %d: транспорт вызван с бюджетом %v, want caller %v + grace (рукопожатие W8 D1)", i+1, b, budget)
		}
	}
	if p.discards != ndmcAttempts-1 {
		t.Fatalf("смена транспорта между попытками: discard=%d, want %d (kill-таймер предыдущей попытки не должен задовать следующую)", p.discards, ndmcAttempts-1)
	}
	if r.Failures() != 1 {
		t.Fatalf("failures=%d, want 1", r.Failures())
	}
}

// TestBudgetKillClosesClient_C12 — W8 security P3 (fast-path утечка):
// превышение бюджета обязано ЗАКРЫТЬ TCP-соединение (server-side observed),
// без ожидания возврата Run: прежняя страховка client.Close жила только на
// inner-timeout'е джойна, а fast-path (Run вернулся сразу после sess.Close)
// оставлял живой клиент при s.client=nil. Плюс: floor stepExecBudget остался
// для вызовов без бюджета.
func TestBudgetKillClosesClient_C12(t *testing.T) {
	s, closed, _ := c12WedgeServer(t)
	setBudgetSeams(t, 5*time.Minute, 30*time.Second) // floor щедр: убивать должен CALLER-бюджет

	t0 := time.Now()
	_, err := s.runWithBudget("sleep 30", 1*time.Second)
	el := time.Since(t0)
	if err == nil || !strings.Contains(err.Error(), "step budget exceeded (1s)") {
		t.Fatalf("budget-kill не назвал свой бюджет: %v", err)
	}
	if el > 10*time.Second {
		t.Fatalf("kill не уложился в caller-бюджет: %v", el)
	}
	if s.client != nil {
		t.Fatal("транспорт после budget-kill не ядовит (s.client != nil)")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("budget-kill оставил живое TCP-соединение (lingering клиент — fast-path утечка W8)")
	}

	// floor: run() без бюджета — по stepExecBudget (в сообщении — floor).
	s2, _, _ := c12WedgeServer(t)
	setBudgetSeams(t, 400*time.Millisecond, 30*time.Second)
	t0 = time.Now()
	_, err = s2.run("sleep 30")
	if err == nil || !strings.Contains(err.Error(), "step budget exceeded (400ms)") {
		t.Fatalf("floor для безбюджетного run потерян: %v", err)
	}
	if time.Since(t0) > 10*time.Second {
		t.Fatal("floor-kill не своевременен")
	}
}

// ---- п.2: KGATE_SSH_STEP_BUDGET (кламп + обе ветки, W8 quality P3-3) ----

// c12CaptureStderr — перехват os.Stderr на время fn. W9 quality P3-4:
// defer-страховка восстановления os.Stderr и закрытия писателя на ВЕТКЕ
// ПАНИКИ (прежде fn с паникой оставлял os.Stderr указывающим в мёртвый
// пайп — весь дальнейший вывод теста терялся, и класс «panic в fn» ещё и
// вешал копировщик на не закрытом wr); читающий конец закрывает сам
// копировщик после EOF, двойной Close идемпотентен (ошибки глушатся —
// это харнесс).
func c12CaptureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = wr
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		_, _ = io.Copy(&sb, rd)
		_ = rd.Close()
		done <- sb.String()
	}()
	defer func() {
		_ = wr.Close()
		os.Stderr = orig
	}()
	fn()
	_ = wr.Close()
	os.Stderr = orig
	return <-done
}

func TestStepBudgetFromEnv_C12(t *testing.T) {
	cases := []struct {
		name     string
		val      string
		want     time.Duration
		wantWarn bool
	}{
		{"валидный", "60", 60 * time.Second, false},
		{"граница 1", "1", 1 * time.Second, false},
		{"граница 86400", "86400", 86400 * time.Second, false},
		{"ноль", "0", defaultStepExecBudget, true},
		{"отрицательное", "-5", defaultStepExecBudget, true},
		{"переполнение Duration", "9223372037", defaultStepExecBudget, true},
		{"переполнение int", "99999999999999999999", defaultStepExecBudget, true},
		{"выше клампа", "86401", defaultStepExecBudget, true},
		{"не число", "abc", defaultStepExecBudget, true},
		{"пусто (unset-легально)", "   ", defaultStepExecBudget, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("KGATE_SSH_STEP_BUDGET", c.val)
			var got time.Duration
			warn := c12CaptureStderr(t, func() { got = stepBudgetFromEnv() })
			if got != c.want {
				t.Fatalf("stepBudgetFromEnv(%q) = %v, want %v", c.val, got, c.want)
			}
			if hasWarn := strings.Contains(warn, "KGATE_SSH_STEP_BUDGET"); hasWarn != c.wantWarn {
				t.Fatalf("warn для %q: %v, want %v (текст: %q)", c.val, hasWarn, c.wantWarn, warn)
			}
			// W9 quality: warn обязан называть дефолт из константы, а не
			// хардкод-литерал «300» (дрейф строки↔значения — тот класс,
			// для которого существует этот поезд).
			if c.wantWarn && !strings.Contains(warn, fmt.Sprintf("дефолт %d", int(defaultStepExecBudget/time.Second))) {
				t.Fatalf("warn не называет defaultStepExecBudget: %q", warn)
			}
		})
	}
	// unset — вообще без шума и без предупреждения
	t.Run("unset", func(t *testing.T) {
		t.Setenv("KGATE_SSH_STEP_BUDGET", "")
		got := ""
		warn := c12CaptureStderr(t, func() {
			if d := stepBudgetFromEnv(); d != defaultStepExecBudget {
				got = d.String()
			}
		})
		if got != "" {
			t.Fatalf("unset должен давать дефолт 5m, получил %s", got)
		}
		if strings.Contains(warn, "KGATE_SSH_STEP_BUDGET") {
			t.Fatalf("пустое значение не должно шуметь: %q", warn)
		}
	})
}

// ---- п.1/п.9: инварианты (статика в духе W4) ----

// TestStepBudgetInvariant_C12 — инвариант бюджета ndm-пути: либо floor не
// ниже агрегатного ndm-бюджета, ЛИБО реализован per-call override (реализован
// — C12). Статические пины (grep-статика Go-тестом, стиль W4):
//   - ndmOnce ходит в транспорт ТОЛЬКО через ndmCall (никаких прямых
//     r.ssh.run на ndm-пути: не-PTY вызов ndm-пути не идёт с бюджетом
//     меньше caller — пункт 9 брифа);
//   - ndmOnce передаёт в транспорт execBudget = budget+execBudgetGrace
//     (сумма считается ДО go func() — seam-детерминизм);
//   - exec-таймер не-PTY ветки = параметр budget (stepExecBudget — только
//     floor при <=0);
//   - kill-ветка: безусловный Close вызываемого клиента + идентичностный
//     гейд ядовитости;
//   - ndmStep/ndmVerifyStandby: смена транспорта между hung-попытками.
func TestStepBudgetInvariant_C12(t *testing.T) {
	dep, err := os.ReadFile("deploy.go")
	if err != nil {
		t.Fatal(err)
	}
	ss, err := os.ReadFile("ssh.go")
	if err != nil {
		t.Fatal(err)
	}
	deploySrc, sshSrc := string(dep), string(ss)

	// Числовой инвариант (формулировка брифа): stepExecBudget ≥ ndmScriptBudget
	// ИЛИ per-call override. Override = ndmOnce считает budget+execBudgetGrace
	// на горутина-вызывающем стеке (seam-детерминизм -race) и передаёт сумму
	// в ndmCall → runWithBudget(execBudget).
	perCallOverride := strings.Contains(deploySrc, "execBudget := budget + execBudgetGrace") &&
		strings.Contains(deploySrc, "runWithBudget(script, execBudget)")
	if stepExecBudget < ndmScriptBudget && !perCallOverride {
		t.Fatalf("floor %v < ndmScriptBudget %v при отсутствии per-call override — hung на ndm-пути недостижим (W8 D1 регресс)", stepExecBudget, ndmScriptBudget)
	}
	if execBudgetGrace <= 0 {
		t.Fatal("execBudgetGrace ≤ 0: caller-таймер проигрывает гонку двух таймеров")
	}
	for _, b := range []time.Duration{ndmScriptBudget, ndmProbeBudget, ndmVerifyBudget, ndmCompBudget, ndmSaveBudget} {
		if b <= 0 || b+execBudgetGrace <= b {
			t.Fatalf("ndm-бюджет %v вне инварианта (budget+grace > budget)", b)
		}
	}
	if !perCallOverride {
		t.Fatal("ndmCall не прокидывает budget+execBudgetGrace в runWithBudget")
	}
	// ndmOnce: только через ndmCall; прямого r.ssh.run в теле нет.
	i := strings.Index(deploySrc, "func (r *Runner) ndmOnce(")
	if i < 0 {
		t.Fatal("ndmOnce не найден")
	}
	body := deploySrc[i:]
	// Тело — до колонного закрывающего скобичка функции (не до следующего
	// func: док-комментарий ndmCall между ними упоминает Seam-имена).
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j+3]
	}
	if !strings.Contains(body, "r.ndmCall(script, execBudget)") {
		t.Fatalf("тело ndmOnce не через ndmCall(execBudget):\n%s", body)
	}
	// Seam-детерминизм (-race wavee_c12): внутри go func() глобалов быть не
	// должно — execBudgetGrace читается ДО спавна.
	goStart := strings.Index(body, "go func()")
	if goStart < 0 {
		t.Fatal("ndmOnce не гонит транспорт в горутине")
	}
	if strings.Contains(body[goStart:], "execBudgetGrace") || strings.Contains(body[goStart:], "stepExecBudget") {
		t.Fatal("goroutine транспорта ndmOnce читает бюджетный seam (race с восстановлением шва; сумма считается до go func())")
	}
	if strings.Contains(body, "r.ssh.run(") {
		t.Fatal("ndmOnce ходит в r.ssh.run напрямую (floor может опередить caller — регресс W8 D1)")
	}
	// exec: таймер = budget; stepExecBudget — только как default floor.
	if !strings.Contains(sshSrc, "case <-time.After(budget):") {
		t.Fatal("не-PTY таймер exec не на параметре budget")
	}
	if strings.Contains(sshSrc, "case <-time.After(stepExecBudget):") {
		t.Fatal("exec всё ещё рвёт по глобальному stepExecBudget (floor должен быть только default'ом)")
	}
	if !strings.Contains(sshSrc, "budget = stepExecBudget") {
		t.Fatal("floor stepExecBudget для вызовов без бюджета потерян")
	}
	// kill-ветка: безусловное закрытие транспорта вызова + идентичностный гейд.
	if !strings.Contains(sshSrc, "_ = cli.Close()") || !strings.Contains(sshSrc, "if s.client == cli") {
		t.Fatal("kill-ветка exec потеряла безусловный client.Close или идентичностный гейд (W8 D1/P3)")
	}
	// лестница: discard между hung-попытками (обеим контурам).
	if n := strings.Count(deploySrc, "r.ndmDiscardTransport()"); n < 2 {
		t.Fatalf("смена транспорта между попытками не на обоих ndm-контурах (n=%d)", n)
	}
}

// ---- п.6: tmp-свип на вершине enginePinScript ----

// c12SweepReplacer — sandbox-подмена констант в тексте свипа.
func c12SweepReplacer(pinFile, evDir string) *strings.Replacer {
	return strings.NewReplacer(
		engineguard.PinPath, pinFile,
		filepath.Dir(engineguard.BackupPath), evDir,
	)
}

func TestEnginePinScript_TmpSweepTop_C12(t *testing.T) {
	// форма: свип из четырёх семейств (sing-box.tmp.* — новое W8-D5), с
	// исключением своего $$, лежит НАЧАЛОМ скрипта на КАЖДОЙ ветке вердикта
	// (mkdir → свип → тело ветки); evidence-блок свип больше НЕ содержит.
	sweep := tmpSweepLines()
	for _, fam := range []string{".tmp.*", "sing-box.tmp.*", "sing-box.seed.*", "sing-box.refresh.*", "*.$$) continue"} {
		if !strings.Contains(sweep, fam) {
			t.Fatalf("tmpSweepLines потеряла %q:\n%s", fam, sweep)
		}
	}
	if strings.Contains(evidenceRetentionLines(filepath.Dir(engineguard.BackupPath)), "engine.pin.tmp") {
		t.Fatal("свип остался в evidence-блоке (W8-D5: переехал на вершину)")
	}
	keep := enginePinScript(enginePinDecision{Action: pinKeep, Reason: "инвариантный тест"})
	firstNL := strings.Index(keep, "\n")
	if !strings.HasPrefix(keep[firstNL+1:], tmpSweepLines()) {
		t.Fatalf("keep-ветка без свипа на вершине (после mkdir):\n%s", keep)
	}

	// поведенчески (c11-харнес, расширено): обычный pinKeep-прогон сносит
	// чужие осколки прошлого прогона всех четырёх семейств.
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "engine.pin")
	scr := c12SweepReplacer(pinFile, evDir).Replace(keep)
	planted := []string{
		pinFile + ".tmp.9987654",
		filepath.Join(evDir, "sing-box.tmp.9987653"),
		filepath.Join(evDir, "sing-box.seed.9987652"),
		filepath.Join(evDir, "sing-box.refresh.9987651"),
	}
	for _, f := range planted {
		if err := os.WriteFile(f, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := c11FakeFS(t, dir, scr, nil)
	if !strings.Contains(out, "живой пин НЕ перезаписан") {
		t.Fatalf("keep-эхо пропало:\n%s", out)
	}
	for _, f := range planted {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("pinKeep-прогон не снёс чужой осколок: %s (W8-D5 keep обязан свипить)", f)
		}
	}

	// свой $$ не трогается: тот же sh создаёт engine.pin.tmp.<pid> (двойные
	// кавычки — $$ раскрывается, в отличие от single-quote литерала) и тут
	// же гонит свип (перестановка-устойчивость инварианта tmp.$$, комментарий
	// enginePinScript write-ветки).
	scrSelf := "touch \"" + pinFile + ".tmp.$$\" \"" + pinFile + ".tmp.9987650\"\n" +
		c12SweepReplacer(pinFile, evDir).Replace(sweep)
	out2 := c11FakeFS(t, dir, scrSelf, nil)
	if strings.TrimSpace(out2) != "" {
		t.Fatalf("свип со своим $$ не тихий:\n%s", out2)
	}
	if _, err := os.Stat(pinFile + ".tmp.9987650"); err == nil {
		t.Fatal("чужой осколок пережил свип")
	}
	matches, err := filepath.Glob(pinFile + ".tmp.*")
	if err != nil {
		t.Fatal(err)
	}
	// выжить обязан СВОЙ tmp.$$ (suffix = pid того же sh), чужой — снестись;
	// если свип перепутал стороны — здесь ровно ноль или неверный хвост.
	if len(matches) != 1 {
		t.Fatalf("свип тронул СВОЙ tmp.$$ (или пощадил лишнее): %v", matches)
	}
}
