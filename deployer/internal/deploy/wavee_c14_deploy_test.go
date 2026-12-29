package deploy

// wavee_c14_deploy_test.go — каскад-Е фикс-волна колесо-10 (нога C14-code).
// Карта id брифа колеса-10 (TL-верифицированные находки design/quality/security
// ног круга-10):
//   п.1 [W10 design F-1]: prereq-шаг канала setup-ревизии (opkg update+install
//     openssh-server) идёт под СВОИМ бюджетом opkgStepBudget через общий
//     seam runBudgetSeam — зеркало opkgDepsStep/Files(); floor 300s с
//     hard-abort семантикой шага канала ложно красил WAN-линки.
//   п.2 [W10 design F-2]: взаимный гейт destroy↔deploy.epoch — зеркало
//     purgeDeployEpochRefusal на входе Destroy (рядом с purgeWindowRefusal),
//     fail-closed; живые пины C13 сохранены (тексты — общее ядро
//     destructiveDeployEpochRefusal).
//   п.3 [W10 design F-3]: координация ВХОДА setup (bootstrap/ревизия
//     мутируют ДО choke'а runDeployStages): живой reinstall.window и
//     доказанный BUSY purge-lease = громкий отказ; транспорт/мусор/
//     протухший = fail-open (setup — recovery-путь, состояние не сносит).
//   п.6 [W10 security П3-1]: честная оговорка будущего штампа в текстах
//     гейтов деструктивной пары («окно ≤TTL» + «для штампа из будущего
//     блок тянется до stamp+TTL»).

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- п.1: prereq канала под своим бюджетом ----

// c14ChannelProbe — реплика c13BudgetProbe-пинна (бриф): пишет каждый бюджет
// runWithBudget; прямой run — регресс-сигнал floor-пути. Отличие —
// runWithBudget отвечает «chan:prereq-ok» (шаг проверяет вердикт вывода).
type c14ChannelProbe struct {
	c13BudgetProbe
}

func (p *c14ChannelProbe) runWithBudget(_ string, b time.Duration) (string, error) {
	p.mu.Lock()
	p.budgets = append(p.budgets, b)
	p.mu.Unlock()
	return "chan:prereq-ok\n", nil
}

// TestChannelPrereqBudget_C14 — поведенческий пин seam'а (W10 design F-1):
// ровно ОДИН runWithBudget с opkgStepBudget, НОЛЬ plain run. Прежняя форма
// (s.runner.run) гнала WAN-ветку prereq через floor stepExecBudget с
// hard-abort: 3G/satellite краснели штатно и рвали ревизию.
func TestChannelPrereqBudget_C14(t *testing.T) {
	p := &c14ChannelProbe{}
	s := &setupRun{runner: p}
	setBudgetSeams(t, 1*time.Millisecond, 30*time.Second) // floor мал: run/budget различимы

	if err := s.channelPrereqStep(); err != nil {
		t.Fatalf("channelPrereqStep под бюджетом: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.budgets) != 1 {
		t.Fatalf("prereq канала пошёл не единственным runWithBudget-вызовом: budgets=%v runs=%d", p.budgets, p.runs)
	}
	if p.budgets[0] != opkgStepBudget {
		t.Fatalf("prereq канала вызван с бюджетом %v, want opkgStepBudget %v (без своего бюджета шаг снова под floor — регресс W10 F-1)", p.budgets[0], opkgStepBudget)
	}
	if p.runs != 0 {
		t.Fatalf("prereq канала тронул безбюджетный путь (run/floor): runs=%d", p.runs)
	}
}

// TestChannelPrereqFallbackFake_C14 — фик транспорта без runWithBudget
// получает plain run (тот же контракт фоллбека, что stepBudget/ndmCall):
// шов необязателен для носителя, иначе чужие фикы покраснели бы на
// голом type-assert'е.
func TestChannelPrereqFallbackFake_C14(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) { return "chan:prereq-ok", nil }}
	s := &setupRun{runner: tr}
	if err := s.channelPrereqStep(); err != nil {
		t.Fatalf("plain-run фоллбек prereq: %v", err)
	}
	if !ranScriptContaining(tr, "opkg install openssh-server") {
		t.Fatalf("фик без runWithBudget не получил plain-run фоллбек: %v", tr.scripts)
	}
}

// TestChannelPrereqVerdictHardAbort_C14 — вердикт-семантика шага сохранена:
// вывод без «chan:prereq-ok» (rc=0!) = ошибка, ревизия обрывается (бюджетный
// путь не размягчил hard-abort prereq).
func TestChannelPrereqVerdictHardAbort_C14(t *testing.T) {
	p := &c14ChannelProbeNoMarker{}
	s := &setupRun{runner: p}
	err := s.channelPrereqStep()
	if err == nil || !strings.Contains(err.Error(), "prereq канала не выполнен") {
		t.Fatalf("prereq без вердикт-маркера прошёл тихо: %v", err)
	}
}

type c14ChannelProbeNoMarker struct{ c14ChannelProbe }

func (p *c14ChannelProbeNoMarker) runWithBudget(_ string, _ time.Duration) (string, error) {
	return "chan:ERR-sshd-missing", nil
}

// ---- п.2 + п.6: destroy↔deploy.epoch ----

// TestDestroyDeployEpochGate_C14 — поведенческий пин зеркала (W10 design
// F-2), ряд зеркален TestPurgeDeployEpochGate_C13: живой штамп → отказ с
// «идёт deploy — destroy отложен» (отказ называет операцию);
// истёкший/мусорный/ABSENT → проходит (паритет daemon.deployInFlight);
// будущий (clock skew) → отказ + честная оговорка stamp+TTL (W10 security
// П3-1); транспорт-ошибка → отказ fail-closed с хинтом повтора destroy;
// dry — ноль контактов.
func TestDestroyDeployEpochGate_C14(t *testing.T) {
	live := fmt.Sprintf("%d", time.Now().Add(-30*time.Second).Unix())
	stale := fmt.Sprintf("%d", time.Now().Add(-2*DeployInFlightTTL).Unix())
	future := fmt.Sprintf("%d", time.Now().Add(time.Hour).Unix())
	cases := []struct {
		name     string
		body     string
		failTr   bool
		wantErr  string
		wantFail int
	}{
		{"живой штамп", live, false, "идёт deploy — destroy отложен", 1},
		{"истёкший (≥TTL)", stale, false, "", 0},
		{"мусорное тело", "не-число-вовсе", false, "", 0},
		{"пусто = ABSENT", "", false, "", 0},
		{"будущий штамп (clock skew)", future, false, "идёт deploy", 1},
		{"транспорт мёртв", "", true, "не прочитан", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := newPurgeRouter(t)
			rr.deployEpochBody = tc.body
			rr.failEpochprobe = tc.failTr
			r := newPurgeTestRunner(t, rr, seedClientConfig())
			err := r.destroyDeployEpochRefusal()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("гейт отказал там, где окно деплоя не доказано живым: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ожидался отказ (%s), got: %v", tc.wantErr, err)
			}
			if !strings.Contains(err.Error(), "destroy") {
				t.Errorf("отказ обязан называть операцию: %v", err)
			}
			if tc.failTr && !strings.Contains(err.Error(), "повтори kgate destroy") {
				t.Errorf("fail-closed-отказ потерял хинт повтора (форма purgeWindowRefusal): %v", err)
			}
			if r.Failures() != tc.wantFail {
				t.Fatalf("failures=%d, want %d", r.Failures(), tc.wantFail)
			}
			if !rr.saw("epoch-probe") {
				t.Error("проба штампа не выполнена")
			}
		})
	}
	// dry — ноль контактов.
	rr := newPurgeRouter(t)
	dry := &Runner{c: seedClientConfig(), dry: true, color: false, ssh: rr}
	if err := dry.destroyDeployEpochRefusal(); err != nil {
		t.Fatalf("dry не контактирует: %v", err)
	}
	if len(rr.events) != 0 {
		t.Fatalf("dry произвёл события: %v", rr.events)
	}
}

// TestEpochGateFutureStampPhrasing_C14 — W10 security П3-1: оговорка
// будущего штампа стоит в текстах ОБОИХ деструктивных входов (общее ядро —
// общий текст): прежняя «окно ≤TTL» обещала короткое ожидание, которого при
// stamp из будущего нет (блок до stamp+TTL). Пин формы на обеих сторонах.
func TestEpochGateFutureStampPhrasing_C14(t *testing.T) {
	future := fmt.Sprintf("%d", time.Now().Add(time.Hour).Unix())
	for _, pair := range []struct {
		name string
		call func(r *Runner) error
		hint string
	}{
		{"purge", (*Runner).purgeDeployEpochRefusal, "kgate purge"},
		{"destroy", (*Runner).destroyDeployEpochRefusal, "kgate destroy"},
	} {
		t.Run(pair.name, func(t *testing.T) {
			rr := newPurgeRouter(t)
			rr.deployEpochBody = future
			r := newPurgeTestRunner(t, rr, seedClientConfig())
			err := pair.call(r)
			if err == nil {
				t.Fatal("будущий штамп не отказан")
			}
			if !strings.Contains(err.Error(), "для штампа из будущего блок тянется до stamp+TTL") {
				t.Fatalf("текст (%s) потерял честную оговорку clock-skew: %v", pair.name, err)
			}
			if !strings.Contains(err.Error(), pair.name) {
				t.Fatalf("текст (%s) потерял имя операции: %v", pair.name, err)
			}
		})
	}
}

// TestDestroy_EntrySelfGateEpoch_C14 — самогейт на входе Destroy (зеркало
// purge-самогейта C13 и формы 5C destroy-гейта): живой deploy.epoch =
// r.fatal ДО первого мутирующего шага — в журнале транспорта нет
// S99kgate stop/opkg remove/rm -rf/killall/no ip route (отказ ДО S99kgate
// stop), проба штампа выполнена, текст отказа — в печати.
func TestDestroy_EntrySelfGateEpoch_C14(t *testing.T) {
	live := fmt.Sprintf("%d", time.Now().Add(-30*time.Second).Unix())
	tr := &fakeTransport{respond: func(s string) (string, error) {
		switch {
		case strings.Contains(s, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(s, reinstallPhaseMarker+"winprobe"):
			return "REINSTALL_WINDOW:ABSENT", nil
		case strings.Contains(s, reinstallPhaseMarker+"epochprobe"):
			return live + "\nDEPLOY_EPOCH:PRESENT", nil
		case strings.Contains(s, "PURGE_LEASE"):
			return "PURGE_LEASE:FREE", nil
		}
		return "", nil
	}}
	c := &model.Config{}
	c.Host = "emulated-router"
	r := New(c, false)
	r.ssh = tr
	savedExit := deployExitFn
	deployExitFn = func(int) { panic(fakeExit{}) }
	var exited bool
	var out string
	func() {
		// stdout-перехват panic-safe (прецедент TestDestroy_WindowStamp...):
		// r.fatal печатает в stdout и выходит — want ассертится по печати.
		orig := os.Stdout
		pr, pw, perr := os.Pipe()
		if perr != nil {
			t.Fatal(perr)
		}
		os.Stdout = pw
		done := make(chan string, 1)
		go func() {
			var sb strings.Builder
			io.Copy(&sb, pr) //nolint:errcheck // читаем до закрытия writer
			done <- sb.String()
		}()
		defer func() {
			os.Stdout = orig
			pw.Close()
			out = <-done
		}()
		defer func() {
			if rec := recover(); rec != nil {
				if _, ok := rec.(fakeExit); ok {
					exited = true
					return
				}
				panic(rec)
			}
		}()
		r.Destroy()
	}()
	deployExitFn = savedExit
	if !exited {
		t.Fatalf("destroy под живым deploy.epoch не отказан: %d скриптов в журнале", len(tr.scripts))
	}
	if !strings.Contains(out, "идёт deploy — destroy отложен") {
		t.Errorf("отказ destroy не называет причину (текст гейта): \n%s", out)
	}
	joined := strings.Join(tr.scripts, "\n")
	for _, forbidden := range []string{
		"S99kgate stop",
		"opkg remove",
		"rm -rf /opt/etc/kgate",
		"killall",
		"no ip route",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("мутация выпущена под живым деплоем (%q ∈ журналов) — отказ обязан стоять ДО S99kgate stop", forbidden)
		}
	}
	if !strings.Contains(joined, "DEPLOY_EPOCH:") {
		t.Error("проба штампа деплоя не выполнялась — самогейта на входе нет")
	}
}

// ---- п.3: координация входа setup ----

// TestSetupCoordinationGate_C14 — микроряд гейта (W10 design F-3): живой
// reinstall.window и доказанный BUSY purge-lease = ГРОМКИЙ отказ, называющий
// setup; ошибка транспорта / битый / протухший штамп / недоказанный lease =
// fail-open-проход (setup не сносит состояние); dry — ноль контактов.
func TestSetupCoordinationGate_C14(t *testing.T) {
	now := time.Now().Unix()
	liveWin := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-x\n", now-60)
	staleWin := fmt.Sprintf("opened=%d\nop=reinstall\n", now-int64(2*ReinstallWindowTTL.Seconds()))
	cases := []struct {
		name    string
		lease   string // ответ PURGE_LEASE ("" = транспорт мёртв)
		window  string // ответ winprobe (маркерная строка добавляется ниже)
		wantErr string
	}{
		// C16 A12: wording гейта обобщён по входу (setup и setup --rotate
		// делят тело) — «вход setup/rotate … ДО первой мутации».
		{"живое окно reinstall", "PURGE_LEASE:FREE", liveWin + "\nREINSTALL_WINDOW:PRESENT", "setup/rotate отказан ДО первой мутации"},
		{"чужой purge-lease BUSY", "PURGE_LEASE:BUSY pid=4242", "REINSTALL_WINDOW:ABSENT", "идёт kgate purge"},
		{"транспорт мёртв (fail-open)", "", "", ""},
		{"битый штамп (fail-open)", "PURGE_LEASE:FREE", "opened=не-число\n", ""},
		{"протухший штамп (WARN-pass)", "PURGE_LEASE:FREE", staleWin + "\nREINSTALL_WINDOW:PRESENT", ""},
		{"свободно всё", "PURGE_LEASE:FREE", "REINSTALL_WINDOW:ABSENT", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &fakeTransport{respond: func(s string) (string, error) {
				switch {
				case strings.Contains(s, "PURGE_LEASE"):
					if tc.lease == "" {
						return "", fmt.Errorf("ssh: connection reset")
					}
					return tc.lease, nil
				case strings.Contains(s, reinstallPhaseMarker+"winprobe"):
					if tc.window == "" {
						return "", fmt.Errorf("ssh: connection reset")
					}
					return tc.window, nil
				}
				return "", nil
			}}
			c := seedClientConfig()
			r := &Runner{c: c, color: false, ssh: tr}
			err := r.setupCoordinationRefusal()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("гейт отказал там, где параллель не доказана (setup — recovery-путь): %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ожидался отказ (%s), got: %v", tc.wantErr, err)
			}
			if !strings.Contains(err.Error(), "setup") {
				t.Errorf("отказ обязан называть операцию: %v", err)
			}
		})
	}
	// dry — ноль контактов.
	tr := &fakeTransport{}
	r := &Runner{c: seedClientConfig(), dry: true, color: false, ssh: tr}
	if err := r.setupCoordinationRefusal(); err != nil {
		t.Fatalf("dry не контактирует: %v", err)
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("dry произвёл скрипты: %v", tr.scripts)
	}
}

// TestSetupEntryCoordination_C14 — вход RunSetup: отказ гейта обрывает setup
// ДО preflight/bootstrap (шов setupCoordinationFn — паттерн deployExitFn):
// ошибка наружу, журнал назвал останов, мутаций нет (символический
// микротест на шаге — весь RunSetup-круг покрыт живыми тестами setup_*).
func TestSetupEntryCoordination_C14(t *testing.T) {
	saved := setupCoordinationFn
	defer func() { setupCoordinationFn = saved }()
	setupCoordinationFn = func(*model.Config) error {
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall — вход setup/rotate отказан ДО первой мутации (тест-шов)")
	}
	var buf strings.Builder
	c := &model.Config{}
	c.Host = "192.0.2.1"
	s := &setupRun{out: &buf, j: newJournal(&buf), cfg: c}
	if err := s.stepCoordination(); err == nil || !strings.Contains(err.Error(), "отказан ДО первой мутации") {
		t.Fatalf("stepCoordination не отдал отказ наружу: %v", err)
	}
	if !strings.Contains(buf.String(), "остановлен ДО bootstrap/ревизии") {
		t.Fatalf("журнал не назвал останов до мутаций:\n%s", buf.String())
	}
	// pass-ветка: шага нет в отказе, вердикт журнала — зелёный.
	setupCoordinationFn = func(*model.Config) error { return nil }
	var ok2 strings.Builder
	s2 := &setupRun{out: &ok2, j: newJournal(&ok2), cfg: c}
	if err := s2.stepCoordination(); err != nil {
		t.Fatalf("проходной вердикт гейта вернул ошибку: %v", err)
	}
	if !strings.Contains(ok2.String(), "[OK] координация входа") {
		t.Fatalf("журнал не отметил проход:\n%s", ok2.String())
	}
}
