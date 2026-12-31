package deploy

// deploy_ndm_test — каскад-2, P1: presence-гейт Proxy0 в NDM-стадии.
// Паттерн из спеки Code-ноги: мок-ssh (transport seam) + продовая консольная
// механика Runner — unable-to-find Proxy0 НЕ растит failures и НЕ роняет
// деплой, verify standby исполняется только при существующем Proxy0.

import (
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// fakeTransport — мок ssh-поверхности: журнал скриптов + настраиваемый
// респондер (подстрока → вывод/ошибка). ptyRun = run (deploy-стадии читают
// состояние через ptyRun, вербы через run — логика респондера та же);
// ptyCalls считает pty-чтения отдельно — пины маршрутизации (FetchLive
// обязан ходить через pty, не через run: полевой дефект Entware sshd 19.12).
//
// Детерминированная синхронизация (тикет 6a7b5559, -race база): ndmStep
// гонит каждую попытку в собственной горутине — при blockRun три ретрая
// пишут журнал ОДНОВРЕМЕННО, поэтому мутаторы арбитражуются mu. Прямые
// чтения полей в тестах — только из тестовой горутины после синхронного
// вызова прод-кода (happens-before через join) — остались без блоков.
type fakeTransport struct {
	mu        sync.Mutex
	scripts   []string
	respond   func(script string) (string, error)
	gate      func(script string) (string, error) // v1.19.8: респондер гейт-скриптов H1/H2 (см. isDeployGateScript)
	uploadErr error                               // не nil: upload-транспорт сломан (тесты провала передачи)
	ptyCalls  int                                 // число ptyRun-вызовов: пин «чтение через pty»
	uploads   [][]byte                            // тела upload-ов по порядку (dns-инвариант hotfix3: пин санитизации перед пушем)
	blockRun  chan struct{}                       // не nil: run() висит до закрытия (watchdog-тесты ndmStep)
}

// isDeployGateScript — ключ гейт-чтений v1.19.8 (H1/H2): read-only проба
// фактов (маркерные границы KGATE_ISPGATE_BEGIN) и валидированное ndm-чтение
// show ip route (хвост NDMC_RC от readStateValidatedRetrying). Второе
// отличается от verify-скрипта standby (тот же «show ip route» внутри
// grep-конвейера, но БЕЗ маркера rc) — иначе матчеры фикстур глотали бы
// друг друга.
func isDeployGateScript(script string) bool {
	if strings.Contains(script, "KGATE_ISPGATE_BEGIN") {
		return true
	}
	return strings.Contains(script, "show ip route") && strings.Contains(script, ndmcRCMarker)
}

func (f *fakeTransport) run(script string) (string, error) {
	f.mu.Lock()
	f.scripts = append(f.scripts, script)
	f.mu.Unlock()
	if f.blockRun != nil {
		<-f.blockRun // зависший транспорт: per-call watchdog ndmStep (hotfix3 P2)
		return "", nil
	}
	// Перехват гейт-скриптов ДО respond: базовые фикстуры матчают
	// «show ip route» по всему журналу и иначе глотали бы гейт-чтения.
	// blockRun — выше: hang-семантику watchdog гейт не обходит.
	if f.gate != nil && isDeployGateScript(script) {
		return f.gate(script)
	}
	if f.respond != nil {
		if out, err := f.respond(script); err != nil || out != "" {
			return out, err
		}
	}
	// фикс-волна 5A design F4: apply/rollback самогейтятся по штампу
	// reinstall.window на входе; неконфигурированный транспорт = «окна
	// нет» (пустой вывод иначе читается как битая форма → fail-closed
	// отказ, happy-круги не стартовали бы). Явный respond всегда старше.
	return windowGateTransportDefault(script)
}

// windowGateTransportDefault — дефолтные verdict'ы координационных проб на
// fakeTransport (см. run). L7/H9: волновой бэкап kgate.yaml
// (gateRouterYamlRewrite) на неконфигурированном транспорте = «бэкап
// успешен» (симуляция зелёного шага; красные ветки — «отказ бэкапа =
// отказа нет»/«нет маркера = отказ» — пиннятся ЯВНЫМ respond в своих
// тестах, не молчанием дефолта).
func windowGateTransportDefault(script string) (string, error) {
	if strings.Contains(script, reinstallPhaseMarker+"winprobe") {
		return "REINSTALL_WINDOW:ABSENT", nil
	}
	if strings.Contains(script, "REINSTALL_BLUE:") {
		return "REINSTALL_BLUE:ABSENT", nil
	}
	if strings.Contains(script, "kgate.yaml.bak-wave-") {
		return "KGATE_YAML_BAK:OK (fake)", nil
	}
	return "", nil
}

func (f *fakeTransport) ptyRun(script string) (string, error) {
	f.mu.Lock()
	f.ptyCalls++
	f.mu.Unlock()
	return f.run(script)
}

func (f *fakeTransport) upload(data []byte, remoteCmd string) error {
	f.mu.Lock()
	f.scripts = append(f.scripts, remoteCmd) // upload-команда в общем журнале: пины mkdir/rollback видят её
	f.uploads = append(f.uploads, data)
	f.mu.Unlock()
	return f.uploadErr
}

func ndmTestRunner(t *testing.T, tr *fakeTransport) *Runner {
	t.Helper()
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10" // валидный IP: serverIPOrFatal не сработает
	r := New(c, false)
	r.ssh = tr
	// v1.19.8 (H1/H2): гейты Ф0/Ф2 читают роутер до и после мутаций —
	// дефолт фикстуры «гейты зелёные» (deploy_default_isp_gate_test.go);
	// тесты красных веток ставят tr.gate сами ДО вызова конструктора.
	if tr.gate == nil {
		tr.gate = gateAnswerGreen
	}
	return r
}

func ranScriptContaining(tr *fakeTransport, sub string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, s := range tr.scripts {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// proxy0Missing — замкнутое множество вердиктов: точные ndmc-эхи отсутствия =
// fallback-режим; пустой/мусорный/ANSI-обрыв — НЕ отсутствие (fail-closed).
func TestProxy0Missing(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"unable to find Proxy0\n", true},
		{"unsupported interface type\n", true},
		{"[C] ndm: unable to find Proxy0\x1b[K\r\n", true}, // ANSI/PTY-мусор
		{"  unable to find proxy0  \n", true},              // регистр
		{"Interface: Proxy0\n State: up\n", false},
		{"", false},   // пустой вывод = неубедительная проба → verify остаётся
		{"\n", false}, //
		{"мусор транспорта", false},
		{"Proxy0 present", false},
	}
	for _, c := range cases {
		if got := proxy0Missing(c.out); got != c.want {
			t.Fatalf("proxy0Missing(%q) = %v, want %v", c.out, got, c.want)
		}
	}
}

// P1: Proxy0 отсутствует (компонент не докачался) — verify НЕ растит failures,
// verify-шаг (grep по show ip route) не исполняется вовсе; best-effort
// установка компонента всё равно доезжает.
func TestNDM_Proxy0Missing_SkipsVerifyNoFailures(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "unable to find Proxy0\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	r.NDM()
	if r.Failures() != 0 {
		t.Fatalf("presence-гейт: деплой упал на отсутствии Proxy0 (%d failures) — прежний дефект воспроизведён", r.Failures())
	}
	if ranScriptContaining(tr, `grep -c "0.0.0.0/0.*Proxy0"`) {
		t.Fatalf("verify standby исполнился при отсутствующем Proxy0: %v", tr.scripts)
	}
	if !ranScriptContaining(tr, "components commit") {
		t.Fatalf("best-effort установка компонента пропущена: %v", tr.scripts)
	}
	if !ranScriptContaining(tr, "system configuration save") {
		t.Fatalf("save пропущен: %v", tr.scripts)
	}
}

// Проба неубедительна (пустой вывод — сбой транспорта): verify остаётся
// (fail-closed, прежняя честность гейта не ослаблена).
func TestNDM_ProbeUnconvincing_VerifyStays(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "", nil // транспорт отдал пустоту
		}
		return "standby default via Proxy0 present", nil
	}}
	r := ndmTestRunner(t, tr)
	r.NDM()
	if r.Failures() != 0 {
		t.Fatalf("неубедительная проба не должна ронять деплой: %d", r.Failures())
	}
	if !ranScriptContaining(tr, `grep -c "0.0.0.0/0.*Proxy0"`) {
		t.Fatalf("verify standby не исполнился при неубедительной пробе: %v", tr.scripts)
	}
}

// Proxy0 есть, но маршрут 0/0 отсутствует — прежний провал verify сохранён
// (presence-гейт ослабил только fallback-кейс, не сам ассерт). E3-B: окно
// материализации теперь предшествует красному вердикту — шов лестницы
// обнуляется (вердикт важен, секунды нет; финал — честный FAIL по-прежнему:
// ровно один failures++ по исчерпании окна).
func TestNDM_Proxy0Present_RouteMissingFails(t *testing.T) {
	saved := standbyRetryLadder
	standbyRetryLadder = []time.Duration{0, 0}
	defer func() { standbyRetryLadder = saved }()
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "Interface: Proxy0\n State: up\n", nil
		}
		if strings.Contains(script, `show ip route`) {
			return "0/0 via Proxy0 MISSING — таблица политики VPN без дефолта", errTestSSH{}
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	r.NDM()
	if r.Failures() != 1 {
		t.Fatalf("отсутствующий 0/0 via Proxy0 при живом Proxy0 обязан ронять шаг (failures=%d)", r.Failures())
	}
}

type errTestSSH struct{}

func (errTestSSH) Error() string { return "ssh exit 1" }

// captureStdout — перехват stdout на время fn (ассерты консольного UX).
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		io.Copy(&sb, r) //nolint:errcheck // читаем до закрытия writer
		done <- sb.String()
	}()
	fn()
	w.Close()
	os.Stdout = orig
	return <-done
}

// Волна 2 P3: строка presence-гейта рисуется нейтральным [WARN], не [OK]
// (fallback легитимен, но не «успех»); failures по-прежнему не растут.
func TestNDM_Proxy0Missing_WarnMarker(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "unable to find Proxy0\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	r.color = false // детерминизм: текстовый маркер вне TTY
	out := captureStdout(t, func() { r.NDM() })
	if !strings.Contains(out, "[WARN] PROXY0-MISSING") {
		t.Fatalf("presence-gate строка без нейтрального [WARN]: %q", out)
	}
	if strings.Contains(out, "[OK] PROXY0-MISSING") {
		t.Fatalf("presence-gate строка рисуется как успех: %q", out)
	}
	if r.Failures() != 0 {
		t.Fatalf("WARN-маркер растит failures (%d) — предупреждение не провал", r.Failures())
	}
}
