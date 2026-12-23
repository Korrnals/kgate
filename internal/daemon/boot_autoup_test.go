package daemon

// Тесты стартового reconcile туннеля bootAutoup (v1.18.10, AUTOUP-ГЭП):
// intent-драйв + явный opt-out boot_autoup=false + bounded-ретрай верба.
// Полевые прецеденты: 2026-11-11 (холодный деплой) и 23.12 деплой 3 —
// недекларированный флаг глушил подъём, Proxy0 оставался down до ручного
// toggle. Все сеамы — waitPortFn/intentPath/ndmcFn(fakeNDM)/AutoupDelay/
// bootAutoupRetryPause; реальной сети, :1080 и sleep'ов нет.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

func autoupDaemon(t *testing.T, bootFlag *bool) (*Daemon, *fakeNDM, func()) {
	t.Helper()
	old := bootAutoupRetryPause
	bootAutoupRetryPause = 0
	// П.6: лестница — сеам (прод-значения 1/2/5/10/20м). Реальных пауз в
	// тестах нет; длина остаётся ровно 5 шагов (пин «ровно 5» в wedge-тесте).
	oldLadder := autoupLadder
	autoupLadder = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	dir := t.TempDir()
	cfg := &model.Config{}
	cfg.Daemon.AutoupDelay = "1ms"
	cfg.Daemon.BootAutoup = bootFlag
	d := &Daemon{cfg: cfg}
	fake := &fakeNDM{failOn: map[string]bool{}}
	d.ndmcFn = fake.run
	d.intentPath = filepath.Join(dir, "intent")
	return d, fake, func() { bootAutoupRetryPause = old; autoupLadder = oldLadder }
}

func boolPtr(b bool) *bool { return &b }

func upVerbs(f *fakeNDM) int {
	n := 0
	for _, c := range f.cmds {
		if c == "interface Proxy0 up" {
			n++
		}
	}
	return n
}

func TestBootAutoup_ExplicitFalse_LoudSkip(t *testing.T) {
	d, fake, done := autoupDaemon(t, boolPtr(false))
	defer done()
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 0 {
		t.Fatal("boot_autoup=false — верба быть не должно (opt-out уважается)")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "boot_autoup=false") {
		t.Fatalf("opt-out обязан быть ГРОМКИМ (строка пропуска): %v", lines)
	}
}

func TestBootAutoup_Undeclared_RaisesByDefault(t *testing.T) {
	// Ключевая ветка fixes-поля: nil (недекларированный ключ в yaml) после
	// fillDefaults = true; здесь проверяем саму функцию на НЕпрогнанной
	// модели — nil-флаг не глушит (прямые сборки в тестах/аварийных путях).
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 1 {
		t.Fatalf("вербов %d, want 1 (undeclared = default up)", upVerbs(fake))
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent=up обязан быть записан ДО верба: %q (%v)", b, err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "Proxy0 up") {
		t.Fatalf("успешный подъём не залогирован: %v", lines)
	}
}

func TestBootAutoup_IntentDown_Respected(t *testing.T) {
	d, fake, done := autoupDaemon(t, boolPtr(true))
	defer done()
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d.waitPortFn = func(string, time.Duration) bool { return true }
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 0 {
		t.Fatal("intent=down — туннель выключен владельцем, верба недопустимы")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "intent=down") {
		t.Fatalf("skip без громкой строки: %v", lines)
	}
}

func TestBootAutoup_AlreadyUp_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: up"}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 0 {
		t.Fatal("Proxy0 уже up — лишняя ndm-запись/моментум ни к чему")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "уже up") {
		t.Fatalf("нет констатации уже-up: %v", lines)
	}
}

func TestBootAutoup_EngineDead_NoTouch(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return false }
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 0 {
		t.Fatal("движок не поднялся — Proxy0 трогать нельзя")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "не поднялся за 60с") {
		t.Fatalf("нет громкой строки про мёртвый движок: %v", lines)
	}
}

// Рестарт-цикл: отказ ndm-core в окне бута — транзиент. Bounded-ретрай ровно
// bootAutoupAttempts вербов (шторм недопустим), финальная строка с remedy.
// П.6 (v1.19.0) поверх цикла — маркер autoup-failed + лестница ровно
// len(autoupLadder)=5 шагов, затем потолок: failed-статус, тишина,
// intent НЕ перевёрнут (полная механика — TestAutoup_WedgeBoot_* в
// autoup_adoption_test.go).
func TestBootAutoup_NdmFails_BoundedRetryLoudFail(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	fake.failOn["interface Proxy0 up"] = true
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != bootAutoupAttempts+len(autoupLadder) {
		t.Fatalf("вербов %d, want ровно %d (bounded: рестарт-цикл + лестница, без шторма)",
			got, bootAutoupAttempts+len(autoupLadder))
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"попытка 1/3", "попытка 3/3", "kgate toggle on"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
}

// markSelfToggle — grace-окно adoption (волна-2 F4): после autoup-верба
// супервизор не должен принимать подъём за внешнее включение.
func TestBootAutoup_MarksSelfToggle(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	d.bootAutoup(func(string) {})
	if !d.selfToggleFresh() {
		t.Fatal("autoup не пометил self-toggle — adoption собьёт intent на первом тике")
	}
}

// P2 follow-up приёмки L4 (чекпойнт 42f51a52): off-клик владельца В ОКНЕ
// ожидания движка (waitPort до 60с) не затирается writeIntent("up") — autoup
// обязан перепроверить intent ПОСЛЕ waitPort и отмениться, не трогая Proxy0.
func TestBootAutoup_IntentFlipDuringWaitPort_Aborts(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool {
		// владелец щёлкнул off, пока autoup ждал движок
		if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return true
	}
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != 0 {
		t.Fatalf("verboв up %d, хочу 0: off-клик в окне ожидания обязан отменить подъём", got)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down владельца затёрт на up: %q (%v)", b, err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "окне ожидания движка") {
		t.Fatalf("лог обязан назвать причину отмены (окно ожидания): %v", lines)
	}
}

// P2 follow-up 42f51a52: off-клик МЕЖДУ попытками retry (ndmc отказал, пауза,
// владелец щёлкнул off) — следующая попытка НЕ затирает intent вербом up.
func TestBootAutoup_IntentFlipDuringRetry_Aborts(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	fake.failOn["interface Proxy0 up"] = true
	// первый верб up отказывает; в паузе перед 2-й попыткой владелец жмёт off
	d.ndmcFn = func(cmd string) string {
		if cmd == "interface Proxy0 up" && upVerbs(fake) == 0 {
			if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		return fake.run(cmd)
	}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != 1 {
		t.Fatalf("verboв up %d, хочу ровно 1: retry после off-клика обязан прерваться", got)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down владельца затёрт: %q (%v)", b, err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "между попытками") {
		t.Fatalf("лог обязан назвать причину прерывания (между попытками): %v", lines)
	}
}
