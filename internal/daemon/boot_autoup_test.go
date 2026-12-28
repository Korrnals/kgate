package daemon

// Тесты стартового reconcile туннеля bootAutoup (v1.18.10, AUTOUP-ГЭП):
// intent-драйв + явный opt-out boot_autoup=false + bounded-ретрай верба.
// Полевые прецеденты: 2026-11-11 (холодный деплой) и 23.12 деплой 3 —
// недекларированный флаг глушил подъём, Proxy0 оставался down до ручного
// toggle. Все сеамы — waitPortFn/intentPath/ndmcFn(fakeNDM)/AutoupDelay/
// bootAutoupRetryPause; реальной сети, :1080 и sleep'ов нет.

import (
	"errors"
	"fmt"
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
	// already-up egress-гейт (поле 27.12): окна пауз — сеамы (прод: пробы 5s,
	// состояния Proxy0 5s/15s с шагом 1s); в тестах все паузы нулевые.
	// E6-F2 (KN-1810): отложенная серия подтверждения после красного вердикта —
	// сеам (прод 60с), в тестах 1мс; ноль ставить нельзя — ветки с задержкой
	// обязаны переживать сон реально.
	oldGate := gateSeams{bootEgressProbePause, bootProxySettleWait, bootProxyRaiseWait, bootProxyStatePause, reraiseConfirmDelay}
	bootEgressProbePause, bootProxySettleWait, bootProxyRaiseWait, bootProxyStatePause = 0, 0, 0, 0
	reraiseConfirmDelay = time.Millisecond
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
	return d, fake, func() {
		bootAutoupRetryPause = old
		autoupLadder = oldLadder
		bootEgressProbePause, bootProxySettleWait, bootProxyRaiseWait, bootProxyStatePause = oldGate[0], oldGate[1], oldGate[2], oldGate[3]
	}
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

// P1-1 (k8-план v1.19.4): движок, не поднявшийся в окне «рестарт → туннель
// ≤60с», — ГРОМКИЙ FAIL, не тихий терминал: маркер autoup-failed записан,
// статус failed(engine-down-60s), лестница дожития запущена (поле 25.12 ×2:
// прежний путь умирал молча, туннель поднимали руками toggle on).
func TestBootAutoup_EngineDead_LoudFail_Marker(t *testing.T) {
	d, _, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return false }
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if _, err := os.Stat(d.autoupMarkerFile()); err != nil {
		t.Fatalf("маркер autoup-failed не записан при громком FAIL: %v", err)
	}
	if st := d.autoupStatusField(); !strings.Contains(st, "failed(engine-down-60s") {
		t.Fatalf("статус autoup не отражает громкий FAIL: %q", st)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"ГРОМКИЙ FAIL", "лестницу дожития движка", "kgate toggle on"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
}

// P1-1: лестница дожития — движок ожил ПОСЛЕ окна ожидания (crash-heal
// супервизора) → туннель поднимается дисциплиной bootAutoup без ручного
// toggle: intent=up ДО верба, ровно один верб живому движку, маркер снят,
// статус ok (успешный up любым путём).
func TestBootAutoup_EngineDown_LadderRaisesWhenAlive(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	calls := 0
	d.waitPortFn = func(string, time.Duration) bool { calls++; return calls > 2 }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != 1 {
		t.Fatalf("вербов %d, want 1 (верб только живому движку, bounded)", got)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent=up обязан быть записан ДО верба в окне дожития: %q (%v)", b, err)
	}
	if st := d.autoupStatusField(); !strings.Contains(st, "ok") {
		t.Fatalf("успешный подъём в окне дожития обязан дать статус ok: %q", st)
	}
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("маркер autoup-failed обязан быть снят после подъёма: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "движок ожил") {
		t.Fatalf("нет констатации подъёма в окне дожития: %v", lines)
	}
}

// P1-1: off-клик владельца в окне дожития уважается мгновенно — вербов нет,
// маркер снят, история autoup погашена (autoupOperatorOff). Детерминизм:
// off-клик материализуется в первый шаг лестницы (waitPort-сеам пишет
// intent=down ровно перед ожившим движком).
func TestBootAutoup_EngineDown_LadderOffClickStops(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	calls := 0
	d.waitPortFn = func(string, time.Duration) bool {
		calls++
		if calls == 1 {
			return false // окно бута: движок мёртв — путь к лестнице дожития
		}
		// off-клик владельца пришёл в окне дожития (до ожившего движка)
		if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
			t.Errorf("intent записать не удалось: %v", err)
		}
		return true // движок ожил
	}
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if upVerbs(fake) != 0 {
		t.Fatal("off-клик в окне дожития — вербы недопустимы")
	}
	// единый шов (quality P3-1): строка идёт от reraiseStillWanted; тот же
	// эталон формулировки, что пинит autoup_adoption на лестнице ретраев.
	if !strings.Contains(strings.Join(lines, "\n"), "off-клик уважён мгновенно") {
		t.Fatalf("нет громкой строки уважения off-клика в окне дожития: %v", lines)
	}
}

// P1-1: лестница дожития исчерпана (движок так и не ожил) — тишина: ни
// вербов, ни переворота intent (протокол v1.19.0 п.6), статус остаётся
// failed(engine-down-60s), remedy kgate toggle on в финальной строке.
func TestBootAutoup_EngineDown_LadderExhausted_TerminalSilence(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return false }
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != 0 {
		t.Fatalf("вербов %d, want 0 (движок ни разу не ожил — вербы недопустимы)", got)
	}
	if b, err := os.ReadFile(d.intentPath); err == nil && strings.TrimSpace(string(b)) == "up" {
		t.Fatalf("intent не должен быть перевёрнут лестницей дожития: %q", b)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"лестница дожития исчерпана", "failed(engine-down-60s)", "kgate toggle on"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
	if _, err := os.Stat(d.autoupMarkerFile()); err != nil {
		t.Fatalf("маркер autoup-failed обязан остаться после исчерпания лестницы: %v", err)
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

// ---- already-up egress-гейт (поле 27.12, KN-1810 mipsel, kgate 1.19.5) ----
//
// Полевой прецедент: ndm поднял Proxy0 при буте ДО готовности движка, autoup
// увидел «state: up» и не сделал ничего — egress мёртв до ручного S99kgate
// restart. Ветка обязана гейтиться РЕАЛЬНЫМ запросом через туннель, а не
// operational-флагом ndm. Сеам egressProbeFn (nil = вердикта нет, ветка как
// прежде — TestBootAutoup_AlreadyUp_NoVerb); ниже сеам подключён явно.

// gateSeams — снимок пауз гейта для restore (autoupDaemon).
type gateSeams [5]time.Duration

// verbCount — сколько раз fake получил ровно этот верб.
func verbCount(f *fakeNDM, cmd string) int {
	n := 0
	for _, c := range f.cmds {
		if c == cmd {
			n++
		}
	}
	return n
}

// verbOrder — true, если first встречается в журнале fake РАНЬШЕ second.
func verbOrder(f *fakeNDM, first, second string) bool {
	for _, c := range f.cmds {
		switch c {
		case first:
			return true
		case second:
			return false
		}
	}
	return false
}

// wireEgress — подключить сеам egress-пробы (прод-подключение — New(): probe
// через relay) и адрес релея, как после fillDefaults.
func wireEgress(d *Daemon, probe func(addr string) error) {
	d.cfg.Daemon.RelayListen = "127.0.0.1:1090"
	d.egressProbeFn = probe
}

// proxy0Stateful — fakeNDM с живым state: принятый down-верб опускает Proxy0,
// принятый up-верб поднимает; чтение возвращает текущее состояние (переподъём
// тестируется как последовательность состояний: «state: down» после down-верба
// обязаны увидеть и waitProxyState, и последующие чтения). Отклонённый верб
// состояние не меняет.
func proxy0Stateful(fake *fakeNDM, d *Daemon, state string) {
	st := state
	fake.responses = nil
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "interface Proxy0 down", "interface Proxy0 up":
			out := fake.run(cmd)
			if !ndmcFailed(out) {
				st = strings.TrimPrefix(cmd, "interface Proxy0 ")
			}
			return out
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		}
		return fake.run(cmd)
	}
}

// reraiseTestDaemon — уже-up Proxy0 + мёртвая egress-проба, которая зеленеет
// после ПРИНЯТОГО up-верба (туннель живёт, только когда Proxy0 поднят после
// готовности движка — полевой эталон ручного restart).
func reraiseTestDaemon(t *testing.T, redAlways bool) (*Daemon, *fakeNDM, func(), *[]string) {
	t.Helper()
	d, fake, done := autoupDaemon(t, nil)
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	raised := false
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := inner(cmd)
		if cmd == "interface Proxy0 up" && !ndmcFailed(out) {
			raised = true
		}
		return out
	}
	wireEgress(d, func(string) error {
		if redAlways || !raised {
			return errors.New("EOF") // релей/движок отвечают отказом: туннель не проносит
		}
		return nil
	})
	var lines []string
	return d, fake, done, &lines
}

func runAutoup(d *Daemon, lines *[]string) {
	d.bootAutoup(func(s string) { *lines = append(*lines, s) })
}

// already-up + egress жив → ноль вербов (прежнее поведение), результат пробы
// в логе; проба идёт через relay — socks5-upstream Proxy0 в ndm.
func TestBootAutoup_AlreadyUp_EgressOK_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	probes := 0
	wireEgress(d, func(addr string) error {
		if addr != "127.0.0.1:1090" {
			t.Errorf("проба обязана идти через relay (socks5-upstream Proxy0), получила %q", addr)
		}
		probes++
		return nil
	})
	var lines []string
	runAutoup(d, &lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: egress жив — переподъём недопустим", got)
	}
	// QA P2-2 (фикс-подсрез): счётчик проб в замыкании — зелёная ПЕРВАЯ
	// закрывает гейт без пауз и без дозаполнения окна (мутант «всегда
	// bootEgressProbeAttempts проб» краснеет здесь)
	if probes != 1 {
		t.Fatalf("egress-проб %d, want ровно 1: первая зелёная закрывает гейт (окно не дозаполняется)", probes)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"уже up — стартовый верб не нужен", "зелёная (попытка 1/3)"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
	if strings.Contains(joined, "попытка 2/") {
		t.Fatalf("вторая проба при зелёной первой — окно дозаполняется вопреки контракту: %v", lines)
	}
}

// QA P2-2 (фикс-подсрез): длина окна — контракт, а не деталь реализации
// (прецедент «ровно 5» лестницы): красный путь ≈ attempts×5s(таймаут пробника)
// + (attempts-1)×pause ≈ 25s — потолок бут-окна. Смена константы обязана
// пройти через этот пин осознанно (тесты окна/счётчики ниже от неё же
// считаются).
func TestBootAutoup_EgressProbeAttemptsPin(t *testing.T) {
	if bootEgressProbeAttempts != 3 {
		t.Fatalf("bootEgressProbeAttempts=%d, want ровно 3: окно «стрик, не одна проба» (поле KN-1810); мутанты attempts=1 и «вердикт по первой красной» должны краснеть также на счётчиках EgressOK/StillDead/PartialWarmup", bootEgressProbeAttempts)
	}
}

// already-up + первая проба красная (data-plane прогревается), вторая зелёная
// → вердикта нет: ноль вербов, ровно ДВЕ пробы (окно закрыто первой
// зелёной). Мутанты: attempts=1 («вердикт по первой красной» — ушёл бы в
// переподъём) и «требовать все 3 зелёные» (ушёл бы в 3 пробы + вербы) —
// оба красные на этом кейсе.
func TestBootAutoup_AlreadyUp_EgressPartialWarmup_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	probes := 0
	wireEgress(d, func(string) error {
		probes++
		if probes == 1 {
			return errors.New("EOF") // прогрев движка после открытия порта — не вердикт
		}
		return nil // вторая зелёная — гейт закрыт
	})
	var lines []string
	runAutoup(d, &lines)
	if probes != 2 {
		t.Fatalf("egress-проб %d, want ровно 2: первая красная — не вердикт, первая зелёная закрывает окно (не 1 — мутант «вердикт по одной пробе», не 3 — «всегда attempts»)", probes)
	}
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: egress ожил на второй пробе — движок прогрет, переподъём нарушает «жив → верба нет»", got)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"egress-проба 1/3 через 127.0.0.1:1090 красная", "зелёная (попытка 2/3)", "уже up — стартовый верб не нужен"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q (красная → зелёная должна быть видна поштучно): %v", sub, lines)
		}
	}
}

// already-up + egress мёртв → ровно один down, затем ровно один up (штатной
// дисциплиной: intent=up ДО верба, markSelfToggle), повторная проба зелёная,
// результат в логе, статус ok.
func TestBootAutoup_AlreadyUp_EgressDead_ReraiseOnce(t *testing.T) {
	d, fake, done, lines := reraiseTestDaemon(t, false)
	defer done()
	runAutoup(d, lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("переподъём: down=%d up=%d, хочу ровно 1/1 (один переподъём на вызов, без цикла)", dn, up)
	}
	if !verbOrder(fake, "interface Proxy0 down", "interface Proxy0 up") {
		t.Fatalf("порядок вербов нарушен (down обязан идти раньше up): %v", fake.cmds)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent=up обязан быть записан ДО up-верба: %q (%v)", b, err)
	}
	if st := d.autoupStatusField(); !strings.Contains(st, "ok") {
		t.Fatalf("переподъём с живым egress обязан дать статус ok: %q", st)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"переподнимаю", "egress подтверждён"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, *lines)
		}
	}
	if strings.Contains(joined, "ГРОМКО") {
		t.Fatalf("успешный переподъём не обязан шуметь FAIL-строками: %v", *lines)
	}
}

// already-up + egress мёртв + off-клик владельца В ОКНЕ ПРОБ → ноль вербов:
// intent=down уважается до down-верба (паттерн 42f51a52 — окно проб это тоже
// окно ожидания).
func TestBootAutoup_AlreadyUp_EgressDead_IntentDown_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	wireEgress(d, func(string) error {
		// off-клик владельца пришёл, пока гейт собирал красные пробы
		if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return errors.New("EOF")
	})
	var lines []string
	runAutoup(d, &lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: intent=down в окне проб — Proxy0 не трогаем", got)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down владельца затёрт: %q (%v)", b, err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "intent=down") {
		t.Fatalf("лог обязан назвать причину отмены (intent=down): %v", lines)
	}
}

// already-up + egress мёртв + off-клик МЕЖДУ down и up → up-верба нет (intent
// владельца не затирается), Proxy0 честно остаётся внизу, down ровно один.
func TestBootAutoup_AlreadyUp_EgressDead_IntentFlipDuringReraise_NoUp(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := inner(cmd)
		if cmd == "interface Proxy0 down" {
			// владелец щёлкнул off сразу после нашего down
			if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 0 {
		t.Fatalf("вербы down=%d up=%d, хочу 1/0: off-клик после down обязан прервать подъём", dn, up)
	}
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down владельца затёрт up-вербом: %q (%v)", b, err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "после down") {
		t.Fatalf("лог обязан назвать место прерывания (после down): %v", lines)
	}
}

// egress-проба не вызывается, пока движок не готов: мёртвый движок — ноль проб
// за весь путь (окно бута + лестница дожитания), ноль вербов.
func TestBootAutoup_EngineDead_NoEgressProbe(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return false }
	fake.responses = map[string]string{"show interface Proxy0": "        state: up"}
	probes := 0
	wireEgress(d, func(string) error { probes++; return nil })
	var lines []string
	runAutoup(d, &lines)
	if probes != 0 {
		t.Fatalf("egress-проб %d, хочу 0: движок не готов — пробовать нечего", probes)
	}
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, хочу 0 при мёртвом движке", got)
	}
}

// Живой движок: каждая egress-проба строго ПОСЛЕ waitPort (уже-up ветка
// выполняется только за готовым движком — верб переподъёма уходит не раньше).
func TestBootAutoup_EgressProbe_AfterWaitPort(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	ready := false
	d.waitPortFn = func(string, time.Duration) bool { ready = true; return true }
	proxy0Stateful(fake, d, "up")
	probes := 0
	wireEgress(d, func(string) error {
		probes++
		if !ready {
			t.Error("egress-проба вызвана ДО готовности движка")
		}
		return errors.New("EOF")
	})
	var lines []string
	runAutoup(d, &lines)
	if probes == 0 {
		t.Fatal("egress-проб не вызвана ни разу за уже-up веткой")
	}
}

// already-up + egress мёртв и ПОСЛЕ переподъёма → громкая строка с remedy,
// ровно один down+up на вызов (второго переподъёма и цикла нет).
func TestBootAutoup_AlreadyUp_EgressDead_StillDead_LoudNoLoop(t *testing.T) {
	d, fake, done, lines := reraiseTestDaemon(t, true)
	defer done()
	probes := 0
	inner := d.egressProbeFn
	d.egressProbeFn = func(a string) error { probes++; return inner(a) }
	runAutoup(d, lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, хочу ровно 1/1: второй переподъём недопустим", dn, up)
	}
	// QA P2-2 (фикс-подсрез): «мёртв» = ВСЁ окно красное — красный путь жгут
	// ровно bootEgressProbeAttempts проб (окно до переподъёма + окно
	// подтверждения + ровно одна отложенная серия E6-F2, KN-1810: mipsel-
	// прогрев озеленяется позже вердикта — ГРОМКО печатается только если и
	// отложенная серия красная). Мутант attempts=1 («вердикт по первой
	// красной») краснеет здесь структурой, плюс на пине «ровно 3» и на
	// EgressOK/PartialWarmup; мутант «лестница отложенных серий» краснеет на
	// счётчике (3 окна, не больше).
	if probes != 3*bootEgressProbeAttempts {
		t.Fatalf("egress-проб %d, want %d (три полных окна): мёртвый egress обязан жечь окно целиком, не первую пробу", probes, 3*bootEgressProbeAttempts)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"ГРОМКО", "второй переподъём не делаю", "S99kgate restart",
		"egress-проба 3/3", "3 красных проб", "отложенная"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, *lines)
		}
	}
	if n := strings.Count(joined, " красная"); n != probes {
		t.Fatalf("красных строк в логе %d, проб %d — окно рапортовано нечестно", n, probes)
	}
}

// already-up + egress мёртв + ndmc отклонил down → переподъём не начат:
// up-верба нет (поднимать нечего — интерфейс как был up), строка с remedy.
func TestBootAutoup_AlreadyUp_EgressDead_NdmRejectsDown_NoUp(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	fake.failOn["interface Proxy0 down"] = true
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 0 {
		t.Fatalf("вербы down=%d up=%d, хочу 1/0: отклонённый down не должен переходить в up", dn, up)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "ndmc отклонил down") {
		t.Fatalf("лог обязан назвать отказ (ndmc отклонил down): %v", lines)
	}
}

// Лестница дожитания: движок ожил ПОЗЖЕ окна бута, Proxy0 всё это время был
// up (поднят ndm при буте) — тот же класс «раннего up»: egress мёртв → ровно
// один переподъём внутри шага лестницы, повторная проба зелёная, маркер снят.
func TestBootAutoup_EngineDown_LadderAlreadyUp_EgressDead_Reraise(t *testing.T) {
	d, fake, done, lines := reraiseTestDaemon(t, false)
	defer done()
	calls := 0
	d.waitPortFn = func(string, time.Duration) bool { calls++; return calls > 1 } // окно бута мёртв, шаг 1 лестницы — ожил
	runAutoup(d, lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("переподъём в окне дожития: down=%d up=%d, хочу ровно 1/1", dn, up)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"переподнимаю", "окно дожитания", "egress подтверждён"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, *lines)
		}
	}
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("маркер autoup-failed обязан быть снят после переподъёма: %v", err)
	}
	if st := d.autoupStatusField(); !strings.Contains(st, "ok") {
		t.Fatalf("статус autoup после переподъёма в окне дожитания обязан быть ok: %q", st)
	}
}

// ---- QA P2-3 (фикс-подсрез): ветки waitProxyState-таймаутов ----
//
// У proxy0Stateful обе ветки ожидания недостижимы: принятый верб мгновенно
// переворачивает чтение, waitProxyState подтверждает с первого шага. Ветки
// daemon.go «state down не подтверждён — верб up уйдёт всё равно» и
// «ГРОМКО: state up не подтверждён — egress не проверял» требуют фейка, где
// верб ПРИНЯТ (ndm его исполняет — счётчики вербов живут), а `show interface
// Proxy0` залип на показаниях.

// proxy0StuckShow — залипший показ Proxy0 при принятых вербах:
// mode "up": чтение навечно "state: up" (down не подтверждается никогда);
// mode "down-after-down": до принятого down читается "up", после — навечно
// "down" (up-верб принят, подтверждение подъёма не приходит — интерфейс
// застрял в configuring/dead аплинка). ndmc-отказы (failOn) работают как в
// proxy0Stateful.
func proxy0StuckShow(fake *fakeNDM, d *Daemon, mode string) {
	fake.responses = nil
	st := "up"
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "interface Proxy0 down", "interface Proxy0 up":
			out := fake.run(cmd)
			if mode == "down-after-down" && cmd == "interface Proxy0 down" && !ndmcFailed(out) {
				st = "down"
			}
			return out
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		}
		return fake.run(cmd)
	}
}

// Ветка «down не подтверждён» (autoupDropStaleUp): залипший up в показаниях
// при принятом down — ветка рапортует таймаут И всё равно отпускает up-верб
// (контракт daemon.go: оставить Proxy0 внизу хуже, чем поднять поверх).
// Мутант «unconfirmed down = отмена переподъёма» краснеет на up=1.
func TestBootAutoup_AlreadyUp_DownUnconfirmed_UpVerbStillGoes(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0StuckShow(fake, d, "up")
	raised := false
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := inner(cmd)
		if cmd == "interface Proxy0 up" && !ndmcFailed(out) {
			raised = true
		}
		return out
	}
	probes := 0
	wireEgress(d, func(string) error {
		probes++
		if !raised {
			return errors.New("EOF") // мёртв до переподъёма — гейт открывает окно
		}
		return nil // переподняли после готовности — подтверждение зелёное
	})
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, хочу 1/1: неподтверждённый down не обязан отменять up-верб", dn, up)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"state down не подтверждён", "верб up уйдёт всё равно"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("ветка «down не подтверждён за bootProxySettleWait» не покрыта (нет %q): %v", sub, lines)
		}
	}
	if probes != bootEgressProbeAttempts+1 {
		t.Fatalf("egress-проб %d, want %d (полное красное окно до + первая зелёная в подтверждении): структура ветки съехала", probes, bootEgressProbeAttempts+1)
	}
	if !strings.Contains(joined, "egress подтверждён") {
		t.Fatalf("после переподъёма подтверждение обязано дойти до зелёной пробы (state up в залипшем чтении есть): %v", lines)
	}
}

// Ветка «up не подтверждён» (autoupConfirmReraise): переподъём ушёл, а
// показ завис в down — ГРОМКО «state up не подтверждён» + «egress не
// проверял» и возврат: вторая волна проб на неподтверждённом состоянии
// запрещена (иначе громкая строка врёт). Мутант «confirm считает успехом
// любой исход» краснеет на probes == attempts.
func TestBootAutoup_AlreadyUp_RaiseUnconfirmed_LoudNoEgressRecheck(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0StuckShow(fake, d, "down-after-down")
	probes := 0
	wireEgress(d, func(string) error { probes++; return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, хочу 1/1 (down здесь подтверждён — залипание начинается после него)", dn, up)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"ГРОМКО", "state up не подтверждён", "egress не проверял", "remedy: kgate toggle on"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("ветка «up не подтверждён» не покрыта (нет %q): %v", sub, lines)
		}
	}
	if probes != bootEgressProbeAttempts {
		t.Fatalf("egress-проб %d, want %d (только окно до переподъёма): на неподтверждённом state up пробу жечь запрещено — строка «egress не проверял» обязана быть правдой", probes, bootEgressProbeAttempts)
	}
	if strings.Contains(joined, "state down не подтверждён") {
		t.Fatalf("окно down здесь подтверждено (залипание — на up), ветка :2156 не должна сработать: %v", lines)
	}
}

// ---- P1-1 (каскад-ревью 1.19.6): adoption-угон intent собственным down ----
//
// Полевой класс: already-up ветка вооружает proxyUpSeen ДО своего down-верба;
// при отвергнутых подъёмах пауза лестницы переживает grace selfToggleFresh
// (30с) при возрасте демона >90с → flapSelfHeal читает НАШ down как
// веб-тумблер → writeIntent(down) при статусе ok. Флаг autoupReraiseActive
// глушит супервизор на всё время переподъёма; внешний down вне флага — как
// прежде (регресс отдельным тестом).

// tFlapSelfHealMid — тик супервизора МЕЖДУ принятым down и подъёмом:
// ненулевой bootAutoupRetryPause + ненулевой первый шаг лестницы (сеамы),
// flapSelfHeal вызывается детерминированно из обработчика первого up-верба
// (тот же тред — окно между down и результатом up).
func TestBootAutoup_ReraiseInFlight_FlapSelfHealSkips(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	// ненулевые паузы (сеамы) — окно гонки реально, а не только в модели
	bootAutoupRetryPause = 20 * time.Millisecond
	autoupLadder = []time.Duration{50 * time.Millisecond, 50 * time.Millisecond, 50 * time.Millisecond, 50 * time.Millisecond, 50 * time.Millisecond}
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-3 * time.Minute) // >90с — adoption-ветка «движок жив давно» открыта
	fake.failOn["interface Proxy0 up"] = true             // переподъём отвергнут — лестница идёт с паузами
	var midLogs []string
	upTried := 0
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		if cmd == "interface Proxy0 up" {
			upTried++
			if upTried == 1 {
				// тик ровно между нашим down и результатом первого up
				d.flapSelfHeal(func(s string) { midLogs = append(midLogs, s) })
				if !d.autoupReraiseActive.Load() {
					t.Error("флаг переподъёма обязан быть поднят между down и принятым up")
				}
			}
		}
		return inner(cmd)
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent угнан нашим down-вербом: %q (%v); mid-логи: %v", b, err, midLogs)
	}
	for _, l := range midLogs {
		if strings.Contains(l, "веб-тумблер") || strings.Contains(l, "flap self-heal") {
			t.Fatalf("flapSelfHeal в окне переподъёма обязан молчать: %v", midLogs)
		}
	}
	if d.autoupReraiseActive.Load() {
		t.Fatal("флаг переподъёма обязан быть сброшен на выходе bootAutoup (defer)")
	}
	if dn := verbCount(fake, "interface Proxy0 down"); dn != 1 {
		t.Fatalf("down %d, want 1", dn)
	}
}

// Регресс: флаг НЕ глушит внешний down вне окна переподъёма — off-клик
// пользователя после исчерпания пути (флаг снят defer'ом) по-прежнему
// принимается adoption-веткой (intent=down, без подъёма).
func TestBootAutoup_ReraiseDone_ExternalDownStillAdopted(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-3 * time.Minute)
	fake.failOn["interface Proxy0 up"] = true
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if d.autoupReraiseActive.Load() {
		t.Fatal("после выхода из bootAutoup флаг обязан быть сброшен — супервизор разблокирован")
	}
	// grace собственных вербов не должен подменять внешний down: сдвигаем
	// lastSelfToggle в прошлое (имитация «прошло >30с после последнего верба»).
	d.lastSelfToggleMu.Lock()
	d.lastSelfToggle = time.Now().Add(-time.Hour)
	d.lastSelfToggleMu.Unlock()
	// состояние: Proxy0 down (наш принятый down + отвергнутые подъёмы) —
	// «внешний тумблер» читается точно так же, вооружённый proxyUpSeen живёт.
	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("adoption внешнего down обязан работать после флага: intent=%q (%v) логи: %v", b, err, logs)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "веб-тумблер") {
		t.Fatalf("ожидалась строка принятия веб-тумблера: %v", logs)
	}
}

// ---- P1-2 (каскад-ревью 1.19.6): доказанный ранний up по данным ndm ----
//
// Ограничение egress-пробы: relay→движок→туннель не покрывает socks5-клиент
// интерфейса Proxy0 — полевой таймлайн допускал зелёную пробу при мёртвом
// device-egress. Рендер «show interface Proxy0» (поле test2/3/4 v1.19.5)
// несёт uptime/link/connected; возраст подъёма отличает ранний up ТЕКУЩЕГО
// бута (после старта демона, до готовности движка) от ride-through (до
// старта демона — работа прежнего раннера, не трогать).

// proxy0StatefulAge — как proxy0Stateful, но рендер несёт поля полевого
// рендера: uptime <ageSec> ("" = поля нет — ранний up недоказуем),
// link/connected — диагвостик. age — статичный сценарий теста.
func proxy0StatefulAge(fake *fakeNDM, d *Daemon, state, ageSec string) {
	st := state
	fake.responses = nil
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "interface Proxy0 down", "interface Proxy0 up":
			out := fake.run(cmd)
			if !ndmcFailed(out) {
				st = strings.TrimPrefix(cmd, "interface Proxy0 ")
			}
			return out
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			render := "        state: " + st
			if ageSec != "" {
				render += "\n           link: up\n      connected: yes\n          uptime: " + ageSec
			}
			return render
		}
		return fake.run(cmd)
	}
}

// Ранний up ДОКАЗАН (интерфейс поднят 1с назад; демон живёт 2мин; движок
// только что ожил) → переподъём даже при ЗЕЛЁНОЙ пробе: проба не покрывает
// клиент интерфейса. Ровно один down+up, громкая строка «ДОКАЗАН», статус ok.
func TestBootAutoup_AlreadyUp_EarlyUpProven_GreenProbe_StillReraise(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.daemonStartedAt = time.Now().Add(-2 * time.Minute)
	d.waitPortFn = func(string, time.Duration) bool { time.Sleep(10 * time.Millisecond); return true }
	proxy0StatefulAge(fake, d, "up", "1")
	wireEgress(d, func(string) error { return nil }) // проба зелёная — веритъ только early-up
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, want 1/1: доказанный ранний up обязан вызвать переподъём вопреки зелёной пробе (ровно один)", dn, up)
	}
	joined := strings.Join(lines, "\n")
	// QA P3-2 (фикс-волна 3A): диагвостика рендера обязана попадать в
	// громкую строку (link=/connected= из того же строгого рендера — поле
	// test2 при залипшем клиенте).
	for _, sub := range []string{"ДОКАЗАН по данным ndm", "переподнимаю", "egress подтверждён", "link=up", "connected=yes"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
}

// Ride-through (строгое ограничение P1-2): рестарт демона при живом туннеле —
// Proxy0 поднят ПРЕЖНИМ раннером (uptime больше возраста демона), egress
// зелёный → НОЛЬ вербов, ранний up не вычисляется.
func TestBootAutoup_AlreadyUp_RideThrough_OldUptime_GreenProbe_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.daemonStartedAt = time.Now()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0StatefulAge(fake, d, "up", "3600") // интерфейс жил до этого демона — ride-through
	wireEgress(d, func(string) error { return nil })
	var lines []string
	runAutoup(d, &lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: рестарт демона при живом туннеле НЕ имеет права рвать его переподъёмом", got)
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "ДОКАЗАН") || strings.Contains(joined, "переподнимаю") {
		t.Fatalf("ride-through не должен давать вердикта раннего up: %v", lines)
	}
	if !strings.Contains(joined, "стартовый верб не нужен") {
		t.Fatalf("ожидалась прежняя зелёная строка already-up: %v", lines)
	}
}

// Нет поля uptime в рендере (парсер ndm его не отдал / легаси-форма) —
// ранний up недоказуем: только проба (поведение ea638cf). Зелёная → ноль вербов.
func TestBootAutoup_AlreadyUp_NoUptimeField_GreenProbe_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.daemonStartedAt = time.Now().Add(-2 * time.Minute)
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0StatefulAge(fake, d, "up", "") // uptime наблюдаем не можем
	wireEgress(d, func(string) error { return nil })
	var lines []string
	runAutoup(d, &lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: без uptime-поля ранний up недоказуем, проба зелёная", got)
	}
	if strings.Contains(strings.Join(lines, "\n"), "ДОКАЗАН") {
		t.Fatalf("строка ДОКАЗАН без uptime-поля невозможна: %v", lines)
	}
}

// Граница «подъём ПОСЛЕ готовности движка»: uptime ~0 (интерфейс поднялся
// только что, движок уже слушает) — внешний подъём штатного порядка, ранний
// up не вычисляется; зелёная проба → ноль вербов.
func TestBootAutoup_AlreadyUp_RaisedAfterEngineReady_GreenProbe_NoVerb(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.daemonStartedAt = time.Now().Add(-2 * time.Minute)
	d.waitPortFn = func(string, time.Duration) bool { time.Sleep(20 * time.Millisecond); return true }
	proxy0StatefulAge(fake, d, "up", "0") // поднят прямо сейчас — уже готовому движку
	wireEgress(d, func(string) error { return nil })
	var lines []string
	runAutoup(d, &lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: подъём после готовности движка — штатный внешний up", got)
	}
	if strings.Contains(strings.Join(lines, "\n"), "ДОКАЗАН") {
		t.Fatalf("ранний up не доказан при raisedAt >= engineReadyAt: %v", lines)
	}
}

// Тот же сигнал на лестнице дожитания (сайт B): движок ожил позже окна бута,
// Proxy0 поднят ndm в мёртвое движком окно этого бута → доказанный ранний up
// даёт переподъём при зелёной пробе.
func TestBootAutoup_EngineDown_LadderAlreadyUp_EarlyUpProven_Reraises(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.daemonStartedAt = time.Now().Add(-2 * time.Minute)
	first := true
	d.waitPortFn = func(string, time.Duration) bool {
		if first {
			first = false
			return false // окно бута: движок мёртв
		}
		time.Sleep(10 * time.Millisecond)
		return true // ожил на шаге лестницы
	}
	proxy0StatefulAge(fake, d, "up", "1")
	wireEgress(d, func(string) error { return nil }) // зелёная проба — ведёт только доказанный ранний up
	var lines []string
	runAutoup(d, &lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, want 1/1 на лестнице дожитания", dn, up)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"ДОКАЗАН по данным ndm", "окно дожитания"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
}

// ---- P2-2 (каскад-ревью 1.19.6): down-верб гейта против живых окон ----
//
// Переподъём не должен дропать Proxy0 внутри чужого открытого окна
// (deploy.epoch / reinstall.window): окно само сносит и поднимает стек в
// правильном порядке. Живое окно → громкая строка «окно владеет, гейт
// пропускает», ноль вербов; протухшие штампы не глушат гейт.

// redProbeDaemon — уже-up + гарантированно красная проба (решение о down
// созрело) с управляемыми штампами окон.
func redProbeReraiseDaemon(t *testing.T) (*Daemon, *fakeNDM, func(), *[]string) {
	t.Helper()
	d, fake, done := autoupDaemon(t, nil)
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	return d, fake, done, &lines
}

func TestBootAutoup_AlreadyUp_DeployWindowAlive_NoVerb(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: живой deploy.epoch владеет машиной — down шлю нельзя", got)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"окно владеет, гейт пропускает", "deploy.epoch"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, *lines)
		}
	}
}

func TestBootAutoup_AlreadyUp_ReinstallWindowAlive_NoVerb(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: живое окно reinstall владеет машиной", got)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"окно владеет, гейт пропускает", "reinstall"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, *lines)
		}
	}
}

// Протухшие штампы (TTL позади) окно не владеют — переподъём идёт как usual
// (регресс против «вечной блокировки мусорным файлом»).
func TestBootAutoup_AlreadyUp_ExpiredWindowStamps_ReraiseProceeds(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()

	// оба штампа — за TTL (deployInFlightWindow и reinstallSurvivorTTL позади)
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Add(-time.Hour).Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Add(-reinstallSurvivorTTL-time.Minute).Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, want 1/1: протухшие штампы не должны глушить гейт", dn, up)
	}
	if strings.Contains(strings.Join(*lines, "\n"), "окно владеет") {
		t.Fatalf("строка владения окном при протухших штампах ложна: %v", *lines)
	}
}

// Битая/чужая форма штампа — fail-closed: окно считаем живым, down не шлю.
func TestBootAutoup_AlreadyUp_GarbageReinstallStamp_NoVerb(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte("op=purge\nwhat=???\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: чужая форма штампа — fail-closed, мутацию не начинаем", got)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "чужой/битой формы") {
		t.Fatalf("лог обязан назвать причину (чужая/битая форма): %v", *lines)
	}
}

// ---- P3-1 (каскад-ревью 1.19.6): третий already-up-branch (лестница ретраев) ----
//
// autoupRetryLadder останавливался на «Proxy0 уже поднят (внешнее действие)»
// без egress-вердикта — тот же класс раннего up, что и сайты A/B (претензия
// commit message ea638cf «covers both» без этой ветки не выполняется).

func TestBootAutoup_RetryLadderAlreadyUp_EgressDead_ReraiseOnce(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	st := "down"
	fake.responses = nil
	upTries := 0
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		case "interface Proxy0 up":
			upTries++
			fake.cmds = append(fake.cmds, cmd)
			if upTries <= bootAutoupAttempts {
				return "[C] ndm: Cli::Main: system failed [0xcffd00d9]" // стартовый цикл отвергнут
			}
			st = "up" // на лестнице верб принят
			return ""
		case "interface Proxy0 down":
			fake.cmds = append(fake.cmds, cmd)
			st = "down"
			return ""
		}
		return fake.run(cmd)
	}
	// Внешний подъём (ndm/веб) — между стартовым циклом и шагом 1 лестницы.
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := inner(cmd)
		if cmd == "interface Proxy0 up" && upTries == bootAutoupAttempts {
			st = "up"
		}
		return out
	}
	wireEgress(d, func(string) error { return errors.New("EOF") }) // мёртвый egress — и до, и после
	var lines []string
	runAutoup(d, &lines)
	if dn := verbCount(fake, "interface Proxy0 down"); dn != 1 {
		t.Fatalf("down %d, want 1: ровно один переподъём на ветке лестницы", dn)
	}
	if upTries != bootAutoupAttempts+1 {
		t.Fatalf("up-вербов %d, want %d (отклонённый цикл + принятый переподъём, без второго переподъёма)", upTries, bootAutoupAttempts+1)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"уже up, но egress мёртв", "лестница ретраев", "второй переподъём не делаю"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q: %v", sub, lines)
		}
	}
	if strings.Contains(joined, "лестница остановлена") {
		t.Fatalf("ветка с мёртвым egress не имеет права останавливать лестницу «как внешним действием»: %v", lines)
	}
	if d.autoupReraiseActive.Load() {
		t.Fatal("флаг переподъёма обязан быть сброшен на выходе лестницы")
	}
}

// Регрессия сайта C: внешний up с ЖИВОЙ egress-пробой (и недоказуемым
// ранним up) — прежнее поведение: лестница останавливается без вербов.
func TestBootAutoup_RetryLadderAlreadyUp_EgressOK_StopsWithoutVerbs(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	st := "down"
	fake.responses = nil
	upTries := 0
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			if upTries >= bootAutoupAttempts {
				return "        state: up" // внешнее действие после отказа стартового цикла
			}
			return "        state: " + st
		case "interface Proxy0 up":
			upTries++
			fake.cmds = append(fake.cmds, cmd)
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]"
		}
		return fake.run(cmd)
	}
	wireEgress(d, func(string) error { return nil }) // egress жив
	var lines []string
	runAutoup(d, &lines)
	if dn := verbCount(fake, "interface Proxy0 down"); dn != 0 {
		t.Fatalf("down %d, want 0: живый egress на ветке лестницы — переподъём недопустим", dn)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "лестница остановлена") {
		t.Fatalf("ожидалась прежняя строка остановки лестницы внешним up: %v", lines)
	}
}

// Консистентность (P3-1, сайт B): down принят на шаге лестницы, верб up
// отвергнут — успех на СЛЕДУЮЩЕМ шаге остаётся stale-путём и подтверждает
// egress (переменная stale поднята над циклом).
func TestBootAutoup_EngineDownLadder_DropThenNextStepUp_ConfirmReraise(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	calls := 0
	d.waitPortFn = func(string, time.Duration) bool {
		calls++
		return calls > 1 // окно бута мёртво, шаг 1 лестницы — ожил
	}
	st := "up"
	fake.responses = nil
	upTries := 0
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		case "interface Proxy0 down":
			fake.cmds = append(fake.cmds, cmd)
			st = "down"
			return ""
		case "interface Proxy0 up":
			upTries++
			fake.cmds = append(fake.cmds, cmd)
			if upTries == 1 {
				return "[C] ndm: Cli::Main: system failed [0xcffd00d9]" // шаг 1: подъём отвергнут
			}
			st = "up"
			return "" // шаг 2: принят
		}
		return fake.run(cmd)
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if dn := verbCount(fake, "interface Proxy0 down"); dn != 1 {
		t.Fatalf("down %d, want 1", dn)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"окно дожитания", "второй переподъём не делаю"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("в логах нет %q (подтверждение stale-пути на отложенном шаге): %v", sub, lines)
		}
	}
	if strings.Contains(joined, "поднят в окне дожития") {
		t.Fatalf("отложенный успех после нашего down не должен печатать обычную строку без egress-вердикта: %v", lines)
	}
}

// ---- P3-3 (каскад-ревью 1.19.6): атрибуция отказа down ----
//
// Budget/breaker-сентинел — вызов зарезан ДО спавна, core не спрашивали.
// Строка «ndmc отклонил down» при отказе-от-бюджета лжёт классом ndm-rejected.

func TestBootAutoup_AlreadyUp_BudgetRefusalDown_LoudNotNdm(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		if cmd == "interface Proxy0 down" {
			fake.cmds = append(fake.cmds, cmd)
			return "ERR(ndm budget исчерпан (32 вызовов на тик) — вызов не выполнялся; reconcile-пути повторят на следующем тике, интерактивные пробы повтори вручную)"
		}
		return inner(cmd)
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "НЕ ВЫПОЛНЯЛСЯ") || !strings.Contains(joined, "бюджет") {
		t.Fatalf("отказ-от-бюджета обязан быть назван бюджетом (core не спрашивали): %v", lines)
	}
	if strings.Contains(joined, "ndmc отклонил down") {
		t.Fatalf("ложная атрибуция «ndmc отклонил down» на budget-sentinel: %v", lines)
	}
	if up := verbCount(fake, "interface Proxy0 up"); up != 0 {
		t.Fatalf("up-вербов %d, want 0: down не выполнялся — переподъём не начат", up)
	}
}

// Circuit-breaker-сентинел — та же дисциплина атрибуции.
func TestBootAutoup_AlreadyUp_BreakerRefusalDown_LoudNotNdm(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	inner := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		if cmd == "interface Proxy0 down" {
			fake.cmds = append(fake.cmds, cmd)
			return "ERR(ndm core недоступен: circuit-breaker открыт до 12:00:00 — вызов не выполнялся)"
		}
		return inner(cmd)
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "НЕ ВЫПОЛНЯЛСЯ") || !strings.Contains(joined, "circuit-breaker") {
		t.Fatalf("отказ breaker обязан быть назван breaker'ом: %v", lines)
	}
	if strings.Contains(joined, "ndmc отклонил down") {
		t.Fatalf("ложная атрибуция «ndmc отклонил down» на breaker-sentinel: %v", lines)
	}
}

// ---- design P2 (фикс-волна 3A, каскад 1.19.6): reinstall.window глушит
// супервизор и круг мутации, а не только already-up гейт ----
//
// В хвосте reinstall-окна (save/снос/client-kit) deploy.epoch протухает
// (270с < TTL окна 720с): прежний гейт flapSelfHeal/beginMutationCircle
// молчал именно в этом зазоре, и операторский off/apply угонял intent, а
// круг вклинивался в чужой порядок. Теперь оба сайта читают то же живое
// окно (operationWindowOwns / reinstallWindowLive).

// Живое reinstall.window (свежий opened, класс reinstall) + down-сигнал
// Proxy0 при вооружённой adoption-ветке: супервизор молчит — ни угона
// intent, ни вербов.
func TestFlapSelfHeal_ReinstallWindowAlive_NoIntentSteal(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-3 * time.Minute) // >90с — adoption-ветка открыта
	d.proxyUpSeen.Store(true)                             // up наблюдался — down различим как «тумблер»
	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })
	joined := strings.Join(logs, "\n")
	for _, sub := range []string{"веб-тумблер", "flap self-heal"} {
		if strings.Contains(joined, sub) {
			t.Fatalf("живое окно reinstall: супервизор обязан молчать, строка %q недопустима: %v", sub, logs)
		}
	}
	if _, err := os.Stat(d.intentPath); !os.IsNotExist(err) {
		t.Fatalf("intent записан в живом окне reinstall (угон): %v", err)
	}
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: живое окно владеет машиной", got)
	}
}

// Регресс против «вечной блокировки»: протухший reinstall.window окно не
// владеет — adoption внешнего down работает как прежде (intent=down пишется,
// громкая строка принятия есть).
func TestFlapSelfHeal_ReinstallWindowExpired_AdoptionProceeds(t *testing.T) {
	d, _, done := autoupDaemon(t, nil)
	defer done()
	fake := &fakeNDM{responses: map[string]string{"show interface Proxy0": "        state: down"}}
	d.ndmcFn = fake.run
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Add(-reinstallSurvivorTTL-time.Minute).Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-3 * time.Minute)
	d.proxyUpSeen.Store(true)
	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })
	if b, err := os.ReadFile(d.intentPath); err != nil || strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("протухшее окно не имеет права глушить adoption: intent=%q (%v) logs=%v", b, err, logs)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "веб-тумблер") {
		t.Fatalf("ожидалась строка принятия веб-тумблера: %v", logs)
	}
}

// Живое reinstall.window: круг мутации отказан ДО вербов и записей — штамп
// deploy.epoch не взведён, mutex не удержан (после закрытия окна круг
// стартует). Отказ громкий (fmt.Printf в beginMutationCircle) — здесь
// проверяется поведенчески: отказ + освобоженный lock).
func TestBeginMutationCircle_ReinstallWindowAlive_Refuses(t *testing.T) {
	d, _, done := autoupDaemon(t, nil)
	defer done()
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Unix())
	path := d.reinstallWindowStampPath()
	if err := os.WriteFile(path, []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	if d.beginMutationCircle() {
		t.Fatal("круг мутации стартовал в живом окне reinstall — второй паре рук вход запрещён")
	}
	if _, err := os.Stat(d.deployEpochPath()); !os.IsNotExist(err) {
		t.Fatalf("отказавший круг взвёл deploy.epoch (чужое окно осталось без тишины гейта): %v", err)
	}
	// mutex не удержан отказом: закрываем окно — круг обязан взяться и отпуститься
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !d.beginMutationCircle() {
		t.Fatal("после закрытия окна reinstall круг отказал (утечка circleMu или штампа)")
	}
	d.endMutationCircle()
	if _, err := os.Stat(d.deployEpochPath()); !os.IsNotExist(err) {
		t.Fatalf("endMutationCircle не снял свой штамп: %v", err)
	}
}

// ---- QA P3-4 (фикс-волна 3A): перепроверка окна ПОСЛЕ принятого down ----
//
// Раньше operationWindowOwns проверялся один раз до down; reinstall, начатый
// посреди лестницы, игнорировался — оставшиеся шаги шлили Proxy0 в чужой
// операции. Теперь перед каждым вербом шага — живой choke: «окно владеет»,
// оставшихся up-вербов ноль, уже опущенный Proxy0 честно остаётся внизу,
// failed-атрибуция «исчерпана» запрещена (лестница остановлена, не исчерпана).

func reinstallWindowStampBody(opened time.Time) string {
	return fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", opened.Unix())
}

// Лестница ретраев (после отказа стартового цикла): reinstall.window открыт
// после первого отвергнутого up-верба лестницы — оставшихся up-вербов ноль,
// честная стопа, терминал «исчерпана» не печатается.
func TestBootAutoup_RetryLadder_WindowOpensMidLadder_StopsRemainingVerbs(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	st := "down"
	fake.responses = nil
	upTries := 0
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		case "interface Proxy0 up":
			upTries++
			fake.cmds = append(fake.cmds, cmd)
			if upTries == bootAutoupAttempts+1 {
				// первый up лестницы отвергнут — ровно в этот шаг стартует reinstall
				if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(reinstallWindowStampBody(time.Now())), 0600); err != nil {
					t.Errorf("штамп окна не записан: %v", err)
				}
			}
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]"
		case "interface Proxy0 down":
			fake.cmds = append(fake.cmds, cmd)
			st = "down"
			return ""
		}
		return fake.run(cmd)
	}
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	runAutoup(d, &lines)
	if upTries != bootAutoupAttempts+1 {
		t.Fatalf("up-вербов %d, want %d (стартовый цикл + шаг 1): после живого окна лестница не имеет права слать вербы", upTries, bootAutoupAttempts+1)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"живое окно владеет", "reinstall", "лестница ретраев"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("честная строка choke не содержит %q: %v", sub, lines)
		}
	}
	if strings.Contains(joined, "исчерпана — туннель не поднят") {
		t.Fatalf("лестница, остановленная окном, не исчерпана: ложная failed-атрибуция: %v", lines)
	}
	if d.autoupReraiseActive.Load() {
		t.Fatal("флаг переподъёма обязан быть сброшен на выходе лестницы")
	}
}

// Лестница дожитания движка: тот же сигнал на её шагах — движок ожил, первый
// up лестницы отклонён и в этот момент открыто окно — оставшихся вербов ноль.
func TestBootAutoup_EngineDownLadder_WindowOpensMidLadder_StopsRemainingVerbs(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	calls := 0
	d.waitPortFn = func(string, time.Duration) bool {
		calls++
		return calls > 1 // окно бута мёртво — лестница; на шагах движок «ожил»
	}
	st := "down"
	fake.responses = nil
	upTries := 0
	d.ndmcFn = func(cmd string) string {
		switch cmd {
		case "show interface Proxy0":
			fake.cmds = append(fake.cmds, cmd)
			return "        state: " + st
		case "interface Proxy0 up":
			upTries++
			fake.cmds = append(fake.cmds, cmd)
			if upTries == 1 {
				if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(reinstallWindowStampBody(time.Now())), 0600); err != nil {
					t.Errorf("штамп окна не записан: %v", err)
				}
			}
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]"
		}
		return fake.run(cmd)
	}
	var lines []string
	runAutoup(d, &lines)
	if upTries != 1 {
		t.Fatalf("up-вербов %d, want 1: окно, открытое на шаге 1, глушит все оставшиеся вербы лестницы дожитания", upTries)
	}
	joined := strings.Join(lines, "\n")
	for _, sub := range []string{"живое окно владеет", "окно дожитания"} {
		if !strings.Contains(joined, sub) {
			t.Fatalf("честная строка choke не содержит %q: %v", sub, lines)
		}
	}
	if strings.Contains(joined, "лестница дожития исчерпана") {
		t.Fatalf("остановка окном ≠ исчерпание лестницы: %v", lines)
	}
}

// ---- QA P3-1/2/3 (фикс-волна 3A): пины парсера uptime, диагвостика, ветки
// reinstallWindowLive ----

// P3-1: parseProxy0Uptime — нечитаемое/отрицательное значение uptime не даёт
// вердикта раннего up (таблица; интеграция «вербов ноль» уже пинена в
// NoUptimeField/RideThrough семействах — здесь уровень парсера).
func TestParseProxy0Uptime_Table(t *testing.T) {
	cases := []struct {
		name   string
		render string
		want   time.Duration
		ok     bool
	}{
		{"обычное", "        state: up\n          uptime: 42\n", 42 * time.Second, true},
		{"дробное", "uptime: 1.5", 1500 * time.Millisecond, true},
		{"ноль", "uptime: 0", 0, true},
		{"нечитаемое (3d)", "uptime: 3d", 0, false},
		{"отрицательное (-1)", "uptime: -1", 0, false},
		{"пустое значение", "uptime:", 0, false},
		{"мусор в слове", "uptime: yes", 0, false},
		{"поля нет", "        state: up\n           link: up\n", 0, false},
	}
	for _, c := range cases {
		got, ok := parseProxy0Uptime(c.render)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: parseProxy0Uptime = (%v, %v), want (%v, %v)", c.name, got, ok, c.want, c.ok)
		}
	}
	// Негативные строки обязаны оставлять вердикт «ранний up недоказан» —
	// прямой пин связки парсер→гейт через alreadyUpReraiseNeeded.
	for _, bad := range []string{"uptime: 3d", "uptime: -1"} {
		d, _, done := autoupDaemon(t, nil)
		ready := time.Now()
		d.daemonStartedAt = ready.Add(-2 * time.Minute)
		var lines []string
		if d.alreadyUpReraiseNeeded(ifaceRead{Render: "        state: up\n          " + bad + "\n"}, ready, func(s string) { lines = append(lines, s) }, "") {
			t.Fatalf("%s: ранний up НЕ доказан (green-мира нет — пробы без вердикта), а вердикт true: %v", bad, lines)
		}
		done()
	}
}

// P3-2: proxy0RenderDiag — три формы рендера + попадание диагностики в
// громкую строку переподъёма.
func TestProxy0RenderDiag_ThreeForms(t *testing.T) {
	if got := proxy0RenderDiag("link: up\nconnected: yes\n"); got != " link=up connected=yes" {
		t.Errorf("обе поля: %q, want \" link=up connected=yes\"", got)
	}
	if got := proxy0RenderDiag("connected: no\n"); got != " connected=no" {
		t.Errorf("одно поле: %q, want \" connected=no\"", got)
	}
	if got := proxy0RenderDiag("state: up\nuptime: 5\n"); got != "" {
		t.Errorf("нет диаг-полей: %q, want \"\"", got)
	}
	// порядок детерминированный (link до connected), мусор по краям — нет
	if got := proxy0RenderDiag("  connected: yes  \n   link: down "); got != " link=down connected=yes" {
		t.Errorf("поле/порядок: %q, want \" link=down connected=yes\"", got)
	}
}

// P3-3: reinstallWindowLive — ветки EACCES (fail-closed) и LEGACY-формы
// (живая глушит down, протухшая выпускает переподъём) в daemon-контексте.

func TestBootAutoup_AlreadyUp_UnreadableReinstallStamp_EACCES_NoVerb(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root читает chmod 000 мимо битов — ветка EACCES недостижима")
	}
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/etc/kgate/blue-aside\n", time.Now().Unix())
	path := d.reinstallWindowStampPath()
	if err := os.WriteFile(path, []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0000); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: нечитаемый штамп — fail-closed, окно считается живым", got)
	}
	joined := strings.Join(*lines, "\n")
	if !strings.Contains(joined, "не читается") || !strings.Contains(joined, "окно владеет") {
		t.Fatalf("лог обязан назвать причину (штамп не читается): %v", *lines)
	}
	_ = os.Chmod(path, 0600) // TempDir переживает cleanup в читаемом виде
}

func TestBootAutoup_AlreadyUp_LegacyReinstallStampAlive_NoVerb(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	// LEGACY-форма (промежуточный P2-коммит без blue=): живой opened — окно
	// считается живым (fail-closed для мутационного пути).
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\n", time.Now().Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if got := verbCount(fake, "interface Proxy0 up") + verbCount(fake, "interface Proxy0 down"); got != 0 {
		t.Fatalf("вербов %d, want 0: живая LEGACY-форма владеет окном", got)
	}
	joined := strings.Join(*lines, "\n")
	if !strings.Contains(joined, "LEGACY-окно") || !strings.Contains(joined, "окно владеет") {
		t.Fatalf("лог обязан назвать LEGACY-форму: %v", *lines)
	}
}

func TestBootAutoup_AlreadyUp_LegacyReinstallStampExpired_ReraiseProceeds(t *testing.T) {
	d, fake, done, lines := redProbeReraiseDaemon(t)
	defer done()
	stamp := fmt.Sprintf("opened=%d\nop=reinstall\n", time.Now().Add(-reinstallSurvivorTTL-time.Minute).Unix())
	if err := os.WriteFile(d.reinstallWindowStampPath(), []byte(stamp), 0600); err != nil {
		t.Fatal(err)
	}
	runAutoup(d, lines)
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, want 1/1: протухший LEGACY-штамп закрыт, переподъём легитимен", dn, up)
	}
	if strings.Contains(strings.Join(*lines, "\n"), "окно владеет") {
		t.Fatalf("протухший LEGACY не имеет права глушить гейт: %v", *lines)
	}
}

// ---- quality P3-1 (фикс-волна 3A): единый шов «стоп/off-клик» ----

// Шов различает сигналы (вердикт, не bool: off-клик влечёт OperatorOff,
// стоп — нет), печатает ровно одну честную строку с меткой сайта, а на
// чистом мире молчит; silent-примитив не логирует вовсе.
func TestReraiseStillWanted_SingleSeamPerSignal(t *testing.T) {
	d, _, done := autoupDaemon(t, nil)
	defer done()
	if v := d.reraiseStillWanted(func(string) { t.Error("чистый мир — лога быть не должно") }, reraiseSite("", -1)); v != reraiseProceed {
		t.Fatalf("want reraiseProceed, got %v", v)
	}
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	v := d.reraiseStillWanted(func(s string) { lines = append(lines, s) }, reraiseSite("лестница ретраев", 1, "до down — Proxy0 не трогаю"))
	if v != reraiseByIntent {
		t.Fatalf("off-клик: want reraiseByIntent, got %v", v)
	}
	if len(lines) != 1 {
		t.Fatalf("ровно одна строка на одно решение: %v", lines)
	}
	if !strings.Contains(lines[0], "off-клик уважён мгновенно") || !strings.Contains(lines[0], "(лестница ретраев, шаг 2/5, до down — Proxy0 не трогаю)") {
		t.Fatalf("строка обязана назвать сигнал и сайт: %q", lines[0])
	}
	// оба сигнала разом — приоритет у стоп-сигнала (завершение процесса),
	// вердикты не сливаются в один силуэт (drift прежнего :2613)
	if err := os.Remove(d.intentPath); err != nil {
		t.Fatal(err)
	}
	d.stopping.Store(true)
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	lines = nil
	if v := d.reraiseStillWanted(func(s string) { lines = append(lines, s) }, ""); v != reraiseBySignal {
		t.Fatalf("стоп+off одновременно: want reraiseBySignal, got %v", v)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "Code-F3") || strings.Contains(lines[0], "off-клик") {
		t.Fatalf("стоп-линия обязана быть только про стоп: %v", lines)
	}
	// silent-вариант: решение без лога (окно egress-проб и подобные места)
	d.stopping.Store(false)
	if v := d.reraiseStopCheck(); v != reraiseByIntent {
		t.Fatalf("reraiseStopCheck: want reraiseByIntent, got %v", v)
	}
}

// ---- quality P3-2 (фикс-волна 3A): единый способ сборки where-метки ----

// Единственный конструктор метки вместо трёх способов ("" литерал,
// пред-собранная переменная, инлайн-склейка): пустой ввод = "", иначе ровно
// одна форма « (лестница, шаг i/n, фаза)».
func TestReraiseSite_SingleAssembly(t *testing.T) {
	n := len(autoupLadder)
	cases := []struct {
		ladder string
		i      int
		phase  []string
		want   string
	}{
		{"", -1, nil, ""},
		{"", -1, []string{""}, ""},
		{"стартовый reconcile", -1, nil, " (стартовый reconcile)"},
		{"окно дожитания", 0, nil, fmt.Sprintf(" (окно дожитания, шаг 1/%d)", n)},
		{"лестница ретраев", 4, nil, fmt.Sprintf(" (лестница ретраев, шаг 5/%d)", n)},
		{"", -1, []string{"до down — Proxy0 не трогаю"}, " (до down — Proxy0 не трогаю)"},
		{"лестница ретраев", 1, []string{"до down — X", "фаза2"}, fmt.Sprintf(" (лестница ретраев, шаг 2/%d, до down — X, фаза2)", n)},
	}
	for _, c := range cases {
		if got := reraiseSite(c.ladder, c.i, c.phase...); got != c.want {
			t.Errorf("reraiseSite(%q, %d, %q) = %q, want %q", c.ladder, c.i, c.phase, got, c.want)
		}
	}
}
