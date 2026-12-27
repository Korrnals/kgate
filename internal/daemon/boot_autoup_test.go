package daemon

// Тесты стартового reconcile туннеля bootAutoup (v1.18.10, AUTOUP-ГЭП):
// intent-драйв + явный opt-out boot_autoup=false + bounded-ретрай верба.
// Полевые прецеденты: 2026-11-11 (холодный деплой) и 23.12 деплой 3 —
// недекларированный флаг глушил подъём, Proxy0 оставался down до ручного
// toggle. Все сеамы — waitPortFn/intentPath/ndmcFn(fakeNDM)/AutoupDelay/
// bootAutoupRetryPause; реальной сети, :1080 и sleep'ов нет.

import (
	"errors"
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
	oldGate := gateSeams{bootEgressProbePause, bootProxySettleWait, bootProxyRaiseWait, bootProxyStatePause}
	bootEgressProbePause, bootProxySettleWait, bootProxyRaiseWait, bootProxyStatePause = 0, 0, 0, 0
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
	if !strings.Contains(strings.Join(lines, "\n"), "off-клик владельца уважён") {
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
type gateSeams [4]time.Duration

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
	// подтверждения). Мутант attempts=1 («вердикт по первой красной») краснеет
	// здесь структурой, плюс на пине «ровно 3» и на EgressOK/PartialWarmup.
	if probes != 2*bootEgressProbeAttempts {
		t.Fatalf("egress-проб %d, want %d (два полных окна): мёртвый egress обязан жечь окно целиком, не первую пробу", probes, 2*bootEgressProbeAttempts)
	}
	joined := strings.Join(*lines, "\n")
	for _, sub := range []string{"ГРОМКО", "второй переподъём не делаю", "S99kgate restart",
		"egress-проба 3/3", "3 красных проб"} {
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
