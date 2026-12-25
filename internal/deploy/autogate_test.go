package deploy

// Тесты финального автогейта деплоя (v1.18.9 б2, wishlist №2 68a885ef;
// окно бута демона — v1.18.10 L4): PASS / retry-ветка / FAIL-ветка / громкий
// skip staged / skip-отменённый-живым-API — мок-ssh fakeTransport,
// daemonUp/waitUp/probe — сеам-функции. Host-независимость (шов-правило
// 433ae78c): никакой реальной сети/ssh; нулевые паузы (gateProbePause и
// окно бута gateBootPause/gateBootDeadline — сеамы).

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func gateTestRunner(t *testing.T, respond func(script string) (string, error)) *Runner {
	t.Helper()
	old := gateProbePause
	gateProbePause = 0
	// settling-пауза осей (каскад D-2) в тестах — no-op (паттерн gateProbePause)
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	oldPause, oldDeadline := gateBootPause, gateBootDeadline
	gateBootPause, gateBootDeadline = 0, 10*time.Millisecond
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
		gateBootPause, gateBootDeadline = oldPause, oldDeadline
	})
	tr := &fakeTransport{respond: respond}
	r := ndmTestRunner(t, tr)
	return r
}

// скриптовые маршрутизаторы: по подстроке команды внутри ssh-скрипта.
func respondStack(up bool, rest func(script string) (string, error)) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "KGATE_STACK") {
			if up {
				return "KGATE_STACK=up\n", nil
			}
			return "KGATE_STACK=down\n", nil
		}
		if rest != nil {
			return rest(script)
		}
		return "", nil
	}
}

func respondProxy0(calls *int, first, then string) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "show interface Proxy0") && !strings.Contains(script, "interface Proxy0 up") {
			*calls++
			if *calls == 1 {
				return first, nil
			}
			return then, nil
		}
		return "", nil
	}
}

func toggleCount(r *Runner) int {
	n := 0
	for _, s := range r.ssh.(*fakeTransport).scripts {
		if strings.Contains(s, "interface Proxy0 up") {
			n++
		}
	}
	return n
}

// сеам-константы проб (все три аргумента PostDeployGate — func() bool).
var (
	seamUp   = func() bool { return true }
	seamDown = func() bool { return false }
)

func TestPostDeployGate_Pass(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: up", "state: up")))
	err := r.PostDeployGate(seamUp, seamUp, seamUp)
	if err != nil {
		t.Fatalf("гейт обязан пройти: %v", err)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy0 пробован %d раз, want 1 (без toggle)", proxyCalls)
	}
	if toggleCount(r) != 0 {
		t.Fatal("автотоггл при зелёном гейте недопустим")
	}
}

func TestPostDeployGate_RetryBranch_OneToggle(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: up")))
	probeCalls := 0
	err := r.PostDeployGate(seamUp, seamUp, func() bool { probeCalls++; return true })
	if err != nil {
		t.Fatalf("retry-ветка обязана пройти: %v", err)
	}
	if got := toggleCount(r); got != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 (один ретрай, без шторма)", got)
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2 (до и после toggle)", proxyCalls)
	}
	if probeCalls != 2 {
		t.Fatalf("egress пробован %d раз, want 2 (по одной зелёной попытки на attempt)", probeCalls)
	}
}

func TestPostDeployGate_FailBranch_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: down")))
	err := r.PostDeployGate(seamUp, seamUp, seamDown)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("FAIL-ветка обязана вернуть *DeployGateFailure: %v", err)
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 и затем громкий FAIL", toggleCount(r))
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2", proxyCalls)
	}
	for _, sub := range []string{"kgate status", "kgate toggle on"} {
		if !strings.Contains(err.Error(), sub) {
			t.Fatalf("FAIL-текст без remedy %q: %v", sub, err)
		}
	}
}

// skip легитимен ТОЛЬКО когда staged/partial ДОКАЗАН: движок не несёт туннель
// И API демона не ожил за всё окно бута (v1.18.10 — прежний skip по первой же
// connection refused в окне рестарта глушил гейт целиком, поле deploy 3 23.12).
func TestPostDeployGate_SkipStaged_Loud(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(false, respondProxy0(&proxyCalls, "state: up", "state: up")))
	daemonProbes := 0
	if err := r.PostDeployGate(func() bool { daemonProbes++; return false }, seamUp, seamUp); err != nil {
		t.Fatalf("staged-установка не получает вердикт: %v", err)
	}
	if proxyCalls != 0 {
		t.Fatal("skip-ветка трогает proxy0")
	}
	if toggleCount(r) != 0 {
		t.Fatal("skip-ветка делает toggle")
	}
	if daemonProbes < 2 {
		t.Fatalf("окно бута отпробовано %d раз, want ≥2 (retry до дедлайна, не один отказ)", daemonProbes)
	}
}

// фикс поля 23.12: connection refused в окне подъёма демона ≠ staged. Стек ещё
// не несёт туннель, но API ожил во время окна — гейт обязан вердиктить штатно,
// а не скипать (иначе Proxy0 снова ляжет down без единой пробы).
func TestPostDeployGate_BootWindow_RefusesSkipWhenAPIAlive(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(false, respondProxy0(&proxyCalls, "state: up", "state: up")))
	calls := 0
	// первый отказ (бут не начал отдавать соединения), далее API жив
	alive := func() bool { calls++; return calls >= 2 }
	if err := r.PostDeployGate(alive, seamUp, seamUp); err != nil {
		t.Fatalf("оживший в окне API отменяет skip — гейт штатный: %v", err)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy0 пробован %d раз, want 1 (skip отменён, вердикт штатный)", proxyCalls)
	}
}

func TestPostDeployGate_NilSeams_RefusesBeforeActions(t *testing.T) {
	r := gateTestRunner(t, respondStack(true, nil))
	if err := r.PostDeployGate(nil, seamUp, seamUp); err == nil {
		t.Fatal("nil daemonUp обязан отказать ДО действий")
	}
	if err := r.PostDeployGate(seamUp, nil, seamUp); err == nil {
		t.Fatal("nil waitUp обязан отказать ДО действий")
	}
	if err := r.PostDeployGate(seamUp, seamUp, nil); err == nil {
		t.Fatal("nil probe обязан отказать ДО действий")
	}
	for _, s := range r.ssh.(*fakeTransport).scripts {
		if strings.Contains(s, "interface Proxy0 up") || strings.Contains(s, "show interface Proxy0") ||
			strings.Contains(s, "KGATE_STACK") {
			t.Fatalf("отказ по сеамам выпустил ssh-скрипт: %q", s)
		}
	}
}

func TestParseProxy0GateState(t *testing.T) {
	cases := []struct{ out, want string }{
		{"        state: up\n", "up"},
		{"        state: down\n", "down"},
		{"ndm: unable to find Proxy0\n", "missing"},
		{"unsupported interface type Proxy\n", "missing"},
		{"\x1b[K        state: up", "up"}, // ANSI не слепит парсер
		{"", "unknown"},
		{"мусор транспорта", "unknown"},
	}
	for _, c := range cases {
		if got := parseProxy0GateState(c.out); got != c.want {
			t.Fatalf("parseProxy0GateState(%q) = %s, want %s", c.out, got, c.want)
		}
	}
}

// гейт от единичного флапа: 2 зелёных ПОДРЯД; красная между ними сбрасывает стрик.
func TestGateEgress_StreakDiscipline(t *testing.T) {
	seq := []bool{false, true, false, true} // стрик никогда не доезжает до 2
	i := 0
	r := gateTestRunner(t, respondStack(true, nil))
	if r.gateEgress(func() bool { v := seq[i]; i++; return v }) {
		t.Fatal("чередующиеся пробы не дают 2 зелёных подряд — вердикт false")
	}
	if i != len(seq) {
		t.Fatalf("окно проб исчерпано не полностью: %d/%d", i, len(seq))
	}
	seq2 := []bool{false, true, true} // зелёные подряд со 2-й попытки
	i = 0
	if !r.gateEgress(func() bool { v := seq2[i]; i++; return v }) {
		t.Fatal("2 зелёных подряд обязаны дать true")
	}
}

// --- task:pty-robust-v119x: неубедительное чтение ≠ down ---

func TestGateReadQuality(t *testing.T) {
	cases := []struct {
		out  string
		err  error
		want string
	}{
		{"        state: up\n", nil, "ok"},
		{"ndm: unable to find Proxy0\n", nil, "ok"}, // missing — легитимный полный ответ
		{"        state: down\n", nil, "ok"},
		{"", nil, "empty"},
		{"   \n ", nil, "empty"},
		{"\x00\x00priority: 1200", nil, "garbage"}, // полевой класс 23.12
		{"обрывок без структуры", nil, "garbage"},
		{"", errors.New("broken pipe"), "transport"},
	}
	for _, c := range cases {
		if got := gateReadQuality(c.out, c.err); got != c.want {
			t.Fatalf("gateReadQuality(%q,%v) = %s, want %s", c.out, c.err, got, c.want)
		}
	}
}

func respondProxy0Seq(calls *int, seq []string) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "show interface Proxy0") && !strings.Contains(script, "interface Proxy0 up") {
			i := *calls
			*calls++
			if i < len(seq) {
				return seq[i], nil
			}
			return seq[len(seq)-1], nil
		}
		return "", nil
	}
}

// garbage → свежая PTY-сессия → up: гейт проходит БЕЗ автотоггла (field
// 23.12: автотоггл жрал пустой ответ на транспортном артефакте).
func TestPostDeployGate_GarbageThenUp_NoToggle(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0Seq(&proxyCalls, []string{"\x00\x00priority: 1200", "state: up"})))
	if err := r.PostDeployGate(seamUp, seamUp, seamUp); err != nil {
		t.Fatalf("ретрай свежей сессией обязан закрыть гейт: %v", err)
	}
	if proxyCalls != 2 {
		t.Fatalf("proxy0 пробован %d раз, want 2 (garbage → 1 повтор)", proxyCalls)
	}
	if toggleCount(r) != 0 {
		t.Fatal("автотоггл на исправившемся чтении недопустим")
	}
}

// неубедительное чтение + зелёный egress = финальная сверка решает: PASS,
// громко, без мутаций.
func TestPostDeployGate_Inconclusive_EgressSaves(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0Seq(&proxyCalls, []string{"\x00junk"})))
	probeCalls := 0
	if err := r.PostDeployGate(seamUp, seamUp, func() bool { probeCalls++; return true }); err != nil {
		t.Fatalf("egress-стрик при битом чтении — PASS с атрибуцией: %v", err)
	}
	if want := 1 + gateReadRetries; proxyCalls != want {
		t.Fatalf("proxy0 пробован %d раз, want %d (bounded)", proxyCalls, want)
	}
	if toggleCount(r) != 0 {
		t.Fatal("зелёный egress исключает автотоггл")
	}
	if probeCalls < 2 {
		t.Fatalf("egress проб %d, want ≥2 (стрик двух зелёных)", probeCalls)
	}
}

// неубедительное чтение + мёртвый egress = ГРОМКИЙ FAIL, но текст НЕ
// утверждает «proxy0 down»: причина — недостоверное чтение + мёртвый egress.
func TestPostDeployGate_Inconclusive_EgressDead_AccurateFail(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0Seq(&proxyCalls, []string{"   "})))
	err := r.PostDeployGate(seamUp, seamUp, seamDown)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ждём *DeployGateFailure: %v", err)
	}
	msg := err.Error()
	for _, sub := range []string{"НЕ «proxy0 down»", "класс empty", "kgate status", "kgate toggle on"} {
		if !strings.Contains(msg, sub) {
			t.Fatalf("FAIL-текст без %q: %v", sub, msg)
		}
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want 1", toggleCount(r))
	}
	if want := 2 * (1 + gateReadRetries); proxyCalls != want {
		t.Fatalf("proxy0 пробован %d раз, want %d (два раунда по bounded)", proxyCalls, want)
	}
}

// транспортная ошибка пробы: НЕ ретраится контент-ретраем (ssh.exec уже
// переподключается внутри), вердикт — по финальной сверке с egress; при
// мёртвом egress — FAIL, и тоже без лжи «down».
func TestPostDeployGate_TransportErr_EgressDecides(t *testing.T) {
	r := gateTestRunner(t, func(script string) (string, error) {
		if strings.Contains(script, "KGATE_STACK") {
			return "KGATE_STACK=up\n", nil
		}
		if strings.Contains(script, "show interface Proxy0") {
			return "", errors.New("ssh pty: connection reset")
		}
		return "", nil
	})
	proxyCalls := 0
	if err := r.PostDeployGate(seamUp, seamUp, func() bool { proxyCalls++; return true }); err != nil {
		t.Fatalf("transport-класс + зелёный egress — PASS по сверке: %v", err)
	}
	if proxyCalls < 2 {
		t.Fatalf("egress проб %d, want ≥2", proxyCalls)
	}
	if toggleCount(r) != 0 {
		t.Fatal("автотоггл при спасшем egress не нужен")
	}
}

func TestStackRunnable_TransportFailIsFailClosed(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) { return "", errors.New("ssh broken pipe") }}
	r := ndmTestRunner(t, tr)
	if !r.stackRunnable() {
		t.Fatal("сбой транспорта = fail-closed (гейт не скипается молча)")
	}
}

// P1-1 (k8-план v1.19.4, приёмка код-уровня «рестарт с подавленным autoup →
// туннель ≤60с или FAIL»): симуляция деплой-рестарта (стадия services) на
// стеке, где autoup демона подавлен — waitUp никогда не зелёный (демон
// туннель не поднимает: boot_autoup=false или движок не дожил до верба).
// Гейт ОБЯЗАН довести рестарт до подтверждённого туннеля РОВНО ОДНИМ
// автотогглом (kgate toggle on-дисциплина: intent=up ДО верба Proxy0 up).
// Поле 25.12 ×2 (13:00/14:12): рестарт с не-поднявшимся autoup требовал
// ручного toggle on — контракт: либо гейт, либо ГРОМКИЙ FAIL, никогда не
// тихий rc=0 при мёртвом туннеле.
func TestPostDeployGate_RestartAutoupSuppressed_ToggleRaises(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: up")))
	err := r.PostDeployGate(seamUp, seamDown /*autoup подавлен*/, seamUp /*egress ожил после автотоггла*/)
	if err != nil {
		t.Fatalf("рестарт с подавленным autoup обязан закончиться подтверждённым туннелем (один автотоггл): %v", err)
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 (шторм toggles недопустим)", toggleCount(r))
	}
	// toggleHandler-дисциплина в скрипте автотоггла: intent=up ДО верба.
	joined := strings.Join(r.ssh.(*fakeTransport).scripts, "\n")
	intentIdx := strings.Index(joined, "echo up > /opt/etc/kgate/intent")
	verbIdx := strings.Index(joined, "interface Proxy0 up")
	if intentIdx < 0 || verbIdx < 0 || intentIdx > verbIdx {
		t.Fatalf("автотоггл обязан писать intent=up ДО верба: intent@%d verb@%d", intentIdx, verbIdx)
	}
}

func TestPostDeployGate_RestartAutoupSuppressed_ToggleDead_LoudFail(t *testing.T) {
	proxyCalls := 0
	r := gateTestRunner(t, respondStack(true, respondProxy0(&proxyCalls, "state: down", "state: down")))
	err := r.PostDeployGate(seamUp, seamDown /*autoup подавлен*/, seamDown /*egress мёртв*/)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("не подтверждённый автотогглом рестарт = ГРОМКИЙ DeployGateFailure: %v", err)
	}
	if !strings.Contains(err.Error(), "kgate toggle on") {
		t.Fatalf("FAIL обязан нести remedy (kgate toggle on): %v", err)
	}
	if toggleCount(r) != 1 {
		t.Fatalf("автотогглов %d, want ровно 1 — ретраев нет даже в FAIL", toggleCount(r))
	}
}
