package daemon

// Волна-Е E5, улика B (KN-1810, mipsel softfloat): пробы failover-мониторов
// живут с timeout 3s/интервалом 5s и порогами «3 подряд неудачи / 10 подряд
// успехов», а первые dial'ы после бута/свопа — контексты ~1m21s (singbox.log
// outbound/vless[sub-auto-tls]; урок семьи F2/D6 7219a991: «3 красных» в
// окне прогрева — ещё не отказ). Грейс: пока движок в окне прогрева
// (singboxStartedAt свежее engineWarmupGrace — тот же флаг семьи, что у
// flapSelfHeal/autoup), КРАСНЫЕ пробы dnsFO/ruFO не двигают fail-плечо;
// ЗЕЛЁНЫЕ считаются как всегда (возврат не задерживается). За окном пороги
// байт-в-байт прежние: steady-детекция не ослаблена. Entry-кольцо не
// гейтится осознанно: его цикл (проба ~30с × порог 3 ≈ 90с + cooldown 60с)
// сам не раньше окна доходит до свитча, а десинхрон-возврат из reality —
// лечебное действие, его задержка дороже.

import (
	"errors"
	"testing"
	"time"
)

// engineWarmupGrace — константа семьи: 90s, вынесены из литерала
// flapSelfHeal (значение не менялось — пин от дрейфа).
func TestEngineWarmupGrace_Value(t *testing.T) {
	if engineWarmupGrace != 90*time.Second {
		t.Fatalf("engineWarmupGrace = %v, хочу 90s (окно KN-1810 dial ~1м21с; flapSelfHeal живёт на том же)", engineWarmupGrace)
	}
}

// engineWarmAt: нулевой флаг (прямые сборки в тестах) = НЕ прогрет (прежнее
// поведение flapSelfHeal на time.Since(нуля) — «давно»); свежий старт =
// прогрет; старый = нет; шов перебивает прод-ветку.
func TestEngineWarmAt(t *testing.T) {
	cases := []struct {
		name  string
		start time.Time // ноль = поле не трогали
		seam  func() bool
		want  bool
	}{
		{"zero-flag-not-warm", time.Time{}, nil, false},
		{"fresh-warm", time.Now(), nil, true},
		{"old-not-warm", time.Now().Add(-3 * time.Minute), nil, false},
		{"seam-overrides-old", time.Now().Add(-time.Hour), func() bool { return true }, true},
		{"seam-overrides-fresh", time.Now(), func() bool { return false }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{}
			if !tc.start.IsZero() {
				d.markEngineStart(tc.start)
			}
			d.engineWarmFn = tc.seam
			if got := d.engineWarmAt(time.Now()); got != tc.want {
				t.Fatalf("engineWarmAt = %v, хочу %v", got, tc.want)
			}
		})
	}
}

// ---- dns-монитор: красные в окне не флипают ON; зелёные считаются всегда ----

func TestDNSFailover_WarmupGrace(t *testing.T) {
	logs := &logcap{}
	warm := true
	m := &dnsFailoverMonitor{
		logger:  logs.add,
		stopCh:  make(chan struct{}),
		warmFn:  func() bool { return warm },
		probeFn: func() bool { return false },
	}
	for i := 0; i < dnsFOFailThreshold*2; i++ {
		m.probeRound()
	}
	if m.onState() {
		t.Fatal("dns-фейловер поднялся в окне прогрева (красные пробы на медленной ноге — ещё не отказ)")
	}
	if m.fails != 0 {
		t.Fatalf("dnsFO fails = %d в окне, хочу 0 (заморозка, не накопление)", m.fails)
	}
	if c := logs.count("окне прогрева"); c != 1 {
		t.Fatalf("прогрев-строка %d, хочу 1 (log-once на эпизод): %v", c, logs.lines)
	}
	warm = false
	for i := 0; i < dnsFOFailThreshold; i++ {
		m.probeRound()
	}
	if !m.onState() {
		t.Fatal("3 красных ПОСЛЕ прогрева не подняли фейловер — steady-детекция ослаблена")
	}
	// возврат (10 зелёных) прогревом не задерживается: зелёные считаются и в окне
	m2 := &dnsFailoverMonitor{
		logger:  logs.add,
		stopCh:  make(chan struct{}),
		warmFn:  func() bool { return true },
		probeFn: func() bool { return true },
	}
	m2.on = true
	for i := 0; i < dnsFOOkThreshold; i++ {
		m2.probeRound()
	}
	if m2.onState() {
		t.Fatal("возврат с dns-фейловера задержан окном прогрева — зелёные данные отбрасывать нельзя")
	}
	// зелёная раунд пере-вооружает прогрев-строку: новый красный эпизод
	// прогрева логируется заново
	m3 := &dnsFailoverMonitor{
		logger:  logs.add,
		stopCh:  make(chan struct{}),
		warmFn:  func() bool { return true },
		probeFn: func() bool { return true },
	}
	m3.probeRound() // зелёная в окне — warmLogged пере-вооружается
	m3.probeFn = func() bool { return false }
	m3.probeRound()
	if c := logs.count("окне прогрева"); c != 2 {
		t.Fatalf("второй прогрев-эпизод %d, хочу 2 (пере-вооружение зелёной): %v", c, logs.lines)
	}
}

// ---- ru-монитор: красные dial в окне не флипают; ре-таргет цели спит ----

func TestRUFailover_WarmupGrace(t *testing.T) {
	logs := &logcap{}
	warm := true
	m := &ruFailoverMonitor{
		logger: logs.add,
		stopCh: make(chan struct{}),
		warmFn: func() bool { return warm },
		dialFn: func(addr string, timeout time.Duration) error { return errors.New("timeout") },
	}
	for i := 0; i < ruFailThreshold*2; i++ {
		m.probeRound()
	}
	if m.onState() {
		t.Fatal("RU-фейловер поднялся в окне прогрева бута")
	}
	if m.fails != 0 {
		t.Fatalf("ruFO fails = %d в окне, хочу 0", m.fails)
	}
	if m.rounds != 0 {
		t.Fatalf("замороженные раунды всё равно тикают расписание ре-таргета (rounds=%d)", m.rounds)
	}
	if c := logs.count("окне прогрева"); c != 1 {
		t.Fatalf("прогрев-строка %d, хочу 1: %v", c, logs.lines)
	}
	warm = false
	for i := 0; i < ruFailThreshold; i++ {
		m.probeRound()
	}
	if !m.onState() {
		t.Fatal("3 красных ПОСЛЕ прогрева не подняли RU-фейловер — steady-детекция ослаблена")
	}
}

// В окне прогрева ре-таргет цели (delay-проба ru-exit через движок) не
// двигает ни понижение, ни повышение: зелёный dial-раунд считается, но
// red-health внутри окна — та же серая зона. За окном — как прежде.
func TestRUFailover_WarmupFreezesRetarget(t *testing.T) {
	logs := &logcap{}
	warm := true
	m := &ruFailoverMonitor{
		logger:   logs.add,
		stopCh:   make(chan struct{}),
		warmFn:   func() bool { return warm },
		dialFn:   func(addr string, timeout time.Duration) error { return nil },
		healthFn: func() bool { return false },
		rerender: func() { t.Fatal("ререндер смены цели в окне прогрева") },
	}
	m.on = true
	m.target = ruExitTag
	m.rounds = ruRetargetRounds - 1 // следующий зелёный раунд — кратный
	m.probeRound()                  // зелёный dial, раунд 12 — ре-таргет по расписанию
	if m.ruRed != 0 {
		t.Fatalf("ru-exit red-счётчик двинулся в окне прогрева (%d)", m.ruRed)
	}
	if m.rounds != ruRetargetRounds {
		t.Fatalf("rounds = %d, хочу %d (зелёный раунд считается)", m.rounds, ruRetargetRounds)
	}
	warm = false
	m.rounds = 2*ruRetargetRounds - 1
	m.probeRound()
	if m.ruRed != 1 {
		t.Fatalf("за окном прогрева ре-таргет не двигается (ruRed=%d) — steady-ветка задета", m.ruRed)
	}
}
