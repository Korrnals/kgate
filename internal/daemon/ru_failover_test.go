package daemon

// Тесты RU-FAILOVER v1.18.4 (ru_failover.go): пороги/гистерезис, громкие
// строки, репоинт цели по health, аугментация ru-exit, валидация цели против
// скелета, рендер-флип обоих состояний, гейты ререндера, словарь статуса.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- 1. пороги и асимметричный гистерезис (чистые переходы) ----

func TestRUFailoverStep_ThresholdAndHysteresis(t *testing.T) {
	m := &ruFailoverMonitor{}
	// OFF: 2 неудачи — молчание
	for i := 0; i < ruFailThreshold-1; i++ {
		if flipped, _ := m.step(false); flipped {
			t.Fatalf("флип раньше порога %d (неудача #%d)", ruFailThreshold, i+1)
		}
	}
	// 3-я неудача — флип ON с глубиной плеча = порогу
	flipped, streak := m.step(false)
	if !flipped || streak != ruFailThreshold || !m.onState() {
		t.Fatalf("3 неудачи: flipped=%v streak=%d on=%v — хочу флип ON, streak %d", flipped, streak, m.onState(), ruFailThreshold)
	}
	// ON: лишняя неудача не флипает (уже ON)
	if flipped, _ := m.step(false); flipped {
		t.Fatal("повторная неудача в ON не должна флипать")
	}
	// ON: 9 успехов — молчание (порог возврата 10)
	for i := 0; i < ruOkThreshold-1; i++ {
		if flipped, _ := m.step(true); flipped {
			t.Fatalf("возврат раньше порога %d (успех #%d)", ruOkThreshold, i+1)
		}
	}
	// встречная неудача сбрасывает плечо успехов — счёт начинается заново
	if flipped, _ := m.step(false); flipped || !m.onState() {
		t.Fatal("встречная неудача в ON не должна флипать и не должна снимать ON")
	}
	for i := 0; i < ruOkThreshold-1; i++ {
		m.step(true)
	}
	// 10-й успех — флип OFF с глубиной плеча = порогу
	flipped, streak = m.step(true)
	if !flipped || streak != ruOkThreshold || m.onState() {
		t.Fatalf("10 успехов: flipped=%v streak=%d on=%v — хочу флип OFF, streak %d", flipped, streak, m.onState(), ruOkThreshold)
	}
	// OFF: успехи не флипают; пере-арм — 3 неудачи снова ON
	for i := 0; i < ruOkThreshold+2; i++ {
		if flipped, _ := m.step(true); flipped {
			t.Fatal("успехи в OFF не должны флипать")
		}
	}
	for i := 0; i < ruFailThreshold; i++ {
		flipped, _ = m.step(false)
	}
	if !flipped || !m.onState() {
		t.Fatal("пере-арм: 3 неудачи после возврата обязаны снова дать флип ON")
	}
}

// ---- 2. громкие строки (вербатим) + ререндер ровно на флипах ----

func TestRUFailover_LoudLinesAndRerender(t *testing.T) {
	capLogs := &logcap{}
	rerenders := 0
	var rerMu sync.Mutex
	m := &ruFailoverMonitor{
		logger:    capLogs.add,
		resolveFn: func(func(string)) string { return ruFlipInterimTag },
		rerender:  func() { rerMu.Lock(); rerenders++; rerMu.Unlock() },
	}
	var dialErr = errors.New("blackhole")
	m.dialFn = func(addr string, timeout time.Duration) error {
		if addr != ruProbeAddr {
			t.Errorf("dial адрес %q, хочу %q", addr, ruProbeAddr)
		}
		if timeout != ruProbeTimeout {
			t.Errorf("dial timeout %v, хочу %v", timeout, ruProbeTimeout)
		}
		return dialErr
	}
	for i := 0; i < ruFailThreshold+2; i++ {
		m.probeRound()
	}
	if got := func() int { rerMu.Lock(); defer rerMu.Unlock(); return rerenders }(); got != 1 {
		t.Fatalf("ререндеров после %d неудач: %d, хочу 1 (только на флипе)", ruFailThreshold+2, got)
	}
	const wantOn = "RU-FAILOVER: direct мёртв (3 пробы) — RU-трафик переведён в туннель (цель: sub-proxy)"
	if capLogs.count(wantOn) != 1 {
		t.Fatalf("громкая строка ON не найдена или задублирована; логи: %v", capLogs.lines)
	}
	if n := capLogs.count("RU-FAILOVER:"); n != 1 {
		t.Fatalf("RU-FAILOVER-строк: %d, хочу 1 (флип один)", n)
	}
	// оздоровление: 9 успехов — тишина, 10-й — вербатим возврата
	m.dialFn = func(string, time.Duration) error { return nil }
	for i := 0; i < ruOkThreshold-1; i++ {
		m.probeRound()
	}
	if got := func() int { rerMu.Lock(); defer rerMu.Unlock(); return rerenders }(); got != 1 {
		t.Fatalf("возврат раньше порога %d — ререндеров %d", ruOkThreshold, got)
	}
	m.probeRound()
	if got := func() int { rerMu.Lock(); defer rerMu.Unlock(); return rerenders }(); got != 2 {
		t.Fatalf("ререндеров после возврата: %d, хочу 2", got)
	}
	const wantOff = "RU-FAILOVER: direct восстановлен (10 проб) — возврат на direct"
	if capLogs.count(wantOff) != 1 {
		t.Fatalf("громкая строка OFF не найдена; логи: %v", capLogs.lines)
	}
	if n := capLogs.count("RU-FAILOVER:"); n != 2 {
		t.Fatalf("RU-FAILOVER-строк: %d, хочу 2", n)
	}
	// цель без резолвера — честная строка «цели нет», рендер не меняется
	capLogs2 := &logcap{}
	m2 := &ruFailoverMonitor{logger: capLogs2.add, rerender: func() {}}
	m2.dialFn = func(string, time.Duration) error { return dialErr }
	for i := 0; i < ruFailThreshold; i++ {
		m2.probeRound()
	}
	const wantNoTarget = "RU-FAILOVER: direct мёртв (3 пробы) — цели флипа нет (нет ru-exit/sub-proxy) — рендер не меняется"
	if capLogs2.count(wantNoTarget) != 1 {
		t.Fatalf("строка «цели нет» не найдена; логи: %v", capLogs2.lines)
	}
}

// ---- 3. репоинт цели по health (повышение/откат в эпизоде ON) ----

func TestRUFailover_RetargetByHealth(t *testing.T) {
	capLogs := &logcap{}
	rerenders := 0
	var rerMu sync.Mutex
	bump := func() { rerMu.Lock(); rerenders++; rerMu.Unlock() }
	count := func() int { rerMu.Lock(); defer rerMu.Unlock(); return rerenders }
	m := &ruFailoverMonitor{logger: capLogs.add, rerender: bump}
	m.mu.Lock()
	m.on = true
	m.target = ruFlipInterimTag
	m.mu.Unlock()

	green := true
	m.healthFn = func() bool { return green }
	m.interimFn = func(func(string)) string { return ruFlipInterimTag }

	// 2 зелёных delay-пробы → повышение до ru-exit + ререндер
	m.mu.Lock()
	m.retargetLocked()
	m.retargetLocked()
	m.mu.Unlock()
	if m.targetLocked() != ruExitTag {
		t.Fatalf("после %d зелёных цель %q, хочу %q", ruHealthUpStreak, m.targetLocked(), ruExitTag)
	}
	if count() != 1 {
		t.Fatalf("ререндеров при повышении: %d, хочу 1", count())
	}
	if capLogs.count("цель флипа повышена до ru-exit") != 1 {
		t.Fatalf("громкая строка повышения не найдена; логи: %v", capLogs.lines)
	}
	// анти-дребезг: одна красная не откатывает
	green = false
	m.mu.Lock()
	m.retargetLocked()
	m.mu.Unlock()
	if m.targetLocked() != ruExitTag || count() != 1 {
		t.Fatal("одна красная delay-проба не должна откатывать цель")
	}
	// 3 красных → откат на interim + ререндер
	m.mu.Lock()
	m.retargetLocked()
	m.retargetLocked()
	m.mu.Unlock()
	if m.targetLocked() != ruFlipInterimTag {
		t.Fatalf("после %d красных цель %q, хочу откат на %q", ruFailThreshold, m.targetLocked(), ruFlipInterimTag)
	}
	if count() != 2 {
		t.Fatalf("ререндеров при откате: %d, хочу 2 (повышение + откат)", count())
	}
	if capLogs.count("цель флипа откатилась на sub-proxy") != 1 {
		t.Fatalf("громкая строка отката не найдена; логи: %v", capLogs.lines)
	}
	// interim и дальше красный ru-exit не поднимает цель (проба продолжает
	// считаться, но target != ru-exit — повышения без 2 зелёных не будет)
	green = true
	m.mu.Lock()
	m.retargetLocked() // green #1
	m.mu.Unlock()
	if m.targetLocked() != ruFlipInterimTag {
		t.Fatal("одна зелёная не должна поднимать цель")
	}
	// без healthFn (декларации нет) retarget не должен вызываться из probeRound —
	// проверяется гейтом: healthFn nil → retargetLocked молчит
	m2 := &ruFailoverMonitor{on: true, target: ruFlipInterimTag, logger: capLogs.add, rerender: bump}
	m2.mu.Lock()
	m2.retargetLocked()
	m2.mu.Unlock()
	if m2.targetLocked() != ruFlipInterimTag {
		t.Fatal("retarget без healthFn не должен менять цель")
	}
}

// ---- 4. plural-форма счётчика (вербатим на дефолтных порогах) ----

func TestRUFailoverPlural(t *testing.T) {
	cases := map[int]string{1: "проба", 2: "пробы", 3: "пробы", 5: "проб", 10: "проб", 11: "проб", 12: "проб", 14: "проб", 21: "проба", 22: "пробы", 25: "проб"}
	for n, want := range cases {
		if got := ruProbePlural(n); got != want {
			t.Errorf("ruProbePlural(%d) = %q, хочу %q", n, got, want)
		}
	}
}

// ---- 5. пин тега interim-цели против subscribe.selectorTag ----

func TestRUFailover_InterimTagMatchesSubscribeSelector(t *testing.T) {
	if ruFlipInterimTag != "sub-proxy" {
		t.Fatalf("ruFlipInterimTag = %q — расхождение с subscribe.selectorTag (\"sub-proxy\") молча ломает цель флипа", ruFlipInterimTag)
	}
	// sel-тег subscribe — единственный источник; здесь пин литерала, чтобы
	// переименование в subscribe (unexported) ловилось его собственным тестом,
	// а переименование в ru_failover — этим.
}

// ---- 6. рендер-флип обоих состояний (geo-правила гранулы) ----

func TestRUFailover_RenderFlip(t *testing.T) {
	skel := testSkeleton(t) // ставит ruleSetDiskProbe-сеам
	d := testTunDaemon(t, hotspotRender, subnetRender)
	tbl := policy.ParseHotspot(hotspotRender)
	segs, _, err := d.resolveTunSegments(tbl)
	if err != nil || len(segs) != 1 {
		t.Fatalf("резолв базового входа: err=%v segs=%d", err, len(segs))
	}
	outOff, err := buildTunSingBoxConfig(skel, segs, tunMTU)
	if err != nil {
		t.Fatalf("рендер OFF: %v", err)
	}
	// детерминизм: повторный OFF-рендер байт-в-байт
	outOff2, err := buildTunSingBoxConfig(skel, segs, tunMTU)
	if err != nil || !bytes.Equal(outOff, outOff2) {
		t.Fatal("OFF-рендер недетерминирован")
	}
	// флип: цель флипа на сегменте (форма тик-вайринга tunTick)
	segsOn := append([]tunSegmentInput(nil), segs...)
	segsOn[0].RUFailoverTag = ruFlipInterimTag
	outOn, err := buildTunSingBoxConfig(skel, segsOn, tunMTU)
	if err != nil {
		t.Fatalf("рендер ON: %v", err)
	}
	if bytes.Equal(outOn, outOff) {
		t.Fatal("флип не изменил рендер")
	}
	vOff, vOn := unmarshalGen(t, outOff), unmarshalGen(t, outOn)
	segSrc := segs[0].CIDR4s[0]
	// OFF: сегментная гранула — geo-правила (geosite+geoip) → direct
	offGeo := 0
	for _, r := range rulesWithSource(vOff, segSrc) {
		if len(r.RuleSet) > 0 {
			offGeo++
			if r.Outbound != directOutbound {
				t.Fatalf("OFF: geo-правило целится в %q, хочу direct", r.Outbound)
			}
		}
	}
	if offGeo != 2 {
		t.Fatalf("OFF: geo-правил сегментной гранулы %d, хочу 2 (geosite+geoip)", offGeo)
	}
	// ON: те же geo-правила целятся в failover-цель; не-geo правила не тронуты
	onGeo := 0
	for _, r := range rulesWithSource(vOn, segSrc) {
		if len(r.RuleSet) > 0 {
			onGeo++
			if r.Outbound != ruFlipInterimTag {
				t.Fatalf("ON: geo-правило целится в %q, хочу %q", r.Outbound, ruFlipInterimTag)
			}
		} else if r.Outbound == ruFlipInterimTag {
			t.Fatal("ON: не-geo правило сегментной гранулы не должно переворачиваться (udp→direct остаётся)")
		}
	}
	if onGeo != 2 {
		t.Fatalf("ON: geo-правил сегментной гранулы %d, хочу 2 (форма сохранена, заменён только outbound)", onGeo)
	}
	// не-geo форма гранулы сохранена: udp→direct остался на месте (tcp-гранула)
	if ruleIndex(vOn, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == segSrc &&
			len(r.RuleSet) == 0 && len(r.Network) == 1 && r.Network[0] == "udp" && r.Outbound == directOutbound
	}) < 0 {
		t.Fatal("ON: udp→direct правило гранулы исчезло — флип не должен трогать не-geo форму")
	}
}

// ---- 7. валидация цели флипа против живого скелета ----

func TestRUFailover_RuFlipTagFor(t *testing.T) {
	capLogs := &logcap{}
	skel := []byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"sub-proxy","outbounds":["direct"]}]}`)
	// nil-монитор — OFF
	if got := (&Daemon{cfg: &model.Config{}}).ruFlipTagFor(skel, capLogs.add); got != "" {
		t.Fatalf("nil-монитор: цель %q, хочу пусто", got)
	}
	d := &Daemon{cfg: &model.Config{}}
	m := &ruFailoverMonitor{logger: capLogs.add}
	m.mu.Lock()
	m.target = ruExitTag
	m.mu.Unlock()
	d.ruFO = m
	// preference есть в скелете → как есть
	skelRU := []byte(`{"outbounds":[{"tag":"direct"},{"tag":"ru-exit"}]}`)
	if got := d.ruFlipTagFor(skelRU, capLogs.add); got != ruExitTag {
		t.Fatalf("валидная цель: %q, хочу ru-exit", got)
	}
	// preference исчез из конфига, interim есть → фолбэк + громкая строка
	if got := d.ruFlipTagFor(skel, capLogs.add); got != ruFlipInterimTag {
		t.Fatalf("фолбэк: %q, хочу sub-proxy", got)
	}
	if capLogs.count("исчезла из живого конфига — interim-фолбэк") != 1 {
		t.Fatalf("громкая строка фолбэка не найдена; логи: %v", capLogs.lines)
	}
	// замены нет → честный no-flip
	skelBare := []byte(`{"outbounds":[{"tag":"direct"}]}`)
	if got := d.ruFlipTagFor(skelBare, capLogs.add); got != "" {
		t.Fatalf("без замен: %q, хочу пусто (рендер как прежде)", got)
	}
	// preference пуст (эпизод без цели) → рендер не меняется
	m.mu.Lock()
	m.target = ""
	m.mu.Unlock()
	if got := d.ruFlipTagFor(skelRU, capLogs.add); got != "" {
		t.Fatalf("цели нет: %q, хочу пусто", got)
	}
}

// ---- 8. аугментация ru-exit outbound из декларации ----

const ruExitTestURI = "hysteria2://testpass_ru@176.109.101.84:443/?sni=ru.example.com"

func TestRUFailover_Augment(t *testing.T) {
	capLogs := &logcap{}
	newDaemon := func(uri string, drop ...string) *Daemon {
		cfg := &model.Config{}
		cfg.Subscription.RUExit.URI = uri
		cfg.Subscription.DropProtocols = drop
		return &Daemon{cfg: cfg}
	}
	base := []byte("{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}\n")
	// пустая декларация — байт-в-байт no-op
	if got := newDaemon("").augmentRUExitOutbound(base, capLogs.add); !bytes.Equal(got, base) {
		t.Fatal("пустая декларация обязана вернуть исходные байты")
	}
	// декларация → outbound ru-exit добавлен, пароль в теле
	d := newDaemon(ruExitTestURI)
	got := d.augmentRUExitOutbound(base, capLogs.add)
	if bytes.Equal(got, base) {
		t.Fatal("декларация не добавила outbound")
	}
	var v struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("аугментированный конфиг не парсится: %v\n%s", err, got)
	}
	if len(v.Outbounds) != 2 {
		t.Fatalf("outbounds после аугментации: %d, хочу 2", len(v.Outbounds))
	}
	ob := v.Outbounds[len(v.Outbounds)-1]
	if ob["tag"] != ruExitTag {
		t.Fatalf("тег аутбаунда %v, хочу %q", ob["tag"], ruExitTag)
	}
	if ob["type"] != "hysteria2" {
		t.Fatalf("тип аутбаунда %v, хочу hysteria2", ob["type"])
	}
	if s, _ := ob["password"].(string); !strings.Contains(s, "_ru") {
		t.Fatalf("пароль _ru-креды потерян: %v", ob["password"])
	}
	// идемпотентность: повторная аугментация — байт-в-байт
	if got2 := d.augmentRUExitOutbound(got, capLogs.add); !bytes.Equal(got2, got) {
		t.Fatal("повторная аугментация не идемпотентна (рендер-чурн каждый тик)")
	}
	// приоритет декларации: расхождение с живым телом → замещение
	stale := []byte("{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"},{\"type\":\"hysteria2\",\"tag\":\"ru-exit\",\"server\":\"10.9.9.9\",\"server_port\":1}]}\n")
	got3 := d.augmentRUExitOutbound(stale, capLogs.add)
	if bytes.Equal(got3, stale) {
		t.Fatal("приоритет декларации: расхождение живого тела с URI обязано замещаться")
	}
	// ошибка парса — fail-loud warn-once, исходные байты
	dBad := newDaemon("not-a-uri")
	got4 := dBad.augmentRUExitOutbound(base, capLogs.add)
	if !bytes.Equal(got4, base) {
		t.Fatal("ошибка парса обязана вернуть исходные байты (fail-current)")
	}
	if capLogs.count("ru_exit.uri не парсится") < 1 {
		t.Fatalf("громкая строка парса не найдена; логи: %v", capLogs.lines)
	}
	// drop_protocols-гвард (mipsle без QUIC) — outbound не рендерится
	dDrop := newDaemon(ruExitTestURI, "hysteria2")
	got5 := dDrop.augmentRUExitOutbound(base, capLogs.add)
	if !bytes.Equal(got5, base) {
		t.Fatal("drop_protocols обязан отсечь hysteria2-ru-exit (движок без QUIC)")
	}
	if capLogs.count("drop_protocols") < 1 {
		t.Fatalf("громкая строка drop_protocols не найдена; логи: %v", capLogs.lines)
	}
}

// ---- 9. резолв цели флипа по health ----

func TestRUFailover_FlipResolvePriority(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	writeCfg := func(t *testing.T, outbounds string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(`{"outbounds":[`+outbounds+`]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	newDaemon := func(uri string) *Daemon {
		cfg := &model.Config{}
		cfg.Daemon.SingBoxConfig = cfgPath
		cfg.Subscription.RUExit.URI = uri
		d := &Daemon{cfg: cfg}
		d.entryProbeBases = []string{"http://127.0.0.1:9090"}
		return d
	}
	delay := func(n int) func(string, time.Duration) (int, []byte, error) {
		return func(string, time.Duration) (int, []byte, error) {
			return http.StatusOK, []byte(fmt.Sprintf(`{"delay":%d}`, n)), nil
		}
	}
	capLogs := &logcap{}
	// целей нет вообще — громкая строка, пусто
	writeCfg(t, `{"type":"direct","tag":"direct"}`)
	if got := newDaemon("").ruFlipResolve(capLogs.add); got != "" {
		t.Fatalf("без целей: %q, хочу пусто", got)
	}
	if capLogs.count("цели флипа нет") != 1 {
		t.Fatalf("громкая строка «цели нет» не найдена; логи: %v", capLogs.lines)
	}
	// interim: селектор в конфиге, декларации нет → sub-proxy
	writeCfg(t, `{"type":"direct","tag":"direct"},{"type":"selector","tag":"sub-proxy","outbounds":["direct"]}`)
	capLogs2 := &logcap{}
	if got := newDaemon("").ruFlipResolve(capLogs2.add); got != ruFlipInterimTag {
		t.Fatalf("interim: %q, хочу sub-proxy", got)
	}
	if capLogs2.count("(interim: NL-выход — весь RU кроме Яндекса)") != 1 {
		t.Fatalf("строка interim-цели не найдена; логи: %v", capLogs2.lines)
	}
	// декларация есть, ru-exit ещё не отрендерен → interim + честная строка
	capLogs3 := &logcap{}
	if got := newDaemon(ruExitTestURI).ruFlipResolve(capLogs3.add); got != ruFlipInterimTag {
		t.Fatalf("ru-exit отсутствует в конфиге: %q, хочу interim", got)
	}
	if capLogs3.count("ещё нет (аугментация поедет со следующим рендером)") != 1 {
		t.Fatalf("честная строка «ru-exit ещё не отрендерен» не найдена; логи: %v", capLogs3.lines)
	}
	// ru-exit в конфиге + зелёная delay-проба → полная цель
	writeCfg(t, `{"type":"direct","tag":"direct"},{"type":"selector","tag":"sub-proxy","outbounds":["direct"]},{"type":"hysteria2","tag":"ru-exit","server":"176.109.101.84","server_port":443}`)
	d := newDaemon(ruExitTestURI)
	d.entryProbeGet = delay(42)
	capLogs4 := &logcap{}
	if got := d.ruFlipResolve(capLogs4.add); got != ruExitTag {
		t.Fatalf("ru-exit зелёный: %q, хочу ru-exit", got)
	}
	if capLogs4.count("delay-проба зелёная") != 1 {
		t.Fatalf("строка полной цели не найдена; логи: %v", capLogs4.lines)
	}
	// красная delay-проба → откат цели на interim (репоинт по health)
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return http.StatusServiceUnavailable, []byte(`{"message":"error in the delay test"}`), nil
	}
	capLogs5 := &logcap{}
	if got := d.ruFlipResolve(capLogs5.add); got != ruFlipInterimTag {
		t.Fatalf("ru-exit красный: %q, хочу interim", got)
	}
	if capLogs5.count("delay-проба красная") != 1 {
		t.Fatalf("строка красной пробы не найдена; логи: %v", capLogs5.lines)
	}
	// живой конфиг не читается — fail-loud, пусто
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = filepath.Join(dir, "missing.json")
	cfg.Subscription.RUExit.URI = ruExitTestURI
	capLogs6 := &logcap{}
	if got := (&Daemon{cfg: cfg}).ruFlipResolve(capLogs6.add); got != "" {
		t.Fatalf("нечитаемый конфиг: %q, хочу пусто", got)
	}
	if capLogs6.count("не читается") != 1 {
		t.Fatalf("громкая строка нечитаемого конфига не найдена; логи: %v", capLogs6.lines)
	}
}

// ---- 10. delay-проба ru-exit (клиент-сеам entryProbeGet) ----

func TestRUFailover_RuExitHealthy(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.entryProbeBases = []string{"http://127.0.0.1:9090"}
	d.entryProbeGet = func(url string, timeout time.Duration) (int, []byte, error) {
		if !strings.Contains(url, "/proxies/ru-exit/delay") {
			t.Errorf("URL пробы %q — не delay-тест ru-exit", url)
		}
		if timeout != ruProbeTimeout {
			t.Errorf("таймаут пробы %v, хочу %v", timeout, ruProbeTimeout)
		}
		return http.StatusOK, []byte(`{"delay":87}`), nil
	}
	if !d.ruExitHealthy() {
		t.Fatal("200+delay обязан быть зелёным")
	}
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return http.StatusOK, []byte(`{"message":"timeout"}`), nil
	}
	if d.ruExitHealthy() {
		t.Fatal("200-тело с отказом обязан быть красным")
	}
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return 0, nil, errors.New("transport dead")
	}
	if d.ruExitHealthy() {
		t.Fatal("транспортный отказ обязан быть красным")
	}
}

// ---- 11. гейты ререндера: stopping + сериализация tickMu ----

func TestRUFailover_RerenderGates(t *testing.T) {
	// stopping=true: выход немедленно, ДО попытки tickMu (паттерн supervisorTick)
	d := &Daemon{cfg: &model.Config{}}
	d.stopping.Store(true)
	done := make(chan struct{})
	go func() { d.ruRerender(func(string) {}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ruRerender при stopping=true обязан выйти немедленно")
	}
	// stopping=false + tickMu занят: ререндер сериализуется — ждёт освобождения
	d.stopping.Store(false)
	d.tickMu.Lock()
	acquired := make(chan struct{})
	go func() { d.ruRerender(func(string) {}); close(acquired) }()
	select {
	case <-acquired:
		t.Fatal("ререндер прошёл при занятом tickMu — сериализация с тиком сломана")
	case <-time.After(150 * time.Millisecond):
	}
	d.tickMu.Unlock()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("ререндер не доехал после освобождения tickMu")
	}
}

// ---- 12. старт монитора: гейт легаси + громкая старт-строка + валидация URI ----

func TestRUFailover_StartGating(t *testing.T) {
	capLogs := &logcap{}
	// легаси: без tun-секции монитор не стартует
	d := &Daemon{cfg: &model.Config{}}
	d.ruFailoverStart(capLogs.add)
	if d.ruFO != nil {
		t.Fatal("легаси (tun-секции нет): монитор не должен стартовать")
	}
	// с tun-секцией: стартует, старт-строка громкая, dial-сеам подхвачен
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	cfg.Subscription.RUExit.URI = "not-a-uri"
	d2 := &Daemon{cfg: cfg}
	var dialN int
	var dialMu sync.Mutex
	d2.ruProbeDialFn = func(string, time.Duration) error {
		dialMu.Lock()
		dialN++
		dialMu.Unlock()
		return nil
	}
	d2.ruFailoverStart(capLogs.add)
	if d2.ruFO == nil {
		t.Fatal("tun-секция есть: монитор обязан стартовать")
	}
	d2.ruFO.stop()
	if capLogs.count("ru-failover: монитор стартовал") != 1 {
		t.Fatalf("старт-строка не найдена; логи: %v", capLogs.lines)
	}
	if capLogs.count("subscription.ru_exit.uri не парсится") != 1 {
		t.Fatalf("fail-loud валидация URI при старте не найдена; логи: %v", capLogs.lines)
	}
	// декларации нет — healthFn не вооружается (пробовать нечего)
	cfg3 := &model.Config{}
	cfg3.Tun.Segments = []string{"Home"}
	d3 := &Daemon{cfg: cfg3}
	d3.ruProbeDialFn = func(string, time.Duration) error { return nil }
	d3.ruFailoverStart(func(string) {})
	if d3.ruFO == nil || d3.ruFO.healthFn != nil {
		t.Fatalf("без декларации ru_exit healthFn обязан быть nil (on=%v healthFn=%v)", d3.ruFO != nil, d3.ruFO != nil && d3.ruFO.healthFn != nil)
	}
	d3.ruFO.stop()
}

// ---- 13. словарь статуса (bookkeeping) ----

func TestRUFailover_StatusField(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	if got := d.ruModeStatusField(); got != ruModeAbsent {
		t.Fatalf("nil-монитор: %q, хочу «—»", got)
	}
	m := &ruFailoverMonitor{}
	d.ruFO = m
	if got := d.ruModeStatusField(); got != ruModeDirect {
		t.Fatalf("монитор OFF: %q, хочу direct", got)
	}
	m.mu.Lock()
	m.on = true
	m.mu.Unlock()
	if got := d.ruModeStatusField(); got != ruModeDirect {
		t.Fatalf("ON без цели (рендер не менялся): %q, хочу direct — честность статуса", got)
	}
	m.mu.Lock()
	m.target = ruFlipInterimTag
	m.mu.Unlock()
	if got := d.ruModeStatusField(); got != ruModeTunnel {
		t.Fatalf("ON с целью: %q, хочу failover-tunnel", got)
	}
	b, err := json.Marshal(Status{RUMode: ruModeTunnel})
	if err != nil || !strings.Contains(string(b), `"ru_mode":"failover-tunnel"`) {
		t.Fatalf("json-ключ ru_mode потерян: %s (%v)", b, err)
	}
	// панель несёт поле в payload
	if !panelPayloadHasKey(t) {
		t.Fatal("payload панели не несёт ru_mode")
	}
}

// panelPayloadHasKey — компиляционный пин payload панели (поле в map-литерале
// statusHandler); сама карта теста панели не рендерит поле — bookkeeping.
func panelPayloadHasKey(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile("panel.go")
	if err != nil {
		t.Fatalf("panel.go: %v", err)
	}
	return strings.Contains(string(b), `"ru_mode":`)
}

// ---- 14. interim-цель в рендере не ломает verifyRuleSets (rule_set остаются) ----

func TestRUFailover_FlipKeepsRuleSets(t *testing.T) {
	skel := testSkeleton(t)
	segs := []tunSegmentInput{baseSeg()}
	segs[0].RUFailoverTag = ruExitTag
	out, err := buildTunSingBoxConfig(skel, segs, tunMTU)
	if err != nil {
		t.Fatalf("флип с ru-exit: гео rule_set обязаны остаться в скелете (гео-правила сохраняют форму, меняется только outbound): %v", err)
	}
	v := unmarshalGen(t, out)
	found := 0
	for _, rs := range v.Route.RuleSet {
		if rs.Tag == geositeRURuleSet || rs.Tag == geoipRURuleSet {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("RU rule_set'ов в отрендеренном конфиге: %d, хочу 2 (флип не должен выпиливать rule_set)", found)
	}
}
