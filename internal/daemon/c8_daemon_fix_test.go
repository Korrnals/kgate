package daemon

// c8_daemon_fix_test — фикс-волна каскада-Е колесо-4, нога C8-DAEMON
// (находки design F-1, security W4-1/QA W4-1, quality W4q-1/W4q-2, design
// F-3 daemon-часть; дополнения QA-ноги W4-2). Каждый контур — КРАСНЫЙ до
// кода задачи на 5ceb2e3 (проверялось прогоном до фиксов; фейки моделируют
// СТАРОЕ поведение — красный поведенческий, не compile-only).
//
// F-1 [P2] survivor future-opened vs общий примитив: ветка mtAge<TTL ждала
// до wall=mtime+TTL при ОТРИЦАТЕЛЬНОМ mtAge (mtime впереди часов), тогда как
// readWindowStamp на том же входе объявляет окно ЗАКРЫТЫМ при |MTAge|≥TTL.
// При «часы вперёд → назад» гард досиживал до своего мнимого дедлайна и
// выстреливал auto-rollback'ом по машине, которую читатели уже отпустили
// (двойные руки, ADR-0005 zero-outage). Фикс — симметричная граница общим
// seam windowMTLive; при mtAge≤−TTL — ГРОМКОЕ снятие владения БЕЗ отката.
//
// W4-1 [P3] key() слеп к неразобранным токенам: `-d`/`-f`/`--dport`/неизвестные
// опции модулей и `!` перед --clamp не попадали в ключ — сузилка guard-вербы
// читалась present (red-проба QA-ноги: missing=[] good=true).
//
// W4q-1 [P3] v6KillApplicable на nil-снимке (boot-race до первого резолва):
// сегментный tunnel в конфиге не делал v6-гард обязательным → 5-я scope-форма
// observed врела при мёртвом ndm на буте.
//
// W4q-2 [nit] SIGTERM-путь: quietRecheck-таймер не останавливался явно —
// выстрел в зазоре сигнал→os.Exit печатал remedy внутри gracefulRestore.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- F-1: survivor future-opened с mtime ВПЕРЕДИ часов ≥ TTL ----

// TestC8_Survivor_FutureOpened_MtimeAheadRevokes — воспроизведение пробы
// design-ноги (probe_c5_mtneg_test.go): opened=+1h, mtime=+2h при TTL 12m.
// Читатели (readWindowStamp) объявляют окно мёртвым в СЕЙ ЖЕ МОМЕНТ; гард
// до фикса молчал и ждал wall=mtime+TTL, потом стрелял откатом по уже
// перенятой машине. После фикса: снятие владения ГРОМКОЙ строкой с
// отдельной причиной, штамп потреблён БЕЗ отката (запуск restore не
// исполнялся даже при живом материале отката в асайде).
func TestC8_Survivor_FutureOpened_MtimeAheadRevokes(t *testing.T) {
	h := newSurvHarness(t)
	now := time.Now()
	h.shiftNow(now)
	blue := filepath.Join(h.dir, "aside-blue-c8")
	// материал отката ЕСТЬ — иначе «нет запуска» тривиален (ветка без
	// материала не стреляет и без фикса гарда).
	h.seedAside(t, blue, "kgate", "sing-box")
	path := h.writeStamp(t, now.Add(time.Hour).Unix(), blue)
	fut := now.Add(2 * time.Hour)
	if err := os.Chtimes(path, fut, fut); err != nil {
		t.Fatal(err)
	}

	// Читательская сторона (общий примитив): окно мертво уже сейчас — пин
	// паритета точек зрения, он зелё и до фикса.
	v := readReinstallWindow(path)
	if v.State != winUntrustedDead {
		t.Fatalf("примитив: state=%v, хочу winUntrustedDead (|MTAge|=2h ≥ TTL)", v.State)
	}
	who, owns := v.owns(reinstallSurvivorTTL, windowTextsReinstall(reinstallSurvivorTTL))
	if owns {
		t.Fatalf("примитив: owns=true на future-mtime штампе, хочу снятие: %s", who)
	}
	if !strings.Contains(who, "mtime старше TTL") {
		t.Fatalf("примитив: dead-формулировка съехала: %q", who)
	}

	// Гард-сторона (красный до фикса): тот же вход обязан дать снятие,
	// а не молчаливое ожидание до mtime+TTL.
	h.tick()
	if len(h.launch) != 0 {
		t.Fatalf("снятие не должно запускать restore (откат не исполняется): %v", h.launch)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "окно признано мёртвым") || !strings.Contains(joined, "ОТКАТ НЕ ИСПОЛНЯЕТСЯ") {
		t.Fatalf("future-mtime ≥ TTL: гард не снял владение громкой строкой с отдельной причиной (молчит/ждёт — design F-1): %v", h.logs)
	}
	if !strings.Contains(joined, "впереди часов") {
		t.Fatalf("причина снятия не называет класс часов (mtime впереди часов на …): %v", h.logs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("мёртвый по симметричной границе штамп не потреблён (окно живёт до mtime+TTL — двойные руки после перенятой машины): %v", err)
	}
	// штамп снят → тишина (следующий тик ENOENT; лог не повторяется).
	h.tick()
	if c := strings.Count(strings.Join(h.logs, "\n"), "окно признано мёртвым"); c != 1 {
		t.Fatalf("строка снятия не одноразовая (повторов %d): %v", c, h.logs)
	}
	if len(h.launch) != 0 {
		t.Fatalf("после снятия откат не исполняется ни на одном тике: %v", h.launch)
	}
}

// TestC8_Survivor_FutureOpened_MtimeAheadSmall — обратный край перекоса:
// mtime впереди часов, но |mtAge| < TTL — окно живо по симметричной границе
// (winUntrustedLive-класс примитива): тишина, ожидание, штамп цел.
func TestC8_Survivor_FutureOpened_MtimeAheadSmall(t *testing.T) {
	h := newSurvHarness(t)
	now := time.Now()
	h.shiftNow(now)
	blue := filepath.Join(h.dir, "aside-blue-c8s")
	h.seedAside(t, blue, "kgate")
	path := h.writeStamp(t, now.Add(time.Hour).Unix(), blue)
	fut := now.Add(reinstallSurvivorTTL - 3*time.Minute) // |mtAge|=9m < 12m
	if err := os.Chtimes(path, fut, fut); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if len(h.launch) != 0 {
		t.Fatalf("живой по симметрии future-mtime не стреляет: %v", h.launch)
	}
	joined := strings.Join(h.logs, "\n")
	if strings.Contains(joined, "окно признано мёртвым") {
		t.Fatalf("окно живо (|mtAge| < TTL), а гард объявил его мёртвым: %v", h.logs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("живое окно потреблено раньше границы: %v", err)
	}
}

// TestC8_WindowMTLive_Symmetry — пин seam-границы: симметричный коридор
// (−ttl, ttl); ровно ±ttl — уже НЕ живо (примитив на грани даёт dead,
// survivor — снятие/выстрел, консенсус обеих сторон).
func TestC8_WindowMTLive_Symmetry(t *testing.T) {
	ttl := 10 * time.Minute
	for _, tc := range []struct {
		mtAge time.Duration
		live  bool
	}{
		{time.Minute, true},
		{-time.Minute, true},
		{ttl - time.Second, true},
		{-(ttl - time.Second), true},
		{ttl, false},
		{-ttl, false},
		{2 * ttl, false},
		{-2 * ttl, false},
	} {
		if got := windowMTLive(tc.mtAge, ttl); got != tc.live {
			t.Errorf("windowMTLive(%v, %v) = %v, хочу %v", tc.mtAge, ttl, got, tc.live)
		}
	}
	// тот же коридор обязан стоять и в примитиве (ряд через границу):
	dir := t.TempDir()
	p := dir + "/reinstall.window"
	now := time.Now()
	mk := func(mtAge time.Duration) {
		body := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now.Add(time.Hour).Unix())
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := now.Add(-mtAge)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	// РОВНО −TTL в reader-ряд не ставим: mtAge считается живым time.Since на
	// микросекундах чтения (−TTL+δ ⇒ live) — грань пинится детерминированно
	// на самом seam выше, здесь только надёжные стороны коридора.
	for _, tc := range []struct {
		mtAge time.Duration
		dead  bool
	}{
		{-(reinstallSurvivorTTL - time.Minute), false},
		{-(reinstallSurvivorTTL + time.Minute), true},
		{reinstallSurvivorTTL + time.Minute, true},
	} {
		mk(tc.mtAge)
		if got := readReinstallWindow(p).State == winUntrustedDead; got != tc.dead {
			t.Errorf("примитив на mtAge=%v: dead=%v, хочу %v", tc.mtAge, got, tc.dead)
		}
	}
}

// ---- W4-1: key() — остаток неразобранных токенов (rs=) и neg-бит clamp ----

// TestC4_KeyTamper_ResidualD_Flagged — guard-верба сузилась `-d 127.0.0.1`:
// ACCEPT живёт только до loopback-назначения, гард фактически мёртв. До
// фикса `-d` и адрес молча игнорировались разбором → верба читалась
// present (red-проба QA: missing=[] good=true).
func TestC4_KeyTamper_ResidualD_Flagged(t *testing.T) {
	listing := strings.Replace(c4NFTListing4("10.54.1.0/24"),
		"-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s 10.54.1.0/24 -d 127.0.0.1 -o utkg -j ACCEPT", 1)
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg -j ACCEPT") {
		t.Fatalf("сузилка -d 127.0.0.1 на guard-вербе читается present — неразобранные токены вне ключа (W4-1): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("гранула: кроме подменённой вербы в missing ничего быть не должно: %v", b.missing)
	}
	if b.good(c4Kill()) {
		t.Fatal("good()=true при мёртвом guard-ACCEPT")
	}
}

// TestC4_KeyTamper_ResidualDport_Flagged — тот же класс на --dport:
// --dport 53 (внешний модуль tcp) ограничил ACCEPT DNS-портом.
func TestC4_KeyTamper_ResidualDport_Flagged(t *testing.T) {
	listing := strings.Replace(c4NFTListing4("10.54.1.0/24"),
		"-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s 10.54.1.0/24 --dport 53 -o utkg -j ACCEPT", 1)
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg -j ACCEPT") {
		t.Fatalf("сузилка --dport 53 на guard-вербе читается present (W4-1): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("гранула: %v", b.missing)
	}
}

// TestC4_KeyTamper_ResidualF_Flagged — `-f` (fragment-only) на guard-вербе:
// не-фрагменты перестают матчиться, ACCEPT дыра.
func TestC4_KeyTamper_ResidualF_Flagged(t *testing.T) {
	listing := strings.Replace(c4NFTListing4("10.54.1.0/24"),
		"-A KILLSWITCH4 -s 10.54.1.0/24 -o utkg -j ACCEPT",
		"-A KILLSWITCH4 -s 10.54.1.0/24 -f -o utkg -j ACCEPT", 1)
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg -j ACCEPT") {
		t.Fatalf("-f на guard-вербе читается present (W4-1): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("гранула: %v", b.missing)
	}
}

// TestC4_KeyTamper_NegClamp_Flagged — инверсия `! --clamp-mss-to-pmtu` на
// -o TCPMSS-вербе: кламп снят (PMTU-дыра), но clamp-бит был булевым без
// знака → верба читалась present. `!` обязан наблюдаться.
func TestC4_KeyTamper_NegClamp_Flagged(t *testing.T) {
	listing := strings.Replace(c4NFTListing4("10.54.1.0/24"),
		"-A KILLSWITCH4 -o utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A KILLSWITCH4 -o utkg -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS ! --clamp-mss-to-pmtu", 1)
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	if !missingHas(b.missing, "-o utkg") || !missingHas(b.missing, "TCPMSS") {
		t.Fatalf("инверсия --clamp читается present — neg-бит вне ключа (W4-1): missing=%v", b.missing)
	}
	if len(b.missing) != 1 {
		t.Fatalf("подменён только -o кламп, -i обязан сойтись: %v", b.missing)
	}
}

// Обратный край перекоса rs=: легитимные отличия печати, которые НЕ меняют
// набор неразобранных токенов (значения разобранных опций — mark-маска,
// rate-спеллинг), по-прежнему не дают drift; иначе rs= вернул бы
// перма-flap, который лечила канонизация N1.
func TestC4_KeyTamper_Residual_VolatileValues_StillPresent(t *testing.T) {
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"),
		"--mark 0x7000000/0x7000000", "--mark 0x7000000"), ksChain4, c4Kill(), true, want)
	if len(b.missing) != 0 {
		t.Fatalf("значение mark (volatile) не должно течь в rs= остаток: %v", b.missing)
	}
	b2 := killParseFamily(strings.ReplaceAll(c4NFTListing4("10.54.1.0/24"),
		"--hashlimit-above 120/min", "--hashlimit-above 120/minute"), ksChain4, c4Kill(), true, want)
	if len(b2.missing) != 0 {
		t.Fatalf("rate-спеллинг той же величины (120/min=120/minute) не обязан быть drift: %v", b2.missing)
	}
}

// ---- W4q-1: nil-снимок + сегментный tunnel в конфиге ----

// TestC8_V6KillApplicable_NilSnapshot_CfgFallback — boot-race: первое
// обслуживание до успешного резолва (host-таблица/ndm мертвы на буте),
// глобальная ось block, сегмент Home привязан в tunnel. Прежний предикат
// на nil-снимке видел только глобальную ось → observed подавал 5-ю
// scope-форму («v6 off/undeclared») при декларированном сегментом
// обязательном v6-гарде, а честный unknown молчал (тот же класс, что W3q-1,
// но до первого снимка). Фикс — cfg-фолбэк EffectiveIPv6 по SegmentBindings.
func TestC8_V6KillApplicable_NilSnapshot_CfgFallback(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{
		ip6Broken: true,
		chain4:    true,
		rules4:    []string{"-A KILLSWITCH4 -o utkg -j ACCEPT"},
		in4:       true,
		fwd4:      []string{ksChain4},
	}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.cfg.Policies.IPv6.Mode = model.IPv6Block
	sb := d.cfg.Policies.SegmentBindings["Home"]
	sb.IPv6 = model.IPv6Tunnel
	d.cfg.Policies.SegmentBindings["Home"] = sb
	// мёртвый ndm С ПЕРВОГО тика: резолв не состоялся → снимка нет (nil),
	// тик идёт stale-веткой без снимка (read-only свёрка в факт статуса).
	hok = false
	d.tunTick(logs.add)
	if d.tunKsSegs != nil {
		t.Fatalf("precondition: снимок обязан быть nil (до первого резолва), %v", d.tunKsSegs)
	}
	if c := logs.count("снимка сегментов ещё нет"); c != 1 {
		t.Fatalf("stale-без-снимка ветка не озвучена (warn): %v", logs.lines)
	}
	got := d.killSwitchObservedField(d.entryNow())
	if strings.Contains(got, "v6 off/undeclared") {
		t.Fatalf("nil-снимок скрыл сегментный tunnel: observed врёт scope-формой (W4q-1): %q", got)
	}
	if !strings.Contains(got, "unknown (проба не читается") {
		t.Fatalf("обязательная по cfg v6-семья не рапортуется unknown: %q", got)
	}

	// обратный край: nil-снимок и НИ ОДИН сегмент не в tunnel — scope-форма
	// остаётся правильной (cfg-фолбэк не должен делать v6 вечно применимой).
	d2, _ := tunTickKS4Daemon(t, &ksStateTables{ip6Broken: true, chain4: true,
		rules4: []string{"-A KILLSWITCH4 -o utkg -j ACCEPT"}, in4: true, fwd4: []string{ksChain4}}, &hok, &wok)
	d2.cfg.Policies.IPv6.Mode = model.IPv6Block
	sb2 := d2.cfg.Policies.SegmentBindings["Home"]
	sb2.IPv6 = model.IPv6Block
	d2.cfg.Policies.SegmentBindings["Home"] = sb2
	d2.tunTick(logs.add)
	if d2.tunKsSegs != nil {
		t.Fatal("precondition d2: снимок обязан быть nil")
	}
	if got := d2.killSwitchObservedField(d2.entryNow()); !strings.Contains(got, "v6 off/undeclared") {
		t.Fatalf("block-декларация без tunnel-сегментов потеряла scope-форму: %q", got)
	}
}

// Unit-ряд предиката (тот же шов, без тиков): nil-пустой снимок + bindings.
func TestC8_V6KillApplicable_NilSnapshot_Table(t *testing.T) {
	mk := func(global, bind string) *Daemon {
		cfg := &model.Config{}
		cfg.Policies.IPv6.Mode = global
		cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{"Home": {IPv6: bind}}
		return &Daemon{cfg: cfg, tunKsSegs: nil}
	}
	rows := []struct {
		global, bind string
		want         bool
	}{
		{model.IPv6Tunnel, "", true},
		{model.IPv6Block, model.IPv6Tunnel, true},
		{model.IPv6Block, model.IPv6Block, false},
		{"", model.IPv6Tunnel, true},
		{"", "", false},
	}
	for _, r := range rows {
		if got := mk(r.global, r.bind).v6KillApplicable(); got != r.want {
			t.Errorf("global=%q bind=%q: v6KillApplicable=%v, хочу %v", r.global, r.bind, got, r.want)
		}
	}
	// C9 (design P3-2) ПЕРЕВЁРНУТЫЙ пин прежней формулировки «снимок сильнее
	// конфига»: предикат обязан быть OR двух источников — факт (снимок) НЕ
	// перекрывает намерение (cfg-декларацию). Непустой stale-снимок без
	// tunnel при tunnel-биндинге в cfg → v6-ось применима (консервативно к
	// применимости гарда, fail-toward-applicable; тест-ряд —
	// TestC9_V6KillApplicable_StaleSnapshot_FailTowardApplicable).
	d := mk(model.IPv6Block, model.IPv6Tunnel)
	d.tunKsSegs = []tunSegmentInput{{Name: "Guest", IPv6: model.IPv6Block}}
	if !d.v6KillApplicable() {
		t.Error("cfg-декларированный tunnel обязан делать v6-ось применимой и при непустом снимке без tunnel (design P3-2)")
	}
	// факт-ось никуда не делась: снимок с tunnel при пустом cfg — применима.
	d3 := mk("", "")
	d3.tunKsSegs = []tunSegmentInput{{Name: "Guest", IPv6: model.IPv6Tunnel}}
	if !d3.v6KillApplicable() {
		t.Error("тunnel в снимке обязан решать сам по себе (пустой cfg не глушит факт)")
	}
}

// ---- W4q-2: SIGTERM-путь гасит отложенную сверку ----

// TestC8_QuietRecheck_GracefulRestoreStopsPending — таймер, вооружённый на
// минуты вперёд (живое операционное окно), обязан быть снят gracefulRestore
// (SIGTERM/SIGINT funnel): до фикса единственной гарантией от remedy-строки
// «после shutdown» был побочный эффект os.Exit, а не код.
func TestC8_QuietRecheck_GracefulRestoreStopsPending(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	d.shRunFn = func(string) string { return "" } // iptables в тесте не трогаем
	// живое окно (deploy.epoch) → arm даёт rem порядка deployInFlightWindow:
	// тайдер точно висит pending на всём времени теста.
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	d.armQuietSkipRecheck(log)
	d.quietRecheckMu.Lock()
	armed := d.quietRecheck != nil
	d.quietRecheckMu.Unlock()
	if !armed {
		t.Fatal("precondition: armQuietSkipRecheck не вооружил таймер")
	}
	d.gracefulRestore(log)
	d.quietRecheckMu.Lock()
	pending := d.quietRecheck != nil && d.quietRecheck.Stop()
	d.quietRecheckMu.Unlock()
	if pending {
		t.Fatal("gracefulRestore оставил quietRecheck-таймер висеть: выстрел в зазоре сигнал→os.Exit печатает remedy после shutdown (W4q-2)")
	}
	mu.Lock()
	joined := strings.Join(lines, "\n")
	mu.Unlock()
	if strings.Contains(joined, selfStopE6RemedyLine()) {
		t.Fatalf("remedy-строка в shutdown-пути: %v", joined)
	}
}

// TestC8_QuietRecheck_FireGatedByStopping — in-flight/повторный выстрел
// после stopping обязан быть settled без вердикта и шума: сверка смотрит
// состояние машины, которой демон уже не владеет (print remedy внутри
// gracefulRestore — тот же класс, что W4q-2, второй рубеж).
func TestC8_QuietRecheck_FireGatedByStopping(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake.responses["show interface Proxy0"] = "state: down" // подтверждённая дыра без гейта
	d.stopping.Store(true)
	var lines []string
	if got := d.quietRecheckFire(func(s string) { lines = append(lines, s) }); got != recheckSettled {
		t.Fatalf("fire после stopping = %v, хочу settled (сверка не вооружается и не выносит вердикт после сигнала)", got)
	}
	if c := strings.Count(strings.Join(lines, "\n"), "ГРОМКО"); c != 0 {
		t.Fatalf("после stopping remedy/ inconclusive печатается (W4q-2): %v", lines)
	}
}

// ---- W4-2 (дополнение QA-ноги): sig-unknown clear→re-arm, v4-симметрия ----

// TestC8_SigUnknown_ClearThenRearm_V4 — зеркало TestC5_SigUnknown_ClearThenRearm
// по v4-стороне (find-latch «sig-unknown» один на обе семьи; ряд держит
// эпизодный цикл именно на нечитаемой v4 при живой v6 — гард от будущего
// переноса латча на per-family-ключи: строка обязана называть KILLSWITCH4).
func TestC8_SigUnknown_ClearThenRearm_V4(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.cfg.Policies.IPv6.Mode = model.IPv6Tunnel
	d.tunTick(logs.add) // install обеих семей
	f.ip4Broken = true  // семья v4 проваливается (проба не читается), v6 жива
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	joined := strings.Join(logs.lines, "\n")
	if c := strings.Count(joined, "kill-проба не читается"); c != 1 {
		t.Fatalf("первый v4-unknown-эпизод обязан дать ровно одну warn-строку: %d (%v)", c, logs.lines)
	}
	if !strings.Contains(joined, ksChain4) {
		t.Fatalf("v4-unknown обязан называть KILLSWITCH4 (guard от per-family-переноса латча): %v", logs.lines)
	}
	f.ip4Broken = false // семья recover — щеколда снимается на steady/apply-тике
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 0 {
		t.Fatalf("при выздоровлении v4 unknown не шумит и щеколда снята: %v", logs.lines)
	}
	f.ip4Broken = true // новый эпизод — вооружение ЗАНОВО
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 1 {
		t.Fatalf("второй v4-unknown-эпизод не вооружился после clear (латч залип): %d", c)
	}
}
