package daemon

// c5_daemon_fix_test — фикс-волна каскада-Е, нога C5-DAEMON (колесо-3
// находки QA F-1/F-3/F-4/V-2, security S3/W3q-1/W3q-4, design-1..4, W2-3,
// V-1-остаток). Именование рядов — по зондам колеса-3:
//   - capture-фикстуры nft/legacy пересобраны байт-в-байт/по источникам
//     (шапки c4*Listing* в c4_daemon_fix_test.go), тампер-таблицы — ряды
//     /tmp/kgate_c4_leg/probe1 и /var/home/abyss/tmp-kgate-w3qa-probe;
//   - P1-краснота пунктов 1/2 проверялась НА БАЗЕ против capture-фикстур
//     (missing=1 connlimit; 8 «KEY EQUALS DESIRED») — вывод в отчёте ноги.
//
// Внутренние ref'акторы (не вымышленные векторы): каждый тампер-ряд обязан
// дать РОВНО одну missing-вербу (гранула), а fold-ряды — ноль.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- пункт 1 (QA F-1/N1): fold-ряды capture-механик + legacy-v6 ----

// c5SwapRule — заменить в листинге строку, содержащую matchFrag (первое
// вхождение), на variant; для точечных тамперов.
func c5SwapRule(listing, matchFrag, variant string) string {
	lines := strings.Split(listing, "\n")
	for i, l := range lines {
		if strings.Contains(l, matchFrag) {
			lines[i] = variant
			break
		}
	}
	return strings.Join(lines, "\n")
}

// Старый legacy-стек (Entware 1.4.x-эпохи): длинные unit-спеллинги
// (print_rate до переименования таблицы) + ЯВНЫЙ srcmask = default семьи.
// Capture-байтов нет — synthetic-ряд; смысл пина: канон rate/srcmask
// сворачивает и эту форму (иначе legacy-хост = перма-drift).
func TestC4_SetCompare_LegacyOldLongUnits_StillPresent(t *testing.T) {
	base := c4LegacyListing4("10.54.1.0/24")
	listing := strings.ReplaceAll(base, "--hashlimit-above 30/sec", "--hashlimit-above 30/second")
	listing = strings.ReplaceAll(listing, "--hashlimit-above 120/min", "--hashlimit-above 120/minute")
	listing = strings.ReplaceAll(listing, "--hashlimit-mode srcip --hashlimit-name",
		"--hashlimit-mode srcip --hashlimit-srcmask 32 --hashlimit-name")
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
	for _, m := range b.missing {
		t.Logf("MISSING(legacy-1.4.x synthetic): %s", m)
	}
	if len(b.missing) != 0 {
		t.Fatalf("длинные unit-спеллинги + явный srcmask=default не сворачиваются в present (синтетический старый legacy): %v", b.missing)
	}
}

// legacy-v6 (пункт 1, W3q-5): фикстура синтетическая (capture-байтов нет —
// помечена в шапке), но ряд ОБЯЗАН сворачиваться: tcp6-алиас протокола,
// connlimit именем модуля, длинные спеллинги, явный srcmask=128=default.
func TestC4_SetCompare_LegacyV6Listing_ClosesToPresent(t *testing.T) {
	segs := c4Segs()
	segs = append(segs, tunSegmentInput{Name: "Guest", Iface: "Bridge2", IPv6: model.IPv6Block, CIDR4s: []string{"10.54.2.0/24"}})
	want := killswitchScript6(segs, c4Kill())
	b := killParseFamily(c4LegacyListing6("fd5a:1234::/64", "Bridge2"), ksChain6, c4Kill(), true, want)
	for _, m := range b.missing {
		t.Logf("MISSING(legacy-v6 synthetic-leg): %s", m)
	}
	if len(b.missing) != 0 {
		t.Fatalf("legacy-v6 synthetic-leg не сходится с desired (tcp6-алиас/connlimit-имя/длинные units/srcmask-128): %v", b.missing)
	}
	if !b.good(c4Kill()) {
		t.Fatalf("good()=false на полном legacy-v6 гарде: %s", b.verdict(ksChain6, c4Kill()))
	}
}

// ---- пункт 2 (security S3): инверсии и кратность match'ей ----

// Тампер-таблица — ряды зонда /tmp/kgate_c4_leg/probe1 (8 «KEY EQUALS
// DESIRED» на незамазанном ключе) + connlimit-класс (бриф: --connlimit-*).
// Каждый ряд — ОДНА подменённая верба полного capture-листинга: в missing
// обязана попасть ровно она (гранула), present-вердикт запрещён.
func TestC4_KeyTamper_NegationMultiplicity(t *testing.T) {
	const cidr = "10.54.1.0/24"
	tcpFrag := "--hashlimit-name kgate_ks4_tcp"
	clFrag := "--connlimit-above"
	rows := []struct {
		name, matchFrag, variant, wantVerb string
	}{
		{"neg-proto", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` ! -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"neg-mod-conntrack", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp ! -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"neg-mod-hashlimit", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m conntrack --ctstate NEW ! -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"neg-opt-ctstate", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m conntrack ! --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"neg-opt-hl-above", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m conntrack --ctstate NEW -m hashlimit ! --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"neg-opt-cl-above", clFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m tcp ! --connlimit-above 256 --connlimit-mask 32 -j REJECT --reject-with tcp-reset`,
			"--connlimit-above"},
		{"dup-ctstate-inert-first", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m conntrack --ctstate ESTABLISHED -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"dup-hashlimit-upto-plus-above", tcpFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-upto 1/second --hashlimit-name kgate_ks4_tcp -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`,
			"kgate_ks4_tcp"},
		{"dup-connlimit-instance", clFrag,
			`-A KILLSWITCH4 -s ` + cidr + ` -p tcp -m tcp --connlimit-above 256 --connlimit-mask 32 -m connlimit --connlimit-above 256 --connlimit-mask 32 -j REJECT --reject-with tcp-reset`,
			"--connlimit-above"},
	}
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			listing := c5SwapRule(c4NFTListing4(cidr), r.matchFrag, r.variant)
			b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
			if !missingHas(b.missing, r.wantVerb) {
				t.Fatalf("ряд %q: подмена читается present (ключ схлопывает инверсию/кратность) — missing=%v", r.name, b.missing)
			}
			if len(b.missing) != 1 {
				t.Fatalf("ряд %q: гранула — кроме подменённой вербы в missing ничего: %v", r.name, b.missing)
			}
			if b.good(c4Kill()) {
				t.Fatalf("ряд %q: good()=true при tamper-правиле", r.name)
			}
		})
	}
}

// ---- пункт 3 (QA V-2/W3q-4): --hashlimit-srcmask в ключе ----

func TestC4_KeyTamper_Srcmask(t *testing.T) {
	const cidr = "10.54.1.0/24"
	tcpFrag := "--hashlimit-name kgate_ks4_tcp"
	want := killswitchScript4(c4Segs(), c4Kill(), true)
	tamper := func(t *testing.T, mask string) {
		t.Helper()
		listing := c5SwapRule(c4NFTListing4(cidr), tcpFrag,
			`-A KILLSWITCH4 -s `+cidr+` -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-srcmask `+mask+` --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`)
		b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
		if !missingHas(b.missing, "kgate_ks4_tcp") {
			t.Fatalf("srcmask %s tamper читается present (поле вне ключа — S4/8): missing=%v", mask, b.missing)
		}
		if len(b.missing) != 1 {
			t.Fatalf("srcmask %s: гранула: %v", mask, b.missing)
		}
	}
	t.Run("tamper-24", func(t *testing.T) { tamper(t, "24") })
	t.Run("tamper-0-global-bucket", func(t *testing.T) { tamper(t, "0") })
	// обратный край (канонизация): ЯВНЫЙ srcmask = default семьи == элидингу
	// (печать обеих ветвей опускает default — hashlimit_mt_save «!= dmask»).
	t.Run("explicit-default-folds", func(t *testing.T) {
		listing := c5SwapRule(c4NFTListing4(cidr), tcpFrag,
			`-A KILLSWITCH4 -s `+cidr+` -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-srcmask 32 --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset`)
		b := killParseFamily(listing, ksChain4, c4Kill(), true, want)
		if len(b.missing) != 0 {
			t.Fatalf("явный srcmask 32 (v4 default) обязан сворачиваться с элидингом: %v", b.missing)
		}
	})
	// v6: default семьи 128; tamper 64 — сегмент режется на /64-корзины.
	t.Run("v6", func(t *testing.T) {
		segs := c4Segs()
		segs = append(segs, tunSegmentInput{Name: "Guest", Iface: "Bridge2", IPv6: model.IPv6Block, CIDR4s: []string{"10.54.2.0/24"}})
		want6 := killswitchScript6(segs, c4Kill())
		swap := func(mask string) string {
			return c5SwapRule(c4NFTListing6("fd5a:1234::/64", "Bridge2"), "--hashlimit-name kgate_ks6_tcp",
				`-A KILLSWITCH6 -s fd5a:1234::/64 -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 120/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-srcmask `+mask+` --hashlimit-name kgate_ks6_tcp -j REJECT --reject-with icmp6-adm-prohibited`)
		}
		b := killParseFamily(swap("64"), ksChain6, c4Kill(), true, want6)
		if !missingHas(b.missing, "kgate_ks6_tcp") || len(b.missing) != 1 {
			t.Fatalf("v6 srcmask 64 tamper не в missing (default-семейная канонизация 128): %v", b.missing)
		}
		b2 := killParseFamily(swap("128"), ksChain6, c4Kill(), true, want6)
		if len(b2.missing) != 0 {
			t.Fatalf("v6 явный srcmask 128 (default) обязан сворачиваться: %v", b2.missing)
		}
	})
}

// ---- пункт 4 (design-1): quiet-skip bounded re-arm + unknown/знак ----

func TestC5_QuietSkip_FireDecision_Table(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	joined := func() string { mu.Lock(); defer mu.Unlock(); return strings.Join(lines, "\n") }
	// (а) живое окно на момент сверки: НЕ сдача навсегда — перевзвод (ряд
	// из scratch-ноги SecondWindowSwallowsRecheck: операция может умереть
	// ПОСЛЕ сверки).
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := d.quietRecheckFire(log); got != recheckRearmWindow {
		t.Fatalf("живое окно → recheckRearmWindow, получено %v (прежняя одноразовость сдавала дыру навсегда)", got)
	}
	if strings.Contains(joined(), "ГРОМКО") {
		t.Fatalf("живое окно не обязано шуметь (обратный край): %v", lines)
	}
	// окно мертво, intent down, Proxy0 down — прежний единственный loud-ряд
	// (регрессия-пин C4/F-1).
	os.Remove(d.deployEpochPath())
	fake.responses["show interface Proxy0"] = "state: down"
	if got := d.quietRecheckFire(log); got != recheckSettled {
		t.Fatalf("down+down → settled, %v", got)
	}
	if !strings.Contains(joined(), "ГРОМКО") || !strings.Contains(joined(), "kgate toggle on") {
		t.Fatalf("подтверждённая дыра обязана дать E6-F1 remedy: %v", lines)
	}
	// (б) unknown Proxy0: НЕ «дыры нет» — перевзвод без шума.
	lines = nil
	fake.responses["show interface Proxy0"] = "pty-обрыв {{{"
	if got := d.quietRecheckFire(log); got != recheckRearmUnknown {
		t.Fatalf("unknown Proxy0 → recheckRearmUnknown (прежде — тихий абандон), %v", got)
	}
	if strings.Contains(joined(), "ГРОМКО") {
		t.Fatalf("unknown до исчерпания серии не шумит: %v", lines)
	}
	// intent вверх — settled, вербов/шума нет.
	lines = nil
	if err := os.WriteFile(d.intentPath, []byte("up\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := d.quietRecheckFire(log); got != recheckSettled {
		t.Fatalf("intent=up → settled без шума, %v", got)
	}
	if strings.Contains(joined(), "ГРОМКО") {
		t.Fatalf("intent=up не шумит: %v", lines)
	}
}

// Интеграция unknown-серии: тихий skip → окно умирает → Proxy0 нечитаем →
// ≤quietRecheckMaxRearms перевзводов (каждый ~1s floor при мёртвых окнах) →
// ГРОМКАЯ inconclusive-строка. На незамазанном коде — тишина навсегда
// (красный ряд).
func TestC5_QuietSkip_UnknownSeries_BecomesLoud(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	d.cfg.Daemon.AutoupDelay = "1ms"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	// окно живо на буте (quiet-skip вооружается), умирает через ~2с.
	ep := time.Now().Add(-(deployInFlightWindow - 2*time.Second)).Unix()
	if err := os.WriteFile(d.deployEpochPath(), []byte(fmt.Sprint(ep)), 0o644); err != nil {
		t.Fatal(err)
	}
	d.consumeSelfStopAtBoot(func(string) {})
	fake.responses["show interface Proxy0"] = "pty-обрыв {{{" // unknown
	var mu sync.Mutex
	var lines []string
	log := func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }
	d.bootAutoup(log)
	deadline := time.Now().Add(12 * time.Second)
	for {
		mu.Lock()
		joined := strings.Join(lines, "\n")
		mu.Unlock()
		if strings.Contains(joined, "не прочиталось") {
			if strings.Contains(joined, "возможно это не владелец выключил") {
				t.Fatalf("inconclusive-ряд не должен печатать down-remedy (дыра не подтверждена): %q", joined)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unknown Proxy0 — тихий абандон навсегда (design-1б: нет перевзвода и нет честной строки): %q", joined)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// W4-3 (колесо-4 QA): прежний негативный ассерт спал time.Sleep(3s) и
	// считал один раз — на перегруженной машине поздний повтор мог не попасть
	// в окно (ложная зелёность). Механика повтора детерминирована: повтор —
	// это заново вооружённый таймер (terminal-ветка обязана НЕ перевзводиться).
	// Снимаем его под мьютой и требуем обоих наблюдаемых фактов: (1) после
	// ГРОМКОЙ строки pending-таймера нет (Stop()==true означал бы, что второй
	// выстрел уже вооружён и неизбежен), (2) счётчик строк = 1. Wall-sleep
	// для негативной половины больше не нужен: обе проверки — по состоянию
	// события/таймера, а не по часам.
	d.quietRecheckMu.Lock()
	pendingRecheck := d.quietRecheck != nil && d.quietRecheck.Stop()
	d.quietRecheckMu.Unlock()
	if pendingRecheck {
		t.Fatal("inconclusive одноразов нарушен конструктивно: после terminal-строки висит вооружённый recheck-таймер (повтор неизбежен)")
	}
	mu.Lock()
	n := strings.Count(strings.Join(lines, "\n"), "не прочиталось")
	mu.Unlock()
	if n != 1 {
		t.Fatalf("inconclusive обязан быть одноразовым, повторов %d", n)
	}
}

// (в) future-mtime untrusted: remaining = TTL − MTAge СО ЗНАКОМ — сверка не
// стреляет раньше закрытия окна (часы назад сразу после записи).
func TestC5_WindowRemaining_FutureMTime_Signed(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	p := d.reinstallWindowStampPath()
	if err := os.WriteFile(p, []byte("total junk {{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(30 * time.Second)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	rem := d.windowRemaining()
	// untrusted-live (|MTAge| < TTL): окно закроется когда mtage дорастёт до
	// TTL, т.е. через TTL+30с; прежний отброс знака давал ровно TTL —
	// сверка в живое окно.
	if rem < reinstallSurvivorTTL+25*time.Second {
		t.Fatalf("remaining future-mtime окна = %v — знак MTAge отброшен, recheck стреляет до закрытия (design-1в)", rem)
	}
	if rem > reinstallSurvivorTTL+35*time.Second {
		t.Fatalf("remaining улетел за TTL+skew (30с): %v", rem)
	}
}

// ---- пункт 6 (W2-3/V-5): split-маркер только полной строкой ----

func TestC5_SplitMarker_CommentLookalikeDoesNotSplit(t *testing.T) {
	good := strings.Join([]string{
		"-N KILLSWITCH4",
		`-A KILLSWITCH4 -m comment --comment "` + ksProbeSplitMark + `" -j DROP`,
		ksFam4RCMark + "0",
		ksProbeSplitMark,
		ksFam6RCMark + "0",
	}, "\n")
	f4, _, ok4, ok6 := killProbeFamilies(good)
	if !ok4 || !ok6 {
		t.Fatalf("маркер полной строкой перестал резать combined-пробу (или строка-двойник в comment рвёт секции): ok4=%v ok6=%v", ok4, ok6)
	}
	if !strings.Contains(f4, ksProbeSplitMark) {
		t.Fatalf("comment-двойник должен оставаться В v4-секции (рез только по строке-маркеру): %q", f4)
	}
	// маркер НЕ отдельной строкой (в тексте правила) — секции не разрезаны
	// вовсе: both-unclean путь «нет разделителя» (обе семьи нечитаемы), а не
	// расслоение v4-хвостом по v6.
	bad := strings.Join([]string{
		`-A KILLSWITCH4 -m comment --comment "a ` + ksProbeSplitMark + ` b" -j DROP`,
		ksFam4RCMark + "0",
		ksFam6RCMark + "0",
	}, "\n")
	if _, _, ok4, ok6 := killProbeFamilies(bad); ok4 || ok6 {
		t.Fatal("SPLIT внутри comment разрезал пробу (strings.Index-семантика): обе семьи обязаны быть нечитаемы")
	}
}

// ---- пункт 7 (design-2): survivor future-opened — mtime-граница ----

func TestC5_Survivor_FutureOpened_MtimeCap(t *testing.T) {
	h := newSurvHarness(t)
	reinstallSurvivorFutureStatSeen.Lock()
	reinstallSurvivorFutureStatSeen.first = map[string]time.Time{}
	reinstallSurvivorFutureStatSeen.Unlock()
	now := time.Now()
	h.shiftNow(now)
	blue := filepath.Join(h.dir, "aside-blue-c5")
	path := h.writeStamp(t, now.Add(3600*time.Second).Unix(), blue)
	savedUp := reinstallSurvivorUptimeFn
	reinstallSurvivorUptimeFn = func() (time.Duration, bool) { return 48 * time.Hour, true }
	t.Cleanup(func() { reinstallSurvivorUptimeFn = savedUp })

	// (а) mtime свежий — будущий opened недоказуемо-живое окно: ждём, тишина.
	h.tick()
	if len(h.launch) != 0 {
		t.Fatalf("future-opened со свежим mtime не стреляет: %v", h.launch)
	}
	joined := strings.Join(h.logs, "\n")
	if strings.Contains(joined, "часами вперёд") {
		t.Fatalf("ожидание живого (по mtime) future-окна не шумит: %v", h.logs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("штамп снят раньше границы: %v", err)
	}
	// (б) mtime старше TTL: окно закрыто по факту файла — гард стреляет
	// (прежнее поведение: вечное ожидание при age<0 — дыра «вечная
	// блокировка запрещена» в обход readWindowStamp-границы).
	old := now.Add(-reinstallSurvivorTTL - 5*time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	h.tick()
	joined = strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "часами вперёд") {
		t.Fatalf("выстрел по mtime-границе future-opened не озвучен (design-2): %v", h.logs)
	}
	if !strings.Contains(joined, "откат невозможен и не требуется") {
		t.Fatalf("огонь не доехал до развилки материала (нет-material, тот же бут): %v", h.logs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("future-opened штамп не потреблён после mtime-границы (вечное окно у гарда): %v", err)
	}
	// (в) stat-отказ: выстрел без границы запрещён, молчание тоже — once-лог
	// + ретрай следующим тиком (штамп жив).
	path2 := h.writeStamp(t, now.Add(3600*time.Second).Unix(), blue)
	savedStat := reinstallSurvivorStat
	reinstallSurvivorStat = func(string) (os.FileInfo, error) { return nil, errors.New("EIO") }
	t.Cleanup(func() { reinstallSurvivorStat = savedStat })
	h.tick()
	joined = strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "mtime не читается") || !strings.Contains(joined, "часами вперёд") {
		t.Fatalf("будущий opened + stat-отказ обязан дать одноразовую громкую строку: %v", h.logs)
	}
	h.tick()
	if c := strings.Count(strings.Join(h.logs, "\n"), "mtime не читается"); c != 1 {
		t.Fatalf("stat-отказ логируется ОДИН раз на тело (латч), повторов нет: %d", c)
	}
	if _, err := os.Stat(path2); err != nil {
		t.Fatalf("при нечитаемом mtime гард НЕ потребляет штамп: %v", err)
	}
}

// ---- пункт 8 (design-3/-4): общий шов deploy.epoch + классы-энамы ----

func TestC5_DeployEpochRemaining_Seam(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "deploy.epoch")
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	// нет файла → 0 (окна нет).
	if r := d.deployEpochRemaining(); r != 0 {
		t.Fatalf("нет файла → 0, %v", r)
	}
	// мусор → 0 (fail-open семантика НЕ меняется: мусорное тело ≠ окно — KGATE/P4).
	if err := os.WriteFile(p, []byte("не-число"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := d.deployEpochRemaining(); r != 0 {
		t.Fatalf("мусорное тело → 0, %v", r)
	}
	// живой → остаток; будущий (часы вперёд) → больше TTL (тот же живой
	// остаток, что у всех трёх прежних копий решения).
	if err := os.WriteFile(p, []byte(fmt.Sprint(time.Now().Add(-deployInFlightWindow/2).Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := d.deployEpochRemaining(); r <= 0 || r > deployInFlightWindow {
		t.Fatalf("живой epoch → (0, TTL], %v", r)
	}
	if !d.deployInFlight() {
		t.Fatal("deployInFlight обязан читаться тем же швом")
	}
	probe := fileOperationWindowProbe(dir)
	if _, owns := probe(); !owns {
		t.Fatal("dnshealth-близнец на том же теле обязан видеть окно (общий шов)")
	}
	fut := time.Now().Add(time.Hour).Unix()
	if err := os.WriteFile(p, []byte(fmt.Sprint(fut)), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := d.deployEpochRemaining(); r <= deployInFlightWindow {
		t.Fatalf("future-epoch: остаток TTL+skew (семантика читателей не меняется), %v", r)
	}
	// протухший → 0.
	if err := os.WriteFile(p, []byte(fmt.Sprint(time.Now().Add(-deployInFlightWindow-time.Minute).Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := d.deployEpochRemaining(); r != 0 {
		t.Fatalf("протухший → 0, %v", r)
	}
}

// Классы отказа routes — по ЭНАМУ (design-3), не по снюбфоду Why: ряды
// совпадают с прежними формулировками (пин-строки оператора сохранены),
// но перекладывание текста в windowTexts больше не меняет класс молча.
func TestC5_RoutesRollback_UntrustedClasses(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	rows := []struct {
		name, body string
		want       string
	}{
		{"битая форма → НЕПАРСИРУЕМЫЙ", "total junk {{{", "НЕПАРСИРУЕМЫЙ"},
		{"часы вперёд → ЖИВОЕ окно", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now.Add(time.Hour).Unix()), "ЖИВОЕ окно"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			d := &Daemon{intentPath: filepath.Join(dir, "intent")}
			p := d.reinstallWindowStampPath()
			os.Remove(p)
			if err := os.WriteFile(p, []byte(r.body), 0o600); err != nil {
				t.Fatal(err)
			}
			var logs []string
			err := d.RoutesRollbackCoordinationRefusal(func(s string) { logs = append(logs, s) })
			if err == nil {
				t.Fatalf("живой mtime обязан отказывать (fail-closed), логи %v", logs)
			}
			if !strings.Contains(err.Error(), r.want) {
				t.Fatalf("класс отказа %q потерялся: %v", r.want, err)
			}
		})
	}
	// нечитаемый штамп (каталог на пути) → класс winWhyUnread → «не прочитан».
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	if err := os.RemoveAll(d.reinstallWindowStampPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(d.reinstallWindowStampPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	err := d.RoutesRollbackCoordinationRefusal(func(string) {})
	if err == nil || !strings.Contains(err.Error(), "не прочитан") {
		t.Fatalf("нечитаемый штамп обязан читаться классом unread: %v", err)
	}
}

// ---- пункт 10 (V-1 остаток): sig-unknown clear → re-arm ----

func TestC5_SigUnknown_ClearThenRearm(t *testing.T) {
	hok, wok := true, true
	f := &ksStateTables{}
	d, logs := tunTickKS4Daemon(t, f, &hok, &wok)
	d.cfg.Policies.IPv6.Mode = model.IPv6Tunnel
	d.tunTick(logs.add) // install обеих семей
	f.ip6Broken = true  // семья v6 проваливается (проба не читается)
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 1 {
		t.Fatalf("первый unknown-эпизод обязан дать ровно одну warn-строку: %d", c)
	}
	f.ip6Broken = false // семья recover — щеколда снимается на steady/apply-тике
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 0 {
		t.Fatalf("при выздоровлении семьи unknown не шумит и щеколда снята: %v", logs.lines)
	}
	f.ip6Broken = true // новый эпизод — вооружение ЗАНОВО (ряд V-1-остатка)
	logs.lines = nil
	d.tunTick(logs.add)
	d.tunTick(logs.add)
	if c := strings.Count(strings.Join(logs.lines, "\n"), "kill-проба не читается"); c != 1 {
		t.Fatalf("второй unknown-эпизод не вооружился после clear (латч залип): %d", c)
	}
}
