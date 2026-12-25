package daemon

// ndm_budget_test — дискриминативные тесты слайса ndm-budget (карта
// 86666d63; поле 20.12, зонд 21.12):
//
//  1. budget на окно тика — сверх лимита вызовы зарезаны sentinel'ом БЕЗ
//     спавна; rearmTick открывает новое окно;
//  2. backoff при недоступности core — ERR-поверхность открывает окно
//     (уровень 1 = 1мин), в окне — sentinel без спавна, после окна — проба;
//     второй подряд клин = уровень 2 = 2мин (×2 до потолка);
//  3. сброс серии успешным/verb-отказным ответом — живой core не держит
//     окно, уровень не копится;
//  4. sh() — таймаут возвращает ERR-поверхность детерминированно, дерево
//     умирает и репается; нормальный путь не затронут.
import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/osc"
)

// wedgeOut — ERR-поверхность клина: ровно то, что ndmc-вызов возвращает при
// wedged core (ptyRun timeout → реквизиция). PTY-таймаут — единственная
// немедленно окно-открывающая поверхность (ndmFailCore).
const wedgeOut = "ERR(ndmc не завершился за 30s (реквизирован по PTY hangup: wait))"
const breakerOpenPrefix = "ERR(ndm core недоступен: circuit-breaker открыт до "
const budgetPrefix = "ERR(ndm budget исчерпан"

func TestNDMBreaker_BudgetGateAndRearm(t *testing.T) {
	d := New(&model.Config{})
	calls := 0
	d.ndmcFn = func(string) string { calls++; return "ok" }

	// окно с бюджетом 2: два вызова доходят, третий — sentinel БЕЗ спавна
	d.ndmBr.left = 2
	if out := d.ndm("show clock"); out != "ok" {
		t.Fatalf("вызов в бюджете = %q, want ok", out)
	}
	if out := d.ndm("show clock"); out != "ok" {
		t.Fatalf("последний вызов бюджета = %q, want ok", out)
	}
	out := d.ndm("show clock")
	if !strings.HasPrefix(out, budgetPrefix) {
		t.Fatalf("вызов сверх бюджета = %q, want %s…-sentinel", out, budgetPrefix)
	}
	if calls != 2 {
		t.Fatalf("спавнов = %d, want 2 (sentinel не должен доходить до core)", calls)
	}

	// новое окно тика — бюджет восстановлен
	d.ndmBr.rearmTick()
	if out := d.ndm("show clock"); out != "ok" || calls != 3 {
		t.Fatalf("после rearmTick: out=%q calls=%d, want ok/3", out, calls)
	}
}

func TestNDMBreaker_WedgeBackoffWindow(t *testing.T) {
	d := New(&model.Config{})
	now := time.Unix(1_700_000_000, 0)
	d.ndmBr.nowFn = func() time.Time { return now }
	calls := 0
	d.ndmcFn = func(string) string { calls++; return wedgeOut }

	// первый клин: вызов ДОходит до core, окно уровня 1 = 1 минута
	if out := d.ndm("show ip hotspot"); out != wedgeOut {
		t.Fatalf("клин обязан дойти до core в ERR-поверхности, got %q", out)
	}
	if d.ndmBr.level != 1 {
		t.Fatalf("level = %d, want 1", d.ndmBr.level)
	}
	if want := now.Add(ndmBackoffBase); !d.ndmBr.openUntil.Equal(want) {
		t.Fatalf("openUntil = %v, want %v (уровень 1 = база)", d.ndmBr.openUntil, want)
	}

	// в окне: sentinel, спавна нет
	out := d.ndm("show ip hotspot")
	if !strings.HasPrefix(out, breakerOpenPrefix) {
		t.Fatalf("вызов в окне backoff = %q, want breaker-sentinel", out)
	}
	if calls != 1 {
		t.Fatalf("спавнов = %d, want 1 (окно должно короткозамыкать БЕЗ спавна)", calls)
	}

	// окно истекло: проба проходит; второй подряд клин = уровень 2 = 2 минуты
	now = now.Add(ndmBackoffBase + time.Second)
	if out := d.ndm("show ip hotspot"); out != wedgeOut {
		t.Fatalf("после окна вызов обязан дойти до core, got %q", out)
	}
	if d.ndmBr.level != 2 {
		t.Fatalf("level = %d, want 2", d.ndmBr.level)
	}
	if want := now.Add(2 * ndmBackoffBase); !d.ndmBr.openUntil.Equal(want) {
		t.Fatalf("openUntil = %v, want %v (уровень 2 = база×2)", d.ndmBr.openUntil, want)
	}
}

func TestNDMBreaker_BackoffCapAtMax(t *testing.T) {
	d := New(&model.Config{})
	now := time.Unix(1_700_000_000, 0)
	d.ndmBr.nowFn = func() time.Time { return now }
	d.ndmcFn = func(string) string { return wedgeOut }

	// серия клинов (по одному на итерацию, окно уходит часом вперёд):
	// окно растёт ×2, но не выше потолка
	for i := 1; i <= 6; i++ {
		if out := d.ndm("v"); out != wedgeOut {
			t.Fatalf("клин %d обязан дойти до core, got %q", i, out)
		}
		want := ndmBackoffBase << uint(i-1)
		if want <= 0 || want > ndmBackoffMax {
			want = ndmBackoffMax
		}
		if got := d.ndmBr.openUntil.Sub(now); got != want {
			t.Fatalf("окно после клина %d = %v, want %v", i, got, want)
		}
		now = now.Add(time.Hour)
	}
	if d.ndmBr.openUntil.Sub(now.Add(-time.Hour)) != ndmBackoffMax {
		t.Fatalf("окно после 6 клинов = %v, want потолок %v", d.ndmBr.openUntil.Sub(now.Add(-time.Hour)), ndmBackoffMax)
	}
}

func TestNDMBreaker_SuccessResetsLevel(t *testing.T) {
	d := New(&model.Config{})
	now := time.Unix(1_700_000_000, 0)
	d.ndmBr.nowFn = func() time.Time { return now }
	answers := []string{wedgeOut, "ok", wedgeOut}
	i := 0
	d.ndmcFn = func(string) string { out := answers[i]; i++; return out }

	// клин → окно → истекло → успех сбрасывает серию → новый клин снова база
	if out := d.ndm("v"); out != wedgeOut {
		t.Fatalf("первый вызов = клин, got %q", out)
	}
	now = now.Add(ndmBackoffBase + time.Second)
	if out := d.ndm("v"); out != "ok" {
		t.Fatalf("после окна = успех, got %q", out)
	}
	if d.ndmBr.level != 0 || !d.ndmBr.openUntil.IsZero() {
		t.Fatalf("успех обязан сбросить серию: level=%d openUntil=%v", d.ndmBr.level, d.ndmBr.openUntil)
	}
	if out := d.ndm("v"); out != wedgeOut {
		t.Fatalf("новый клин после сброса, got %q", out)
	}
	if d.ndmBr.level != 1 {
		t.Fatalf("level = %d, want 1 (серия была сброшена успехом)", d.ndmBr.level)
	}
	if want := now.Add(ndmBackoffBase); !d.ndmBr.openUntil.Equal(want) {
		t.Fatalf("окно после сброса = %v, want база %v", d.ndmBr.openUntil, want)
	}
}

func TestNDMBreaker_VerbRejectionDoesNotTrip(t *testing.T) {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string { return "[C] ndm: Cli::Main: system failed [0x7405602]" }
	for i := 0; i < 10; i++ {
		if out := d.ndm("ip route 1.2.3.4 table"); out == "" {
			t.Fatalf("отказ верба обязан проходить как есть (живой core)")
		}
	}
	if d.ndmBr.level != 0 || !d.ndmBr.openUntil.IsZero() {
		t.Fatalf("отказ ВЕРБА — не клин: живой core ответил; level=%d openUntil=%v", d.ndmBr.level, d.ndmBr.openUntil)
	}
}

func TestNDMBreaker_CmdRejectedDoesNotTrip(t *testing.T) {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string { return `ERR(ndmc: cmd rejected, '$'/backtick not allowed: "x$y")` }
	for i := 0; i < 5; i++ {
		_ = d.ndm("v$x")
	}
	if d.ndmBr.level != 0 || !d.ndmBr.openUntil.IsZero() {
		t.Fatalf("cmd rejected — баг вызывающего, не клин core: level=%d openUntil=%v", d.ndmBr.level, d.ndmBr.openUntil)
	}
}

func TestNDMBreaker_ZeroValuePassesThrough(t *testing.T) {
	// демон без New() (барометр тестов) — breaker не режет вызовы
	d := &Daemon{cfg: &model.Config{}}
	calls := 0
	d.ndmcFn = func(string) string { calls++; return "ok" }
	for i := 0; i < 100; i++ {
		if out := d.ndm("v"); out != "ok" {
			t.Fatalf("нулевой breaker обязан пропускать: вызов %d вернул %q", i, out)
		}
	}
	if calls != 100 {
		t.Fatalf("спавнов = %d, want 100 (нулевое значение = passthrough)", calls)
	}
}

// --- P0-2: классификация отказов (verb-level / ресурсные / core) ---

// Юнит-таблица поверхностей: parse → verb (окна нет); EMFILE → resource
// (окна нет, отдельный канал); PTY-таймаут → core (окно немедленно).
func TestNDMFailKind_Table(t *testing.T) {
	t.Parallel()
	cases := []struct {
		out  string
		want ndmFailKind
	}{
		{"", ndmFailNone},
		{"state: up", ndmFailNone},
		{"[C] ndm: Cli::Main: system failed [0x7405602]", ndmFailNone},
		{"ERR(exit status 123): [E] x", ndmFailVerb}, // argparse/отказ верба — клин 24.12
		{"ERR(exit status 1): x", ndmFailVerb},       // exit-статус С выводом = разговор был, core ответил
		{`ERR(ndmc: cmd rejected, '$'/backtick not allowed: "x")`, ndmFailVerb},
		{"ERR(exit status 1): ", ndmFailUnknown},  // К5-hardening п.10: мгновенная смерть спавна (ни байта вывода)
		{"ERR(signal: killed): ", ndmFailUnknown}, // killed без вывода = разговор НЕ был — crash-loop
		{"ERR(fork/exec /bin/ndmc: too many open files): ", ndmFailResource},
		{"ERR(fork/exec /bin/ndmc: resource temporarily unavailable): ", ndmFailResource},
		{"ERR(pty nonblock: too many open files): ", ndmFailResource},
		{"ERR(pipe2: too many open files): ", ndmFailResource},
		{wedgeOut, ndmFailCore},
		{"ERR(ndmc не завершился за 30s (реквизирован по PTY hangup: exit status 2))", ndmFailCore},
		{"ERR(что-то новое неизвестное)", ndmFailUnknown}, // catch-all — серию растит, окно нет
	}
	for _, c := range cases {
		if got := ndmFailClass(c.out); got != c.want {
			t.Errorf("ndmFailClass(%q) = %v, want %v", c.out, got, c.want)
		}
	}
}

// Verb-level отказ (exit 123 — поверхность шторма 24.12) НИКОГДА не открывает
// окно и серию не растит: полный круг-трип exec-пути доказывает, что core жив.
func TestNDMBreaker_VerbLevelExit123_NoWindow(t *testing.T) {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string { return "ERR(exit status 123): [E] invalid parameters" }
	for i := 0; i < 20; i++ {
		_ = d.ndm("ip route 1.2.3.4 0.0.0.0")
	}
	d.ndmBr.mu.Lock()
	defer d.ndmBr.mu.Unlock()
	if d.ndmBr.level != 0 || !d.ndmBr.openUntil.IsZero() || d.ndmBr.series != 0 {
		t.Fatalf("verb-уровень обязан держать окно закрытым и серию нулём: level=%d series=%d openUntil=%v",
			d.ndmBr.level, d.ndmBr.series, d.ndmBr.openUntil)
	}
}

// Одиночный ресурсный отказ — окно не открывает (отдельный канал/счётчик).
func TestNDMBreaker_ResourceFail_NoWindowCounterOnly(t *testing.T) {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string { return "ERR(fork/exec /bin/ndmc: too many open files): " }
	for i := 0; i < 2; i++ {
		_ = d.ndm("show clock")
	}
	d.ndmBr.mu.Lock()
	noWindow := d.ndmBr.openUntil.IsZero() && d.ndmBr.level == 0
	fails := d.ndmBr.resourceFails
	d.ndmBr.mu.Unlock()
	if !noWindow {
		t.Fatal("ресурсный отказ не должен открывать окно core")
	}
	if fails != 2 {
		t.Fatalf("resourceFails = %d, want 2 (отдельный счётчик канала)", fails)
	}
}

// K=3 подряд exec-отказов (ресурсных) — окно открывается; уровень растёт по
// тем же ×2-правилам. Успех сбрасывает счётчики канала.
func TestNDMBreaker_ResourceSeries_TripsAtK3(t *testing.T) {
	old := ndmFailSeriesLimit
	ndmFailSeriesLimit = 3
	t.Cleanup(func() { ndmFailSeriesLimit = old })

	d := New(&model.Config{})
	now := time.Unix(1_700_000_000, 0)
	d.ndmBr.nowFn = func() time.Time { return now }
	d.ndmcFn = func(string) string { return "ERR(fork/exec /bin/ndmc: too many open files): " }

	_ = d.ndm("v")
	_ = d.ndm("v")
	if !d.ndmBr.openUntil.IsZero() {
		t.Fatal("окно открылось до K=3 подряд")
	}
	_ = d.ndm("v") // третий подряд — окно
	want := now.Add(ndmBackoffBase)
	if !d.ndmBr.openUntil.Equal(want) {
		t.Fatalf("окно после K=3 = %v, want %v (уровень 1 = база)", d.ndmBr.openUntil, want)
	}
	d.ndmBr.mu.Lock()
	fails := d.ndmBr.resourceFails
	d.ndmBr.mu.Unlock()
	if fails != 3 {
		t.Fatalf("resourceFails = %d, want 3", fails)
	}

	// успех — эпизод закрыт: серия/уровень/счётчик-лог сброшены (счётчик
	// накопительный за жизнь процесса — не сбрасывается). Часы двигаем за
	// окно backoff, иначе gate вернёт sentinel и success до observe не дойдёт.
	d.ndmcFn = func(string) string { return "ok" }
	now = now.Add(ndmBackoffBase + time.Second)
	_ = d.ndm("v")
	d.ndmBr.mu.Lock()
	defer d.ndmBr.mu.Unlock()
	if d.ndmBr.level != 0 || !d.ndmBr.openUntil.IsZero() || d.ndmBr.resourceLogged {
		t.Fatalf("успех обязан сбросить эпизод: level=%d logged=%v", d.ndmBr.level, d.ndmBr.resourceLogged)
	}
	if d.ndmBr.resourceFails != 3 {
		t.Fatalf("накопительный счётчик ресурсных отказов = %d, want 3", d.ndmBr.resourceFails)
	}
}

// Verb-уровень между exec-отказами доказывает exec-путь здоровым: серию
// НЕ продолжает (K=3 считается ПОДРЯД).
func TestNDMBreaker_VerbBetweenExecFails_ResetsSeries(t *testing.T) {
	old := ndmFailSeriesLimit
	ndmFailSeriesLimit = 3
	t.Cleanup(func() { ndmFailSeriesLimit = old })

	d := New(&model.Config{})
	answers := []string{
		"ERR(fork/exec /bin/ndmc: too many open files): ",
		"ERR(exit status 123): verb refused",
		"ERR(fork/exec /bin/ndmc: too many open files): ",
		"ERR(fork/exec /bin/ndmc: too many open files): ",
	}
	i := 0
	d.ndmcFn = func(string) string { out := answers[i]; i++; return out }
	for range answers {
		_ = d.ndm("v")
	}
	if !d.ndmBr.openUntil.IsZero() {
		t.Fatal("verb-уровень между exec-отказами должен рвать серию — окно не открывается")
	}
}

// TestNDMBreaker_ConcurrentBudgetSmoke (пин QA волны-13) — конкурентный
// smoke дисциплины gate(): 32 параллельных d.ndm() при бюджете 2 — спавнов
// ≤ 2, каждый остальной вызов получил budget-sentinel, счётчик бюджета не
// ушёл в минус. Smoke, не proof: полный -race сюит в гейт не интегрируется
// (CR-016 — последовательный прогон), вердикт -race прикладывается к отчёту
// волны отдельно.
func TestNDMBreaker_ConcurrentBudgetSmoke(t *testing.T) {
	d := New(&model.Config{})
	var spawns, sentinels, oks atomic.Int32
	d.ndmcFn = func(string) string { spawns.Add(1); return "ok" }
	d.ndmBr.left = 2

	const workers = 32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch out := d.ndm("show clock"); {
			case out == "ok":
				oks.Add(1)
			case strings.HasPrefix(out, budgetPrefix):
				sentinels.Add(1)
			}
		}()
	}
	wg.Wait()

	if spawns.Load() > 2 {
		t.Fatalf("спавнов = %d, want ≤ 2 (бюджет окна тика)", spawns.Load())
	}
	if oks.Load() != spawns.Load() {
		t.Fatalf("ok-ответов = %d, спавнов = %d — каждый спавн обязан вернуть ok", oks.Load(), spawns.Load())
	}
	if total := oks.Load() + sentinels.Load(); total != workers {
		t.Fatalf("ok+sentinel = %d, want %d — каждый вызов обязан вернуть либо ok, либо budget-sentinel", total, workers)
	}
	d.ndmBr.mu.Lock()
	left := d.ndmBr.left
	d.ndmBr.mu.Unlock()
	if left < 0 {
		t.Fatalf("left = %d — бюджет ушёл в минус (дисциплина gate() сломана)", left)
	}
}

// TestBreakerSentinelLiterals_MatchedByAxisSentinel — кросс-пин C-3: литералы
// sentinel'ов ndm_budget.go (gate()) и матчер osc.AxisSentinel (Contains)
// связаны НЕЯВНО — ни один тест прежде связку не пинил. Переформулировка
// любой стороны (текст sentinel'а ИЛИ словарь матчера) = ложный откат
// каскада PV×БЮДЖЕТ: sentinel-ось классифицировалась бы регрессией/красной
// вместо «недоказуема». Пин: РЕАЛЬНЫЕ sentinel'ы gate() (через d.ndm, не
// копии строк) матчатся словарём osc; timeout/verb-поверхности — НЕ
// матчатся (классы не смешиваются).
func TestBreakerSentinelLiterals_MatchedByAxisSentinel(t *testing.T) {
	d := New(&model.Config{})
	spawns := 0
	d.ndmcFn = func(string) string { spawns++; return "ok" }

	// budget-sentinel: сверх лимита тика (gate(), ndm_budget.go)
	d.ndmBr.left = 0
	budget := d.ndm("show clock")
	if !strings.HasPrefix(budget, budgetPrefix) {
		t.Fatalf("ожидаюсь budget-sentinel gate(), got %q", budget)
	}
	if !strings.Contains(budget, "budget исчерпан") {
		t.Fatalf("литерал «budget исчерпан» пропал из sentinel'а — osc.AxisSentinel его не увидит: %q", budget)
	}

	// breaker-sentinel: открытое окно backoff (gate(), ndm_budget.go)
	d.ndmBr.left = ndmBudgetPerTick
	d.ndmBr.openUntil = time.Now().Add(time.Hour)
	open := d.ndm("show clock")
	if !strings.HasPrefix(open, breakerOpenPrefix) {
		t.Fatalf("ожидаюсь breaker-sentinel gate(), got %q", open)
	}
	if !strings.Contains(open, "circuit-breaker открыт") {
		t.Fatalf("литерал «circuit-breaker открыт» пропал из sentinel'а — osc.AxisSentinel его не увидит: %q", open)
	}
	if spawns != 0 {
		t.Fatalf("sentinel'ы обязаны выходить из gate() до спавна, спавнов = %d", spawns)
	}

	// связка: словарь матчера деплоя/toggle узнаёт ОБА реальных sentinel'а
	for name, s := range map[string]string{"budget": budget, "breaker-open": open} {
		if !osc.AxisSentinel(s) {
			t.Fatalf("osc.AxisSentinel не узнал %s-sentinel %q — переформулировка = ложный откат (C-3)", name, s)
		}
	}
	// негатив: другие классы поверхностей НЕ sentinel (недоказуемо ≠ сломано)
	for name, s := range map[string]string{
		"pty-таймаут (core)": wedgeOut,
		"отказ верба":        "[C] ndm: Cli::Main: system failed [0x7405602]",
		"ресурсный отказ":    "ERR(fork/exec /bin/ndmc: too many open files): ",
	} {
		if osc.AxisSentinel(s) {
			t.Fatalf("osc.AxisSentinel съел %s-поверхность %q — классы смешаны", name, s)
		}
	}
}

// --- sh(): таймаут + детерминированная зачистка дерева ---

func TestSh_Timeout_KillsTreeAndReaps(t *testing.T) {
	old := shTimeout
	shTimeout = 200 * time.Millisecond
	t.Cleanup(func() { shTimeout = old })

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "sh.pid")
	// $$ — pid sh; sleep держит дерево живым: прежний sh() висел бы навсегда
	script := fmt.Sprintf("echo $$ > %s; sleep 60", shQuote(pidFile))
	start := time.Now()
	out := sh(script)
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("sh() вернулся через %v — таймаут не работает (норма: ~shTimeout)", took)
	}
	if !strings.HasPrefix(out, "ERR(sh timeout") {
		t.Fatalf("out = %q, want ERR(sh timeout …)-поверхность", out)
	}

	// дерево умерло И отрепано: pid sh исчез из /proc (зомби имел бы /proc)
	pidB, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidB)))
	if err != nil {
		t.Fatalf("pid parse: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
			return // убит и отрепан — детерминированная зачистка доказана
		}
		if time.Now().After(deadline) {
			t.Fatalf("sh pid %d жив спустя 3s после таймаута — групповой kill/репа не сработали (утечка дерева)", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSh_NormalPathUnaffected(t *testing.T) {
	if out := sh("echo ok"); out != "ok" {
		t.Fatalf("нормальный путь сломан: %q, want ok", out)
	}
	if out := sh("exit 3"); !strings.HasPrefix(out, "ERR(") {
		t.Fatalf("ненулевой exit обязан дать ERR-поверхность, got %q", out)
	}
}

// TestSh_Timeout_SpawnPending_WorkerSelfKills — гонка таймаута с голодным
// Start (полевой сценарий load 25): дедлайн истекает ДО возврата Start,
// таймаут-ветвь выходит с pid==0 БЕЗ kill'а — воркер после Start обязан сам
// добить группу, репать и снять запись журнала (волна-13). Поверхность
// ERR(sh timeout) в обоих исходах гонки; обычный путь прикрыт
// TestSh_NormalPathUnaffected.
//
// Детерминизм (К7-C5): прежде тест ждал исходы реальными sleep-опросами
// (10мс × до 3s на pidfile и на журнал) — под load воркер мог не уложиться
// в дедлайны опроса (flake), а «pidfile не появился за 3s» и не доказывал
// смерть: sh мог проснуться ПОСЛЕ выхода теста. Теперь тест ждёт ШОВ
// shWorkerSettled — воркер сигналит завершение ветви (Kill → Wait → репа →
// журнал → поверхность) — и только потом делает мгновенные проверки: шов
// сильнее опроса (после него репа и снятие журнала УЖЕ случились).
func TestSh_Timeout_SpawnPending_WorkerSelfKills(t *testing.T) {
	old := shTimeout
	shTimeout = time.Nanosecond // дедлайн в прошлом: Start за него не успевает
	t.Cleanup(func() { shTimeout = old })

	dir := t.TempDir()
	oldPath := shLedgerPath
	shLedgerPath = filepath.Join(dir, "tree.pids")
	t.Cleanup(func() {
		// restore под shLedgerMu: воркер self-check читает путь под этим же
		// мьютексом (shLedgerRemove) — синхронный edge для race-детектора
		shLedgerMu.Lock()
		shLedgerPath = oldPath
		shLedgerMu.Unlock()
	})

	// шов завершения воркера (once: шов общий на процесс — параллельные
	// sh()-вызовы чужих тестов не должны пере-закрыть канал)
	settled := make(chan struct{})
	var once sync.Once
	oldHook := shWorkerSettled
	shWorkerSettled = func() { once.Do(func() { close(settled) }) }
	t.Cleanup(func() { shWorkerSettled = oldHook })

	pidFile := filepath.Join(dir, "sh.pid")
	script := fmt.Sprintf("echo $$ > %s; sleep 60", shQuote(pidFile))
	out := sh(script)
	if !strings.HasPrefix(out, "ERR(sh timeout") {
		t.Fatalf("out = %q, want ERR(sh timeout…)-поверхность", out)
	}

	// воркер завершил ветвь: добил группу, отрепал (Wait), снял журнал
	select {
	case <-settled:
	case <-time.After(5 * time.Second):
		t.Fatal("воркер sh() не завершился за 5s — самопроверка дедлайна spawn-pending не сработала")
	}

	// запись журнала снята воркером (самопроверка дедлайна), мгновенно:
	// после шва опрос не нужен — shLedgerRemove в ветви воркера ДО шва
	if _, err := os.Stat(shLedgerPath); !os.IsNotExist(err) {
		b, _ := os.ReadFile(shLedgerPath)
		t.Fatalf("запись журнала не снята после spawn-pending таймаута: %s", b)
	}

	// дерево мертво в любом исходе гонки: echo успел до группового SIGKILL —
	// pid есть в pidfile и исчез из /proc (репа воркера ДО шва); kill обогнал
	// echo — pidfile не появился и уже не появится (sh мёртв, Wait вернулся).
	if b, err := os.ReadFile(pidFile); err == nil {
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid != 0 {
			awaitProcGone(t, pid, "spawn-pending таймаут-вызов")
		}
	}
}

// К5-hardening п.10 (quality F8): crash-loop ndmc (мгновенная смерть спавна
// без вывода — «exit status N» с пустым payload) РАСТИТ серию и открывает
// окно на K=3 — прежний verb-класс сбрасывал серию, окно не открывалось
// никогда, спавн-смерть штормила без молчания breaker'а.
func TestNDMBreaker_InstantExitCrashLoop_OpensWindow(t *testing.T) {
	d := New(&model.Config{})
	d.ndmcFn = func(string) string { return "ERR(exit status 1): " }
	for i := 0; i < ndmFailSeriesLimit; i++ {
		_ = d.ndm("show clock")
	}
	d.ndmBr.mu.Lock()
	defer d.ndmBr.mu.Unlock()
	if d.ndmBr.openUntil.IsZero() || d.ndmBr.series != 0 {
		t.Fatalf("crash-loop мгновенных смертей обязан открыть окно на K=%d: openUntil=%v series=%d",
			ndmFailSeriesLimit, d.ndmBr.openUntil, d.ndmBr.series)
	}
}
