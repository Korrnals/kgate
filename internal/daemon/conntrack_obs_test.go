package daemon

// conntrack_obs_test — приёмка ноги v1.19.0 п.2 (позиция Security 5ead0d7f,
// критерии: юнит-тесты на fake-sysfs — границы 49/50/70/90%, warn-once НЕ
// пер-тик, отсутствие файлов = «n/a»; гистерезисное пер-армирование;
// триггер «>10000 держится ≥30 мин» — loud-строка + статус-флаг; счётчик
// recycle-снапшотов). Плюс механический grep-pin мутационного инварианта
// ADR-0002.8: ни sysctl-вербов, ни «conntrack -F», ни записей в
// /proc/sys/net/netfilter — ни разу.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ctSet — записать fake-sysfs значения (пустая строка — файла нет/удалён).
func ctSet(t *testing.T, dir, count, max string) {
	t.Helper()
	for name, v := range map[string]string{"nf_conntrack_count": count, "nf_conntrack_max": max} {
		p := filepath.Join(dir, name)
		if v == "" {
			os.Remove(p) // идемпотентно
			continue
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0644); err != nil {
			t.Fatalf("fake-sysfs %s: %v", name, err)
		}
	}
}

func ctLog(t *testing.T) (*[]string, func(string)) {
	t.Helper()
	lines := &[]string{}
	return lines, func(s string) { *lines = append(*lines, s) }
}

func ctCount(t *testing.T, lines *[]string, substr string) int {
	t.Helper()
	n := 0
	for _, l := range *lines {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

// Границы полос 50/70/90 на fake-sysfs (max=100 → pct=count ровно) и
// warn-once с гистерезисом −5 п.п.:hover у порога лог молчит, реальный
// спад пер-армирует.
func TestConntrackObs_Bands_BoundariesAndHysteresis(t *testing.T) {
	dir := t.TempDir()
	ctSet(t, dir, "49", "100")
	o := &conntrackObs{procRoot: dir}
	lines, log := ctLog(t)

	o.tick(log) // 49% — ниже info-порога
	if len(*lines) != 0 {
		t.Fatalf("49%% обязана молчать, got: %v", *lines)
	}
	ctSet(t, dir, "50", "100")
	o.tick(log) // ровно 50 — info стреляет
	if len(*lines) != 1 || strings.HasPrefix((*lines)[0], "WARN") {
		t.Fatalf("50%% = одна info-строка, got: %v", *lines)
	}
	// hover 51..69 — warn-once, не пер-тик:
	for pct := 51; pct <= 69; pct++ {
		ctSet(t, dir, strconv.Itoa(pct), "100")
		o.tick(log)
	}
	if len(*lines) != 1 {
		t.Fatalf("hover в полосе 50 не должен печатать, got %d строк: %v", len(*lines), *lines)
	}
	ctSet(t, dir, "70", "100")
	o.tick(log) // WARN log-once
	if len(*lines) != 2 || !strings.HasPrefix((*lines)[1], "WARN:") || !strings.Contains((*lines)[1], "70%") {
		t.Fatalf("70%% = WARN строкой, got: %v", *lines)
	}
	ctSet(t, dir, "71", "100")
	o.tick(log) // hover — молчит
	ctSet(t, dir, "90", "100")
	o.tick(log) // CRITICAL
	if len(*lines) != 3 || !strings.HasPrefix((*lines)[2], "CRITICAL:") || !strings.Contains((*lines)[2], "90%") {
		t.Fatalf("90%% = CRITICAL строкой, got: %v", *lines)
	}
	// Гистерезис: 85 ≥ 90−5 — полоса 90 ещё НЕ пер-армирована.
	ctSet(t, dir, "85", "100")
	o.tick(log)
	ctSet(t, dir, "89", "100")
	o.tick(log)
	if len(*lines) != 3 {
		t.Fatalf("85..89 не пер-армируют 90 (гистерезис 5 п.п.), got: %v", *lines)
	}
	ctSet(t, dir, "84", "100") // < 85 — ре-арм молча
	o.tick(log)
	ctSet(t, dir, "90", "100") // новая эскалация слышна
	o.tick(log)
	if len(*lines) != 4 || ctCount(t, lines, "CRITICAL: conntrack 90%") != 2 {
		t.Fatalf("ре-арм на спаде −5 п.п.: вторая CRITICAL обязательна, got: %v", *lines)
	}
	// Полный провал ниже всех гистерезисов (30 < 45) — всё сброшено.
	ctSet(t, dir, "30", "100")
	o.tick(log)
	n0 := len(*lines)
	ctSet(t, dir, "50", "100")
	o.tick(log) // info снова слышна
	if len(*lines) != n0+1 {
		t.Fatalf("после полного спада info пер-армирована, got: %v", (*lines)[n0:])
	}
}

// Выключенный модуль (файлов нет) — честный «n/a»: не падение, не лог-флуд;
// включение/выключение/возврат живут по-честному, пороги при возврате
// сброшены (первое превышение снова слышно).
func TestConntrackObs_MissingFiles_Na(t *testing.T) {
	dir := t.TempDir() // пусто — nf_conntrack не загружен
	o := &conntrackObs{procRoot: dir}
	lines, log := ctLog(t)

	o.tick(log)
	if len(*lines) != 0 {
		t.Fatalf("отсутствие модуля — штатная конфигурация, лог молчит, got: %v", *lines)
	}
	if got := o.statusField(); got != "n/a" {
		t.Fatalf("выключенный модуль: status = %q, want n/a", got)
	}
	ctSet(t, dir, "16384", "32768") // 50% — info при включении
	o.tick(log)
	if len(*lines) != 1 {
		t.Fatalf("включение модуля на 50%% обязана дать info, got: %v", *lines)
	}
	if got := o.statusField(); !strings.Contains(got, "count=16384/max=32768 (50%)") {
		t.Fatalf("status после живого тика: %q", got)
	}
	ctSet(t, dir, "", "") // модуль выключили на ходу
	o.tick(log)
	if got := o.statusField(); got != "n/a" {
		t.Fatalf("после исчезновения файлов status = %q, want n/a", got)
	}
	ctSet(t, dir, "16384", "32768") // возврат: пер-арминг — info снова
	o.tick(log)
	if len(*lines) != 2 {
		t.Fatalf("возврат модуля обязан пер-армировать пороги, got %d строк: %v", len(*lines), *lines)
	}
}

// Триггер «count>10000 держится ≥30 мин»: не мгновенный, loud-строка одна
// (log-once), статус-флаг живой; спад за порог сбрасывает и окно, и флаг;
// новый подъём требует нового полного окна (не мгновенный ре-файр).
func TestConntrackObs_FullTrigger_Sustained(t *testing.T) {
	dir := t.TempDir()
	ctSet(t, dir, "10001", "32768") // 30% — полосы молчат, стреляет только триггер
	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := base
	o := &conntrackObs{procRoot: dir, nowFn: func() time.Time { return now }}
	lines, log := ctLog(t)

	o.tick(log) // t0 — только перешагнули
	if len(*lines) != 0 {
		t.Fatalf("свежий подъём не триггер, got: %v", *lines)
	}
	now = base.Add(29 * time.Minute)
	o.tick(log) // 29 мин — ещё рано («держится >30 мин», не «мелькнуло»)
	if len(*lines) != 0 {
		t.Fatalf("29-минутное превышение не loud, got: %v", *lines)
	}
	now = base.Add(30 * time.Minute)
	o.tick(log) // ровно окно — loud
	if len(*lines) != 1 || !strings.HasPrefix((*lines)[0], "CRITICAL:") || !strings.Contains((*lines)[0], "10000") {
		t.Fatalf("30 мин превышения = CRITICAL-строка, got: %v", *lines)
	}
	if got := o.statusField(); !strings.Contains(got, "TRIG>10000≥30m") {
		t.Fatalf("триггер обязан светиться в статусе, got: %q", got)
	}
	now = base.Add(2 * time.Hour) // осадок живёт часами — строка ОДНА
	o.tick(log)
	if len(*lines) != 1 {
		t.Fatalf("loud-триггер log-once, не пер-тик, got: %v", *lines)
	}
	ctSet(t, dir, "9999", "32768") // сброс за порог
	now = base.Add(3*time.Hour + time.Minute)
	o.tick(log)
	if strings.Contains(o.statusField(), "TRIG>") {
		t.Fatalf("после спада флаг обязан погаснуть, got: %q", o.statusField())
	}
	ctSet(t, dir, "10001", "32768") // новый подъём — окно заново
	o.tick(log)
	now = base.Add(3*time.Hour + 29*time.Minute)
	o.tick(log)
	if len(*lines) != 1 {
		t.Fatalf("новое окно не дозрело — молчим, got: %v", *lines)
	}
	now = base.Add(3*time.Hour + 60*time.Minute)
	o.tick(log)
	if len(*lines) != 2 {
		t.Fatalf("второй триггер после нового полного окна, got: %v", *lines)
	}
}

// Строка на recycle: свежий read-only снапшот + счётчик срабатываний,
// растущий и при выключенном модуле (n/a-снапшот — тоже событие окна).
func TestConntrackObs_RecycleSnapshot(t *testing.T) {
	dir := t.TempDir()
	ctSet(t, dir, "525", "32768")
	d := &Daemon{}
	d.ctObs.procRoot = dir
	lines, log := ctLog(t)

	d.conntrackRecycle(log)
	d.conntrackRecycle(log)
	if len(*lines) != 2 ||
		!strings.Contains((*lines)[0], "conntrack@recycle #1: count=525/max=32768 (1%)") ||
		!strings.Contains((*lines)[1], "conntrack@recycle #2:") {
		t.Fatalf("recycle-снапшоты: %v", *lines)
	}
	// Тик после снапшотов — счётчик виден в статусе (acceptance SRE:
	// «nf_conntrack_count в деплой-окне <3000» проверяется по этим строкам).
	d.ctObs.tick(log)
	if got := d.conntrackStatus(); !strings.Contains(got, "recyc=2") {
		t.Fatalf("status должен нести счётчик recycle-окна, got: %q", got)
	}
	ctSet(t, dir, "", "")
	d.conntrackRecycle(log)
	if len(*lines) != 3 || !strings.Contains((*lines)[2], "conntrack@recycle #3: n/a") {
		t.Fatalf("снапшот при выключенном модуле — честный n/a, got: %v", *lines)
	}
}

// Status-поверхность: conntrack замыкает JSON, живой тик меняет словарь.
func TestConntrackObs_StatusFieldInJSON(t *testing.T) {
	dir := t.TempDir()
	ctSet(t, dir, "525", "32768")
	d := statusTestDaemon(t)
	d.ctObs.procRoot = dir
	d.ctObs.tick(func(string) {})
	st := d.status()
	if !strings.HasPrefix(st.Conntrack, "count=525/max=32768 (1%)") {
		t.Fatalf("Status.Conntrack: %q", st.Conntrack)
	}
}

// grep-pin инварианта ADR-0002.8 (позиция Security): нога observability и
// соседние security-скрипты НЕ содержат ядерных мутаций — ни sysctl-вербов,
// ни «conntrack -F», ни записей в proc-путь conntrack. Плюс containment:
// упоминания nf_conntrack в non-test исходниках пакета живут только в
// read-only ноге и в echo-маркерах not-applied.
func TestConntrackObs_MutationGrepPin(t *testing.T) {
	cases := []struct {
		file   string
		banned []string
	}{
		{"conntrack_obs.go", []string{
			"sysctl", // само слово в read-only ноге не появляется — ни вербов, ни планов
			"os.WriteFile", "os.OpenFile", "os.Create", "os.Truncate",
			"conntrack -F", "conntrack -D", "conntrack --flush",
			"> /proc/sys", ">/proc/sys",
		}},
		{"security_chains.go", []string{
			"conntrack -F", "conntrack -D", "conntrack --flush",
			"sysctl -w", "> /proc/sys", ">/proc/sys",
		}},
	}
	for _, c := range cases {
		raw, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatalf("%s не читается (переезд? пин слепнет): %v", c.file, err)
		}
		for _, b := range c.banned {
			if strings.Contains(string(raw), b) {
				t.Fatalf("МУТАЦИЯ В READ-ONLY НОГЕ: %s содержит %q — инвариант ADR-0002.8 нарушен", c.file, b)
			}
		}
	}
	// Containment: ядро правится только через эти два файла (тесты вне счёта).
	allowed := map[string]bool{"conntrack_obs.go": true, "security_chains.go": true}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		if strings.Contains(string(raw), "nf_conntrack") && !allowed[name] {
			t.Fatalf("%s упоминает nf_conntrack — поверхность conntrack обязана жить только в conntrack_obs.go/security_chains.go (containment пина)", name)
		}
	}
}
