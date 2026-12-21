package daemon

// Каскад волна-3, микро-слайс финальных P3: тест-пины и однострочные гейты.
// Код-дефектов в волне не было — файл пинит поведение, чьё исчезновение
// сломало бы контракт (re-arm advisory, барьеры билдера, конвергенция дефера).

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- волна-3 design + волна-4: cfg-read advisory пере-вооружается УСПЕШНЫМ
// ЧТЕНИЕМ (до ветвления резолвера), не только success-return сайтом ----

// TestEntryFailover_CfgReadReArmAfterRecovery — второй эпизод нечитаемого
// живого конфига ПОСЛЕ восстановления логируется ЗАНОВО. До волны-3 ключ
// «cfg-read» не имел clearWarn; волна-3 поставила гашение на success-return
// сайтах — и пропускала цепочку «нечитаем → читаем, но blocked (ноль
// кандидатов) → снова нечитаем»: blocked-исход читает конфиг УСПЕШНО, но
// ключа не гасил. Волна-4: один clearWarn сразу после успешного чтения, до
// ветвления — канон-восстановление (счётчик 2) и blocked-восстановление
// (счётчик 3) оба пере-вооружают advisory.
func TestEntryFailover_CfgReadReArmAfterRecovery(t *testing.T) {
	skel := `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	blockedSkel := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })

	// эпизод 1: живой конфиг пропал — advisory громкий
	if err := os.Remove(h.cfgPath); err != nil {
		t.Fatal(err)
	}
	h.step(d)
	if c := h.logs.count("живой конфиг нечитаем"); c != 1 {
		t.Fatalf("эпизод 1: cfg-read advisory %d, хочу 1: %v", c, h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("статус = %q, хочу blocked: …", st)
	}

	// восстановление: конфиг вернулся — успех чтения гасит ключ
	if err := os.WriteFile(h.cfgPath, []byte(skel), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("после восстановления статус = %q, хочу канон %q", st, entryProbeOutbound)
	}

	// эпизод 2: конфиг пропал снова — advisory ЗАНОВО (re-arm работает)
	if err := os.Remove(h.cfgPath); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("живой конфиг нечитаем"); c != 2 {
		t.Fatalf("эпизод 2: cfg-read advisory %d, хочу 2 (ключ пере-вооружён успехом): %v", c, h.logs.lines)
	}

	// волна-4: восстановление В blocked-состояние (ноль кандидатов) —
	// чтение конфига УСПЕШНО (ключ гасится до ветвления), резолв blocked
	if err := os.WriteFile(h.cfgPath, []byte(blockedSkel), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("после blocked-восстановления статус = %q, хочу blocked: …", st)
	}

	// эпизод 3: конфиг пропал снова — advisory ЗАНОВО и после blocked-восстановления
	if err := os.Remove(h.cfgPath); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("живой конфиг нечитаем"); c != 3 {
		t.Fatalf("эпизод 3: cfg-read advisory %d, хочу 3 (успешное чтение blocked-конфига тоже гасит ключ): %v", c, h.logs.lines)
	}
}

// ---- волна-3 quality: %-decode харден dot-барьера probeDelayURL ----

// TestProbeDelayURL_PercentDecodeDotSegment — тег, чья %-декодированная форма
// — dot-сегмент («%2e»/«%2e%2e»; hex-регистр неважен), не отправляется
// (локальный infra-отказ без HTTP-вызова): однократное декодирование сегмента
// нормализующим посредником вернёт dot-сегмент. Дважды-экранированный
// литеральный тег «%252e%252e» (PathEscape экранирует % в %25) декодируется
// в литерал «%2e%2e», не в точку — легитимен и отправляется.
func TestProbeDelayURL_PercentDecodeDotSegment(t *testing.T) {
	const ep = "http://127.0.0.1:9090"
	for _, tag := range []string{"%2e", "%2e%2e", "%2E%2E", "%2e."} {
		u, reason := probeDelayURL(ep, tag)
		if u != "" || reason == "" {
			t.Fatalf("тег %q прошёл барьер: url=%q reason=%q", tag, u, reason)
		}
	}
	u, reason := probeDelayURL(ep, "%252e%252e")
	if u == "" || reason != "" {
		t.Fatalf("литеральный тег %%252e%%252e отвергнут: url=%q reason=%q", u, reason)
	}
	// PathEscape экранирует каждый % в %25 — в URL дважды-экранированная форма
	if !strings.Contains(u, "/proxies/%25252e%25252e/delay") {
		t.Fatalf("неожиданная форма URL: %q", u)
	}
	// голые dot-теги по-прежнему за барьером (пин волны-2 не сломан)
	if u, reason := probeDelayURL(ep, ".."); u != "" || reason == "" {
		t.Fatalf("голый «..» прошёл барьер: url=%q reason=%q", u, reason)
	}
}

// ---- волна-3 quality: третий дом probe-URL сведён к общему билдеру ----

// TestFallbackProbe_UsesSharedProbeURLBuilder — reality-проба (fallbackProbe)
// собирает target-URL ТОЛЬКО через probeDelayURL: форма байт-в-байт билдерная
// (PathEscape тега + gstatic-204 query-константа). Раньше дом собирал URL
// вручную (QueryEscape по месту) — второй независимый путь сборки.
func TestFallbackProbe_UsesSharedProbeURLBuilder(t *testing.T) {
	d, _ := fallbackDriver(t, "203.0.113.20", "203.0.113.20")
	const ep = "http://127.0.0.1:9090"
	d.entryProbeBases = []string{ep}
	var got string
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		if strings.Contains(u, "/proxies/"+fallbackOutbound+"/") {
			got = u
			return http.StatusOK, []byte(`{"delay":99}`), nil
		}
		return http.StatusServiceUnavailable, nil, nil
	}
	fo := &entryFOState{effTag: entryProbeOutbound}
	fv, why := d.fallbackProbe(fo)
	if fv != fallbackAlive || !strings.Contains(why, "delay=") {
		t.Fatalf("verdict=%v why=%q, хочу alive с delay-строкой", fv, why)
	}
	if got == "" {
		t.Fatal("reality-проба не выполнена")
	}
	want, wantReason := probeDelayURL(ep, fallbackOutbound)
	if wantReason != "" {
		t.Fatalf("билдер отверг литеральный тег %q: %q", fallbackOutbound, wantReason)
	}
	if got != want {
		t.Fatalf("URL не билдерной формы:\n got  %q\n want %q", got, want)
	}
}

// ---- волна-3 QA (а): ветка конвергенции gen==cur гасит dns-defer ----

// TestTunTick_DnsDeferConvergesExternalApply — после dns-only дефера внешний
// конфиг несёт dns-блок (внешний деплой доложил его на диск): тик видит
// gen==cur — ключ dns-defer гасится веткой конвергенции (рестарт не
// оправдан, дефер не логируется); последующая деградация апстрима даёт
// dns-only diff СНОВА — дефер громкий (счётчик 2). До волны-3 ветка gen==cur
// не гасила ключ — второй эпизод после внешнего деплоя уходил молча.
func TestTunTick_DnsDeferConvergesExternalApply(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // генерации тиков и «внешний деплой» требуют .srs — диск герметичен
	d, logs, scripts := tunTickDriver(t, cfgFile)
	d.cfg.Host = testBridgeHost
	checks := func() int {
		n := 0
		for _, s := range *scripts {
			if strings.Contains(s, "check -c") {
				n++
			}
		}
		return n
	}

	// тик 1: базовая матрица без dns (монитора нет) — полная генерация
	d.tunTick(logs.add)
	if checks() != 1 {
		t.Fatalf("тик 1: check-проб %d, хочу 1", checks())
	}

	// тик 2: два здоровых легаси-апстрима — dns-only diff → дефер (счётчик 1)
	ups := []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SPKI: testSPKIPin()},
		{Server: "9.9.9.9", Proto: model.DNSProtoDOT, SPKI: testSPKIPin()},
	}
	m := newTestMonitor(t, ups, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 15 * time.Millisecond, nil
	})
	m.round()
	d.dnsH = m
	d.tunTick(logs.add)
	if c := logs.count("изменился ТОЛЬКО dns-блок"); c != 1 {
		t.Fatalf("dns-only-дефер не отлогирован (%d): %v", c, logs.lines)
	}
	if checks() != 1 {
		t.Fatalf("дефер не должен рестартовать движок: check-проб %d", checks())
	}

	// «внешний деплой»: на диске оказывается ПОЛНЫЙ генерат с dns-блоком —
	// байты, которые тик сам сгенерил бы из текущих входов (тот же билдер,
	// те же сегменты/mtu/мост): следующий тик обязан увидеть gen==cur
	cur, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		t.Fatalf("hotspot-таблица: %v", err)
	}
	segs, _, err := d.resolveTunSegments(tbl)
	if err != nil {
		t.Fatalf("сегменты: %v", err)
	}
	gen, err := buildTunSingBoxConfigFull(cur, segs, ups, d.cfg.Tun.MTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	if err := os.WriteFile(cfgFile, gen, 0600); err != nil {
		t.Fatal(err)
	}
	d.tunTick(logs.add)
	if checks() != 1 {
		t.Fatalf("конвергенция gen==cur не должна рестартовать движок: check-проб %d", checks())
	}
	if c := logs.count("изменился ТОЛЬКО dns-блок"); c != 1 {
		t.Fatalf("конвергенция не должна логировать дефер (%d): %v", c, logs.lines)
	}

	// деградация одного апстрима → dns-блок генерата отличается от живого →
	// dns-only diff СНОВА → дефер громкий (счётчик 2) — ключ был погашен
	// конвергенцией, не lifetime-once
	m.probeFn = func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
		if up.Server == "9.9.9.9" {
			return 0, errors.New("down")
		}
		return 15 * time.Millisecond, nil
	}
	m.round()
	d.tunTick(logs.add)
	if c := logs.count("изменился ТОЛЬКО dns-блок"); c != 2 {
		t.Fatalf("повторный dns-only-дефер не отлогирован (%d, хочу 2) — ветка gen==cur не гасит ключ: %v", c, logs.lines)
	}
	if checks() != 1 {
		t.Fatalf("повторный дефер не должен рестартовать движок: check-проб %d", checks())
	}
}
