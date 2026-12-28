package daemon

// micro_w2_fix_test — регрессион-носы микро-фикс-раунда каскада волна-2,
// слайс daemon+update: общий билдер probe-URL с барьером dot-сегментов,
// cause-class ключи warn-once (genfail/bridge-host), re-arm remap-ring и
// dns-defer, прямой переход blocked→remap, пины словаря Failover и
// декларационного порядка relay-гранулы сквозь resolveTunSegments.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- п.1: общий билдер probe-URL (PathEscape + барьер dot-сегментов) ----

// TestProbeDelayURL_FormAndBarrier — форма URL обоих домов проб совпадает;
// тег «..»/«.» — локальный fail-closed без URL вовсе; тег с пробелами
// экранируется PathEscape-формой и отправляется. Слэш ВНУТРИ тега с волны-4
// НЕ «безопасный один сегмент»: %-декодирующий посредник расщепляет его в
// набор сегментов (traversal-класс, «..%2Fx» → «../x») — fail-closed
// (уточнение канона волной-4, прежний пин «слэши экранируются и едут»
// переписан под него).
func TestProbeDelayURL_FormAndBarrier(t *testing.T) {
	const ep = "http://127.0.0.1:9090"

	// подписочный тег с пробелами (слэшей нет) — экранируется, не отказывает
	tag := "my out config"
	got, barrier := probeDelayURL(ep, tag)
	if barrier != "" {
		t.Fatalf("тег %q отвергнут барьером (%q) — пробелы обязаны экранироваться", tag, barrier)
	}
	want := ep + "/proxies/" + url.PathEscape(tag) + "/delay?timeout=" +
		fmt.Sprint(entryProbeQueryTimeoutMS) + "&" + probeURLQueryEscaped
	if got != want {
		t.Fatalf("URL пробы: %s, хочу %s", got, want)
	}
	if !strings.Contains(got, "my%20out%20config") {
		t.Fatalf("тег не экранирован PathEscape-формой: %s", got)
	}

	// чистый dot-сегмент: PathEscape оставляет «..» как есть — нормализующий
	// посредник резолвит /proxies/../delay → /delay; не отправляется вовсе
	for _, bad := range []string{"..", "."} {
		got, barrier := probeDelayURL(ep, bad)
		if got != "" || barrier == "" {
			t.Fatalf("тег %q прошёл билдер (url=%q barrier=%q) — ждали fail-closed", bad, got, barrier)
		}
	}

	// волна-4 traversal-остаток: слэш в %-декодированной форме тега — в т.ч.
	// прежний волна-2-пример «my out/../configs» — fail-closed
	for _, bad := range []string{"my out/../configs", "..%2Fx", "a%2Fb"} {
		got, barrier := probeDelayURL(ep, bad)
		if got != "" || barrier == "" {
			t.Fatalf("слэш-тег %q прошёл билдер (url=%q barrier=%q) — ждали traversal fail-closed", bad, got, barrier)
		}
	}
}

// TestEntryProbe_DotSegmentTag_FailClosedLocal — тег «..» из живого конфига:
// infra-вердикт БЕЗ HTTP-вызова (барьер локальный).
func TestEntryProbe_DotSegmentTag_FailClosedLocal(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.entryProbeBases = []string{"http://127.0.0.1:9090"}
	calls := 0
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		calls++
		return probeOK()
	}
	d.entryFOState().effTag = ".."
	v, why := d.entryProbe()
	if v != entryProbeInfra {
		t.Fatalf("вердикт %v, хочу infra (fail-closed без пробы)", v)
	}
	if calls != 0 {
		t.Fatalf("dot-сегментный тег ушёл в HTTP (%d вызовов) — барьер обязан сработать локально", calls)
	}
	if !strings.Contains(why, "dot-сегмент") {
		t.Fatalf("причина не называет барьер: %q", why)
	}
}

// TestSubscribeProbe_PathEscapeAndBarrier — подписочная проба по тегу
// route.final: пробелы экранируются ОБЩИМ билдером (без экрана — 404 →
// infra → счётчик egress заморожен); «..» — локальный отказ; слэш-форма
// (волна-4 traversal-барьер) — тоже локальный отказ без HTTP.
func TestSubscribeProbe_PathEscapeAndBarrier(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.subRF = &subRefreshState{}
	d.entryProbeBases = []string{"http://127.0.0.1:9090"}
	var got string
	calls := 0
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		calls++
		got = u
		return probeOK()
	}

	tag := "my out config" // пробелы — экранируются и отправляются (слэшей нет)
	v, _ := d.subscribeProbe(tag)
	if v != entryProbeAlive {
		t.Fatalf("вердикт %v, хочу alive (тег обязан экранироваться и отправляться)", v)
	}
	if calls != 1 || !strings.Contains(got, "/proxies/"+url.PathEscape(tag)+"/delay") {
		t.Fatalf("проба не по PathEscape-форме тега: calls=%d url=%s", calls, got)
	}
	if strings.Contains(got, "/proxies/my out") {
		t.Fatalf("сырой тег попал в URL-путь: %s", got)
	}

	v, why := d.subscribeProbe("..")
	if v != entryProbeInfra {
		t.Fatalf("dot-сегментный тег: вердикт %v, хочу infra", v)
	}
	if calls != 1 {
		t.Fatalf("барьер не локальный: HTTP-вызовов %d, хочу по-прежнему 1", calls)
	}
	if !strings.Contains(why, "dot-сегмент") {
		t.Fatalf("причина не называет барьер: %q", why)
	}

	// волна-4: слэш в %-декодированной форме — traversal-класс, тот же
	// локальный infra без HTTP (волна-2-пример «my out/../configs»)
	callsBefore := calls
	v, why = d.subscribeProbe("my out/../configs")
	if v != entryProbeInfra {
		t.Fatalf("слэш-тег: вердикт %v, хочу infra (traversal-барьер волны-4)", v)
	}
	if calls != callsBefore {
		t.Fatalf("traversal-барьер не локальный: HTTP-вызовов стало %d", calls)
	}
	if !strings.Contains(why, "слэшем") {
		t.Fatalf("причина не называет traversal-барьер: %q", why)
	}
}

// ---- п.6: remap-ring advisory пере-вооружается возвратом канона ----

// TestEntryFailover_Reremap_NewUniqueCandidate — смена единственного
// кандидата (подписка обновилась: тег A → тег B): ремап переезжает ГРОМКО на
// нового кандидата; advisory «remap-ring» — log-once per РЕМАП-ЭПИЗОД
// (микро-волна-2 п.6: смена кандидата внутри эпизода не пере-вооружает,
// возврат канона — пере-вооружает).
func TestEntryFailover_Reremap_NewUniqueCandidate(t *testing.T) {
	skelA := `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-a"}}`
	d, h := entryFODriverConfig(t, skelA, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if !h.logs.has("РЕМАП на единственный туннельный outbound") || !h.logs.has("sub-a") {
		t.Fatalf("первый ремап не отлогирован: %v", h.logs.lines)
	}
	if c := h.logs.count("при ремапе проверь tun.entry_failover"); c != 1 {
		t.Fatalf("ring-warn первого ремапа %d, хочу 1", c)
	}

	// подписка сменила тег: единственный кандидат теперь sub-b — тот же
	// ремап-эпизод (канона между ними не было): ремап громкий, advisory молчит
	skelB := strings.ReplaceAll(skelA, "sub-a", "sub-b")
	if err := os.WriteFile(h.cfgPath, []byte(skelB), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if !h.logs.has("РЕМАП на единственный туннельный outbound") || !h.logs.has("sub-b") {
		t.Fatalf("переезд ремапа на нового кандидата не отлогирован громко: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "remap: sub-b") {
		t.Fatalf("failover status = %q, хочу remap: sub-b …", st)
	}
	if c := h.logs.count("при ремапе проверь tun.entry_failover"); c != 1 {
		t.Fatalf("ring-warn повторился на re-ремапе того же эпизода (%d), хочу 1", c)
	}

	// канон вернулся: ремап снят, advisory ПЕРЕ-ВООРУЖЁН (микро-волна-2 п.6)
	canonical := `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	if err := os.WriteFile(h.cfgPath, []byte(canonical), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if !h.logs.has("ремап на sub-b снят") {
		t.Fatalf("нет лога снятия ремапа: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("failover status = %q, хочу канон после возврата тега", st)
	}

	// новый ремап-эпизод: advisory логируется ЗАНОВО
	if err := os.WriteFile(h.cfgPath, []byte(skelB), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if !h.logs.has("РЕМАП на единственный туннельный outbound") {
		t.Fatalf("повторный ремап не отлогирован: %v", h.logs.lines)
	}
	if c := h.logs.count("при ремапе проверь tun.entry_failover"); c != 2 {
		t.Fatalf("ring-warn после нового эпизода %d, хочу 2 (пере-вооружён возвратом канона): %v", c, h.logs.lines)
	}
}

// ---- п.11 QA: прямой переход blocked → remap (минуя канон) ----

// TestEntryFailover_BlockedToRemap_DirectTransition — несколько кандидатов
// (blocked) → подписка схлопнулась в ОДИН не-канонический outbound: фейловер
// переходит к работе громко, БЕЗ промежуточного канона (RemapClears/
// BlockedClears покрывали только переходы через канон). Волна-Е E5: «несколько
// с server» более не blocked автоматически — фикстура переведена на ИСТИННО
// неоднозначный пул (два hy2-участника селектора: ни путь, ни тип не различают).
func TestEntryFailover_BlockedToRemap_DirectTransition(t *testing.T) {
	multi := `{"outbounds":[
		{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443},
		{"type":"hysteria2","tag":"sub-b","server":"198.51.100.10","server_port":443},
		{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","sub-b"]}
	],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, multi, "203.0.113.20", "198.51.100.10")
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		return probeOK()
	}
	h.step(d)
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("failover status = %q, хочу blocked: …", st)
	}
	if *h.probeN != 0 {
		t.Fatal("blocked — пробовать нечего")
	}

	// подписочный merge отдал единственный туннельный outbound sub-a —
	// однозначный ремап БЕЗ канона между состояниями
	single := `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443}],"route":{"final":"sub-a"}}`
	if err := os.WriteFile(h.cfgPath, []byte(single), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if !h.logs.has("РЕМАП на единственный туннельный outbound") || !h.logs.has("sub-a") {
		t.Fatalf("прямой переход blocked→remap не отлогирован громко: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "remap: sub-a") {
		t.Fatalf("failover status = %q, хочу remap: sub-a …", st)
	}
	if *h.probeN == 0 {
		t.Fatal("после ремапа проба обязана идти по фактическому тегу")
	}
	if h.logs.has("ремап на sub-a снят") {
		t.Fatalf("канона между состояниями не было — снятия ремапа быть не должно: %v", h.logs.lines)
	}
}

// ---- п.11 QA: пины словаря Status.Failover ----

// TestFailoverStatusField_OffPins — off-класс словаря: пустая декларация
// (и nil-cfg) = «off»; единственный вход = «off: single» (префиксная
// совместимость: читается клиентом словаря как off-класс).
func TestFailoverStatusField_OffPins(t *testing.T) {
	if got := (&Daemon{}).failoverStatusField(); got != "off" {
		t.Fatalf("nil-cfg: failover status = %q, хочу off", got)
	}
	d := &Daemon{cfg: &model.Config{}}
	if got := d.failoverStatusField(); got != "off" {
		t.Fatalf("len(EntryFailover)==0: failover status = %q, хочу off", got)
	}
	d.cfg.Tun.EntryFailover = []string{"203.0.113.20"}
	if got := d.failoverStatusField(); got != "off: single" {
		t.Fatalf("один вход: failover status = %q, хочу off: single", got)
	}
}

// ---- п.5: warn-once ключи genfail/bridge-host = класс причины ----

// TestTunTick_GenFailWarnPerCause — смена ПРИЧИНЫ отказа генерации внутри
// эпизода логируется заново; повтор той же причины молчит; успех гасит ВСЕ
// причины (prefix-clear) — прежняя причина после успеха логируется заново.
func TestTunTick_GenFailWarnPerCause(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	d, logs, _ := tunTickDriver(t, cfgFile)
	failWith := func(err error) {
		ruleSetDiskProbe = func(string) (int64, error) { return 0, err }
	}
	t.Cleanup(func() { ruleSetDiskProbe = prodRuleSetDiskProbe })

	// причина A: пропажа .srs
	failWith(os.ErrNotExist)
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 1 {
		t.Fatalf("причина A: строк %d, хочу 1: %v", c, logs.lines)
	}
	// та же причина — молчит
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 1 {
		t.Fatalf("повтор причины A не молчит (%d): %v", c, logs.lines)
	}
	// причина B: другой отказ — логируется ЗАНОВО (ключ = класс причины)
	failWith(os.ErrPermission)
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 2 {
		t.Fatalf("смена причины не отлогирована (%d, хочу 2): %v", c, logs.lines)
	}
	// успех гасит оба ключа: повтор причины A после успеха — снова громкий.
	// «Успех» = герметичная tmp-фикстура (прод-проба зависела бы от хоста:
	// /opt/etc/sing-box/rulesets есть только на dev-боксе — verify-гейт
	// поезда v1.18.2, GWS-под)
	stubRuleSetDiskFixture(t)
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 2 {
		t.Fatalf("успех должен молчать (%d): %v", c, logs.lines)
	}
	failWith(os.ErrNotExist)
	d.tunTick(logs.add)
	if c := logs.count("генерация конфига не удалась"); c != 3 {
		t.Fatalf("причина A после успеха не пере-вооружена (%d, хочу 3) — prefix-clear сломан: %v", c, logs.lines)
	}
}

// TestTunTick_BridgeHostWarnPerCause — смена невалидного host (не-литерал →
// loopback) логируется дважды, повтор — молчит, валидация гасит семейство.
func TestTunTick_BridgeHostWarnPerCause(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // финальная «успешная» фаза доходит до генерации — диск герметичен
	d, logs, _ := tunTickDriver(t, cfgFile)

	d.cfg.Host = "not-an-ip" // причина A: не IPv4-литерал
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 1 {
		t.Fatalf("причина A: строк %d, хочу 1: %v", c, logs.lines)
	}
	d.cfg.Host = "127.0.0.1" // причина B: loopback (ndm error[22544486])
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 2 {
		t.Fatalf("смена причины не отлогирована (%d, хочу 2): %v", c, logs.lines)
	}
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 2 {
		t.Fatalf("повтор причины B не молчит (%d): %v", c, logs.lines)
	}
	d.cfg.Host = testBridgeHost // валидный host: семейство погашено
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 2 {
		t.Fatalf("успех должен молчать (%d): %v", c, logs.lines)
	}
	d.cfg.Host = "not-an-ip" // причина A после успеха — пере-вооружена
	d.tunTick(logs.add)
	if c := logs.count("не разрешён из декларации"); c != 3 {
		t.Fatalf("причина A после успеха не пере-вооружена (%d, хочу 3): %v", c, logs.lines)
	}
}

// ---- п.7: dns-defer clear (re-arm после полной перегенерации) ----

// TestTunTick_DnsDeferReArmAfterApply — dns-only-дефер → полная перегенерация
// (дрейф матрицы) → повторный dns-only-дефер логируется ЗАНОВО (ключ прежде
// не очищался вовсе — второй дефер уходил молча).
func TestTunTick_DnsDeferReArmAfterApply(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgFile, skel, 0600); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // полные генерации тиков 1/3/4 требуют .srs — диск герметичен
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
	base, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}

	// тик 2: два здоровых легаси-апстрима — diff ТОЛЬКО dns-блоком → дефер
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
	if onDisk, err := os.ReadFile(cfgFile); err != nil || string(onDisk) != string(base) {
		t.Fatal("дефер не должен писать конфиг")
	}

	// тик 3: содержательный дрейф (mtu) — полная перегенерация, дефер
	// разрешён (ключ погашен), dns-блок уезжает в составе apply
	d.cfg.Tun.MTU = tunMTU + 100
	d.tunTick(logs.add)
	if checks() != 2 {
		t.Fatalf("полная перегенерация: check-проб %d, хочу 2", checks())
	}
	if c := logs.count("изменился ТОЛЬКО dns-блок"); c != 1 {
		t.Fatalf("полная перегенерация не должна логировать дефер (%d): %v", c, logs.lines)
	}
	applied, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(applied), `"mtu": `+fmt.Sprint(tunMTU+100)) {
		t.Fatalf("полная перегенерация не доехала (mtu): %s", applied)
	}
	if !strings.Contains(string(applied), "kgate-up-0") {
		t.Fatalf("dns-блок не уехал с полной перегенерацией: %s", applied)
	}

	// тик 4: откат mtu — снова полная перегенерация (конфиг с dns уже на диске)
	d.cfg.Tun.MTU = 0
	d.tunTick(logs.add)
	if checks() != 3 {
		t.Fatalf("откат mtu: check-проб %d, хочу 3", checks())
	}

	// тик 5: один апстрим деградировал — dns-only diff СНОВА (dns-блок на
	// диске несёт двух апстримов, генерат — одного) → дефер логируется
	// ЗАНОВО (re-arm применением)
	m.probeFn = func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
		if up.Server == "9.9.9.9" {
			return 0, errors.New("down")
		}
		return 15 * time.Millisecond, nil
	}
	m.round()
	d.tunTick(logs.add)
	if c := logs.count("изменился ТОЛЬКО dns-блок"); c != 2 {
		t.Fatalf("повторный dns-only-дефер не отлогирован (%d, хочу 2) — clear применением сломан: %v", c, logs.lines)
	}
	if checks() != 3 {
		t.Fatalf("повторный дефер не должен рестартовать движок: check-проб %d", checks())
	}
}

// ---- п.10 QA: декларационный порядок сквозь resolveTunSegments ----

// hotspotTwoSegRender — ndm-рендер двух сегментов: Bridge0/Home (декларация
// первая), Bridge1/Guests; host'ы после сегментов.
const hotspotTwoSegRender = `          interface: Bridge0
             description: "Home"
                  active: yes

          interface: Bridge1
             description: "Guests"
                  active: yes

              hostname: "pc"
                   mac: aa:bb:cc:dd:ee:01
                    ip: 192.168.1.50
                 policy: VPN
                  active: yes
`

const subnetBridge0Render = `2: Bridge0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.168.1.1/24 brd 192.168.1.255 scope global Bridge0
    inet6 fd72:1a2b:c3d4::1/64 scope global
`

const subnetBridge1Render = `4: Bridge1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.168.9.1/24 brd 192.168.9.255 scope global Bridge1
    inet6 fd72:1a2b:c3d5::1/64 scope global
`

// TestResolveTunSegments_DeclarationOrderFeedsRelayGranule — путь
// «yaml → resolveTunSegments → segs[0] → build» обязан сохранять
// декларационный порядок: relay-гранула наследует политику ПЕРВОГО
// ЗАДЕКЛАРИРОВАННОГО сегмента (Home), не первого по сортировке имён
// (Guests выиграл бы алфавитную сортировку — рефактор резолвера на
// map-итерацию молча перевернул бы владельца relay-политики).
func TestResolveTunSegments_DeclarationOrderFeedsRelayGranule(t *testing.T) {
	cfg := &model.Config{}
	// декларация [Home, Guests]; сортировка имён дала бы [Guests, Home]
	cfg.Tun.Segments = []string{"Home", "Guests"}
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{
		"Home":   {Policy: policy.PolicyVPN, RU: model.RUTunnel}, // политика владельца relay — tunnel
		"Guests": {Policy: policy.PolicyVPN, RU: model.RUDirect}, // по сортировке досталась бы relay
	}
	d := &Daemon{cfg: cfg}
	d.ndmcFn = func(cmd string) string {
		if cmd == policy.ShowHotspotCmd {
			return hotspotTwoSegRender
		}
		return ""
	}
	d.subnetRunFn = func(script string) string {
		if strings.HasPrefix(script, ipBinFor()+" addr show dev Bridge0") {
			return subnetBridge0Render
		}
		if strings.HasPrefix(script, ipBinFor()+" addr show dev Bridge1") {
			return subnetBridge1Render
		}
		return "ERR(mock-ip): " + script
	}

	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotTwoSegRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("предупреждений быть не должно: %v", warns)
	}
	if len(segs) != 2 {
		t.Fatalf("сегментов: %d, хочу 2", len(segs))
	}
	if segs[0].Name != "Home" || segs[1].Name != "Guests" {
		t.Fatalf("порядок резолва %v, хочу [Home Guests] (декларация, не сортировка имён)", []string{segs[0].Name, segs[1].Name})
	}
	if segs[0].RU != model.RUTunnel || segs[1].RU != model.RUDirect {
		t.Fatalf("оси RU перепутаны: Home=%q Guests=%q", segs[0].RU, segs[1].RU)
	}

	// сквозная генерация: relay-гранула несёт политику Home (tunnel),
	// не Guests (direct)
	out, err := buildTunSingBoxConfig(testSkeleton(t), segs, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	var relay []tunRule
	for _, r := range v.Route.Rules {
		if isRelayRule(r) {
			relay = append(relay, r)
		}
	}
	if len(relay) == 0 {
		t.Fatalf("relay-гранула не построена:\n%s", out)
	}
	for _, r := range relay {
		if r.Outbound != "hy2-out" {
			t.Errorf("relay-правило ушло в %q — владелец политики обязан быть ПЕРВЫЙ декларированный сегмент (Home=tunnel), не отсортированный (Guests=direct): %+v", r.Outbound, r)
		}
	}
	firstSrc := ruleIndex(v, func(r tunRule) bool { return len(r.SourceIPCIDR) > 0 && r.SourceIPCIDR[0] == relayLoopbackCIDR })
	if firstSrc < 0 || !isRelayRule(v.Route.Rules[firstSrc]) {
		t.Errorf("выделенная relay-гранула не в матрице или не головная среди source-правил (idx %d):\n%s", firstSrc, out)
	}
	// подсеть Guests присутствует собственной гранулой (данные не потеряны)
	if ruleIndex(v, func(r tunRule) bool { return isSegmentRule(r, "192.168.9.0/24") }) < 0 {
		t.Errorf("подсеть Guests 192.168.9.0/24 не попала в матрицу:\n%s", out)
	}
	// и idempotent-барьер: JSON рендер валиден
	if json.Unmarshal(out, &map[string]any{}) != nil {
		t.Fatal("генерат не JSON")
	}
}

// ---- п.11 QA: env-gated golden «≥2 сегмента + detour» ----

// TestGoldenConfig_TwoSegmentDetourMatrix_RealSingBoxCheck — sibling
// DetourMatrix под тем же env-гейтом KGATE_SINGBOX_BIN: двухсегментная
// матрица (выделенная relay-гранула + две сегментные) валинда для реального
// sing-box ОДНОВРЕМЕННО с dns-in-мостом (форма «≥2 сегмента + detour» прежде
// золотой пробой не покрывалась).
func TestGoldenConfig_TwoSegmentDetourMatrix_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	guests := tunSegmentInput{
		Name: "Guests", Iface: "Bridge1",
		CIDR4s: []string{"192.168.9.0/24"},
		IPv6:   "tunnel", Protocols: "all", Split: "geo", RU: model.RUTunnel,
	}
	out, err := buildTunSingBoxConfigFull(testSkeleton(t), []tunSegmentInput{baseSeg(), guests}, detourUps(), tunMTU, testBridgeHost)
	if err != nil {
		t.Fatalf("генерация 2 сегмента + detour: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}
	check := sh(shQuote(bin) + " check -c " + shQuote(path))
	if strings.HasPrefix(check, "ERR(") {
		t.Fatalf("двухсегментная detour-матрица отвергнута sing-box check: %s", check)
	}
}
