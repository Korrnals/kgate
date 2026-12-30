package daemon

// Каскад волна-4, микро-раунд: advisory-семантика фейловера (blocked по
// причинам, notinlist re-arm, traversal-ветка dot-барьера), канон ndm-чарсета
// (делегация ndmSegTokenOK) и точный key-set panel-статуса.

import (
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// ---- волна-4 design: blocked-WARN ключуется по ПРИЧИНЕ ----

// TestEntryFailover_BlockedKeyPerCause — переход zero-кандидатов →
// multi-кандидатов БЕЗ успешного резолва между ними — два разных эпизода:
// каждая причина логируется заново (до волна-4 общий ключ «blocked» молчал
// на второй причине). Успешный резолв (канон вернулся) гасит ОБЕ причины —
// возврат в blocked после успеха логируется снова (счётчик 2 у no-cands).
func TestEntryFailover_BlockedKeyPerCause(t *testing.T) {
	const zero = `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	// волна-Е E5: blocked — за ИСТИННОЙ неоднозначностью (два hy2-участника
	// селектора); final на различимом кандидате теперь детеминированный ремап.
	const multi = `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20"},{"type":"hysteria2","tag":"sub-b","server":"198.51.100.10"},{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","sub-b"]}],"route":{"final":"sub-proxy"}}`
	const canon = `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	d, h := entryFODriverConfig(t, zero, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })

	// эпизод 1: ноль кандидатов — причина no-cands
	h.step(d)
	if c := h.logs.count("нет ни outbound"); c != 1 {
		t.Fatalf("blocked:no-cands %d, хочу 1: %v", c, h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("статус = %q, хочу blocked: …", st)
	}

	// эпизод 2: конфиг стал multi — БЕЗ успеха между ними причина multi
	// логируется ЗАНОВО (до волна-4 общий «blocked» молчал бы)
	if err := os.WriteFile(h.cfgPath, []byte(multi), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("кандидатов с server несколько"); c != 1 {
		t.Fatalf("blocked:multi-cands %d, хочу 1 на переходе zero→multi: %v", c, h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("статус = %q, хочу blocked: … (multi)", st)
	}

	// успех: канон вернулся — ОБЕ причины погашены
	if err := os.WriteFile(h.cfgPath, []byte(canon), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("после возврата канона статус = %q, хочу %q", st, entryProbeOutbound)
	}

	// повторный zero-cands после успеха — no-cands логируется ЗАНОВО (ключ
	// был погашен успехом, не lifetime-once)
	if err := os.WriteFile(h.cfgPath, []byte(zero), 0600); err != nil {
		t.Fatal(err)
	}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("нет ни outbound"); c != 2 {
		t.Fatalf("повторный blocked:no-cands %d, хочу 2 (ключ погашен успехом): %v", c, h.logs.lines)
	}
}

// ---- волна-4 design: notinlist advisory пере-вооружается возвратом в список ----

// TestEntryFailover_NotInListReArm — cur вернулся в tun.entry_failover
// (pos>=0) — ключ «notinlist:<cur>» гасится: повторный эпизод ТОГО ЖЕ
// server (вышел из декларации → вернулся → снова вышел) логируется заново
// (счётчик 2). До волна-4 ключ был lifetime-once на значение.
func TestEntryFailover_NotInListReArm(t *testing.T) {
	d, h := entryFODriver(t, "198.51.100.7", "cdn.srwx.app", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })

	// эпизод 1: текущий server 198.51.100.7 вне списка
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover"); c != 1 {
		t.Fatalf("notinlist-WARN %d, хочу 1: %v", c, h.logs.lines)
	}

	// возврат в список: декларация поправлена — cur=198.51.100.7 на pos>=0,
	// ключ гасится (сам возврат WARN не логирует)
	d.cfg.Tun.EntryFailover = []string{"cdn.srwx.app", "198.51.100.7", "198.51.100.10"}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover"); c != 1 {
		t.Fatalf("возврат в список не должен логировать notinlist (%d): %v", c, h.logs.lines)
	}

	// эпизод 2: тот же server снова вне списка — WARN ЗАНОВО
	d.cfg.Tun.EntryFailover = []string{"cdn.srwx.app", "198.51.100.10"}
	h.advance(d, time.Minute)
	h.step(d)
	if c := h.logs.count("вне tun.entry_failover"); c != 2 {
		t.Fatalf("повторный notinlist-WARN %d, хочу 2 (ключ погашен возвратом в список): %v", c, h.logs.lines)
	}
}

// ---- волна-4 security: traversal-ветка dot-барьера probeDelayURL ----

// TestProbeDelayURL_TraversalSlashBarrier — тег, чья %-декодированная форма
// содержит «/» («..%2Fx» → «../x»), не отправляется: декодирующий посредник
// расщепляет ОДИН URL-сегмент в несколько — выход из /proxies на чужой роут
// (traversal). Локальный infra-отказ без HTTP-вызова. Дважды-экранированные
// литералы («%252e%252e», «%252f» — декодируются в «%2e%2e»/«%2f», не в
// точку/слэш) остаются легитимными — пин волны-3 цел.
func TestProbeDelayURL_TraversalSlashBarrier(t *testing.T) {
	const ep = "http://127.0.0.1:9090"
	for _, tag := range []string{"..%2Fx", ".%2Fx", "a%2Fb", "a/b"} {
		u, reason := probeDelayURL(ep, tag)
		if u != "" || reason == "" {
			t.Fatalf("тег %q прошёл traversal-барьер: url=%q reason=%q", tag, u, reason)
		}
	}
	// дважды-экранированный слэш — литерал «%2f» в теге, декодируется в
	// текст «%2f», не в «/»: легитимен, отправляется в %25-форме
	u, reason := probeDelayURL(ep, "a%252fb")
	if u == "" || reason != "" {
		t.Fatalf("литеральный тег a%%252fb отвергнут: url=%q reason=%q", u, reason)
	}
	if !strings.Contains(u, "%25252f") {
		t.Fatalf("неожиданная форма URL для дважды-экранированного слэша: %q", u)
	}
}

// ---- волна-4 QA (г): делегация ndmSegTokenOK канону ----

// TestNdmSegTokenOK_DelegatesToCanon — rollback-барьер сегмента демона
// делегирован model.NdmVerbTokenOK (волна-3); до волна-4 делегирование не
// было запинено — ре-инлайн собственной копии чарсета сломал бы twin-дисциплину
// незамеченным. Векторы: валидный токен, sh-живой, пустой, «a\rb» (волна-5
// QA: исторический дрейф-класс — управляющий символ внутри токена).
func TestNdmSegTokenOK_DelegatesToCanon(t *testing.T) {
	for _, s := range []string{"Home", "a;reboot", "", "a\rb"} {
		if ndmSegTokenOK(s) != model.NdmVerbTokenOK(s) {
			t.Fatalf("ndmSegTokenOK(%q) = %v, канон model.NdmVerbTokenOK = %v — делегация нарушена", s, ndmSegTokenOK(s), model.NdmVerbTokenOK(s))
		}
	}
}

// ---- волна-4 docs: точный key-set JSON статуса панели ----

// TestPanel_StatusJSONKeySet — payload statusHandler несёт РОВНО запиненный
// набор ключей карты (singbox/relay/proxy0/version/mode/uptime/exit_ip/
// failover/ru_mode + dns_state c v1.19.0). До волна-4 docs/admin/panel.md
// перечислял несуществующие ключи tun/kill_switch/aaaa — дрейф карты теперь
// ломает тест (dns_chain в наборе нет: фикстура unmanaged, ключ omit).
func TestPanel_StatusJSONKeySet(t *testing.T) {
	d := newPanelTestDaemon(t)
	srv := newPanelServer(d)
	rec := panelLogin(srv, "test-pw")
	var tok string
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			tok = c.Value
		}
	}
	if tok == "" {
		t.Fatal("login не выдал cookie-сессию")
	}
	rec = panelGet(srv, "/kgate/api/status", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, хочу 200 (%s)", rec.Code, rec.Body.String())
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("payload не JSON-карта: %v", err)
	}
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	// v1.19.0 (task:dns-dwell-v1190): +dns_state (первичная строка dns
	// машины); dns_chain — только при данных (unmanaged-легаси его не несёт:
	// omit, паритет с omitempty mTLS-эндпоинта).
	want := []string{"dns_state", "exit_ip", "failover", "mode", "proxy0", "relay", "ru_mode", "singbox", "uptime", "version"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("key-set статуса панели дрейфует:\n got  %v\n want %v", got, want)
	}
}
