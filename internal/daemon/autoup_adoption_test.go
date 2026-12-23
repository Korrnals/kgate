package daemon

// v1.19.0-батч п.6: adoption autoup vs веб-тумблер (протокол архкома
// acf5144d, дизайн PA b587fe0d, приёмка AL 6900aa43 M6.1/M6.2).
// Полевой прецедент: 78e4b99/rc2 (660ce828) — после бута движок жив,
// ndm отвергает подъём Proxy0, супервизор через 90с ложно принимает это
// за «оператор щёлкнул тумблер», переписывает intent=down — вечный down
// до ручного toggle. Механика фикса: маркер autoup-failed{reason,ts},
// proxyUpSeen-условие adoption, лестница 1/2/5/10/20м с re-check intent
// перед каждым шагом, потолок — тишина + статус failed(reason, ts) без
// переворота intent. Все паузы — сеамы (autoupLadder / bootAutoupRetryPause);
// реальных минут нет.

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// (а)+(в)+(г) полного цикла: wedge-boot (intent up, ndm не даёт up,
// attempts исчерпаны) → маркер → ровно 5 шагов лестницы с re-check →
// failed-статус, intent не тронут, adoption остаёт заблокированным.
func TestAutoup_WedgeBoot_MarkerLadderFailedStatus(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	fake.failOn["interface Proxy0 up"] = true
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	joined := strings.Join(lines, "\n")

	// лестница: ровно len(autoupLadder)=5 шагов поверх bounded-цикла, не шторм
	if got := upVerbs(fake); got != bootAutoupAttempts+5 {
		t.Fatalf("вербов up %d, want %d (3 цикла + 5 лестницы)", got, bootAutoupAttempts+5)
	}
	steps := 0
	for _, l := range lines {
		if strings.Contains(l, "лестницы отклонён ndm") {
			steps++
		}
	}
	if steps != 5 {
		t.Fatalf("шагов лестницы %d, want ровно 5: %v", steps, lines)
	}
	// M6.1: маркер {reason,ts} пишется сразу после исчерпания attempts
	body, err := os.ReadFile(d.autoupMarkerFile())
	if err != nil {
		t.Fatalf("маркер autoup-failed не записан: %v", err)
	}
	if !strings.Contains(string(body), "reason=ndm-rejected") || !strings.Contains(string(body), "ts=") {
		t.Fatalf("маркер обязан нести reason и ts: %q", body)
	}
	// потолок: честный статус failed(reason, ts); remedy ручной
	field := d.autoupStatusField()
	if !strings.HasPrefix(field, "failed(ndm-rejected,") || !strings.HasSuffix(field, ")") {
		t.Fatalf("статус-поле = %q, want failed(ndm-rejected,<ts>)", field)
	}
	if !strings.Contains(joined, "remedy: kgate toggle on") || !strings.Contains(joined, "исчерпана") {
		t.Fatalf("финальная громкая строка с remedy не найдена: %v", lines)
	}
	// ceiling-инвариант: intent НЕ переворачивается, never-up не снят
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("лестница не имеет права трогать intent: %q", b)
	}
	if d.proxyUpSeen.Load() {
		t.Fatal("up не наблюдался — proxyUpSeen обязан остаться false (adoption-блок жив)")
	}
}

// (в) re-check перед каждым шагом: off-клик посреди лестницы останавливает
// её мгновенно (явное kgate-действие), маркер снимается, failed-вердикт
// НЕ пишется — история autoup закрыта оператором.
func TestAutoup_OffClickMidLadder_StopsImmediately(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	fake.failOn["interface Proxy0 up"] = true
	base := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := base(cmd)
		// off-клик сразу после провала первого шага лестницы
		if cmd == "interface Proxy0 up" && upVerbs(fake) == bootAutoupAttempts+1 {
			if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != bootAutoupAttempts+1 {
		t.Fatalf("вербов up %d, want %d (лестница обязана прерваться на шаге 2)",
			got, bootAutoupAttempts+1)
	}
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("явный off обязан снять маркер (err=%v)", err)
	}
	if f := d.autoupStatusField(); f != "" {
		t.Fatalf("off-клик: поле autoup гасится (оператор, не отказ), got %q", f)
	}
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent off-клика затёрт: %q", b)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "off-клик уважён мгновенно") {
		t.Fatalf("лог обязан назвать причину остановки: %v", lines)
	}
}

// лестница доводит подъём: маркер (записан после attempts) снимается,
// статус ok, proxyUpSeen включается — следующие down-переходы различимы.
func TestAutoup_LadderSuccess_MarkerClearedOk(t *testing.T) {
	d, fake, done := autoupDaemon(t, nil)
	defer done()
	d.waitPortFn = func(string, time.Duration) bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	base := d.ndmcFn
	d.ndmcFn = func(cmd string) string {
		out := base(cmd) // верб ВСЕГДА записывается в журнал fake
		if cmd == "interface Proxy0 up" && upVerbs(fake) < bootAutoupAttempts+2 {
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]" // 3 цикла + шаг 1 лестницы
		}
		return out // шаг 2 лестницы успешен
	}
	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })
	if got := upVerbs(fake); got != bootAutoupAttempts+2 {
		t.Fatalf("вербов up %d, want %d", got, bootAutoupAttempts+2)
	}
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("успешный up обязан снять маркер (err=%v)", err)
	}
	if f := d.autoupStatusField(); f != "ok" {
		t.Fatalf("поле autoup = %q, want ok", f)
	}
	if !d.proxyUpSeen.Load() {
		t.Fatal("proxyUpSeen не выставлен после подъёма — adoption-ветка останется заблокированной")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "поднят на шаге 2/5") {
		t.Fatalf("нет строки успеха лестницы: %v", lines)
	}
}

// (б) never-up окно: движок жив >90с, Proxy0 down, intent=up — НЕ adoption.
// Intent не тронут, вербов подъёма нет (бюджет ретраев у лестницы),
// предупреждение log-once (тик 15с не строчит).
func TestFlapSelfHeal_NeverUp_DownNotAdopted(t *testing.T) {
	d, fake := policyTestDaemon(t)
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	d.singboxAliveFn = func() bool { return true }
	fake.responses["show interface Proxy0"] = "state: down"
	if err := os.WriteFile(d.intentPath, []byte("up\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("never-up down переписан adoption как intent=down: %q — ложная атрибуция оператору (78e4b99)", b)
	}
	for _, c := range fake.cmds {
		if c == "interface Proxy0 up" {
			t.Fatalf("supervisor должен молчать (бюджет ретраев у лестницы): %v", fake.cmds)
		}
	}
	warns := 0
	for _, l := range logs {
		if strings.Contains(l, "заблокировано") {
			warns++
		}
	}
	if warns != 1 {
		t.Fatalf("never-up предупреждение должно быть log-once, повторено %d раз: %v", warns, logs)
	}
}

// M6.2 regression-пин: наблюдавшийся up (proxyUpSeen=true) + явный
// intent=down → супервизор НЕ хилит и НЕ трогает туннель (0 вербов) —
// ручной off переживает тики.
func TestFlapSelfHeal_ProxyUpSeen_ManualDownNotHealed(t *testing.T) {
	d, fake := policyTestDaemon(t)
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	d.singboxAliveFn = func() bool { return true }
	d.proxyUpSeen.Store(true)
	fake.responses["show interface Proxy0"] = "state: down"
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d.flapSelfHeal(func(string) {})
	for _, c := range fake.cmds {
		if c == "interface Proxy0 up" {
			t.Fatalf("автоheal поверх ручного down (M6.2 = 0 случаев): %v", fake.cmds)
		}
	}
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent оператора изменён: %q", b)
	}
}

// переход up→down после наблюдения up: маркер снят самим наблюдением,
// adoption легитимен (дискриминатор M6.2: operator-кейс различим).
func TestFlapSelfHeal_UpSeenThenDown_MarkerCleared_AdoptionActive(t *testing.T) {
	d, fake := policyTestDaemon(t)
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	d.singboxAliveFn = func() bool { return true }
	if err := os.WriteFile(d.autoupMarkerFile(), []byte("reason=ndm-rejected ts=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.intentPath, []byte("up\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.responses["show interface Proxy0"] = "state: up"
	d.flapSelfHeal(func(string) {})
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("наблюдение up обязано снять маркер (err=%v)", err)
	}
	if f := d.autoupStatusField(); f != "ok" {
		t.Fatalf("поле autoup = %q, want ok", f)
	}
	fake.responses["show interface Proxy0"] = "state: down"
	d.flapSelfHeal(func(string) {})
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("up→down после наблюдавшегося up должен приниматься adoption: %q", b)
	}
	for _, c := range fake.cmds {
		if c == "interface Proxy0 up" {
			t.Fatalf("принятый операторский down ре-райзнут: %v", fake.cmds)
		}
	}
}

// regression-пин: kgate toggle off (прод-хендлер) мгновенно уважается —
// маркер снят, поле погашено, ближайший тик не поднимает вопреки intent.
func TestToggleHandler_Off_ClearsAutoupMarkerAndHeld(t *testing.T) {
	d, fake := testDaemon(t, "1.1.1.1", "hysteria2/cdn.example")
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	if err := os.WriteFile(d.autoupMarkerFile(), []byte("reason=ndm-rejected ts=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d.setAutoupPending()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"off"}`))
	rec := httptest.NewRecorder()
	d.toggleHandler()(rec, req)
	if rec.Code != 200 {
		t.Fatalf("code = %d, body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(d.autoupMarkerFile()); !os.IsNotExist(err) {
		t.Fatalf("явный toggle off обязан снять маркер немедленно (err=%v)", err)
	}
	if f := d.autoupStatusField(); f != "" {
		t.Fatalf("после operator off поле autoup гасится (кроме ранее достигнутого ok), got %q", f)
	}
	d.singboxAliveFn = func() bool { return true }
	fake.responses = map[string]string{"show interface Proxy0": "        state: down"}
	fake.cmds = nil
	d.flapSelfHeal(func(string) {})
	for _, c := range fake.cmds {
		if c == "interface Proxy0 up" {
			t.Fatalf("flapSelfHeal поднял туннель вопреки свежему toggle off: %v", fake.cmds)
		}
	}
}

// (г) аддитивность статус-поля: при непопускающемся autoup JSON байт-в-байт
// прежний (omitempty); failed-значение появляется ПОСЛЕДНИМ ключом, порядок
// прежних полей не тронут (клиенты ≤1.18.11).
func TestStatus_AutoUp_Additive(t *testing.T) {
	d := statusTestDaemon(t)
	if j := statusJSON(t, d); strings.Contains(j, `"autoup"`) {
		t.Fatalf("без запущенного autoup ключа быть не должно (аддитивность): %s", j)
	}
	ts := time.Unix(1766000000, 0).UTC()
	d.setAutoupFailed("ndm-rejected", ts)
	j := statusJSON(t, d)
	want := `"autoup":"failed(ndm-rejected,` + ts.Format(time.RFC3339) + `)"`
	if !strings.Contains(j, want) {
		t.Fatalf("в статусе нет %q: %s", want, j)
	}
	if !strings.Contains(j, `"memory_limit":`) {
		t.Fatal("прежние поля обязаны остаться")
	}
	if strings.Index(j, `"memory_limit"`) > strings.Index(j, `"autoup"`) {
		t.Fatalf("новое поле должно идти последним (порядок = совместимость): %s", j)
	}
}
