package deploy

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// Fixture running-config: живая поверхность KeeneticOS 4.x — сегментные
// привязки `policy <ndm-имя> <POL>` внутри `ip hotspot`, device-привязки
// `host <MAC> policy <POL>`, access-policy веб-морды (`policy Bridge1 permit`)
// не должна матчиться как segment-привязка.
const fixtureRunCfg = `ip hotspot
    policy Home VPN
    policy Bridge1 permit
    policy Bridge2 NO-VPN
    host 54:ae:bc:9c:de:bf policy NO-VPN
    host 34:f3:9a:b5:13:19 policy NO-VPN
`
const fixturePolicies = "name: VPN\nname: NO-VPN\n"
const fixtureMAC = "54:ae:bc:9c:de:bf"

func declarated() model.Policies {
	return model.Policies{
		Segments: map[string]string{"Home": "VPN", "Bridge2": "NO-VPN"},
		Devices: []model.DevicePolicy{
			{MAC: "54:AE:BC:9C:DE:BF", Policy: "NO-VPN"},
		},
	}
}

// classifyPlan — тестовый шов полной цепочки S2: снимки → классификация →
// план (та же пара функций, что крутит стадия).
func classifyPlan(d, b, l bindings.Snapshot, baselineKnown bool, rejected map[bindings.Key]string, ipPolicy string) []policyVerb {
	rows := bindings.Classify(bindings.Snapshots{D: d, B: b, L: l, BaselineKnown: baselineKnown}, rejected)
	return buildPolicyPlan(rows, ipPolicy, nil)
}

func verbsCmds(plan []policyVerb) []string {
	out := make([]string, 0, len(plan))
	for _, v := range plan {
		out = append(out, v.cmd)
	}
	return out
}

func containsCmd(cmds []string, want string) bool {
	for _, c := range cmds {
		if c == want {
			return true
		}
	}
	return false
}

// fixtureBaseline — baseline «что kgate само записало»: прошлый успешный
// apply СТАРОЙ декларации (только управляемые ключи; host 34:f3… в fixture
// live написан руками — в baseline не входит, в дельта-тестах он U3 вне плана).
func fixtureBaseline() bindings.Snapshot {
	return bindings.Snapshot{
		bindings.SegmentKey("Home"):    "VPN",
		bindings.SegmentKey("Bridge2"): "NO-VPN",
		bindings.DeviceKey(fixtureMAC): "NO-VPN",
	}
}

// Полное схождение: живое = декларация = baseline — пустой план (no-op при
// повторном apply, ndmc-записей нет; ручная привязка 34:f3… = U3, не верб).
func TestPolicyPlanConvergedIsNoop(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	plan := classifyPlan(d, fixtureBaseline(), bindings.LiveSnapshot(fixtureRunCfg), true, nil, fixturePolicies)
	if len(plan) != 0 {
		t.Fatalf("ожидался пустой план (no-op), получили: %v", verbsCmds(plan))
	}
}

// Декларационная дельта (C1): живое = baseline (kgate сам записал), декларация
// изменилась — ровно один device-верб, MAC нормализован в lower.
func TestPolicyPlanDeviceDelta(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	d[bindings.DeviceKey(fixtureMAC)] = "VPN"
	plan := classifyPlan(d, fixtureBaseline(), bindings.LiveSnapshot(fixtureRunCfg), true, nil, fixturePolicies)
	cmds := verbsCmds(plan)
	if len(cmds) != 1 {
		t.Fatalf("ожидался ровно 1 верб, получили %d: %v", len(cmds), cmds)
	}
	if want := "ip hotspot host " + fixtureMAC + " policy VPN"; cmds[0] != want {
		t.Fatalf("верб = %q, want %q", cmds[0], want)
	}
}

// Декларационная дельта по сегменту: один segment-верб; access-policy
// (`policy Bridge1 permit`) не считается segment-привязкой.
func TestPolicyPlanSegmentDelta(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	d[bindings.SegmentKey("Bridge1")] = "NO-VPN"
	plan := classifyPlan(d, fixtureBaseline(), bindings.LiveSnapshot(fixtureRunCfg), true, nil, fixturePolicies)
	cmds := verbsCmds(plan)
	if len(cmds) != 1 || cmds[0] != "ip hotspot policy Bridge1 NO-VPN" {
		t.Fatalf("ожидался единственный верб для Bridge1, получили: %v", cmds)
	}
}

// Override-дельта сегмента (VPN вместо NO-VPN при живом NO-VPN) — один верб.
func TestPolicyPlanSegmentOverride(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	d[bindings.SegmentKey("Bridge2")] = "VPN"
	plan := classifyPlan(d, fixtureBaseline(), bindings.LiveSnapshot(fixtureRunCfg), true, nil, fixturePolicies)
	if cmds := verbsCmds(plan); len(cmds) != 1 || cmds[0] != "ip hotspot policy Bridge2 VPN" {
		t.Fatalf("ожидался override-верб Bridge2→VPN, получили: %v", cmds)
	}
}

// U1 (руки) в план НЕ попадает: решение оператора, не тихая дельта. Это и
// есть замена старого молчаливого ревертирования.
func TestPolicyPlanManualDriftNotInPlan(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	l := bindings.LiveSnapshot(fixtureRunCfg)
	l[bindings.DeviceKey(fixtureMAC)] = "VPN" // руки перекинули NO-VPN → VPN
	plan := classifyPlan(d, fixtureBaseline(), l, true, nil, fixturePolicies)
	if len(plan) != 0 {
		t.Fatalf("ручной дрейф не должен быть в тихом плане: %v", verbsCmds(plan))
	}
}

// Гарантия существования: на чистом роутере (пустой show ip policy) план
// несёт полные рецепты создания обеих политик + все привязки (свежий деплой
// = C1-строки, тихий apply).
func TestPolicyPlanCreatesMissingPolicies(t *testing.T) {
	plan := classifyPlan(bindings.DeclaredSnapshot(declarated()), bindings.Snapshot{}, bindings.Snapshot{}, true, nil, "")
	cmds := verbsCmds(plan)
	for _, want := range []string{
		"ip policy VPN",
		"ip policy NO-VPN",
		"ip policy VPN permit global Proxy0",
		"ip policy NO-VPN permit global ISP",
		"ip hotspot policy Home VPN",
		"ip hotspot policy Bridge2 NO-VPN",
		"ip hotspot host " + fixtureMAC + " policy NO-VPN",
	} {
		if !containsCmd(cmds, want) {
			t.Fatalf("в плане нет верба %q; план: %v", want, cmds)
		}
	}
}

// Детерминизм: план (рецепты + привязки по отсортированным ключам).
func TestPolicyPlanDeterministicOrder(t *testing.T) {
	d := bindings.DeclaredSnapshot(declarated())
	d[bindings.SegmentKey("Bridge1")] = "VPN"
	d[bindings.SegmentKey("Bridge3")] = "VPN"
	build := func() string {
		return strings.Join(verbsCmds(classifyPlan(d, bindings.Snapshot{}, bindings.Snapshot{}, true, nil, "")), "|")
	}
	a, b := build(), build()
	if a != b {
		t.Fatalf("план недетерминирован:\n%v\n%v", a, b)
	}
	if !strings.HasPrefix(a, "ip policy") {
		t.Fatalf("ожидаем рецепты создания политик первыми: %v", a)
	}
}

// Сентинел "none" — CLI/API-снятие привязки, НЕ ndm-политика: C1-план даёт
// префикс no-форму (полевой контракт parse error[7405602] — значение в
// no-вербе запрещено).
func TestPolicyPlanNoneSegmentNoVerb(t *testing.T) {
	want := model.Policies{
		Segments: map[string]string{"Home": "none", "Bridge2": "NO-VPN"},
		Devices:  []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "none"}},
	}
	d := bindings.DeclaredSnapshot(want)
	b := bindings.LiveSnapshot(fixtureRunCfg)
	plan := classifyPlan(d, bindings.LiveSnapshot(fixtureRunCfg), b, true, nil, fixturePolicies)
	cmds := verbsCmds(plan)
	if !containsCmd(cmds, "no ip hotspot policy Home") {
		t.Errorf("сегмент none: хочу no-форму, план: %v", cmds)
	}
	if !containsCmd(cmds, "no ip hotspot host "+fixtureMAC+" policy") {
		t.Errorf("device none: хочу no-форму, план: %v", cmds)
	}
	for _, c := range cmds {
		if strings.HasSuffix(c, " none") {
			t.Errorf("план содержит value-форму с none (ndm parse error): %q", c)
		}
	}
}

// Парсер segment-привязок: ndm-имя берётся как есть (Home — ndm-имя, не
// «Bridge0», не description «WLAN»; bug 3de63d9e не участвует).
func TestSegmentBindings(t *testing.T) {
	got := policy.ParseSegmentBindings(fixtureRunCfg)
	want := map[string]string{"Home": "VPN", "Bridge2": "NO-VPN"}
	if len(got) != len(want) {
		t.Fatalf("ParseSegmentBindings = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("ParseSegmentBindings[%q] = %q, want %q", k, got[k], v)
		}
	}
}

// Разделение четырёх секций за один ssh-заход (маркеры в порядке).
func TestSplitPolicyState(t *testing.T) {
	out := fmt.Sprintf("rc-body\n%s\npolicy-body\n%s\nbaseline-body\n%s\nresult-body\n",
		showSeparator, baselineSeparator, resultSeparator)
	rc, ip, base, res, err := splitPolicyState(out)
	if err != nil {
		t.Fatalf("splitPolicyState: %v", err)
	}
	if !strings.Contains(rc, "rc-body") || !strings.Contains(ip, "policy-body") ||
		!strings.Contains(base, "baseline-body") || !strings.Contains(res, "result-body") {
		t.Fatalf("splitPolicyState потерял секции: rc=%q ip=%q base=%q res=%q", rc, ip, base, res)
	}
	if _, _, _, _, err := splitPolicyState("no markers here"); err == nil {
		t.Fatal("ожидалась ошибка на выводе без маркеров")
	}
	if _, _, _, _, err := splitPolicyState(resultSeparator + baselineSeparator + showSeparator); err == nil {
		t.Fatal("ожидалась ошибка на перепутанном порядке маркеров")
	}
}

// Полевой кейс 19.12 (живой Ultra): baseline/deploy.result отсутствуют
// (первый деплой / opkg-деплой их не писал) — легитимное состояние. busybox
// cat на отсутствующем файле даёт rc=1, `;`-цепочка чтения умирала целиком и
// readStateRetrying выбрасывал корректный вывод по err!=nil, ретраяс 3×
// впустую. Каждый cat обязан сидеть под `|| true` (guard на чтение файла, не
// хвостовой true: провалы ndmc остаются fail-loud), и цепочка обязана
// заканчиваться guard'ом — rc последнего стейтмента = rc всего захода.
func TestPolicyStateScriptAbsentFilesGuarded(t *testing.T) {
	s := policyStateScript()
	for _, want := range []string{
		"cat " + baselinePath + " 2>/dev/null || true",
		"cat " + resultPath + " 2>/dev/null || true",
		`ndmc -c "show running-config";`,
		`ndmc -c "show ip policy";`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("в policyStateScript нет %q; скрипт:\n%s", want, s)
		}
	}
	if !strings.HasSuffix(s, resultPath+" 2>/dev/null || true") {
		t.Fatalf("цепочка не заканчивается guard'ом — rc отсутствующего deploy.result умирает наверх:\n%s", s)
	}
}

// «Файлы отсутствуют» — не ошибка split: обе файловые секции пусты (между
// маркерами только \n) — baseline/result тримятся в «», контентные секции
// живы (обратная сторона пина TestPolicyStateScriptAbsentFilesGuarded).
func TestSplitPolicyStateAbsentFilesEmptySections(t *testing.T) {
	out := "running-config body\n" + showSeparator + "\nshow ip policy body\n" + baselineSeparator + "\n" + resultSeparator + "\n"
	rc, ip, base, res, err := splitPolicyState(out)
	if err != nil {
		t.Fatalf("пустые baseline/result (файлов нет) не должны быть ошибкой: %v", err)
	}
	if base != "" || res != "" {
		t.Fatalf("пустые секции обязаны триметься в «»: base=%q res=%q", base, res)
	}
	if rc == "" || ip == "" {
		t.Fatalf("контентные секции потеряны: rc=%q ip=%q", rc, ip)
	}
}

// Destroy: скрипт снятия привязок kgate — D∪B (ключ baseline без декларации
// тоже отвязывается: иначе он блокирует `no ip policy`).
func TestPoliciesUnbindScript(t *testing.T) {
	b := bindings.NewBaseline()
	b.Devices["aa:bb:cc:dd:ee:ff"] = "VPN"
	b.Segments["Guest"] = "NO-VPN"
	s := policiesUnbindScript(declarated(), b)
	for _, want := range []string{
		"ndmc -c \"no ip hotspot policy Bridge2\"",
		"ndmc -c \"no ip hotspot policy Home\"",
		"ndmc -c \"no ip hotspot policy Guest\"", // только из baseline
		"ndmc -c \"no ip hotspot host " + fixtureMAC + " policy\"",
		"ndmc -c \"no ip hotspot host aa:bb:cc:dd:ee:ff policy\"", // только из baseline
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("в скрипте нет %q; скрипт:\n%s", want, s)
		}
	}
}

// Destroy-скрипт: токены, не прошедшие ndm-валидацию, в вербы не попадают
// (baseline мог быть испорчен из-под рук — fail-safe против инъекции).
func TestPoliciesUnbindScriptSkipsInvalidTokens(t *testing.T) {
	b := bindings.NewBaseline()
	b.Devices["not-a-mac"] = "VPN"
	b.Segments[`Bad"; rm -rf /`] = "NO-VPN"
	s := policiesUnbindScript(model.Policies{}, b)
	if strings.Contains(s, "not-a-mac") || strings.Contains(s, "rm -rf") {
		t.Fatalf("мусорные токены попали в вербы:\n%s", s)
	}
	if !strings.Contains(s, "declarative bindings unbound") {
		t.Fatalf("маркер окончания скрипта потерян:\n%s", s)
	}
	// громкий skip (каскад волна-2 — та же россыпь, что у dns-билдеров):
	// по echo-строке на каждый отвергнутый токен, не тихо
	if got := strings.Count(s, "UNSAFE-SKIP policies"); got != 2 {
		t.Fatalf("ожидались 2 громкие skip-строки, получил %d:\n%s", got, s)
	}
}

// Пустая декларация: destroy-шаг не ставится вовсе.
func TestPoliciesDeclared(t *testing.T) {
	if policiesDeclared(model.Policies{}) {
		t.Fatal("пустая декларация не должна считаться объявленной")
	}
	if !policiesDeclared(declarated()) {
		t.Fatal("декларация с привязками должна считаться объявленной")
	}
}

// Валидация декларации — table-driven по оскорбившим элементам.
func TestPoliciesValidate(t *testing.T) {
	cases := []struct {
		name    string
		p       model.Policies
		wantErr string // "" = валидно
	}{
		{"valid", declarated(), ""},
		{"bad enum segment", model.Policies{Segments: map[string]string{"Home": "DIRECT"}}, `разрешены VPN|NO-VPN`},
		{"bad enum device", model.Policies{Devices: []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "vpn"}}}, `разрешены VPN|NO-VPN`},
		{"bad mac", model.Policies{Devices: []model.DevicePolicy{{MAC: "nope", Policy: "VPN"}}}, "не похож на MAC"},
		{"empty segment", model.Policies{Segments: map[string]string{"": "VPN"}}, "не ndm-токен"},
		{"quote in segment", model.Policies{Segments: map[string]string{`Home"; rm -rf /`: "VPN"}}, "не ndm-токен"},
		// ревью P3-R1: единый токен-барьер с baseline — имена вне [A-Za-z0-9_-]
		// отвергаются на декларации, а не после записи в baseline
		{"dot in segment", model.Policies{Segments: map[string]string{"Home.wifi": "VPN"}}, "не ndm-токен"},
		{"cyrillic segment", model.Policies{Segments: map[string]string{"Дом": "VPN"}}, "не ndm-токен"},
	}
	for _, c := range cases {
		err := c.p.Validate()
		if c.wantErr == "" {
			if err != nil {
				t.Fatalf("%s: неожиданная ошибка %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Fatalf("%s: err = %v, want содержащий %q", c.name, err, c.wantErr)
		}
	}
	// tun.segments — те же имена сегментов, тот же барьер (ревью P3-R1).
	tun := model.TunConfig{Segments: []string{"Дом"}}
	if err := tun.Validate(); err == nil || !strings.Contains(err.Error(), "не ndm-токен") {
		t.Fatalf("tun: кириллическое имя сегмента принято: %v", err)
	}
}

// sanity: используем policy-константы, чтобы маппинг VPN→«Туннель…» не отвязался
func TestPolicyNameMapping(t *testing.T) {
	if policy.PolicyVPN != "VPN" || policy.PolicyNoVPN != "NO-VPN" {
		t.Fatalf("канонические имена политик изменились: %q / %q — обнови модель и доки", policy.PolicyVPN, policy.PolicyNoVPN)
	}
}

// Truth table 08.11: `\x1b[K` prefixes must not blind split/парсеры —
// иначе план считает всё расходящимся и пере-применяет вербы + лишний save.
func TestSplitPolicyStateStripANSI(t *testing.T) {
	out := "\x1b[Kip hotspot\x1b[K\n\x1b[K    policy Home VPN\x1b[K\n" + showSeparator + "\nname: VPN\n" + baselineSeparator + "\n" + resultSeparator + "\n"
	rc, pol, _, _, err := splitPolicyState(out)
	if err != nil {
		t.Fatalf("splitPolicyState: %v", err)
	}
	if got := policy.ParseSegmentBindings(rc); got["Home"] != "VPN" {
		t.Errorf("ParseSegmentBindings after ANSI strip: %v", got)
	}
	if !strings.Contains(pol, "name: VPN") {
		t.Errorf("ipPolicy: %q", pol)
	}
}

// Вербальная проверка apply-цикла: rc=0 + "error[7405600]" в выводе = FAIL
// (ndmc в tty не возвращает ненулевой код на invalid-вербах).
func TestNdmcVerbFailed(t *testing.T) {
	for _, s := range []string{"error[7405600]: no such command: Bridge0", "system failed [7405602], arg parse"} {
		if !ndmcVerbFailed(s) {
			t.Errorf("ndmcVerbFailed(%q) = false", s)
		}
	}
	if ndmcVerbFailed("Hotspot::Manager: Policy VPN applied to interface Home.") {
		t.Error("успешный вывод матчится как отказ")
	}
}

// Клин-осведомлённый ack (микро-раунд-7, аддендум W8-quality): текст клина
// ndm-core («unable to connect … (N retries)») не содержит error[/system
// failed — прежде обе сигнатуры принимали клин за успех (applied++ зелёная
// строка, save ack, деплой зелёный при ничем не применённых декларациях).
func TestNdmcAckWedgeAware(t *testing.T) {
	wedge := strings.Repeat("[E] unable to connect to /var/run/ndm.core.socket ", 4) + "(101 retries)\n"
	if !ndmcVerbFailed(wedge) {
		t.Error("ndmcVerbFailed пропустил клин-текст ndm-core")
	}
	if !ndmcSaveFailed(wedge) {
		t.Error("ndmcSaveFailed пропустил клин-текст ndm-core (в его тексте нет слова error)")
	}
	if ndmcSaveFailed("no changes required") || ndmcVerbFailed("OK") {
		t.Error("нормальный вывод матчится как клин")
	}
}

// Истинные формы unbind-вербов (truth table 08.11, live router).
func TestPoliciesUnbindScriptTrueForms(t *testing.T) {
	var p model.Policies
	p.Segments = map[string]string{"Home": "VPN"}
	p.Devices = []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF"}}
	got := policiesUnbindScript(p, bindings.NewBaseline())
	for _, want := range []string{
		`ndmc -c "no ip hotspot policy Home"`,
		`ndmc -c "no ip hotspot host 54:ae:bc:9c:de:bf policy"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unbind-скрипт без %q:\n%s", want, got)
		}
	}
}

// Полевой формат `show ip policy` (KeeneticOS 4.x, живой роутер 2026-11-12):
// табличная строка "policy, name = VPN, description = ..." — рецепт создания
// не должен порождаться, когда политика существует.
func TestPolicyObjectRE_TableFormat(t *testing.T) {
	out := "\n           policy, name = VPN, description = Туннель - весь трафик идет через VPN: \n" +
		"           policy, name = NO-VPN, description = Напрямую: \n"
	if !policyObjectRE("VPN").MatchString(out) {
		t.Fatal("VPN не найден в табличном формате show ip policy")
	}
	if !policyObjectRE("NO-VPN").MatchString(out) {
		t.Fatal("NO-VPN не найден в табличном формате show ip policy")
	}
	absent := "policy, name = OTHER, description = x:\n"
	if policyObjectRE("VPN").MatchString(absent) {
		t.Fatal("ложное срабатывание на отсутствующей политике")
	}
}

// PTY-сессии рендерят CRLF; StripANSI обязан снять \r до парсинга.
func TestLiveSnapshot_CRLF(t *testing.T) {
	raw := "ip hotspot\r\n    \x1b[Kpolicy Home VPN\r\n    policy Bridge2 NO-VPN\r\n    host aa:bb:cc:dd:ee:ff policy VPN\r\n"
	clean := policy.StripANSI(raw)
	s := bindings.LiveSnapshot(clean)
	if s[bindings.SegmentKey("Home")] != "VPN" || s[bindings.SegmentKey("Bridge2")] != "NO-VPN" {
		t.Fatalf("CRLF-парсинг сегментов сломан: %v", s)
	}
	if s[bindings.DeviceKey("aa:bb:cc:dd:ee:ff")] != "VPN" {
		t.Fatalf("CRLF-парсинг host-привязок сломан: %v", s)
	}
}

// trimVerbReason: ANSI/переводы строк вычищаются, длина ограничена.
func TestTrimVerbReason(t *testing.T) {
	s := trimVerbReason("\x1b[Kerror[7405602]:  argument\r\nparse   error\n", nil)
	if s != "error[7405602]: argument parse error" {
		t.Fatalf("trimVerbReason = %q", s)
	}
	if got := trimVerbReason("", fmt.Errorf("dial failed")); !strings.Contains(got, "ssh: dial failed") {
		t.Fatalf("ssh-ошибка потеряна: %q", got)
	}
	if got := trimVerbReason("", nil); got == "" {
		t.Fatal("пустая причина недопустима — K1 без объяснения")
	}
	long := strings.Repeat("x", 300)
	if got := trimVerbReason(long, nil); len(got) != 160 {
		t.Fatalf("длинная причина не обрезана: %d", len(got))
	}
	// rune-safe обрезка (ревью P3-6): кириллица (2 байта/руна) не рвётся
	// посередине — результат валидный UTF-8 ровно из 160 рун с хвостом "..."
	cyr := strings.Repeat("х", 300) // 600 байт, 300 рун
	got := trimVerbReason(cyr, nil)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != verbReasonLimit || !strings.HasSuffix(got, "...") {
		t.Fatalf("рун-обрезка сломана: рун %d, валидный UTF-8: %v, хвост %q",
			utf8.RuneCountInString(got), utf8.ValidString(got), tail(got, 5))
	}
}

// tail — последние n рун строки (сообщение об ошибке теста).
func tail(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}
