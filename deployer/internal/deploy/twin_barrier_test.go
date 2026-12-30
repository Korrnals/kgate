package deploy

// Каскад волна-3, дрейф-класс: барьеры unbind-вербов сведены к каноническим
// обёрткам model (DNSFqdnOK / NdmVerbTokenOK). История: до волны-3 deploy
// нёс байт-близнецы (локальные dnsFqdnRE/ndmVerbTokenOK) с дисциплиной
// «чинить ОБА в одном коммите» — теперь вердикты пинятся МЕХАНИЧЕСКИ:
// общая таблица векторов (evil/valid), model-обёртка и deploy-барьер
// (билдеры unbind-скриптов) обязаны совпасть на КАЖДОМ векторе.

import (
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// TestTwinBarriers_ModelVsDeploy — на общем векторе:
//   - fqdn: model.DNSFqdnOK(f) == (dnsUnbindScript рендерит no-верб, а не
//     UNSAFE-SKIP);
//   - токен: model.NdmVerbTokenOK(s) == (dnsUpstreamsUnbindScript рендерит
//     no-верб, а не UNSAFE-SKIP).
//
// Расхождение вердиктов (или утечка evil-токена в скрипт) ломает тест —
// кто бы ни изменил барьер, он меняется в одном месте (model) и таблица
// видит это сразу.
func TestTwinBarriers_ModelVsDeploy(t *testing.T) {
	fqdns := []struct {
		f     string
		valid bool
	}{
		{"good.abyss.lab", true},
		{"a.b", true},
		{"x-1.y-2.zone", true},
		{"", false},
		{"UPPER.Abyss.LAB", false}, // lowercase-only
		{"-lead.abyss.lab", false}, // дефис по краю метки
		{"trail-.lab", false},      // дефис по краю метки
		{"a..b", false},            // пустая метка
		{"a.b.", false},            // хвостовая точка
		{"sp ace.abyss.lab", false},
		{"$(touch /tmp/pwn)", false},
		{"x`reboot`y", false},
		{"evil';drop", false},
		{"q$var", false},
		{"a<b>c.lab", false},
		// QA волна-4 (б): single-label, underscore, digit-first-позитив,
		// %-форма
		{"localhost", false}, // single-label: беллист требует ≥2 метки
		{"a_b.lab", false},   // underscore вне [a-z0-9-]
		{"0a.lab", true},     // цифра первой метки — валидная форма
		{"a%2e.lab", false},  // %-кодировка точки — не доменная форма
		// Круг 13 C17: punycode-метка легальна charset'ом, потолок длины
		// 253 (единый источник DNSFqdnOK), ведущая точка/IPv6-литерал — reject.
		{"xn--80ak6aa92e.com", true},               // IDN в punycode — штатная метка
		{".leading.lab", false},                    // ведущая точка (пустая первая метка)
		{"::1", false},                             // IPv6-литерал — не fqdn
		{strings.Repeat("a", 250) + ".lab", false}, // 254 > 253 — потолок C17
		{strings.Repeat("a", 247) + ".lab", true},  // 251 ≤ 253 — позитив границы
	}
	for _, c := range fqdns {
		if got := model.DNSFqdnOK(c.f); got != c.valid {
			t.Fatalf("model.DNSFqdnOK(%q) = %v, хочу %v", c.f, got, c.valid)
		}
		script := dnsUnbindScript(map[string]string{c.f: "192.168.1.10"})
		rendered := strings.Contains(script, `ndmc -c "no ip host `+c.f+`"`)
		skipped := strings.Contains(script, "UNSAFE-SKIP dns-hosts")
		if rendered != c.valid || skipped == c.valid {
			t.Fatalf("deploy-барьер разошёлся с model на fqdn %q (valid=%v): rendered=%v skipped=%v:\n%s", c.f, c.valid, rendered, skipped, script)
		}
		if !c.valid && c.f != "" && strings.Contains(script, c.f) {
			t.Fatalf("evil-токен %q протёк в скрипт:\n%s", c.f, script)
		}
	}
	tokens := []struct {
		s     string
		valid bool
	}{
		{"1.1.1.1", true},
		{"one.one.one.one", true},
		{"2001:db8::1", true}, // двоеточие вне reject-набора — pass-through пинится отдельно
		{"", false},
		{"8.8.8.8'; reboot'", false},
		{"$(x)", false},
		{"a b", false},
		{"x\ty", false},
		{"a`b", false},
		{"a|b", false},
		// QA волна-4 (а): остаток reject-набора, до волны-4 не запиненный
		// нигде (кавычка/амперсанд/угловые/бэкслэш/перевод строки; \r —
		// вектор дрейфа: прежний policy.checkToken нёс чарсет без \r)
		{"a\"b", false},
		{"a&b", false},
		{"a<b", false},
		{"a>b", false},
		{"a\\b", false},
		{"a\nb", false},
		{"a\rb", false},
	}
	for _, c := range tokens {
		if got := model.NdmVerbTokenOK(c.s); got != c.valid {
			t.Fatalf("model.NdmVerbTokenOK(%q) = %v, хочу %v", c.s, got, c.valid)
		}
		up := model.DNSUpstream{Server: c.s, Proto: model.DNSProtoUDP}
		script := dnsUpstreamsUnbindScript([]model.DNSUpstream{up}, "")
		rendered := strings.Contains(script, up.RemoveVerb())
		skipped := strings.Contains(script, "UNSAFE-SKIP dns-upstreams")
		if rendered != c.valid || skipped == c.valid {
			t.Fatalf("deploy-барьер разошёлся с model на токене %q (valid=%v): rendered=%v skipped=%v:\n%s", c.s, c.valid, rendered, skipped, script)
		}
		if !c.valid && c.s != "" && strings.Contains(script, c.s) {
			t.Fatalf("evil-токен %q протёк в скрипт:\n%s", c.s, script)
		}
		// волна-4: канон чарсета живёт в листовом package policy
		// (policy.ValidVerbToken — каскад убрал третий барьер семейства,
		// тело policy.checkToken); model.NdmVerbTokenOK — делегация. Вердикты
		// обязаны совпадать на каждом векторе: расхождение = кто-то вернул
		// независимую копию чарсета.
		if got := policy.ValidVerbToken(c.s); got != c.valid {
			t.Fatalf("policy.ValidVerbToken(%q) = %v, хочу %v (канон разошёлся с twin-таблицей)", c.s, got, c.valid)
		}
	}
}

// QA волна-3 (д): пин pass-through-рендера. IPv6-литерал в udp/dot server и
// DOH-URL НЕ отвергаются unbind-барьером: charset model.NdmVerbTokenOK не
// содержит ':' в reject-наборе — вербы рендерятся как декларировано и
// sh-безопасны (двоеточия/слэши не живут в одинарных кавычках). АСИММЕТРИЯ
// «барьер ⊆ Validate» НАМЕРЕННА: apply-стадия отвергает v6-литералы раньше
// (Config.Validate строже — «:[]»-гейт + IPv4-литерал для udp), а destroy
// обязан снимать РОВНО декларацию, не догадываясь за валидатор (легаси-конфиг
// мог доехать до ndm иным путём): charset-чистый токен в sh безопасен.
func TestDnsUpstreamsUnbindScript_PassThroughRender(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "2001:db8::1", Proto: model.DNSProtoUDP},
		{Server: "2001:db8::2", Proto: model.DNSProtoDOT},
		{Server: "https://dns.example.test/dns-query", Proto: model.DNSProtoDOH},
	}
	script := dnsUpstreamsUnbindScript(ups, "")
	if strings.Contains(script, "UNSAFE-SKIP") {
		t.Fatalf("pass-through-рендер нарушен (UNSAFE-SKIP на charset-чистых токенах):\n%s", script)
	}
	for _, want := range []string{
		`ndmc -c 'no ip name-server 2001:db8::1'`,
		`ndmc -c 'no dns-proxy tls upstream 2001:db8::2 853'`,
		`ndmc -c 'no dns-proxy https upstream https://dns.example.test/dns-query'`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("pass-through верб потерян: %q:\n%s", want, script)
		}
	}
	if strings.ContainsAny(script, "$`;&|<>\\") {
		t.Fatalf("sh-живые символы протекли в скрипт:\n%s", script)
	}
}
