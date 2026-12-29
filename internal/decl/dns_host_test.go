package decl

// dns_host_test — C4b (вишлист №7): adopt строки dns.hosts единым домом:
// add/update/remove/idempotent/канонизация IP/опустевший мэп/барьеры токена.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"kgate/internal/model"
	"kgate/internal/yamlx"
)

// writeHostYaml — temp yaml с секцией dns.hosts (или без неё).
func writeHostYaml(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if body != "" {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// hostMapOf — текущий dns.hosts из файла (nil = секции нет).
func hostMapOf(t *testing.T, path string) map[string]string {
	t.Helper()
	root, err := ReadYamlRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	dns := yamlx.MapValue(root.Content[0], "dns")
	if dns == nil {
		return nil
	}
	hosts := yamlx.MapValue(dns, "hosts")
	if hosts == nil {
		return nil
	}
	out := map[string]string{}
	for i := 0; i+1 < len(hosts.Content); i += 2 {
		out[hosts.Content[i].Value] = hosts.Content[i+1].Value
	}
	return out
}

func TestAdoptDNSHostLine_AddUpdateIdempotent(t *testing.T) {
	p := writeHostYaml(t, "host: 192.0.2.1\nserver_ip: 203.0.113.10\n")
	// add в пустой декларации (секции dns не было)
	changed, err := AdoptDNSHostLine(p, "nas.lan", "192.168.1.10")
	if err != nil || !changed {
		t.Fatalf("add: changed=%v err=%v", changed, err)
	}
	if got := hostMapOf(t, p); got["nas.lan"] != "192.168.1.10" {
		t.Fatalf("add не доехал: %v", got)
	}
	// idempotent: то же значение — changed=false, без записи
	changed, err = AdoptDNSHostLine(p, "nas.lan", "192.168.1.10")
	if err != nil || changed {
		t.Fatalf("идемпотентность: changed=%v err=%v", changed, err)
	}
	// update существующего значения
	if changed, err = AdoptDNSHostLine(p, "nas.lan", "192.168.1.11"); err != nil || !changed {
		t.Fatalf("update: changed=%v err=%v", changed, err)
	}
	if got := hostMapOf(t, p); got["nas.lan"] != "192.168.1.11" {
		t.Fatalf("update не доехал: %v", got)
	}
	// канонизация IPv4-mapped IPv6 (ndm двоеточия не принимает)
	if _, err := AdoptDNSHostLine(p, "v6.lan", "::ffff:192.0.2.5"); err != nil {
		t.Fatalf("mapped: %v", err)
	}
	if got := hostMapOf(t, p); got["v6.lan"] != "192.0.2.5" {
		t.Fatalf("канонизация: %v", got)
	}
}

func TestAdoptDNSHostLine_RemoveCleansEmptyMap(t *testing.T) {
	p := writeHostYaml(t, "host: 192.0.2.1\ndns:\n  hosts:\n    nas.lan: 192.168.1.10\n")
	changed, err := AdoptDNSHostLine(p, "nas.lan", "")
	if err != nil || !changed {
		t.Fatalf("remove: changed=%v err=%v", changed, err)
	}
	if got := hostMapOf(t, p); got != nil {
		t.Fatalf("опустевший hosts-мэп не убран: %v", got)
	}
	// «удалить нечего» — честный no-op (changed=false), не «записали»
	changed, err = AdoptDNSHostLine(p, "ghost.lan", "")
	if err != nil || changed {
		t.Fatalf("remove несуществующего: changed=%v err=%v", changed, err)
	}
}

func TestAdoptDNSHostLine_Barriers(t *testing.T) {
	p := writeHostYaml(t, "host: 192.0.2.1\n")
	cases := []struct{ host, ip, wantErr string }{
		{"", "192.168.1.1", "токен-барьера"},
		{"не домен!", "192.168.1.1", "токен-барьера"},
		{"ok.lan", "не адрес", "не IPv4-литерал"},
		{"ok.lan", "::1", "не IPv4-литерал"},
	}
	for _, c := range cases {
		_, err := AdoptDNSHostLine(p, c.host, c.ip)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Fatalf("%q/%q: err=%v, ждали %q", c.host, c.ip, err, c.wantErr)
		}
	}
	// файл после отказов не записан (валидация до записи)
	if got := hostMapOf(t, p); got != nil {
		t.Fatalf("отказанный adopt записал: %v", got)
	}
}

// adopt не ломает структуру соседей: yaml перечитывается model-независимо
// (полную валидацию делает model.Load на deploy-пути — здесь структурная).
func TestAdoptDNSHostLine_NeighborIntact(t *testing.T) {
	p := writeHostYaml(t, "host: 192.0.2.1\nserver_ip: 203.0.113.10\nsubscription:\n  url: https://example.invalid/sub\n")
	if _, err := AdoptDNSHostLine(p, "nas.lan", "192.168.1.10"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	if root["subscription"].(map[string]any)["url"] != "https://example.invalid/sub" {
		t.Fatalf("соседние секции повреждены adopt'ом:\n%s", raw)
	}
	if root["host"] != "192.0.2.1" || root["server_ip"] != "203.0.113.10" {
		t.Fatalf("корневые поля повреждены:\n%s", raw)
	}
}

// TestDNSHostWriterValidatorTwin_C16 — барьеры поля dns.hosts едины (круг 12
// security F-3 / C16 A11, прецедент TestTwinBarriers_ModelVsDeploy):
// писатель (AdoptDNSHostLine) и валидатор (model.DNS.Validate) обязаны
// совпадать на общей таблице векторов. До фикса писатель стоял на
// token-уровне (dnsHostTokenRE — dotless легален), а валидация и unbind
// destroy требовали точку (dnsFqdnRE): dotless-pin писал осиротевший
// redirect, который destroy НЕ снимал, а следующий deploy fail-loud'ал на
// Config.Validate. Теперь dns.hosts = fqdn: dotless отвергается и на
// записи, и на валидации. Снятие dotless-наследия (ip == "") остаётся
// token-уровня — иначе пре-фиксные записи не вычистить с той же API-ручки.
// Тест КРАСЕН на базе f2a7559 (разрыв барьеров) и зелёен после унификации.
func TestDNSHostWriterValidatorTwin_C16(t *testing.T) {
	cases := []struct {
		host  string
		valid bool // dnsFqdnOK-форма (точка обязательна; с C17 — и потолок 253)
	}{
		{"nas.lan", true},
		{"a.b.c.example", true},
		{"0a.lab", true},
		{"xn--80ak6aa92e.com", true}, // punycode — штатная метка (C17)
		{"localhost", false},         // dotless single-label — класс находки
		{"host", false},              // dotless
		{"-lead.lan", false},         // и на token-уровне, и на fqdn
		{"trail-.lan", false},
		{".leading.lab", false}, // ведущая точка (C17)
		{"::1", false},          // IPv6-литерал — не fqdn (C17)
		{"a..b.lan", false},
		{"a.b.", false},
		{"$(touch.x).lan", false},
		{"x.y'z", false},
		{strings.Repeat("a", 250) + ".lab", false}, // 254 > 253 — потолок C17
	}
	for _, c := range cases {
		p := writeHostYaml(t, "host: 192.0.2.1\n")
		_, aerr := AdoptDNSHostLine(p, c.host, "192.168.1.10")
		// adopt канонизует host (lower/trim) — валидатор сверяем по той же
		// форме, mixed-case векторов здесь нет (это семантика adopt, не барьер).
		verr := (&model.DNS{Hosts: map[string]string{strings.ToLower(strings.TrimSpace(c.host)): "192.168.1.10"}}).Validate()
		if (aerr == nil) != c.valid {
			t.Fatalf("писатель: AdoptDNSHostLine(%q) err=%v, want valid=%v — барьер писателя разошёлся с dnsFqdnOK (C16 A11)", c.host, aerr, c.valid)
		}
		if (verr == nil) != c.valid {
			t.Fatalf("валидатор: DNS.Validate(%q) err=%v, want valid=%v — таблица vector разъехалась с model", c.host, verr, c.valid)
		}
		if (aerr == nil) != (verr == nil) {
			t.Fatalf("твин разошёлся на %q: писатель=%v валидатор=%v — dns.hosts обязан требовать dnsFqdnOK с обеих сторон", c.host, aerr, verr)
		}
	}

	// dotless-отказ называет причину (оператор понимает, почему «host» нельзя).
	p := writeHostYaml(t, "host: 192.0.2.1\n")
	if _, err := AdoptDNSHostLine(p, "localhost", "192.168.1.10"); err == nil || !strings.Contains(err.Error(), "точкой") {
		t.Fatalf("dotless-отказ писателя не называет fqdn-требование: %v", err)
	}

	// dotless-наследие снимается (cleanup-путь легален token-уровнем).
	p2 := writeHostYaml(t, "host: 192.0.2.1\ndns:\n  hosts:\n    legacyhost: 192.168.1.10\n")
	if changed, err := AdoptDNSHostLine(p2, "legacyhost", ""); err != nil || !changed {
		t.Fatalf("снятие dotless-наследия отказано (cleanup-путь обязан жить): changed=%v err=%v", changed, err)
	}
	if got := hostMapOf(t, p2); got["legacyhost"] != "" {
		t.Fatalf("dotless-наследие не снято: %v", got)
	}
}
