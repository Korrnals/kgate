package policy

// dnspoison_test — регресс-пины DNS-poison инварианта (hotfix3, полевой
// инцидент 20.12: движковый конфиг нёс DoT-апстрим 77.88.8.8:853 с SNI
// dns.yandex.ru при серте *.dot.dns.yandex.net → x509 hostname-mismatch
// каждого обмена → шторм health-проб, load 25.61; dns-секция едет из
// мердж-скелета/подписки МИМО yaml-декларации). Контракт аддендума-4 TL:
// санитизация (вырезание poison, переназначение final на первый чистый),
// fail-loud только при все-ядо dns-секции, чистый конфиг байт-в-байт.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// incidentConfig — ТОЧНАЯ полевая подпись (аддендум-4, п. г): dns.servers[0]
// = poison yandex (kgate-up-0, detour sub-proxy), kgate-up-1 = 1.1.1.1 DoT
// detour tunnel ВТОРЫМ, dns.final = kgate-up-0.
func incidentConfig() []byte {
	return []byte(`{
  "outbounds": [
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-cdn.srwx.app", "sub-node-1"], "default": "sub-cdn.srwx.app"}
  ],
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "detour": "sub-proxy",
       "tls": {"enabled": true, "insecure": false, "server_name": "dns.yandex.ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {
    "final": "sub-proxy",
    "default_domain_resolver": {"server": "kgate-up-0"}
  }
}`)
}

// Инцидентная фикстура: после санитизации poison вырезан, final и
// default_domain_resolver → kgate-up-1 (первый чистый, физически второй).
func TestSanitizeDNSPoison_IncidentFixture(t *testing.T) {
	clean, rep, err := SanitizeDNSPoison(incidentConfig())
	if err != nil {
		t.Fatalf("инцидентный конфиг санитизируется без ошибки (есть чистый апстрим): %v", err)
	}
	if !rep.Poisoned() {
		t.Fatalf("report.Poisoned() = false — poison не обнаружен")
	}
	if len(rep.Removed) != 1 || rep.Removed[0] != "kgate-up-0" {
		t.Fatalf("removed = %v, want [kgate-up-0]", rep.Removed)
	}
	if rep.FinalFrom != "kgate-up-0" || rep.FinalTo != "kgate-up-1" {
		t.Fatalf("final ремап = %q → %q, want kgate-up-0 → kgate-up-1", rep.FinalFrom, rep.FinalTo)
	}
	if !rep.DDR {
		t.Fatalf("default_domain_resolver ссылался на poison-тег — ремап не выполнен")
	}
	var cfg struct {
		DNS struct {
			Servers []struct {
				Tag string `json:"tag"`
			} `json:"servers"`
			Final string `json:"final"`
		} `json:"dns"`
		Route struct {
			DDR struct {
				Server string `json:"server"`
			} `json:"default_domain_resolver"`
		} `json:"route"`
	}
	if err := json.Unmarshal(clean, &cfg); err != nil {
		t.Fatalf("санитизованный конфиг не парсится: %v", err)
	}
	if len(cfg.DNS.Servers) != 1 || cfg.DNS.Servers[0].Tag != "kgate-up-1" {
		t.Fatalf("после санитизации servers = %+v, want только kgate-up-1", cfg.DNS.Servers)
	}
	if cfg.DNS.Final != "kgate-up-1" {
		t.Fatalf("после санитизации final = %q, want kgate-up-1", cfg.DNS.Final)
	}
	if cfg.Route.DDR.Server != "kgate-up-1" {
		t.Fatalf("после санитизации default_domain_resolver.server = %q, want kgate-up-1", cfg.Route.DDR.Server)
	}
	// громкая строка вербатим (формат аддендума-4)
	lines := rep.LoudLines()
	want := `poison upstream "kgate-up-0" вырезан из dns-секции, dns.final → "kgate-up-1" (шторм-профиль x509-mismatch)`
	if len(lines) == 0 || lines[0] != want {
		t.Fatalf("loud lines = %q, want первой %q", lines, want)
	}
}

// Чистый конфиг (1.1.1.1 DoT detour only — ноутбучная декларация) —
// байт-в-байт no-op: гвард не перекодирует чужой JSON без повода.
func TestSanitizeDNSPoison_CleanByteIdentical(t *testing.T) {
	clean := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  }
}`)
	out, rep, err := SanitizeDNSPoison(clean)
	if err != nil {
		t.Fatalf("чистый конфиг не должен падать: %v", err)
	}
	if rep.Poisoned() {
		t.Fatalf("чистый конфиг распознан как poison: %+v", rep)
	}
	if string(out) != string(clean) {
		t.Fatalf("чистый конфиг перекодирован:\nwant %s\ngot  %s", clean, out)
	}
}

// Вся dns-секция ядо (чистого апстрима нет) — fail-loud, конфиг не изменён:
// шипить все-ядо = шторм без изменений, деплой обязан отмениться громко.
func TestSanitizeDNSPoison_AllPoisonFailsLoud(t *testing.T) {
	poisonOnly := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853,
       "tls": {"server_name": "dns.yandex.ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "77.88.8.8", "server_port": 853,
       "tls": {"server_name": "dot.dns.yandex.ru"}}
    ],
    "final": "kgate-up-0"
  }
}`)
	out, rep, err := SanitizeDNSPoison(poisonOnly)
	if err == nil {
		t.Fatalf("все-ядо dns-секция обязана fail-loud")
	}
	for _, want := range []string{
		"DNS-секция целиком poisoned",
		"деплой отменён, движок не тронут",
		"требуется ручная чистка yaml",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ошибка %q не содержит вербатим %q", err.Error(), want)
		}
	}
	if string(out) != string(poisonOnly) {
		t.Fatalf("при все-ядо отказе конфиг не должен мутироваться")
	}
	if !rep.Poisoned() {
		t.Fatalf("report должен нести удалённые теги")
	}
}

// Маркер-матрица registry (оба маркера + чистые соседи).
func TestPoisonMarkers_Matrix(t *testing.T) {
	cases := []struct {
		name  string
		entry map[string]any
		want  bool
	}{
		{"точная полевая подпись", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.yandex.ru"}}, true},
		{"SNI dns.yandex.ru на чужом сервере", map[string]any{"type": "tls", "server": "8.8.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.yandex.ru"}}, true},
		{"dot.dns.yandex.ru на яндекс-конечке", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dot.dns.yandex.ru"}}, true},
		{"*.dot.dns.yandex.ru звёздочка", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "*.dot.dns.yandex.ru"}}, true},
		{"порт-дефолт tls (absent server_port)", map[string]any{"type": "tls", "server": "77.88.8.8", "tls": map[string]any{"server_name": "dns.yandex.ru"}}, true},
		{"плоская легаси tls_server_name", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls_server_name": "dns.yandex.ru"}, true},
		{"SNI dns.Yandex.Ru mixed-case — не обходит маркер 1 (EqualFold, RFC 4343, волна-13)", map[string]any{"type": "tls", "server": "8.8.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.Yandex.Ru"}}, true},
		{"ВЕРНЫЙ SNI (*.dot.dns.yandex.net) — тоже poison (bare-IP маркер 3, волна-13: yandex-DoT эндпоинт без чистой SNI-формы)", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "*.dot.dns.yandex.net"}}, true},
		{"bare-форма 77.88.8.8:853 tls БЕЗ server_name (маркер 3, волна-13)", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853)}, true},
		{"bare-форма, дефолт-порт tls (absent server_port, маркер 3)", map[string]any{"type": "tls", "server": "77.88.8.8", "tls": map[string]any{"enabled": true}}, true},
		{"bare-форма, дефолт-порт dot (absent server_port, маркер 3)", map[string]any{"type": "dot", "server": "77.88.8.8"}, true},
		{"udp на 77.88.8.8:853 — poison (маркер 3 точен на IP+порт, тип не проверяется)", map[string]any{"type": "udp", "server": "77.88.8.8", "server_port": float64(853)}, true},
		{"1.1.1.1 cloudflare — чист", map[string]any{"type": "tls", "server": "1.1.1.1", "server_port": float64(853), "tls": map[string]any{"server_name": "cloudflare-dns.com"}}, false},
		{"udp на 77.88.8.8:53 — чист (маркеры 2/3 требуют 853)", map[string]any{"type": "udp", "server": "77.88.8.8", "server_port": float64(53)}, false},
		{"77.88.8.8 без типа и порта — чист (детектор не гадает: порт-дефолт только для tls/dot)", map[string]any{"server": "77.88.8.8"}, false},
		{"dns.yandex.ru НЕ по суффиксу-ложняке (.ru-домен в server)", map[string]any{"type": "tls", "server": "dns.yandex.ru", "server_port": float64(853), "tls": map[string]any{"server_name": "cloudflare-dns.com"}}, false},
	}
	for _, c := range cases {
		if got := poisonDNSHit(c.entry) != nil; got != c.want {
			t.Fatalf("%s: poisonDNSHit = %v, want %v", c.name, got, c.want)
		}
	}
}

// Registry несёт ВСЕ маркеры (пин состава: пара hotfix3 + bare-IP волны-13).
func TestPoisonRegistry_MarkersPinned(t *testing.T) {
	if len(PoisonUpstreams) != 3 {
		t.Fatalf("registry = %d маркеров, want 3 (пара hotfix3 + bare-IP волны-13)", len(PoisonUpstreams))
	}
	if PoisonUpstreams[0].SNIExact != "dns.yandex.ru" {
		t.Fatalf("маркер 1: SNIExact = %q, want dns.yandex.ru", PoisonUpstreams[0].SNIExact)
	}
	if PoisonUpstreams[1].Server != "77.88.8.8" || PoisonUpstreams[1].Port != 853 || PoisonUpstreams[1].SNISuffix != ".dot.dns.yandex.ru" {
		t.Fatalf("маркер 2 (инцидентная подпись): %+v", PoisonUpstreams[1])
	}
	if PoisonUpstreams[2].Name != "yandex-dot-853-bare-ip" || PoisonUpstreams[2].Server != "77.88.8.8" || PoisonUpstreams[2].Port != 853 || PoisonUpstreams[2].SNIExact != "" || PoisonUpstreams[2].SNISuffix != "" {
		t.Fatalf("маркер 3 (bare-IP волны-13: IP+853 без SNI-требования): %+v", PoisonUpstreams[2])
	}
	// Контракт шва (волна-15, design F1): маркеры выражаются тройкой
	// server/port/sni — шов IsPoisonUpstream видит только эти ноги
	// (Name — диагностическая подпись, не нога матчинга). Поле PoisonMarker
	// вне тройки красит пин: расширение реестра требует осознанного
	// обновления шва — иначе новая нога молча не матчится через state-load
	// гвард (IsPoisonUpstream скастит в poisonDNSHit только тройку).
	allowed := map[string]bool{"Name": true, "Server": true, "Port": true, "SNIExact": true, "SNISuffix": true}
	markerType := reflect.TypeOf(PoisonMarker{})
	for f := 0; f < markerType.NumField(); f++ {
		if fname := markerType.Field(f).Name; !allowed[fname] {
			t.Fatalf("PoisonMarker несёт поле %q вне тройки server/port/sni — шов IsPoisonUpstream его не видит: маркер с такой ногой молча не матчится через state-load гвард; вырази ногу тройкой или обнови шов и этот пин осознанно", fname)
		}
	}
}

// IsPoisonUpstream — публичный шов реестра (hotfix4, гвард state-load
// демона): матрица декларативной формы + пин ЭКВИВАЛЕНТНОСТИ вердиктов шва
// и poisonDNSHit на всей матрице TestPoisonMarkers_Matrix (единый источник
// правды — шов не перекодирует реестр).
func TestIsPoisonUpstream_Seam(t *testing.T) {
	cases := []struct {
		name       string
		server     string
		port       int
		sni        string
		wantMarker string
	}{
		{"полевая подпись: SNI dns.yandex.ru", "77.88.8.8", 853, "dns.yandex.ru", "yandex-sni-dns.yandex.ru"},
		{"SNI mixed-case — не обходит (RFC 4343)", "77.88.8.8", 853, "DNS.Yandex.RU", "yandex-sni-dns.yandex.ru"},
		{"семейство неверного SNI *.dot.dns.yandex.ru", "77.88.8.8", 853, "x.dot.dns.yandex.ru", "yandex-dot-853-wrong-sni"},
		{"голое имя домена (dot.dns.yandex.ru)", "77.88.8.8", 853, "dot.dns.yandex.ru", "yandex-dot-853-wrong-sni"},
		{"голая форма 77.88.8.8:853 БЕЗ SNI (маркер 3)", "77.88.8.8", 853, "", "yandex-dot-853-bare-ip"},
		{"bare-IP поглощает SNI-ноги на этом эндпоинте (порядок 1→2→3)", "77.88.8.8", 853, "cloudflare-dns.com", "yandex-dot-853-bare-ip"},
		{"udp 53 — чист (маркеры 2/3 требуют 853)", "77.88.8.8", 53, "", ""},
		{"doh на яд-IP — порт гварда 0 (URL-производный порт dial'а не восстанавливается), маркеры с порт-ногой (2/3) форму не видят — ЗАДЕКЛАРИРОВАННОЕ сужение (exotic: филд-фид doh на яд-IP; НЕ закрыт ни одним эшелоном — осознанный остаток за границей реестра, bare-IP точен на 853)", "77.88.8.8", 0, "", ""},
		{"doh на яд-IP с SNI dns.yandex.ru — SNI-маркер 1 doh-форму ловит", "77.88.8.8", 0, "dns.yandex.ru", "yandex-sni-dns.yandex.ru"},
		{"URL-форма doh-декларации на яд-IP: Server-нога реестра не матчится (server несёт URL целиком, bare-IP точен на голый адрес) — ЗАДЕКЛАРИРОВАННОЕ сужение", "https://77.88.8.8/dns-query", 0, "", ""},
		{"cloudflare — чист", "1.1.1.1", 853, "cloudflare-dns.com", ""},
		{"SNI ядовит на чужом сервере — маркер 1 серверу не верит", "8.8.8.8", 853, "dns.yandex.ru", "yandex-sni-dns.yandex.ru"},
		{"чистый SNI без адреса маркеров 2/3", "9.9.9.9", 853, "dns.quad9.net", ""},
	}
	for _, c := range cases {
		marker, hit := IsPoisonUpstream(c.server, c.port, c.sni)
		if hit != (c.wantMarker != "") || marker != c.wantMarker {
			t.Fatalf("%s: IsPoisonUpstream(%q,%d,%q) = (%q,%v), want (%q,%v)",
				c.name, c.server, c.port, c.sni, marker, hit, c.wantMarker, c.wantMarker != "")
		}
	}
}

// Шов и poisonDNSHit дают ОДИН вердикт на всей матрице движковой формы
// (зеркало TestPoisonMarkers_Matrix) — публичный API не расходится с
// санитайзером.
func TestIsPoisonUpstream_EquivalentToPoisonDNSHit(t *testing.T) {
	matrix := []struct {
		name  string
		entry map[string]any
	}{
		{"точная полевая подпись", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.yandex.ru"}}},
		{"SNI на чужом сервере", map[string]any{"type": "tls", "server": "8.8.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.yandex.ru"}}},
		{"dot.dns.yandex.ru на яндекс-конечке", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dot.dns.yandex.ru"}}},
		{"mixed-case SNI", map[string]any{"type": "tls", "server": "8.8.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "dns.Yandex.Ru"}}},
		{"верный SNI .net — тоже poison", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853), "tls": map[string]any{"server_name": "*.dot.dns.yandex.net"}}},
		{"bare без server_name", map[string]any{"type": "tls", "server": "77.88.8.8", "server_port": float64(853)}},
		{"bare udp:853 (тип не проверяется)", map[string]any{"type": "udp", "server": "77.88.8.8", "server_port": float64(853)}},
		// doh-граница шва (волна-15, задекларированное сужение): exotic —
		// филд-фид doh на яд-IP; НЕ закрыт ни одним эшелоном — осознанный
		// остаток за границей реестра (bare-IP точен на 853). Порт 0 у обеих
		// сторон — шов и poisonDNSHit обязаны дать ОДИН вердикт.
		{"doh-форма на яд-IP (порт 0)", map[string]any{"type": "doh", "server": "77.88.8.8"}},
		{"doh-форма на яд-IP с ядовитым SNI", map[string]any{"type": "doh", "server": "77.88.8.8", "tls": map[string]any{"server_name": "dns.yandex.ru"}}},
		{"1.1.1.1 чист", map[string]any{"type": "tls", "server": "1.1.1.1", "server_port": float64(853), "tls": map[string]any{"server_name": "cloudflare-dns.com"}}},
		{"udp:53 чист", map[string]any{"type": "udp", "server": "77.88.8.8", "server_port": float64(53)}},
	}
	for _, m := range matrix {
		server, _ := m.entry["server"].(string)
		portF, _ := m.entry["server_port"].(float64)
		port := int(portF)
		sni := ""
		if tls, ok := m.entry["tls"].(map[string]any); ok {
			sni, _ = tls["server_name"].(string)
		}
		_, seamHit := IsPoisonUpstream(server, port, sni)
		hitHit := poisonDNSHit(m.entry) != nil
		if seamHit != hitHit {
			t.Fatalf("%s: шов = %v, poisonDNSHit = %v — расхождение вердиктов", m.name, seamHit, hitHit)
		}
	}
}

// dns.rules[].server и строковая форма default_domain_resolver ремапятся.
func TestSanitizeDNSPoison_RulesAndStringDDRRemap(t *testing.T) {
	cfg := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853,
       "tls": {"server_name": "dns.yandex.ru"}},
      {"type": "udp", "tag": "kgate-up-1", "server": "9.9.9.9", "server_port": 53}
    ],
    "final": "kgate-up-1",
    "rules": [
      {"outbound": "direct", "server": "kgate-up-0"},
      {"outbound": "tunnel", "server": "kgate-up-1"}
    ]
  },
  "route": {"default_domain_resolver": "kgate-up-0"}
}`)
	out, rep, err := SanitizeDNSPoison(cfg)
	if err != nil {
		t.Fatalf("есть чистый апстрим — санитизация без ошибки: %v", err)
	}
	if !rep.DDR || !rep.Rules {
		t.Fatalf("report: DDR=%v Rules=%v, want оба ремапа", rep.DDR, rep.Rules)
	}
	// final указывал на ЧИСТЫЙ kgate-up-1 — НЕ переназначается
	if rep.FinalFrom != "" || rep.FinalTo != "" {
		t.Fatalf("final на чистый тег не должен ремапиться: %q → %q", rep.FinalFrom, rep.FinalTo)
	}
	var parsed struct {
		DNS struct {
			Rules []struct {
				Server string `json:"server"`
			} `json:"rules"`
		} `json:"dns"`
		Route struct {
			DDR map[string]string `json:"default_domain_resolver"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("результат не парсится: %v", err)
	}
	if parsed.Route.DDR["server"] != "kgate-up-1" {
		t.Fatalf("строковый default_domain_resolver: %+v, want map{server: kgate-up-1}", parsed.Route.DDR)
	}
	if parsed.DNS.Rules[0].Server != "kgate-up-1" || parsed.DNS.Rules[1].Server != "kgate-up-1" {
		t.Fatalf("dns.rules серверные ссылки: %+v", parsed.DNS.Rules)
	}
}

// Конфиг без dns-секции — чистый no-op (инвариант не гадает).
func TestSanitizeDNSPoison_NoDNSSectionNoop(t *testing.T) {
	b := []byte(`{"outbounds": [], "route": {"final": "sub-proxy"}}`)
	out, rep, err := SanitizeDNSPoison(b)
	if err != nil || rep.Poisoned() || string(out) != string(b) {
		t.Fatalf("конфиг без dns-секции должен пройти как есть: err=%v rep=%+v", err, rep)
	}
}

// Mixed-case SNI (волна-13, RFC 4343): фид-вариант dns.Yandex.Ru НЕ обходит
// маркер 1 (SNIExact сравнивается без регистра) — poison вырезан и
// переназначен; чистый cloudflare-сосед не задет.
func TestSanitizeDNSPoison_MixedCaseSNI(t *testing.T) {
	cfg := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "detour": "sub-proxy",
       "tls": {"enabled": true, "insecure": false, "server_name": "dns.Yandex.Ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {"default_domain_resolver": {"server": "kgate-up-0"}}
}`)
	clean, rep, err := SanitizeDNSPoison(cfg)
	if err != nil {
		t.Fatalf("mixed-case poison санитизируется без ошибки (есть чистый апстрим): %v", err)
	}
	if !rep.Poisoned() || len(rep.Removed) != 1 || rep.Removed[0] != "kgate-up-0" {
		t.Fatalf("mixed-case SNI обязан резаться маркером 1 (EqualFold): removed = %v", rep.Removed)
	}
	if rep.FinalFrom != "kgate-up-0" || rep.FinalTo != "kgate-up-1" {
		t.Fatalf("final ремап = %q → %q, want kgate-up-0 → kgate-up-1", rep.FinalFrom, rep.FinalTo)
	}
	var parsed struct {
		DNS struct {
			Servers []struct {
				Tag string `json:"tag"`
			} `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(clean, &parsed); err != nil {
		t.Fatalf("санитизованный конфиг не парсится: %v", err)
	}
	if len(parsed.DNS.Servers) != 1 || parsed.DNS.Servers[0].Tag != "kgate-up-1" {
		t.Fatalf("чистый сосед не задет: servers = %+v, want только kgate-up-1", parsed.DNS.Servers)
	}
}

// Bare-IP маркер (волна-13, полевой факт 21.12): 77.88.8.8:853 tls БЕЗ
// server_name — вырезан + ремап (sing-box дефолтит SNI в адрес сервера →
// тот же cert-mismatch класс); та же форма С SNI dns.yandex.ru вырезается
// по-прежнему (обе ветки bare-эндпоинта); чистый 1.1.1.1:853 не задет.
func TestSanitizeDNSPoison_BareIPNoSNI(t *testing.T) {
	bareCfg := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "detour": "sub-proxy"},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {"default_domain_resolver": {"server": "kgate-up-0"}}
}`)
	clean, rep, err := SanitizeDNSPoison(bareCfg)
	if err != nil {
		t.Fatalf("bare-форма санитизируется без ошибки (есть чистый апстрим): %v", err)
	}
	if !rep.Poisoned() || len(rep.Removed) != 1 || rep.Removed[0] != "kgate-up-0" {
		t.Fatalf("bare-форма 77.88.8.8:853 без SNI обязана резаться маркером 3: removed = %v", rep.Removed)
	}
	if rep.FinalFrom != "kgate-up-0" || rep.FinalTo != "kgate-up-1" {
		t.Fatalf("ремап bare-ветки = %q → %q, want kgate-up-0 → kgate-up-1", rep.FinalFrom, rep.FinalTo)
	}
	var parsed struct {
		DNS struct {
			Servers []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
			} `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(clean, &parsed); err != nil {
		t.Fatalf("санитизованный конфиг не парсится: %v", err)
	}
	if len(parsed.DNS.Servers) != 1 || parsed.DNS.Servers[0].Tag != "kgate-up-1" || parsed.DNS.Servers[0].Server != "1.1.1.1" {
		t.Fatalf("чистый 1.1.1.1:853 не задет: servers = %+v", parsed.DNS.Servers)
	}
	// вторая ветка bare-эндпоинта: С SNI dns.yandex.ru — по-прежнему вырезана
	withSNI := []byte(`{
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853,
       "tls": {"enabled": true, "server_name": "dns.yandex.ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853,
       "tls": {"enabled": true, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  }
}`)
	_, repSNI, err := SanitizeDNSPoison(withSNI)
	if err != nil {
		t.Fatalf("форма с SNI dns.yandex.ru санитизируется без ошибки: %v", err)
	}
	if !repSNI.Poisoned() || len(repSNI.Removed) != 1 || repSNI.Removed[0] != "kgate-up-0" {
		t.Fatalf("форма с SNI dns.yandex.ru обязана резаться по-прежнему: removed = %v", repSNI.Removed)
	}
}
