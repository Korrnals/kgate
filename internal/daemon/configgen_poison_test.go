package daemon

// configgen_poison_test — регресс-пины DNS-poison инварианта НА РЕНДЕР-ВЫХОДЕ
// (hotfix3, полевой инцидент 20.12: dns-секция едет в движковый конфиг из
// мердж-скелета/подписки МИМО yaml-декларации; DoT 77.88.8.8:853 SNI
// dns.yandex.ru при серте *.dot.dns.yandex.net = x509 mismatch = CPU-шторм).
// Контракт аддендума-4 TL: санитизация на рендер-выходе (poison вырезан,
// final → первый чистый), fail-loud при все-ядо dns-секции, чистый скелет
// байт-в-байт (легаси-гарантия passthrough сохранена).

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

// poisonSkel — скелет с полевой инцидентной dns-секцией (kgate-up-0 poison,
// kgate-up-1 1.1.1.1 чистый ВТОРЫМ, final на poison).
const poisonSkel = `{
  "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1080}],
  "outbounds": [{"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-node-1"]}],
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853, "detour": "sub-proxy",
       "tls": {"enabled": true, "insecure": false, "server_name": "dns.yandex.ru"}},
      {"type": "tls", "tag": "kgate-up-1", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {"final": "sub-proxy", "rules": [], "default_domain_resolver": {"server": "kgate-up-0"}}
}`

func dnsShape(t *testing.T, b []byte) (tags []string, final string) {
	t.Helper()
	var cfg struct {
		DNS struct {
			Servers []struct {
				Tag string `json:"tag"`
			} `json:"servers"`
			Final string `json:"final"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("рендер не парсится: %v", err)
	}
	for _, s := range cfg.DNS.Servers {
		tags = append(tags, s.Tag)
	}
	return tags, cfg.DNS.Final
}

// captureStderr — перехват stderr на время fn (громкие строки рендер-гейта).
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		io.Copy(&sb, r) //nolint:errcheck
		done <- sb.String()
	}()
	fn()
	w.Close()
	os.Stderr = orig
	return <-done
}

// Легаси-путь (сегментов нет, dns-декларации нет): poison-скелет санитизируется
// на выходе — kgate-up-0 вырезан, final → kgate-up-1, громкая строка в stderr.
func TestRenderGate_PoisonSkeletonSanitized_LegacyPath(t *testing.T) {
	var out []byte
	var err error
	stderr := captureStderr(t, func() {
		out, err = buildTunSingBoxConfig([]byte(poisonSkel), nil, 0)
	})
	if err != nil {
		t.Fatalf("инцидентный скелет санитизируется без ошибки (чистый апстрим есть): %v", err)
	}
	tags, final := dnsShape(t, out)
	if len(tags) != 1 || tags[0] != "kgate-up-1" || final != "kgate-up-1" {
		t.Fatalf("после рендер-гейта dns = tags %v final %q, want [kgate-up-1]/kgate-up-1", tags, final)
	}
	if bytes.Contains(out, []byte("dns.yandex.ru")) || bytes.Contains(out, []byte("77.88.8.8")) {
		t.Fatalf("poison-подпись осталась в отрендеренном конфиге")
	}
	if !strings.Contains(stderr, `poison upstream "kgate-up-0" вырезан из dns-секции, dns.final → "kgate-up-1" (шторм-профиль x509-mismatch)`) {
		t.Fatalf("громкая строка санитизации не на stderr: %q", stderr)
	}
}

// Полный путь (матрица сегментов, dns-декларация отсутствует — dns скелета
// проезжает как есть): инвариант стоит и здесь.
func TestRenderGate_PoisonSkeletonSanitized_WithSegments(t *testing.T) {
	segs := []tunSegmentInput{{
		Name:      "Home",
		Iface:     "Bridge0",
		CIDR4s:    []string{"192.168.1.0/24"},
		Protocols: model.ProtocolsAll,
		Split:     model.SplitOff,
		RU:        model.RUTunnel,
	}}
	out, err := buildTunSingBoxConfig([]byte(poisonSkel), segs, 0)
	if err != nil {
		t.Fatalf("генерация с сегментами не удалась: %v", err)
	}
	tags, final := dnsShape(t, out)
	if len(tags) != 1 || tags[0] != "kgate-up-1" || final != "kgate-up-1" {
		t.Fatalf("инвариант на полном пути: dns = tags %v final %q", tags, final)
	}
}

// Вся dns-секция ядо — рендер fail-closed: конфиг не собирается и не шипится.
func TestRenderGate_AllPoisonSkeletonFailsClosed(t *testing.T) {
	allPoison := `{
  "inbounds": [],
  "outbounds": [],
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "77.88.8.8", "server_port": 853,
       "tls": {"server_name": "dns.yandex.ru"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {"final": "sub-proxy"}
}`
	out, err := buildTunSingBoxConfig([]byte(allPoison), nil, 0)
	if err == nil {
		t.Fatalf("все-ядо dns-секция обязана ронять рендер (fail-closed)")
	}
	for _, want := range []string{"DNS-секция целиком poisoned", "требуется ручная чистка yaml"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ошибка %q не содержит %q", err.Error(), want)
		}
	}
	if out != nil {
		t.Fatalf("при fail-closed конфиг не шипится, got %d байт", len(out))
	}
}

// Чистый скелет — легаси-гарантия байт-в-байт (санитайзер no-op, ноль stderr).
func TestRenderGate_CleanSkeletonByteIdentical(t *testing.T) {
	cleanSkel := `{
  "inbounds": [],
  "outbounds": [],
  "dns": {
    "servers": [
      {"type": "tls", "tag": "kgate-up-0", "server": "1.1.1.1", "server_port": 853, "detour": "tunnel",
       "tls": {"enabled": true, "insecure": false, "server_name": "cloudflare-dns.com"}}
    ],
    "final": "kgate-up-0"
  },
  "route": {"final": "sub-proxy"}
}`
	var out []byte
	var err error
	stderr := captureStderr(t, func() {
		out, err = buildTunSingBoxConfig([]byte(cleanSkel), nil, 0)
	})
	if err != nil {
		t.Fatalf("чистый скелет не должен падать: %v", err)
	}
	if !bytes.Equal(out, []byte(cleanSkel)) {
		t.Fatalf("легаси-гарантия байт-в-байт нарушена (чистый скелет перекодирован)")
	}
	if strings.Contains(stderr, "poison") {
		t.Fatalf("громкая строка poison на чистом конфиге: %q", stderr)
	}
}

// Легаси-конфиг отката (legacySingBoxConfig) — тоже рендер-выход движка:
// инвариант стоит и там.
func TestLegacySingBoxConfig_PoisonSanitized(t *testing.T) {
	out, err := legacySingBoxConfig([]byte(poisonSkel))
	if err != nil {
		t.Fatalf("легаси-рендер не удался: %v", err)
	}
	tags, final := dnsShape(t, out)
	if len(tags) != 1 || tags[0] != "kgate-up-1" || final != "kgate-up-1" {
		t.Fatalf("легаси-рендер: dns = tags %v final %q, want санитизацию до kgate-up-1", tags, final)
	}
}

// Source-пин проводки daemon-refresh: гвард SanitizeDNSPoison стоит в
// subscribe_refresh.go ДО записи .new (поверхность «яд возвращается при
// каждом apply», полевой инцидент 20.12).
func TestSubscribeRefresh_WiresSanitizeGuard(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "daemon", "subscribe_refresh.go"))
	if err != nil {
		t.Fatalf("subscribe_refresh.go не читается: %v", err)
	}
	s := string(src)
	iGuard := strings.Index(s, "policy.SanitizeDNSPoison(merged)")
	iWrite := strings.Index(s, "os.WriteFile(tmp, merged, 0600)")
	if iGuard < 0 || iWrite < 0 {
		t.Fatalf("якоря не найдены: guard=%d write=%d", iGuard, iWrite)
	}
	if iGuard > iWrite {
		t.Fatalf("гвард инварианта обязан стоять ДО записи .new: guard=%d write=%d", iGuard, iWrite)
	}
	if !strings.Contains(s, `d.subscribeCycleFailed(logger, now, "dns-инвариант: "+perr.Error())`) {
		t.Fatalf("fail-loud ветка все-ядо dns-секции в refresh не найдена")
	}
}
