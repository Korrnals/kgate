package client

// opsview_test — C4b (вишлист №6/№10): санитайзер логов (ANSI/CR/NUL), grep-
// фильтр, follow-валидация; chain-view рендер новых полей listen/cache.

import (
	"strings"
	"testing"
)

func TestSanitizeLogChunk(t *testing.T) {
	in := "\x1b[31mERROR\x1b[0m[00001] conn a\x00b\r\n" + // ANSI + NUL + CR (поле)
		"tail\x02tab\tok\n" // VT мусор + легитимный таб
	got := sanitizeLogChunk(in)
	for _, bad := range []string{"\x1b", "\r", "\x00", "\x02"} {
		if strings.Contains(got, bad) {
			t.Fatalf("санитайзер оставил %q: %q", bad, got)
		}
	}
	for _, good := range []string{"ERROR[00001] conn ab\n", "tailtab\tok\n"} {
		if !strings.Contains(got, good) {
			t.Fatalf("санитайзер съел %q: %q", good, got)
		}
	}
}

func TestRenderLogChunkGrep(t *testing.T) {
	chunk := "rebirth: 10.1.0.1: backoff\nplain line\nrebirth: 10.1.0.2: cap\n"
	got := renderLogChunk(chunk, "rebirth")
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "10.1.0.1") || !strings.Contains(lines[1], "10.1.0.2") {
		t.Fatalf("grep = %q", got)
	}
	if got := renderLogChunk(chunk, ""); !strings.Contains(got, "plain line") {
		t.Fatalf("пустой grep фильтрует: %q", got)
	}
}

func TestLogsOptsValidation(t *testing.T) {
	// без живого демона: ошибки валидации возвращаются ДО транспорта
	err := Logs(nil, LogsOpts{Target: "nginx"})
	if err == nil || !strings.Contains(err.Error(), "не поддержана") {
		t.Fatalf("target: %v", err)
	}
	err = Logs(nil, LogsOpts{Target: "all", Follow: true})
	if err == nil || !strings.Contains(err.Error(), "--follow требует ОДИН") {
		t.Fatalf("follow+all: %v", err)
	}
	err = Logs(nil, LogsOpts{Target: "kgate", Lines: 1000})
	if err == nil || !strings.Contains(err.Error(), "вне 1..500") {
		t.Fatalf("lines: %v", err)
	}
}

func TestRelayAliveRu(t *testing.T) {
	cases := map[string]string{
		"да":    "да",
		"нет":   "НЕТ",
		"":      "-",
		"мусор": "мусор",
	}
	for in, want := range cases {
		if got := relayAliveRu(in); !strings.Contains(got, want) {
			t.Fatalf("relayAliveRu(%q) = %q, ждали подстроку %q", in, got, want)
		}
	}
}

// chain-view рендер новых полей C4b: listen=no (движок мёртв) и кэш optimistic
// появляются в блоке; unknown-listen не печатает строку «слушает».
func TestFormatDNSChain_ListenCache(t *testing.T) {
	b := []byte(`{"dns_state":"healthy","dns_chain":{"tick_at":"2026-12-26T10:00:00Z","stale":"ok",
		"dns_in":{"addr":"192.168.1.1:5354","mode":"detour","answers":"yes","at":"2026-12-26T10:00:00Z","listen":"no"},
		"detour":"tunnel через dns-in 192.168.1.1:5354",
		"cache":{"mode":"optimistic","capacity":4096,"serve_stale":"yes","strategy":"ipv4_only"}}}`)
	out := formatDNSChain(b)
	if !strings.Contains(out, "слушает:  НЕТ") {
		t.Fatalf("listen=no не отрендерен:\n%s", out)
	}
	if !strings.Contains(out, "optimistic, 4096 записей, serve-stale да") || !strings.Contains(out, "strategy ipv4_only") {
		t.Fatalf("cache не отрендерен:\n%s", out)
	}

	// dns-in нет в конфиге — строки «слушает» нет; legacy-кэш отрендерен
	// (cache живёт ВНУТРИ dns_chain — тот же wire-формат, что у демона)
	b2 := []byte(`{"dns_state":"healthy","dns_chain":{"tick_at":"2026-12-26T10:00:00Z","stale":"ok",
		"dns_in":{"addr":"","mode":"absent","answers":"n/a"},
		"detour":"direct (апстримов нет)",
		"cache":{"mode":"legacy","serve_stale":"no"}}}`)
	out2 := formatDNSChain(b2)
	if strings.Contains(out2, "слушает") {
		t.Fatalf("unknown listen отрендерен:\n%s", out2)
	}
	if !strings.Contains(out2, "serve-stale не включён") {
		t.Fatalf("legacy cache не отрендерен:\n%s", out2)
	}
}
