package client

// dnschain_test — текстовый dns-блок `kgate status` (task:dns-dwell-v1190):
// рендер из JSON payload'а daemon, аддитивность (старый ответ без полей —
// без блока, pretty байт-в-байт как был).

import (
	"strings"
	"testing"
)

func TestFormatDNSChain_Block(t *testing.T) {
	b := []byte(`{"version":"1.19.0","dns":"degraded (dot 1.1.1.1 dead) blocklist=5",
		"dns_state":"degraded(since 2026-12-23T17:40:03Z) | failover-pending(2/3 to ON)",
		"dns_chain":{"tick_at":"2026-12-23T17:42:03Z","stale":"ok",
			"dns_in":{"addr":"192.168.1.1:5354","mode":"detour","answers":"no","at":"2026-12-23T17:42:03Z"},
			"detour":"tunnel через dns-in 192.168.1.1:5354",
			"upstreams":[{"id":"dot:1.1.1.1:853","proto":"dot","server":"1.1.1.1","detour":"tunnel","state":"dead","since":"2026-12-23T17:40:03Z","last_probe":"2026-12-23T17:42:03Z","last_ms":0,"p50_ms":0,"loss":"ok LOSS LOSS","backoff_rounds":4},
				{"id":"udp:77.88.8.8","proto":"udp","server":"77.88.8.8","detour":"direct","state":"healthy","since":"","last_probe":"2026-12-23T17:42:03Z","last_ms":21,"p50_ms":24,"loss":"ok ok ok","backoff_rounds":0}],
			"ndn":{"state":"healthy","since":"","p50_ms":10,"streak_fails":0},
			"failover":{"monitor":true,"on":false,"since":"","pending":"2/3 to ON","last_probe":"2026-12-23T17:42:05Z","stale":"ok"}}}`)
	out := formatDNSChain(b)
	for _, want := range []string{
		"=== dns chain-view ===",
		"degraded(since 2026-12-23T17:40:03Z) | failover-pending(2/3 to ON)",
		"192.168.1.1:5354",
		"цепь молчит",
		"dot:1.1.1.1:853",
		"dead",
		"ok LOSS LOSS",
		"backoff 4р",
		"udp:77.88.8.8",
		"failover: off  pending 2/3 to ON",
		"[tick ",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dns-блок потерял строку %q:\n%s", want, out)
		}
	}
	// деринат не дублируется в блоке (blocklist остаётся в общей простыне)
	if strings.Contains(out, "blocklist") {
		t.Fatalf("dns-блок съедал чужие суффиксы:\n%s", out)
	}
	// prettyStatus: dns_chain исключён из map-дампа,dns_state на месте
	ps := prettyStatus(b)
	if strings.Contains(ps, "dns_chain") {
		t.Fatalf("prettyStatus напечатал map-дамп dns_chain (нечитаемо):\n%s", ps)
	}
	if !strings.Contains(ps, "dns_state") || !strings.Contains(ps, "dns:") {
		t.Fatalf("prettyStatus потерял скалярные поля:\n%s", ps)
	}
}

func TestFormatDNSChain_LegacySilent(t *testing.T) {
	// ответ ≤1.18.11 (без новых ключей) — пустой блок, pretty как прежде
	old := []byte(`{"version":"1.18.11","dns":"healthy","dns_rules":"dns rules: 2"}`)
	if out := formatDNSChain(old); out != "" {
		t.Fatalf("для старого демона блок выдуман: %q", out)
	}
	if !strings.Contains(prettyStatus(old), "dns:") {
		t.Fatalf("prettyStatus сломал легаси-рендер")
	}
	// dns_state без chain (unmanaged) — только строка машины
	um := []byte(`{"dns":"unmanaged","dns_state":"unmanaged"}`)
	out := formatDNSChain(um)
	if !strings.Contains(out, "машина:   unmanaged") || strings.Contains(out, "upstream") {
		t.Fatalf("unmanaged-блок нечестен: %q", out)
	}
}
