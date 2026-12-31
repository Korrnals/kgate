// status_render_h7_test.go — фикстуры секционного рендера `kgate status`
// (v1.19.8 L8/H7, п.7): СОСТОЯНИЕ из существующих полей, блоки туннель/
// default/dns/политики/деградации, легаси-демон — откат на flat-рендер без
// паники; dns chain-view — таблица апстримов (п.3), кейсы 0/1/N.

package client

import (
	"strings"
	"testing"
)

const statusModernJSON = `{"version":"1.19.8","singbox":"running","relay":"running",
	"fd_limit":"open files 1048576","proxy0":"state: up","stack":"proxy0","stack_since":"2026-12-30T10:00:00Z",
	"pins":"pins: 2","dns_rules":"dns rules: 2","aaaa":"deny (filter true)","mode":"on","uptime":"42000s",
	"debug":"read=ok","tun":"up","kill_switch":"strict","dns":"healthy","failover":"hy2-out",
	"ru_mode":"direct","memory_limit":"48MiB","autoup":"ok","dns_state":"healthy",
	"dns_chain":{"tick_at":"2026-12-30T10:00:00Z","stale":"ok","dns_in":{"addr":"192.0.2.1:5354","mode":"detour","answers":"yes","at":"2026-12-30T10:00:00Z","listen":"yes"},"detour":"tunnel","upstreams":[{"id":"dot:1.1.1.1","detour":"tunnel","state":"healthy","last_probe":"2026-12-30T10:00:00Z","p50_ms":24,"loss":"ok ok ok"}],"ndn":{"state":"healthy"},"failover":{"monitor":false}},
	"conntrack":"count=525/max=32768 (1%) recyc=3","heap_mb":31,"mem":"ok",
	"relay_stats":{"active":2,"close_eof":5,"close_idle":1,"close_reset":0},
	"route_guard":"throw=2 pin=1 iface=wan0","osc":"green","osc_taken_at":"2026-12-30T09:59:00Z",
	"osc_budget":"5m0s","exit_ip":"203.0.113.7","relay_guard":"quiet (нет активных эпизодов)",
	"kill_switch_observed":"present (сверка 12s назад)","unknown_new_field":"неизвестное поле"}`

func TestH7_StatusSections_Full(t *testing.T) {
	out, ok := renderStatusSections([]byte(statusModernJSON))
	if !ok {
		t.Fatal("современный ответ не секционирован")
	}
	if out == "" {
		t.Fatal("пустой рендер (анти-вакуум)")
	}
	if !strings.HasPrefix(out, "СОСТОЯНИЕ: ✓ норма") {
		t.Fatalf("первая крупная строка не СОСТОЯНИЕ/норма: %q", out)
	}
	for _, want := range []string{
		"── туннель ", "── default (база=ISP) ", "── dns ", "── политики (защита/режимы) ",
		"── демон ", "── деградации ", "✓ нет красных полей",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("нет блока %q:\n%s", want, out)
		}
	}
	// ни одно поле не потеряно (dns_chain — своим блоком у вызывающего)
	for _, k := range []string{"proxy0:", "tun:", "stack:", "pins:", "route_guard:", "dns:", "dns_state:",
		"kill_switch:", "ru_mode:", "osc:", "exit_ip:", "relay_stats:", "unknown_new_field:"} {
		if !strings.Contains(out, k) {
			t.Errorf("потеряно поле %q", k)
		}
	}
	if strings.Contains(out, "dns_chain") {
		t.Errorf("dns_chain утёк в секционный рендер (его блок — formatDNSChain)")
	}
	// relay_stats — вложенная структура: детерминированный k=v, не map-дамповый мусор
	if !strings.Contains(out, "active=2") || !strings.Contains(out, "close_eof=5") {
		t.Errorf("relay_stats не развёрнут: %s", out)
	}
	// рамки + пустые строки между блоками
	if strings.Count(out, "\n\n── ") < 5 {
		t.Errorf("блоки не разделены пустой строкой:\n%s", out)
	}
	// детерминизм
	again, _ := renderStatusSections([]byte(statusModernJSON))
	if again != out {
		t.Fatal("рендер недетерминирован")
	}
}

func TestH7_StatusVerdict_Bands(t *testing.T) {
	// ✗ отказ — доказанная смерть движка
	dead := strings.Replace(statusModernJSON, `"singbox":"running"`, `"singbox":"DEAD"`, 1)
	out, ok := renderStatusSections([]byte(dead))
	if !ok || !strings.HasPrefix(out, "СОСТОЯНИЕ: ✗ отказ") {
		t.Fatalf("синтаксис мёртвого движка не дал отказ:\n%s", out)
	}
	if !strings.Contains(out, "! singbox: DEAD") {
		t.Error("деградация-лист не назвал поле-источник")
	}
	// ! деградация — fallback + degraded dns
	degr := strings.Replace(statusModernJSON, `"stack":"proxy0"`, `"stack":"fallback"`, 1)
	degr = strings.Replace(degr, `"dns":"healthy"`, `"dns":"degraded (dot 1.1.1.1 dead)"`, 1)
	out, ok = renderStatusSections([]byte(degr))
	if !ok || !strings.HasPrefix(out, "СОСТОЯНИЕ: ! деградация") {
		t.Fatalf("деградации не покрасили состояние:\n%s", out)
	}
	if !strings.Contains(out, "! stack: fallback since") || !strings.Contains(out, "! dns: degraded") {
		t.Errorf("блок деградаций неполон:\n%s", out)
	}
	// ✓ норма + штатный off (не отказ, не деградация — факт в строке)
	off := strings.Replace(statusModernJSON, `"proxy0":"state: up"`, `"proxy0":"state: down"`, 1)
	out, ok = renderStatusSections([]byte(off))
	if !ok || !strings.HasPrefix(out, "СОСТОЯНИЕ: ✓ норма · туннель выключен") {
		t.Fatalf("штатный off окрашен неверно:\n%s", out)
	}
}

func TestH7_StatusSections_LegacyAndGarbage(t *testing.T) {
	// легаси-демон (≤1.18.x форма) — секции нет, вызывающий держит flat;
	// паники нет, prettyStatus обязан остаться пригодным
	old := []byte(`{"version":"1.18.11","dns":"healthy","dns_rules":"dns rules: 2"}`)
	if _, ok := renderStatusSections(old); ok {
		t.Fatal("легаси-ответ секционирован (регресс flat-пути)")
	}
	if !strings.Contains(prettyStatus(old), "dns:") {
		t.Fatal("легаси-рендер сломан")
	}
	// мусор/не-объект — тихий false, не паника
	for _, bad := range []string{`not json`, `[1,2,3]`, `null`, ``} {
		if _, ok := renderStatusSections([]byte(bad)); ok {
			t.Errorf("рендер обязан отказаться на %q", bad)
		}
	}
}

func TestH7_DnsChain_UpstreamTable01N(t *testing.T) {
	// 0 апстримов — таблицы нет (header-шум запрещён)
	zero := []byte(`{"dns":"healthy","dns_state":"healthy","dns_chain":{"tick_at":"2026-12-30T10:00:00Z","stale":"ok","detour":"tunnel","upstreams":[]}}`)
	if out := formatDNSChain(zero); strings.Contains(out, "АПСТРИМ") {
		t.Fatalf("пустой список породил таблицу:\n%s", out)
	}
	// 1 апстрим — строка данных с колонками
	one := []byte(`{"dns":"healthy","dns_state":"healthy","dns_chain":{"tick_at":"2026-12-30T10:00:00Z","stale":"ok","detour":"tunnel","upstreams":[{"id":"dot:1.1.1.1","detour":"tunnel","state":"healthy","p50_ms":24,"loss":"ok ok ok","backoff_rounds":0,"last_probe":"2026-12-30T10:00:00Z"}]}}`)
	out := formatDNSChain(one)
	if !strings.Contains(out, "АПСТРИМ") || !strings.Contains(out, "dot:1.1.1.1") || !strings.Contains(out, "24ms") {
		t.Fatalf("однострочная таблица не отрендерилась:\n%s", out)
	}
	// N апстримов + длинный id — колонки не разъезжаются (таб разделяет),
	// префикс-отступ и все поля целы
	n := []byte(`{"dns":"healthy","dns_state":"healthy","dns_chain":{"tick_at":"2026-12-30T10:00:00Z","stale":"ok","detour":"tunnel","upstreams":[
		{"id":"dot:1.1.1.1:853","detour":"tunnel","state":"dead","since":"2026-12-30T09:40:03Z","p50_ms":0,"loss":"ok LOSS LOSS","backoff_rounds":4,"last_probe":"2026-12-30T10:00:00Z"},
		{"id":"udp:77.88.8.8","detour":"direct","state":"healthy","p50_ms":21,"loss":"ok ok ok","backoff_rounds":0,"last_probe":"2026-12-30T10:00:00Z"}]}}`)
	out = formatDNSChain(n)
	for _, want := range []string{"dot:1.1.1.1:853", "udp:77.88.8.8", "dead since", "backoff 4р", "ok LOSS LOSS"} {
		if !strings.Contains(out, want) {
			t.Errorf("таблица потеряла %q:\n%s", want, out)
		}
	}
	// один апстрим = одна строка
	if strings.Count(out, "dot:1.1.1.1:853") != 1 {
		t.Error("апстрим продублирован в строках")
	}
}
