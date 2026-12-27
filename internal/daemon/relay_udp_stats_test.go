package daemon

// relay_udp_stats_test — leg obs-cli-v119x п.1 (board 81a8ce16): gauge
// живых UDP-ассоциаций + словарь причин закрытия {idle|timeout|eof} в том же
// блоке relay_stats. Полевая сверка: reap UDP ЖИВЁТ (accept 713 ≤ closed
// 743, чистый сток), а «close_idle=0 всегда» был дефектом наблюдаемости —
// gauge считал только TCP-pipe. После этой ноги закрытия ассоциаций
// атрибутируемы: idle = срабатывание udpIdleTimeout при живой control-ноге
// (сам reap), eof = штатное сворачивание клиента (FIN control-ноги + истёкший
// grace), timeout = обрыв/рассинхрон (ошибка control-ноги либо принудительное
// закрытие сокета). Границы classify-функции пинятся матрицей; живые пути —
// через швы d.udpIdle/d.udpGrace на mockSingbox (реальные сокеты).

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startUDPStatsRelay — релей на status-совместимом демоне с короткими
// швами таймеров UDP-ассоциации (0 = прод-константы).
func startUDPStatsRelay(t *testing.T, upstream string, idle, grace time.Duration) (string, *Daemon) {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	addr := free.Addr().String()
	free.Close()
	d := statusTestDaemon(t)
	d.cfg.Daemon.RelayListen = addr
	d.cfg.Daemon.RelayUpstream = upstream
	d.cfg.Daemon.Log = filepath.Join(t.TempDir(), "relay.log")
	d.udpIdle = idle
	d.udpGrace = grace
	if err := d.relayListen(addr, upstream); err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	return addr, d
}

// TestRelayUDP_CloseReasonMatrix — границы классификатора (чистая функция,
// без сокетов): дедлайн при живой ноге → idle; дедлайн после чистого EOF →
// eof; дедлайн после ошибки ноги → timeout; принудительное закрытие сокета
// (net.ErrClosed из readControlFrames) → timeout при любых флагах.
func TestRelayUDP_CloseReasonMatrix(t *testing.T) {
	deadline := fmt.Errorf("read udp 127.0.0.1: %w", os.ErrDeadlineExceeded)
	forced := fmt.Errorf("read udp 127.0.0.1: %w", net.ErrClosed)
	cases := []struct {
		name                string
		err                 error
		peerClosed, ctrlEOF bool
		want                string
	}{
		{"reap: тишина udpIdleTimeout при живой control-ноге", deadline, false, false, udpCloseIdle},
		{"grace истёк после чистого EOF control-ноги", deadline, true, true, udpCloseEOF},
		{"grace истёк после ошибки control-ноги (RST)", deadline, true, false, udpCloseTimeout},
		{"рассинхрон ndm-потока: сокет закрыт из read-гортины", forced, true, true, udpCloseTimeout},
		{"отказ моста в sing-box: сокет закрыт при живой ноге", forced, false, false, udpCloseTimeout},
		{"EOF control-ноги, но выход не по дедлайну", forced, true, true, udpCloseTimeout},
	}
	for _, c := range cases {
		if got := udpCloseReason(c.err, c.peerClosed, c.ctrlEOF); got != c.want {
			t.Errorf("%s: udpCloseReason = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestRelayUDP_EOF_CleanControlClose — живой путь eof (штатное сворачивание
// ndm/RFC-клиента): cmd=3 ассоциация с реальным roundtrip датаграммы, затем
// клиент закрывает control-конн (FIN) — readControlFrames ловит io.EOF,
// grace-шов схлопывает сессию; close_udp_eof=1, gauge→0. Именно этот класс
// закрывавшихся, но невидимых ассоциаций был слеп в поле.
func TestRelayUDP_EOF_CleanControlClose(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startUDPStatsRelay(t, m.serveAddr, time.Minute, 300*time.Millisecond)

	conn, rep := socksClient(t, relayAddr, 3, ipv4Hdr(0, 0, 0, 0, 0))
	if rep[1] != 0 {
		t.Fatalf("associate rejected: rep=%d", rep[1])
	}
	bndPort := binary.BigEndian.Uint16(rep[8:10])

	// roundtrip — ассоциация реально работала (дат пошёл в sing-box, pong вернулся)
	udpSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client udp: %v", err)
	}
	defer udpSock.Close()
	frame := append([]byte{0, 0, 0}, append(ipv4Hdr(8, 8, 8, 8, 53), []byte("ping-udp-stats")...)...)
	if _, err := udpSock.WriteToUDP(frame, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(bndPort)}); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	await(t, m.udpFrames, "mock upstream udp frame")
	buf := make([]byte, 65535)
	udpSock.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := udpSock.ReadFromUDP(buf); err != nil {
		t.Fatalf("client udp reply: %v", err)
	}
	if st := d.status(); st.RelayStats.UDPActive != 1 {
		t.Fatalf("in-flight udp_active = %d, want 1", st.RelayStats.UDPActive)
	}

	_ = conn.Close() // FIN control-ноги: клиент штатно сворачивается
	awaitCount(t, "close_udp_eof=1", func() bool { return d.relayUDPCloseEOF.Load() == 1 })
	awaitCount(t, "udp_active→0", func() bool { return d.relayUDPSessions.Load() == 0 })
	if n := d.relayUDPCloseIdle.Load() + d.relayUDPCloseTimeout.Load(); n != 0 {
		t.Fatalf("чистый EOF не должен добавлять idle/timeout: got %d", n)
	}
}

// TestRelayUDP_IdleReap — живой путь idle: control-нога ЖИВА, датаграмм нет —
// дедлайн шва udpIdleTimeout закрывает ассоциацию, close_udp_idle=1. Это тот
// самый счётчик, который в поле «всегда 0» из-за TCP-only gauge: после ноги он
// наблюдает работу reap.
func TestRelayUDP_IdleReap(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startUDPStatsRelay(t, m.serveAddr, 250*time.Millisecond, time.Minute)

	conn, rep := socksClient(t, relayAddr, 3, ipv4Hdr(0, 0, 0, 0, 0))
	if rep[1] != 0 {
		t.Fatalf("associate rejected: rep=%d", rep[1])
	}
	_ = conn // control-конн держим открытым — закрывает только idle-дедлайн
	awaitCount(t, "close_udp_idle=1", func() bool { return d.relayUDPCloseIdle.Load() == 1 })
	awaitCount(t, "udp_active→0", func() bool { return d.relayUDPSessions.Load() == 0 })
	if n := d.relayUDPCloseEOF.Load() + d.relayUDPCloseTimeout.Load(); n != 0 {
		t.Fatalf("idle-reap не должен добавлять eof/timeout: got %d", n)
	}
}

// TestRelayUDP_ForcedClose_Timeout — живой путь timeout через принудительное
// закрытие сокета: oversized-кадр ndm (рассинхрон потока) вешает conn+uc из
// readControlFrames; main-луп выходит по net.ErrClosed (не дедлайн) →
// close_udp_timeout=1, gauge→0 (ассоциация не остаётся «вечной»).
func TestRelayUDP_ForcedClose_Timeout(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startUDPStatsRelay(t, m.serveAddr, time.Minute, time.Minute)

	conn := associateCmd5(t, relayAddr)
	big := ndmFrame([4]byte{8, 8, 8, 8}, 5353, 53, []byte(strings.Repeat("x", 65520)))
	if _, err := conn.Write(big); err != nil {
		t.Fatalf("oversized frame write: %v", err)
	}
	awaitCount(t, "close_udp_timeout=1", func() bool { return d.relayUDPCloseTimeout.Load() == 1 })
	awaitCount(t, "udp_active→0", func() bool { return d.relayUDPSessions.Load() == 0 })
}

// TestRelayUDP_CountersInStatus — сквозняк в статус-JSON: udp-поля живут в
// relay_stats, блок остаётся замыкающим (новые поля — только в конец;
// pin структуры, как v1.19.0 п.1).
func TestRelayUDP_CountersInStatus(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startUDPStatsRelay(t, m.serveAddr, time.Minute, 300*time.Millisecond)

	conn, rep := socksClient(t, relayAddr, 3, ipv4Hdr(0, 0, 0, 0, 0))
	if rep[1] != 0 {
		t.Fatalf("associate rejected: rep=%d", rep[1])
	}
	// Roundtrip-доказательство, что read-луп запущен и gauge добавлен:
	// BND-ответ уходит клиенту раньше relayUDPSessions.Add(1) (урок
	// relay_ka :592 — мгновенная проверка ловит гонку планировщика).
	bndPort := binary.BigEndian.Uint16(rep[8:10])
	udpSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client udp: %v", err)
	}
	defer udpSock.Close()
	frame := append([]byte{0, 0, 0}, append(ipv4Hdr(8, 8, 8, 8, 53), []byte("ping-status")...)...)
	if _, err := udpSock.WriteToUDP(frame, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(bndPort)}); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	await(t, m.udpFrames, "mock upstream udp frame")
	jsonStr := statusJSON(t, d)
	if !strings.Contains(jsonStr, `"relay_stats":{"active":0,"close_idle":0,"close_eof":0,"close_reset":0,"udp_active":1,`) {
		t.Fatalf("in-flight udp_active не виден в relay_stats: %s", jsonStr)
	}
	_ = conn.Close()
	awaitCount(t, "close_udp_eof=1", func() bool { return d.relayUDPCloseEOF.Load() == 1 })
	awaitCount(t, "udp_active→0", func() bool { return d.relayUDPSessions.Load() == 0 })
	// хвост поезда v1.19.x: udp-поля внутри relay_stats, relay_stats перед
	// route_guard ноги route-loop (правило «новые поля только в конец»)
	if !strings.HasSuffix(statusJSON(t, d), `,"relay_stats":{"active":0,"close_idle":0,"close_eof":0,"close_reset":0,"udp_active":0,"close_udp_idle":0,"close_udp_timeout":0,"close_udp_eof":1},"route_guard":"off","osc":"","osc_taken_at":"","stack_since":"","osc_budget":"13m0s","relay_guard":"quiet (нет активных эпизодов)"}`+"\n") {
		t.Fatalf("relay_stats+route_guard обязаны замыкать Status-JSON с udp-полями в конце: %s", statusJSON(t, d))
	}
}
