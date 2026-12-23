//go:build linux

package daemon

// Приёмка п.1 (план SSE a635a5c0): явный транспортный keepalive РЕАЛЬНО
// стоит на обеих ногах — проверяем getsockopt(TCP_KEEPIDLE)==60 через
// stdlib syscall (без x/sys), продакшн-путь, не шов-подмену:
//   * accept-нога — конн, принятый релеем (applyKeepAlive в relayHandle);
//   * dial-нога — relayDial (net.Dialer{KeepAlive}).DialContext.
// KEEPCNT/KEEPINTVL системные не пиним: Go период в idle+intvl, count —
// дефолт ядра (детект ≤10 мин — заложено в M1.1 ≤11м).

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// tcpKeepIdle — getsockopt TCP_KEEPIDLE (секунды) на TCP-ноге.
func tcpKeepIdle(t *testing.T, c net.Conn) int {
	t.Helper()
	tc, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("нога не *net.TCPConn: %T", c)
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var v int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if gerr != nil {
		t.Fatalf("getsockopt TCP_KEEPIDLE: %v", gerr)
	}
	return v
}

func TestRelayKeepAlive_Legs_TCPKeepIdle(t *testing.T) {
	// --- accept-нога: свой листенер, перехват принятого конна, CONNECT-рукопожатие ---
	m := startKAUpMock(t, false)
	_, d := startKARelay(t, m.addr, 50*time.Millisecond) // конфиг-нога не используется, d — под тестовыми швами

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("capture listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := c.(*net.TCPConn); ok {
			accepted <- tc
		}
		go d.relayHandle(c, m.addr)
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("client greeting: %v", err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(client, rep); err != nil || rep[1] != 0 {
		t.Fatalf("greeting reply: %x %v", rep, err)
	}
	if _, err := client.Write(append([]byte{5, 1, 0}, ipv4Hdr(9, 9, 9, 9, 443)...)); err != nil {
		t.Fatalf("client connect req: %v", err)
	}
	full := make([]byte, 10)
	if _, err := io.ReadFull(client, full); err != nil || full[1] != 0 {
		t.Fatalf("connect reply: %x %v", full, err)
	}

	_ = awaitKA(t, m.sess, "upstream session") // pipe пошёл — keepalive уже стоит
	tc := awaitKA(t, accepted, "accepted TCP conn")
	if v := tcpKeepIdle(t, tc); v != 60 {
		t.Fatalf("accept-нога: TCP_KEEPIDLE = %d, want 60", v)
	}

	// --- dial-нога: relayDial с прод-периодом ---
	dc, err := relayDial(context.Background(), m.addr, relayKeepAlivePeriod)
	if err != nil {
		t.Fatalf("relayDial: %v", err)
	}
	defer dc.Close()
	if v := tcpKeepIdle(t, dc); v != 60 {
		t.Fatalf("dial-нога: TCP_KEEPIDLE = %d, want 60 (Dialer.KeepAlive не применён)", v)
	}
}
