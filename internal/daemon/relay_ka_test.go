package daemon

// v1.19.0-batch leg (архком 23.12 п.1, relay-ka): транспортный keepalive на
// обе ноги (tcpKeeper-шов + Dialer.KeepAlive), grace relayTCPFinGrace после
// FIN/EOF с одной стороны, счётчики причин закрытия pipe {idle|eof|reset} +
// gauge живых сессий в статус-блоке relay_stats.
//
// Честная граница unit-слоя: ~10-минутный kernel-детект (60s idle × KEEPCNT)
// в тесте не проигрывается — он проверяется швами: (1) явный период реально
// ставится на обе ноги (getsockopt TCP_KEEPIDLE — relay_ka_linux_test.go);
// (2) ETIMEDOUT-ошибка ноги (именно её выдаёт ядро после смерти keepalive)
// классифицируется idle И pipe закрывается, не дожидаясь app-дедлайнов
// (deadline'ов нет по решению комитета); (3) live-сессия в тишине НЕ
// рвётся (нет дедлайнов/айм-аутов — держится, пока живы ноги). Полевой
// blackhole→reap ≤11м и live ≥2ч — soak-приёмка за B0-базлайном.

import (
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// kaUpMock — управляемый upstream (замена mockSingbox для сценариев ноги):
// после SOCKS-рукопожатия либо эхо, либо тихое удержание; закрытие пиром
// (или нами) сигнализируется в dead.
type kaUpMock struct {
	addr  string
	sess  chan net.Conn // принятое соединение после CONNECT-рукопожатия
	dead  chan struct{} // соединение upstream умерло
	echo  bool
	mu    sync.Mutex
	conns []net.Conn
}

func startKAUpMock(t *testing.T, echo bool) *kaUpMock {
	t.Helper()
	m := &kaUpMock{sess: make(chan net.Conn, 8), dead: make(chan struct{}, 8), echo: echo}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("up mock listen: %v", err)
	}
	t.Cleanup(func() {
		m.mu.Lock()
		for _, c := range m.conns {
			_ = c.Close()
		}
		m.mu.Unlock()
		ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	m.addr = ln.Addr().String()
	return m
}

func (m *kaUpMock) serve(c net.Conn) {
	m.mu.Lock()
	m.conns = append(m.conns, c)
	m.mu.Unlock()
	// greeting: [5,1,0] → [5,0]
	hdr := make([]byte, 3)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	// CONNECT request: VER CMD RSV ATYP + IPv4 + PORT (формат релея фиксирован)
	req := make([]byte, 10)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if err := socksReply(c, 0, 1, net.IPv4(127, 0, 0, 1), 1080); err != nil {
		return
	}
	select {
	case m.sess <- c:
	default:
	}
	if m.echo {
		_, _ = io.Copy(c, c)
	} else {
		_, _ = io.Copy(io.Discard, c)
	}
	select {
	case m.dead <- struct{}{}:
	default:
	}
}

func (m *kaUpMock) closeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.conns {
		_ = c.Close()
	}
}

// startKARelay — листенер релея с коротким grace-швом (0 = прод-окно). База —
// statusTestDaemon (New(cfg) + заглушки ndm/sh/clash-швов), чтобы d.status()
// был читабельным в тестах счётчиков без живого ndm.
func startKARelay(t *testing.T, upstream string, grace time.Duration) (string, *Daemon) {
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
	d.relayGrace = grace
	if err := d.relayListen(addr, upstream); err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	return addr, d
}

func awaitKA[T any](t *testing.T, ch chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
		var zero T
		return zero
	}
}

// awaitCount ждёт, пока f() станет истинным (атомарные счётчики обновляются
// из conn-горутины без блокировок).
func awaitCount(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// connectSession — клиентский SOCKS CONNECT через штатный хелпер, возращает
// клиентский сокет (живой, обе стороны открыты).
func connectSession(t *testing.T, relayAddr string) net.Conn {
	t.Helper()
	conn, rep := socksClient(t, relayAddr, 1, ipv4Hdr(9, 9, 9, 9, 443))
	if rep[1] != 0 {
		t.Fatalf("connect rejected: rep=%d", rep[1])
	}
	return conn
}

// ---------- шов tcpKeeper: fake-сокет ----------

// fakeSock — нет.Conn + tcpKeeper: скриптованные байты/ошибки чтения, запись
// в буфер, запись вызовов keepalive.
type fakeSock struct {
	mu     sync.Mutex
	rbuf   []byte
	rerr   error
	wbuf   []byte
	kaSet  bool
	kaPer  time.Duration
	kaCall int
	closed bool
}

func (f *fakeSock) Read(p []byte) (int, error) {
	for {
		f.mu.Lock()
		if len(f.rbuf) > 0 {
			n := copy(p, f.rbuf)
			f.rbuf = f.rbuf[n:]
			f.mu.Unlock()
			return n, nil
		}
		if f.rerr != nil {
			err := f.rerr
			f.mu.Unlock()
			return 0, err
		}
		f.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fakeSock) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wbuf = append(f.wbuf, p...)
	return len(p), nil
}

func (f *fakeSock) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeSock) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1090} }
func (f *fakeSock) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
}
func (f *fakeSock) SetDeadline(time.Time) error      { return nil }
func (f *fakeSock) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeSock) SetWriteDeadline(time.Time) error { return nil }
func (f *fakeSock) SetKeepAlive(on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kaSet = on
	f.kaCall++
	return nil
}
func (f *fakeSock) SetKeepAlivePeriod(d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kaPer = d
	return nil
}

func (f *fakeSock) push(b []byte) {
	f.mu.Lock()
	f.rbuf = append(f.rbuf, b...)
	f.mu.Unlock()
}

func (f *fakeSock) fail(err error) {
	f.mu.Lock()
	f.rerr = err
	f.mu.Unlock()
}

func (f *fakeSock) state() (kaSet bool, kaPer time.Duration, written int, closed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.kaSet, f.kaPer, len(f.wbuf), f.closed
}

// waitWritten ждёт, пока relay напишет но ≥n байт (2Б greeting-reply +
// 10Б CONNECT-reply), и только затем тест подсовывает pipe-ошибку: иначе
// гонка «ошибка вместо рукопожатия» убила бы сессию до учёта причины.
func waitWritten(t *testing.T, f *fakeSock, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, w, _ := f.state(); w >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("fakeSock: relay не записал %d байт рукопожатия", n)
}

// TestRelayKeepAlive_FakeSeam — accept-нога получает SetKeepAlive(true) +
// SetKeepAlivePeriod через шов tcpKeeper ДО чтения greeting (мёртвый пир не
// должен пройти дальше), значение — шов d.relayKA (прод-дефолт 60s).
func TestRelayKeepAlive_FakeSeam(t *testing.T) {
	m := startKAUpMock(t, false)
	_, d := startKARelay(t, m.addr, 50*time.Millisecond)
	d.relayKA = 250 * time.Millisecond

	f := &fakeSock{}
	done := make(chan struct{})
	go func() {
		d.relayHandle(f, m.addr)
		close(done)
	}()
	// greeting читается сразу; EOF завершает handshake-фазу (без pipe —
	// счётчики не двигаются, но keepalive уже обязан быть применён).
	f.push([]byte{5, 1, 0})
	f.fail(io.EOF)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relayHandle не завершился после EOF в greeting")
	}
	kaSet, kaPer, _, closed := f.state()
	if !kaSet {
		t.Fatal("tcpKeeper.SetKeepAlive(true) не вызван на accept-ноге")
	}
	if kaPer != 250*time.Millisecond {
		t.Fatalf("SetKeepAlivePeriod = %v, want шов 250ms", kaPer)
	}
	if !closed {
		t.Fatal("fake-нога не закрыта defer-очисткой")
	}
	// handshake-смерть — НЕ pipe-сессия: счётчики причин молчат
	if st := d.status(); st.RelayStats.CloseEOF != 0 || st.RelayStats.CloseIdle != 0 || st.RelayStats.CloseReset != 0 || st.RelayStats.Active != 0 {
		t.Fatalf("handshake-отказ двигает pipe-счётчики: %+v", st.RelayStats)
	}
}

// TestRelayPipe_FakeSocketHalfOpen — «peer без FIN, тишина» в unit-масштабе:
// нога отдаёт ровно ту ошибку, которую ядро выдаёт после смерти транспортного
// keepalive (ETIMEDOUT), — сессия обязана закрыться (defer-закрытие видно по
// fake.closed) с причиной idle за время ≤ grace-шов, без app-дедлайнов.
// ECONNRESET-вариант классифицируется reset.
func TestRelayPipe_FakeSocketHalfOpen(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		wantFn func(*Daemon) int64
		badFn  func(*Daemon) int64
	}{
		{"idle/ka-dead", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT},
			func(d *Daemon) int64 { return d.relayCloseIdle.Load() },
			func(d *Daemon) int64 { return d.relayCloseEOF.Load() }},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
			func(d *Daemon) int64 { return d.relayCloseReset.Load() },
			func(d *Daemon) int64 { return d.relayCloseIdle.Load() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := startKAUpMock(t, false)
			_, d := startKARelay(t, m.addr, 100*time.Millisecond)

			f := &fakeSock{}
			go d.relayHandle(f, m.addr)
			// валидный CONNECT: greeting → request (cmd=1, 9.9.9.9:443)
			f.push([]byte{5, 1, 0})
			f.push(append([]byte{5, 1, 0, 1}, ipv4Hdr(9, 9, 9, 9, 443)...))
			waitWritten(t, f, 12) // [5,0] + 10-байтный CONNECT reply
			f.fail(tc.err)        // pipe-чтение: ядро убило ногу (half-open)

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, _, _, closed := f.state(); closed {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if _, _, _, closed := f.state(); !closed {
				t.Fatal("half-open-сессия не закрыта после ошибки ноги")
			}
			if got := tc.wantFn(d); got != 1 {
				t.Fatalf("счётчик причины = %d, want 1 (%s)", got, tc.name)
			}
			if bad := tc.badFn(d); bad != 0 {
				t.Fatalf("чужой счётчик причин дёрнулся: %d", bad)
			}
			awaitCount(t, "active→0", func() bool { return d.relaySessions.Load() == 0 })
		})
	}
}

// TestRelayCloseReason — таблица классификации (словарь AL M1.4): nil → eof,
// ETIMEDOUT (в т.ч. обёрнутый) → idle, прочее → reset.
func TestRelayCloseReason(t *testing.T) {
	if got := relayCloseReason(nil); got != relayCloseEOF {
		t.Fatalf("nil → %q, want eof", got)
	}
	if got := relayCloseReason(syscall.ETIMEDOUT); got != relayCloseIdle {
		t.Fatalf("ETIMEDOUT → %q, want idle", got)
	}
	if got := relayCloseReason(&net.OpError{Op: "read", Err: syscall.ETIMEDOUT}); got != relayCloseIdle {
		t.Fatalf("OpError{ETIMEDOUT} → %q, want idle", got)
	}
	if got := relayCloseReason(syscall.ECONNRESET); got != relayCloseReset {
		t.Fatalf("ECONNRESET → %q, want reset", got)
	}
	if got := relayCloseReason(io.ErrUnexpectedEOF); got != relayCloseReset {
		t.Fatalf("ErrUnexpectedEOF → %q, want reset", got)
	}
	// дедлайн-ошибка сети — НЕ таймаут keepalive: в pipe дедлайнов нет по
	// решению комитета, но если такая ошибка придёт — честно в reset, не в idle
	if got := relayCloseReason(deadlineErr()); got != relayCloseReset {
		t.Fatalf("deadline-ошибка → %q, want reset", got)
	}
}

func deadlineErr() error {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_ = c1.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	_, err := c1.Read(make([]byte, 1))
	return err
}

// TestRelayPipe_LiveSessionNotCut — логическая часть приёмки «live ≥2ч»:
// в тишине pipe НЕ имеет ни idle-, ни total-дедлайнов — сессия живёт дольше
// многократного grace-окна, трафик после тишины проходит. grace=60ms,
// тишина=5× окна: рвётся на любом app-таймере — тест красный.
func TestRelayPipe_LiveSessionNotCut(t *testing.T) {
	m := startKAUpMock(t, true)
	relayAddr, d := startKARelay(t, m.addr, 60*time.Millisecond)

	conn := connectSession(t, relayAddr)
	up := awaitKA(t, m.sess, "upstream session")
	_ = up

	time.Sleep(350 * time.Millisecond) // > 5 grace-окон тишины
	if st := d.status(); st.RelayStats.Active != 1 {
		t.Fatalf("live-сессия в тишине порвана: active = %d, want 1", st.RelayStats.Active)
	}
	if _, err := conn.Write([]byte("after-silence")); err != nil {
		t.Fatalf("write после тишины: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "after-silence" {
		t.Fatalf("echo после тишины = %q err=%v", buf[:n], err)
	}
}

// TestRelayPipe_UpstreamEOF_GraceThenClose — сценарий брифа: upstream down →
// EOF при ЖИВОМ downlink (клиент молчит, сокет открыт). Легитимный ответ в
// окне grace проходит; по истечении окна релей закрывает обе ноги — клиент
// видит EOF/ошибку, mock видит закрытие upstream-ноги. grace=200ms:
// закрытие — в (grace, 3s], не мгновенно (wait) и не вечно (reap).
func TestRelayPipe_UpstreamEOF_GraceThenClose(t *testing.T) {
	m := startKAUpMock(t, true)
	relayAddr, d := startKARelay(t, m.addr, 200*time.Millisecond)

	conn := connectSession(t, relayAddr)
	up := awaitKA(t, m.sess, "upstream session")

	// upstream живой даёт данные ПОСЛЕ того, как сам уйдёт в EOF:
	// сначала данные (flush в окне), потом CloseWrite-эквивалент — полный close.
	_ = up.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := up.Write([]byte("late-response")); err != nil {
		t.Fatalf("upstream write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "late-response" {
		t.Fatalf("клиент не дождался ответа в grace-окне: %q err=%v", buf[:n], err)
	}
	// upstream закрылся (FIN) — вниз пошёл EOF при живом читающем downlink:
	// честный сигнал grace — КОГДА релей отпустит клиентскую ногу. Клиент
	// читает до ошибки; окно: ≥ нижней границы (flush не обрезан) и ≤ 3s
	// (half-open накопление не вернулось).
	m.closeAll()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	if el := time.Since(start); el > 2500*time.Millisecond {
		t.Fatalf("закрытие позже grace-резерва: %v", el)
	}
	// нижняя граница (половина окна, scheduler-слак): нога не схлопнулась
	// мгновенно — окно на flush дано
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Fatalf("клиентская нога закрыта раньше grace-окна (%v) — обрыв flush", el)
	}
	awaitCount(t, "close_eof≥1", func() bool { return d.relayCloseEOF.Load() >= 1 })
	awaitCount(t, "active→0", func() bool { return d.relaySessions.Load() == 0 })
}

// TestRelayPipe_ClientEOF_GraceReapsStalledUpstream — обратное направление:
// клиент закрыл сессию (FIN, сокет мёртв), upstream жив и МОЛЧИТ. Второй
// copy не завершится сам — релей обязан закрыть его по истечении grace, а не
// держать 15s/∞. grace=300ms; закрытие на mock — с нижней границей
// («не мгновенно, grace отработал») и верхней («≤11м» в unit-масштабе).
func TestRelayPipe_ClientEOF_GraceReapsStalledUpstream(t *testing.T) {
	m := startKAUpMock(t, false) // держит соединение, молчит
	relayAddr, d := startKARelay(t, m.addr, 300*time.Millisecond)

	conn := connectSession(t, relayAddr)
	up := awaitKA(t, m.sess, "upstream session")

	if err := conn.Close(); err != nil { // FIN+RST снизу, up остаётся жив
		t.Fatalf("client close: %v", err)
	}
	start := time.Now()
	select {
	case <-m.dead:
	case <-time.After(3 * time.Second):
		t.Fatal("застрявшая upstream-нога не закрыта по grace (half-open накопление)")
	}
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Fatalf("закрытие раньше grace-окна (%v) — легитимный flush мог обрезаться", el)
	}
	awaitCount(t, "close_eof=1", func() bool { return d.relayCloseEOF.Load() == 1 })
	_ = up
}

// TestRelayPipe_CloseWait_GraceReapsBothLegs — атрибуция B0 (окно live,
// корректировка координатора): осадок на :1090 — ~1k CLOSE_WAIT, т.е. нога
// релея, ПОЛУЧИВшая FIN от клиента (half-close без полного закрытия сокета —
// леeching ndm-клиент: послал запрос, FIN, сокет держит) и НЕ отдавшая свой
// FIN. Тест фиксирует контракт grace-механизма ровно на этом классе:
// клиентский CloseWrite (FIN, CLOSE_WAIT на relay-стороне) → за grace-окно
// релей отпускает upstream-ногу (m.dead) И закрывает accept-ногу — клиентский
// read обязан получить EOF (FIN от релея), а не висеть вечно: CLOSE_WAIT на
// :1090 не переживает окно. upstream при этом жив и молчит (сам не уходит).
func TestRelayPipe_CloseWait_GraceReapsBothLegs(t *testing.T) {
	m := startKAUpMock(t, false) // молчаливый живой upstream
	relayAddr, d := startKARelay(t, m.addr, 300*time.Millisecond)

	conn := connectSession(t, relayAddr)
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("клиент не *net.TCPConn: %T", conn)
	}
	_ = awaitKA(t, m.sess, "upstream session")

	// клиентский FIN без закрытия сокета — relay-нога входит в CLOSE_WAIT
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	start := time.Now()
	// 1) upstream-нога отпущена по grace
	select {
	case <-m.dead:
	case <-time.After(3 * time.Second):
		t.Fatal("CLOSE_WAIT-сессия: upstream-нога не закрыта по grace")
	}
	// 2) accept-нога тоже закрыта (FIN релея): клиент читает EOF, сокет живого
	//    читателя — иначе CLOSE_WAIT и есть утечка
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 8)); err != io.EOF {
		t.Fatalf("клиент после grace: err = %v, want io.EOF (FIN релея)", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("CLOSE_WAIT держался %v — grace не отработал", el)
	}
	awaitCount(t, "close_eof=1 (закрытие по клиентскому FIN)", func() bool { return d.relayCloseEOF.Load() == 1 })
	awaitCount(t, "active→0 (fd не держим)", func() bool { return d.relaySessions.Load() == 0 })
}

// TestRelayHalfClose_FlushNotCut — легитимный half-close: клиент закрыл
// запись (FIN), но ЖДЁТ ответ; upstream отдаёт данные в окне grace. Ответ
// обязан дойти полностью — grace не обрывает односторонний поток раньше
// времени. grace=1s (окно заведомо длиннее доставки).
func TestRelayHalfClose_FlushNotCut(t *testing.T) {
	m := startKAUpMock(t, false)
	relayAddr, d := startKARelay(t, m.addr, time.Second)

	conn := connectSession(t, relayAddr)
	up := awaitKA(t, m.sess, "upstream session")
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("клиентский сокет не *net.TCPConn: %T", conn)
	}
	if err := tc.CloseWrite(); err != nil { // FIN на запись, чтение живо
		t.Fatalf("CloseWrite: %v", err)
	}
	// upstream пишет ответ ПОСЛЕ FIN клиента (request done, response flowing)
	if _, err := up.Write([]byte("response-after-halfclose")); err != nil {
		t.Fatalf("upstream write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond)) // заметно короче grace
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("ответ после half-close не дошёл: %v", err)
	}
	if string(buf[:n]) != "response-after-halfclose" {
		t.Fatalf("ответ искажён: %q", buf[:n])
	}
	// закрываем upstream — сессия завершается штатно (оба copy.EOF)
	m.closeAll()
	awaitCount(t, "close_eof=1", func() bool { return d.relayCloseEOF.Load() == 1 })
}

// awaitPipeEvent — детерминированное ожидание события шва relayPipeEvents
// ("up" / причина закрытия): wakeup каналом вместо поллинга атомиков.
// Таймаут — предохранитель от дедлока теста, не рабочий бюджет (задача
// D3 v1.19.6: прежние awaitCount-поллинги по 3с транзитно краснели под
// параллельной загрузкой пакета — бюджет против загрузки, не семантика).
func awaitPipeEvent(t *testing.T, d *Daemon, what string) string {
	t.Helper()
	select {
	case ev := <-d.relayPipeEvents:
		return ev
	case <-time.After(10 * time.Second):
		t.Fatalf("timeout waiting for pipe event (%s)", what)
		return ""
	}
}

// TestRelayPipe_CountersInStatus — сквозняк счётчиков: живой pipe =
// active=1; после закрытия серии из двух сессий (eof×2, детерминированный
// клиентский FIN без трафика) — relay_stats в status JSON с причинами,
// active=0 (gauge не течёт).
func TestRelayPipe_CountersInStatus(t *testing.T) {
	m := startKAUpMock(t, true)
	relayAddr, d := startKARelay(t, m.addr, 50*time.Millisecond)
	// шов событий pipe (D3 v1.19.6): "up" приходит строго после
	// relaySessions.Add(1); причина закрытия — строго после noteClose и
	// gauge-декремента этой сессии. Буфер 8 ≥ 3 событий теста — ноль потерь.
	d.relayPipeEvents = make(chan string, 8)

	for i := 0; i < 2; i++ {
		conn := connectSession(t, relayAddr)
		_ = awaitKA(t, m.sess, "upstream session") // pipe пошёл
		// Детерминированная синхронизация вместо прежнего поллинга «m.sess
		// пришёл раньше гейджа на строку»: событие "up" — сам обработчик
		// отчитался о постановке под gauge (своя итерация — своё событие,
		// чтобы close-события не смешивались с чужим "up" в канале).
		if ev := awaitPipeEvent(t, d, "in-flight up"); ev != "up" {
			t.Fatalf("событие pipe #%d = %q, want \"up\"", i+1, ev)
		}
		if i == 0 {
			if st := d.status(); st.RelayStats.Active != 1 {
				t.Fatalf("in-flight active = %d, want 1", st.RelayStats.Active)
			}
		}
		// детерминированный eof-путь: клиент закрывается (FIN), трафика нет;
		// upstream держится молча до grace-схлопывания. Никакого echo-write —
		// иначе гонка возврата copy может классифицировать reset.
		_ = conn.Close()
	}
	m.closeAll()
	// Два события закрытия = обе сессии полностью посчитаны (noteClose +
	// gauge-декремент по событийной гарантии шва) — прямые проверки вместо
	// awaitCount-поллинга «закрыл-и-сразу-проверил».
	for i := 0; i < 2; i++ {
		if ev := awaitPipeEvent(t, d, "close eof"); ev != "eof" {
			t.Fatalf("закрытие #%d классифицировано %q, want \"eof\" (клиентский FIN, без трафика)", i+1, ev)
		}
	}
	if n := d.relayCloseEOF.Load(); n != 2 {
		t.Fatalf("close_eof = %d, want 2", n)
	}
	if n := d.relaySessions.Load(); n != 0 {
		t.Fatalf("active = %d, want 0 (gauge не течёт)", n)
	}

	jsonStr := statusJSON(t, d)
	for _, want := range []string{`"relay_stats"`, `"active":0`, `"close_idle":0`, `"close_eof":2`, `"close_reset":0`, `"udp_active":0`, `"close_udp_idle":0`, `"close_udp_timeout":0`, `"close_udp_eof":0`} {
		if !strings.Contains(jsonStr, want) {
			t.Fatalf("status JSON потерял relay_stats-поле %s: %s", want, jsonStr)
		}
	}
	// relay_stats замыкал хвост до ноги route-loop v1.19.x — теперь перед
	// route_guard; udp-поля ноги obs-cli — внутри блока (правило «новые поля
	// только в конец» не нарушено)
	if !strings.HasSuffix(jsonStr, `,"relay_stats":{"active":0,"close_idle":0,"close_eof":2,"close_reset":0,"udp_active":0,"close_udp_idle":0,"close_udp_timeout":0,"close_udp_eof":0},"route_guard":"off","osc":"","osc_taken_at":"","stack_since":"","osc_budget":"13m0s","relay_guard":"quiet (нет активных эпизодов)"}`+"\n") {
		t.Fatalf("relay_stats+route_guard обязаны замыкать Status-JSON (новые поля — только в конец); хвост: %s", jsonStr[max(0, len(jsonStr)-400):])
	}
}
