// Local AAAA filter (1.11.0, dns.aaaa: deny). kgate hijacks LAN DNS with the
// SBREDIRECT nat chain (former rc-redirect). Historically the chain DNATs
// port 53 straight to the clean upstream resolver (wanDNS) — answers come
// back verbatim, INCLUDING AAAA records. On this stack that is a poison
// combination: the router has no global IPv6 route at all (only link-local,
// /proc/net/if_inet6), so every client that picks an AAAA answer first hangs
// until timeout (field 2026-12-14: all transmissiond announces to the
// kinozal mirrors stalled on AAAA, downloads at zero; curl -4 answered in
// 0.15s while curl -6 hung the full timeout on the SAME tracker).
//
// TWO interception paths are required on KeeneticOS (found live, 15.12):
//  1. LAN clients → PREROUTING. ndm installs its own _NDM_HOTSPOT_DNSREDIR
//     BEFORE our chain and REDIRECTs "DNS addressed to the router itself"
//     into its internal resolver ingress (:41101) — an appended SBREDIRECT
//     never sees that traffic. The deny mode therefore inserts SBREDIRECT at
//     POSITION 1 of PREROUTING, catching both router-destined and
//     external-destined LAN DNS.
//  2. Router-local processes → OUTPUT. /etc/resolv.conf points at 127.0.0.1,
//     so transmissiond (and every local process) talks to the ndm resolver
//     over loopback — PREROUTING never applies. A nat OUTPUT rule redirects
//     LOOPBACK DNS to the filter as well.
//
// LOOP PREVENTION: the filter's own upstream is the ndm resolver itself
// (127.0.0.1:53 — static "ip host" zone, cache and the operator's upstream
// config all stay in force). Its upstream socket binds a FIXED source port
// (dnsUpstreamPort) which the OUTPUT rule excludes (`! --sport`), so the
// filter's exchanges are never re-intercepted by its own rule. ndm's
// external upstream queries and sing-box's dns module (dst ≠ 127.0.0.1) are
// not matched by the OUTPUT rule — no other loop is possible.
//
// Degradation discipline (the LAN DNS must survive the daemon):
//   - bind failure at boot  → filter stays off, chain keeps the legacy DNAT
//     (fail-open to pre-1.11 behaviour, loud log line);
//   - supervisor tick       → restarts a dead filter and re-applies the chain;
//   - SIGTERM/SIGINT        → chain restored to direct DNAT before exit;
//   - S99kgate stop         → same restore as a shell fallback for kill -9
//     (examples/S99kgate, the second line of defence).
//
// Scope honesty: the filter strips AAAA ANSWERS, it does not disable IPv6 on
// the LAN. Clients that hardcode an IPv6 address still bypass DNS; Keenetic
// per-segment DNS-filter profiles are bypassed too (one filter for everyone).
// TCP DNS from router-local processes is NOT redirected (the OUTPUT rule is
// UDP-only to keep the loop-proof source-port contract simple) — musl/glibc
// resolvers speak UDP first; TCP loopback DNS stays unfiltered and is
// documented in docs/admin/dns.md.
package daemon

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// dnsTypeAAAA — RFC 1035 type 28 (IPv6 address query).
const dnsTypeAAAA = 28

// dnsHeaderLen — DNS message header is 12 bytes (RFC 1035 §4.1.1).
const dnsHeaderLen = 12

// dnsUDPTimeout — budget for one upstream UDP exchange; a stalled upstream
// must degrade to a client-side SERVFAIL retry, never to a hung daemon
// goroutine.
const dnsUDPTimeout = 4 * time.Second

// dnsUpstreamPort — the FIXED source port of the filter's upstream exchanges
// (the filter dials the ndm resolver at 127.0.0.1:53 from this port). The
// nat OUTPUT rule excludes this port (`! --sport`), which is what keeps the
// interception from feeding on itself. Keep in sync with the iptables
// builders (dnsFilterIptablesScript / dnsDirectIptablesScript) and S99kgate.
const dnsUpstreamPort = "5398"

// dnsUpstreamAddr — the filter's upstream: the NDM resolver on loopback
// (static "ip host" zone, cache and the operator's upstream config all stay
// in force). External upstreams (ISP/DoH) are queried by ndm itself — the
// OUTPUT loopback rule does not match them (dst ≠ 127.0.0.1), no loop.
const dnsUpstreamAddr = "127.0.0.1:53"

// dnsFilter — the listening filter. udp/tcp are the client listeners, upUDP
// is the SHARED loopback upstream socket (fixed source port, transaction-ID
// demux), dead is the supervisor health seam.
type dnsFilter struct {
	listen       string
	upstreamAddr *net.UDPAddr
	upTCPAddr    *net.TCPAddr
	upUDP        *net.UDPConn
	udp          net.PacketConn
	tcp          net.Listener
	dead         atomic.Bool

	pendMu  sync.Mutex
	pending map[uint16]chan []byte
	lastTID uint16     // deterministic fallback counter (under pendMu only)
	tcpUpMu sync.Mutex // serializes the loopback TCP upstream conn (fixed local port)
}

func (f *dnsFilter) alive() bool {
	return f != nil && !f.dead.Load()
}

// randTID — криптостойкий transaction id (каскад P2, TID-forgery): прежний
// последовательный счётчик позволял локальному процессу угадать tid и
// вклинить поддельный ответ upstream через общий 127.0.0.1. false = crypto/rand
// недоступен (не ожидается) — вызывающий уходит в детерминированный фолбэк.
func randTID() (uint16, bool) {
	var b [2]byte
	if _, err := crand.Read(b[:]); err != nil {
		return 0, false
	}
	return binary.BigEndian.Uint16(b[:]), true
}

// registerTID — a transaction id not currently in flight, REGISTERED for the
// exchange in the same critical section. Primary source — crypto/rand;
// deterministic counter is only a fallback. Волна 2 P3 (TID-гонка): прежний
// nextTID отпускал pendMu после проверки, а exchangeUDP брал её снова для
// вставки — два конкурентных exchange могли вытянуть ОДИН И ТОТ ЖЕ свободный
// tid (оба check'а прошли до чьей-либо вставки), вторая вставка молча
// затирала канал первой и её ответ терялся. Draw+check+insert под ОДИН
// pendMu hold делает регистрацию атомарной — потерянных обменов нет.
// Волна 3 P3 (исчерпание): детерминированный фолбэк ограничен ПОЛНЫМ
// проходом (65536) — прежний вечный for{} внутри pendMu при всех tid в
// полёте дедлокил фильтр (каждый exchange ждал pendMu). На исчерпании
// ch == nil: карту не трогаем — при полном registry ЛЮБОЙ tid чужой, и
// «вернуть нерегистрированный tid» невозможно без сноса чужой регистрации
// removeTID или поддельной доставки ответа чужому exchange. exchangeUDP честно
// отвечает ошибкой — деградация вместо дедлока.
func (f *dnsFilter) registerTID() (uint16, chan []byte) {
	f.pendMu.Lock()
	defer f.pendMu.Unlock()
	ch := make(chan []byte, 1)
	for attempt := 0; attempt < 64; attempt++ {
		tid, ok := randTID()
		if !ok {
			break // crypto/rand unavailable — deterministic fallback below
		}
		if _, busy := f.pending[tid]; !busy {
			f.pending[tid] = ch
			return tid, ch
		}
	}
	for i := 0; i < 65536; i++ {
		f.lastTID++
		if _, busy := f.pending[f.lastTID]; !busy {
			f.pending[f.lastTID] = ch
			return f.lastTID, ch
		}
	}
	return 0, nil // exhausted (65536 in flight): no map mutation — caller fails the attempt honestly
}

// removeTID — снятие регистрации exchange (ответ получен / таймаут / отказ
// записи). Единственная точка delete под pendMu вне upstreamLoop.
func (f *dnsFilter) removeTID(tid uint16) {
	f.pendMu.Lock()
	delete(f.pending, tid)
	f.pendMu.Unlock()
}

// startDNSFilter binds UDP+TCP on listen plus the shared loopback upstream
// socket, and serves all three loops. Everything binds or an error is
// returned and NOTHING runs (caller keeps the legacy DNAT path — fail-open).
// bindBoth — ОБА сокетаListen-адреса биндятся одной атомарной попыткой с
// ретраем (каскад-2, TOCTOU): прежняя последовательность udp→tcp между двумя
// bind'ами оставляла окно, где конкурент занимал tcp — udp закрывался, фильтр
// целиком уходил в fail-open на ровном месте. Ретрай закрывает частичный
// захват и переигрывает пару целиком (TCP первым: он чаще оспариваем).
func bindBoth(listen string) (net.PacketConn, net.Listener, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
		tcp, err := net.Listen("tcp", listen)
		if err != nil {
			lastErr = fmt.Errorf("tcp bind %s: %w", listen, err)
			continue
		}
		udp, err := net.ListenPacket("udp", listen)
		if err != nil {
			tcp.Close() // частичный захват не оставляем — udp-сироты нет
			lastErr = fmt.Errorf("udp bind %s: %w", listen, err)
			continue
		}
		return udp, tcp, nil
	}
	return nil, nil, lastErr
}

func startDNSFilter(listen, upstream string) (*dnsFilter, error) {
	udp, tcp, err := bindBoth(listen)
	if err != nil {
		return nil, err
	}
	uaddr, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		udp.Close()
		tcp.Close()
		return nil, fmt.Errorf("upstream addr %s: %w", upstream, err)
	}
	taddr, err := net.ResolveTCPAddr("tcp", upstream)
	if err != nil {
		udp.Close()
		tcp.Close()
		return nil, fmt.Errorf("upstream tcp addr %s: %w", upstream, err)
	}
	// анти-петля: фиксированный source-port upstream (см. dnsUpstreamPort)
	up, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: mustPort(dnsUpstreamPort)})
	if err != nil {
		udp.Close()
		tcp.Close()
		return nil, fmt.Errorf("upstream bind 127.0.0.1:%s: %w (анти-петлевой порт занят)", dnsUpstreamPort, err)
	}
	f := &dnsFilter{
		listen:       listen,
		upstreamAddr: uaddr,
		upTCPAddr:    taddr,
		upUDP:        up,
		udp:          udp,
		tcp:          tcp,
		pending:      map[uint16]chan []byte{},
	}
	go f.upstreamLoop()
	go f.udpLoop()
	go f.tcpLoop()
	return f, nil
}

func mustPort(p string) int {
	n, err := strconv.Atoi(p)
	if err != nil {
		return 5398
	}
	return n
}

func (f *dnsFilter) stop() {
	if f == nil {
		return
	}
	if f.udp != nil {
		f.udp.Close()
	}
	if f.tcp != nil {
		f.tcp.Close()
	}
	if f.upUDP != nil {
		f.upUDP.Close()
	}
}

// sameUDPAddr — точное совпадение адреса отправителя (IP+порт).
func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

// upstreamLoop — the shared upstream socket reader: dispatches responses to
// waiting exchanges by transaction id (kernel demuxes by tuple, but ALL
// exchanges share one tuple here, so the id is the only discriminator).
// The upstream is FIXED (127.0.0.1:53) and responses are accepted ONLY from
// that exact address (каскад P2, TID-forgery: датаграмма с угаданным/подсмотренным
// tid с чужого сокета — подделка ответа; дропается без ответа).
func (f *dnsFilter) upstreamLoop() {
	buf := make([]byte, 4096)
	for {
		n, src, err := f.upUDP.ReadFromUDP(buf)
		if err != nil {
			f.dead.Store(true) // closed by stop() or a fatal local error
			return
		}
		if !sameUDPAddr(src, f.upstreamAddr) {
			continue // forged/stale datagram from a foreign socket — drop
		}
		if n < 2 {
			continue
		}
		tid := binary.BigEndian.Uint16(buf[0:2])
		f.pendMu.Lock()
		ch, ok := f.pending[tid]
		f.pendMu.Unlock()
		if !ok {
			continue // stale/unsolicited — drop
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		select {
		case ch <- resp:
		default:
		}
	}
}

// exchangeUDP — one upstream round trip over the shared loopback socket.
// The query id is rewritten to an in-flight-safe tid and the response carries
// it back; the caller rewrites the CLIENT's id onto the reply (see answerUDP).
// Single retry: packet loss on a loopback hop is essentially impossible, the
// retry covers ndm briefly dropping into a reload.
func (f *dnsFilter) exchangeUDP(query []byte) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		tid, ch := f.registerTID() // draw+check+insert атомарно (волна 2 P3)
		if ch == nil {             // registry исчерпан (волна 3 P3): честная ошибка, не отправка в чужой tid
			lastErr = fmt.Errorf("tid registry exhausted (65536 in flight)")
			continue
		}
		_, werr := f.upUDP.WriteTo(cloneWithID(query, tid), f.upstreamAddr)
		if werr != nil {
			f.removeTID(tid)
			return nil, werr
		}
		select {
		case resp := <-ch:
			f.removeTID(tid)
			return resp, nil
		case <-time.After(dnsUDPTimeout):
			f.removeTID(tid)
			lastErr = fmt.Errorf("upstream timeout (tid %d)", tid)
		}
	}
	return nil, lastErr
}

// exchangeTCP — serialized (fixed loopback local port, one conn at a time;
// TCP DNS is the rare path). SetLinger(0): the upstream closes first after
// answering, and a lingering TIME_WAIT would EADDRINUSE the next serialized
// dial of the same 4-tuple — abort-close (RST) keeps the port reusable.
func (f *dnsFilter) exchangeTCP(query []byte) ([]byte, error) {
	f.tcpUpMu.Lock()
	defer f.tcpUpMu.Unlock()
	c, err := net.DialTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: mustPort(dnsUpstreamPort)}, f.upTCPAddr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.SetLinger(0)
	if err := writeTCPMessage(c, query); err != nil {
		return nil, err
	}
	return readTCPMessage(c)
}

// udpLoop — one goroutine per query: home-LAN DNS volume is trivial and the
// upstream exchange blocks for up to dnsUDPTimeout.
func (f *dnsFilter) udpLoop() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := f.udp.ReadFrom(buf)
		if err != nil {
			f.dead.Store(true) // closed by stop() or a fatal local error
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go f.answerUDP(pkt, addr)
	}
}

func (f *dnsFilter) answerUDP(pkt []byte, addr net.Addr) {
	onlyAAAA, ok := dnsAAAAOnly(pkt)
	if !ok {
		return // malformed — drop silently (client retries, as with any loss)
	}
	if onlyAAAA {
		f.udp.WriteTo(emptyNOERROR(pkt), addr)
		return
	}
	if resp, err := f.exchangeUDP(pkt); err == nil {
		// ответ несёт НАШ tid — клиент ждёт свой ID
		f.udp.WriteTo(withID(resp, pkt[0:2]), addr)
	}
}

// tcpLoop — RFC 1035 §4.2.2 framing: 2-byte big-endian length prefix.
func (f *dnsFilter) tcpLoop() {
	for {
		conn, err := f.tcp.Accept()
		if err != nil {
			f.dead.Store(true)
			return
		}
		go f.serveTCP(conn)
	}
}

func (f *dnsFilter) serveTCP(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	pkt, err := readTCPMessage(conn)
	if err != nil {
		return
	}
	onlyAAAA, ok := dnsAAAAOnly(pkt)
	if !ok {
		return
	}
	var resp []byte
	if onlyAAAA {
		resp = emptyNOERROR(pkt)
	} else {
		resp, err = f.exchangeTCP(pkt)
		if err != nil {
			return
		}
	}
	writeTCPMessage(conn, resp)
}

// dnsAAAAOnly walks the question section (RFC 1035 §4.1.2) and reports
// whether EVERY question is AAAA. ok=false on any malformed or truncated
// packet — the caller must not guess on partial data. Multiple questions in
// one query are pathological per RFC, but if a client sends a mixed batch we
// conservatively FORWARD it upstream (stripping one of several answers is a
// protocol lie; forwarding keeps every answer truthful).
func dnsAAAAOnly(pkt []byte) (onlyAAAA bool, ok bool) {
	if len(pkt) < dnsHeaderLen {
		return false, false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qd == 0 {
		return false, false
	}
	pos := dnsHeaderLen
	onlyAAAA = true
	for i := 0; i < qd; i++ {
		// QNAME: labels until the zero octet; guard against a length octet
		// pointing past the buffer (corrupt or hostile packet).
		for {
			if pos >= len(pkt) {
				return false, false
			}
			l := int(pkt[pos])
			pos++
			if l == 0 {
				break
			}
			pos += l
		}
		if pos+4 > len(pkt) {
			return false, false
		}
		qtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
		pos += 4 // QTYPE + QCLASS
		if qtype != dnsTypeAAAA {
			onlyAAAA = false
		}
	}
	return onlyAAAA, true
}

// emptyNOERROR builds the local AAAA reply: the query's QUESTION SECTION is
// echoed back (QDCOUNT = the query's count + the original QNAME/QTYPE/QCLASS
// bytes), ANCOUNT/NSCOUNT/ARCOUNT stay zero. Flags: QR=1, AA=1 (the filter
// answers for the filtered AAAA space), OPCODE and RD echoed, RA=1,
// RCODE=NOERROR. An empty NOERROR answer for AAAA is the DNS-protocol-correct
// form of "this name has no IPv6 address" — the client moves on to the A
// record instead of hanging.
//
// Why the question echo is LOAD-BEARING (field tcpdump, 16.12, M1 window):
// the previous header-only form carried QDCOUNT=0, and a real client
// (busybox nslookup — trace caught in the field) DISCARDS a response whose
// question section does not match the query it sent, then retransmits 3×1s —
// 3.00s per AAAA resolve. RFC 1035 clients match responses against the
// question; a question-less response is unrecognizable, not "empty".
func emptyNOERROR(query []byte) []byte {
	flags := uint16(0)
	if len(query) >= 4 {
		flags = binary.BigEndian.Uint16(query[2:4])
	}
	opcode := flags & 0x7800 // preserve OPCODE
	rd := flags & 0x0100     // echo Recursion-Desired
	header := make([]byte, dnsHeaderLen)
	copy(header[0:2], query)                                                // ID (copy() clips to min length — no panic on short input)
	binary.BigEndian.PutUint16(header[2:4], 0x8000|0x0400|0x0080|rd|opcode) // QR|AA|RA|RD|OPCODE
	qs, qd, ok := questionSection(query)
	if !ok {
		// Недостижимо в живом пути: answerUDP/serveTCP вызывают после того,
		// как dnsAAAAOnly прогнал ТОТ ЖЕ walk (ok=true). На произвольном
		// вводе деградируем к header-only форме, не гадая о вопросе.
		return header
	}
	binary.BigEndian.PutUint16(header[4:6], uint16(qd)) // QDCOUNT = эхо вопросов (обычно 1)
	resp := make([]byte, 0, dnsHeaderLen+len(qs))
	resp = append(resp, header...)
	resp = append(resp, qs...)
	return resp
}

// questionSection — wire-байты вопрос-секции запроса (с 12-го байта до конца
// последнего вопроса) и число вопросов. Границы считает walk, БАЙТ-В-БАЙТ
// повторяющий dnsAAAAOnly: оба парсера обязаны видеть одну границу, иначе
// эхо разъехалось бы с валидацией. ok=false на обрыве/мусоре.
func questionSection(query []byte) (qs []byte, n int, ok bool) {
	if len(query) < dnsHeaderLen {
		return nil, 0, false
	}
	qd := int(binary.BigEndian.Uint16(query[4:6]))
	if qd == 0 {
		return nil, 0, false
	}
	pos := dnsHeaderLen
	for i := 0; i < qd; i++ {
		for {
			if pos >= len(query) {
				return nil, 0, false
			}
			l := int(query[pos])
			pos++
			if l == 0 {
				break
			}
			pos += l
		}
		if pos+4 > len(query) {
			return nil, 0, false
		}
		pos += 4 // QTYPE + QCLASS
	}
	return query[dnsHeaderLen:pos], qd, true
}

// cloneWithID / withID — transaction-id surgery for the shared upstream
// socket (query goes out with our tid, reply comes back to the client with
// the client's original id).
func cloneWithID(query []byte, tid uint16) []byte {
	out := make([]byte, len(query))
	copy(out, query)
	binary.BigEndian.PutUint16(out[0:2], tid)
	return out
}

func withID(msg, id []byte) []byte {
	if len(msg) >= 2 && len(id) >= 2 {
		msg[0], msg[1] = id[0], id[1]
	}
	return msg
}

// readTCPMessage / writeTCPMessage — RFC 1035 §4.2.2 length-prefixed framing.
func readTCPMessage(c net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, fmt.Errorf("tcp dns: zero-length message")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeTCPMessage(c net.Conn, msg []byte) error {
	if len(msg) > 0xFFFF {
		return fmt.Errorf("tcp dns: message over 64KiB")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.Write(msg)
	return err
}

// portOfListen extracts the numeric port from a listen addr (":5399" →
// "5399") for the iptables REDIRECT --to-ports argument. An unparseable
// listen addr falls back to the shipped default.
func portOfListen(listen string) string {
	_, p, err := net.SplitHostPort(listen)
	if err != nil || p == "" {
		return "5399"
	}
	if _, err := strconv.Atoi(p); err != nil {
		return "5399"
	}
	return p
}
