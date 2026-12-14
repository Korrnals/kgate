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
// The filter is a minimal UDP/TCP DNS forwarder in the daemon: queries that
// ask ONLY for AAAA records are answered locally with an empty NOERROR
// (authoritative "no IPv6 here"), everything else is relayed to the upstream
// resolver unchanged. DNAT is replaced by REDIRECT --to-ports, so the chain
// points at this process instead of wanDNS.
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
// the LAN. Clients that hardcode an IPv6 address still bypass DNS; that is
// documented in docs/admin/dns.md.
package daemon

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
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

// dnsFilter — the listening filter. udp/tcp are the listeners, dead is the
// supervisor health seam (set on any accept/fatal error inside the loops).
type dnsFilter struct {
	listen   string
	upstream string
	udp      net.PacketConn
	tcp      net.Listener
	dead     atomic.Bool
}

func (f *dnsFilter) alive() bool {
	return f != nil && !f.dead.Load()
}

// startDNSFilter binds UDP+TCP on listen and serves both loops. Both binds
// succeed or an error is returned and NOTHING runs (caller keeps the legacy
// DNAT path — fail-open).
func startDNSFilter(listen, upstream string) (*dnsFilter, error) {
	udp, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("udp bind %s: %w", listen, err)
	}
	tcp, err := net.Listen("tcp", listen)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("tcp bind %s: %w", listen, err)
	}
	f := &dnsFilter{listen: listen, upstream: upstream, udp: udp, tcp: tcp}
	go f.udpLoop()
	go f.tcpLoop()
	return f, nil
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
	if resp, err := exchangeUDP(f.upstream, pkt); err == nil {
		f.udp.WriteTo(resp, addr)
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
		resp, err = exchangeTCP(f.upstream, pkt)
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

// emptyNOERROR builds a header-only reply: QR=1 (response), the query's
// OPCODE and RD echoed back, RA=1 (we are recursion-aware), RCODE=0, all
// counts zero. An empty NOERROR answer for AAAA is the DNS-protocol-correct
// form of "this name has no IPv6 address" — the client moves on to the A
// record instead of hanging.
func emptyNOERROR(query []byte) []byte {
	flags := uint16(0)
	if len(query) >= 4 {
		flags = binary.BigEndian.Uint16(query[2:4])
	}
	opcode := flags & 0x7800 // preserve OPCODE
	rd := flags & 0x0100     // echo Recursion-Desired
	resp := make([]byte, dnsHeaderLen)
	copy(resp[0:2], query[0:2])                                    // ID
	binary.BigEndian.PutUint16(resp[2:4], 0x8000|0x0080|rd|opcode) // QR|RA|RD|OPCODE
	// QDCOUNT/ANCOUNT/NSCOUNT/ARCOUNT stay zero
	return resp
}

// exchangeUDP — one upstream UDP round trip with a single retry (the second
// attempt rides the same socket: packet loss on the WAN hop is the realistic
// failure, port/state churn is not).
func exchangeUDP(upstream string, query []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", upstream, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	for attempt := 0; attempt < 2; attempt++ {
		c.SetDeadline(time.Now().Add(dnsUDPTimeout))
		if _, err = c.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, rerr := c.Read(buf)
		if rerr == nil {
			out := make([]byte, n)
			copy(out, buf[:n])
			return out, nil
		}
		err = rerr
	}
	return nil, err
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

func exchangeTCP(upstream string, query []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", upstream, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeTCPMessage(c, query); err != nil {
		return nil, err
	}
	return readTCPMessage(c)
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
