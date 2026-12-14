package daemon

// Тесты локального DNS-фильтра (1.11.0, dns.aaaa: deny). Проверяются три
// слоя: парсер вопросов (без I/O), синтез пустого NOERROR и живой фильтр
// (UDP/TCP против фейкового upstream на локальных эфемерных портах), плюс
// целостность shell-предохранителя S99kgate.

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// dnsTestQuery собирает минимальный DNS-запрос (RFC 1035 §4.1): полный
// 12-байтный заголовок + один вопрос "example.test" c заданным qtype.
func dnsTestQuery(t *testing.T, id, qtype uint16) []byte {
	t.Helper()
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, id)
	binary.Write(&b, binary.BigEndian, uint16(0x0100)) // RD=1
	for _, cnt := range []uint16{1, 0, 0, 0} {         // QD/AN/NS/AR COUNT
		binary.Write(&b, binary.BigEndian, cnt)
	}
	for _, l := range []string{"example", "test"} {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.WriteByte(0)
	binary.Write(&b, binary.BigEndian, qtype)
	binary.Write(&b, binary.BigEndian, uint16(1)) // QCLASS=IN
	return b.Bytes()
}

func TestDNSAAAAOnly(t *testing.T) {
	cases := []struct {
		name       string
		pkt        []byte
		wantOnly   bool
		wantParsed bool
	}{
		{"только AAAA", dnsTestQuery(t, 0x1234, dnsTypeAAAA), true, true},
		{"только A", dnsTestQuery(t, 0x1234, 1), false, true},
		{"короткий обрывок — не парсим", []byte{0, 1, 2}, false, false},
		{"qdcount=0 — не парсим", dnsTestQuery(t, 1, dnsTypeAAAA)[:12], false, false},
		{"обрезанный вопрос — не парсим", dnsTestQuery(t, 1, dnsTypeAAAA)[:20], false, false},
	}
	for _, c := range cases {
		only, ok := dnsAAAAOnly(c.pkt)
		if ok != c.wantParsed || (ok && only != c.wantOnly) {
			t.Fatalf("%s: got (only=%v ok=%v), want (only=%v ok=%v)", c.name, only, ok, c.wantOnly, c.wantParsed)
		}
	}
	// враждебный length-октет QNAME, ведущий за пределы пакета
	hostile := dnsTestQuery(t, 1, dnsTypeAAAA)
	hostile[12] = 0x7F
	if _, ok := dnsAAAAOnly(hostile); ok {
		t.Fatal("hostile qname: пакет должен быть признан некорректным, а не прочтён")
	}
}

func TestEmptyNOERROR(t *testing.T) {
	q := dnsTestQuery(t, 0xBEEF, dnsTypeAAAA)
	resp := emptyNOERROR(q)
	if len(resp) != dnsHeaderLen {
		t.Fatalf("длина ответа %d, want header-only %d", len(resp), dnsHeaderLen)
	}
	if got := binary.BigEndian.Uint16(resp[0:2]); got != 0xBEEF {
		t.Fatalf("ID %x, want beef (эхо запроса)", got)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		t.Fatal("QR не выставлен — клиент примет ответ за запрос")
	}
	if flags&0x0080 == 0 {
		t.Fatal("RA не выставлен")
	}
	if flags&0x0100 == 0 {
		t.Fatal("RD из запроса не эхируется")
	}
	if flags&0x000F != 0 {
		t.Fatalf("rcode %d, want NOERROR(0)", flags&0x000F)
	}
	for i := 4; i < 12; i += 2 {
		if binary.BigEndian.Uint16(resp[i:i+2]) != 0 {
			t.Fatalf("count-поле %d не нулевое — ответ не пустой", i)
		}
	}
}

// fakeUpstream — фейковый DNS-upstream: UDP и TCP на ОДНОМ порту (как у
// реального резолвера — фильтр dial'ит оба транспорта на один адрес),
// отвечает cannedResponse на всё.
func fakeUpstream(t *testing.T, cannedResponse []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				msg, err := readTCPMessage(c)
				if err != nil {
					c.Close()
					return
				}
				_ = msg
				writeTCPMessage(c, cannedResponse)
				c.Close()
			}(c)
		}
	}()

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, caddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(cannedResponse, caddr)
			_ = n
		}
	}()
	return addr
}

func udpQuery(t *testing.T, filterAddr string, pkt []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("udp", filterAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("нет ответа от фильтра: %v", err)
	}
	return buf[:n]
}

func TestFilterUDP_AAAAAnsweredLocally(t *testing.T) {
	// upstream на заведомо закрытом порту: если фильтр решит форвардить —
	// тест падает по таймауту, доказывая что AAAA обслужен локально
	f, err := startDNSFilter("127.0.0.1:0", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer f.stop()
	if !f.alive() {
		t.Fatal("свежий фильтр должен быть alive")
	}
	query := dnsTestQuery(t, 0x0AAA, dnsTypeAAAA)
	resp := udpQuery(t, f.udp.LocalAddr().String(), query)
	want := emptyNOERROR(query)
	if !bytes.Equal(resp, want) {
		t.Fatalf("пустой NOERROR не совпал: got %v want %v", resp, want)
	}
}

func TestFilterUDP_AForwarded(t *testing.T) {
	canned := dnsTestQuery(t, 0x7777, 1) // любой валидный байт-стрим как «ответ»
	up := fakeUpstream(t, canned)
	f, err := startDNSFilter("127.0.0.1:0", up)
	if err != nil {
		t.Fatal(err)
	}
	defer f.stop()
	resp := udpQuery(t, f.udp.LocalAddr().String(), dnsTestQuery(t, 0x0041, 1))
	if !bytes.Equal(resp, canned) {
		t.Fatalf("A-запрос не ретранслирован: got %v want %v", resp, canned)
	}
}

func TestFilterTCP_AAAAAndForward(t *testing.T) {
	canned := dnsTestQuery(t, 0x3131, 1)
	up := fakeUpstream(t, canned)
	f, err := startDNSFilter("127.0.0.1:0", up)
	if err != nil {
		t.Fatal(err)
	}
	defer f.stop()

	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", f.tcp.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}

	// AAAA по TCP — локальный пустой NOERROR без upstream
	c := dial()
	if err := writeTCPMessage(c, dnsTestQuery(t, 0x0AAA, dnsTypeAAAA)); err != nil {
		t.Fatal(err)
	}
	resp, err := readTCPMessage(c)
	c.Close()
	if err != nil || resp[0] != 0x0A {
		t.Fatalf("tcp AAAA: err=%v resp=%v", err, resp)
	}

	// A по TCP — форвард во framed-форме
	c2 := dial()
	if err := writeTCPMessage(c2, dnsTestQuery(t, 0x0041, 1)); err != nil {
		t.Fatal(err)
	}
	resp2, err := readTCPMessage(c2)
	c2.Close()
	if err != nil {
		t.Fatalf("tcp A: %v", err)
	}
	if !bytes.Equal(resp2, canned) {
		t.Fatalf("tcp A: ретрансляция не совпала")
	}
}

func TestPortOfListen(t *testing.T) {
	cases := map[string]string{
		":5399":          "5399",
		"127.0.0.1:6000": "6000",
		"":               "5399",
		"мусор":          "5399",
		"127.0.0.1:x":    "5399",
	}
	for in, want := range cases {
		if got := portOfListen(in); got != want {
			t.Fatalf("portOfListen(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDNSRedirectRule(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Daemon.DNSFilterListen = ":5399"

	d.cfg.DNS.AAAA = "allow"
	if got := d.dnsRedirectRule("udp"); !strings.Contains(got, "DNAT --to-destination 77.88.8.8") {
		t.Fatalf("allow: ожидался легаси-DNAT, got %q", got)
	}
	d.cfg.DNS.AAAA = "deny"
	if got := d.dnsRedirectRule("tcp"); !strings.Contains(got, "REDIRECT --to-ports 5399") {
		t.Fatalf("deny: ожидался REDIRECT на 5399, got %q", got)
	}
}

// TestS99SafetyHook — payload-целостность: shell-предохранитель (восстановле-
// ние direct-DNAT после stop при REDIRECT-форме) обязан сидеть в
// examples/S99kgate — именно он копируется Makefile в payload.
func TestS99SafetyHook(t *testing.T) {
	b, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	s := string(b)
	for _, must := range []string{"grep -q \"REDIRECT\"", "DNAT --to-destination 77.88.8.8"} {
		if !strings.Contains(s, must) {
			t.Fatalf("S99kgate потерял предохранитель dns.aaaa: нет %q", must)
		}
	}
}
