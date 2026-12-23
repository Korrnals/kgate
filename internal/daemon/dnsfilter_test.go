package daemon

// Тесты локального DNS-фильтра (1.11.0, dns.aaaa: deny). Проверяются три
// слоя: парсер вопросов (без I/O), синтез пустого NOERROR и живой фильтр
// (UDP/TCP против echo-фейка на локальных эфемерных портах, включая
// конкурентные обмены через общий анти-петлевой upstream-сокет), билдеры
// iptables-скриптов обеих форм и целостность shell-предохранителя S99kgate.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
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
	hostile[dnsHeaderLen] = 0x7F
	if _, ok := dnsAAAAOnly(hostile); ok {
		t.Fatal("hostile qname: пакет должен быть признан некорректным, а не прочтён")
	}
}

// TestEmptyNOERROR — контракт пустого NOERROR (поле 16.12, tcpdump): ответ
// ОБЯЗАН нести question-секцию запроса (QDCOUNT=1 + байт-в-байт эхо имени,
// qtype, qclass). Прежний header-only ответ с QDCOUNT=0 реальный клиент
// (busybox nslookup) отбрасывал и ретрансмитил 3×1s — 3.00s на каждый AAAA.
// Прежний вариант этого теста ассертил именно QDCOUNT=0 — он кодировал
// дефект и переписан вместе с фиксом.
func TestEmptyNOERROR(t *testing.T) {
	q := dnsTestQuery(t, 0xBEEF, dnsTypeAAAA)
	resp := emptyNOERROR(q)
	if got := binary.BigEndian.Uint16(resp[0:2]); got != 0xBEEF {
		t.Fatalf("ID %x, want beef (эхо запроса)", got)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		t.Fatal("QR не выставлен — клиент примет ответ за запрос")
	}
	if flags&0x0400 == 0 {
		t.Fatal("AA не выставлен — фильтр отвечает авторитативно для отфильтрованного AAAA")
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
	if got := binary.BigEndian.Uint16(resp[4:6]); got != 1 {
		t.Fatalf("QDCOUNT %d, want 1 — ответ без question-секции реальный клиент отбросит (поле 16.12)", got)
	}
	for _, i := range []int{6, 8, 10} { // ANCOUNT/NSCOUNT/ARCOUNT — пустой ответ
		if binary.BigEndian.Uint16(resp[i:i+2]) != 0 {
			t.Fatalf("count-поле %d не нулевое — ответ не пустой", i)
		}
	}
	if !bytes.Equal(resp[dnsHeaderLen:], q[dnsHeaderLen:]) {
		t.Fatalf("question-секция не совпала байт-в-байт:\n got %v\nwant %v", resp[dnsHeaderLen:], q[dnsHeaderLen:])
	}
	// хвост вопроса — явно qtype=AAAA, qclass=IN (не полагаемся только на
	// равенство срезов)
	tail := resp[len(resp)-4:]
	if binary.BigEndian.Uint16(tail[0:2]) != dnsTypeAAAA || binary.BigEndian.Uint16(tail[2:4]) != 1 {
		t.Fatalf("хвост вопроса не AAAA/IN: %v", tail)
	}
}

// dnsMultiQuery — запрос с НЕСКОЛЬКИМИ вопросами (pathological по RFC 1035,
// но dnsAAAAOnly пропускает в emptyNOERROR батчи «все вопросы — AAAA»).
func dnsMultiQuery(t *testing.T, id uint16, qtypes []uint16) []byte {
	t.Helper()
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, id)
	binary.Write(&b, binary.BigEndian, uint16(0x0100))      // RD=1
	binary.Write(&b, binary.BigEndian, uint16(len(qtypes))) // QDCOUNT
	binary.Write(&b, binary.BigEndian, uint16(0))           // AN/NS/AR = 0
	binary.Write(&b, binary.BigEndian, uint16(0))
	binary.Write(&b, binary.BigEndian, uint16(0))
	for _, qtype := range qtypes {
		for _, l := range []string{"multi", "test"} {
			b.WriteByte(byte(len(l)))
			b.WriteString(l)
		}
		b.WriteByte(0)
		binary.Write(&b, binary.BigEndian, qtype)
		binary.Write(&b, binary.BigEndian, uint16(1)) // QCLASS=IN
	}
	return b.Bytes()
}

// TestEmptyNOERROR_MultiQuestionEcho — несколько вопросов эхируются ВСЕ:
// QDCOUNT=3 и полная question-секция (совместимость по RFC 1035 §4.1.2,
// батч обязан вернуться узнаваемым для каждого вопроса).
func TestEmptyNOERROR_MultiQuestionEcho(t *testing.T) {
	q := dnsMultiQuery(t, 0x0F0F, []uint16{dnsTypeAAAA, dnsTypeAAAA, dnsTypeAAAA})
	resp := emptyNOERROR(q)
	if got := binary.BigEndian.Uint16(resp[4:6]); got != 3 {
		t.Fatalf("QDCOUNT %d, want 3 (эхо всех вопросов)", got)
	}
	if !bytes.Equal(resp[dnsHeaderLen:], q[dnsHeaderLen:]) {
		t.Fatalf("multi-question-секция не совпала байт-в-байт:\n got %v\nwant %v", resp[dnsHeaderLen:], q[dnsHeaderLen:])
	}
}

// strictClientAccepts — СТРОГАЯ версия тест-пира (dnsprobe respOK принимает
// QDCOUNT=0): реальный клиент (busybox nslookup, tcpdump-трасса 16.12)
// сопоставляет ответ с запросом — чужой tid, не-ответ, не-NOERROR, ответ БЕЗ
// question-секции или с чужим вопросом ОТБРАСЫВАЕТСЯ. Запросы харнесса —
// header+question (без AR), поэтому question-секция запроса = query[12:].
func strictClientAccepts(resp, query []byte) bool {
	if len(resp) < dnsHeaderLen || len(query) < dnsHeaderLen {
		return false
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return false // чужой tid
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 0 {
		return false // не ответ или не NOERROR
	}
	if binary.BigEndian.Uint16(resp[4:6]) != binary.BigEndian.Uint16(query[4:6]) {
		return false // QDCOUNT не эхирован (дефект прод-формы 1.11.0)
	}
	for _, i := range []int{6, 8, 10} { // AN/NS/AR — пустой ответ
		if binary.BigEndian.Uint16(resp[i:i+2]) != 0 {
			return false
		}
	}
	return bytes.Equal(resp[dnsHeaderLen:], query[dnsHeaderLen:])
}

// TestFilterUDP_CollisionBurstStrictClient — конкурентный «collision-burst»
// (AAAA+A «коллизия» реального резолва: клиент спрашивает оба типа имени)
// startDNSFilterRetry — обёртка полнопакетной приёмки -count=10 -race
// (тикет 6a7b5559-адденд, авторизовано координатором 23.12): анти-петлевой
// порт 5398 — прод-константа (dnsUpstreamPort, seam'а для инжекции нет), и
// в raced-прогоне полного пакета он эпизодически занят в момент старта
// фильтра (коллизия ловилась 2 из 3 полных raced-прогонов; соло и unraced —
// чисто, внешний держатель на коробке не обнаружен). Ретрай ТОЛЬКО класса
// «5398 занят», коротким окном; любой другой отказ — громкий Fatal без
// маскировки. Сайты с собственной семантикой отказа (TCPBusy, repro-skip
// полевой коробки) на обёртку не переключены сознательно.
func startDNSFilterRetry(t *testing.T, listen, upstream string) *dnsFilter {
	t.Helper()
	const attempts = 40
	for i := 0; ; i++ {
		f, err := startDNSFilter(listen, upstream)
		if err == nil {
			return f
		}
		if i == attempts-1 || !strings.Contains(err.Error(), dnsUpstreamPort) {
			t.Fatalf("startDNSFilter: %v (попытка %d/%d)", err, i+1, attempts)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// через живой фильтр, каждый ответ валидируется строгим клиентом: до фикса
// AAAA-нога отбрасывалась бы (QDCOUNT=0) — тот самый полевой 3.00s.
func TestFilterUDP_CollisionBurstStrictClient(t *testing.T) {
	up := fakeUpstream(t)
	f := startDNSFilterRetry(t, "127.0.0.1:0", up)
	defer f.stop()
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := uint16(0x2000 + i)
			if i%2 == 0 {
				q := dnsTestQuery(t, id, dnsTypeAAAA)
				resp := udpQuery(t, f.udp.LocalAddr().String(), q)
				if !strictClientAccepts(resp, q) {
					errs <- fmt.Errorf("AAAA id=%#x: строгий клиент отбросил ответ %v (QDCOUNT/question)", id, resp)
					return
				}
			} else {
				// A-нога коллизии уходит в upstream — ID клиента возвращён
				q := dnsTestQuery(t, id, 1)
				resp := udpQuery(t, f.udp.LocalAddr().String(), q)
				if len(resp) < 2 || resp[0] != byte(id>>8) || resp[1] != byte(id) || resp[2]&0x80 == 0 {
					errs <- fmt.Errorf("A id=%#x: ответ потерян/чужой: %v", id, resp)
					return
				}
			}
			errs <- nil
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// fakeUpstream — фейковый DNS-upstream: UDP и TCP на ОДНОМ порту (как у
// реального резолвера — фильтр dial'ит оба транспорта на один адрес).
// Режим echo: ответ строится ИЗ запроса (ID тот же, QR выставлен) — это
// доказывает demux по transaction-id в общем анти-петлевом сокете.
func fakeUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	echo := func(pkt []byte) []byte {
		out := make([]byte, len(pkt))
		copy(out, pkt)
		if len(out) >= 4 {
			out[2] |= 0x80 // QR=1
		}
		return out
	}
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
				writeTCPMessage(c, echo(msg))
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
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			pc.WriteTo(echo(pkt), caddr)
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
	f := startDNSFilterRetry(t, "127.0.0.1:0", "127.0.0.1:1")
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
	up := fakeUpstream(t)
	f := startDNSFilterRetry(t, "127.0.0.1:0", up)
	defer f.stop()
	query := dnsTestQuery(t, 0x0041, 1)
	resp := udpQuery(t, f.udp.LocalAddr().String(), query)
	// echo-upstream возвращает наш ID — клиент получил СВОЙ ответ
	if len(resp) < 2 || resp[0] != 0x00 || resp[1] != 0x41 {
		t.Fatalf("A-ретрансляция потеряла клиентский ID: %v", resp)
	}
	if resp[2]&0x80 == 0 {
		t.Fatal("ответ без QR — не ответ")
	}
}

// конкурентные обмены через ОДИН анти-петлевой upstream-сокет: tid-demux
// обязан вернуть каждому запросу его собственный ответ.
func TestFilterUDP_ConcurrentExchanges(t *testing.T) {
	up := fakeUpstream(t)
	f := startDNSFilterRetry(t, "127.0.0.1:0", up)
	defer f.stop()
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := uint16(0x1000 + i)
			query := dnsTestQuery(t, id, 1)
			resp := udpQuery(t, f.udp.LocalAddr().String(), query)
			if len(resp) < 2 || resp[0] != byte(id>>8) || resp[1] != byte(id) {
				errs <- fmt.Errorf("запрос id=%#x: ответ %v", id, resp)
				return
			}
			errs <- nil
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestFilterTCP_AAAAAndForward(t *testing.T) {
	up := fakeUpstream(t)
	f := startDNSFilterRetry(t, "127.0.0.1:0", up)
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
	if len(resp2) < 2 || resp2[0] != 0x00 || resp2[1] != 0x41 {
		t.Fatalf("tcp A: клиентский ID потерян: %v", resp2)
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

func TestDNSIptablesScripts(t *testing.T) {
	filter := dnsFilterIptablesScript("5399", "5398")
	for _, must := range []string{
		"REDIRECT --to-ports 5399",
		"-I PREROUTING 1 -j SBREDIRECT", // позиция 1: раньше ndm-цепочек
		"-D PREROUTING -j SBREDIRECT",   // детерминированная перепостановка
		"! --sport 5398",                // анти-петля: свой upstream исключён
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53",
	} {
		if !strings.Contains(filter, must) {
			t.Fatalf("deny-скрипт потерял %q", must)
		}
	}
	direct := (&Daemon{cfg: &model.Config{Host: "192.168.1.1"}}).dnsDirectIptablesScript("5398")
	for _, must := range []string{
		"DNAT --to-destination 192.168.1.1",        // динамический dnsRedirectIP() (фикс NAT'd-аплинков 6a7f37e)
		"-D OUTPUT -p udp -d 127.0.0.1 --dport 53", // deny-артефакт снимается
		"-A PREROUTING -j SBREDIRECT",              // легаси-позиция (хвост)
	} {
		if !strings.Contains(direct, must) {
			t.Fatalf("direct-скрипт потерял %q", must)
		}
	}
}

// TestS99SafetyHook — payload-целостность: shell-предохранитель обязан
// снимать ВСЕ deny-артефакты (REDIRECT-форму цепочки, OUTPUT-петле-правило,
// позицию 1 в PREROUTING) — именно этот файл копируется Makefile в payload.
// Цель restore-DNAT — IP роутера из yaml (dnsRedirectIP-семантика, каскад P2:
// хардкод 77.88.8.8 был мёртвой целью — ТСПУ блокирует внешний UDP:53);
// listen-порт фильтра парсится из yaml (dns_filter_listen), не хардкод.
func TestS99SafetyHook(t *testing.T) {
	b, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	s := string(b)
	for _, must := range []string{
		`grep -q "REDIRECT"`,
		"host:",                                    // ROUTER_IP парсится из yaml
		"case \"$ROUTER_IP\"",                      // валидация IP-формы с фолбэком
		"case \"$LISTEN_PORT\"",                    // валидация порта с фолбэком 5399
		"DNAT --to-destination ${ROUTER_IP}",       // цель — IP роутера, не хардкод
		"REDIRECT --to-ports ${LISTEN_PORT}",       // снятие петле-правила по РЕАЛЬНОМУ порту
		"-D OUTPUT -p udp -d 127.0.0.1 --dport 53", // снятие петле-правила
		"! --sport 5398",                           // тот же анти-петлевой порт
		"-A PREROUTING -j SBREDIRECT",              // возврат в легаси-позицию
	} {
		if !strings.Contains(s, must) {
			t.Fatalf("S99kgate потерял предохранитель dns.aaaa: нет %q", must)
		}
	}
	// прежний хардкод внешнего резолвера в DNAT-вербах не возвращается
	for _, bad := range []string{"DNAT --to-destination 77.88.8.8", "--to-ports 5399 "} {
		if strings.Contains(s, bad) {
			t.Fatalf("S99kgate вернул хардкод %q (цель/порт обязаны приходить из yaml)", bad)
		}
	}
}

// компилятор-страж: модель остаётся в контракте фильтра (конфиг-поле не уезжает)
var _ = model.Config{}
