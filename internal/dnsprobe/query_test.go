package dnsprobe

// query_test — C4b (вишлист №7): ProbeUDPQuery (реальное имя, ID/QR-сверка)
// и ParseAIPs (A-записи, сжатие имён, NXDOMAIN = nil).

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// dnsAResponse — UDP-респондер теста: читает запрос, отвечает A-записью
// (или не тем ID — для негативного кейса).
func dnsAResponse(t *testing.T, wrongID bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if len(q) < 12 {
				continue
			}
			resp := make([]byte, 0, 64)
			id := binary.BigEndian.Uint16(q[0:2])
			if wrongID {
				id ^= 0xFFFF
			}
			resp = binary.BigEndian.AppendUint16(resp, id)     // ID (или чужой)
			resp = binary.BigEndian.AppendUint16(resp, 0x8180) // QR=1, RD/RA
			resp = binary.BigEndian.AppendUint16(resp, 1)      // QDCOUNT
			resp = binary.BigEndian.AppendUint16(resp, 1)      // ANCOUNT
			resp = append(resp, q[8:12]...)                    // NS/AR + тот же вопрос
			resp = append(resp, q[12:n]...)                    // QNAME+QTYPE+QCLASS
			resp = append(resp, 0xC0, 12)                      // ANSWER: name pointer
			resp = binary.BigEndian.AppendUint16(resp, 1)      // TYPE A
			resp = binary.BigEndian.AppendUint16(resp, 1)      // CLASS IN
			resp = binary.BigEndian.AppendUint32(resp, 60)     // TTL
			resp = binary.BigEndian.AppendUint16(resp, 4)      // RDLENGTH
			resp = append(resp, 77, 88, 8, 8)                  // 77.88.8.8
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestProbeUDPQuery_Answers(t *testing.T) {
	addr := dnsAResponse(t, false)
	ms, ips, err := ProbeUDPQuery(addr, "ya.ru", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "77.88.8.8" {
		t.Fatalf("ips = %v", ips)
	}
	if ms <= 0 {
		t.Fatalf("латентность не замерена: %v", ms)
	}
}

func TestProbeUDPQuery_ForeignIDRefused(t *testing.T) {
	addr := dnsAResponse(t, true)
	if _, _, err := ProbeUDPQuery(addr, "ya.ru", 2*time.Second); err == nil {
		t.Fatal("чужой ID принят (подделка прошла respOK)")
	}
}

func TestProbeUDPQuery_DeadTarget(t *testing.T) {
	// порт без слушателя на loopback: ICMP-пор unreachable читается как read-error
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.LocalAddr().String()
	ln.Close()
	if _, _, err := ProbeUDPQuery(dead, "ya.ru", 300*time.Millisecond); err == nil {
		t.Fatal("мёртвая цель не дала ошибку")
	}
}

func TestParseAIPs(t *testing.T) {
	// A-ответ с указателем сжатия (как строит dnsAResponse)
	name := "a.test"
	q := Query(name)
	resp := make([]byte, 0, 64)
	resp = binary.BigEndian.AppendUint16(resp, binary.BigEndian.Uint16(q[0:2]))
	resp = binary.BigEndian.AppendUint16(resp, 0x8180)
	resp = binary.BigEndian.AppendUint16(resp, 1) // QDCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 2) // ANCOUNT=2
	resp = append(resp, q[8:12]...)
	resp = append(resp, q[12:]...)
	for i := 0; i < 2; i++ {
		resp = append(resp, 0xC0, 12) // указатель на QNAME (сжатие)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, 60)
		resp = binary.BigEndian.AppendUint16(resp, 4)
		resp = append(resp, byte(10), byte(0), byte(0), byte(i+1))
	}
	ips := ParseAIPs(resp)
	if len(ips) != 2 || ips[0] != "10.0.0.1" || ips[1] != "10.0.0.2" {
		t.Fatalf("ips = %v, ждали две A-записи со сжатым именем", ips)
	}

	// NXDOMAIN (ANSWER=0) — nil (нет данных ≠ ошибка)
	nx := make([]byte, 0, 32)
	nx = binary.BigEndian.AppendUint16(nx, 1)
	nx = binary.BigEndian.AppendUint16(nx, 0x8183)
	nx = binary.BigEndian.AppendUint16(nx, 1)
	nx = binary.BigEndian.AppendUint16(nx, 0)
	nx = binary.BigEndian.AppendUint16(nx, 0)
	nx = binary.BigEndian.AppendUint16(nx, 0)
	nx = append(nx, q[12:]...)
	if ips := ParseAIPs(nx); ips != nil {
		t.Fatalf("NXDOMAIN дал IP: %v", ips)
	}

	// обрезанный ответ — то, что успело распарситься, без паники
	if ips := ParseAIPs(resp[:20]); len(ips) > 2 {
		t.Fatalf("обрезанный ответ дал лишнее: %v", ips)
	}

	// мусор — nil без паники
	if ips := ParseAIPs([]byte("garbage")); ips != nil {
		t.Fatalf("мусор дал IP: %v", ips)
	}
}
