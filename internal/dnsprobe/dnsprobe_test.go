package dnsprobe

// dnsprobe_test — проводка проб на локальных живых пирах: UDP round-trip,
// режимы отказа (нет слушателя / чужой tid / мусор), DoT и DoH против
// локальных TLS-серверов, SPKI-пин (верный проходит, неверный валит пробу).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// echoUDP — UDP-пир: эхо запроса с QR (поведение ndnproxy, кэша нет).
func echoUDP(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("пир bind: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			binary.BigEndian.PutUint16(pkt[2:4], binary.BigEndian.Uint16(pkt[2:4])|0x8180)
			_, _ = conn.WriteToUDP(pkt, src)
		}
	}()
	return conn.LocalAddr().String()
}

func TestQueryShape(t *testing.T) {
	q := Query(CanaryName())
	if binary.BigEndian.Uint16(q[2:4])&0x0100 == 0 {
		t.Fatal("RD не выставлен")
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Fatal("QDCOUNT != 1")
	}
	// canary-имя в вопросе: зона в wire-форме (labels с байтами длин)
	tail := q[len(q)-4:]
	if binary.BigEndian.Uint16(tail[0:2]) != 1 || binary.BigEndian.Uint16(tail[2:4]) != 1 {
		t.Fatalf("хвост вопроса не A/IN: %v", tail)
	}
	if !bytes.Contains(q, []byte("kgate")) || !bytes.Contains(q, []byte("health")) {
		t.Fatal("имя вопроса не несёт canary-зону (wire-форму labels)")
	}
}

func TestRespOK(t *testing.T) {
	q := Query("x." + canaryZone)
	r := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(r[2:4], 0x8180)
	if !respOK(r, q) {
		t.Fatal("корректный ответ отвергнут")
	}
	binary.BigEndian.PutUint16(r[0:2], binary.BigEndian.Uint16(r[0:2])+1) // чужой id
	if respOK(r, q) {
		t.Fatal("чужой id принят")
	}
	binary.BigEndian.PutUint16(r[0:2], uint16(q[0])<<8|uint16(q[1]))
	binary.BigEndian.PutUint16(r[2:4], 0x0180) // QR=0
	if respOK(r, q) {
		t.Fatal("не-ответ (QR=0) принят")
	}
	if respOK([]byte{1, 2, 3}, q) {
		t.Fatal("обрезанный пакет принят")
	}
}

func TestProbeUDP_RoundTrip(t *testing.T) {
	lat, err := ProbeUDP(echoUDP(t), 2*time.Second)
	if err != nil {
		t.Fatalf("round-trip: %v", err)
	}
	if lat <= 0 {
		t.Fatalf("латентность не измерена: %v", lat)
	}
}

func TestProbeUDP_NoListener(t *testing.T) {
	// закрытый порт на loopback: отказ за таймаут, не навсегда
	_, err := ProbeUDP("127.0.0.1:1", 300*time.Millisecond)
	if err == nil {
		t.Fatal("нет слушателя — проба должна отказать")
	}
}

func TestProbeUDP_ForeignTID(t *testing.T) {
	// пируем tid в ответе — проба обязана отвергнуть (подделка/мусор)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("пир bind: %v", err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			pkt[0], pkt[1] = 0xDE, 0xAD // чужой tid
			binary.BigEndian.PutUint16(pkt[2:4], 0x8180)
			_, _ = conn.WriteToUDP(pkt, src)
		}
	}()
	if _, err := ProbeUDP(conn.LocalAddr().String(), time.Second); err == nil {
		t.Fatal("ответ с чужим tid принят")
	}
}

// selfCert — самоподписанный сертификат + SPKI-пин (base64 SHA-256).
func selfCert(t *testing.T, cn string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pin := base64.StdEncoding.EncodeToString(func() []byte {
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return sum[:]
	}())
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin
}

func TestProbeDOT_RoundTripAndPin(t *testing.T) {
	cert, pin := selfCert(t, "dot.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				msg, err := readMsg(c)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(msg[2:4], binary.BigEndian.Uint16(msg[2:4])|0x8180)
				_ = writeMsg(c, msg)
			}(c)
		}
	}()

	lat, err := ProbeDOT(ln.Addr().String(), "dot.test", pin, 2*time.Second)
	if err != nil {
		t.Fatalf("DoT round-trip: %v", err)
	}
	if lat <= 0 {
		t.Fatalf("латентность не измерена: %v", lat)
	}
	// неверный пин — проба честно валится (SPKI-пин обязателен при заданном)
	if _, err := ProbeDOT(ln.Addr().String(), "dot.test", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2*time.Second); err == nil {
		t.Fatal("неверный spki pin принят")
	}
}

func TestProbeDOH_RoundTripAndPin(t *testing.T) {
	cert, pin := selfCert(t, "doh.test")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		msg := make([]byte, n)
		copy(msg, body[:n])
		if n >= 4 {
			binary.BigEndian.PutUint16(msg[2:4], binary.BigEndian.Uint16(msg[2:4])|0x8180)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(msg)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	lat, err := ProbeDOH(srv.URL, "doh.test", pin, 2*time.Second)
	if err != nil {
		t.Fatalf("DoH round-trip: %v", err)
	}
	if lat <= 0 {
		t.Fatalf("латентность не измерена: %v", lat)
	}
	if _, err := ProbeDOH(srv.URL, "doh.test", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2*time.Second); err == nil {
		t.Fatal("неверный spki pin принят")
	}
}

// Каскад-2 (MITM-нога): без пина проба идёт с ПОЛНОЙ chain-validation —
// самоподписанный MITM-пир больше не считается «достижимым».
func TestProbeDOT_MITMSelfSignedNoPinFails(t *testing.T) {
	cert, _ := selfCert(t, "mitm.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				msg, err := readMsg(c)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(msg[2:4], binary.BigEndian.Uint16(msg[2:4])|0x8180)
				_ = writeMsg(c, msg)
			}(c)
		}
	}()
	if _, err := ProbeDOT(ln.Addr().String(), "mitm.test", "", time.Second); err == nil {
		t.Fatal("MITM-пир (самоподписанный, без пина) принят — chain-validation не работает")
	}
}

func TestProbeDOH_MITMSelfSignedNoPinFails(t *testing.T) {
	cert, _ := selfCert(t, "mitm.test")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(Query("ignored." + canaryZone))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	if _, err := ProbeDOH(srv.URL, "mitm.test", "", time.Second); err == nil {
		t.Fatal("MITM-пир (самоподписанный, без пина) принят — chain-validation не работает")
	}
}

// Каскад-2: DoH-редиректы запрещены — проба меряет РОВНО объявленный endpoint
// (даунгрейд на http и перевод стрелки на другой хост не проходят молча).
func TestProbeDOH_RedirectForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			http.Redirect(w, r, "http://example.invalid/dns-query", http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://"+r.Host+"/real", http.StatusFound)
	}))
	defer srv.Close()
	// 1) редирект на https — сам редирект запрещён
	if _, err := ProbeDOH(srv.URL+"/dns-query", "", "", time.Second); err == nil {
		t.Fatal("redirect принят — проба обязана отказать")
	}
	// 2) даунгрейд на не-https — запрещён тем же гейтом
	if _, err := ProbeDOH(srv.URL+"/downgrade", "", "", time.Second); err == nil {
		t.Fatal("redirect на не-https принят")
	}
}
