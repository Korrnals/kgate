// Package dnsprobe — пробы DNS-апстримов реальным canary-запросом
// (kgate-015): health-монитор демона и kgate doctor пробуют КАЖДЫЙ
// декларативный апстрим независимо (ndnproxy — параллельная гонка, не
// sequential-fallback, поэтому латентность каждого плеча меряется отдельно).
//
// АНТИ-ПЕТЛЯ (обоснование, поле 15.12): пробы идут ИЗ процесса демона
// напрямую на внешний server:port — OUTPUT SBREDIRECT-правило матчит только
// `-d 127.0.0.1 --dport 53`, внешний dst не матчится вовсе. DoT/DoH пробы
// ходят на :853/:443 — dport 53 не совпадает ни с одним нашим правилом.
// ndnproxy-проба (127.0.0.1:53) при активной deny-форме честно редиректится
// OUTPUT-правилом в локальный фильтр (:5399) и измеряет РЕАЛЬНЫЙ путь
// локального процесса; петли нет — upstream-сокет фильтра исключён по
// source-port (dnsUpstreamPort, см. internal/daemon/dnsfilter.go).
//
// СОКЕТЫ: явный net.Dialer.Dial без локального bind — маршрут main (eth3
// после TL-фикса default metric 50). ndm может переутвердить маршрут —
// M-фаза route-engine защищает правило, пробе хватает честного
// «куда пошло — туда и меряем».
//
// УСПЕХ ПРОБЫ = ЛЮБОЙ DNS-ответ (NOERROR/NXDOMAIN/SERVFAIL/REFUSED) за
// таймаут: меряется достижимость и латентность, а не истинность резолва —
// canary-имя несуществует по построению, NXDOMAIN от авторитативной зоны
// доказывает живой round-trip.
package dnsprobe

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// canaryZone — зона canary-имён пробника (kgate-015): `<random>.health.kgate.local`.
const canaryZone = "health.kgate.local"

// CanaryName — случайное canary-имя для одной пробы. Каждая проба несёт
// СВОЁ имя: ни кэш апстрима, ни чужой ответ не могут совпасть с ожидаемым.
func CanaryName() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand недоступен (не ожидается): детерминированный фолбэк —
		// проба остаётся честной (ответ всё равно обязателен за таймаут)
		return "fallback0." + canaryZone
	}
	return fmt.Sprintf("%x.%s", b[:], canaryZone)
}

// Query — crafted DNS A-запрос (RFC 1035): случайный ID, RD=1, один вопрос
// A IN по canary-имени. NXDOMAIN — валидный ответ (см. шапку пакета).
func Query(name string) []byte {
	var out []byte
	out = binary.BigEndian.AppendUint16(out, queryID()) // ID
	out = binary.BigEndian.AppendUint16(out, 0x0100)    // flags: RD
	out = binary.BigEndian.AppendUint16(out, 1)         // QDCOUNT=1
	out = append(out, 0, 0, 0, 0, 0, 0)                 // AN/NS/AR = 0
	for _, label := range bytes.Split([]byte(name), []byte(".")) {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)                        // корень QNAME
	out = binary.BigEndian.AppendUint16(out, 1) // QTYPE=A
	out = binary.BigEndian.AppendUint16(out, 1) // QCLASS=IN
	return out
}

// queryID — криптостойкий ID запроса (предсказуемый ID на lossy-канале
// приглашал бы подделку ответа — тот же класс, что TID-forgery в фильтре).
func queryID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0x4b47 // "KG" — детерминированный фолбэк, не ожидается
	}
	return binary.BigEndian.Uint16(b[:])
}

// respOK — ответ годится: полный заголовок, QR=1, ID совпал с запросом.
func respOK(resp, query []byte) bool {
	if len(resp) < 12 || len(query) < 2 {
		return false
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return false
	}
	return binary.BigEndian.Uint16(resp[2:4])&0x8000 != 0 // QR=1
}

// ProbeUDP — одна udp-проба addr (форма "ip:53") реальным canary-запросом.
// Одна датаграмма без ретрая: потеря = потеря (state-машина монитора
// считает их отдельно — полевой профиль провайдера: рандом-дропы на
// ЛЮБОМ внешнем UDP:53).
func ProbeUDP(addr string, timeout time.Duration) (time.Duration, error) {
	q := Query(CanaryName())
	t0 := time.Now()
	c, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer c.Close()
	deadline := t0.Add(timeout)
	_ = c.SetDeadline(deadline)
	if _, err := c.Write(q); err != nil {
		return 0, fmt.Errorf("send %s: %w", addr, err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return 0, fmt.Errorf("read %s (timeout %v): %w", addr, timeout, err)
	}
	if !respOK(buf[:n], q) {
		return 0, fmt.Errorf("ответ %s не опознан (id/QR) — подделка или мусор", addr)
	}
	return time.Since(t0), nil
}

// writeMsg / readMsg — RFC 1035 §4.2.2 length-prefixed framing (TCP/DoT).
func writeMsg(c net.Conn, msg []byte) error {
	if len(msg) > 0xFFFF {
		return fmt.Errorf("dns message over 64KiB")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.Write(msg)
	return err
}

func readMsg(c net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(hdr[:])
	if n == 0 {
		return nil, fmt.Errorf("zero-length dns message")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// spkiVerifier — проверка SPKI-пина (base64 SHA-256 SubjectPublicKeyInfo)
// поверх InsecureSkipVerify-транспорта: в режиме пина ДОВЕРИЕ задано
// владельцем (пин заменяет CA-цепочку — trust-on-pin), стандартная валидация
// цепочки не выполняется, но заданный пин — обязателен: проба на чужом
// сертификате честно проваливается.
func spkiVerifier(spki string) func([][]byte, [][]*x509.Certificate) error {
	want, err := base64.StdEncoding.DecodeString(spki)
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if err != nil {
			return fmt.Errorf("spki pin: %v", err)
		}
		for _, raw := range rawCerts {
			c, perr := x509.ParseCertificate(raw)
			if perr != nil {
				continue
			}
			sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if bytes.Equal(sum[:], want) {
				return nil
			}
		}
		return fmt.Errorf("spki pin не совпал ни с одним сертификатом цепочки")
	}
}

// tlsConfig — общий TLS-профиль проб DoT/DoH (каскад-2, MITM-нога):
//   - без пина — ПОЛНАЯ chain-validation: проба с самоподписанным/чужим
//     сертификатом (MITM-пир) честно падает — «достижимость» больше не
//     измеряется сквозь подменённый TLS;
//   - с пином — trust-on-pin: InsecureSkipVerify + VerifyPeerCertificate по
//     raw-цепочке (пин владельца заменяет CA-доверие; семантика пина не
//     изменилась).
func tlsConfig(serverName, spki string) *tls.Config {
	if spki != "" {
		return &tls.Config{
			ServerName:            serverName,
			MinVersion:            tls.VersionTLS12,
			InsecureSkipVerify:    true, //nolint:gosec // trust-on-pin: пин владельца заменяет CA-валидацию (см. spkiVerifier)
			VerifyPeerCertificate: spkiVerifier(spki),
		}
	}
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}
}

// ProbeDOT — одна DoT-проба (RFC 7858): TLS-handshake + length-prefixed
// canary-запрос по addr (форма "host:853").
func ProbeDOT(addr, serverName, spki string, timeout time.Duration) (time.Duration, error) {
	q := Query(CanaryName())
	t0 := time.Now()
	d := &net.Dialer{Timeout: timeout}
	c, err := tls.DialWithDialer(d, "tcp", addr, tlsConfig(serverName, spki))
	if err != nil {
		return 0, fmt.Errorf("dot handshake %s (timeout %v): %w", addr, timeout, err)
	}
	defer c.Close()
	_ = c.SetDeadline(t0.Add(timeout))
	if err := writeMsg(c, q); err != nil {
		return 0, fmt.Errorf("dot send %s: %w", addr, err)
	}
	msg, err := readMsg(c)
	if err != nil {
		return 0, fmt.Errorf("dot read %s: %w", addr, err)
	}
	if !respOK(msg, q) {
		return 0, fmt.Errorf("dot ответ %s не опознан (id/QR)", addr)
	}
	return time.Since(t0), nil
}

// ProbeDOH — одна DoH-проба (RFC 8484): POST application/dns-message с
// canary-запросом по url; ответ обязан нести наш ID. Редиректы запрещены
// (каскад-2): проба меряет РОВНО объявленный endpoint — редирект на
// не-https (даунгрейд) или на другой хост скрыл бы подмену за «достижимо».
func ProbeDOH(rawURL, serverName, spki string, timeout time.Duration) (time.Duration, error) {
	q := Query(CanaryName())
	t0 := time.Now()
	hc := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("doh redirect на не-https %s запрещён — проба не следует редиректам", req.URL)
			}
			return fmt.Errorf("doh redirect на %s запрещён — проба меряет только объявленный endpoint", req.URL)
		},
		Transport: &http.Transport{
			TLSClientConfig:   tlsConfig(serverName, spki),
			DisableKeepAlives: true, // проба одноразовая — соединение не переиспользуем
		},
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(q))
	if err != nil {
		return 0, fmt.Errorf("doh url %s: %w", rawURL, err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("doh %s (timeout %v): %w", rawURL, timeout, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("doh %s: HTTP %d (ожидался 200)", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return 0, fmt.Errorf("doh read %s: %w", rawURL, err)
	}
	if !respOK(body, q) {
		return 0, fmt.Errorf("doh ответ %s не опознан (id/QR/CT=%s)", rawURL, resp.Header.Get("Content-Type"))
	}
	return time.Since(t0), nil
}

// JoinPort — "host" → "host:port" (порт — часть probe-адреса, не верба).
func JoinPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
