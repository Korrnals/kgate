package daemon

// dnsfilter_repro_test — репродукция полевого «3.00s на каждом non-AAAA
// запросе через фильтр» (kgate-015 дополнение, прод-бинарник 1.11.0) на
// ТЕКУЩЕМ коде main.
//
// Харнесс: РЕАЛЬНЫЙ локальный DNS-подобный peer (net.ListenUDP-эхо с
// поведением ndnproxy: эхо tid, ~50ms «разумной» латентности, полный эхо
// пакета — имена уникальны по построению canary, кэша нет). Фильтр
// стартуется живьём (startDNSFilter) с upstream на фейк-пир; клиентские
// пробы меряют end-to-end латентность и ДОСТОВЕРНОСТЬ доставки (имя вопроса
// в ответе обязано совпадать с отправленным — ловит cross-delivery демукса).
//
// Вердикт по main (см. отчёт kgate-015): штраф НЕ воспроизводится — успешный
// путь exchangeUDP добавляет ε к латентности пира, единственная ожидалка —
// dnsUDPTimeout=4s (не 3s) и только при потере ответа; каскадные фиксы
// (crypto/rand TID + атомарный draw-check-insert registerTID + src-check
// sameUDPAddr + bounded fallback) закрыли класс «потеря/перепутывание ответа
// демуксом». Полевой 3.00s = дефект прод-бинарника 1.11.0, закрывается
// деплоем 1.12.0+.
//
// Порог ассертов: peer 50ms → 绿 < 1.5s на запрос (лавинный burst — < 2.5s).
// Старый механизм «потерял ответ → полный таймаут → ретрай» да бы дал ≥4s на
// попавшем запросе — ассерты такой класс ловят.

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNDNProxy — живой UDP-peer с поведением ndnproxy: эхо запроса с
// выставленным QR|RA, задержка ~50ms (полевой Med 47ms), латентность
// измеряется вызывающим. Возвращает адрес пира.
func fakeNDNProxy(t *testing.T, delay time.Duration) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("фейк-пир bind: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return // закрыт cleanup'ом
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			go func(src *net.UDPAddr, pkt []byte) {
				time.Sleep(delay) // «резолв» ndnproxy
				if len(pkt) >= 4 {
					binary.BigEndian.PutUint16(pkt[2:4], binary.BigEndian.Uint16(pkt[2:4])|0x8180) // QR|RA|NOERROR
				}
				_, _ = conn.WriteToUDP(pkt, src)
			}(src, pkt)
		}
	}()
	return conn.LocalAddr().String()
}

// mkQuery — DNS-запрос с заданным tid (RFC 1035, RD=1, один вопрос).
func mkQuery(tid uint16, name string, qtype uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], tid)
	binary.BigEndian.PutUint16(q[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(q[4:6], 1)      // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, 1) // IN
	return q
}

// qName — имя вопроса из ответа (после 12-байтного заголовка): ловушка
// cross-delivery — ответ обязан нести ВОПРОС отправителя.
func qName(msg []byte) string {
	if len(msg) < 13 {
		return ""
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(msg) {
			return ""
		}
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(msg) {
			return ""
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	return strings.Join(labels, ".")
}

// probeFilter — одна клиентская проба через фильтр: отправка, чтение,
// латентность и имя вопроса в ответе. Валидация СТРОГАЯ (как реальный
// клиент, tcpdump-трасса 16.12): ответ без эхированной question-секции
// (QDCOUNT != QDCOUNT запроса) — «нет ответа»: прод-форма 1.11.0 с
// QDCOUNT=0 именно так и наказывалась ретрансмитами 3×1s.
func probeFilter(t *testing.T, filterPort int, tid uint16, name string, qtype uint16, deadline time.Duration) (time.Duration, string) {
	t.Helper()
	c, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", filterPort), deadline)
	if err != nil {
		t.Fatalf("клиент dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(deadline))
	q := mkQuery(tid, name, qtype)
	t0 := time.Now()
	if _, err := c.Write(q); err != nil {
		t.Fatalf("клиент send: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return 0, fmt.Sprintf("нет ответа за %v: %v", deadline, err)
	}
	lat := time.Since(t0)
	resp := buf[:n]
	if n < 2 || binary.BigEndian.Uint16(resp[0:2]) != tid {
		return lat, "tid ответа не совпал с запросом"
	}
	if binary.BigEndian.Uint16(resp[2:4])&0x8000 == 0 {
		return lat, "QR не выставлен — это не ответ"
	}
	if n < 12 || binary.BigEndian.Uint16(resp[4:6]) != binary.BigEndian.Uint16(q[4:6]) {
		return lat, "question-секция не эхирована (QDCOUNT=0) — реальный клиент отбросит ответ"
	}
	return lat, qName(resp)
}

// startReproFilter — живой фильтр с upstream на фейк-пир. Занятый
// анти-петлевой порт 5398 (демон на живом роутере) = честный skip.
func startReproFilter(t *testing.T) (f *dnsFilter, port int) {
	t.Helper()
	peer := fakeNDNProxy(t, 50*time.Millisecond)
	filter, err := startDNSFilter("127.0.0.1:0", peer)
	if err != nil {
		if strings.Contains(err.Error(), "5398") {
			t.Skipf("анти-петлевой порт 5398 занят (живой демон на роутере?): %v", err)
		}
		t.Fatalf("startDNSFilter: %v", err)
	}
	t.Cleanup(filter.stop)
	p := filter.udp.LocalAddr().(*net.UDPAddr).Port
	return filter, p
}

// TestDNSFilter_NoLatencyPenalty_Sequental — одиночные non-AAAA запросы идут
// со скоростью пира (полевой штраф 3.00s константой НЕ воспроизводится).
func TestDNSFilter_NoLatencyPenalty_Sequental(t *testing.T) {
	_, port := startReproFilter(t)
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("seq%d.health.kgate.local", i)
		lat, got := probeFilter(t, port, uint16(0x1000+i), name, 1, 2*time.Second)
		if got != name {
			t.Fatalf("запрос %s: ответ не опознан (got %q) — доставка сломана", name, got)
		}
		if lat > 1500*time.Millisecond {
			t.Fatalf("запрос %s занял %v (порог 1.5s при пире 50ms) — штраф латентности на пути фильтра", name, lat)
		}
	}
}

// TestDNSFilter_CollisionBurst_NoLostOrCrossDelivery — конкурентный burst с
// ОДИНАКОВЫМ tid со всех клиентских сокетов и уникальными именами: класс
// «потеря/перепутывание ответа демуксом» (sequential/неатомарная регистрация
// tid в прод-бинарнике 1.11.0) обязан быть закрыт — каждый клиент получает
// ответ на СВОЙ вопрос за bounded время. Ноги смешанные AAAA/A («коллизия»
// реального резолва), каждая — через строгий клиент-пир (QDCOUNT обязателен).
func TestDNSFilter_CollisionBurst_NoLostOrCrossDelivery(t *testing.T) {
	_, port := startReproFilter(t)
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan string, n)
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("burst%d.health.kgate.local", i)
			qtype := uint16(1)
			if i%2 == 0 {
				qtype = 28 // AAAA — локальный пустой NOERROR
			}
			lat, got := probeFilter(t, port, 0xBEEF, name, qtype, 3*time.Second)
			if got != name {
				errs <- fmt.Sprintf("клиент %d (qtype %d): ответ не на свой вопрос (got %q, lat %v)", i, qtype, got, lat)
				return
			}
			if lat > 2500*time.Millisecond {
				errs <- fmt.Sprintf("клиент %d: %v (порог 2.5s) — потеря с полным таймаутом/ретраем", i, lat)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if wall := time.Since(start); wall > 6*time.Second {
		t.Fatalf("burst занял %v целиком — массовые потери ответов", wall)
	}
}

// TestDNSFilter_AAAAInstant — AAAA фильтруется мгновенно и УЗНАВАЕМО для
// реального клиента: question-секция эхирована (строгий peer в probeFilter),
// имя вопроса в ответе совпадает с отправленным. Толерантность «got может
// быть пустым» удалена вместе с дефектом QDCOUNT=0 (поле 16.12).
func TestDNSFilter_AAAAInstant(t *testing.T) {
	_, port := startReproFilter(t)
	lat, got := probeFilter(t, port, 0x0AAA, "aaaa.health.kgate.local", 28, 1*time.Second)
	if got != "aaaa.health.kgate.local" {
		t.Fatalf("AAAA: question-секция не эхирована (got %q) — реальный клиент ретрансмитил бы 3×1s", got)
	}
	if lat > 300*time.Millisecond {
		t.Fatalf("AAAA занял %v (порог 0.3s) — фильтр не отвечает мгновенно", lat)
	}
}
