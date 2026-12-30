// Tolerant SOCKS relay. Its only purpose is compatibility with the broken
// ndm client (BadVPN tun2socks + InternetChecker), which sends a non-standard
// SOCKS verb ("command 5") that strict servers reject (sing-box/xray).
// TCP requests (CONNECT, and the broken cmd=5 with a real target) are
// translated into a CONNECT towards sing-box.
//
// kgate-003: UDP ASSOCIATE is no longer translated into a TCP CONNECT. The
// ndm client associates UDP with dst 0.0.0.0:0 (correct per RFC 1928); the
// old CONNECT translation made sing-box dial tcp 0.0.0.0:0 through the direct
// outbound — 5s i/o timeout per association (143 029 errors in singbox.log
// over the kgate-001-dev deploy, ~17/min) and dead UDP flows on the LAN.
// The relay now terminates a real SOCKS5 UDP framing session locally
// (RFC 1928 §7) and pumps framed datagrams to sing-box's UDP endpoint:
// client ⇄ relay-UDP ⇄ sing-box-mixed-UDP, transparent header passthrough.
//
// kgate-004: the "BND reply is enough" assumption was wrong for the ndm
// client. Packet capture on the live router (16.11, lo:1090) showed cmd=5
// 0.0.0.0:0 is NOT an RFC ASSOCIATE — it opens the client's UDP-over-TCP
// channel: right after the BND reply the client streams length-prefixed
// datagrams INTO the control connection
//
//	[data_len:2 BE][dst_ip:4][src_port:2 BE][dst_port:2 BE][data]
//
// (verified frames: NTP → :123, CoAP → :5683). kgate-003's silent monitor
// (io.Copy(io.Discard, conn)) ate them: the client got no answers and
// closed every association after 1-3s — 13 792/13 792 dead associations
// on 16.11, LAN UDP down. The session is now dual-path: TCP-framed ndm
// datagrams are terminated locally and bridged into the same sing-box UDP
// endpoint (kgate-003 semantics preserved: upstream is a real SOCKS5 UDP
// ASSOCIATE, never a tcp 0.0.0.0:0 dial); RFC-framed datagrams to the BND
// socket keep working for RFC clients (cmd=3, e.g. KeeneticOS socks5-udp).
// Replies go back over whichever transport the peer locked first.
package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// udpIdleTimeout — жизнь UDP-ассоциации без пакетов. Ассоциация оканчивается
// и по закрытию control-conn (RFC 1928 §7: TCP-сессия держит UDP-состояние),
// и по простою — иначе зависшие клиенты копят UDP-сокеты.
const udpIdleTimeout = 2 * time.Minute

// udpPeerGraceTimeout — короткое grace-окно, которое ассоциация переживает
// закрытие control-conn (kgate-004, решение АрхКома фазы S): RFC 1928 §7
// связывает жизнь ассоциации с TCP-ногой, но клиенты диалекта ndm и часть
// RFC-клиентов рвут control-conn, продолжая слать датаграммы на BND. Тишина
// дольше окна убивает сессию — дескрипторы не копятся.
const udpPeerGraceTimeout = 15 * time.Second

// Словарь причин закрытия UDP-ассоциаций (Status.RelayStats, заполнение
// наблюдаемости по полю v1.19.0-соака, board 81a8ce16: reap UDP жив —
// accept 713 ≤ closed 743 — но gauge считал только TCP-pipe, UDP-закрытия
// были слепы, close_idle=0 «всегда» был дефектом наблюдаемости, не жнеца).
// eof = control-нога умерла чистым EOF (клиент штатно свернул сессию), затем
// истёк grace-дедлайн; idle = udpIdleTimeout тишины при ЖИВОЙ control-ноге
// (тот самый reap — после этой ноги обязан перестать быть нулём в поле);
// timeout = прочее завершение: grace истёк после ошибки control-ноги
// (RST/транспортный таймаут) либо UDP-сокет закрыт принудительно
// (рассинхрон ndm-потока / отказ моста в sing-box).
const (
	udpCloseIdle    = "idle"
	udpCloseTimeout = "timeout"
	udpCloseEOF     = "eof"
)

// relayKeepAlivePeriod — транспортный TCP keepalive на обе ноги релея
// (архком 23.12 п.1, первая линия по SSE a635a5c0). Half-open без FIN
// (upstream/WAN blackhole) иначе вешает обе io.Copy навсегда: accept-нога
// живёт на sysctl tcp_keepalive_time (7200s на 4.9-ndm — неприемлемо),
// dial-нога — на дефолт Go. Явный период даёт верх мёртвому пиру
// ~(60s idle + KEEPCNT(дефолт ядра, Go его не ставит)×60s) ≈ ≤10 мин,
// приёмка M1.1 blackhole→reap ≤11 мин;
// live-сессия (≥2ч легитимного стрима) при этом НЕ рвётся — keepalive
// прозрачен для трафика, app-layer idle/total-дедлайнов нет (решение
// комитета: idle-reap вне батча, возврат по полю). 60s — компромисс
// box-friendly (Ultra 1ГБ: зонды дёшевы). Тестовый шов d.relayKA.
const relayKeepAlivePeriod = 60 * time.Second

// relayTCPFinGrace — grace-окно pipe: после FIN/EOF с ОДНОЙ стороны
// противоположное направление доживает relayTCPFinGrace, чтобы легитимный
// односторонний поток (half-close: клиент закрыл запись, читает ответ)
// слился, а не был обрезан мгновенным закрытием ноги-приёмника. Обрыв
// half-open (мёртвый пир, тишина без FIN) закрытием не считается — тот
// путь несёт keepalive. Прецедент тайминга: udpPeerGraceTimeout.
const relayTCPFinGrace = 15 * time.Second

// Словарь причин закрытия pipe (Status.RelayStats, AL M1.4 — приёмка п.1
// без счётчика не принимается). idle = ка-dead/таймаут (keepalive убил
// ногу), eof = чистый FIN/EOF с одной стороны (норма), reset = прочее
// (ECONNRESET, обрыв, ошибка записи — аномалия).
const (
	relayCloseIdle  = "idle"
	relayCloseEOF   = "eof"
	relayCloseReset = "reset"
)

// tcpKeeper — тестируемый шов транспортного keepalive (константа SSE
// a635a5c0): *net.TCPConn его удовлетворяет; fake-тест пишет вызовы.
// accept-нога — *net.TCPConn из Accept, dial-нога — Dialer.KeepAlive сам
// ставит SO_KEEPALIVE+период (net.DialTimeout период НЕ ставит — отсюда
// замена Dialer{Timeout,KeepAlive}.DialContext на dial).
type tcpKeeper interface {
	SetKeepAlive(bool) error
	SetKeepAlivePeriod(time.Duration) error
}

// applyKeepAlive включает tcpKeeper на ноге; не-TCP-конн (in-memory
// fake/pipe) — тихо пропускаем. Ошибку глотаем: keepalive — гигиена,
// рвать из-за неё сессию нельзя (legacy/экзотический стек).
func applyKeepAlive(c net.Conn, period time.Duration) {
	if tk, ok := c.(tcpKeeper); ok {
		_ = tk.SetKeepAlive(true)
		_ = tk.SetKeepAlivePeriod(period)
	}
}

// relayDial — диал upstream с keepalive (замена net.DialTimeout :405).
// net.DialTimeout НЕ выставляет KeepAlive; net.Dialer{KeepAlive} ставит
// SO_KEEPALIVE+период на dial-ногу. 5s — прежний connect-таймаут.
func relayDial(ctx context.Context, addr string, ka time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: ka}
	return d.DialContext(ctx, "tcp", addr)
}

// relayKeepAlive/relayFinGrace — эффективные тайминги pipe: прод-константы
// либо тестовый шов (d.relayKA/d.relayGrace, 0 = прод).
func (d *Daemon) relayKeepAlive() time.Duration {
	if d.relayKA > 0 {
		return d.relayKA
	}
	return relayKeepAlivePeriod
}

func (d *Daemon) relayFinGrace() time.Duration {
	if d.relayGrace > 0 {
		return d.relayGrace
	}
	return relayTCPFinGrace
}

// udpIdleTimeoutFor/udpPeerGraceFor — эффективные таймеры UDP-ассоциации:
// прод-константы либо тестовый шов (d.udpIdle/d.udpGrace, 0 = прод).
// Прецедент шва: relayKeepAlive/relayFinGrace.
func (d *Daemon) udpIdleTimeoutFor() time.Duration {
	if d.udpIdle > 0 {
		return d.udpIdle
	}
	return udpIdleTimeout
}

func (d *Daemon) udpPeerGraceFor() time.Duration {
	if d.udpGrace > 0 {
		return d.udpGrace
	}
	return udpPeerGraceTimeout
}

// relayCloseReason классифицирует ошибку io.Copy в словарь причин.
// nil (чистый EOF) → eof; ETIMEDOUT (keepalive/transport timeout убил
// ногу half-open) → idle; всё прочее (RST/EPIPE/ENOTCONN…) → reset.
func relayCloseReason(err error) string {
	switch {
	case err == nil:
		return relayCloseEOF
	case errors.Is(err, syscall.ETIMEDOUT):
		return relayCloseIdle
	default:
		return relayCloseReset
	}
}

// noteClose инкрементирует счётчик причины закрытия pipe.
func (d *Daemon) noteClose(reason string) {
	switch reason {
	case relayCloseIdle:
		d.relayCloseIdle.Add(1)
	case relayCloseEOF:
		d.relayCloseEOF.Add(1)
	default:
		d.relayCloseReset.Add(1)
	}
}

// udpCloseReason классифицирует ошибку выхода из read-лупа ассоциации
// (uc.ReadFromUDP). Дедлайн сокета (os.ErrDeadlineExceeded): при живой
// control-ноге это idle-reap (udpIdleTimeout тишины); после закрытия
// control-ноги — истечение grace-окна, чистый EOF её смерти даёт eof,
// ошибка (RST/таймаут) — timeout. Любая прочая ошибка — принудительное
// закрытие сокета из readControlFrames (рассинхрон кадрирования / отказ
// записи в sing-box) — timeout.
func udpCloseReason(err error, peerClosed, ctrlEOF bool) string {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return udpCloseTimeout
	}
	switch {
	case !peerClosed:
		return udpCloseIdle
	case ctrlEOF:
		return udpCloseEOF
	default:
		return udpCloseTimeout
	}
}

// noteUDPClose инкрементирует счётчик причины закрытия UDP-ассоциации
// (зеркало noteClose, словарь udpClose*).
func (d *Daemon) noteUDPClose(reason string) {
	switch reason {
	case udpCloseIdle:
		d.relayUDPCloseIdle.Add(1)
	case udpCloseEOF:
		d.relayUDPCloseEOF.Add(1)
	default:
		d.relayUDPCloseTimeout.Add(1)
	}
}

// relayPipeEvent — тестовый шов событий TCP-pipe (relayPipeEvents, nil =
// прод): см. поле в daemon.go. Non-blocking send в буферизованный канал:
// прод-путь не блокируется и не теряет семантику; тест с буфером ≥ числа
// ожидаемых событий ничего не теряет (события идут из conn-горутин).
func (d *Daemon) relayPipeEvent(ev string) {
	if d.relayPipeEvents == nil {
		return
	}
	select {
	case d.relayPipeEvents <- ev:
	default:
	}
}

// relayLogSample — сэмпл per-connection lifecycle-строк релея (поле 16.12:
// «cmd=N x:y -> upstream accepted» писались на КАЖДОЕ соединение —
// thousands/hour, kgate.log 466MB за месяц). Каждая N-я строка логируется
// (пульс живости). Поле 20.12: «ndm-tcp first frame» тоже ушёл под сэмпл —
// ресинк-флуд ndm-клиента (каждый LAN DNS/NTP флоу при ресинке, пик
// 1073 строк/мин, kgate.log 15.8MB/день) — это lifecycle-шум, не ошибка.
// ОШИБКИ (не-SOCKS5 клиент, отказ upstream) идут мимо сэмплера всегда.
const relayLogSample = 100

// relayAcceptTempBudget — бюджет ПОДРЯД временных ошибок accept (тикет
// 358c19ff, шторм-семейство): пик соединений X→1090→1080 исчерпывает fd
// (EMFILE/ENOBUFS), фаза дрена валит ECONNABORTED/ECONNRESET пачками —
// это переживаемые состояния, accept-луп обязан их ТЕРПЕТЬ. Исчерпание
// бюджета (систематический отказ, а не всплеск) — выход горутины: листенер
// закрывается (фд не течёт), dead-сигнал взводится, переподнятием займётся
// relayHealthTick на следующем тике.
const relayAcceptTempBudget = 64

// relayAcceptDelayMax — потолок паузы ретрая accept (см. relayAcceptDelay).
const relayAcceptDelayMax = 200 * time.Millisecond

// relayRebindFastAttempts — сколько переподнятий подряд делаются немедленно
// (каждый тик); дальше — не чаще раза в минуту (тикет 358c19ff: мгновенная
// повторная смерть слушателя на живом шторме не должна генерировать
// ребайнд-шторм каждый тик).
const relayRebindFastAttempts = 3

// relayRebindSlowWindow — окно бэкоффа переподнятия после быстрых попыток.
const relayRebindSlowWindow = time.Minute

// relayAcceptSleep — шов сна accept-ретрая (тесты гоняют луп без пауз).
var relayAcceptSleep = time.Sleep

// relayAcceptDelay — пауза перед ретраем после n-й подряд временной ошибки:
// 2мс экспоненциально, потолок relayAcceptDelayMax. Переполнение сдвига
// (n > ~40) даёт отрицательное значение — трактуется как потолок.
func relayAcceptDelay(n int) time.Duration {
	d := 2 * time.Millisecond << (n - 1)
	if d <= 0 || d > relayAcceptDelayMax {
		return relayAcceptDelayMax
	}
	return d
}

// relayAcceptTemporary — временная ошибка accept: исчерпание fd/памяти
// (EMFILE/ENFILE/ENOBUFS/ENOMEM — пик шторма), EINTR/EAGAIN и churn
// массового закрытия in-flight (ECONNABORTED/ECONNRESET — фаза дрена,
// 8/8 репродукций 358c19ff). Проверка через errors.Is: Accept возвращает
// *net.OpError с errno внутри. Всё прочее (net.ErrClosed, EBADF) —
// постоянное: горутина выходит, тик переподнявает.
func relayAcceptTemporary(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNRESET)
}

// relaySampled — true 1 раз из N (relayLogEvery — тестовый шов, 0 = прод).
func (d *Daemon) relaySampled() bool {
	every := d.relayLogEvery
	if every <= 0 {
		every = relayLogSample
	}
	return d.relayLogSeq.Add(1)%uint64(every) == 1
}

// relayAlive — liveness релея для status() по ОТСЛЕЖИВАЕМОМУ состоянию
// слушателя, а не свежим TCP-dial'ом (семья b83f0d40, поле 23.12: «relay:
// DEAD при живом листенере»). прежний dial в момент status под load/EMFILE
// падал к ЖИВОМУ слушателю (fd-пол, accept-бэклог) → ложный DEAD, мигающий
// между вызовами. Авторитетный сигнал смерти — relayDead-канал: accept-
// горутина закрывает его ровно один раз при выходе (relayAcceptLoop),
// relayHealthTick переподнимает слушатель и взводит новый канал. Чтение под
// relayMu (писатель — relayStart/relayHealthTick); критическая секция коротка,
// tickMu не берётся — status() остаётся не-мутирующим и без tickMu (волна 4
// P3). relayDead==nil = слушатель не поднимался вовсе (конфиг без релея /
// старт-бинд отклонён) — честно DEAD, как и прежний dial к пустому порту.
func (d *Daemon) relayAlive() bool {
	d.relayMu.Lock()
	defer d.relayMu.Unlock()
	if d.relayDead == nil {
		return false
	}
	select {
	case <-d.relayDead: // accept-горутина вышла — слушатель мёртв
		return false
	default:
		return true
	}
}

// relayLoopbackAddr валидирует listen-адрес релея: только loopback
// (ADR-0002 п.8). Пустой host (":1090" → 0.0.0.0), wildcard и любой
// не-loopback адрес — отказ: релей обслуживает ЛОКАЛЬНЫЕ процессы
// (ndm-tun2socks/радио-клиенты), слушающий в LAN релей — прямой слепой
// прокси наружу мимо ndm-политик.
func relayLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("relay listen %q: %v", addr, err)
	}
	if host == "" {
		return fmt.Errorf("relay listen %q: пустой host = wildcard bind — отклонён (релей только 127.0.0.1, ADR-0002 п.8)", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("relay listen %q: host %q — не IP и не localhost", addr, host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("relay listen %q: %s не loopback — отклонён (fail-closed, ADR-0002 п.8)", addr, host)
	}
	return nil
}

// relayAssertTick — тик-проверка loopback-бинда (ADR-0002 п.8: «каждый тик»).
// Bind-time ассерт уже отсёк не-loopback при старте; тик-проверка —
// belt-and-braces, ловящая регрессию «второго листенера мимо ассерта».
// Конфиг иммутабелен в рантайме, поэтому log-once (шум каждые 15с не нужен).
func (d *Daemon) relayAssertTick(logger func(string)) {
	if d.relayAssertWarned {
		return
	}
	if err := relayLoopbackAddr(d.cfg.Daemon.RelayListen); err != nil {
		d.relayAssertWarned = true
		logger("relay: АССЕРТ loopback: " + err.Error() + " — релей не должен слушать вне 127.0.0.1")
	}
}

// relayListen — старт релея (Run и тесты). Тонкая обёртка над relayStart:
// relayStart не берёт relayMu, потому что зовётся и под ним (relayHealthTick).
func (d *Daemon) relayListen(addr, upstream string) error {
	return d.relayStart(addr, upstream)
}

// relayStart — bind + регистрация слушателя в трекинге живости (тикет
// 358c19ff: поле релея видело running→DEAD без шанса на возврат) + запуск
// accept-горутины. dead-канал фиксируется ЛОКАЛЬНО и отдаётся горутине
// аргументом (урок 6afc8f69: никакого close по полю — перезапись поля при
// переподнятии не должна превращаться в close-of-closed).
func (d *Daemon) relayStart(addr, upstream string) error {
	// loopback-ассерт (ADR-0002 п.8): конфиг с 0.0.0.0/не-loopback — громкий
	// отказ bind (fail-closed), а не тихий wildcard-листенер в LAN.
	if err := relayLoopbackAddr(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("relay listen %s: %w", addr, err)
	}
	dead := make(chan struct{})
	d.relayLn = ln
	d.relayDead = dead
	go d.relayAcceptLoop(ln, dead, upstream)
	return nil
}

// relayAcceptLoop — акцепт-горутина релея. Временные ошибки accept
// (relayAcceptTemporary: EMFILE-класс пика шторма и churn фазы дрена)
// НЕ завершают горутину терминально — пауза relayAcceptDelay и ретрай,
// подряд не более relayAcceptTempBudget. Постоянная ошибка (net.ErrClosed —
// листенер закрыли, EBADF) или исчерпание бюджета — выход: листенер
// закрывается (фд не течёт), dead-сигнал взводится ровно один раз; жить
// слушателю заново — работа relayHealthTick, а не этой горутины.
func (d *Daemon) relayAcceptLoop(ln net.Listener, dead chan struct{}, upstream string) {
	defer func() {
		_ = ln.Close()
		close(dead)
	}()
	temps := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			if relayAcceptTemporary(err) && temps < relayAcceptTempBudget {
				temps++
				relayAcceptSleep(relayAcceptDelay(temps))
				continue
			}
			return
		}
		temps = 0
		go d.relayHandle(conn, upstream)
	}
}

// relayHealthTick — тик-проверка живости relay-слушателя (тикет 358c19ff:
// supervisorTick не видел смерть слушателя, «relay: DEAD» становился
// окончательным). Accept-горутина при выходе закрывает dead-канал — здесь
// смерть ловится, слушатель переподнявается («relay: слушатель умер —
// переподнял»). От мгновенных повторных смертей — бэкофф: первые
// relayRebindFastAttempts попыток идут каждый тик, дальше не чаще
// relayRebindSlowWindow; стабильно живой слушатель сбрасывает счётчик.
// Граница: слушатель, НЕ поднимавшийся вовсе (старт-бинд отклонён),
// не переподнявается — это конфиг-дефект, его громко ловит ОШИБКА при
// старте и relayAssertTick; здесь лечится смерть живого слушателя.
// Вызывается из supervisorTick (под tickMu); собственное состояние —
// под relayMu.
func (d *Daemon) relayHealthTick(logger func(string)) {
	d.relayMu.Lock()
	defer d.relayMu.Unlock()
	if d.relayDead == nil {
		return // релея не было (конфиг без него / старт-бинд отклонён)
	}
	select {
	case <-d.relayDead: // accept-горутина вышла — слушатель мёртв
	default:
		d.relayFails = 0 // стабильно жив — счётчик эпизода в ноль
		return
	}
	if !d.relayNextRebind.IsZero() {
		if now := time.Now(); now.Before(d.relayNextRebind) {
			return // окно бэкоффа мгновенных повторных смертей
		}
		d.relayNextRebind = time.Time{}
	}
	addr, upstream := d.cfg.Daemon.RelayListen, d.cfg.Daemon.RelayUpstream
	if err := d.relayStart(addr, upstream); err != nil {
		d.relayFails++
		if d.relayFails > relayRebindFastAttempts {
			d.relayNextRebind = time.Now().Add(relayRebindSlowWindow)
		}
		logger(fmt.Sprintf("relay: переподнятие слушателя не удалось (%d-я попытка): %v", d.relayFails, err))
		return
	}
	// успех — тоже эпизод: смерть на СЛЕДУЮЩЕМ тике засчитается мгновенным
	// повторным падением (подряд N переподнятий = бэкофф), стабильно живой
	// слушатель обнулит счётчик в ветке выше.
	d.relayFails++
	logger("relay: слушатель умер — переподнял " + addr)
}

func (d *Daemon) relayHandle(conn net.Conn, upstream string) {
	defer conn.Close()
	defer func() {
		// a malformed probe/client must never take the whole daemon down
		if r := recover(); r != nil {
			fmt.Println("relay: recovered:", r)
		}
	}()
	logl := func(s string) {
		if f, err := os.OpenFile(d.cfg.Daemon.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
			fmt.Fprintf(f, "%s relay: %s\n", time.Now().Format("Jan 02 15:04:05"), s)
			f.Close()
		}
	}
	// life — lifecycle-строки (accepted/associate/closed): сэмпл 1 из N
	// (поле 16.12). Ошибки — только через logl, всегда.
	life := func(s string) {
		if d.relaySampled() {
			logl(s)
		}
	}
	// Транспортный keepalive на accept-ноге (архком 23.12 п.1): обе ноги
	// (здесь и dial ниже) получают явный период, accept-сторона иначе
	// живёт на sysctl tcp_keepalive_time=7200s (4.9-ndm). Ставится и для
	// CONNECT, и для UDP-ассоциации (control-conn — тоже TCP-нога).
	applyKeepAlive(conn, d.relayKeepAlive())
	conn.SetDeadline(time.Now().Add(10 * time.Second)) // handshake phase only

	// 1) greeting: VER, NMETHODS, METHODS... accepted as-is, reply "no auth"
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		logl("greeting read err: " + err.Error())
		return
	}
	if head[0] != 5 {
		logl("not SOCKS5 - closing")
		return
	}
	n := int(head[1])
	if n > 0 {
		if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
			return
		}
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}

	// 2) request: VER CMD RSV ATYP ADDR PORT — the command byte is ignored
	//    (including "command 5") EXCEPT the UDP class, see dispatch below
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 5 {
		return
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		logl("unknown ATYP " + strconv.Itoa(int(req[3])))
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(conn, portB); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB)

	// 2') dispatch: kgate-003 — UDP ASSOCIATE в UDP-фрейминг, остальное — в
	// CONNECT (TCP-совместимость tun2socks сохранена: cmd=1 и сломанный
	// cmd=5 с РЕАЛЬНОЙ целью работают как раньше). UDP-класс: честный cmd=3
	// (любой dst — RFC разрешает не-нулевой DST, клиенты его всё равно
	// игнорируют) и сломанный cmd=5 с any-адресом (0.0.0.0:0 / "::":0) —
	// именно он лавил tcp 0.0.0.0:0-dial в sing-box.
	isZeroDst := (host == "0.0.0.0" || host == "::") && port == 0
	if req[1] == 3 || (req[1] == 5 && isZeroDst) {
		life(fmt.Sprintf("cmd=%d %s:%d -> udp associate", req[1], host, port))
		d.relayUDPAssociate(conn, logl, life, upstream)
		return
	}

	// 2'') rebirth guard gate (wave B leg B1, relayguard.go). Field storms
	// 24.12/25.12×2 (cards fdadf91b/2e379f77/ecbc548d): the ndm-side SNX
	// transport client re-dials a dead endpoint through this relay 1-7 conn/s
	// (restart-immune, no backoff) — fd storm 14.3k vs quiet base ~82, swap
	// thrash, per-connection ERROR lines in singbox.log. The guard bounds the
	// retry damage per destination (exponential backoff + window dial budget)
	// at zero cost for healthy endpoints (success resets). A gated attempt
	// keeps today's client surface (bogus bind + immediate close — same as
	// the current dead-endpoint flow) while cutting the upstream dial, the
	// engine-side dial and every per-attempt log line; its volume lands in
	// the quiet aggregator, not in per-connection lines. UDP stays ungated
	// (cmd=5 keepalive is benign, card fdadf91b).
	dstKey := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if !d.rebirthAllow(dstKey) {
		d.relayQuiet(quietCatRebirthGated, dstKey, "backoff/окно — попытка не выпускалась")
		// keep today's client surface byte-identical: bogus bind, then close
		// (the ndm SNX client already treats this as failure and retries)
		_ = socksReply(conn, 0, 1, net.IPv4zero, 0)
		return
	}

	// 3) success to the client (bogus bind) — the traffic stream is transparent after this
	if err := socksReply(conn, 0, 1, net.IPv4zero, 0); err != nil {
		return
	}
	life(fmt.Sprintf("cmd=%d %s:%d -> upstream accepted", req[1], host, port))
	conn.SetDeadline(time.Time{}) // clear the handshake deadline

	// 4) CONNECT to sing-box with the same target address. Dialer.KeepAlive
	// (не net.DialTimeout): dial-нога получает транспортный keepalive так же,
	// как accept-нога выше (архком 23.12 п.1).
	up, err := relayDial(context.Background(), upstream, d.relayKeepAlive())
	if err != nil {
		// engine-down class: keyed by upstream (one shared cause), quiet —
		// the first event of each window logs, the rest is counted; the
		// destination still arms its backoff so the retry loop stays bounded
		// until the engine heals.
		d.relayQuiet(quietCatUpstreamDial, upstream, err.Error())
		d.rebirthOutcome(dstKey, false, "upstream dial: "+err.Error())
		return
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(5 * time.Second))
	// sing-box: greeting + CONNECT target
	if _, err := up.Write([]byte{5, 1, 0}); err != nil {
		return
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(up, resp); err != nil || resp[1] != 0 {
		detail := "greeting reply"
		if err != nil {
			detail += ": " + err.Error()
		} else {
			detail += fmt.Sprintf(": method %d", resp[1])
		}
		d.relayQuiet(quietCatUpstreamReject, dstKey, detail)
		d.rebirthOutcome(dstKey, false, detail)
		return
	}
	// CONNECT request with the same target address (ATYP passthrough)
	var tgt []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			tgt = append([]byte{1}, ip4...)
		} else {
			tgt = append([]byte{4}, ip...)
		}
	} else {
		tgt = append([]byte{3, byte(len(host))}, []byte(host)...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	if _, err := up.Write(append([]byte{5, 1, 0}, append(tgt, pb...)...)); err != nil {
		return
	}
	// sing-box CONNECT reply: VER REP RSV ATYP ADDR PORT. rep != 0 is THE
	// dead-endpoint signal of the field storms (engine dial i/o timeout):
	// it arms the per-destination backoff and goes to the quiet aggregator
	// instead of the previous silence (the per-connection ERROR line stayed
	// in singbox.log; with the gate it now appears only for allowed dials —
	// ≤ rebirthWindowDialBudget per dst per window).
	if _, _, _, err := socksServerReply(up); err != nil {
		d.relayQuiet(quietCatUpstreamReject, dstKey, err.Error())
		d.rebirthOutcome(dstKey, false, err.Error())
		return
	}
	up.SetDeadline(time.Time{})
	d.rebirthOutcome(dstKey, true, "") // success resets the destination

	// 5) pipe — учёт сессий + grace после FIN/EOF с одной стороны
	// (архком 23.12 п.1). Причина закрытия — ошибка ПЕРВОго завершившегося
	// направления: nil (чистый EOF/FIN) → eof; ETIMEDOUT (транспортный
	// keepalive убил ногу на half-open пире без FIN) → idle; прочее
	// (RST/EPIPE) → reset. Второе направление дожидается до relayTCPFinGrace:
	// легитимный half-close поток (upstream down→EOF при живом downlink и
	// наоборот) сливается в окне; по истечении сессию закрываем — defer-
	// закрытия ног будят оставшийся copy, мёртвая нога не держит
	// fd/conntrack дольше окна. App-layer idle/total-дедлайнов здесь НЕТ
	// (решение комитета: многочасовой live-стрим легитимен; рвёт только
	// смерть пира — её чинит keepalive).
	d.relaySessions.Add(1)
	d.relayPipeEvent("up") // шов: pipe под гейджем (тесты счётчиков, D3)
	closed := ""
	defer func() {
		d.relaySessions.Add(-1)
		d.relayPipeEvent(closed) // шов: счётчики ЭТОЙ сессии финальны
	}()
	done := make(chan error, 2)
	go func() { _, err := io.Copy(up, conn); done <- err }()
	go func() { _, err := io.Copy(conn, up); done <- err }()
	first := <-done
	grace := time.NewTimer(d.relayFinGrace())
	select {
	case <-done:
	case <-grace.C:
	}
	grace.Stop()
	closed = relayCloseReason(first)
	d.noteClose(closed)
}

// socksReply writes a SOCKS5 reply (VER REP RSV ATYP ADDR PORT) to a client.
func socksReply(conn net.Conn, rep byte, atyp byte, ip net.IP, port uint16) error {
	hdr := []byte{5, rep, 0, atyp}
	if atyp == 1 {
		ip4 := ip.To4()
		if ip4 == nil {
			ip4 = net.IPv4zero.To4()
		}
		hdr = append(hdr, ip4...)
	} else {
		hdr = append(hdr, ip.To16()...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	_, err := conn.Write(append(hdr, pb...))
	return err
}

// socksServerReply reads a SOCKS5 server reply (VER REP RSV ATYP ADDR PORT)
// and returns the BND address/port. Shared by the CONNECT and UDP-associate
// upstream handshakes.
func socksServerReply(r io.Reader) (net.IP, uint16, byte, error) {
	rspHdr := make([]byte, 4)
	if _, err := io.ReadFull(r, rspHdr); err != nil {
		return nil, 0, 0, err
	}
	if rspHdr[1] != 0 {
		return nil, 0, rspHdr[1], fmt.Errorf("upstream rejected: rep=%d", rspHdr[1])
	}
	atyp := rspHdr[3]
	var addr net.IP
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, 0, 0, err
		}
		addr = net.IP(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, 0, 0, err
		}
		addr = net.IP(b)
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return nil, 0, 0, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, 0, 0, err
		}
		addr = net.ParseIP(string(b)) // may be nil (domain) — caller tolerates
	default:
		return nil, 0, 0, fmt.Errorf("upstream reply: unknown ATYP %d", atyp)
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return nil, 0, 0, err
	}
	return addr, binary.BigEndian.Uint16(pb), atyp, nil
}

// relayUDPAssociate terminates a real SOCKS5 UDP ASSOCIATE (RFC 1928 §7) —
// upstream — and a dual-path client leg (kgate-004).
//
// Upstream нога (kgate-003, без изменений): sing-box mixed inbound на cmd=3
// НЕ диалит TCP — он открывает свой UDP-сокет и отвечает BND.ADDR/BND.PORT.
// Никаких tcp 0.0.0.0:0-dials: это приёмка владельца по kgate-003.
//
// Клиентская нога — две транспортные формы одной сессии:
//   - RFC 1928 §7: датаграммы (RSV FRAG ATYP DST.PORT | data) приходят на
//     UDP-сокет BND; ответы возвращаются на тот же сокет с заголовком как
//     есть (cmd=3 и KeeneticOS `socks5-udp`);
//   - ndm UDP-over-TCP (cmd=5 0.0.0.0:0): датаграммы приходят в САМ control
//     -конн в форме [len:2][dst_ip:4][src_port:2][dst_port:2][data]; релей
//     терминирует их локально, строит SOCKS-фрейм и шлёт в тот же UDP-сокет
//     sing-box; ответы распаковываются и кадрируются обратно в TCP-поток
//     (заголовок эхом: ровно тот, что прислал клиент).
//
// Демультиплекс ответов sing-box по transport-peer'у: whichever транспорт
// клиент использовал первым, тот и получает ответы; второй — только вперёд.
// FRAG>0 в RFC-пути дропается с логом. Якорь сессии: udpIdleTimeout молчания
// при живом control-conn; закрытие control-conn переводит ассоциацию в
// grace-режим (udpPeerGraceTimeout) — датаграммы продолжают ходить, тишина
// дольше окна завершает сессию (решение АрхКома фазы S по kgate-004).
func (d *Daemon) relayUDPAssociate(conn net.Conn, logl, life func(string), upstream string) {
	// control-dial с keepalive — тот же шов, что у CONNECT (лег-consistency)
	up, err := relayDial(context.Background(), upstream, d.relayKeepAlive())
	if err != nil {
		// per-attempt retry noise (wave B leg B1): windowed aggregate instead
		// of one line per association attempt
		d.relayQuiet(quietCatUDPReject, upstream, "dial: "+err.Error())
		_ = socksReply(conn, 5, 1, net.IPv4zero, 0)
		return
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(5 * time.Second))
	// greeting: VER=5, NMETHODS=1, METHOD=0 (no auth) — same shape as CONNECT
	if _, err := up.Write([]byte{5, 1, 0}); err != nil {
		return
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(up, resp); err != nil || resp[1] != 0 {
		return
	}
	// UDP ASSOCIATE request: any-dst (sing-box routes by the per-datagram
	// header, not by this field)
	if _, err := up.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	bnd, bndPort, _, err := socksServerReply(up)
	if err != nil {
		d.relayQuiet(quietCatUDPReject, upstream, "associate: "+err.Error())
		_ = socksReply(conn, 5, 1, net.IPv4zero, 0)
		return
	}
	up.SetDeadline(time.Time{}) // control conn lives as long as the session

	// client-facing UDP socket on the same host as the TCP listener (каскад P2)
	bindIP := relayUDPBindIP(conn, d.cfg.Daemon.RelayListen)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP})
	if err != nil {
		logl("udp: listen err: " + err.Error())
		_ = socksReply(conn, 1, 1, net.IPv4zero, 0)
		return
	}
	defer uc.Close()
	localPort := uint16(uc.LocalAddr().(*net.UDPAddr).Port)

	// BND to the client: the address the client itself reached (its TCP
	// destination IP) + our UDP port — RFC 1928 says the client should use
	// the TCP server address for BND 0.0.0.0, and conn.LocalAddr IS that
	// address; echoing it removes the guess entirely.
	localIP := net.IPv4zero
	if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok && !tcpAddr.IP.IsUnspecified() {
		localIP = tcpAddr.IP
	}
	if err := socksReply(conn, 0, 1, localIP, localPort); err != nil {
		return
	}
	conn.SetDeadline(time.Time{}) // the session is no longer handshake-bound

	// resolve the sing-box UDP endpoint; a 0.0.0.0/unspecified BND means
	// "same host as the inbound" — use the host we dialed
	sbIP := bnd
	if sbIP == nil || sbIP.IsUnspecified() {
		h, _, _ := net.SplitHostPort(upstream)
		sbIP = net.ParseIP(h)
		if sbIP == nil {
			sbIP = net.IPv4(127, 0, 0, 1)
		}
	}
	sbAddr := &net.UDPAddr{IP: sbIP, Port: int(bndPort)}

	// kgate-004 session state: the client leg is dual-path (RFC UDP socket
	// or ndm UDP-over-TCP framing inside the control conn)
	s := &udpSession{conn: conn, uc: uc, sbAddr: sbAddr, logl: logl, life: life,
		idleDL: d.udpIdleTimeoutFor(), graceDL: d.udpPeerGraceFor()}

	// gauge UDP-ассоциаций (board 81a8ce16): сессия живёт от принятого
	// ASSOCIATE до выхода read-лупа — закрытия шли и раньше, но relay_stats
	// их не видел (TCP-only). Причина пишется под выходом лупа.
	d.relayUDPSessions.Add(1)
	defer d.relayUDPSessions.Add(-1)

	// control-conn reader: for the ndm client this is the DATA transport;
	// for RFC clients it is just the liveness anchor (RFC: closing the TCP
	// connection ends the association). Its closure ends the session via
	// socket close.
	go s.readControlFrames()

	buf := make([]byte, 65535)
	sbKey := sbAddr.String()
	var loopErr error
	for {
		s.armRead()
		n, src, err := uc.ReadFromUDP(buf)
		if err != nil {
			loopErr = err // idle timeout / grace истёк / принудительное закрытие
			break
		}
		if n < 4 || buf[0] != 0 || buf[1] != 0 {
			continue // malformed frame
		}
		if buf[2] != 0 { // FRAG — unsupported (see doc comment)
			logl("udp: SOCKS fragment dropped (FRAG=" + strconv.Itoa(int(buf[2])) + ")")
			continue
		}
		if src.String() == sbKey {
			s.deliverUpstreamReply(buf[:n])
			continue
		}
		if s.acceptClientDatagram(src) {
			_, _ = uc.WriteToUDP(buf[:n], sbAddr)
		}
		// datagrams from anyone else: not this association's client
	}
	d.noteUDPClose(s.closeReason(loopErr))
	life("udp: associate closed")
}

// peer kinds of a UDP association's client leg (kgate-004).
const (
	peerNone = iota
	peerUDP  // RFC 1928 §7: datagrams to the BND socket
	peerNDM  // ndm UDP-over-TCP: frames inside the control conn
)

// relayUDPBindIP — IP клиентского UDP-сокета ассоциации (каскад P2): bind на
// IP TCP-ЛИСТЕНЕРА (адрес, к которому клиент подключился — conn.LocalAddr),
// НЕ wildcard. Прежний код фолбэкал в IPv4zero для "localhost"/IPv6-форм
// listen-адреса — wildcard UDP BND в LAN противоречит loopback-ассерту релея
// (ADR-0002 п.8). Fallback — резолв конфиг-хоста ("localhost" → loopback);
// последний фолбэк — 127.0.0.1 (никогда не wildcard).
func relayUDPBindIP(conn net.Conn, listen string) net.IP {
	if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		return ta.IP
	}
	if h, _, perr := net.SplitHostPort(listen); perr == nil && h != "" {
		if ips, lerr := net.LookupIP(h); lerr == nil && len(ips) > 0 {
			return ips[0]
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

// udpSession — клиентская нога одной UDP-ассоциации (kgate-004): контрольный
// TCP-конн (транспорт ndm-фреймов + сигнал закрытия), UDP-сокет BND и пир,
// первым захвативший право на ответы. mu защищает kind/udpPeer/hdr/peerClosed
// и арминг read-дедлайна: кадры в control-конн читает одна горутина, ответы
// sing-box раскладывает другая.
type udpSession struct {
	conn   net.Conn
	uc     *net.UDPConn
	sbAddr *net.UDPAddr
	logl   func(string)
	life   func(string) // сэмплер lifecycle-строк (first-frame под сэмплом, поле 20.12)

	mu         sync.Mutex
	kind       int          // peerNone / peerUDP / peerNDM
	udpPeer    *net.UDPAddr // RFC-пир (peerUDP)
	hdr        [8]byte      // последний ndm-заголовок: dst_ip(4) src_port(2) dst_port(2)
	peerClosed bool         // control-conn закрыт → дедлайн сессии = grace-окно
	ctrlEOF    bool         // control-conn умер чистым EOF (классификация close_udp_eof)
	// idleDL/graceDL — эффективные таймеры (шов d.udpIdle/d.udpGrace, в проде
	// = udpIdleTimeout/udpPeerGraceTimeout).
	idleDL  time.Duration
	graceDL time.Duration
}

// readControlFrames читает UDP-over-TCP кадры ndm-клиента
// [len:2 BE][dst_ip:4][src_port:2 BE][dst_port:2 BE][data] из control-конна
// и мостит их в sing-box как обычные SOCKS-UDP фреймы. Для RFC-пиров горутина
// просто держит конн: EOF/ошибка = peerGone (grace-режим ассоциации), а
// рассинхрон потока (oversized-кадр) — жёсткое закрытие сессии.
func (s *udpSession) readControlFrames() {
	lhdr := make([]byte, 2)
	meta := make([]byte, 8)
	for {
		if _, err := io.ReadFull(s.conn, lhdr); err != nil {
			s.peerGone(err)
			return
		}
		n := int(binary.BigEndian.Uint16(lhdr))
		if n == 0 {
			continue // 0-длинник — пустой кадр/keepalive: мимо upstream
		}
		if n > 65507 {
			// за пределами датаграммы UDP — рассинхрон потока, дальше
			// честных границ не будет: сессию закрываем, не угадывая
			s.logl("udp: ndm-tcp frame too big (" + strconv.Itoa(n) + ") — session closed")
			_ = s.conn.Close()
			_ = s.uc.Close()
			return
		}
		if _, err := io.ReadFull(s.conn, meta); err != nil {
			s.peerGone(err)
			return
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(s.conn, data); err != nil {
			s.peerGone(err)
			return
		}
		first := s.lockNDMPeer(meta, n)
		if first {
			line := fmt.Sprintf("udp: ndm-tcp first frame %dB (sport=%d -> dst %s:%d)",
				n,
				binary.BigEndian.Uint16(meta[4:6]),
				net.IP(meta[0:4]).String(),
				binary.BigEndian.Uint16(meta[6:8]))
			// Поле 20.12: first-frame — lifecycle-шум ресинк-флуда (1073
			// строк/мин), под сэмплером; nil-life (нет конструктора сессии) —
			// прямой лог, как прежде.
			if s.life != nil {
				s.life(line)
			} else {
				s.logl(line)
			}
		}
		frame := make([]byte, 10+n)
		frame[0], frame[1], frame[2], frame[3] = 0, 0, 0, 1 // RSV FRAG ATYP=IPv4
		copy(frame[4:8], meta[0:4])
		binary.BigEndian.PutUint16(frame[8:10], binary.BigEndian.Uint16(meta[6:8]))
		copy(frame[10:], data)
		if _, err := s.uc.WriteToUDP(frame, s.sbAddr); err != nil {
			_ = s.uc.Close()
			return
		}
	}
}

// peerGone — control-conn закрылся (EOF/ошибка). Ассоциация НЕ умирает
// мгновенно: она переживает grace-окно (udpPeerGraceTimeout в проде, шов
// d.udpGrace; решение АрхКома фазы S), датаграммы на BND продолжают ходить;
// мгновенно взводим grace-дедлайн, чтобы прервать текущий idle-вэйтом
// read-цикл сессии. Смерть чистым EOF запоминается: она отличает штатное
// сворачивание клиента от обрыва (close_udp_eof vs close_udp_timeout).
func (s *udpSession) peerGone(err error) {
	s.mu.Lock()
	s.peerClosed = true
	s.ctrlEOF = errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	_ = s.uc.SetReadDeadline(time.Now().Add(s.graceDL))
	s.mu.Unlock()
}

// closeReason — причина закрытия ассоциации по ошибке выхода из read-лупа;
// флаги control-ноги читаются под mu (гонка с peerGone исключена).
func (s *udpSession) closeReason(err error) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return udpCloseReason(err, s.peerClosed, s.ctrlEOF)
}

// armRead взводит read-дедлайн UDP-сокета: полное idle-окно при живом
// control-conn, grace-окно после его закрытия. Под mu вместе с peerClosed,
// чтобы арминг не перезаписал только что взведённый grace-дедлайн.
func (s *udpSession) armRead() {
	s.mu.Lock()
	dl := s.idleDL
	if s.peerClosed {
		dl = s.graceDL
	}
	_ = s.uc.SetReadDeadline(time.Now().Add(dl))
	s.mu.Unlock()
}

// lockNDMPeer фиксирует ndm-пира (первый кадр) и запоминает его заголовок
// для эха в ответах. Возвращает true на первом кадре сессии.
func (s *udpSession) lockNDMPeer(meta []byte, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	copy(s.hdr[:], meta)
	if s.kind == peerNone {
		s.kind = peerNDM
		return true
	}
	return false
}

// acceptClientDatagram обрабатывает датаграмму, пришедшую не от sing-box:
// первый отправитель блокирует RFC-пира (kgate-003 семантика), дальше
// датаграммы того же пира идут вперёд, чужие дропаются. true — вперёд.
func (s *udpSession) acceptClientDatagram(src *net.UDPAddr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.kind == peerNone:
		s.kind = peerUDP
		s.udpPeer = src
		return true
	case s.kind == peerUDP && s.udpPeer.String() == src.String():
		return true
	default:
		return false
	}
}

// deliverUpstreamReply раскладывает ответ sing-box по пиру сессии:
// peerUDP — фрейм как есть в UDP-сокет (kgate-003), peerNDM — данные
// распаковываются из SOCKS-фрейма и кадрируются в control-конн
// [len:2][hdr-эхо 8Б][data]. До лока пира ответы дропаются (kgate-003).
func (s *udpSession) deliverUpstreamReply(frame []byte) {
	s.mu.Lock()
	kind := s.kind
	peer := s.udpPeer
	var hdr [8]byte
	copy(hdr[:], s.hdr[:])
	s.mu.Unlock()

	switch kind {
	case peerUDP:
		if peer != nil {
			_, _ = s.uc.WriteToUDP(frame, peer)
		}
	case peerNDM:
		hl, err := socksUDPHeaderLen(frame)
		if err != nil || hl+2 > len(frame) {
			return // кривой фрейм от upstream — молча мимо
		}
		payload := frame[hl:]
		out := make([]byte, 10+len(payload))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(payload)))
		copy(out[2:10], hdr[:])
		copy(out[10:], payload)
		_, _ = s.conn.Write(out)
	}
	// peerNone: клиент ещё не заявил себя — ответ некуда класть
}

// socksUDPHeaderLen возвращает длину заголовка SOCKS5 UDP-фрейма
// (RSV FRAG ATYP ADDR PORT) по ATYP.
func socksUDPHeaderLen(f []byte) (int, error) {
	if len(f) < 4 {
		return 0, io.ErrShortBuffer
	}
	switch f[3] {
	case 1:
		return 4 + 4 + 2, nil
	case 4:
		return 4 + 16 + 2, nil
	case 3:
		return 4 + 1 + int(f[4]) + 2, nil
	}
	return 0, io.ErrUnexpectedEOF
}
