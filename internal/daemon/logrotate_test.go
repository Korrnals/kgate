package daemon

// Поле 16.12: гигиена лога. /opt/var/log/kgate.log разросся до 466MB за месяц
// (per-connection строки релея «cmd=N x:y -> upstream accepted», тысячи в час).
// Две защиты: (1) bounded-ротация на тиках супервизора — порог log_max_mb →
// хвост последних 10MB в цепь поколений .1/.2, текущий файл до нуля с
// сохранением inode (файлы держат O_APPEND-writers: logger демона, а с
// v1.19.0 leg-4 — и singbox.log движка: поле 23.12, 751MB из-за контура
// только по kgate.log; протокол п.4d, карточка c1b97885);
// (2) lifecycle-строки релея — сэмпл 1 из N, ошибки и «первый пакет сессии»
// (диагностика kgate-004) — всегда.
import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// fakeLogger собирает строки лога тика для assert'ов.
type fakeLogger []string

func (fl *fakeLogger) log(s string) { *fl = append(*fl, s) }

func (fl fakeLogger) count(substr string) int {
	n := 0
	for _, l := range fl {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

// writeLogFile создаёт файл с pattern-строками по 64 байта, HEAD-MARKER
// в начале и TAIL-MARKER в последней строке; возвращает путь и контент.
func writeLogFile(t *testing.T, path string, total int64) (string, string) {
	t.Helper()
	line := strings.Repeat("x", 63) + "\n"
	var b strings.Builder
	b.WriteString("HEAD-MARKER first line\n")
	b.WriteString(line) // выравниваем остаток под 64-байтовые строки
	for int64(b.Len())+64 < total {
		b.WriteString(line)
	}
	tail := "TAIL-MARKER last line of the log\n"
	b.WriteString(tail)
	content := b.String()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("seed log: %v", err)
	}
	return path, content
}

// readFileOr — контент файла или «-» (файла нет: поколение ещё не создано).
func readFileOr(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "-"
		}
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestRotateLogCopies_ChainShift — ядро схемы .1/.2: прежнее .1 переезжает в
// .2 (старое .2 вытесняется), хвост текущего (keep байт) побайтно пишется в
// .1, текущий усечён до нуля с сохранением inode (O_APPEND-писатель не
// оторван); LEGACY singbox.log.old НЕ тронут (полевая гигиена — линия
// деплоя/SRE, протокол acf5144d п.4); глубина цепи не расползается (.3 нет).
func TestRotateLogCopies_ChainShift(t *testing.T) {
	dir := t.TempDir()
	path, content := writeLogFile(t, filepath.Join(dir, "kgate.log"), 4096)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	const seed1 = "GEN1 previous generation\n"
	const seed2 = "GEN2 oldest generation (evicted)\n"
	const seedOld = "LEGACY .old — поле mv, продукт не трогает\n"
	if err := os.WriteFile(path+".1", []byte(seed1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".2", []byte(seed2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".old", []byte(seedOld), 0644); err != nil {
		t.Fatal(err)
	}

	const keep = 1024
	if err := rotateLogCopies(path, keep); err != nil {
		t.Fatalf("rotateLogCopies: %v", err)
	}

	if got := readFileOr(t, path+".2"); got != seed1 {
		t.Fatalf(".2 ≠ прежнее .1 (%q) — сдвиг цепи сломан или старое .2 не вытеснено", got)
	}
	gen1 := readFileOr(t, path+".1")
	if want := content[len(content)-int(keep):]; gen1 != want {
		t.Fatal(".1 ≠ последние keep байты оригинала — хвост искажён при копировании")
	}
	if !strings.Contains(gen1, "TAIL-MARKER") || strings.Contains(gen1, "HEAD-MARKER") {
		t.Fatal("в .1 уехал не хвост (TAIL-MARKER потерян или HEAD-MARKER внутри)")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("inode текущего лога сменился — fd O_APPEND-держателя оторван от файла")
	}
	if after.Size() != 0 {
		t.Fatalf("текущий файл после ротации = %d, want 0", after.Size())
	}
	if got := readFileOr(t, path+".old"); got != seedOld {
		t.Fatalf("легаси .old изменён продуктом (%q) — удаление/сжатие чужих файлов вне мандата (линия SRE)", got)
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf(".3 появился — глубина цепи не ограничена logRotateCopies=%d", logRotateCopies)
	}
}

// TestRotateLogTick_OverThreshold_ChainAndDepth — порог превышен → событие
// «logrotate:» ровно одно; повторный тик ниже порога — no-op. Затем лог
// снова перерастает порог (O_APPEND-допись в ТОТ же fd-файл — имитация
// живого писателя после ротации) и вторая ротация сдвигает первое поколение
// в .2: история переживает рестарты, потому что состояние цепи — имена
// файлов на диске, не память.
func TestRotateLogTick_OverThreshold_ChainAndDepth(t *testing.T) {
	path, _ := writeLogFile(t, filepath.Join(t.TempDir(), "kgate.log"), 2<<20) // 2MB
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.Log = path
	cfg.Daemon.LogMaxMB = 1 // порог 1MB — превышен
	d := &Daemon{cfg: cfg}
	d.logRotateKeep = 64 << 10 // тестовый шов хвоста (прод — 10MB)

	var logs fakeLogger
	d.rotateLogTick(logs.log)

	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("inode сменился после ротации")
	}
	if after.Size() != 0 {
		t.Fatalf("текущий после ротации = %d, want 0 (хвост переехал в .1)", after.Size())
	}
	gen1 := readFileOr(t, path+".1")
	if len(gen1) != 64<<10 {
		t.Fatalf("размер .1 = %d, want %d", len(gen1), 64<<10)
	}
	if !strings.Contains(gen1, "TAIL-MARKER") {
		t.Fatal("хвост лога потерян при ротации")
	}
	if logs.count("logrotate:") != 1 {
		t.Fatalf("событие ротации не залогировано ровно один раз: %v", logs)
	}

	// второй тик: размер ниже порога → no-op, второго события нет
	d.rotateLogTick(logs.log)
	if logs.count("logrotate:") != 1 {
		t.Fatalf("повторная ротация на файле ниже порога: %v", logs)
	}

	// писатель продолжает в тот же inode (O_APPEND), файл снова перерастает
	// порог — вторая ротация: прежнее .1 → .2, новый хвост → .1
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("y", 63) + "\n"); err != nil {
		t.Fatal(err)
	}
	for int64(mustSize(t, path)) < 2<<20 {
		if _, err := f.WriteString(strings.Repeat("y", 63) + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	d.rotateLogTick(logs.log)
	if logs.count("logrotate:") != 2 {
		t.Fatalf("вторая ротация не залогирована: %v", logs)
	}
	if !strings.Contains(readFileOr(t, path+".2"), "TAIL-MARKER") {
		t.Fatal("первое поколение не сдвинулось в .2 — история ротаций теряется")
	}
	if !strings.Contains(readFileOr(t, path+".1"), "yyyy") {
		t.Fatal("второе поколение (допись) не попало в .1")
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatal("цепь глубже logRotateCopies — рост числа файлов не ограничен")
	}
}

// mustSize — размер файла (строптивый helper дописывающего цикла).
func mustSize(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// TestRotateLogTick_EngineLog — КОРЕНЬ поля 23.12 (карточка c1b97885):
// singbox.log вырос до 751МБ, потому что контур ротации знал только про
// kgate.log. Теперь cap доезжает до логов procManager (sing-box пишет через
// унаследованный O_APPEND-fd — inode обязан пережить ротацию).
func TestRotateLogTick_EngineLog(t *testing.T) {
	dir := t.TempDir()
	enginePath, _ := writeLogFile(t, filepath.Join(dir, "singbox.log"), 2<<20)
	before, err := os.Stat(enginePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Daemon.Log = filepath.Join(dir, "kgate.log") // не создан — тихий no-op
	cfg.Daemon.SingBoxLog = enginePath
	cfg.Daemon.LogMaxMB = 1
	d := &Daemon{cfg: cfg, mgr: &procManager{cfg: cfg, procs: []*proc{{name: "sing-box", logfile: enginePath}}}}
	d.logRotateKeep = 64 << 10

	var logs fakeLogger
	d.rotateLogTick(logs.log)

	if logs.count("logrotate:") != 1 {
		t.Fatalf("движковый лог не ротирован (события: %v)", logs)
	}
	if !strings.Contains(logs[0], "singbox.log") {
		t.Fatalf("событие не указывает на движковый sink: %v", logs)
	}
	st, err := os.Stat(enginePath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, st) || st.Size() != 0 {
		t.Fatalf("singbox.log: inode/размер после ротации (%d) — писатель оторван или не усечён", st.Size())
	}
	if !strings.Contains(readFileOr(t, enginePath+".1"), "TAIL-MARKER") {
		t.Fatal("хвост движкового лога не уехал в .1")
	}
}

// TestRotateLogTick_BelowThreshold_Untouched — ниже порога лог не тронут,
// поколения не плосятся (цепь создаётся только по факту превышения).
func TestRotateLogTick_BelowThreshold_Untouched(t *testing.T) {
	path, content := writeLogFile(t, filepath.Join(t.TempDir(), "kgate.log"), 4096)
	cfg := &model.Config{}
	cfg.Daemon.Log = path
	cfg.Daemon.LogMaxMB = 50 // дефолт
	d := &Daemon{cfg: cfg}

	var logs fakeLogger
	d.rotateLogTick(logs.log)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != content {
		t.Fatal("лог ниже порога изменён")
	}
	if len(logs) != 0 {
		t.Fatalf("тихий тик написал в лог: %v", logs)
	}
	if readFileOr(t, path+".1") != "-" {
		t.Fatal("поколение .1 создано без превышения порога")
	}
}

// TestRotateLogTick_DisabledByNegativeConfig — log_max_mb < 0: ротация
// сознательно выключена владельцем, даже если файл выше любого порога.
func TestRotateLogTick_DisabledByNegativeConfig(t *testing.T) {
	path, content := writeLogFile(t, filepath.Join(t.TempDir(), "kgate.log"), 128<<10)
	cfg := &model.Config{}
	cfg.Daemon.Log = path
	cfg.Daemon.LogMaxMB = -1
	d := &Daemon{cfg: cfg}
	d.logRotateKeep = 64 << 10 // иначе файл усекался бы — проверяем именно гейт

	var logs fakeLogger
	d.rotateLogTick(logs.log)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != content {
		t.Fatal("ротация сработала при log_max_mb < 0")
	}
}

// TestRotateLogTick_MissingLog_NoopAndCopyError — лог ещё не создан: тихий
// no-op тика (не шумим каждый тик о несуществующем файле); прямой вызов
// rotateLogCopies по отсутствующему пути возвращает ошибку (не глотаем).
func TestRotateLogTick_MissingLog_NoopAndCopyError(t *testing.T) {
	cfg := &model.Config{}
	cfg.Daemon.Log = filepath.Join(t.TempDir(), "absent.log")
	cfg.Daemon.LogMaxMB = 1
	d := &Daemon{cfg: cfg}

	var logs fakeLogger
	d.rotateLogTick(logs.log) // не должно паниковать/писать
	if len(logs) != 0 {
		t.Fatalf("тик по отсутствующему логу написал: %v", logs)
	}
	if err := rotateLogCopies(cfg.Daemon.Log, 1024); err == nil {
		t.Fatal("rotateLogCopies по отсутствующему файлу обязан вернуть ошибку")
	}
}

// startSampledRelay — релей с тестовым швом сэмплирования lifecycle-логов
// (шов выставляется ДО relayListen: горутины-обработчики читают его на лету).
func startSampledRelay(t *testing.T, upstream string, every int) (string, *Daemon) {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	relayAddr := free.Addr().String()
	free.Close()
	cfg := &model.Config{}
	cfg.Daemon.RelayListen = relayAddr
	cfg.Daemon.RelayUpstream = upstream
	cfg.Daemon.Log = filepath.Join(t.TempDir(), "relay.log")
	d := &Daemon{cfg: cfg}
	d.relayLogEvery = every
	if err := d.relayListen(relayAddr, upstream); err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	return relayAddr, d
}

func readRelayLog(t *testing.T, d *Daemon) string {
	t.Helper()
	b, err := os.ReadFile(d.cfg.Daemon.Log)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read relay log: %v", err)
	}
	return string(b)
}

// TestRelayVerbosity_NoiseSampled_DiagnosticsKept — ядро поля 16.12:
// lifecycle-шум («cmd=N … upstream accepted») уходит в сэмпл, а диагностика
// инцидентов остаётся: ошибки (не-SOCKS5 клиент) логируются всегда, мимо
// сэмплера. Поле 20.12 (карта 86666d63): первый пакет ndm-сессии тоже под
// сэмплом — ресинк-флуд ndm-клиента писал 1073 строк/мин
// («udp: ndm-tcp first frame»), kgate.log 15.8MB/день.
func TestRelayVerbosity_NoiseSampled_DiagnosticsKept(t *testing.T) {
	m := startMockSingbox(t)
	relayAddr, d := startSampledRelay(t, m.serveAddr, 2) // сэмпл 1/2 — детерминизм

	// (1) первое соединение: первый lifecycle-события логируется (пульс)
	if _, rep := socksClient(t, relayAddr, 1, ipv4Hdr(1, 2, 3, 4, 443)); rep[1] != 0 {
		t.Fatalf("connect #1 rejected: rep=%d", rep[1])
	}
	await(t, m.cmdSeen, "upstream cmd #1") // life-строка пишется ДО dial upstream
	if n := strings.Count(readRelayLog(t, d), "upstream accepted"); n != 1 {
		t.Fatalf("accepted-строк после первого соединения = %d, want 1 (первое событие обязано логироваться)", n)
	}

	// (2) второе соединение: сэмпл пропущен — шум не попал в лог
	if _, rep := socksClient(t, relayAddr, 1, ipv4Hdr(5, 6, 7, 8, 443)); rep[1] != 0 {
		t.Fatalf("connect #2 rejected: rep=%d", rep[1])
	}
	await(t, m.cmdSeen, "upstream cmd #2")
	if n := strings.Count(readRelayLog(t, d), "upstream accepted"); n != 1 {
		t.Fatalf("accepted-строк после второго соединения = %d, want 1 — шум не отфильтрован сэмплом 1/2", n)
	}

	// (3) ошибка — всегда: не-SOCKS5 клиент логируется мимо сэмплера
	bad, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("bad client dial: %v", err)
	}
	if _, err := bad.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatalf("bad client write: %v", err)
	}
	bad.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.ReadAll(bad) // до EOF (relayHandle закрыл конн после «not SOCKS5»)
	bad.Close()
	if !strings.Contains(readRelayLog(t, d), "not SOCKS5 - closing") {
		t.Fatal("ошибка протокола потеряна — сэмплер не должен резать error-строки")
	}

	// (4) ndm-сессия: сэмплер 1/2, seq = 3 (два предыдущих life-события) —
	// «cmd=5 … udp associate» (seq3, нечётный) пишется, «ndm-tcp first frame»
	// (seq4, чётный) — НЕТ (поле 20.12: first-frame — lifecycle-шум)
	conn := associateCmd5(t, relayAddr)
	if _, err := conn.Write(ndmFrame([4]byte{8, 8, 8, 8}, 5353, 53, []byte("diag"))); err != nil {
		t.Fatalf("ndm frame write: %v", err)
	}
	await(t, m.udpFrames, "ndm frame at upstream") // first-frame-строка потребляется ДО отправки upstream
	if n := strings.Count(readRelayLog(t, d), "-> udp associate"); n != 1 {
		t.Fatalf("associate-строк = %d, want 1 (seq3 — нечётный, пишется)", n)
	}
	if n := strings.Count(readRelayLog(t, d), "udp: ndm-tcp first frame"); n != 0 {
		t.Fatalf("first-frame-строк = %d, want 0 — first-frame под сэмплом (поле 20.12, ресинк-флуд)", n)
	}

	// (5) вторая ndm-сессия: associate (seq5) пишется, first-frame (seq6) — нет;
	// контракт сэмпла не зависит от счётчика сессий
	conn2 := associateCmd5(t, relayAddr)
	if _, err := conn2.Write(ndmFrame([4]byte{9, 9, 9, 9}, 1111, 53, []byte("diag2"))); err != nil {
		t.Fatalf("ndm frame write #2: %v", err)
	}
	await(t, m.udpFrames, "ndm frame at upstream #2")
	if n := strings.Count(readRelayLog(t, d), "-> udp associate"); n != 2 {
		t.Fatalf("associate-строк = %d, want 2 (seq5 — нечётный)", n)
	}
	if n := strings.Count(readRelayLog(t, d), "udp: ndm-tcp first frame"); n != 0 {
		t.Fatalf("first-frame-строк = %d, want 0 (первый пакет — под сэмплом всегда)", n)
	}
}
