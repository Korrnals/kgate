// setup_test.go — тесты фазы 1 `kgate setup` (ADR-0004). Полные прогоны идут
// против in-memory ssh-сервера (настоящие handshakes/host keys/exec); SFTP
// subsystem — настоящий pkg/sftp поверх временной директории (шов
// routerKitDir). Секреты в фикстурах — плейсхолдеры (CR-055).
package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- in-memory ssh сервер: exec-симулятор + настоящий SFTP ----

type sshSim struct {
	mu               sync.Mutex
	hostKey          ssh.Signer
	password         string
	passwordAttempts int
	kbdAttempts      int
	pubkeyAttempts   int
	authorized       string // server-side authorized_keys state (обе локации merged для сима)
	optionsSupported bool   // false: строки с опциями НЕ авторизуют (симуляция «sshd не понимает опции»)
	showHotspot      string
	showIface        string
	authorizedFile   string // если задан: authorized-стейт читается из этого файла
	// execHook — сеам ревизии C1b: скрипты setup_revision (учётка/канал/
	// ключ/У9) исполняются хуком теста; (out, code, handled) — handled=false
	// проваливается в базовую simExec-семантику.
	execHook func(cmd string) (out string, code int, handled bool)
	ln       net.Listener
}

func newSSHSim(t *testing.T, password string, optionsSupported bool) *sshSim {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &sshSim{
		hostKey:          signer,
		password:         password,
		optionsSupported: optionsSupported,
		showHotspot:      simHotspotRender,
		showIface:        simIfaceRender("up"),
	}
	s.ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.serve()
	t.Cleanup(func() { s.ln.Close() })
	return s
}

func (s *sshSim) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// authorizedState — in-memory стейт или содержимое файла (SFTP-путь пишет
// в firmwareAuthorizedKeys — реальный файл, сим читает его же).
func (s *sshSim) authorizedState() string {
	if s.authorizedFile != "" {
		if b, err := os.ReadFile(s.authorizedFile); err == nil {
			return string(b)
		}
	}
	return s.authorized
}

func (s *sshSim) authConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.passwordAttempts++
			s.mu.Unlock()
			if string(pw) == s.password {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("password denied")
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.kbdAttempts++
			s.mu.Unlock()
			return &ssh.Permissions{}, nil
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			mat := base64.StdEncoding.EncodeToString(key.Marshal())
			s.mu.Lock()
			defer s.mu.Unlock()
			s.pubkeyAttempts++
			for _, l := range strings.Split(s.authorizedState(), "\n") {
				if !strings.Contains(l, mat) {
					continue
				}
				if strings.HasPrefix(strings.TrimSpace(l), kgateKeyOptions) && !s.optionsSupported {
					return nil, errors.New("options line not supported by simulated sshd")
				}
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("key not in authorized_keys")
		},
	}
	cfg.AddHostKey(s.hostKey)
	return cfg
}

func (s *sshSim) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *sshSim) handle(conn net.Conn) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, s.authConfig())
	if err != nil {
		return // auth refused — клиент видит "unable to authenticate"
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, inReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, inReqs)
	}
}

func (s *sshSim) handleSession(ch ssh.Channel, inReqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range inReqs {
		switch req.Type {
		case "pty-req":
			req.Reply(true, nil)
		case "exec":
			cmd := parseExecPayload(req.Payload)
			s.mu.Lock()
			out, code := s.simExec(cmd)
			s.mu.Unlock()
			// reply ДО вывода (семантика настоящего sshd): клиент начинает
			// читать stdout по получении reply — запись до reply гонками
			// теряла вывод длинных скриптов (флейки C1b-ноги, iter-прут).
			req.Reply(true, nil)
			if _, err := ch.Write([]byte(out)); err != nil {
				return
			}
			sb := ssh.Marshal(struct{ Code uint32 }{Code: uint32(code)})
			ch.SendRequest("exit-status", false, sb)
			return
		case "subsystem":
			if len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp" {
				srv, serr := sftp.NewServer(ch)
				if serr == nil {
					req.Reply(true, nil)
					_ = srv.Serve() // настоящий SFTP поверх реальной ФС (routerKitDir = tmp)
					return
				}
				req.Reply(false, nil)
				return
			}
			req.Reply(false, nil)
			return
		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

func parseExecPayload(p []byte) string {
	if len(p) < 4 {
		return ""
	}
	n := int(p[0])<<24 | int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if n > len(p)-4 {
		return ""
	}
	return string(p[4 : 4+n])
}

// simExec — семантика удалённых команд, которые setup шлёт в тестах:
// install-скрипт (grep/echo — Д2), ps (страж), show-вербы (конфиг из ndm).
func (s *sshSim) simExec(cmd string) (string, int) {
	if s.execHook != nil {
		if out, code, handled := s.execHook(cmd); handled {
			return out, code
		}
	}
	switch {
	case strings.Contains(cmd, "authorized_keys") && strings.Contains(cmd, "key-installed"):
		return s.simInstallScript(cmd)
	case strings.Contains(cmd, "dropbear"):
		return "", 0 // ps: unknown-вердикт (dropbear не виден в ps w) — страж громко WARN'ит
	case strings.HasPrefix(cmd, "show ip hotspot"):
		return s.showHotspot, 0
	case strings.HasPrefix(cmd, "show interface"):
		return s.showIface, 0
	case strings.HasPrefix(cmd, "mkdir"), strings.HasPrefix(cmd, "test "), strings.HasPrefix(cmd, "chmod"):
		return "", 0
	default:
		return "SIM-ERR: " + cmd, 1
	}
}

// simInstallScript — семантика Д2-скрипта: маркерная строка ставится
// append-only, СОБСТВЕННЫЕ прежние строки (по pub-материалу) заменяются,
// владельческие не трогаются. Аргументы парсятся из скрипта (%q-кавычки).
var (
	reQF = regexp.MustCompile(`grep -qF ("(?:[^"\\]|\\.)*") `)
	reVF = regexp.MustCompile(`grep -vF ("(?:[^"\\]|\\.)*") `)
)

func (s *sshSim) simInstallScript(cmd string) (string, int) {
	mLine := reQF.FindStringSubmatch(cmd)
	mPub := reVF.FindStringSubmatch(cmd)
	if mLine == nil || mPub == nil {
		return "SIM-ERR: install script unparsable: " + cmd, 1
	}
	line := unshellQuote(mLine[1])
	pub := unshellQuote(mPub[1])
	if lineAlreadyPresent(s.authorized, line) {
		return "key-installed", 0 // идемпотентно: строка уже стоит
	}
	content := removeOwnKeyLine(s.authorized, pub)
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n"
	}
	s.authorized = content + line + "\n"
	return "key-installed", 0
}

func unshellQuote(q string) string {
	return strings.ReplaceAll(strings.Trim(q, `"`), `\"`, `"`)
}

func (s *sshSim) snapshotAuthorized() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authorized
}

// ---- вспомогательные фикстуры ----

const simHotspotRender = `
             host:
                  mac: aa:bb:cc:dd:ee:01
                   ip: 192.168.3.11
             hostname: device-1

            interface:
                       id: Bridge2
                     name: Bridge2
              description: SMART
               policy: NO-VPN

             host:
                  mac: aa:bb:cc:dd:ee:02
                   ip: 192.168.1.42
             hostname: laptop

            interface:
                       id: Home
                     name: Home
              description: Домашняя
               policy: NO-VPN
`

func simIfaceRender(state string) string {
	return fmt.Sprintf("        interface: <>\n             state: %s\n            address: 192.168.1.1/24\n", state)
}

// testClientKey — сгенерированная пара клиента во временном $HOME.
func testClientKey(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	keyPath := filepath.Join(home, ".kgate", "id_ed25519")
	if _, err := ensureKeyPair(keyPath); err != nil {
		t.Fatal(err)
	}
	return keyPath
}

// clientCfg — конфиг-цель на тестовый сервер.
func clientCfg(keyPath string, port int) *model.Config {
	return &model.Config{Host: "127.0.0.1", SSHPort: port, SSHUser: "root", SSHKey: keyPath}
}

// testHomeEnv — изолирует $HOME (known_hosts/ключи/конфиги тестов).
func testHomeEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

// stubPassword — фикс-пароль (плейсхолдер, не секрет).
func stubPassword(v string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(v), nil }
}

func autoConfirm() HostKeyPrompt {
	return func(first, mismatch bool, fp string) (bool, error) {
		if !strings.HasPrefix(fp, "SHA256:") {
			return false, fmt.Errorf("промпт без SHA256-отпечатка: %q", fp)
		}
		return true, nil
	}
}

// seedRouterKit — роутерная сторона комплекта (настоящий SFTP отдаёт tmp).
// sshPort — реальный ssh_port роутера (сим-порт): kit-pull перезаписывает
// локальный конфиг роутер-вариантом, порт обязан сходиться с целью.
func seedRouterKit(t *testing.T, panelPassword string, sshPort int) {
	t.Helper()
	kit := t.TempDir()
	routerKitDirOld := routerKitDir
	routerKitDir = kit
	t.Cleanup(func() { routerKitDir = routerKitDirOld })
	panel := ""
	if panelPassword != "" {
		panel = fmt.Sprintf("panel:\n  password: %s\n", panelPassword)
	}
	if err := os.WriteFile(filepath.Join(kit, "kgate.yaml"), []byte(fmt.Sprintf("host: 127.0.0.1\nssh_port: %d\nssh_user: root\n", sshPort)+panel), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ca.crt", "client.crt", "client.key"} {
		if err := os.WriteFile(filepath.Join(kit, f), []byte(strings.ToUpper(f)+"-PLACEHOLDER"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// ---- Д1: подтверждающий host-key callback ----

// TestD1ConfirmPinsPerPort — пин per-port: два sim'а с РАЗНЫМИ host keys на
// разных портах дают РАЗНЫЕ записи known_hosts; подтверждённый пин молчит
// при следующем подключении (защита всех последующих подключений).
func TestD1ConfirmPinsPerPort(t *testing.T) {
	home := testHomeEnv(t)
	known := filepath.Join(home, ".ssh", "known_hosts")

	sim := newSSHSim(t, "sim-pass", true)
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	hk := PasswordHostKeyCallback(known, autoConfirm())
	if err := installMarkedKey(clientCfg(keyPath, sim.port()), signer, "sim-pass", hk, true); err != nil {
		t.Fatalf("install: %v", err)
	}
	b, err := os.ReadFile(known)
	if err != nil {
		t.Fatalf("known_hosts не записан: %v", err)
	}
	if strings.Count(string(b), "ssh-ed25519 ") != 1 {
		t.Fatalf("ожидался 1 пин:\n%s", b)
	}
	want := fmt.Sprintf("[127.0.0.1]:%d", sim.port())
	if !strings.Contains(string(b), want) {
		t.Fatalf("пин не per-port (%s отсутствует):\n%s", want, b)
	}

	sim2 := newSSHSim(t, "sim-pass", true)
	if err := installMarkedKey(clientCfg(keyPath, sim2.port()), signer, "sim-pass", hk, true); err != nil {
		t.Fatalf("install2: %v", err)
	}
	b2, _ := os.ReadFile(known)
	if strings.Count(string(b2), "ssh-ed25519 ") != 2 {
		t.Fatalf("пины per-port не разделились:\n%s", b2)
	}
	if !strings.Contains(string(b2), fmt.Sprintf("[127.0.0.1]:%d", sim2.port())) {
		t.Fatalf("второй пин не записан:\n%s", b2)
	}
}

// TestD1RefusalAbortsBeforePassword — «нет» отменяет dial ДО передачи пароля:
// сервер не видит НИ ОДНОЙ попытки auth (MITM-окно закрыто по построению).
func TestD1RefusalAbortsBeforePassword(t *testing.T) {
	home := testHomeEnv(t)
	known := filepath.Join(home, ".ssh", "known_hosts")
	sim := newSSHSim(t, "sim-pass", true)
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	var prompts []string
	hk := PasswordHostKeyCallback(known, func(first, mismatch bool, fp string) (bool, error) {
		prompts = append(prompts, fmt.Sprintf("first=%v mismatch=%v", first, mismatch))
		return false, nil
	})
	if err := installMarkedKey(clientCfg(keyPath, sim.port()), signer, "sim-pass", hk, true); err == nil {
		t.Fatal("отказ оператора обязан провалить dial")
	}
	if len(prompts) == 0 || !strings.Contains(prompts[0], "first=true") {
		t.Fatalf("первый промпт не был полным: %v", prompts)
	}
	sim.mu.Lock()
	defer sim.mu.Unlock()
	if sim.passwordAttempts != 0 || sim.kbdAttempts != 0 {
		t.Fatalf("пароль ушёл на сервер при отказе: password=%d kbd=%d", sim.passwordAttempts, sim.kbdAttempts)
	}
	if b, err := os.ReadFile(known); err == nil && strings.Contains(string(b), "ssh-ed25519") {
		t.Fatalf("пин записан при отказе:\n%s", b)
	}
}

// TestD1MismatchReconfirm — мисматч: промпт с mismatch=true и полным
// SHA256-отпечатком; подтверждение ДОПИСЫВАЕТ новый пин (старый не удаляется,
// append-only known_hosts).
func TestD1MismatchReconfirm(t *testing.T) {
	home := testHomeEnv(t)
	known := filepath.Join(home, ".ssh", "known_hosts")
	sim := newSSHSim(t, "sim-pass", true)
	// чужой ключ ПОД АДРЕСОМ СИМА (тот же [host]:port) — настоящий мисматч
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	oldEntry := fmt.Sprintf("[127.0.0.1]:%d ssh-ed25519 %s\n", sim.port(), base64.StdEncoding.EncodeToString(otherSigner.PublicKey().Marshal()))
	if err := os.MkdirAll(filepath.Dir(known), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(known, []byte(oldEntry), 0o600); err != nil {
		t.Fatal(err)
	}

	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sawMismatch := false
	hk := PasswordHostKeyCallback(known, func(first, mismatch bool, fp string) (bool, error) {
		if mismatch {
			sawMismatch = true
		}
		if !strings.HasPrefix(fp, "SHA256:") {
			t.Errorf("промпт без SHA256-отпечатка: %q", fp)
		}
		return true, nil
	})
	if err := installMarkedKey(clientCfg(keyPath, sim.port()), signer, "sim-pass", hk, true); err != nil {
		t.Fatalf("mismatch-reconfirm обязан проходить: %v", err)
	}
	if !sawMismatch {
		t.Fatal("промпт не увидел mismatch")
	}
	b, _ := os.ReadFile(known)
	if !strings.Contains(string(b), oldEntry) {
		t.Fatalf("старый пин затёрт (append-only expected):\n%s", b)
	}
}

// TestD1NonInteractiveRefusesUnpinned — prompt=nil (скрипты): неподпиненный
// хост = громкий отказ с инструкцией, не тихий accept.
func TestD1NonInteractiveRefusesUnpinned(t *testing.T) {
	home := testHomeEnv(t)
	known := filepath.Join(home, ".ssh", "known_hosts")
	sim := newSSHSim(t, "sim-pass", true)
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	hk := PasswordHostKeyCallback(known, nil)
	err = installMarkedKey(clientCfg(keyPath, sim.port()), signer, "sim-pass", hk, true)
	if err == nil {
		t.Fatal("неинтерактивный неподпиненный хост обязан отказывать")
	}
	if !strings.Contains(err.Error(), "не подтверждён") {
		t.Fatalf("неинформативная ошибка: %v", err)
	}
}

// ---- Д2: append-only маркер+опции, test-connect фоллбек ----

// TestD2AppendOnlyMarkerOptions — владельческие строки байт-в-байт живы,
// строка kgate несёт опции и маркер, no-pty отсутствует, повторный bootstrap
// не меняет файл (идемпотентность).
func TestD2AppendOnlyMarkerOptions(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", true)
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ownerLine := "ssh-rsa AAAAOWNERPLACEHOLDER owner@laptop"
	sim.mu.Lock()
	sim.authorized = ownerLine + "\n"
	sim.mu.Unlock()
	known := filepath.Join(home, ".ssh", "known_hosts")
	cfg := clientCfg(keyPath, sim.port())
	hk := PasswordHostKeyCallback(known, autoConfirm())
	if err := bootstrapInstallKey(cfg, signer, "sim-pass", hk, known); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	auth := sim.snapshotAuthorized()
	if !strings.Contains(auth, ownerLine) {
		t.Fatalf("владельческая строка затёрта:\n%s", auth)
	}
	if !strings.Contains(auth, markedAuthorizedLine(signer, true)) {
		t.Fatalf("маркерная строка с опциями не установлена:\n%s", auth)
	}
	if strings.Contains(auth, "no-pty") {
		t.Fatalf("no-pty ЗАПРЕЩЁН (ndmc-PTY, инцидент 3de63d9e):\n%s", auth)
	}
	before := sim.snapshotAuthorized()
	if err := bootstrapInstallKey(cfg, signer, "sim-pass", hk, known); err != nil {
		t.Fatalf("re-bootstrap: %v", err)
	}
	if sim.snapshotAuthorized() != before {
		t.Fatalf("повторный bootstrap изменил authorized_keys:\nбыло:\n%s\nстало:\n%s", before, sim.snapshotAuthorized())
	}
}

// TestD2OptionsFallback — sshd, не поддерживающий опции: test-connect после
// первой установки падает → фоллбек на маркер без опций → key-auth жив.
func TestD2OptionsFallback(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", false) // опции не понимает
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	known := filepath.Join(home, ".ssh", "known_hosts")
	cfg := clientCfg(keyPath, sim.port())
	hk := PasswordHostKeyCallback(known, autoConfirm())
	if err := bootstrapInstallKey(cfg, signer, "sim-pass", hk, known); err != nil {
		t.Fatalf("фоллбек обязан спасти: %v", err)
	}
	auth := sim.snapshotAuthorized()
	if !strings.Contains(auth, markedAuthorizedLine(signer, false)) {
		t.Fatalf("фоллбек-строка (маркер без опций) не установлена:\n%s", auth)
	}
	if strings.Contains(auth, kgateKeyOptions) {
		t.Fatalf("строка с опциями осталась:\n%s", auth)
	}
	if err := verifyKeyAuth(cfg, known); err != nil {
		t.Fatalf("key-auth после фоллбека: %v", err)
	}
}

// TestD2FirmwareSftpFallback — bootstrap через firmware SFTP (порт :22 по
// шву firmwareSSHPort): строка с опциями пишется never-clobber-механикой,
// key-auth жив.
func TestD2FirmwareSftpFallback(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", true)
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	oldFw := firmwareSSHPort
	firmwareSSHPort = sim.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })
	oldKeys := firmwareAuthorizedKeys
	fwKeys := filepath.Join(t.TempDir(), "authorized_keys")
	firmwareAuthorizedKeys = fwKeys
	t.Cleanup(func() { firmwareAuthorizedKeys = oldKeys })
	if err := os.WriteFile(fwKeys, []byte("ssh-rsa AAAAOWNERPLACEHOLDER owner@laptop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sim.authorizedFile = fwKeys // pubkey-колбэк сима читает тот же файл
	known := filepath.Join(home, ".ssh", "known_hosts")
	cfg := clientCfg(keyPath, sim.port())
	hk := PasswordHostKeyCallback(known, autoConfirm())
	if err := bootstrapInstallKeyViaFirmwareSftp(cfg, "temp", "sim-pass", signer, hk, known); err != nil {
		t.Fatalf("firmware sftp bootstrap: %v", err)
	}
	fwContent, ferr := os.ReadFile(fwKeys)
	if ferr != nil {
		t.Fatal(ferr)
	}
	if !strings.Contains(string(fwContent), markedAuthorizedLine(signer, true)) {
		t.Fatalf("строка с опциями не установлена через SFTP:\n%s", fwContent)
	}
	if !strings.Contains(string(fwContent), "AAAAOWNERPLACEHOLDER") {
		t.Fatalf("владельческая строка затёрта SFTP-путём:\n%s", fwContent)
	}
	if err := verifyKeyAuth(cfg, known); err != nil {
		t.Fatalf("key-auth: %v", err)
	}
}

// ---- Д3: пароль-гигиена ----

func TestD3EnvScrub(t *testing.T) {
	t.Setenv("KGATE_SSH_PASSWORD", "env-secret-placeholder")
	var buf strings.Builder
	got := scrubEnvPassword(&buf)
	if got == nil {
		t.Fatal("env-пароль не захвачен")
	}
	if string(got) != "env-secret-placeholder" {
		t.Fatal("env-пароль искажён")
	}
	if os.Getenv("KGATE_SSH_PASSWORD") != "" {
		t.Fatal("KGATE_SSH_PASSWORD не вычищен из окружения")
	}
	if !strings.Contains(buf.String(), "REPAIR-ONLY") {
		t.Fatalf("repair-only документация не громкая:\n%s", buf.String())
	}
	wipeBytes(got)
	if got[0] != 0 {
		t.Fatal("wipe не сработал")
	}
	if scrubEnvPassword(&buf) != nil {
		t.Fatal("повторный скраб после вычистки обязан вернуть nil")
	}
}

// TestD3PasswordStdinFlow — полный прогон с --password-stdin: пароль живёт
// []byte, не утекает в конфиг/known_hosts/журнал; ключ ставится, deploy
// делегируется.
func TestD3PasswordStdinFlow(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "stdin-pass", true)
	seedRouterKit(t, "", sim.port()) // для client-комплекта
	ping := false
	deployed := 0
	cfgPath := filepath.Join(home, ".kgate", "kgate.yaml")
	o := SetupOptions{
		PathOverride:  "client",
		Host:          "127.0.0.1",
		SSHPort:       sim.port(),
		ConfigPath:    cfgPath,
		PasswordStdin: true,
		Stdin:         strings.NewReader("stdin-pass\n"),
		ExistsFn:      func(string) bool { return false },
		PromptConfirm: autoConfirm(),
		DeployFn: func(c *model.Config, after func(stage string) error) error {
			deployed++
			ping = true
			return after("files")
		},
		PingFn: func(c *model.Config) bool { return ping },
		Out:    &strings.Builder{},
	}
	if err := RunSetup(o); err != nil {
		t.Fatalf("RunSetup (stdin-пароль): %v", err)
	}
	if deployed != 1 {
		t.Fatalf("deploy-делегация вызвана %d раз (ожидался 1)", deployed)
	}
	auth := sim.snapshotAuthorized()
	if !strings.Contains(auth, "kgate-managed") {
		t.Fatalf("ключ не установлен:\n%s", auth)
	}
	if b, err := os.ReadFile(cfgPath); err != nil || strings.Contains(string(b), "stdin-pass") {
		t.Fatalf("пароль утёк в конфиг: %v %s", err, b)
	}
	if b, err := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts")); err == nil && strings.Contains(string(b), "stdin-pass") {
		t.Fatal("пароль утёк в known_hosts")
	}
}

// ---- порядок фаз: verify до мутаций ----

func TestMutationBeforeVerifyPanics(t *testing.T) {
	testHomeEnv(t) // изоляция $HOME: реальный ~/.kgate/kgate.yaml не должен существовать
	var buf strings.Builder
	s := &setupRun{
		cfg: clientCfg("/nonexistent-key", 1),
		j:   newJournal(&buf, "конфиг из ndm-реалий + Config.Validate"),
		out: &buf,
	}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("мутация до verify обязана паниковать (анти-lockout порядок)")
		}
		if !strings.Contains(fmt.Sprint(r), "ДО verify key-auth") {
			t.Fatalf("паника не про порядок фаз: %v", r)
		}
	}()
	_ = s.stepConfig() // verified=false → генерация конфига до verify запрещена
	t.Fatal("stepConfig не должен был дойти до конца")
}

// ---- страж обоих каналов ----

func TestGuardBothChannels(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", true)
	keyPath, pub := testClientKeyWithPub(t)
	sim.mu.Lock()
	sim.authorized = pub + " kgate-managed\n"
	sim.mu.Unlock()
	cfg := clientCfg(keyPath, sim.port())
	known := filepath.Join(home, ".ssh", "known_hosts")
	guardName := "страж обоих каналов (key-auth жив И пароль-аут включён)"

	newRun := func(psOut string) (*setupRun, *strings.Builder) {
		var buf strings.Builder
		s := &setupRun{
			out:       &buf,
			j:         newJournal(&buf, guardName),
			cfg:       cfg,
			knownPath: known,
		}
		s.guardPsFn = func() string { return psOut }
		return s, &buf
	}

	if s, _ := newRun("/opt/sbin/dropbear -p 222\n"); s.stepGuard("тест", guardName) != nil {
		t.Fatal("здоровый страж не должен падать")
	}
	if s, _ := newRun("/opt/sbin/dropbear -p 222 -s\n"); s.stepGuard("тест", guardName) == nil {
		t.Fatal("страж обязан падать на -s (пароль-аут выключен)")
	}
	if s, _ := newRun("/opt/sbin/dropbear -p 222 -g\n"); s.stepGuard("тест", guardName) == nil {
		t.Fatal("страж обязан падать на -g (root-пароль выключен)")
	}
	if s, _ := newRun("/opt/sbin/dropbear -p 222 -w\n"); s.stepGuard("тест", guardName) == nil {
		t.Fatal("страж обязан падать на -w (root-логин выключен)")
	}
	// unknown (dropbear не виден) — громкий WARN, НЕ фейл (ps может резать args)
	s, buf := newRun("")
	if err := s.stepGuard("тест", guardName); err != nil {
		t.Fatalf("unknown-вердикт не фейлит страж: %v", err)
	}
	if !strings.Contains(buf.String(), "НЕ ДОКАЗАН") {
		t.Fatalf("unknown-вердикт обязан быть громким:\n%s", buf.String())
	}
	// key-auth мёртв → фейл
	s2 := &setupRun{
		out:       &strings.Builder{},
		j:         newJournal(&strings.Builder{}, guardName),
		cfg:       clientCfg(keyPath, closedPort(t)),
		knownPath: known,
	}
	s2.guardPsFn = func() string { return "" }
	if err := s2.stepGuard("тест", guardName); err == nil {
		t.Fatal("страж обязан падать на мёртвом key-auth")
	}
}

func testClientKeyWithPub(t *testing.T) (string, string) {
	t.Helper()
	keyPath := testClientKey(t)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return keyPath, pubMaterial(signer)
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// ---- детекция пути ----

func TestDetectPath(t *testing.T) {
	exists := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, w := range paths {
				if p == w {
					return true
				}
			}
			return false
		}
	}
	got, err := detectPathLocal("", exists("/opt/etc/init.d"))
	if err != nil || got != "router" {
		t.Fatalf("router: %q %v", got, err)
	}
	got, err = detectPathLocal("", exists())
	if err != nil || got != "client" {
		t.Fatalf("client: %q %v", got, err)
	}
	_, err = detectPathLocal("", exists("/opt/etc"))
	if err == nil || !strings.Contains(err.Error(), "неоднозначна") {
		t.Fatalf("неоднозначность обязана отказывать громко: %v", err)
	}
	for _, tc := range []struct{ override, want string }{{"router", "router"}, {"client", "client"}} {
		got, err = detectPathLocal(tc.override, exists())
		if err != nil || got != tc.want {
			t.Fatalf("override %s: %q %v", tc.override, got, err)
		}
	}
	// контрметрика: детекция не «плавает» — тот же fs-стейт даёт тот же вердикт
	fn := exists("/opt/etc/init.d")
	a, _ := detectPathLocal("", fn)
	b, _ := detectPathLocal("", fn)
	if a != b {
		t.Fatalf("детекция плавает: %q vs %q", a, b)
	}
	if _, err = detectPathLocal("nope", exists()); err == nil {
		t.Fatal("неизвестный override обязан отказывать")
	}
}

// ---- конфиг из ndm-реалий ----

func TestBuildBaseConfigFromHotspot(t *testing.T) {
	var out strings.Builder
	calls := []string{}
	run := func(cmd string) (string, error) {
		calls = append(calls, cmd)
		if strings.Contains(cmd, "hotspot") {
			return simHotspotRender, nil
		}
		if strings.HasPrefix(cmd, "show interface Bridge2") {
			return simIfaceRender("up"), nil
		}
		if strings.HasPrefix(cmd, "show interface Home") {
			return simIfaceRender("down"), nil
		}
		return "", errors.New("unexpected: " + cmd)
	}
	target := &model.Config{Host: "192.168.1.1", SSHPort: 222}
	rc, yml, notes, err := buildBaseConfig(target, run, &out)
	if err != nil {
		t.Fatalf("buildBaseConfig: %v", err)
	}
	if len(rc.Policies.Segments) != 2 {
		t.Fatalf("сегментов: %d (%v)", len(rc.Policies.Segments), rc.Policies.Segments)
	}
	for name, pol := range rc.Policies.Segments {
		if pol != "NO-VPN" {
			t.Fatalf("дефолт политики %s = %s (ожидается NO-VPN — setup не двигает трафик)", name, pol)
		}
	}
	if _, ok := rc.Policies.Segments["Bridge2"]; !ok {
		t.Fatalf("Bridge2 не распознан: %v", rc.Policies.Segments)
	}
	ifaceCalls := strings.Count(strings.Join(calls, "|"), "show interface")
	if ifaceCalls != 2 {
		t.Fatalf("show interface должен идти per-segment (2): %v", calls)
	}
	if !strings.Contains(out.String(), "192.168.1.1/24") {
		t.Fatalf("адрес из show interface не попал в журнал:\n%s", out.String())
	}
	if len(notes) != 0 {
		t.Fatalf("лишние WARN: %v", notes)
	}
	if !strings.Contains(string(yml), "ssh_port") {
		t.Fatalf("yaml не содержит цель: %s", yml)
	}
}

// TestBuildBaseConfigGarbageRetried — повреждённый PTY-рендер не притворяется
// ответом: класс garbage гоняет bounded-ретрай свежими сессиями и честно
// отказывает, когда рендер так и не пришёл (класс качества чтения в ошибке).
func TestBuildBaseConfigGarbageRetried(t *testing.T) {
	attempts := 0
	run := func(cmd string) (string, error) {
		if strings.Contains(cmd, "hotspot") {
			attempts++
			return "\x00\x00обрывок priority: 1200", nil // повреждённый рендер
		}
		return "", errors.New("unexpected: " + cmd)
	}
	_, _, _, err := buildBaseConfig(&model.Config{}, run, &strings.Builder{})
	if err == nil {
		t.Fatal("garbage-рендер обязан отказать (не притворяться конфигом)")
	}
	if attempts < 3 {
		t.Fatalf("bounded-ретрай не отработал (попыток %d)", attempts)
	}
	if !strings.Contains(err.Error(), "garbage") {
		t.Fatalf("ошибка без класса чтения: %v", err)
	}
}

// ---- client-комплект: «комплект без секретов» ----

func TestClientKitWithoutSecrets(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", true)
	keyPath, pub := testClientKeyWithPub(t)
	sim.mu.Lock()
	sim.authorized = pub + " kgate-managed\n"
	sim.mu.Unlock()
	seedRouterKit(t, "router-panel-placeholder", sim.port())

	var out strings.Builder
	cfg := clientCfg(keyPath, sim.port())
	if err := pullClientKit(cfg, filepath.Join(home, ".kgate"), true, &out); err != nil {
		t.Fatalf("pullClientKit: %v", err)
	}
	local := filepath.Join(home, ".kgate", "kgate.yaml")
	b, err := os.ReadFile(local)
	if err != nil {
		t.Fatalf("локальный конфиг комплекта: %v", err)
	}
	if strings.Contains(string(b), "router-panel-placeholder") {
		t.Fatal("КОНТРАКТ НАРУШЕН: panel.password попал в комплект")
	}
	if !strings.Contains(out.String(), "комплект без секретов") {
		t.Fatalf("громкая строка «комплект без секретов» не напечатана:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "panel.password") {
		t.Fatalf("заполненный слот panel.password не сообщил о себе громко:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "отзыв одного отзывает все") {
		t.Fatalf("задокументированный trade-off не напечатан:\n%s", out.String())
	}
	for _, f := range []string{"ca.crt", "client.crt", "client.key", "kgate.yaml"} {
		st, err := os.Stat(filepath.Join(home, ".kgate", f))
		if err != nil {
			t.Fatalf("%s не вытянут: %v", f, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: права %v (ожидались 0600)", f, st.Mode().Perm())
		}
	}
	if dirSt, _ := os.Stat(filepath.Join(home, ".kgate")); dirSt.Mode().Perm() != 0o700 {
		t.Fatalf("~/.kgate права %v (ожидались 0700)", dirSt.Mode().Perm())
	}
	if !strings.Contains(string(b), filepath.Join(home, ".kgate", "client.key")) {
		t.Fatalf("api.key не переписан на локальный комплект:\n%s", b)
	}
	if !strings.Contains(string(b), keyPath) {
		t.Fatalf("ssh_key не переписан на ключ клиента:\n%s", b)
	}
}

// ---- идемпотентность: повторный запуск = SKIP, пароль не спрашивается ----

func TestIdempotentRerunSkips(t *testing.T) {
	home := testHomeEnv(t)
	sim := newSSHSim(t, "sim-pass", true)
	seedRouterKit(t, "", sim.port())
	cfgPath := filepath.Join(home, ".kgate", "kgate.yaml")
	ping := false
	deployCalls := 0
	runSetup := func() (string, error) {
		var jbuf strings.Builder
		err := RunSetup(SetupOptions{
			PathOverride:  "client",
			Host:          "127.0.0.1",
			SSHPort:       sim.port(),
			ConfigPath:    cfgPath,
			PasswordFn:    stubPassword("sim-pass"),
			ExistsFn:      func(string) bool { return false },
			PromptConfirm: autoConfirm(),
			DeployFn: func(c *model.Config, after func(stage string) error) error {
				deployCalls++
				ping = true
				return after("files")
			},
			PingFn: func(c *model.Config) bool { return ping },
			Out:    &jbuf,
		})
		return jbuf.String(), err
	}
	if outStr, err := runSetup(); err != nil {
		t.Fatalf("первый прогон: %v\nжурнал:\n%s", err, outStr)
	}
	sim.mu.Lock()
	firstAttempts := sim.passwordAttempts
	authFirst := sim.authorized
	sim.mu.Unlock()

	ping = true // после первого деплоя стек жив
	if outStr, err := runSetup(); err != nil {
		t.Fatalf("повторный прогон: %v\nжурнал:\n%s", err, outStr)
	}
	sim.mu.Lock()
	secondAttempts := sim.passwordAttempts
	authAfterSecond := sim.authorized
	sim.mu.Unlock()
	if secondAttempts != firstAttempts {
		t.Fatalf("повторный запуск запросил пароль (%d → %d) — key-auth был жив, пароль не нужен",
			firstAttempts, secondAttempts)
	}
	if authAfterSecond != authFirst {
		t.Fatalf("повторный запуск изменил authorized_keys:\nбыло:\n%s\nстало:\n%s", authFirst, authAfterSecond)
	}
	if deployCalls != 1 {
		t.Fatalf("deploy на живом стеке не пропущен (вызовов %d)", deployCalls)
	}
}

// ---- preflight: инструкция вместо тихого фейла ----

func TestPreflightDeadTransportInstruction(t *testing.T) {
	home := testHomeEnv(t)
	dead := closedPort(t)
	cfgPath := filepath.Join(home, ".kgate", "kgate.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("host: 127.0.0.1\nssh_port: %d\nssh_key: %s\n", dead, filepath.Join(home, ".kgate", "id_ed25519"))), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	err := RunSetup(SetupOptions{
		PathOverride: "client",
		ConfigPath:   cfgPath,
		ExistsFn:     func(string) bool { return false },
		Out:          &buf,
	})
	if err == nil {
		t.Fatal("мёртвый транспорт обязан отказывать")
	}
	outStr := buf.String()
	if !strings.Contains(outStr, "ОДИН ШАГ") {
		t.Fatalf("инструкция «одним шагом от включённого SSH» не напечатана:\n%s", outStr)
	}
	if !strings.Contains(outStr, "итог: сделано / не сделано") {
		t.Fatal("журнал обязан свестись «сделано/не сделано» даже при обрыве")
	}
}

// ---- policy-классы: перенос не сломал поведение ----

func TestQualityClassifyMoved(t *testing.T) {
	if st, cls := policy.ClassifyInterfaceRender("\x1b[K\nstate: up\n"); st != "up" || cls != policy.ReadOK {
		t.Fatalf("up не распознан: %q %v", st, cls)
	}
	if _, cls := policy.ClassifyInterfaceRender("\x00garbage"); cls != policy.ReadGarbage {
		t.Fatalf("нулевой байт обязан быть garbage: %v", cls)
	}
	if _, cls := policy.ClassifyInterfaceRender(""); cls != policy.ReadEmpty {
		t.Fatalf("пусто обязано быть empty: %v", cls)
	}
}
