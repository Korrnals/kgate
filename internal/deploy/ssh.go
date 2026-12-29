// Pure-Go ssh transport for the deployer: the workstation does not need an
// ssh(1) binary (a bare Windows box without OpenSSH works too). Key auth
// only, host keys verified TOFU-style (accept-new) against ~/.ssh/known_hosts
// (on the router path: /opt/etc/kgate/purge-transport-known_hosts — see
// transportKnownHosts) — a saved key mismatch fails loud instead of silently
// trusting.
package deploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	"kgate/internal/model"
)

type sshRunner struct {
	cfg    *model.Config
	client *ssh.Client
}

func newSSHRunner(c *model.Config) *sshRunner { return &sshRunner{cfg: c} }

func expandTilde(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	return p
}

// routerTransportKeyPath / routerTransportKnownHosts — пин-пути
// детерминированного транспортного материала при запуске kgate НА РОУТЕРЕ
// (поле 2026-12-27, purge --yes): прошивка Keenetic держит /root на squashfs
// (read-only), а $HOME сессии недетерминирован (строка окружения ssh-сессии
// утащила кейген в путь вида /var/home/.../home/.ssh — /var роутера = tmpfs,
// файл умер бы при ребуте). /opt/etc/kgate — Entware, persistent RW: ключ
// 0600, known_hosts 0600; чистка — реестр purge (purge.go) + свип purgePaths.
// Считаются от routerKitDir НА КАЖДЫЙ вызов (var-seam setup.go: тесты и
// оверрайды не отстают от init-порядка).
func routerTransportKeyPath() string    { return routerKitDir + "/purge-transport-key" }
func routerTransportKnownHosts() string { return routerKitDir + "/purge-transport-known_hosts" }

// routerIptablesProbePath — seam тестов (тот же router-факт, что router-guard
// rollback в main.go: /opt/sbin/iptables есть только на роутере).
var routerIptablesProbePath = "/opt/sbin/iptables"

// runningOnRouter — CLI исполняется на роутере (по факту файла, как
// detectPathLocal setup.go и router-guard main.go).
func runningOnRouter() bool {
	_, err := os.Stat(routerIptablesProbePath)
	return err == nil
}

// transportKeyPath — ключ транспорта: на router-пути весь генерируемый/
// подбираемый ключевой материал пиннится в /opt/etc/kgate/purge-transport-key —
// НЕ $HOME/.ssh, НЕ /root/.ssh (кейген по $HOME-производному пути на прошивке
// = недетерминированный tmpfs-мусор + RO-отказы). Конфигурированные пути
// внутри routerKitDir (setup-комплект C1: id_ed25519 и производные) отдаются
// как есть — их pub уже установлен Д2-циклом. Probe-транспорт получает ТЕТ ЖЕ
// функцию — один ключ на весь прогон.
func transportKeyPath(cfgKey string) string {
	p := expandTilde(cfgKey)
	if runningOnRouter() && !strings.HasPrefix(p, routerKitDir+"/") {
		return routerTransportKeyPath()
	}
	return p
}

// transportKnownHosts — known_hosts транспорта: router-путь пиннится в
// /opt/etc/kgate (mkdir /root/.ssh на прошивке = «read-only file system» —
// поле 2026-12-27, проба purge пала здесь ещё до dial).
func transportKnownHosts() string {
	if runningOnRouter() {
		return routerTransportKnownHosts()
	}
	return expandTilde("~/.ssh/known_hosts")
}

// tofuCallback wraps a knownhosts DB with accept-new semantics: known host +
// matching key -> ok; known host + different key -> fail loud (MITM);
// unknown host -> accept and record for the next run.
func tofuCallback(knownPath string) (ssh.HostKeyCallback, error) {
	if err := os.MkdirAll(filepath.Dir(knownPath), 0o700); err != nil {
		return nil, err
	}
	var db ssh.HostKeyCallback
	if _, err := os.Stat(knownPath); err == nil {
		if db, err = knownhosts.New(knownPath); err != nil {
			return nil, err
		}
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if db != nil {
			err := db(hostname, remote, key)
			if err == nil {
				return nil
			}
			var kerr *knownhosts.KeyError
			if !errors.As(err, &kerr) || len(kerr.Want) != 0 {
				// changed key or malformed known_hosts — refuse
				return fmt.Errorf("host key mismatch for %s (возможен MITM; проверь %s): %w",
					hostname, knownPath, err)
			}
		}
		// unknown host: TOFU — append "[host]:port algo base64" and proceed.
		// NB: ssh.Dial passes the FULL addr string as hostname ("host:port"),
		// so build the known_hosts entry from the remote address, not hostname.
		// (per-port entry builder is shared with the Д1 password-session
		// callback — hostkey.go knownHostsEntry)
		line := knownHostsEntry(remote, key)
		if data, err := os.ReadFile(knownPath); err == nil && strings.Contains(string(data), line) {
			return nil // already recorded (e.g. racing writers) — nothing to do
		}
		f, err := os.OpenFile(knownPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("не могу записать known_hosts: %w", err)
		}
		defer f.Close()
		if _, err := f.WriteString(line + "\n"); err != nil {
			return err
		}
		fmt.Printf("ssh: host key %s принят (TOFU) и записан в %s\n", fingerprint(key), knownPath)
		return nil
	}, nil
}

func fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (s *sshRunner) connect() error {
	keyPath := transportKeyPath(s.cfg.SSHKey)
	// self-managed keys: the pair is generated on demand (the public half is
	// then installed on the router via the one-time password bootstrap below)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		return fmt.Errorf("ssh key %s: %w", keyPath, err)
	}
	knownPath := transportKnownHosts()
	hk, err := tofuCallback(knownPath)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.SSHPort)
	dial := func() (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User:            s.cfg.SSHUser,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: hk,
			Timeout:         10 * time.Second,
		})
	}
	client, err := dial()
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		// key not installed on the router yet (fresh setup / keys clobbered):
		// one-time password bootstrap installs the marked key line, append-only.
		// Д1 (ADR-0004): the password sessions confirm the host key BEFORE the
		// password leaves the client (SHA256 fingerprint → yes/no → per-port
		// pin) — the old `return nil` callback was a verified MITM hole.
		// Chain: password on the main port -> firmware ssh+SFTP (port 22,
		// KeeneticOS admin user, e.g. temp) — works even when the Entware
		// keys file is clobbered/missing.
		pw, perr := promptPassword("администратор", s.cfg.Host)
		if perr != nil {
			return fmt.Errorf("ssh %s@%s: %w; bootstrap недоступен: %v", s.cfg.SSHUser, addr, err, perr)
		}
		fmt.Println("  → bootstrap: установка ssh-ключа на роутер (одноразовый пароль)")
		hk := PasswordHostKeyCallback(knownPath, confirmHostKeyTTY(addr))
		var ierr error
		if ierr = bootstrapInstallKey(s.cfg, signer, pw, hk, knownPath); ierr != nil {
			admin := strings.TrimSpace(os.Getenv("KGATE_SSH_ADMIN"))
			if admin == "" {
				admin = "temp"
			}
			ierr = bootstrapInstallKeyViaFirmwareSftp(s.cfg, admin, pw, signer, hk, knownPath)
		}
		if ierr != nil {
			return fmt.Errorf("ssh bootstrap (установка ключа): %w", ierr)
		}
		fmt.Println("  [OK] ssh-ключ установлен на роутер (строка с маркером «kgate-managed»)")
		client, err = dial()
	}
	if err != nil {
		return fmt.Errorf("ssh %s@%s: %w (Entware поднялся? порт верный?)", s.cfg.SSHUser, addr, err)
	}
	s.client = client
	return nil
}

// promptPassword reads a one-time password: KGATE_SSH_PASSWORD env first
// (scripts), then the controlling terminal with echo disabled.
func promptPassword(user, host string) (string, error) {
	if pw := os.Getenv("KGATE_SSH_PASSWORD"); pw != "" {
		return pw, nil
	}
	b, err := readTTYPassword(fmt.Sprintf("пароль %s@%s (один раз, для установки ssh-ключа): ", user, host))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// readTTYPassword — no-echo чтение пароля с контролирующего терминала
// (/dev/tty). Единая механика для deploy-bootstrap и setup (Д3 ADR-0004:
// пароль никогда не в argv/env/журнал — только auth-payload).
func readTTYPassword(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("stdin не терминал — задай KGATE_SSH_PASSWORD (repair-only) или используй --password-stdin")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// run executes a shell script and returns combined output; a dropped
// connection is re-established once before giving up.
// run выполняет скрипт БЕЗ PTY — ПРАВИЛО: pty-сессия становится controlling
// terminal'ом запущенных демонов (S99kgate start → ssh close → SIGHUP убивает
// движок и sing-box; полевой инцидент 2026-11-12). PTY нужен ТОЛЬКО чтениям
// ndmc (ptyRun — усечённый non-tty вывод ndmc ломает парсинг) — и они не
// должны стартовать демонов.
func (s *sshRunner) run(script string) (string, error) {
	return s.exec(script, false)
}

// ptyRun — как run, но с PTY: только для чтений состояния (show), никогда
// для скриптов, поднимающих процессы.
func (s *sshRunner) ptyRun(script string) (string, error) {
	return s.exec(script, true)
}

func (s *sshRunner) exec(script string, pty bool) (string, error) {
	var sess *ssh.Session
	var runErr error
	for attempt := 0; attempt < 2; attempt++ {
		if s.client == nil {
			if err := s.connect(); err != nil {
				return "", err
			}
		}
		sess, runErr = s.client.NewSession()
		if runErr != nil {
			s.client = nil // stale connection — reconnect and retry once
			continue
		}
		defer sess.Close()
		// РАЗДЕЛЬНЫЕ буферы stdout/stderr: общий bytes.Buffer для обоих
		// потоков = data race (две горутины копирования x/crypto/ssh пишут
		// несинхронизированный буфер — вывод мог теряться, вердикты скриптов
		// приходили пустыми). Конкатенация после sess.Run: парсеры вердиктов
		// маркерные, порядок потоков для них не важен.
		var buf, errBuf bytes.Buffer
		sess.Stdout, sess.Stderr = &buf, &errBuf
		if pty {
			// PTY обязателен для ndmc-чтений: без tty ndmc рендерит усечённый
			// вывод (клип хвоста running-config и второго show — парсеры слепы,
			// идемпотентный план никогда не сходится; вероятная корневая причина
			// «резолв сегмента возвращает пустоту» bug 3de63d9e).
			if perr := sess.RequestPty("dumb", 200, 500, nil); perr != nil {
				return "", fmt.Errorf("ssh pty request: %w", perr)
			}
			// per-call watchdog (hotfix3 P2, поле 20.12: ndmc в D-state не
			// отвечает вечно — CLI висел 12+ мин с 0 байт): попытка рвётся по
			// sess.Close (размораживает Run), ретрай-цикл readState(Validated)
			// отрабатывает её как обычную ошибку транспорта (3 попытки).
			done := make(chan error, 1)
			go func() { done <- sess.Run(script) }()
			select {
			case runErr = <-done:
				return buf.String() + errBuf.String(), runErr
			case <-time.After(ndmcPtyCallTimeout):
				sess.Close()
				select {
				case <-done: // Run вернулся после разрыва — горутина прибрана
				case <-time.After(5 * time.Second): // страховка от вечного канала
				}
				return "", fmt.Errorf("ndmc не ответил за %v (pty-чтение; D-state/клин ndm-core) — попытка прервана watchdog", ndmcPtyCallTimeout)
			}
		}
		runErr = sess.Run(script)
		// P2-1 (design, каскад-Е колесо-5; комментарий шва переписан C10 P2
		// честно). Терминальная гигиена ПО ШВУ, а не по call-site'ам.
		// Закрытые каналы роутер-вывода в терминал оператора:
		//   - exec не-PTY: stdout+stderr конкатенация проходит
		//     stripRouterControl единственный раз здесь — имена файлов с
		//     BEL/ESC/DEL/C1 (stderr-ошибки shell'а, эхи find/ls) не едут
		//     ни через один fmt.Print пакета;
		//   - upload (cat > file): stderr БОЛЬШЕ не привязан к os.Stderr
		//     напрямую — capped-буфер + strip при сборке ошибки (ниже);
		//   - setup_rotate: строки роутера наружу только через %q;
		//   - selfkey installMarkedKey: вывод в ошибке через
		//     keyInstallErr → stripRouterControl (C10 P3);
		//   - пер-сайтовые обёртки purge.go/printStepEcho — идемпотентная
		//     вторая линия (санитайзер на чистом тексте = identity).
		// Разбор вердиктов (rc — по runErr; LOCK:/PURGE_BACKUP=/
		// BK_RETENTION=/EGSHA-/EGSOK/PURGE-MARKER:) не ломается: в легитимных
		// значениях control-байтов нет, а \r из не-PTY потока — артефакт, а
		// не данные (пин — TestSeamDoesNotBreakVerdictParsing_C9).
		// PTY-ветка ТРАДИЦИОННО не тронута: там CRLF легален (ndmc-рендер,
		// rcTopLevelFields-пин); печатающие сайты читают её через
		// policy.StripANSI/ClassifyInterfaceRender (garbage-класс гейт) и
		// printStepEcho. Полноценный stripRouterControlKeepCR на возврат
		// ptyRun здесь НЕ введён: это C1-класс-резидуум PTY-ветки —
		// кандидат C11/реестр (quality P3-6, бриф C10 п.10 «не раздувай»).
		return stripRouterControl(buf.String() + errBuf.String()), runErr
	}
	if runErr != nil {
		return "", fmt.Errorf("ssh session failed twice: %w", runErr)
	}
	return "", errors.New("ssh session failed twice")
}

// uploadStderrCap — размер терминального буфера stderr upload-сессии.
// 8KB с запасом покрывает штатные отказы `cat > file` (No space left,
// permission denied, путь-каталог); всё сверх — отбрасывается со счётчиком.
const uploadStderrCap = 8192

// cappedStderr — писатель с фиксированным потолком: первые uploadStderrCap
// байт в буфер, остальное только в счётчик drop. Cap обязателен:
// многмегабайтный спам stderr отказавшего `cat > file` не должен ложиться в
// память деплоера, а прежняя прямая привязка к os.Stderr (резидуум P2-1,
// находка security-ноги колеса-6) была каналом и объёма, и control-байтов
// в обход шва.
type cappedStderr struct {
	buf  []byte
	drop int
}

func (c *cappedStderr) Write(p []byte) (int, error) {
	if room := uploadStderrCap - len(c.buf); len(p) > room {
		if room > 0 {
			c.buf = append(c.buf, p[:room]...)
		}
		c.drop += len(p) - max(room, 0)
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

// upload streams data to remoteCmd's stdin (the `cat > file` pattern).
// A stale connection is re-established once before the first byte is sent;
// failures after sess.Start are NOT retried (non-idempotent remote write).
func (s *sshRunner) upload(data []byte, remoteCmd string) error {
	var sess *ssh.Session
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if s.client == nil {
			if err = s.connect(); err != nil {
				return err
			}
		}
		sess, err = s.client.NewSession()
		if err == nil {
			break
		}
		s.client = nil // stale connection — reconnect and retry once
	}
	if sess == nil || err != nil {
		return err
	}
	defer sess.Close()
	// Remote stderr on failed cat>-uploads: without capture the failure
	// surfaces as a bare exit status with no cause (wave-1 review NIT).
	// C10 P2 (закрытие P2-резидуума колеса-6): буфер capped (8KB) и
	// санитизирован stripRouterControl при сборке ошибки — stderr БОЛЬШЕ не
	// льётся в os.Stderr сырым потоком (OSC/BEL/C1 с роутера и объёмный спам
	// в обход шва). При успехе — тишина (бывало и так, что warning-поток
	// печатался на зелёном шаге; решение по err). Non-idempotent no-retry
	// семантика после Start НЕ тронута.
	errBuf := &cappedStderr{}
	sess.Stderr = errBuf
	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	if err := sess.Start(remoteCmd); err != nil {
		return err
	}
	if _, err := stdin.Write(data); err != nil {
		stdin.Close()
		return uploadStderrError(err, errBuf)
	}
	if err := stdin.Close(); err != nil {
		return uploadStderrError(err, errBuf)
	}
	if err := sess.Wait(); err != nil {
		return uploadStderrError(err, errBuf)
	}
	return nil
}

// uploadStderrError — loud-причина отказа upload: забufferенный stderr
// проходит stripRouterControl ЗДЕСЬ (на берегу шва), и Runner.upload/
// uploadErr печатают его через стандартную красную строку %v. Пустой после
// санитизации буфер не добавляет шума — остаётся голая ошибка транспорта.
func uploadStderrError(err error, buf *cappedStderr) error {
	cause := strings.TrimSpace(stripRouterControl(string(buf.buf)))
	if cause == "" {
		return err
	}
	if buf.drop > 0 {
		cause += fmt.Sprintf(" …(+%d байт stderr отброшено capped-буфером)", buf.drop)
	}
	return fmt.Errorf("%w: stderr: %s", err, cause)
}
