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
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	"kgate/internal/model"
)

// sshRunner — транспорт деплоера. mu защищает поле client: с W8 design D1
// горутины транспорта ndm-лестницы (ndmOnce) живут параллельно следующей
// попытке и discardTransport — kill-ветка exec и connect пишут client из
// разных горутин (ловится -race на wavee_c12).
type sshRunner struct {
	cfg *model.Config

	mu     sync.Mutex // защитник поля client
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
// rollback в internal/cli: /opt/sbin/iptables есть только на роутере).
var routerIptablesProbePath = "/opt/sbin/iptables"

// runningOnRouter — CLI исполняется на роутере (по факту файла, как
// detectPathLocal setup.go и router-guard internal/cli).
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

// connect — dial + (при необходимости) bootstrap. Вызывающий ДЕРЖИТ s.mu:
// функция пишет s.client (W8 D1 — поле под мьютексом).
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

// defaultStepExecBudget — пакетный дефолт floor'а (W9 quality: warn-строка
// и want'ы C12 выводятся из НЕЁ — литерал «300» в сообщении и тесте больше
// не дублирует значение, класс «заглушка разошлась с константой»).
const defaultStepExecBudget = 5 * time.Minute

// stepExecBudget — floor-бюджет не-PTY ветки exec для вызовов БЕЗ своего
// бюджета (W7 design F-1 + security P3-1; контракт C12 — ниже). Прежняя
// атрибуция «висячий вызов рвёт Go-ctx транспорта» была ложью: у exec нет ни
// ctx, ни дедлайна (Timeout есть только dial, ssh.go connect), и зависшая
// удалённая команда (FIFO в EnginePath при sha256sum/cp без timeout-applet)
// вешала деплоер навсегда. Форма: горутина-таймер, по истечении — sess.Close
// (размораживает Run, как в PTY-watchdog) + безусловный client.Close на
// kill-пути (W8 security P3: Close идемпотентен; прежняя страховка «только
// при 5s-таймауте джойна» текла живое соединение на fast-пути, когда Run
// возвращался сразу после sess.Close), транспорт помечается ядовитым
// (s.client=nil — следующий шаг переподключается), шаг отдаёт ГРОМКУЮ ошибку
// и НЕ ретраится в недрах шва (семантика step: красная строка; ретрай —
// решение вызывающего).
//
// БЮДЖЕТ-РУКОПОЖАТИЕ (W8 design D1 + security P2, нога C12): шагам со СВОИМ
// таймером (ndmOnce-контур: ndmScriptBudget 600s, ndmCompBudget 300s) exec
// передаёт caller-бюджет + execBudgetGrace через runWithBudget — watchdog
// транспорта = caller budget + grace, а НЕ глобальный stepExecBudget.
// Прямое следствие: вердикт hung на ndm-пути достижим (прежде stepExecBudget
// 300s < ndmScriptBudget 600s рубил живую ndm-команду раньше caller-таймера,
// ndmOnce получал ОШИБКУ вместо hung, ndmStep глотал её (failures++, nil),
// и фатал-лестница 3×budget была мертва). stepExecBudget остаётся floor'ом
// для вызовов без бюджета (r.step/probe/evidence; КРОМЕ opkg-шага — у него
// свой бюджет opkgStepBudget (deploy.go, W9 design P2-3): WAN-зависимые
// update/install под floor жили бы вечно-красно). Замеры sha/cp — секунды-
// десятки даже без timeout-applet; штатные «минуты» на floor остаются за
// единичными раскладочными шагами, которым свой бюджет не задан намеренно.
// upload (`cat > file`) под бюджет НЕ подведён НАМЕРЕННО: сотни МБ на слабой
// флешь — легитимные минуты, а не клин; класс «заблокированный cat>-upload-
// шейл» — кандидат activity-deadline KGATE/P16 (волна F), сейчас рвётся
// только Ctrl-C оператора (убийство процесса, не транспортная отмена).
// Дефолт floor'а щедрый (5 мин на шаг): штатная полная раскладка/рестарт-
// вербы ходят минутами, а probe/evidence-шаги без timeout-applet легально
// делают прямые замеры sha256sum/cp ~30MB на медленной mipsel-флешь — тесный
// внешний бюджет снова превратил бы C10 P1 (замер без applet) в ложный
// отказ; их внутренние T5/T20 остаются более тесными, когда applet есть.
// Конфигурируется окружением KGATE_SSH_STEP_BUDGET (секунды; операционная
// ручка, тот же класс что KGATE_SSH_PASSWORD bootstrap-контур) и var-seam'ом
// пакета (тесты ставят малый бюджет).
var stepExecBudget = stepBudgetFromEnv()

// stepBudgetFromEnv — разбор KGATE_SSH_STEP_BUDGET (W8 quality P3-3 —
// факторинг для покрытия t.Setenv-тестом обеих веток). Валидация: целое
// число секунд в (0, 86400]; всё остальное (нечисло, ноль/отрицательное,
// переполнение int64 у n*time.Second — при n>~9.23e9 Duration оборачивается
// в отрицательный и убивал бы КАЖДЫЙ шаг мгновенно, W8 security P3) — ГРОМКИЙ
// warn + дефолт defaultStepExecBudget (число в warn — из константы, не
// литерал). Верхняя граница 86400 = сутки: осмысленный максимум
// одного шага деплоера; дальше ручка явно применена вне смысла.
func stepBudgetFromEnv() time.Duration {
	const def = defaultStepExecBudget
	const maxS = 86400 // сутки, сек
	if v := strings.TrimSpace(os.Getenv("KGATE_SSH_STEP_BUDGET")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= maxS {
			return time.Duration(n) * time.Second
		}
		fmt.Fprintf(os.Stderr, "kgate: KGATE_SSH_STEP_BUDGET=%q — не число секунд в (0, %d], используется дефолт %d\n", v, maxS, int(def/time.Second))
	}
	return def
}

// execBudgetGrace — страховочная надбавка транспорта к caller-бюджету
// (W8 design D1): exec-таймер = budget+grace, чтобы СВОЙ таймер вызывающего
// (ndmOnce select) выигрывал гонку и вердикт был hung, а не транспортная
// ошибка — детерминизм против «гонки двух 300s таймеров» (ndmCompBudget ==
// прежний stepExecBudget). 30s: заметно меньше любого ndm-бюджета (90–600s),
// но с запасом покрывает рывок TCP-разрыва после sess.Close на слабом роутере.
// var — тестовый шов (паттерн stepExecBudget).
var execBudgetGrace = 30 * time.Second

// run executes a shell script and returns combined output; a dropped
// connection is re-established once before giving up.
// run выполняет скрипт БЕЗ PTY — ПРАВИЛО: pty-сессия становится controlling
// terminal'ом запущенных демонов (S99kgate start → ssh close → SIGHUP убивает
// движок и sing-box; полевой инцидент 2026-11-12). PTY нужен ТОЛЬКО чтениям
// ndmc (ptyRun — усечённый non-tty вывод ndmc ломает парсинг) — и они не
// должны стартовать демонов.
func (s *sshRunner) run(script string) (string, error) {
	return s.exec(script, false, 0)
}

// ptyRun — как run, но с PTY: только для чтений состояния (show), никогда
// для скриптов, поднимающих процессы.
func (s *sshRunner) ptyRun(script string) (string, error) {
	return s.exec(script, true, 0)
}

// runWithBudget — не-PTY exec под СВОИМ watchdog-бюджетом вызова
// (W8 design D1, бюджет-рукопожатие). Вызывающий с собственным таймером
// (ndmOnce) обязан передавать budget+execBudgetGrace, чтобы его таймер
// выигрывал гонку и вердикт был hung, а не транспортная ошибка. budget<=0 —
// шаг на floor stepExecBudget (как run).
func (s *sshRunner) runWithBudget(script string, budget time.Duration) (string, error) {
	return s.exec(script, false, budget)
}

// discardTransport — забыть текущий транспорт (следующий exec переподключится).
// Носителю ndm-лестницы (ndmStep/ndmVerifyStandby) между попытками после hung:
// kill-таймер предыдущей попытки сработает на budget+grace ПОСЕРЕДИНЕ
// следующей; на общем клиенте это убило бы её транспортной ошибкой, которую
// step-семантика проглотила бы (failures++, nil) — лестница снова мертва.
// Закрыть здесь раньше таймера — значит разморозить залипшую горутину
// предыдущей попытки немедленно.
func (s *sshRunner) discardTransport() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

func (s *sshRunner) exec(script string, pty bool, budget time.Duration) (string, error) {
	// Бюджет-рукопожатие (W8 D1): явный бюджет вызова старше глобального
	// floor; stepExecBudget — только для вызовов без бюджета.
	if budget <= 0 {
		budget = stepExecBudget
	}
	var sess *ssh.Session
	var runErr error
	for attempt := 0; attempt < 2; attempt++ {
		s.mu.Lock()
		if s.client == nil {
			if err := s.connect(); err != nil {
				s.mu.Unlock()
				return "", err
			}
		}
		cli := s.client // идентичность транспорта этого вызова (W8 D1, см. kill-ветку)
		s.mu.Unlock()
		sess, runErr = cli.NewSession()
		if runErr != nil {
			s.mu.Lock()
			if s.client == cli {
				s.client = nil // stale connection — reconnect and retry once
			}
			s.mu.Unlock()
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
		// W7 design F-1 (security P3-1) + бюджет-рукопожатие C12 (W8 design
		// D1): не-PTY ветка — под тем же классом per-call watchdog, что
		// PTY-чтения выше: горутина + таймер; по истечении sess.Close
		// размораживает Run, транспорт этого вызова закрывается безусловно,
		// вердикт — ГРОМКАЯ ошибка без retry внутри шва. Таймер = бюджет
		// вызова (runWithBudget прокидывает caller budget+execBudgetGrace),
		// stepExecBudget — только для вызовов без своего бюджета.
		doneNonPTY := make(chan error, 1)
		go func() { doneNonPTY <- sess.Run(script) }()
		select {
		case runErr = <-doneNonPTY:
		case <-time.After(budget):
			sess.Close()
			// W8 (security P3): на kill-пути client.Close — БЕЗУСЛОВНО и без
			// ожидания doneNonPTY: Close идемпотентен и, в отличие от
			// sess.Close, размораживает даже залипший Run (разрыв TCP).
			// Прежняя страховка C11 (Close только по 5s-таймауту джойна)
			// текла на fast-пути: Run возвращался сразу после sess.Close,
			// страховка пропускалась, а s.client=nil бросал живой *ssh.Client
			// (leaked TCP-соединение). Джойн горутине не нужен: канал
			// буферизован (1) и единственная запись в него завершается без
			// читателя.
			_ = cli.Close()
			s.mu.Lock()
			if s.client == cli {
				// Идентичностный гейд (W8 D1): если лестница вызывающего уже
				// сменила транспорт (discardTransport между ndm-попытками),
				// s.client — свежая линия, и её трогать нельзя: старая cli
				// закрыта выше, ядовитость на неё не распространяется.
				s.client = nil // транспорт ядовит: следующий шаг переподключится
			}
			s.mu.Unlock()
			return "", fmt.Errorf("step budget exceeded (%v) — удалённая команда не вернулась (не-PTY exec; транспорт закрыт watchdog-таймером, шаг не ретраен)", budget)
		}
		// P2-1 (design, каскад-Е колесо-5; комментарий шва переписан C10 P2
		// честно). Терминальная гигиена ПО ШВУ, а не по call-site'ам.
		// Закрытые каналы роутер-вывода в терминал оператора:
		//   - exec не-PTY: stdout+stderr конкатенация проходит
		//     stripRouterControl единственный раз здесь — имена файлов с
		//     BEL/ESC/DEL/C1 (stderr-ошибки shell'а, эхи find/ls) не едут
		//     ни через один fmt.Print пакета; ветка так же под per-call
		//     step-бюджетом (W7 design F-1 — watchdog транспорта, НЕ ctx);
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
		// KGATE/P14 (backstop 2027-02-15; docs-нога колеса-6 зарегистрировала
		// реестрную строку — ссылка по номеру записи, не по номеру волны).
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
// W7 design F-2 (security P3-2): Write вызывается горутиной копирования
// stderr из x/crypto/ssh параллельно с ранними возвратами upload
// (stdin.Write/Close — ошибка до Wait), поэтому буфер/счётчик под mutex, а
// наружу только через snapshot. Join-дождение sess.Wait() на ранних возвратах
// (см. upload) — первая линия; mutex — вторая (определимость -race).
type cappedStderr struct {
	mu   sync.Mutex
	buf  []byte
	drop int
}

func (c *cappedStderr) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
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

// snapshot — копия буфера и счётчик отброшенного под mutex.
func (c *cappedStderr) snapshot() (string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.buf), c.drop
}

// upload streams data to remoteCmd's stdin (the `cat > file` pattern).
// A stale connection is re-established once before the first byte is sent;
// failures after sess.Start are NOT retried (non-idempotent remote write).
func (s *sshRunner) upload(data []byte, remoteCmd string) error {
	var sess *ssh.Session
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		s.mu.Lock()
		if s.client == nil {
			err = s.connect()
		}
		cli := s.client
		s.mu.Unlock()
		if err != nil {
			return err
		}
		sess, err = cli.NewSession()
		if err == nil {
			break
		}
		s.mu.Lock()
		if s.client == cli {
			s.client = nil // stale connection — reconnect and retry once
		}
		s.mu.Unlock()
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
		// W7 design F-2 (security P3-2): до сборки ошибки — дождаться Wait()
		// (rc игнорим): он join-ит горутины копирования stdout/stderr
		// x/crypto/ssh, иначе snapshot конкурентен с незавершённым Write в
		// cappedStderr (data race на -race, «dying cat»: remote умер во
		// время записи stdin). Ждать конечное: Write-ошибка означает
		// сломанный канал, Wait на нём возвращается (нет зависания).
		_ = sess.Wait()
		return uploadStderrError(err, errBuf)
	}
	if err := stdin.Close(); err != nil {
		_ = sess.Wait()
		return uploadStderrError(err, errBuf)
	}
	if err := sess.Wait(); err != nil {
		return uploadStderrError(err, errBuf)
	}
	return nil
}

// uploadStderrError — loud-причина отказа upload: собранный в capped-буфер
// stderr проходит stripRouterControl ЗДЕСЬ (на берегу шва), и Runner.upload/
// uploadErr печатают его через стандартную красную строку %v. Пустой после
// санитизации буфер не добавляет шума — остаётся голая ошибка транспорта,
// НО если при этом что-то отброшено cap'ом (drop>0), молчать нельзя:
// печатается маркер отброса (W7 design F-2 — иначе «пустой» stderr с
// 20KB control-спама выглядит как «stderr не было вовсе»).
func uploadStderrError(err error, buf *cappedStderr) error {
	raw, drop := buf.snapshot()
	cause := strings.TrimSpace(stripRouterControl(raw))
	if cause == "" {
		if drop > 0 {
			return fmt.Errorf("%w: stderr: %d байт отброшено capped-буфером, после санитизации читаемых не осталось", err, drop)
		}
		return err
	}
	if drop > 0 {
		cause += fmt.Sprintf(" …(+%d байт stderr отброшено capped-буфером)", drop)
	}
	return fmt.Errorf("%w: stderr: %s", err, cause)
}
