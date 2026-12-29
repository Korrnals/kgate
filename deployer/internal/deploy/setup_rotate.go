// setup_rotate.go — `kgate setup --rotate` (нога C2 волны C, план-ID C2):
// ротация ключа учётки — атомарная замена kgate_authorized_keys.
//
// МОДЕЛЬ ВЛАДЕЛЬЦА (утверждена): ключ — единственный вход учётки; ротация =
// управляемый ответ на «украденный ключ», recovery-класс операции.
//
// ПОСЛЕДОВАТЕЛЬНОСТЬ (переключение без окна недоступности):
//
//	новая пара (только в памяти) → чтение kgate_authorized_keys (старый
//	отпечаток, never-clobber предпроверка) → stage-in: бэкап непустого
//	прошлого в .bak + live = прежнее содержимое + новая строка (verify-окно:
//	ОБА ключа валидны) → verify :2222 свежим dial с НОВЫМ ключом ДО удаления
//	старого → персистенция новой пары локально (только после успешного
//	verify) → swap-out: live = ТОЛЬКО новая маркерная строка (старый ключ
//	уходит вместе с заменой файла — не append) → страж 4 пунктов C1b →
//	громкий лог «ротация ключа учётки: старый …отпечаток → новый …отпечаток».
//
// ROOT-СЕССИЯ: kgate_authorized_keys root-owned (расщепление владения C1b) —
// запись требует root-сессии, поэтому ротация идёт через админ-пароль
// (ОДИН раз, Д3: env repair-only → PasswordFn → --password-stdin → /dev/tty
// no-echo; пароль нигде не хранится). Порядок каналов: root-канал :222
// (пароль-аут dropbear — канал самовосстановления/ротации, его держит
// включённым страж C1b) прежде firmware :22 (SFTP-путь, KeeneticOS admin).
// Пароль-аут админских каналов не трогается.
//
// ВЛАДЕЛЬЧЕСКОЕ НЕ ТРОГАЕТСЯ: /root/.ssh/authorized_keys,
// /opt/etc/ssh/authorized_keys, firmware-строки — ни чтения, ни записи
// (тест байт-в-байт). Единственные мутируемые объекты — kgate-скоп:
// kgate_authorized_keys (+ .bak/.new) и локальный выделенный ключ учётки.
//
// КЛЮЧ УЧЁТКИ: выделенная пара рядом с клиентским ключом (суффикс -kgate).
// Ключ root-канала (cfg.SSHKey) НЕ заменяется: владельческий authorized_keys
// продолжает принимать его, root-канал жив (п.3 стража). До первой ротации
// каналом учётки остаётся клиентский ключ (C1b-семантика —
// resolveKgateKeyPath решает по факту файла).
//
// NEVER-CLOBBER: отказ операции, если запись привела бы к пустому/потерянному
// файлу — на стороне клиента (валидация содержимого до записи) и на стороне
// роутера (скрипт-side sanity .new ДО mv); отказ громкий, с restore-подсказкой
// из .bak.
package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kgate/internal/model"
)

// ---- журнал-имена шагов ротации ----

const (
	rotStepTarget    = "цель: адрес роутера / локальный конфиг"
	rotStepKeyPair   = "новая пара ключа учётки (принудительно новая: --rotate = «заменить»)"
	rotStepPassword  = "админ-пароль (один раз, recovery-класс; нигде не сохраняется)"
	rotStepTransport = "транспорт замены (root-канал :222 пароль-аут → firmware SFTP :22)"
	rotStepRead      = "чтение kgate_authorized_keys (старый отпечаток, never-clobber предпроверка)"
	rotStepStageIn   = "stage-in: .bak + verify-окно (оба ключа валидны)"
	rotStepVerify    = "verify :2222 свежим dial с НОВЫМ ключом (до удаления старого)"
	rotStepSwapOut   = "swap-out: замена файла (старый ключ уходит вместе с файлом, не append)"
	rotStepGuard     = "страж 4 пунктов после замены"
)

// rotStepCoordination — шаг координации входа для ротации (круг 11 security
// P2-1: setup --rotate мутирует канал учётки, минуя гейт RunSetup; имя —
// однострочный источник setupCoordinationStepName, расхождение плана и
// регистрации недопустимо).
const rotStepCoordination = setupCoordinationStepName

func rotateStepNames() []string {
	return []string{
		rotStepTarget, rotStepCoordination, rotStepKeyPair, rotStepPassword, rotStepTransport,
		rotStepRead, rotStepStageIn, rotStepVerify, rotStepSwapOut, rotStepGuard,
	}
}

// ---- ключ канала учётки: выделенная пара (C2) ----

// kgateChannelKeyPath — путь выделенного ключа канала учётки: рядом с
// основным клиентским ключом, суффикс «-kgate». Ротация заводит ЕГО; ключ
// root-канала (cfg.SSHKey) не трогается — владельческий authorized_keys
// продолжает принимать его (расщепление владения, п.3 стража).
func kgateChannelKeyPath(cfg *model.Config) string {
	return expandTilde(cfg.SSHKey) + "-kgate"
}

// resolveKgateKeyPath — ключ канала учётки по факту файла: выделенный
// (существует — ротация уже выполнялась), иначе основной клиентский ключ
// (C1b-семантика: одна пара на обоих каналах). Без реестров и маркеров —
// детерминировано состоянием файловой системы.
func resolveKgateKeyPath(cfg *model.Config) string {
	p := kgateChannelKeyPath(cfg)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return expandTilde(cfg.SSHKey)
}

// ---- скрипты ротации (root-канал :222, exec) ----
// Материал ключей проходит через текст скриптов (зашифрованный транспорт
// root-сессии) и НИКОГДА не попадает в журнал/ошибки — наружу только rot:*
// вердикты и SHA256-отпечатки (CR-055).

// kgateRotateProbeScript — транспорт-проба: root-сессия реально исполняет
// (dial без exec не доказывает канал).
func kgateRotateProbeScript() string {
	return `echo "rot:probe-ok"`
}

// kgateRotateReadScript — чтение kgate_authorized_keys. Вердикт ПЕРЕД
// содержимым: клиент режет по строке вердикта; никогда не печатает содержимое.
func kgateRotateReadScript() string {
	return fmt.Sprintf(`f=%s
test -s "$f" || { echo "rot:ERR-missing"; exit 7; }
grep -qF %q "$f" || { echo "rot:ERR-nomarker"; exit 7; }
echo "rot:read-ok"
cat "$f"
`, kgateKeysFile, KgateKeyMarker)
}

// kgateRotateStageInScript — бэкап непустого прошлого в .bak + атомарное
// включение verify-окна (mv): live = прежнее содержимое + новая строка.
// never-clobber: mv только если .new непуст и с маркером; отказ НЕ трогает
// live. backup=false — повторный stage-in внутри одного запуска (окно уже
// было включено): .bak хранит ДО-ротационное содержимое и не перезаписывается.
func kgateRotateStageInScript(current, newLine string, backup bool) string {
	bak := ""
	if backup {
		bak = "cp -f \"$f\" \"$f.bak\"\n"
	}
	return fmt.Sprintf(`f=%s
rm -f "$f.new"
%scat > "$f.new" <<'KGROT1EOF'
%s
%s
KGROT1EOF
if [ -s "$f.new" ] && grep -qF %q "$f.new"; then
  mv -f "$f.new" "$f"
  chown root:root "$f" 2>/dev/null
  chmod 600 "$f"
  echo "rot:staged"
else
  echo "rot:ERR-clobber"; exit 7
fi
`, kgateKeysFile, bak, strings.TrimRight(current, "\n"), newLine, KgateKeyMarker)
}

// kgateRotateSwapOutScript — финальная замена: live = ТОЛЬКО новая маркерная
// строка (старый ключ уходит ВМЕСТЕ С ЗАМЕНОЙ ФАЙЛА — не append-рудимент).
// never-clobber: mv только если .new непуст, с маркером И с материалом
// нового ключа.
func kgateRotateSwapOutScript(newLine, newPub string) string {
	return fmt.Sprintf(`f=%s
rm -f "$f.new"
cat > "$f.new" <<'KGROT2EOF'
%s
KGROT2EOF
if [ -s "$f.new" ] && grep -qF %q "$f.new" && grep -qF %q "$f.new"; then
  mv -f "$f.new" "$f"
  chown root:root "$f" 2>/dev/null
  chmod 600 "$f"
  echo "rot:swapped"
else
  echo "rot:ERR-clobber"; exit 7
fi
`, kgateKeysFile, newLine, KgateKeyMarker, newPub)
}

// kgateRotateRestoreScript — откат live из .bak (verify провалился: прежний
// ключ вновь единственный, канал в до-ротационном состоянии).
func kgateRotateRestoreScript() string {
	return fmt.Sprintf(`f=%s
if test -s "$f.bak"; then
  cp -f "$f.bak" "$f"
  chown root:root "$f" 2>/dev/null
  chmod 600 "$f"
  echo "rot:restored"
else
  echo "rot:ERR-nobak"; exit 7
fi
`, kgateKeysFile)
}

// rotScriptError — вердикт-ошибка скрипта ротации. Материал ключа, прошедший
// через скрипт, наружу не попадает (CR-055): только rot:*-маркеры.
func rotScriptError(step, out string, err error) error {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "rot:ERR-") {
			continue
		}
		switch l {
		case "rot:ERR-clobber":
			return fmt.Errorf("%s: never-clobber сработал на стороне роутера — live не тронут; прежнее содержимое в %s.bak (восстановление: cp %s.bak %s на роутере, либо повторный kgate setup)", step, kgateKeysFile, kgateKeysFile, kgateKeysFile)
		case "rot:ERR-nobak":
			return fmt.Errorf("%s: .bak отсутствует — откат невозможен; файл не менялся", step)
		case "rot:ERR-missing":
			return fmt.Errorf("%s: kgate_authorized_keys отсутствует/пуст — ротировать нечего; запустите kgate setup (recovery)", step)
		case "rot:ERR-nomarker":
			return fmt.Errorf("%s: в kgate_authorized_keys нет строки «%s» — неизвестное состояние; запись вслепую запрещена (never-clobber); запустите kgate setup", step, KgateKeyMarker)
		default:
			return fmt.Errorf("%s: скрипт отчитался %q", step, l)
		}
	}
	if err != nil {
		return fmt.Errorf("%s: скрипт не отчитался (%v)", step, err)
	}
	return fmt.Errorf("%s: скрипт не отчитался", step)
}

// validateRotateContent — клиент-side never-clobber: содержимое записи
// обязано быть непустым, нести маркер и (для swap-out) материал НОВОГО ключа.
func validateRotateContent(content, mustPub string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("never-clobber: запись пуста — отказ")
	}
	if !strings.Contains(content, KgateKeyMarker) {
		return fmt.Errorf("never-clobber: запись без маркера «%s» — отказ", KgateKeyMarker)
	}
	if mustPub != "" && !strings.Contains(content, mustPub) {
		return errors.New("never-clobber: запись без материала нового ключа — отказ")
	}
	return nil
}

// parseKgateMarkerFingerprint — отпечаток первого ключа учётки в файле.
// Материал ключа не покидает память (CR-055): наружу только SHA256-отпечаток.
func parseKgateMarkerFingerprint(content string) (string, error) {
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || !strings.Contains(l, KgateKeyMarker) {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			return "", fmt.Errorf("строка ключа учётки не парсится: %v", err)
		}
		return fingerprint(k), nil
	}
	return "", fmt.Errorf("в kgate_authorized_keys нет строки «%s» — файл не в ожидаемом состоянии; запустите kgate setup (recovery)", KgateKeyMarker)
}

// verifySignerAuth — свежее соединение с ДАННЫМ signer'ом (dial → close,
// ничего не мутирует) — in-memory вариант verifyKeyAuth: у неперсистентного
// ключа ротации ещё нет пути, ensureKeyPair на его будущем пути сгенерировал
// бы ДРУГУЮ пару.
func verifySignerAuth(host string, port int, user string, signer ssh.Signer, knownPath string) error {
	if knownPath == "" {
		knownPath = defaultKnownHostsPath()
	}
	hk, err := tofuCallback(knownPath)
	if err != nil {
		return err
	}
	client, derr := ssh.Dial("tcp", fmt.Sprintf("%s:%d", host, port), &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Timeout:         10 * time.Second,
	})
	if derr != nil {
		return derr
	}
	client.Close()
	return nil
}

// dialPasswordChannel — парольная сессия (Д1: host key подтверждается ДО
// передачи пароля, пин per-port; Д3: пароль только auth-payload).
func dialPasswordChannel(cfg *model.Config, password string, hk ssh.HostKeyCallback) (*ssh.Client, error) {
	return ssh.Dial("tcp", fmt.Sprintf("%s:%d", cfg.Host, cfg.SSHPort), &ssh.ClientConfig{
		User: cfg.SSHUser,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
				return []string{password}, nil
			}),
		},
		HostKeyCallback: passwordSessionHostKey(hk),
		Timeout:         10 * time.Second,
	})
}

// ---- транспорты замены ----

// rotateTransport — root-сессия, через которую заменяется kgate_authorized_keys.
type rotateTransport interface {
	describe() string
	readKeys() (string, error)
	stageIn(base, newLine string, backup bool) error
	swapOut(newLine, newPub string) error
	restore() error
	close()
}

// execRotateTransport — root-канал :222, пароль-аут dropbear (канал
// самовосстановления/ротации — его держит включённым страж C1b). Скрипты
// ротации исполняются по одному exec на фазу; вердикты маркерные.
type execRotateTransport struct {
	port   int
	client *ssh.Client
}

func newExecRotateTransport(s *setupRun, password string) (rotateTransport, error) {
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.SSHPort)
	prompt := s.o.PromptConfirm
	if prompt == nil {
		prompt = confirmHostKeyTTY(addr)
	}
	hk := PasswordHostKeyCallback(s.knownPath, prompt)
	client, err := dialPasswordChannel(s.cfg, password, hk)
	if err != nil {
		return nil, err
	}
	tr := &execRotateTransport{port: s.cfg.SSHPort, client: client}
	out, perr := tr.exec(kgateRotateProbeScript())
	if perr != nil || !strings.Contains(out, "rot:probe-ok") {
		client.Close()
		return nil, fmt.Errorf("exec-проба root-канала не прошла (%v)", perr)
	}
	return tr, nil
}

func (t *execRotateTransport) describe() string {
	return fmt.Sprintf("root-канал :%d (пароль-аут)", t.port)
}

func (t *execRotateTransport) exec(script string) (string, error) {
	sess, err := t.client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	// раздельные буферы stdout/stderr (урок C1b: общий bytes.Buffer = data
	// race двух copy-горутин x/crypto/ssh); парсеры вердиктов маркерные.
	var buf, errBuf bytes.Buffer
	sess.Stdout, sess.Stderr = &buf, &errBuf
	runErr := sess.Run(script)
	return buf.String() + errBuf.String(), runErr
}

func (t *execRotateTransport) readKeys() (string, error) {
	out, err := t.exec(kgateRotateReadScript())
	if err != nil || !strings.Contains(out, "rot:read-ok") {
		if !strings.Contains(out, "rot:ERR-") && err == nil {
			return "", errors.New("чтение kgate_authorized_keys: скрипт не отчитался")
		}
		return "", rotScriptError("чтение", out, err)
	}
	idx := strings.Index(out, "rot:read-ok\n")
	if idx < 0 {
		return "", errors.New("чтение kgate_authorized_keys: вердикт без содержимого")
	}
	return out[idx+len("rot:read-ok\n"):], nil
}

func (t *execRotateTransport) stageIn(base, newLine string, backup bool) error {
	out, err := t.exec(kgateRotateStageInScript(base, newLine, backup))
	if err != nil || !strings.Contains(out, "rot:staged") {
		return rotScriptError("stage-in", out, err)
	}
	return nil
}

func (t *execRotateTransport) swapOut(newLine, newPub string) error {
	out, err := t.exec(kgateRotateSwapOutScript(newLine, newPub))
	if err != nil || !strings.Contains(out, "rot:swapped") {
		return rotScriptError("swap-out", out, err)
	}
	return nil
}

func (t *execRotateTransport) restore() error {
	out, err := t.exec(kgateRotateRestoreScript())
	if err != nil || !strings.Contains(out, "rot:restored") {
		return rotScriptError("restore", out, err)
	}
	return nil
}

func (t *execRotateTransport) close() { t.client.Close() }

// sftpRotateTransport — firmware SFTP :22 (KeeneticOS admin; shell нет —
// все операции файловые, прецедент installPubKeyViaFirmwareSftp). Клиентская
// never-clobber валидация до каждой записи; rename недоступен → прямая
// запись (TRUNC): окно между truncate и write — документированный residual
// того же класса, что firmware-записи C1b; откат — .bak.
type sftpRotateTransport struct {
	admin  string
	client *ssh.Client
	cli    *sftp.Client
}

func newSftpRotateTransport(s *setupRun, password string) (rotateTransport, error) {
	admin := s.o.AdminUser
	if admin == "" {
		admin = strings.TrimSpace(os.Getenv("KGATE_SSH_ADMIN"))
	}
	if admin == "" {
		admin = "temp"
	}
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, firmwareSSHPort)
	prompt := s.o.PromptConfirm
	if prompt == nil {
		prompt = confirmHostKeyTTY(addr)
	}
	hk := PasswordHostKeyCallback(s.knownPath, prompt)
	cfg := &model.Config{Host: s.cfg.Host, SSHPort: firmwareSSHPort, SSHUser: admin, SSHKey: s.cfg.SSHKey}
	client, err := dialPasswordChannel(cfg, password, hk)
	if err != nil {
		return nil, err
	}
	cli, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("sftp: %w", err)
	}
	return &sftpRotateTransport{admin: admin, client: client, cli: cli}, nil
}

func (t *sftpRotateTransport) describe() string {
	return fmt.Sprintf("firmware SFTP :%d (админ %s)", firmwareSSHPort, t.admin)
}

func (t *sftpRotateTransport) sftpWrite(path, content string, mode os.FileMode) error {
	wf, err := t.cli.OpenFile(path, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		wf, err = t.cli.OpenFile(path, os.O_WRONLY|os.O_CREATE)
		if err != nil {
			return fmt.Errorf("открыть %s: %w", path, err)
		}
	}
	if _, err := wf.Write([]byte(content)); err != nil {
		wf.Close()
		return err
	}
	if err := wf.Close(); err != nil {
		return err
	}
	_ = t.cli.Chmod(path, mode)
	return nil
}

func (t *sftpRotateTransport) readKeys() (string, error) {
	b, err := sftpRead(t.cli, kgateKeysFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("kgate_authorized_keys отсутствует (%v) — ротировать нечего; запустите kgate setup (recovery)", err)
		}
		return "", fmt.Errorf("чтение %s не удалось (%v) — не рискую перезаписью; отмена (never-clobber)", kgateKeysFile, err)
	}
	if strings.TrimSpace(b) == "" {
		return "", fmt.Errorf("kgate_authorized_keys ПУСТ — ротировать нечего; запустите kgate setup (recovery)")
	}
	if !strings.Contains(b, KgateKeyMarker) {
		return "", fmt.Errorf("в kgate_authorized_keys нет строки «%s» — неизвестное состояние; запись вслепую запрещена (never-clobber); запустите kgate setup", KgateKeyMarker)
	}
	return b, nil
}

func (t *sftpRotateTransport) stageIn(base, newLine string, backup bool) error {
	both := strings.TrimRight(base, "\n") + "\n" + newLine + "\n"
	if err := validateRotateContent(both, ""); err != nil {
		return err
	}
	if backup {
		if err := t.sftpWrite(kgateKeysFile+".bak", base, 0o600); err != nil {
			return fmt.Errorf("бэкап .bak: %w", err)
		}
	}
	return t.sftpWrite(kgateKeysFile, both, 0o600)
}

func (t *sftpRotateTransport) swapOut(newLine, newPub string) error {
	content := newLine + "\n"
	if err := validateRotateContent(content, newPub); err != nil {
		return err
	}
	return t.sftpWrite(kgateKeysFile, content, 0o600)
}

func (t *sftpRotateTransport) restore() error {
	bak, err := sftpRead(t.cli, kgateKeysFile+".bak")
	if err != nil {
		return fmt.Errorf(".bak отсутствует или не читается (%v) — откат невозможен", err)
	}
	return t.sftpWrite(kgateKeysFile, bak, 0o600)
}

func (t *sftpRotateTransport) close() {
	t.cli.Close()
	t.client.Close()
}

// ---- оркестрация ----

// pickRotateTransport — «whichever жив»: root-канал :222 прежде firmware :22
// (утверждённый порядок). Пароль уже запрошен (один раз); каждый транспорт
// доказывает себя реальной пробой (exec / sftp-handshake), отказы — warn в
// журнал.
func pickRotateTransport(s *setupRun, password string) (rotateTransport, error) {
	rootAlive := tcpAlive(s.cfg.Host, s.cfg.SSHPort)
	fwAlive := tcpAlive(s.cfg.Host, firmwareSSHPort)
	s.j.line("каналы: root :%d %s, firmware :%d %s", s.cfg.SSHPort, aliveWord(rootAlive), firmwareSSHPort, aliveWord(fwAlive))
	if rootAlive {
		tr, err := newExecRotateTransport(s, password)
		if err == nil {
			return tr, nil
		}
		s.j.warn(fmt.Sprintf("root-канал :%d не принял пароль-сессию (%v) — пробуем firmware SFTP :22", s.cfg.SSHPort, err))
	}
	if fwAlive {
		tr, err := newSftpRotateTransport(s, password)
		if err == nil {
			return tr, nil
		}
		s.j.warn(fmt.Sprintf("firmware SFTP :22 не поднялся (%v)", err))
	}
	return nil, errors.New("оба админ-канала недоступны или не приняли пароль — ротация (recovery-класс) невозможна; парольный вход должен оставаться включён (страж C1b держит его именно для этого) — верни парольный вход и повтори")
}

// RunRotate — вход `kgate setup --rotate` (recovery-класс: ротация ключа
// учётки как управляемый ответ на «украденный ключ»).
func RunRotate(o SetupOptions) error {
	if o.Out == nil {
		o.Out = os.Stdout
	}
	s := &setupRun{o: o, out: o.Out, knownPath: defaultKnownHostsPath()}

	// Д3: env-гигиена ДО первого spawn; пароль живёт только []byte
	envPw := scrubEnvPassword(s.out)
	if envPw != nil {
		s.passwords = append(s.passwords, envPw)
	}
	defer wipeAll(s.passwords)

	path, derr := detectPathLocal(o.PathOverride, s.existsFn())
	if derr != nil {
		fmt.Fprintf(s.out, "FAIL rotate: %v\n", derr)
		return derr
	}
	s.path = path
	s.j = newJournal(s.out, rotateStepNames()...)
	s.j.plan()

	// 1. цель (общая механика setup: конфиг или синтез; детекция не «плавает»)
	if terr := s.resolveTarget(); terr != nil {
		s.j.fail(rotStepTarget, terr.Error())
		s.j.summary()
		return terr
	}
	s.j.done(rotStepTarget, fmt.Sprintf("%s:%d (%s путь)", s.cfg.Host, s.cfg.SSHPort, s.path))

	// 1.5. круг 11 security P2-1 (зеркало гейта RunSetup, W10 design F-3):
	// --rotate — мутирующий вход (канал учётки), раньше проходил без
	// координационного гейта. Те же read-only пробы, та же политика
	// fail-open (setupCoordinationRefusal, reinstall.go), тот же шов
	// setupCoordinationFn — отказ обязан быть ДО первой мутации (пара —
	// ещё в памяти, транспорт — не выбран).
	if cerr := s.coordinationStep(rotStepCoordination, "rotate остановлен ДО генерации пары и выбора транспорта (взаимное исключение операций на роутере, круг 11 security P2-1, зеркало гейта setup W10 design F-3) — никакой мутации не выпущено"); cerr != nil {
		s.j.summary()
		return cerr
	}

	// базовая линия root-канала ДО мутаций (анти-lockout дисциплина setup):
	// в каноническом recovery-сценарии («украденный ключ, чистая машина»)
	// root key-auth мёртв ещё до ротации — это знание отличает pre-existing
	// провал п.3 стража от настоящей регрессии
	keyAuthAliveBefore := verifyKeyAuth(s.cfg, s.knownPath) == nil
	if !keyAuthAliveBefore {
		s.j.warn(fmt.Sprintf("root key-auth %s:%d мёртв ЕЩЁ ДО ротации — замена пойдёт через админ-пароль (recovery-класс); провал п.3 стража после замены будет отнесён к pre-existing состоянию, а не к регрессии ротации", s.cfg.Host, s.cfg.SSHPort))
	}

	// 2. новая пара — ТОЛЬКО в памяти; запись на диск после verify
	// (провал ротации не должен оставлять машину с непринятым локальным ключом)
	s.j.start(rotStepKeyPair)
	newSigner, newPriv, kerr := generateKeyPair()
	if kerr != nil {
		s.j.fail(rotStepKeyPair, kerr.Error())
		s.j.summary()
		return kerr
	}
	s.j.done(rotStepKeyPair, kgateChannelKeyPath(s.cfg)+" (запись на диск — после verify)")

	// 3. админ-пароль — ОДИН раз (Д3)
	s.j.start(rotStepPassword)
	pw, perr := s.passwordFn(envPw)
	if perr != nil {
		s.j.fail(rotStepPassword, perr.Error())
		s.j.summary()
		return perr
	}
	if pw != nil {
		s.passwords = append(s.passwords, pw)
	}
	s.j.done(rotStepPassword, "прочитан; не в argv/env/журнале")

	// 4. транспорт замены (:222 прежде :22, whichever жив)
	s.j.start(rotStepTransport)
	tr, terr := pickRotateTransport(s, string(pw))
	if terr != nil {
		s.j.fail(rotStepTransport, terr.Error())
		s.j.summary()
		return terr
	}
	defer tr.close()
	s.j.done(rotStepTransport, tr.describe())

	// 5. чтение + never-clobber предпроверка + отпечатки (материал не печатается)
	s.j.start(rotStepRead)
	cur, rerr := tr.readKeys()
	if rerr != nil {
		s.j.fail(rotStepRead, rerr.Error())
		s.j.summary()
		return rerr
	}
	oldFp, oerr := parseKgateMarkerFingerprint(cur)
	if oerr != nil {
		s.j.fail(rotStepRead, oerr.Error())
		s.j.summary()
		return oerr
	}
	newFp := fingerprint(newSigner.PublicKey())
	s.j.line("ротация ключа учётки: старый %s → новый %s", oldFp, newFp)
	s.j.done(rotStepRead, "файл на месте, маркер «"+KgateKeyMarker+"» найден")

	// 6. stage-in: бэкап непустого прошлого в .bak + verify-окно (оба ключа
	// валидны — окна недоступности нет)
	s.j.start(rotStepStageIn)
	newLine := markedAuthorizedLine(newSigner, true)
	if serr := tr.stageIn(cur, newLine, true); serr != nil {
		s.j.fail(rotStepStageIn, serr.Error())
		s.j.summary()
		return serr
	}
	s.j.done(rotStepStageIn, "прошлое в "+filepath.Base(kgateKeysFile)+".bak; live = прежнее содержимое + новая строка")

	// 7. verify ДО удаления старого (анти-lockout ротации)
	s.j.start(rotStepVerify)
	if verr := verifySignerAuth(s.cfg.Host, kgateChannelPort, KgateUserName, newSigner, s.knownPath); verr != nil {
		s.j.fail(rotStepVerify, verr.Error())
		if rerr := tr.restore(); rerr != nil {
			s.j.line("restore из .bak НЕ УДАЛСЯ: %v — live в verify-окне (оба ключа валидны); восстановите прежнее содержимое из %s.bak", rerr, kgateKeysFile)
		} else {
			s.j.line("live восстановлен из .bak (прежний ключ вновь единственный)")
			if v2 := verifyKgateChannel(s.kgateTarget(), s.knownPath); v2 != nil {
				s.j.warn(fmt.Sprintf("контрольный verify прежнего ключа канала не прошёл (%v) — возможно, этот локальный ключ никогда не был ключом учётки", v2))
			}
		}
		s.j.line("restore-подсказка: прежнее содержимое %s.bak (на роутере)", kgateKeysFile)
		s.j.summary()
		return fmt.Errorf("rotate: verify :%d с НОВЫМ ключом не прошёл — swap-out не выполнялся, прежнее состояние восстановлено: %w", kgateChannelPort, verr)
	}
	s.j.done(rotStepVerify, fmt.Sprintf("новый ключ принят :%d (старый ещё в файле — окна недоступности не было)", kgateChannelPort))

	// 8. персистенция новой пары (локальный выделенный ключ учётки)
	keyPath := kgateChannelKeyPath(s.cfg)
	if perr := persistKeyPair(keyPath, newPriv); perr != nil {
		s.j.warn(fmt.Sprintf("запись локального ключа учётки %s не удалась: %v", keyPath, perr))
		s.j.summary()
		return fmt.Errorf("запись локального ключа учётки %s: %w (канал жив в verify-окне: оба ключа валидны; повторите команду, чтобы завершить swap-out)", keyPath, perr)
	}

	// 9. swap-out: старый ключ уходит вместе с заменой файла (не append)
	s.j.start(rotStepSwapOut)
	if serr := tr.swapOut(newLine, pubMaterial(newSigner)); serr != nil {
		s.j.fail(rotStepSwapOut, serr.Error())
		s.j.summary()
		return serr
	}
	s.j.done(rotStepSwapOut, "kgate_authorized_keys = одна маркерная строка нового ключа")

	// 10. страж 4 пунктов C1b после замены. Recovery-класс: root-канал мог
	// быть мёртв ЕЩЁ ДО ротации (канонический сценарий «украденный ключ,
	// чистая машина») — такой провал п.3 — pre-existing состояние, а не
	// регрессия ротации: замена состоялась, новый ключ жив, состояние
	// докладывается громко и операция успешна. Настоящая регрессия (root-канал
	// умер ЗА время ротации) и любые другие провалы пунктов = отказ.
	if gerr := s.stepGuardRevision("после ротации", revPhaseKey); gerr != nil {
		if !keyAuthAliveBefore && verifyKeyAuth(s.cfg, s.knownPath) != nil {
			s.j.warn(fmt.Sprintf("ротация ЗАВЕРШЕНА: замена состоялась, новый ключ жив на :%d; root-канал %s:%d был мёртв ещё до ротации (pre-existing) — восстанови его (парольный вход/ключ владельца), иначе deploy/status с этой машины недоступны", kgateChannelPort, s.cfg.Host, s.cfg.SSHPort))
			s.j.summary()
			fmt.Fprintln(s.out, "дальше: восстанови root-канал (kgate setup с админской учёткой), затем kgate doctor — тройка учётки должна быть зелёной")
			return nil
		}
		s.j.summary()
		return gerr
	}

	s.j.summary()
	fmt.Fprintln(s.out, "дальше: kgate doctor — тройка учётки (учётка/замок/ключ канала) должна быть зелёной")
	return nil
}
