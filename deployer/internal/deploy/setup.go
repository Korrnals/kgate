// setup.go — оркестратор `kgate setup` (фаза 1, ядро v1) — ADR-0004
// «Выполнять первую установку одним глаголом kgate setup» + архком-контракт
// 26.12. Тонкий оркестратор ПОВЕРХ существующих примитивов этого же пакета:
// новых привилегированных сущностей не создаёт, второй копии механики не
// пишет (ensureKeyPair/tofuCallback/ptyRun/deploy-стадии переиспользуются).
//
// Контур фазы 1 (ADR-0004 «Решение»):
//
//	журнал шагов → preflight → план → подтверждение отпечатка SHA256 (Д1,
//	да/нет ДО пароля, пин per-port) → пароль (Д3, /dev/tty no-echo /
//	--password-stdin / env repair-only с вычисткой) → bootstrap (Д2,
//	append-only маркер+опции, test-connect → фоллбек маркер-без-опций) →
//	verify key-auth свежим соединением (ДО любых мутаций) → конфиг из
//	ndm-реалий (PTY-классы качества) + Config.Validate → вызов СУЩЕСТВУЮЩЕГО
//	deploy (делегация через SetupOptions.Deploy) → страж обоих каналов
//	(key-auth жив И пароль-аут включён) после каждой мутирующей фазы.
//
// Анти-lockout (ADR-0004 п.4): ни один мутирующий шаг не выполняется раньше
// подтверждённого key-auth (order-assert — паника при нарушении порядка);
// пароль-аут dropbear в v1 не отключается; идемпотентность — verify-семантика
// и per-step SKIP («продолжить с места отказа»), не файл-маркеры.
//
// НЕ в срезе (C2 / v1.x): --rotate (атомарная замена kgate_authorized_keys),
// API-deploy ре-хост, команда отката, per-host идентичности.
//
// РЕВИЗИЯ (C1b, архком-ревизия 26.12 под доктрину владельца, утверждена
// владельцем): учётка kgate ВОЗВРАЩАЕТСЯ born-locked + выделенный канал
// :2222 + У9 — см. setup_revision.go (router-путь, после базового стража).
package deploy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- журнал шагов (спутник ADR-0004 п.6: «сделано/не сделано» — скелет команды) ----

type stepState int

const (
	stepPending stepState = iota
	stepDone
	stepSkip
	stepFail
)

func (s stepState) mark() string {
	switch s {
	case stepDone:
		return "[OK]"
	case stepSkip:
		return "[SKIP]"
	case stepFail:
		return "[FAIL]"
	}
	return "[ .. ]"
}

type journalStep struct {
	name  string
	note  string
	state stepState
}

// setupJournal — скелет команды: план до старта, вердикты по ходу, сводка
// «сделано/не сделано» на выходе (в т.ч. при обрыве — отчёт честен).
type setupJournal struct {
	out   io.Writer
	steps []*journalStep
}

func newJournal(out io.Writer, names ...string) *setupJournal {
	j := &setupJournal{out: out}
	for _, n := range names {
		j.steps = append(j.steps, &journalStep{name: n})
	}
	return j
}

func (j *setupJournal) step(name string) *journalStep {
	for _, s := range j.steps {
		if s.name == name {
			return s
		}
	}
	s := &journalStep{name: name}
	j.steps = append(j.steps, s)
	return s
}

func (j *setupJournal) plan() {
	fmt.Fprintln(j.out, "=== kgate setup: план шагов ===")
	for i, s := range j.steps {
		fmt.Fprintf(j.out, "  %d. %s\n", i+1, s.name)
	}
	fmt.Fprintln(j.out, "")
}

// start печатает живую строку шага (вернёт вердикт done/skip/fail позже).
func (j *setupJournal) start(name string) {
	fmt.Fprintf(j.out, "→ setup: %s\n", name)
}

func (j *setupJournal) done(name, note string) {
	s := j.step(name)
	s.note, s.state = note, stepDone
	if note != "" {
		note = " — " + note
	}
	fmt.Fprintf(j.out, "  %s %s%s\n", stepDone.mark(), name, note)
}

func (j *setupJournal) skip(name, note string) {
	s := j.step(name)
	s.note, s.state = note, stepSkip
	if note != "" {
		note = " — " + note
	}
	fmt.Fprintf(j.out, "  %s %s%s\n", stepSkip.mark(), name, note)
}

func (j *setupJournal) fail(name, note string) {
	s := j.step(name)
	s.note, s.state = note, stepFail
	if note != "" {
		note = " — " + note
	}
	fmt.Fprintf(j.out, "  %s %s%s\n", stepFail.mark(), name, note)
}

// warn — не меняет вердикт шага (прецедент Runner.warnMark).
func (j *setupJournal) warn(line string) {
	fmt.Fprintf(j.out, "  [WARN] %s\n", line)
}

// line — нейтральная строка журнала (инструкции, находки).
func (j *setupJournal) line(format string, args ...any) {
	fmt.Fprintf(j.out, "  "+format+"\n", args...)
}

func (j *setupJournal) summary() {
	fmt.Fprintln(j.out, "=== итог: сделано / не сделано ===")
	for _, s := range j.steps {
		note := s.note
		if note != "" {
			note = " — " + note
		}
		fmt.Fprintf(j.out, "  %s %s%s\n", s.state.mark(), s.name, note)
	}
}

// ---- состояние запуска ----

type setupRun struct {
	o         SetupOptions
	out       io.Writer
	j         *setupJournal
	cfg       *model.Config // цель (host/port/user/key); после config-шага — загруженный файл
	knownPath string
	signer    ssh.Signer
	verified  bool     // анти-lockout: любые мутации стека — только после verify key-auth
	ownedCfg  bool     // конфиг создан/вытянут этим запуском (client-kit может его перезаписать)
	passwords [][]byte // все секреты запуска — wipe на выходе (best-effort, честно про GC)
	// runner — транспорт шагов setup/ревизии. Тип — интерфейс transport (фикс-волна
	// W10 design F-1): prereq-шаг канала гонит opkg-ветку под своим
	// бюджетом через runBudgetSeam, которому для наблюдения из тестов
	// довольно transport+optional-шва budgetRun (прод — *sshRunner, тот же
	// паттерн, что Runner.ssh).
	runner    transport
	adminUser string
	path      string        // "router" | "client"
	guardPsFn func() string // тест-сеам: живой ps w подменяется canned-выводом
	// revisionDone — дельта ревизии применена в этом запуске (учётка+канал
	// :2222+ключ живы): финальный страж 4 пунктов после deploy.
	revisionDone bool
}

// requireVerified — order-assert анти-lockout (ADR-0004 п.4): мутация до
// подтверждённого key-auth = программная ошибка порядка фаз.
func (s *setupRun) requireVerified(what string) {
	if !s.verified {
		panic("setup: " + what + " выполнен ДО verify key-auth — нарушение анти-lockout порядка фаз (ADR-0004 п.4)")
	}
}

// ---- публичная поверхность ----

// SetupOptions — вход верба setup.
type SetupOptions struct {
	// PathOverride — "", "router" или "client": переопределение детекции
	// пути (неоднозначность /opt/etc без init.d отказывает громко);
	// прод-флаг — --path.
	PathOverride string
	// Host — адрес роутера для клиент-пути (пусто → промпт; на роутер-пути
	// дефолт 127.0.0.1 — SSH к самому себе).
	Host string
	// AdminUser — логин firmware ssh :22 для SFTP-фоллбека
	// (дефолт $KGATE_SSH_ADMIN, затем "temp").
	AdminUser string
	// PasswordStdin — Д3: пароль читается из stdin (скрипты); --password
	// запрещён (секрет в /proc/*/cmdline).
	PasswordStdin bool
	// SSHPort — переопределение ssh_port для синтез-пути (0 = дефолт 222;
	// конфиг-путь несёт порт сам).
	SSHPort int
	// ConfigPath — явный путь локального конфига (пусто: роутер-путь
	// /opt/etc/kgate/kgate.yaml, клиент-путь ~/.kgate/kgate.yaml).
	ConfigPath string
	// Out — журнал (nil → os.Stdout).

	// ---- сеамы (nil = прод-реализация; только тесты) ----
	Out           io.Writer
	PromptConfirm HostKeyPrompt
	PasswordFn    func() ([]byte, error)
	DeployFn      func(c *model.Config, afterStage func(stage string) error) error
	// PingFn — mTLS-ping клиента (прод: client.PingDaemon из main; deploy не
	// импортирует client — там import cycle client→deploy). nil = «демона нет».
	PingFn   func(c *model.Config) bool
	Stdin    io.Reader
	ExistsFn func(path string) bool // детекция пути (тесты)
}

// RunSetup — вход `kgate setup` (ADR-0004 фаза 1).
func RunSetup(o SetupOptions) error {
	if o.Out == nil {
		o.Out = os.Stdout
	}
	s := &setupRun{o: o, out: o.Out, knownPath: defaultKnownHostsPath()}

	// Д3: env-гигиена ДО первого spawn — KGATE_SSH_PASSWORD (repair-only)
	// вычищается из собственного окружения, значение живёт только []byte.
	envPw := scrubEnvPassword(s.out)
	if envPw != nil {
		s.passwords = append(s.passwords, envPw)
	}
	defer wipeAll(s.passwords)

	// 1. детекция пути (контрметрика ADR-0004 п.1: детекция не «плавает» —
	// вердикт детерминирован состоянием файловой системы, без факторов времени)
	path, derr := detectPathLocal(o.PathOverride, s.existsFn())
	if derr != nil {
		fmt.Fprintf(s.out, "FAIL setup: %v\n", derr)
		return derr
	}
	s.path = path
	names := []string{
		"цель: адрес роутера / локальный конфиг",
		// Круг 11 security P3-4: шаг координации входа (W10 design F-3)
		// исполнялся, но в плане журнала не стоял — план обязан его называть.
		setupCoordinationStepName,
		"preflight транспорта (:22 firmware / :222 Entware)",
		"ssh-ключ клиента (генерация/переиспользование)",
		"пароль (одноразовый, нигде не сохраняется)",
		"bootstrap: установка ключа на роутер (Д2: append-only, маркер+опции)",
		"verify key-auth свежим соединением (до любых мутаций)",
		"страж обоих каналов (key-auth жив И пароль-аут включён)",
	}
	// РЕВИЗИЯ ADR-0004 (C1b): учётка+канал+ключ — только router-путь
	// (клиент-путь учётки на роутере не заводит).
	if path == "router" {
		names = append(names, revisionStepNames()...)
	}
	names = append(names,
		"конфиг из ndm-реалий + Config.Validate",
		"deploy (делегация существующему deploy)",
	)
	if path == "client" {
		names = append(names, "client-комплект по новому SSH-ключу (комплект без секретов)")
	}
	s.j = newJournal(s.out, names...)
	s.j.plan()

	// 2. цель: конфиг или синтез
	if cfgErr := s.resolveTarget(); cfgErr != nil {
		s.j.fail("цель: адрес роутера / локальный конфиг", cfgErr.Error())
		s.j.summary()
		return cfgErr
	}

	s.j.done("цель: адрес роутера / локальный конфиг", fmt.Sprintf("%s:%d (%s путь)", s.cfg.Host, s.cfg.SSHPort, s.path))

	// 2.5. фикс-волна W10 design F-3: координация входа setup — bootstrap и
	// ревизия мутируют роутер ДО choke'а runDeployStages (носитель —
	// internal/deployer/stages.go, волна F Phase 2), на
	// setup-пути общего гейта не было. Дешёвые read-only пробы: живой
	// reinstall.window или доказанный BUSY purge-lease = ГРОМКИЙ отказ до
	// первой мутации; ошибка транспорта/протухший/битый штамп = проход
	// (fail-open: setup — recovery-путь, состояние не сносит — см.
	// setupCoordinationRefusal, reinstall.go).
	if cerr := s.stepCoordination(); cerr != nil {
		s.j.summary()
		return cerr
	}

	// 3. preflight транспорта
	if err := s.stepPreflight(); err != nil {
		s.j.summary()
		return err // инструкция вместо тихого фейла — уже напечатана
	}

	// 4. key-auth precheck: ключ уже жив → SKIP пароля и bootstrap
	// (verify-семантика идемпотентности: повторный запуск не меняет ни бита
	// за пределами починенного и не трогает секреты вовсе)
	s.j.start("ssh-ключ клиента (генерация/переиспользование)")
	keyPath := transportKeyPath(s.cfg.SSHKey)
	signer, kerr := ensureKeyPair(keyPath)
	if kerr != nil {
		s.j.fail("ssh-ключ клиента (генерация/переиспользование)", kerr.Error())
		s.j.summary()
		return fmt.Errorf("ssh-ключ: %w", kerr)
	}
	s.signer = signer
	s.j.done("ssh-ключ клиента (генерация/переиспользование)", keyPath)

	keyAuthOK := verifyKeyAuth(s.cfg, s.knownPath) == nil
	if keyAuthOK {
		s.verified = true
		s.j.skip("пароль (одноразовый, нигде не сохраняется)", "key-auth уже жив — пароль не запрашивался")
		s.j.skip("bootstrap: установка ключа на роутер (Д2: append-only, маркер+опции)", "key-auth уже жив")
		s.j.done("verify key-auth свежим соединением (до любых мутаций)", "fresh dial ok")
	} else {
		// 5. пароль (Д3) — ОДИН раз; host-key подтверждение (Д1) происходит
		// внутри dial'а ДО передачи пароля (key exchange раньше auth)
		s.j.start("пароль (одноразовый, нигде не сохраняется)")
		pw, perr := s.passwordFn(envPw)
		if perr != nil {
			s.j.fail("пароль (одноразовый, нигде не сохраняется)", perr.Error())
			s.j.summary()
			return perr
		}
		if pw != nil {
			s.passwords = append(s.passwords, pw)
		}
		s.j.done("пароль (одноразовый, нигде не сохраняется)", "прочитан; не в argv/env/журнале")

		// 6. bootstrap (Д2)
		if err := s.stepBootstrap(string(pw)); err != nil {
			s.j.fail("bootstrap: установка ключа на роутер (Д2: append-only, маркер+опции)", err.Error())
			s.j.summary()
			return fmt.Errorf("bootstrap: %w", err)
		}

		// 7. verify key-auth ДО мутаций — обязательный шаг
		s.j.start("verify key-auth свежим соединением (до любых мутаций)")
		if verr := verifyKeyAuth(s.cfg, s.knownPath); verr != nil {
			s.j.fail("verify key-auth свежим соединением (до любых мутаций)", verr.Error())
			s.j.summary()
			return fmt.Errorf("verify key-auth: %w — мутации не начинались", verr)
		}
		s.verified = true
		s.j.done("verify key-auth свежим соединением (до любых мутаций)", "fresh dial ok")
	}

	// 8. страж обоих каналов (до мутаций — базовая линия)
	if err := s.stepGuard("базовая линия (до мутаций)", "страж обоих каналов (key-auth жив И пароль-аут включён)"); err != nil {
		s.j.summary()
		return err
	}

	// 8b. РЕВИЗИЯ ADR-0004 (C1b): учётка born-locked → канал :2222 → ключ
	// учётки → verify :2222 → У9; страж 4 пунктов после каждой мутирующей
	// фазы (router-путь; клиент-путь внутри функции пропускает её).
	if err := s.stepRevision(); err != nil {
		s.j.summary()
		return err
	}

	// 9. конфиг из ndm-реалий
	if err := s.stepConfig(); err != nil {
		s.j.summary()
		return err
	}

	// 10. deploy-делегация (или SKIP на живом стеке)
	if err := s.stepDeploy(); err != nil {
		s.j.summary()
		return err
	}

	// 11. client-комплект (клиент-путь)
	if s.path == "client" {
		if err := s.stepClientKit(); err != nil {
			s.j.summary()
			return err
		}
	}

	s.j.summary()
	fmt.Fprintln(s.out, "дальше: kgate status — зелёный статус = установка завершена")
	return nil
}

// ping — mTLS-ping текущей цели (прод: client.PingDaemon через верб main;
// deploy не импортирует client — import cycle). nil-сеам = «демона нет».
func (s *setupRun) ping() bool {
	if s.o.PingFn == nil {
		return false
	}
	return s.o.PingFn(s.cfg)
}

func (s *setupRun) pingConfig(c *model.Config) bool {
	if s.o.PingFn == nil {
		return false
	}
	return s.o.PingFn(c)
}

func (s *setupRun) existsFn() func(string) bool {
	if s.o.ExistsFn != nil {
		return s.o.ExistsFn
	}
	return func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}
}

// ---- детекция пути (ADR-0004 п.1) ----

// detectPathLocal — роутер = признаки Entware (/opt/etc/init.d, прецедент
// deploy Preflight); клиент = Entware нет вовсе; /opt/etc БЕЗ init.d —
// неоднозначность: громкий отказ с вопросом пути, не угадывание. Флаги
// --router/--client переопределяют. Вердикт детерминирован fs-состоянием —
// контрметрика «детекция не плавает».
func detectPathLocal(override string, exists func(string) bool) (string, error) {
	switch override {
	case "router":
		return "router", nil
	case "client":
		return "client", nil
	case "":
		switch {
		case exists("/opt/etc/init.d"):
			return "router", nil
		case !exists("/opt/etc"):
			return "client", nil
		default:
			return "", errors.New("детекция пути неоднозначна: /opt/etc есть, но /opt/etc/init.d нет — укажи путь явно флагом --path router (установка на роутер) или --path client (настройка ноутбука)")
		}
	default:
		return "", fmt.Errorf("неизвестное значение --path %q (разрешены: router, client)", override)
	}
}

// ---- Д3: пароль-гигиена ----

// scrubEnvPassword — env-гигиена Д3: KGATE_SSH_PASSWORD (repair-only до v1.x)
// вычищается из собственного окружения ДО первого spawn; значение
// возвращается как []byte (wipe на выходе запуска).
func scrubEnvPassword(out io.Writer) []byte {
	v := os.Getenv("KGATE_SSH_PASSWORD")
	if v == "" {
		return nil
	}
	os.Unsetenv("KGATE_SSH_PASSWORD")
	fmt.Fprintln(out, "  [WARN] KGATE_SSH_PASSWORD задан — REPAIR-ONLY канал до v1.x (ADR-0004 Д3): вычищен из собственного окружения до первого spawn, нигде не сохраняется; новые автоматизации должны использовать --password-stdin.")
	return []byte(v)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// wipeAll — best-effort затирание секретов запуска. Честно про GC: строковые
// копии, ушедшие в x/crypto/ssh auth (ssh.Password(string)), не контролируются.
func wipeAll(list [][]byte) {
	for _, b := range list {
		wipeBytes(b)
	}
}

// passwordFn — источник пароля (Д3): env repair-only (уже вычищен), затем
// --password-stdin, затем /dev/tty no-echo (readTTYPassword — общая механика
// с deploy-bootstrap).
func (s *setupRun) passwordFn(envPw []byte) ([]byte, error) {
	switch {
	case envPw != nil:
		return envPw, nil
	case s.o.PasswordFn != nil:
		return s.o.PasswordFn()
	case s.o.PasswordStdin:
		r := s.o.Stdin
		if r == nil {
			r = os.Stdin
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("--password-stdin: %w", err)
		}
		return []byte(strings.TrimRight(string(b), "\r\n")), nil
	default:
		b, err := readTTYPassword("пароль администратора роутера (одноразовый, нигде не сохраняется): ")
		if err != nil {
			return nil, fmt.Errorf("пароль: %w (--password-stdin для скриптов)", err)
		}
		return b, nil
	}
}

// readTTYLine — чтение строки с /dev/tty (промпт адреса роутера).
func readTTYLine(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("нет терминала — укажи адрес роутера флагом --host")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	buf := make([]byte, 1)
	var line []byte
	for {
		n, rerr := tty.Read(buf)
		if rerr != nil || n == 0 || buf[0] == '\n' {
			break
		}
		if buf[0] != '\r' {
			line = append(line, buf[0])
		}
	}
	return strings.TrimSpace(string(line)), nil
}

// ---- цель: конфиг или синтез ----

// resolveTarget — cfg для bootstrap/verify: существующий локальный конфиг
// или минимальный синтез (host/port/user/key). Роутер-путь: /root read-only
// squashfs — ключ живёт в /opt/etc/kgate (полевой факт deploy 2026-12-05).
func (s *setupRun) resolveTarget() error {
	cfgPath := s.o.ConfigPath
	if cfgPath == "" {
		if s.path == "router" {
			cfgPath = routerKitDir + "/kgate.yaml"
		} else {
			home, _ := os.UserHomeDir()
			cfgPath = filepath.Join(home, ".kgate", "kgate.yaml")
		}
	}
	// ВАЖНО: model.Load на ОТСУТСТВУЮЩЕМ файле возвращает дефолт-конфиг с
	// nil-ошибкой (легаси «конфиг опционален») — поэтому ветка существования
	// строго по fs-факту (cfgExists), иначе синтез-путь никогда не сработал бы.
	if cfgExists(cfgPath) {
		c, err := model.Load(cfgPath)
		if err != nil {
			return fmt.Errorf("конфиг %s не читается: %w", cfgPath, err)
		}
		s.cfg = c
		s.ownedCfg = false
		s.normalizeTarget()
		return nil
	}
	// синтез минимальной цели
	host := s.o.Host
	if host == "" {
		if s.path == "router" {
			host = "127.0.0.1"
		} else {
			var err error
			host, err = readTTYLine("адрес роутера (например 192.168.1.1): ")
			if err != nil || host == "" {
				return errors.New("адрес роутера не задан: передай --host <ip> или запусти в терминале")
			}
		}
	}
	key := routerKitDir + "/id_ed25519"
	if s.path == "client" {
		home, _ := os.UserHomeDir()
		key = filepath.Join(home, ".kgate", "id_ed25519")
	}
	port := 222
	if s.o.SSHPort != 0 {
		port = s.o.SSHPort
	}
	s.cfg = &model.Config{Host: host, SSHPort: port, SSHUser: "root", SSHKey: key}
	s.ownedCfg = true
	return nil
}

// normalizeTarget — единые поправки загруженного конфига (флаг-оверрайд
// --host; роутер-путь: /root read-only — ключ в /opt/etc/kgate). Вызывается
// из resolveTarget И из stepConfig (skip-ветка перезагружает файл с диска —
// без нормализации оверрайды терялись бы).
func (s *setupRun) normalizeTarget() {
	if s.path == "router" && strings.HasPrefix(s.cfg.SSHKey, "/root/") {
		s.cfg.SSHKey = routerKitDir + "/id_ed25519"
		s.j.warn("ssh_key из /root/... нечитаем на роутере (/root — read-only squashfs) — ключ перенесён в " + routerKitDir + "/id_ed25519")
	}
	if s.o.Host != "" {
		s.cfg.Host = s.o.Host
	}
	if s.cfg.Host == "" && s.path == "router" {
		s.cfg.Host = "127.0.0.1" // SSH к самому себе
	}
}

// ---- preflight транспорта (ADR-0004: живой транспорт, инструкция вместо тихого фейла) ----

// setupCoordinationFn — шов гейта координации входа setup (фикс-волна W10
// design F-3; паттерн сеамов internal/deployer/stages.go
// deployLeaseBusyFn/deployWindowRefusalFn и deployExitFn): прод — read-only
// пробы на живом транспорте через Runner.setupCoordinationRefusal, тесты
// подменяют целиком.
var setupCoordinationFn = func(c *model.Config) error {
	return New(c, false).setupCoordinationRefusal()
}

// stepCoordination — регистрация отказа в журнале setup; возврат ошибки —
// обязан быть ДО любой мутации (bootstrap/ревизия/preferred-порядок ADR-0004
// не затронут: шаг стоит между «целью» и preflight транспорта).
func (s *setupRun) stepCoordination() error {
	return s.coordinationStep(setupCoordinationStepName,
		"setup остановлен ДО bootstrap/ревизии (взаимное исключение операций на роутере, W10 design F-3) — никакой мутации не выпущено")
}

// setupCoordinationStepName — имя шага координации входа (план журнала
// RunSetup, RunRotate и фактическая регистрация шага — ОДНА строка-источник,
// расхождение = журнал врёт плану).
const setupCoordinationStepName = "координация входа: нет живого окна reinstall / чужого purge-lease"

// coordinationStep — общее ядро гейта координации входа: RunSetup (W10
// design F-3) и RunRotate (круг 11 security P2-1: setup --rotate мутирует
// канал учётки, минуя RunSetup, и стоял без зеркала гейта). Политика
// (fail-open на недоказанной параллели) — в setupCoordinationRefusal,
// reinstall.go; шов — setupCoordinationFn (паттерн deployExitFn: тесты
// подменяют целиком).
func (s *setupRun) coordinationStep(name, stopNote string) error {
	s.j.start(name)
	if err := setupCoordinationFn(s.cfg); err != nil {
		s.j.fail(name, err.Error())
		s.j.line(stopNote)
		return err
	}
	s.j.done(name, "живое reinstall-окно и BUSY purge-lease не доказаны")
	return nil
}

func (s *setupRun) stepPreflight() error {
	name := "preflight транспорта (:22 firmware / :222 Entware)"
	s.j.start(name)
	fw := tcpAlive(s.cfg.Host, 22)
	ent := tcpAlive(s.cfg.Host, s.cfg.SSHPort)
	switch {
	case ent:
		s.j.done(name, fmt.Sprintf("%s:%d жив (ssh_port), :22 %s", s.cfg.Host, s.cfg.SSHPort, aliveWord(fw)))
		return nil
	case fw:
		s.j.warn(fmt.Sprintf("%s:222 недоступен (Entware sshd не поднят или другой ssh_port) — bootstrap пройдёт через firmware SFTP :22, но deploy требует :222", s.cfg.Host))
		s.j.fail(name, "Entware sshd :222 недоступен — см. инструкцию ниже")
		s.j.line("ОДИН ШАГ ДО ГОТОВНОСТИ: подними Entware sshd на роутере (веб-интерфейс → Компоненты → «Opkg»/Entware уже установлен → включи dropbear на порту %d) и повтори kgate setup. Ключ пока НЕ установлен: setup останавливается до живого :222 (deploy по transport %s невозможен).", s.cfg.SSHPort, s.cfg.Host)
		return errors.New("preflight: Entware sshd :222 недоступен — включи dropbear и повтори")
	default:
		s.j.fail(name, fmt.Sprintf("%s:22 и %s:%d недоступны — SSH выключен", s.cfg.Host, s.cfg.Host, s.cfg.SSHPort))
		s.j.line("ОДИН ШАГ ОТ ВКЛЮЧЁННОГО SSH: роутер в ожидаемом состоянии свежего Keenetic, это не ошибка команды. Веб-интерфейс → Компоненты → включи «SSH-сервер» (порт 22) и «Opkg-среда» (Entware поднимет sshd на %d), затем повтори kgate setup. setup не включает SSH из ниоткуда — транспорт должен быть жив.", s.cfg.SSHPort)
		return errors.New("preflight: живой транспорт не найден (:22 и :222) — включи SSH и повтори")
	}
}

func tcpAlive(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func aliveWord(alive bool) string {
	if alive {
		return "жив"
	}
	return "молчит (bootstrap-фоллбек :22 будет недоступен)"
}

// ---- bootstrap (Д2) ----

func (s *setupRun) stepBootstrap(password string) error {
	name := "bootstrap: установка ключа на роутер (Д2: append-only, маркер+опции)"
	s.j.start(name)
	// Д1: подтверждающий callback — отпечаток SHA256 → да/нет ДО пароля,
	// пин per-port; прод-дефолт — /dev/tty, сеам — PromptConfirm.
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.SSHPort)
	prompt := s.o.PromptConfirm
	if prompt == nil {
		prompt = confirmHostKeyTTY(addr)
	}
	hk := PasswordHostKeyCallback(s.knownPath, prompt)
	if err := bootstrapInstallKey(s.cfg, s.signer, password, hk, s.knownPath); err != nil {
		// фоллбек-цепочка: firmware ssh+SFTP :22 (KeeneticOS admin) —
		// работает даже при clobbered Entware-ключах (полевой случай 05.12)
		admin := s.o.AdminUser
		if admin == "" {
			admin = strings.TrimSpace(os.Getenv("KGATE_SSH_ADMIN"))
		}
		if admin == "" {
			admin = "temp"
		}
		fwAddr := fmt.Sprintf("%s:22", s.cfg.Host)
		fwHk := PasswordHostKeyCallback(s.knownPath, s.o.PromptConfirm)
		if s.o.PromptConfirm == nil {
			fwHk = PasswordHostKeyCallback(s.knownPath, confirmHostKeyTTY(fwAddr))
		}
		if ferr := bootstrapInstallKeyViaFirmwareSftp(s.cfg, admin, password, s.signer, fwHk, s.knownPath); ferr != nil {
			return fmt.Errorf(":222: %v; firmware SFTP :22 (%s): %w", err, admin, ferr)
		}
		s.j.line("ключ установлен через firmware SFTP :22 (админ %s) — Entware-сессия :222 недоступна для пароля", admin)
	}
	s.j.done(name, "строка «kgate-managed» append-only; no-pty не ставится (ndmc-PTY)")
	return nil
}

// ---- страж обоих каналов (ADR-0004 п.4, У6) ----

func (s *setupRun) stepGuard(label, journalName string) error {
	s.j.start(journalName)
	// канал 1: key-auth жив — свежее соединение (не переиспользуем клиент)
	if err := verifyKeyAuth(s.cfg, s.knownPath); err != nil {
		s.j.fail(journalName, fmt.Sprintf("key-auth МЁРТВ: %v", err))
		return fmt.Errorf("страж %s: key-auth мёртв (%v) — продолжение запрещено (анти-lockout ADR-0004 п.4)", label, err)
	}
	// канал 2: пароль-аут dropbear включён (канал самовосстановления/ротации)
	verdict, detail := dropbearPasswordVerdict(s.guardPsOutput())
	switch verdict {
	case "on":
		s.j.done(journalName, fmt.Sprintf("key-auth жив; пароль-аут dropbear включён (%s)", detail))
	case "off":
		s.j.fail(journalName, "пароль-аут dropbear ОТКЛЮЧЕН: "+detail)
		return fmt.Errorf("страж %s: пароль-аут dropbear отключён (%s) — канал самовосстановления мёртв; верни парольный вход и повтори", label, detail)
	default:
		s.j.warn(fmt.Sprintf("пароль-аут dropbear НЕ ДОКАЗАН (%s) — проверь: парольный вход должен оставаться включён (канал самовосстановления)", detail))
		s.j.done(journalName, fmt.Sprintf("key-auth жив; пароль-аут: не доказано (%s)", detail))
	}
	return nil
}

// guardPsOutput — сеам: прод — живой ps w через ssh, тесты подменяют через
// guardPsFn (canned-вывод).
func (s *setupRun) guardPsOutput() string {
	if s.guardPsFn != nil {
		return s.guardPsFn()
	}
	if s.runner == nil {
		s.runner = newSSHRunner(s.cfg)
	}
	out, err := s.runner.run(`ps w 2>/dev/null | grep -i dropbear | grep -v grep || true`)
	if err != nil {
		return ""
	}
	return out
}

// dropbearPasswordVerdict — класс вердикта пароль-аута по аргументам
// запущенного dropbear: -s (пароль всем), -g (пароль root), -w (root-логин
// вовсе) = канал самовосстановления закрыт. Нет процесса в ps = unknown
// (busybox ps может резать args) — вызывающий громко предупреждает.
func dropbearPasswordVerdict(psOut string) (verdict, detail string) {
	found := false
	for _, l := range strings.Split(psOut, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		found = true
		for _, f := range strings.Fields(l) {
			switch f {
			case "-s":
				return "off", "dropbear запущен с -s (парольная аутентификация отключена)"
			case "-g":
				return "off", "dropbear запущен с -g (парольный вход root отключён)"
			case "-w":
				return "off", "dropbear запущен с -w (root-логин отключён)"
			}
		}
	}
	if !found {
		return "unknown", "dropbear не виден в ps w (args обрезаны?)"
	}
	return "on", "запущен без -s/-g/-w"
}

// ---- тестовые швы (прод-значения — константы полей) ----

// routerKitDir — где на роутере лежит комплект (web_root деплоя). Переменная
// — только чтобы тесты поднимали настоящий SFTP на временной директории.
var routerKitDir = "/opt/etc/kgate"

// firmwareSSHPort — firmware ssh всегда :22 (KeeneticOS); в тестах
// переопределяется портом in-memory сервера.
var firmwareSSHPort = 22

// firmwareAuthorizedKeys — authorized_keys firmware-SFTP-пути (:22). Шов для
// тестов (настоящий SFTP поверх tmp-директории).
var firmwareAuthorizedKeys = "/opt/etc/ssh/authorized_keys"

func cfgExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ---- конфиг из ndm-реалий (ADR-0004 п.5) ----

func (s *setupRun) stepConfig() error {
	name := "конфиг из ndm-реалий + Config.Validate"
	s.j.start(name)
	cfgPath := s.o.ConfigPath
	if cfgPath == "" {
		if s.path == "router" {
			cfgPath = routerKitDir + "/kgate.yaml"
		} else {
			home, _ := os.UserHomeDir()
			cfgPath = filepath.Join(home, ".kgate", "kgate.yaml")
		}
	}
	// Ветка существования строго по fs-факту: model.Load на ОТСУТСТВУЮЩЕМ
	// файле возвращает дефолт-конфиг с nil-ошибкой (легаси «конфиг
	// опционален») — без гварда скипала бы генерацию и лгала в журнал.
	if cfgExists(cfgPath) {
		c, err := model.Load(cfgPath)
		if err != nil {
			// файл ЕСТЬ, но не читается/битый: перезапись = потеря
			// операторской декларации — громкий отказ, правится руками
			s.j.fail(name, fmt.Sprintf("конфиг %s существует, но не читается (%v) — setup его не перезаписывает; исправь или удали вручную", cfgPath, err))
			return fmt.Errorf("конфиг %s не читается: %w", cfgPath, err)
		}
		if verr := c.Validate(); verr != nil {
			s.j.fail(name, fmt.Sprintf("локальный конфиг %s не валиден: %v — правь руками (config edit), setup не перезаписывает", cfgPath, verr))
			return fmt.Errorf("конфиг %s не валиден: %w", cfgPath, verr)
		}
		s.cfg = c
		s.normalizeTarget()
		s.j.skip(name, "локальный конфиг уже валиден — сохранён без изменений")
		return nil
	}
	s.requireVerified("генерация конфига (ndm-чтения)") // порядок фаз: чтения после verify (и для честных стражей)
	s.runner = newSSHRunner(s.cfg)
	_, yml, notes, gerr := buildBaseConfig(s.cfg, func(script string) (string, error) {
		return s.runner.ptyRun(script)
	}, s.out)
	if gerr != nil {
		s.j.fail(name, gerr.Error())
		return gerr
	}
	for _, n := range notes {
		s.j.warn(n)
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		s.j.fail(name, err.Error())
		return err
	}
	if err := os.WriteFile(cfgPath, yml, 0o600); err != nil { // Д4-гигиена: конфиг 0600
		s.j.fail(name, err.Error())
		return err
	}
	loaded, lerr := model.Load(cfgPath)
	if lerr != nil {
		s.j.fail(name, lerr.Error())
		return lerr
	}
	if verr := loaded.Validate(); verr != nil {
		s.j.fail(name, fmt.Sprintf("Config.Validate: %v", verr))
		return fmt.Errorf("сгенерированный конфиг не валиден: %w", verr)
	}
	s.cfg = loaded
	s.ownedCfg = true
	s.j.done(name, fmt.Sprintf("%s (%d сегментов, дефолт NO-VPN — назначь политики через kgate policy set)", cfgPath, len(loaded.Policies.Segments)))
	return nil
}

// buildBaseConfig — сборка базового конфига реальными значениями с роутера:
// `show ip hotspot` (сегменты) + `show interface <id>` (живость/адреса) —
// оба чтения через PTY-механику с классами качества (policy.ReadClass) и
// bounded-ретраем свежей сессией (семантика ndmread.go). Сегменты дефолтно
// NO-VPN — setup не сдвигает трафик без явного решения оператора.
// run — сеам (прод: sshRunner.ptyRun).
func buildBaseConfig(target *model.Config, run func(script string) (string, error), out io.Writer) (*model.Config, []byte, []string, error) {
	var notes []string
	raw, cls := readNdmShow(run, policy.ShowHotspotCmd)
	if cls != policy.ReadOK {
		return nil, nil, notes, fmt.Errorf("ndm не ответил валидно на %q (класс %s) — конфиг из ниоткуда не собирается", policy.ShowHotspotCmd, cls)
	}
	tbl := policy.ParseHotspot(raw)
	if len(tbl.Segments) == 0 {
		return nil, nil, notes, fmt.Errorf("в %q не распознан ни один сегмент — конфиг не собирается", policy.ShowHotspotCmd)
	}
	rc := *target
	rc.Policies.Segments = map[string]string{}
	fmt.Fprintf(out, "  сегменты роутера (реальные значения):\n")
	for _, seg := range tbl.Segments {
		name := seg.Name
		if name == "" {
			name = seg.Id
		}
		if name == "" {
			continue
		}
		rc.Policies.Segments[name] = "NO-VPN"
		if seg.Id == "" {
			fmt.Fprintf(out, "    %s: без ndm-id — show interface пропущен\n", name)
			continue
		}
		ifaceRaw, ifaceCls := readNdmShow(run, "show interface "+seg.Id)
		if ifaceCls != policy.ReadOK {
			notes = append(notes, fmt.Sprintf("show interface %s: класс %s — адрес сегмента %s в журнал не попал (чтение не тихое)", seg.Id, ifaceCls, name))
			fmt.Fprintf(out, "    %s (%s): чтение класса %s\n", name, seg.Id, ifaceCls)
			continue
		}
		state, _ := policy.ClassifyInterfaceRender(ifaceRaw)
		addr := ""
		for _, l := range strings.Split(policy.StripANSI(ifaceRaw), "\n") {
			if v, ok := renderField(l, "address"); ok && strings.TrimSpace(v) != "" {
				addr = strings.TrimSpace(v)
				break
			}
		}
		if addr != "" {
			fmt.Fprintf(out, "    %s (%s): %s, адрес %s\n", name, seg.Id, state, addr)
		} else {
			fmt.Fprintf(out, "    %s (%s): %s\n", name, seg.Id, state)
		}
	}
	yml, err := yamlMarshal(&rc)
	if err != nil {
		return nil, nil, notes, err
	}
	return &rc, yml, notes, nil
}

// readNdmShow — одно ndm-чтение с bounded-ретраем свежей PTY-сессией на
// empty/garbage (тот же потолок, что ndmReadRetries демона: 2 повтора).
func readNdmShow(run func(script string) (string, error), cmd string) (string, policy.ReadClass) {
	var last string
	for attempt := 0; attempt < 3; attempt++ {
		raw, err := run(cmd)
		if err != nil {
			return raw, policy.ReadExecErr
		}
		last = raw
		cleaned := policy.StripANSI(raw)
		if strings.TrimSpace(cleaned) == "" {
			continue // readEmpty — ретрай свежей сессией
		}
		if policy.HasControlGarbage(cleaned) {
			continue // readGarbage — ретрай свежей сессией
		}
		return raw, policy.ReadOK
	}
	return last, policy.ReadGarbage
}

// renderField — значение поля «ключ: значение» из ndm-рендера.
func renderField(line, key string) (string, bool) {
	idx := strings.Index(line, key+":")
	if idx < 0 {
		return "", false
	}
	return strings.TrimSpace(line[idx+len(key)+1:]), true
}

// ---- deploy-делегация (ADR-0004 п.5: завершается вызовом СУЩЕСТВУЮЩЕГО deploy) ----

func (s *setupRun) stepDeploy() error {
	name := "deploy (делегация существующему deploy)"
	s.j.start(name)
	if s.o.DeployFn == nil {
		s.j.fail(name, "делегация deploy не подключена (DeployFn == nil) — программная ошибка сборки верба")
		return errors.New("setup: DeployFn не подключена")
	}
	// идемпотентность: живой стек = deploy не нужен (ни бита за пределами
	// починенного — рестарт S99 единственная деструктивная фаза, её не трогаем
	// на здоровой системе)
	if s.ping() {
		s.j.skip(name, "стек жив (mTLS ping ok) — рестарт не выполняется")
		return nil
	}
	err := s.o.DeployFn(s.cfg, func(stage string) error {
		// страж после каждой мутирующей фазы deploy (ADR-0004 п.4); шаг
		// регистрируется в плане динамически (j.step внутри done/fail)
		return s.stepGuard("фаза deploy "+stage, "страж обоих каналов после "+stage)
	})
	if err != nil {
		s.j.fail(name, err.Error())
		return fmt.Errorf("deploy: %w", err)
	}
	s.j.done(name, "существующий deploy отработал (страж обоих каналов после каждой мутирующей фазы)")
	// финальный страж 4 пунктов ревизии: deploy мутирует стек (рестарт S99)
	// — канал учётки обязан пережить его (если ревизия применялась)
	if s.revisionDone {
		if gerr := s.stepGuardRevision("после deploy", revPhaseKey); gerr != nil {
			s.j.fail(name, gerr.Error())
			return gerr
		}
	}
	return nil
}

// ---- client-комплект (ADR-0004 п.5: «комплект без секретов») ----

func (s *setupRun) stepClientKit() error {
	name := "client-комплект по новому SSH-ключу (комплект без секретов)"
	s.j.start(name)
	s.requireVerified("client-комплект (запись секретов клиента)")
	home, _ := os.UserHomeDir()
	kgDir := filepath.Join(home, ".kgate")
	certs := []string{"ca.crt", "client.crt", "client.key"}
	haveAll := true
	for _, f := range certs {
		if _, err := os.Stat(filepath.Join(kgDir, f)); err != nil {
			haveAll = false
			break
		}
	}
	owned := s.ownedCfg
	if haveAll && !owned && s.ping() {
		s.j.skip(name, "клиент уже настроен (mTLS ping ok) — комплект не переписывается")
		return nil
	}
	if err := pullClientKit(s.cfg, kgDir, owned, s.out); err != nil {
		s.j.fail(name, err.Error())
		return err
	}
	s.j.done(name, "серты+конфиг вытянуты по новому SSH-ключу; 0700/0600; mTLS непригоден для pull (серт — часть комплекта)")
	// страж клиента (ADR: «страж … + клиента тоже»)
	s.j.start("страж клиента: mTLS ping по вытянутому комплекту")
	loaded, lerr := model.Load(s.configPath())
	if lerr != nil {
		s.j.fail("страж клиента: mTLS ping по вытянутому комплекту", lerr.Error())
		return lerr
	}
	if !s.pingConfig(loaded) {
		s.j.fail("страж клиента: mTLS ping по вытянутому комплекту", "демон не отвечает")
		return errors.New("страж клиента: mTLS ping не прошёл — комплект вытянут, но демон не отвечает")
	}
	s.j.done("страж клиента: mTLS ping по вытянутому комплекту", "клиентский канал жив")
	return nil
}

func (s *setupRun) configPath() string {
	if s.o.ConfigPath != "" {
		return s.o.ConfigPath
	}
	if s.path == "router" {
		return routerKitDir + "/kgate.yaml"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kgate", "kgate.yaml")
}

// pullClientKit — тянет комплект с роутера по свежему SSH-соединению
// (mTLS непригоден по построению: клиентский серт — часть комплекта).
// КОНТРАКТ «КОМПЛЕКТ БЕЗ СЕКРЕТОВ»: panel.password никогда не становится
// хранилищем ssh/админ-пароля — слот в вытянутом конфиге гасится с громкой
// печатью; пароль администратора никуда не пишется by construction (живёт
// только []byte auth-payload). Документированный trade-off печатается loud:
// общий пароль панели/серт = отзыв одного отзывает все.
func pullClientKit(cfg *model.Config, kgDir string, writeConfig bool, out io.Writer) error {
	signer, err := ensureKeyPair(transportKeyPath(cfg.SSHKey))
	if err != nil {
		return fmt.Errorf("ssh key: %w", err)
	}
	hk, err := tofuCallback(defaultKnownHostsPath())
	if err != nil {
		return err
	}
	client, err := ssh.Dial("tcp", fmt.Sprintf("%s:%d", cfg.Host, cfg.SSHPort), &ssh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("ssh (комплект): %w", err)
	}
	defer client.Close()
	sftpCli, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("sftp (комплект): %w", err)
	}
	defer sftpCli.Close()
	if err := os.MkdirAll(kgDir, 0o700); err != nil { // Д4: каталог 0700
		return err
	}
	for _, f := range []string{"ca.crt", "client.crt", "client.key"} {
		b, rerr := sftpRead(sftpCli, routerKitDir+"/"+f)
		if rerr != nil {
			return fmt.Errorf("чтение %s/%s: %w — стек развёрнут? (kgate deploy затем повтори setup)", routerKitDir, f, rerr)
		}
		if werr := os.WriteFile(filepath.Join(kgDir, f), []byte(b), 0o600); werr != nil { // Д4: 0600
			return werr
		}
	}
	if !writeConfig {
		fmt.Fprintln(out, "  комплект без секретов: серты вытянуты; локальный конфиг оператора не перезаписывался")
		return nil
	}
	raw, rerr := sftpRead(sftpCli, routerKitDir+"/kgate.yaml")
	if rerr != nil {
		return fmt.Errorf("чтение %s/kgate.yaml: %w", routerKitDir, rerr)
	}
	var rc model.Config
	if uerr := yaml.Unmarshal([]byte(raw), &rc); uerr != nil {
		return fmt.Errorf("роутерный yaml: %w", uerr)
	}
	// «комплект без секретов»: слот panel.password гасится; пароль
	// администратора/ssh в конфиг не попадает by construction.
	if strings.TrimSpace(rc.Panel.Password) != "" {
		fmt.Fprintln(out, "  [WARN] panel.password на роутере ЗАДАН — в комплект НЕ включён (комплект без секретов): панель на ноутбуке логина не знает")
	}
	rc.Panel.Password = ""
	rc.API.CA = filepath.Join(kgDir, "ca.crt")
	rc.API.Cert = filepath.Join(kgDir, "client.crt")
	rc.API.Key = filepath.Join(kgDir, "client.key")
	rc.SSHKey = cfg.SSHKey // ноутбучный ключ, которым bootstrap выполнялся
	yml, merr := yaml.Marshal(&rc)
	if merr != nil {
		return merr
	}
	if werr := os.WriteFile(filepath.Join(kgDir, "kgate.yaml"), yml, 0o600); werr != nil {
		return werr
	}
	fmt.Fprintln(out, "  комплект без секретов: panel.password в комплекте нет; пароль администратора нигде не сохранён")
	fmt.Fprintln(out, "  trade-off (документирован, ADR-0004): общий пароль панели/общий клиент-серт — отзыв одного отзывает все; per-host идентичности = v1.x (дельта демона)")
	return nil
}
