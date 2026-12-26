// setup_rotate_test.go — тесты ноги C2 (`kgate setup --rotate`): happy-path
// (новый ключ работает, старый отвергается), порядок verify-before-swap-out,
// never-clobber (3 ветки: без маркера / stage-in отказ / swap-out отказ),
// restore после провала verify, владельческое байт-в-байт, --password-stdin,
// fallback firmware SFTP :22 с порядком :222→:22, отпечатки без материала,
// recovery setup не откатывает ротацию. Механика та же, что в
// setup_revision_test.go: настоящие ssh-рукопожатия; скрипты ротации
// исполняет hook-эмулятор, SFTP-путь — настоящий pkg/sftp поверх tmp.
// Секреты в фикстурах — плейсхолдеры (CR-055).
package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kgate/internal/model"
)

// ---- fixture: pair of sims + revRouter + seeded pre-rotation state ----

// rotateFixture — состояние до ротации (C1b-семантика): клиентский ключ
// authorized на root-канале (:222) и как ключ учётки в kgate_authorized_keys;
// владельческая строка owner@laptop живёт рядом (не трогается).
type rotateFixture struct {
	rr        *revRouter
	root      *sshSim
	kgate     *sshSim
	keyPath   string // cfg.SSHKey (синтез resolveTarget: routerKitDir/id_ed25519)
	cfgSigner ssh.Signer
	known     string
	cfgPath   string
	out       strings.Builder

	// инъекции отказов hook-эмулятора
	failStageIn   bool // скрипт stage-in отказывает (rot:ERR-clobber), live не тронут
	failSwapOut   bool // скрипт swap-out отказывает после успешного verify-окна
	lyingStageIn  bool // stage-in ОТЧИТАЛСЯ rot:staged, но новую строку не записал
	failRootProbe bool // exec-проба root-канала :222 не проходит (сессия есть, exec нет)

	// порядок-наблюдение: pubkey-попытки на :2222 в моменты хуков
	attemptsAtStageIn int
	attemptsAtSwapOut int
}

func newRotateFixture(t *testing.T) *rotateFixture {
	t.Helper()
	home := testHomeEnv(t)
	rr := newRevRouter(t)
	root, kgate := revisionSims(t, rr, "sim-pass")
	oldFw := firmwareSSHPort
	firmwareSSHPort = root.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })
	oldKit := routerKitDir
	routerKitDir = filepath.Join(rr.dir, "kit")
	t.Cleanup(func() { routerKitDir = oldKit })

	keyPath := filepath.Join(routerKitDir, "id_ed25519")
	cfgSigner, err := ensureKeyPair(keyPath) // СТАРЫЙ клиентский ключ (root-канал + прежний ключ учётки)
	if err != nil {
		t.Fatal(err)
	}
	// прежнее состояние канала учётки: строка клиентского ключа (C1b)
	rr.write(rr.keysPath, markedAuthorizedLine(cfgSigner, true)+"\n", 0o600)
	// root-канал: владельческая строка + клиентский ключ (страж п.3 после ротации)
	root.mu.Lock()
	root.authorized = "ssh-rsa AAAAOWNERPLACEHOLDER owner@laptop\n" + pubMaterial(cfgSigner) + " kgate-managed\n"
	root.mu.Unlock()
	return &rotateFixture{
		rr:        rr,
		root:      root,
		kgate:     kgate,
		keyPath:   keyPath,
		cfgSigner: cfgSigner,
		known:     filepath.Join(home, ".ssh", "known_hosts"),
		cfgPath:   filepath.Join(rr.dir, "kgate.yaml"),
	}
}

func (f *rotateFixture) kgatePubkeyAttempts() int {
	f.kgate.mu.Lock()
	defer f.kgate.mu.Unlock()
	return f.kgate.pubkeyAttempts
}

// hook — эмулятор скриптов ротации + делегация C1b-скриптов в rr.hook.
func (f *rotateFixture) hook() func(cmd string) (string, int, bool) {
	rr := f.rr
	return func(cmd string) (string, int, bool) {
		switch {
		case f.failRootProbe && strings.Contains(cmd, "rot:probe-ok"):
			return "rot:ERR-probe", 7, true
		case f.failStageIn && strings.Contains(cmd, "KGROT1EOF"):
			return "rot:ERR-clobber", 7, true
		case f.failSwapOut && strings.Contains(cmd, "KGROT2EOF"):
			return "rot:ERR-clobber", 7, true
		case strings.Contains(cmd, "rot:probe-ok"):
			return "rot:probe-ok", 0, true
		case strings.Contains(cmd, "rot:read-ok"):
			cur := rr.read(rr.keysPath)
			if strings.TrimSpace(cur) == "" || !strings.Contains(cur, KgateKeyMarker) {
				return "rot:ERR-nomarker", 7, true
			}
			return "rot:read-ok\n" + cur, 0, true
		case strings.Contains(cmd, "KGROT1EOF"):
			both := heredocContent(cmd, "KGROT1EOF")
			if both == "" || !strings.Contains(both, KgateKeyMarker) {
				return "rot:ERR-clobber", 7, true
			}
			rr.write(rr.keysBakPath, rr.read(rr.keysPath), 0o600) // бэкап непустого прошлого
			if f.lyingStageIn {
				// ЛЖИВЫЙ роутер: отчитался staged, но окно не включил — verify
				// с новым ключом обязан провалиться и включить restore-ветку
				return "rot:staged", 0, true
			}
			rr.write(rr.keysPath, both, 0o600) // live = старое+новое (verify-окно)
			rr.event("rot-stagein")
			f.attemptsAtStageIn = f.kgatePubkeyAttempts()
			return "rot:staged", 0, true
		case strings.Contains(cmd, "KGROT2EOF"):
			content := heredocContent(cmd, "KGROT2EOF")
			if content == "" || !strings.Contains(content, KgateKeyMarker) {
				return "rot:ERR-clobber", 7, true
			}
			rr.write(rr.keysPath, content, 0o600) // live = ТОЛЬКО новая строка
			rr.event("rot-swapout")
			f.attemptsAtSwapOut = f.kgatePubkeyAttempts()
			return "rot:swapped", 0, true
		case strings.Contains(cmd, "rot:ERR-nobak"):
			if bak := rr.read(rr.keysBakPath); bak != "" {
				rr.write(rr.keysPath, bak, 0o600)
				return "rot:restored", 0, true
			}
			return "rot:ERR-nobak", 7, true
		}
		return rr.hook(cmd)
	}
}

// run — прогон RunRotate с заданными опциями (дефолты фикстуры).
func (f *rotateFixture) run(t *testing.T, o SetupOptions) (string, error) {
	t.Helper()
	f.root.execHook = f.hook()
	if o.PathOverride == "" {
		o.PathOverride = "router"
	}
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	if o.SSHPort == 0 {
		o.SSHPort = f.root.port()
	}
	if o.ConfigPath == "" {
		o.ConfigPath = f.cfgPath
	}
	if o.PromptConfirm == nil {
		o.PromptConfirm = autoConfirm()
	}
	o.Out = &f.out
	err := RunRotate(o)
	return f.out.String(), err
}

func (f *rotateFixture) dedicatedPath() string { return f.keyPath + "-kgate" }

// ---- 1. happy-path: новый ключ работает, старый отвергается ----

func TestRotateHappyPath(t *testing.T) {
	f := newRotateFixture(t)
	ownerBefore := f.root.snapshotAuthorized()

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err != nil {
		t.Fatalf("rotate: %v\nжурнал:\n%s", err, out)
	}

	// выделенный ключ учётки появился локально и отличается от старого
	newSigner, kerr := ensureKeyPair(f.dedicatedPath())
	if kerr != nil {
		t.Fatalf("выделенный ключ учётки не записан: %v", kerr)
	}
	if pubMaterial(newSigner) == pubMaterial(f.cfgSigner) {
		t.Fatal("ротация переиспользовала старый ключ — флаг обязан означать «заменить»")
	}

	// live = ОДНА маркерная строка нового ключа (старый ушел с заменой, не append)
	want := markedAuthorizedLine(newSigner, true) + "\n"
	if got := f.rr.read(f.rr.keysPath); got != want {
		t.Fatalf("kgate_authorized_keys после ротации:\n got: %q\nwant: %q", got, want)
	}
	if st, serr := os.Stat(f.rr.keysPath); serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ключи канала не 0600: %v %v", st, serr)
	}
	// непустое прошлое — в .bak
	if got := f.rr.read(f.rr.keysBakPath); got != markedAuthorizedLine(f.cfgSigner, true)+"\n" {
		t.Fatalf(".bak не содержит до-ротационное содержимое: %q", got)
	}

	// НОВЫЙ ключ работает на :2222 (свежий dial)
	if verr := verifySignerAuth("127.0.0.1", kgateChannelPort, KgateUserName, newSigner, f.known); verr != nil {
		t.Fatalf("новый ключ отвергнут :2222: %v", verr)
	}
	// СТАРЫЙ отвергается
	oerr := verifySignerAuth("127.0.0.1", kgateChannelPort, KgateUserName, f.cfgSigner, f.known)
	if oerr == nil || !strings.Contains(oerr.Error(), "unable to authenticate") {
		t.Fatalf("старый ключ обязан отвергаться после swap-out: %v", oerr)
	}

	// владельческий authorized байт-в-байт
	if got := f.root.snapshotAuthorized(); got != ownerBefore {
		t.Fatalf("владельческий authorized изменился:\nбыло:\n%s\nстало:\n%s", ownerBefore, got)
	}

	// громкий лог отпечатков + страж; материал ключей не печатается (CR-055)
	for _, want := range []string{
		"ротация ключа учётки: старый SHA256:",
		"→ новый SHA256:",
		rotStepGuard,
		"kgate_authorized_keys = одна маркерная строка нового ключа",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("журнал без %q:\n%s", want, out)
		}
	}
	for _, mat := range []string{pubMaterial(newSigner), pubMaterial(f.cfgSigner), "AAAA"} {
		if strings.Contains(out, mat) {
			t.Errorf("журнал утечёт материал ключа (%q…):\n%s", mat[:12], out)
		}
	}
}

// ---- 2. порядок verify-before-swap-out ----

// TestRotateVerifyBeforeSwapOutOrder — свежий dial с НОВЫМ ключом выполняется
// МЕЖДУ stage-in (оба ключа в файле) и swap-out (старый удалён): в момент
// swap-out на :2222 уже была успешная pubkey-попытка нового ключа.
func TestRotateVerifyBeforeSwapOutOrder(t *testing.T) {
	f := newRotateFixture(t)
	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if f.attemptsAtSwapOut <= f.attemptsAtStageIn {
		t.Fatalf("verify с новым ключом не зафиксирован между stage-in и swap-out (stage-in=%d, swap-out=%d):\n%s",
			f.attemptsAtStageIn, f.attemptsAtSwapOut, out)
	}
	// порядок фаз в событиях эмулятора
	seen := map[string]int{}
	for i, e := range f.rr.events {
		if e == "rot-stagein" || e == "rot-swapout" {
			if _, dup := seen[e]; dup {
				t.Fatalf("фаза %q выполнена дважды: %v", e, f.rr.events)
			}
			seen[e] = i
		}
	}
	if seen["rot-stagein"] >= seen["rot-swapout"] {
		t.Fatalf("порядок нарушен: %v", f.rr.events)
	}
}

// ---- 3. never-clobber: три ветки отказа ----

// TestRotateNeverClobberNoMarker — файл без маркера = неизвестное состояние:
// отказ громко ДО любых записей, live байт-в-байт.
func TestRotateNeverClobberNoMarker(t *testing.T) {
	f := newRotateFixture(t)
	f.rr.write(f.rr.keysPath, "ssh-rsa AAAAFOREIGNPLACEHOLDER foreign@x\n", 0o600)
	before := f.rr.read(f.rr.keysPath)

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err == nil {
		t.Fatalf("ротация без маркера обязана отказать:\n%s", out)
	}
	if !strings.Contains(err.Error(), "never-clobber") || !strings.Contains(err.Error(), "kgate setup") {
		t.Fatalf("не та причина: %v", err)
	}
	if got := f.rr.read(f.rr.keysPath); got != before {
		t.Fatalf("отказ изменил файл:\nбыло: %q\nстало: %q", before, got)
	}
}

// TestRotateNeverClobberStageInRefusal — скрипт-side sanity .new отказал:
// live не тронут, отказ с restore-подсказкой из .bak.
func TestRotateNeverClobberStageInRefusal(t *testing.T) {
	f := newRotateFixture(t)
	f.failStageIn = true
	before := f.rr.read(f.rr.keysPath)

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err == nil {
		t.Fatalf("отказ stage-in обязан валить ротацию:\n%s", out)
	}
	if !strings.Contains(err.Error(), "never-clobber") || !strings.Contains(err.Error(), ".bak") {
		t.Fatalf("нет restore-подсказки: %v", err)
	}
	if got := f.rr.read(f.rr.keysPath); got != before {
		t.Fatalf("live изменён при отказе stage-in:\nбыло: %q\nстало: %q", before, got)
	}
	if _, serr := os.Stat(f.dedicatedPath()); serr == nil {
		t.Fatal("локальная пара не должна персиститься до swap-out")
	}
}

// TestRotateNeverClobberSwapOutRefusal — отказ swap-out ПОСЛЕ успешного
// verify: live в verify-окне (оба ключа валидны — канал жив), отказ с
// подсказкой; НОВЫЙ ключ уже персистен.
func TestRotateNeverClobberSwapOutRefusal(t *testing.T) {
	f := newRotateFixture(t)
	f.failSwapOut = true
	oldLine := markedAuthorizedLine(f.cfgSigner, true)

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err == nil {
		t.Fatalf("отказ swap-out обязан валить ротацию:\n%s", out)
	}
	if !strings.Contains(err.Error(), "never-clobber") || !strings.Contains(err.Error(), ".bak") {
		t.Fatalf("нет restore-подсказки: %v", err)
	}
	live := f.rr.read(f.rr.keysPath)
	newSigner, kerr := ensureKeyPair(f.dedicatedPath())
	if kerr != nil {
		t.Fatalf("новый ключ не персистен после отказавшего swap-out: %v", kerr)
	}
	// verify-окно: старая И новая строки на месте — канал жив
	for _, frag := range []string{oldLine, markedAuthorizedLine(newSigner, true)} {
		if !strings.Contains(live, frag) {
			t.Fatalf("verify-окно потеряно (frag %q…):\n%s", frag[:20], live)
		}
	}
	// оба ключа реально работают — окна недоступности нет
	for name, sgn := range map[string]ssh.Signer{"старый": f.cfgSigner, "новый": newSigner} {
		if verr := verifySignerAuth("127.0.0.1", kgateChannelPort, KgateUserName, sgn, f.known); verr != nil {
			t.Fatalf("ключ %s отвергнут в verify-окне: %v", name, verr)
		}
	}
}

// ---- 4. провал verify → restore из .bak ----

// TestRotateVerifyFailureRestores — stage-in отчитался, но окно не включилось:
// verify с НОВЫМ ключом проваливается → restore из .bak → прежнее состояние,
// swap-out не выполнялся, локальная пара не записана.
func TestRotateVerifyFailureRestores(t *testing.T) {
	f := newRotateFixture(t)
	f.lyingStageIn = true
	before := f.rr.read(f.rr.keysPath)

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err == nil {
		t.Fatalf("провал verify обязан валить ротацию:\n%s", out)
	}
	if !strings.Contains(err.Error(), "verify") || !strings.Contains(err.Error(), "swap-out не выполнялся") {
		t.Fatalf("не та причина: %v", err)
	}
	if !strings.Contains(out, ".bak") {
		t.Fatalf("нет restore-подсказки в журнале:\n%s", out)
	}
	if got := f.rr.read(f.rr.keysPath); got != before {
		t.Fatalf("restore вернул не до-ротационное содержимое:\nбыло: %q\nстало: %q", before, got)
	}
	if _, serr := os.Stat(f.dedicatedPath()); serr == nil {
		t.Fatal("локальная пара не должна персиститься при провале verify")
	}
}

// ---- 5. --password-stdin путь ----

func TestRotatePasswordStdin(t *testing.T) {
	f := newRotateFixture(t)
	out, err := f.run(t, SetupOptions{
		PasswordStdin: true,
		Stdin:         strings.NewReader("sim-pass\n"),
	})
	if err != nil {
		t.Fatalf("rotate по --password-stdin: %v\n%s", err, out)
	}
	f.root.mu.Lock()
	attempts := f.root.passwordAttempts
	f.root.mu.Unlock()
	if attempts == 0 {
		t.Fatal("пароль из stdin не использовался на root-канале :222")
	}
	if strings.Contains(out, "sim-pass") {
		t.Fatal("пароль просочился в журнал (CR-055)")
	}
}

// ---- 6. владельческое байт-в-байт ----

// TestRotateOwnersByteIdentical — владельческие authorized (root-канал и
// firmware) и passwd-миры не читаются и не пишутся ротацией.
func TestRotateOwnersByteIdentical(t *testing.T) {
	f := newRotateFixture(t)
	// владельческий authorized firmware-пути (:22) — ревизия его не трогает
	fwKeys := filepath.Join(f.rr.dir, "fw_authorized_keys")
	fwBefore := "ssh-rsa AAAAFWOWNERPLACEHOLDER owner-fw@laptop\n"
	if err := os.WriteFile(fwKeys, []byte(fwBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	oldFwKeys := firmwareAuthorizedKeys
	firmwareAuthorizedKeys = fwKeys
	t.Cleanup(func() { firmwareAuthorizedKeys = oldFwKeys })

	ownerBefore := f.root.snapshotAuthorized()
	passwdBefore := f.rr.read(f.rr.passwdPath)
	fwPasswdBefore := f.rr.read(f.rr.fwPasswdPath)
	groupBefore := f.rr.read(f.rr.groupPath)

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if got := f.root.snapshotAuthorized(); got != ownerBefore {
		t.Fatalf("владельческий authorized root-канала изменился:\nбыло:\n%s\nстало:\n%s", ownerBefore, got)
	}
	if got := f.rr.read(f.rr.passwdPath); got != passwdBefore {
		t.Fatalf("/opt/etc/passwd изменился:\nбыло:\n%s\nстало:\n%s", passwdBefore, got)
	}
	if got := f.rr.read(f.rr.fwPasswdPath); got != fwPasswdBefore {
		t.Fatalf("firmware /etc/passwd изменился:\nбыло:\n%s\nстало:\n%s", fwPasswdBefore, got)
	}
	if got := f.rr.read(f.rr.groupPath); got != groupBefore {
		t.Fatalf("/opt/etc/group изменился:\nбыло:\n%s\nстало:\n%s", groupBefore, got)
	}
	_ = out
}

// ---- 7. fallback firmware SFTP :22 + порядок :222 → :22 ----

// TestRotateFallbackFirmwareSftp — (a) root-канал жив, но пароль отвергнут:
// :222 пробуется ПЕРВЫМ (пароль-попытка зафиксирована), затем firmware SFTP
// :22 выполняет ту же замену настоящими SFTP-операциями; (b) root-канал мёртв
// по tcp — к :22 без единой пароль-попытки на :222.
func TestRotateFallbackFirmwareSftp(t *testing.T) {
	// общий шов: kgate_authorized_keys = РЕАЛЬНЫЙ tmp-файл (настоящий SFTP
	// поверх ФС теста читает и пишет его же; читает pubkey-колбэк kgate-сима)
	f := newRotateFixture(t)
	oldKeys := kgateKeysFile
	kgateKeysFile = f.rr.keysPath
	t.Cleanup(func() { kgateKeysFile = oldKeys })

	// (a) :222 жив, пароль-сессия не годится для exec (сим принимает любой
	// kbd-interactive, поэтому отказ инъекцией exec-пробы) → :22
	f.failRootProbe = true
	fw := newSSHSim(t, "sim-pass", true)
	oldFw := firmwareSSHPort
	firmwareSSHPort = fw.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })

	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err != nil {
		t.Fatalf("rotate через firmware SFTP :22: %v\n%s", err, out)
	}
	f.root.mu.Lock()
	attempts := f.root.passwordAttempts
	f.root.mu.Unlock()
	if attempts == 0 {
		t.Fatal("root-канал :222 не пробовался первым (порядок :222→:22 нарушен)")
	}
	if !strings.Contains(out, "пробуем firmware SFTP :22") {
		t.Fatalf("фоллбек не отражён в журнале:\n%s", out)
	}
	newSigner, kerr := ensureKeyPair(f.dedicatedPath())
	if kerr != nil {
		t.Fatalf("выделенный ключ не записан: %v", kerr)
	}
	if got := f.rr.read(f.rr.keysPath); got != markedAuthorizedLine(newSigner, true)+"\n" {
		t.Fatalf("SFTP-замена не состоялась:\n got: %q\nwant: %q", got, markedAuthorizedLine(newSigner, true))
	}
	if got := f.rr.read(f.rr.keysBakPath); got != markedAuthorizedLine(f.cfgSigner, true)+"\n" {
		t.Fatalf(".bak не записан SFTP-путём: %q", got)
	}

	// (b) root-канал мёртв по tcp → к :22 без пароль-попытки на :222; провал
	// п.3 стража — pre-existing (был мёртв до ротации): ротация завершена,
	// состояние докладывается громко, операция успешна
	f2 := newRotateFixture(t)
	kgateKeysFile = f2.rr.keysPath
	t.Cleanup(func() { kgateKeysFile = oldKeys })
	fw2 := newSSHSim(t, "sim-pass", true)
	firmwareSSHPort = fw2.port()
	dead := closedPort(t)
	out2, err2 := f2.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass"), SSHPort: dead})
	if err2 != nil {
		t.Fatalf("rotate при мёртвом :222: %v\n%s", err2, out2)
	}
	f2.root.mu.Lock()
	attempts2 := f2.root.passwordAttempts
	f2.root.mu.Unlock()
	if attempts2 != 0 {
		t.Fatalf("мёртвый :222 не должен был получить пароль-попытки (%d)", attempts2)
	}
	if !strings.Contains(out2, "был мёртв ещё до ротации (pre-existing)") {
		t.Fatalf("pre-existing состояние root-канала не отражено громко:\n%s", out2)
	}
	newSigner2, kerr := ensureKeyPair(f2.dedicatedPath())
	if kerr != nil {
		t.Fatalf("выделенный ключ не записан (b): %v", kerr)
	}
	if got := f2.rr.read(f2.rr.keysPath); got != markedAuthorizedLine(newSigner2, true)+"\n" {
		t.Fatalf("SFTP-замена (b) не состоялась: %q", got)
	}
}

// ---- 8. recovery setup не откатывает ротацию ----

// TestRotateRecoverySetupKeepsRotatedKey — повторный kgate setup после
// ротации: stepRevisionKey переустанавливает ВЫДЕЛЕННЫЙ ключ (resolveKgateKeyPath
// по факту файла) — идемпотентно (key:present, ноль байт), пароль не
// запрашивается (root key-auth жив), владельческое нетронуто.
func TestRotateRecoverySetupKeepsRotatedKey(t *testing.T) {
	f := newRotateFixture(t)
	out, err := f.run(t, SetupOptions{PasswordFn: stubPassword("sim-pass")})
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	keysAfterRotate := f.rr.read(f.rr.keysPath)
	ownerAfterRotate := f.root.snapshotAuthorized()
	f.root.mu.Lock()
	p1 := f.root.passwordAttempts
	f.root.mu.Unlock()

	if _, err := revisionRunSetup(t, f.root, f.kgate, f.rr, f.cfgPath); err != nil {
		t.Fatalf("recovery setup после ротации: %v", err)
	}
	if got := f.rr.read(f.rr.keysPath); got != keysAfterRotate {
		t.Fatalf("recovery откатил ротацию:\nбыло:\n%s\nстало:\n%s", keysAfterRotate, got)
	}
	if got := f.root.snapshotAuthorized(); got != ownerAfterRotate {
		t.Fatalf("recovery изменил владельческий authorized:\nбыло:\n%s\nстало:\n%s", ownerAfterRotate, got)
	}
	f.root.mu.Lock()
	p2 := f.root.passwordAttempts
	f.root.mu.Unlock()
	if p2 != p1 {
		t.Fatalf("recovery запросил пароль (%d → %d) — root key-auth был жив", p1, p2)
	}
}

// ---- 9. resolveKgateKeyPath: детерминированное разрешение по факту файла ----

func TestResolveKgateKeyPath(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{SSHKey: filepath.Join(dir, "id_ed25519")}
	if got := resolveKgateKeyPath(cfg); got != cfg.SSHKey {
		t.Fatalf("без выделенного файла должен вернуться клиентский ключ: %q", got)
	}
	dedicated := kgateChannelKeyPath(cfg)
	if !strings.HasSuffix(dedicated, "-kgate") {
		t.Fatalf("путь выделенного ключа без суффикса -kgate: %q", dedicated)
	}
	if err := os.WriteFile(dedicated, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveKgateKeyPath(cfg); got != dedicated {
		t.Fatalf("при существующем выделенном файле должен вернуться он: %q", got)
	}
}
