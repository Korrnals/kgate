// setup_revision_test.go — тесты РЕВИЗИИ ADR-0004 (C1b): учётка born-locked,
// канал :2222, bootstrap-порядок, страж 4 пунктов, У9, recovery kgate-скопа.
// Тот же принцип, что setup_test.go: полные прогоны против in-memory ssh
// (настоящие handshakes/auth); скрипты ревизии исполняются хуком-эмулятором
// роутера (revRouter), который держит состояние passwd/group/ключей/конфига
// во временных файлах. Секреты в фикстурах — плейсхолдеры (CR-055).
package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

// ---- revRouter: эмуляция роутерной стороны скриптов ревизии ----

// revRouter держит состояние миров, которые трогают скрипты ревизии:
// passwd Entware (/opt/etc/passwd), passwd firmware (/etc/passwd), group,
// kgate_authorized_keys (РЕАЛЬНЫЙ файл — pubkey-колбэк kgate-сима читает
// его же), конфиг канала, init-скрипт, .bak-копии. Каждый эмулятор
// воспроизводит семантику соответствующего скрипта (та же дисциплина:
// append-only, grep-гарды, бэкап перед записью, own-line хирургия).
type revRouter struct {
	t            *testing.T
	dir          string
	passwdPath   string // /opt/etc/passwd
	fwPasswdPath string // /etc/passwd (firmware мир)
	groupPath    string // /opt/etc/group
	keysPath     string // kgate_authorized_keys (реальный файл)
	keysBakPath  string
	cfgPath      string // конфиг канала :2222
	cfgBakPath   string
	iniPath      string
	pendingCfg   string // содержимое .new после фазы записи
	pendingInit  string
	listening    bool
	lanAddr      string   // ответ на LAN-пробу resolveLanAddress ("" = нет адреса)
	events       []string // порядок фаз: acct/chan/key/u9/chan-start/deploy
}

func newRevRouter(t *testing.T) *revRouter {
	t.Helper()
	d := t.TempDir()
	rr := &revRouter{
		t:            t,
		dir:          d,
		passwdPath:   filepath.Join(d, "passwd.opt"),
		fwPasswdPath: filepath.Join(d, "passwd.fw"),
		groupPath:    filepath.Join(d, "group.opt"),
		keysPath:     filepath.Join(d, "kgate_authorized_keys"),
		keysBakPath:  filepath.Join(d, "kgate_authorized_keys.bak"),
		cfgPath:      filepath.Join(d, "sshd_config_kgate"),
		cfgBakPath:   filepath.Join(d, "sshd_config_kgate.bak"),
		iniPath:      filepath.Join(d, "S45sshd-kgate"),
		lanAddr:      "192.168.1.1", // живой br0 на эмулируемом роутере
	}
	// владельческие строки passwd Entware (root/sshd) — ревизия их не трогает
	if err := os.WriteFile(rr.passwdPath, []byte("root:x:0:0:root:/root:/bin/sh\nsshd:x:100:100:sshd:/opt/etc/ssh:/bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rr.fwPasswdPath, []byte("root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:admin:/mnt/...:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rr.groupPath, []byte("root:x:0:\nsshd:x:100:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return rr
}

func (rr *revRouter) read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func (rr *revRouter) write(p, content string, mode os.FileMode) {
	rr.t.Helper()
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		rr.t.Fatal(err)
	}
}

func (rr *revRouter) event(e string) { rr.events = append(rr.events, e) }

func (rr *revRouter) passwdKgateLine() string {
	for _, l := range strings.Split(rr.read(rr.passwdPath), "\n") {
		if strings.HasPrefix(l, KgateUserName+":") {
			return l
		}
	}
	return ""
}

// hook — диспетчер скриптов ревизии по маркерам; нераспознанное — false
// (проваливается в базовую simExec-семантику C1).
func (rr *revRouter) hook(cmd string) (string, int, bool) {
	switch {
	case strings.Contains(cmd, "acct:done"):
		return rr.emulateAccount()
	case strings.Contains(cmd, "ip -4 addr show"):
		// LAN-проба resolveLanAddress: canned-адрес br0 (или пусто = нет LAN)
		return rr.lanAddr + "\n", 0, true
	case strings.Contains(cmd, "chan:prereq-ok"):
		rr.event("chan-prereq")
		return "chan:prereq-ok", 0, true
	case strings.Contains(cmd, "KGCFGEOF"):
		return rr.emulateWrite(cmd)
	case strings.Contains(cmd, "chan:config-updated"):
		return rr.emulateCommit()
	case strings.Contains(cmd, "chan:ERR-notlistening"):
		return rr.emulateStart()
	case strings.Contains(cmd, "chan:notlistening"):
		if rr.listening {
			return "chan:listening", 0, true
		}
		return "chan:notlistening", 0, true
	case strings.Contains(cmd, "key:installed"):
		return rr.emulateKey(cmd)
	case strings.Contains(cmd, "restore:keys"):
		return rr.emulateRestore()
	case strings.Contains(cmd, "u9:opt="):
		return rr.emulateU9()
	}
	return "", 0, false
}

// emulateAccount — семантика kgateAccountScript: born-locked create /
// present-locked / own-line relock; владельческие строки passwd/group
// не трогаются; home/спул 0700, логи 0750 (права — в tmp-мире).
func (rr *revRouter) emulateAccount() (string, int, bool) {
	rr.event("acct")
	pw := rr.read(rr.passwdPath)
	var kept []string
	existing := ""
	for _, l := range strings.Split(pw, "\n") {
		if strings.HasPrefix(l, KgateUserName+":") {
			existing = l
			continue
		}
		kept = append(kept, l)
	}
	var out string
	if existing != "" {
		fields := strings.Split(existing, ":")
		if strings.HasPrefix(fields[1], kgateBornLock) {
			out = "acct:present-locked"
		} else {
			fields[1] = kgateBornLock
			kept = append(kept, strings.Join(fields, ":"))
			rr.write(rr.passwdPath, strings.Join(kept, "\n"), 0o644)
			out = "acct:relocked"
		}
	} else {
		uid := ""
		taken := map[string]bool{}
		for _, l := range strings.Split(pw, "\n") {
			f := strings.Split(l, ":")
			if len(f) > 2 {
				taken[f[2]] = true
			}
		}
		for u := 1000; u <= 1500; u++ {
			if !taken[fmt.Sprint(u)] {
				uid = fmt.Sprint(u)
				break
			}
		}
		if uid == "" {
			return "acct:ERR-nofree-uid", 7, true
		}
		if !strings.Contains(rr.read(rr.groupPath), KgateUserName+":") {
			g := rr.read(rr.groupPath)
			rr.write(rr.groupPath, g+fmt.Sprintf("%s:x:%s:\n", KgateUserName, uid), 0o644)
		}
		kept = append(kept, kgatePasswdLine(uid))
		rr.write(rr.passwdPath, strings.Join(kept, "\n"), 0o644)
		out = "acct:created:" + uid
	}
	// расщепление владения: home/спул 0700 (tmp-мир), логи 0750
	for _, d := range []string{"home", "spool"} {
		p := filepath.Join(rr.dir, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			rr.t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			rr.t.Fatal(err)
		}
	}
	logs := filepath.Join(rr.dir, "logs")
	if err := os.MkdirAll(logs, 0o750); err != nil {
		rr.t.Fatal(err)
	}
	if err := os.Chmod(logs, 0o750); err != nil {
		rr.t.Fatal(err)
	}
	return out + "\nacct:done", 0, true
}

// heredocContent — содержимое heredoc между маркерами (<<'MARK'\n ... \nMARK).
func heredocContent(cmd, marker string) string {
	needle := "<<'" + marker + "'\n"
	start := strings.Index(cmd, needle)
	if start < 0 {
		return ""
	}
	start += len(needle)
	end := strings.Index(cmd[start:], "\n"+marker+"\n")
	if end < 0 {
		return ""
	}
	return cmd[start : start+end+1]
}

// emulateWrite — фаза записи .new: контент парсится из heredoc и держится
// до commit (эмуляция mv-семантики следующим скриптом).
func (rr *revRouter) emulateWrite(cmd string) (string, int, bool) {
	rr.pendingCfg = heredocContent(cmd, "KGCFGEOF")
	rr.pendingInit = heredocContent(cmd, "KGINITEOF")
	if rr.pendingCfg == "" || rr.pendingInit == "" {
		return "chan:ERR-write-parse", 7, true
	}
	return "chan:written", 0, true
}

// emulateCommit — семантика kgateChannelCommitScript: md5-сравнение
// (строковое в эмуляции), бэкап ПЕРЕД записью, mv .new → live.
func (rr *revRouter) emulateCommit() (string, int, bool) {
	var b strings.Builder
	if rr.pendingCfg != rr.read(rr.cfgPath) {
		if cur := rr.read(rr.cfgPath); cur != "" {
			rr.write(rr.cfgBakPath, cur, 0o600)
		}
		rr.write(rr.cfgPath, rr.pendingCfg, 0o600)
		b.WriteString("chan:config-updated\n")
	} else {
		b.WriteString("chan:config-same\n")
	}
	rr.pendingCfg = ""
	if rr.pendingInit != rr.read(rr.iniPath) {
		if cur := rr.read(rr.iniPath); cur != "" {
			rr.write(rr.iniPath+".bak", cur, 0o755)
		}
		rr.write(rr.iniPath, rr.pendingInit, 0o755)
		b.WriteString("chan:init-updated\n")
	} else {
		b.WriteString("chan:init-same\n")
	}
	rr.pendingInit = ""
	b.WriteString("chan:changed=0\n")
	return b.String(), 0, true
}

// emulateStart — kill собственного pid + старт: канал начинает слушать.
func (rr *revRouter) emulateStart() (string, int, bool) {
	rr.event("chan-start")
	rr.listening = true
	return "chan:listening", 0, true
}

// emulateKey — семантика kgateKeyInstallScript: exact-line idемпотентность
// ("present" = ноль изменений), бэкап непустого прошлого содержимого,
// каноническая перезапись одной маркерной строкой (У3-расщепление:
// kgate-файл монопольно kgate-управляем). Файл РЕАЛЬНЫЙ — его читает
// pubkey-колбэк kgate-сима (authorizedFile).
func (rr *revRouter) emulateKey(cmd string) (string, int, bool) {
	rr.event("key")
	mLine := reQF.FindStringSubmatch(cmd)
	if mLine == nil {
		return "key:ERR-parse", 7, true
	}
	line := unshellQuote(mLine[1])
	cur := rr.read(rr.keysPath)
	if lineAlreadyPresent(cur, line) {
		return "key:present", 0, true
	}
	if cur != "" {
		rr.write(rr.keysBakPath, cur, 0o600)
	}
	rr.write(rr.keysPath, line+"\n", 0o600)
	return "key:installed", 0, true
}

// emulateRestore — семантика kgateScopeRestoreScript: только kgate-скоп
// (.bak → live), рестарт канала.
func (rr *revRouter) emulateRestore() (string, int, bool) {
	var b strings.Builder
	if bak := rr.read(rr.keysBakPath); bak != "" {
		rr.write(rr.keysPath, bak, 0o600)
		b.WriteString("restore:keys\n")
	}
	if bak := rr.read(rr.cfgBakPath); bak != "" {
		rr.write(rr.cfgPath, bak, 0o600)
		b.WriteString("restore:config\n")
	}
	rr.listening = true
	b.WriteString("restore:restarted")
	return b.String(), 0, true
}

// emulateU9 — семантика kgateU9ProbeScript: счётчики строк kgate в обоих
// мирах + поле пароля.
func (rr *revRouter) emulateU9() (string, int, bool) {
	rr.event("u9")
	count := func(content string) int {
		n := 0
		for _, l := range strings.Split(content, "\n") {
			if strings.HasPrefix(l, KgateUserName+":") {
				n++
			}
		}
		return n
	}
	field := ""
	if l := rr.passwdKgateLine(); l != "" {
		field = strings.Split(l, ":")[1]
	}
	return fmt.Sprintf("u9:opt=%d fw=%d field=%s", count(rr.read(rr.passwdPath)), count(rr.read(rr.fwPasswdPath)), field), 0, true
}

// ---- фикстуры ----

// revisionSims — пара симов: root-канал (:222, C1-путь) + kgate-канал
// (:2222, ревизия). kgate-сим читает authorized-стейт из РЕАЛЬНОГО файла
// ключей revRouter (end-to-end: скрипт пишет — сим авторизует).
func revisionSims(t *testing.T, rr *revRouter, password string) (root *sshSim, kgate *sshSim) {
	t.Helper()
	root = newSSHSim(t, password, true)
	kgate = newSSHSim(t, password, true) // пароль пробы ≠ пароль сима → отвергается
	kgate.authorizedFile = rr.keysPath
	oldPort := kgateChannelPort
	kgateChannelPort = kgate.port()
	t.Cleanup(func() { kgateChannelPort = oldPort })
	return root, kgate
}

// revisionRunSetup — полный RunSetup router-пути против симов. routerKitDir
// изолируется (синтез-ключ и конфиг не идут в реальный /opt/etc/kgate
// дев-машины); владельческая строка authorized сеется отдельно — bootstrap
// C1 дописывает СВОЮ маркерную строку поверх (Д2 append-only).
func revisionRunSetup(t *testing.T, root, kgate *sshSim, rr *revRouter, cfgPath string) (string, error) {
	t.Helper()
	oldKit := routerKitDir
	routerKitDir = filepath.Join(rr.dir, "kit")
	t.Cleanup(func() { routerKitDir = oldKit })
	root.mu.Lock()
	// сид владельческой строки — ТОЛЬКО на первом прогоне (повторный вызов
	// имитирует recovery: состояние роутера живо, включая маркерную строку
	// первого bootstrap'а — её затирание сломало бы контракт «пароль не
	// запрашивается при живом key-auth»)
	if !strings.Contains(root.authorized, "AAAAOWNERPLACEHOLDER") {
		root.authorized = "ssh-rsa AAAAOWNERPLACEHOLDER owner@laptop\n"
	}
	root.mu.Unlock()
	ping := false
	deployed := 0
	var buf strings.Builder
	o := SetupOptions{
		PathOverride:  "router",
		Host:          "127.0.0.1",
		SSHPort:       root.port(),
		ConfigPath:    cfgPath,
		PasswordFn:    stubPassword("sim-pass"),
		ExistsFn:      func(string) bool { return false },
		PromptConfirm: autoConfirm(),
		DeployFn: func(c *model.Config, after func(stage string) error) error {
			deployed++
			rr.event("deploy")
			ping = true
			return after("files")
		},
		PingFn: func(c *model.Config) bool { return ping },
		Out:    &buf,
	}
	_ = kgate
	if err := RunSetup(o); err != nil {
		return buf.String(), fmt.Errorf("прогон %d: %w", deployed+1, err)
	}
	return buf.String(), nil
}

// ---- 1. учётка born-locked ----

// TestRevisionAccountBornLocked — создание с полем «!» (пароля нет NEVER),
// append-only (владельческие строки passwd/group живы), idемпотентность
// (повтор = ноль байт изменений), own-line relock при дрейфе, UID-скачивание
// занятых, структурные якоря скрипта (grep-гард, append, chown-расщепление).
func TestRevisionAccountBornLocked(t *testing.T) {
	rr := newRevRouter(t)

	// (a) свежее создание
	out, code, handled := rr.emulateAccount()
	if !handled || code != 0 || !strings.Contains(out, "acct:created:1000") {
		t.Fatalf("создание: out=%q code=%d handled=%v", out, code, handled)
	}
	line := rr.passwdKgateLine()
	if line != kgatePasswdLine("1000") {
		t.Fatalf("строка учётки не по канону:\n got: %s\nwant: %s", line, kgatePasswdLine("1000"))
	}
	if !strings.Contains(rr.read(rr.groupPath), "kgate:x:1000:") {
		t.Fatalf("группа не создана:\n%s", rr.read(rr.groupPath))
	}
	if !strings.Contains(rr.read(rr.passwdPath), "root:x:0:0") || !strings.Contains(rr.read(rr.passwdPath), "sshd:x:100:100") {
		t.Fatalf("владельческие строки passwd повреждены:\n%s", rr.read(rr.passwdPath))
	}
	if !strings.Contains(rr.read(rr.groupPath), "root:x:0:") {
		t.Fatalf("владельческая строка group повреждена:\n%s", rr.read(rr.groupPath))
	}

	// (b) идемпотентность: повтор = ноль изменений
	passwdBefore, groupBefore := rr.read(rr.passwdPath), rr.read(rr.groupPath)
	out, code, _ = rr.emulateAccount()
	if !strings.Contains(out, "acct:present-locked") || code != 0 {
		t.Fatalf("повтор обязан быть present-locked: out=%q code=%d", out, code)
	}
	if rr.read(rr.passwdPath) != passwdBefore || rr.read(rr.groupPath) != groupBefore {
		t.Fatal("повтор изменил passwd/group (идемпотентность сломана)")
	}

	// (c) дрейф: замок снят (задан пароль) → own-line relock
	pw := rr.read(rr.passwdPath)
	locked := rr.passwdKgateLine()
	unlocked := strings.Replace(locked, "kgate:!:", "kgate:$1$salthash:", 1)
	rr.write(rr.passwdPath, strings.Replace(pw, locked, unlocked, 1), 0o644)
	out, code, _ = rr.emulateAccount()
	if !strings.Contains(out, "acct:relocked") || code != 0 {
		t.Fatalf("дрейф обязан relock-нуться: out=%q code=%d", out, code)
	}
	if rr.passwdKgateLine() != locked {
		t.Fatalf("после relock строка не канон: %s", rr.passwdKgateLine())
	}
	if !strings.Contains(rr.read(rr.passwdPath), "root:x:0:0") {
		t.Fatal("relock затронул чужие строки")
	}

	// (d) UID 1000 занят владельцем → 1001
	rr2 := newRevRouter(t)
	rr2.write(rr2.passwdPath, rr2.read(rr2.passwdPath)+"busy:x:1000:1000:busy:/opt/home/busy:/bin/false\n", 0o644)
	out, _, _ = rr2.emulateAccount()
	if !strings.Contains(out, "acct:created:1001") {
		t.Fatalf("UID должен скачать занятый 1000 → 1001: %q", out)
	}

	// (e) структурные якоря скрипта: grep-гард (append-only), /bin/false,
	// поле «!», расщепление владения, НЕ busybox adduser
	script := kgateAccountScript()
	for _, want := range []string{
		`grep -q '^kgate:'`, ">> \"$p\"", "seq 1000", kgateBornLock,
		"/bin/false", "chown -R kgate:kgate", "chmod 700", "chgrp -R kgate", "chmod 750",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("скрипт учётки без якоря %q", want)
		}
	}
	if strings.Contains(script, "adduser") {
		t.Error("скрипт учётки недолжен звать busybox adduser (протокол прямой записи)")
	}
}

// ---- 2. канал :2222 — конфиг, LAN-bind, скрипты ----

// TestRevisionChannelConfig — форма конфига (пароль запрещён дважды:
// PasswordAuthentication no + KbdInteractive no; только kgate; свой
// AuthorizedKeysFile; internal-sftp; LAN-bind; root-логин запрещён),
// init-скрипт, commit-дисциплина (бэкап перед записью), start бьёт только
// СВОЙ pid.
func TestRevisionChannelConfig(t *testing.T) {
	cfg := renderKgateSSHDConfig("192.168.1.1")
	for _, want := range []string{
		"Port 2222",
		"ListenAddress 192.168.1.1", // LAN-bind
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin no",
		"AllowUsers kgate",
		"AuthorizedKeysFile " + kgateKeysFile,
		"Subsystem sftp internal-sftp",
		"PidFile " + kgatePidFile,
		"HostKey /opt/etc/ssh/ssh_host_ed25519_key",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("конфиг канала без %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "PasswordAuthentication yes") {
		t.Error("конфиг канала включает пароль-аут — двойной пояс пробит")
	}
	// если кто-то переоткроет пароль конфигом, запертое поле passwd всё
	// равно держит — но конфиг обязан быть строгим по умолчанию (ревизия)
	init := renderKgateInitScript()
	for _, want := range []string{"sshd -f", kgateSSHDConfigPath, kgatePidFile, "start)", "stop)"} {
		if !strings.Contains(init, want) {
			t.Errorf("init-скрипт без %q:\n%s", want, init)
		}
	}
	commit := kgateChannelCommitScript()
	if strings.Index(commit, "cp -f") > strings.Index(commit, "mv -f") {
		t.Error("commit: бэкап обязан идти ДО mv (kgate-скоп recovery-семантика)")
	}
	if !strings.Contains(commit, "md5sum") {
		t.Error("commit: сравнение md5sum (cmp может отсутствовать — прецедент filesUntarScript)")
	}
	start := kgateChannelStartScript()
	if !strings.Contains(start, kgatePidFile) || strings.Contains(start, "killall") {
		t.Error("start обязан убивать только СВОЙ инстанс по pid-файлу")
	}
	// heredoc-запись отдаёт оба .new
	wr := kgateChannelWriteScript("CFG-BODY\n", "INIT-BODY\n")
	if got := heredocContent(wr, "KGCFGEOF"); got != "CFG-BODY\n" {
		t.Errorf("heredoc конфига потерял байты: %q", got)
	}
	if got := heredocContent(wr, "KGINITEOF"); got != "INIT-BODY\n" {
		t.Errorf("heredoc init потерял байты: %q", got)
	}
}

// ---- 3. bootstrap-порядок ревизии ----

// TestRevisionBootstrapOrder — порядок ревизии: учётка → канал → ключ →
// verify :2222 свежим dial → У9 → и только потом конфиг/deploy; ключ kgate
// на :2222 верифицирован ДО вызова deploy; владельческая строка authorized
// жива на протяжении всего прогона.
func TestRevisionBootstrapOrder(t *testing.T) {
	home := testHomeEnv(t)
	_ = home
	rr := newRevRouter(t)
	root, kgate := revisionSims(t, rr, "sim-pass")
	root.execHook = rr.hook
	oldFw := firmwareSSHPort
	firmwareSSHPort = root.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })

	cfgPath := filepath.Join(rr.dir, "kgate.yaml")
	out, err := revisionRunSetup(t, root, kgate, rr, cfgPath)
	if err != nil {
		t.Fatalf("RunSetup router: %v\nжурнал:\n%s", err, out)
	}
	// порядок фаз
	want := []string{"acct", "chan-prereq", "key", "u9", "deploy"}
	pos := -1
	for _, w := range want {
		found := -1
		for i, e := range rr.events {
			if e == w {
				found = i
				break
			}
		}
		if found < 0 {
			t.Fatalf("событие %q не записано: %v", w, rr.events)
		}
		if found <= pos {
			t.Fatalf("порядок фаз нарушен: %v (ожидается %v)", rr.events, want)
		}
		pos = found
	}
	// verify :2222 ДО deploy: к моменту deploy ключ уже авторизовался симом
	kgate.mu.Lock()
	atDeploy := kgate.pubkeyAttempts
	kgate.mu.Unlock()
	if atDeploy == 0 {
		t.Fatal("verify :2222 не выполнился до deploy (анти-lockout ревизии)")
	}
	// журнал несёт ревизионные шаги и стражи
	for _, want := range []string{revStepAccount, revStepChannel, revStepKey, revStepU9, "страж 4 пунктов"} {
		if !strings.Contains(out, want) {
			t.Errorf("журнал без %q:\n%s", want, out)
		}
	}
	// учётка: born-locked, владельческие строки passwd живы
	if !strings.HasPrefix(rr.passwdKgateLine(), "kgate:!:") || !strings.HasSuffix(rr.passwdKgateLine(), ":/bin/false") {
		t.Fatalf("учётка не born-locked: %s", rr.passwdKgateLine())
	}
	if !strings.Contains(rr.read(rr.passwdPath), "root:x:0:0") {
		t.Fatal("владельческий root в passwd повреждён")
	}
	// канал сконфигурирован и стартовал
	if !rr.listening {
		t.Fatal("канал :2222 не слушает после setup")
	}
	if !strings.Contains(rr.read(rr.cfgPath), "PasswordAuthentication no") {
		t.Fatalf("конфиг канала не на месте:\n%s", rr.read(rr.cfgPath))
	}
	// ключ учётки: файл root-owned 0600 с маркерной строкой
	keys := rr.read(rr.keysPath)
	if !strings.Contains(keys, "kgate-managed") {
		t.Fatalf("kgate_authorized_keys пуст:\n%s", keys)
	}
	if st, serr := os.Stat(rr.keysPath); serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ключи канала не 0600: %v %v", st, serr)
	}
	// владелец authorized (root-канал) не тронут ревизией
	if !strings.Contains(root.snapshotAuthorized(), "AAAAOWNERPLACEHOLDER") {
		t.Fatal("владельческая строка authorized затёрта")
	}
}

// ---- 4. страж 4 пунктов — все ветки ----

// TestGuardRevisionFourPoints — здоровый страж зелёный; каждая из 4 точек
// отдельно ломается → страж падает с именованной причиной.
func TestGuardRevisionFourPoints(t *testing.T) {
	home := testHomeEnv(t)
	_ = home
	rr := newRevRouter(t)
	root, kgate := revisionSims(t, rr, "sim-pass")
	oldFw := firmwareSSHPort
	firmwareSSHPort = root.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })

	keyPath := filepath.Join(rr.dir, "client_id_ed25519")
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// kgate-ключ на месте (реальный файл — читается симом)
	rr.write(rr.keysPath, markedAuthorizedLine(signer, true)+"\n", 0o600)
	root.mu.Lock()
	root.authorized = pubMaterial(signer) + " kgate-managed\n"
	root.mu.Unlock()

	build := func() (*setupRun, *strings.Builder) {
		var buf strings.Builder
		guardName := "страж"
		s := &setupRun{
			out:       &buf,
			j:         newJournal(&buf, guardName),
			cfg:       clientCfg(keyPath, root.port()),
			knownPath: filepath.Join(home, ".ssh", "known_hosts"),
			signer:    signer,
			path:      "router",
			verified:  true,
		}
		return s, &buf
	}

	// здоровый: все 4 пункта зелёные
	s, buf := build()
	if err := s.stepGuardRevision("тест", revPhaseKey); err != nil {
		t.Fatalf("здоровый страж упал: %v\n%s", err, buf.String())
	}
	// фазы ниже key: пункты ключа неприменимы, остальные работают
	s, _ = build()
	if err := s.stepGuardRevision("тест", revPhaseAccount); err != nil {
		t.Fatalf("фаза account (без пункта ключа) обязана проходить: %v", err)
	}

	// (1) ключ kgate мёртв (authorized пуст)
	rr.write(rr.keysPath, "", 0o600)
	s, buf = build()
	if err := s.stepGuardRevision("тест", revPhaseKey); err == nil {
		t.Fatal("страж обязан падать на мёртвом kgate-ключе")
	} else if !strings.Contains(err.Error(), "key-auth kgate мёртв") {
		t.Fatalf("не та причина: %v", err)
	}
	rr.write(rr.keysPath, markedAuthorizedLine(signer, true)+"\n", 0o600)

	// (2) пароль kgate ПРИНЯТ (второй пояс пробит)
	oldPw := kgate.password
	kgate.password = kgateProbePassword
	s, buf = build()
	if err := s.stepGuardRevision("тест", revPhaseKey); err == nil {
		t.Fatal("страж обязан падать, когда пароль kgate принят")
	} else if !strings.Contains(err.Error(), "born-lock нарушен") {
		t.Fatalf("не та причина: %v (%s)", err, buf.String())
	}
	kgate.password = oldPw

	// (3) root-канал :222 мёртв
	deadRoot := closedPort(t)
	s, buf = build()
	s.cfg = clientCfg(keyPath, deadRoot)
	if err := s.stepGuardRevision("тест", revPhaseKey); err == nil {
		t.Fatal("страж обязан падать на мёртвом root-канале")
	} else if !strings.Contains(err.Error(), "root-канал мёртв") {
		t.Fatalf("не та причина: %v", err)
	}
	s.cfg = clientCfg(keyPath, root.port())

	// (4) firmware :22 молчит (recovery-дверь недоступна)
	oldFw2 := firmwareSSHPort
	firmwareSSHPort = closedPort(t)
	s, buf = build()
	if err := s.stepGuardRevision("тест", revPhaseKey); err == nil {
		t.Fatal("страж обязан падать на молчащем firmware :22")
	} else if !strings.Contains(err.Error(), "recovery-дверь") {
		t.Fatalf("не та причина: %v", err)
	}
	firmwareSSHPort = oldFw2
}

// ---- 5. У9: эмпирическая проба passwd-мира ----

// TestU9PasswdWorldProbe — проба ловит: два passwd-мира, снятый замок,
// отсутствующую учётку, принятый пароль; здоровый случай доказывает мир.
func TestU9PasswdWorldProbe(t *testing.T) {
	home := testHomeEnv(t)
	_ = home
	rr := newRevRouter(t)
	root, kgate := revisionSims(t, rr, "sim-pass")

	keyPath := filepath.Join(rr.dir, "client_id_ed25519")
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	rr.write(rr.keysPath, markedAuthorizedLine(signer, true)+"\n", 0o600)
	root.mu.Lock()
	root.authorized = pubMaterial(signer) + " kgate-managed\n"
	root.mu.Unlock()
	rr.write(rr.passwdPath, rr.read(rr.passwdPath)+kgatePasswdLine("1000")+"\n", 0o644)

	known := filepath.Join(home, ".ssh", "known_hosts")
	run := func(script string) (string, error) {
		if out, code, handled := rr.hook(script); handled {
			if code != 0 {
				return out, fmt.Errorf("rc=%d: %s", code, out)
			}
			return out, nil
		}
		return "", fmt.Errorf("unexpected run: %s", script)
	}

	// здоровый мир: opt=1 fw=0 поле «!», ключ жив, пароль отвергнут
	note, err := probeKgatePasswdWorld(run, "127.0.0.1", known)
	if err != nil {
		t.Fatalf("здоровый У9 обязан проходить: %v", err)
	}
	if !strings.Contains(note, "один passwd-мир доказан") {
		t.Fatalf("вердикт без формулы мира: %s", note)
	}

	// (a) второй passwd-мир (kgate и в firmware /etc/passwd)
	rr.write(rr.fwPasswdPath, rr.read(rr.fwPasswdPath)+kgatePasswdLine("0")+"\n", 0o644)
	_, err = probeKgatePasswdWorld(run, "127.0.0.1", known)
	if err == nil || !strings.Contains(err.Error(), "ВТОРОЙ passwd-мир") {
		t.Fatalf("два мира обязаны ловиться: %v", err)
	}
	rr.write(rr.fwPasswdPath, "root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:admin:/mnt/...:/bin/sh\n", 0o644)

	// (b) замок снят
	locked := rr.passwdKgateLine()
	rr.write(rr.passwdPath, strings.Replace(rr.read(rr.passwdPath), locked, strings.Replace(locked, "kgate:!:", "kgate:$1$x:", 1), 1), 0o644)
	_, err = probeKgatePasswdWorld(run, "127.0.0.1", known)
	if err == nil || !strings.Contains(err.Error(), "не заперто") {
		t.Fatalf("снятый замок обязан ловиться: %v", err)
	}
	rr.write(rr.passwdPath, strings.Replace(rr.read(rr.passwdPath), rr.passwdKgateLine(), locked, 1), 0o644)

	// (c) учётки нет
	rr.write(rr.passwdPath, "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:100:sshd:/opt/etc/ssh:/bin/false\n", 0o644)
	_, err = probeKgatePasswdWorld(run, "127.0.0.1", known)
	if err == nil || !strings.Contains(err.Error(), "строк kgate") {
		t.Fatalf("отсутствие учётки обязано ловиться: %v", err)
	}
	rr.write(rr.passwdPath, rr.read(rr.passwdPath)+kgatePasswdLine("1000")+"\n", 0o644)

	// (d) пароль принят (демон не видит запертого поля — мир не тот)
	oldPw := kgate.password
	kgate.password = kgateProbePassword
	_, err = probeKgatePasswdWorld(run, "127.0.0.1", known)
	if err == nil || !strings.Contains(err.Error(), "ПРИНЯТ") {
		t.Fatalf("принятый пароль обязан ловиться: %v", err)
	}
	kgate.password = oldPw
}

// ---- 6. recovery: повторный setup = только kgate-скоп ----

// TestRevisionRecoveryKgateScopeOnly — повторный setup восстанавливает
// ТОЛЬКО kgate-скоп (ключи канала + конфиг :2222, бэкап перед записью +
// verify свежим dial); владельческие authorized/строки passwd —
// байт-в-байт нетронуты; пароль при живом root-ключе не запрашивается.
func TestRevisionRecoveryKgateScopeOnly(t *testing.T) {
	home := testHomeEnv(t)
	_ = home
	rr := newRevRouter(t)
	root, kgate := revisionSims(t, rr, "sim-pass")
	root.execHook = rr.hook
	oldFw := firmwareSSHPort
	firmwareSSHPort = root.port()
	t.Cleanup(func() { firmwareSSHPort = oldFw })

	cfgPath := filepath.Join(rr.dir, "kgate.yaml")
	if out, err := revisionRunSetup(t, root, kgate, rr, cfgPath); err != nil {
		t.Fatalf("первый прогон: %v\n%s", err, out)
	}
	ownerAfterFirst := root.snapshotAuthorized()
	passwdAfterFirst := rr.read(rr.passwdPath)
	keysAfterFirst := rr.read(rr.keysPath)
	rootAttempts := func() int { root.mu.Lock(); defer root.mu.Unlock(); return root.passwordAttempts }
	p1 := rootAttempts()

	// ДРЕЙФ: kgate-скоп повреждён (в ключах протухшая чужая строка, конфиг
	// снесён) — а владельческое живо. Повторный setup обязан восстановить
	// ТОЛЬКО kgate-скоп, забэкапив непустое прошлое содержимое перед записью.
	rr.write(rr.keysPath, "ssh-rsa AAAASTALEPLACEHOLDER stale@old\n", 0o600)
	rr.write(rr.cfgPath, "", 0o600) // конфиг снесён оператором/поломкой
	// .bak первого прогона для конфига: создан при первом коммите? На первом
	// прогоне live-конфиг не существовал → bak нет; восстановление идёт
	// перезаписью из рендера (append-семантика ревизии), не из bak.

	if out, err := revisionRunSetup(t, root, kgate, rr, cfgPath); err != nil {
		t.Fatalf("recovery-прогон: %v\n%s", err, out)
	}
	// kgate-скоп восстановлен
	if got := rr.read(rr.keysPath); !strings.Contains(got, "kgate-managed") {
		t.Fatalf("ключи канала не восстановлены: %q", got)
	}
	if got := rr.read(rr.cfgPath); !strings.Contains(got, "PasswordAuthentication no") {
		t.Fatalf("конфиг канала не восстановлен: %q", got)
	}
	// verify свежим dial: kgate-сим авторизует восстановленный ключ
	kgate.mu.Lock()
	kgateAttempts := kgate.pubkeyAttempts
	kgate.mu.Unlock()
	if kgateAttempts == 0 {
		t.Fatal("после recovery не было живого verify :2222")
	}
	// владельческое байт-в-байт нетронуто
	if got := root.snapshotAuthorized(); got != ownerAfterFirst {
		t.Fatalf("владельческий authorized изменился:\nбыло:\n%s\nстало:\n%s", ownerAfterFirst, got)
	}
	if got := rr.read(rr.passwdPath); got != passwdAfterFirst {
		t.Fatalf("passwd изменился при recovery:\nбыло:\n%s\nстало:\n%s", passwdAfterFirst, got)
	}
	if got := rr.read(rr.keysPath); got != keysAfterFirst {
		t.Fatalf("ключи канала отличаются от эталона первой установки:\nбыло:\n%s\nстало:\n%s", keysAfterFirst, got)
	}
	// пароль при живом root-ключе НЕ запрашивался ни разу во втором прогоне
	if got := rootAttempts(); got != p1 {
		t.Fatalf("recovery запросил пароль (%d → %d) — root key-auth был жив", p1, got)
	}
	// бэкап ключей создан перед записью (recovery-семантика kgate-скопа)
	if bak := rr.read(rr.keysBakPath); !strings.Contains(bak, "AAAASTALEPLACEHOLDER") {
		t.Fatalf("бэкап kgate_authorized_keys не содержит прошлое содержимое: %q", bak)
	}
}

// ---- чистые парсеры ----

func TestParseAccountVerdictAndU9(t *testing.T) {
	note, err := parseAccountVerdict("acct:created:1000\nacct:done\n")
	if err != nil || !strings.Contains(note, "born-locked") {
		t.Fatalf("created: %q %v", note, err)
	}
	note, err = parseAccountVerdict("acct:present-locked\nacct:done\n")
	if err != nil || !strings.Contains(note, "ноль изменений") {
		t.Fatalf("present: %q %v", note, err)
	}
	note, err = parseAccountVerdict("acct:relocked\nacct:done\n")
	if err != nil || !strings.Contains(note, "ДРЕЙФ") {
		t.Fatalf("relock: %q %v", note, err)
	}
	if _, err = parseAccountVerdict("acct:ERR-nofree-uid\n"); err == nil {
		t.Fatal("ERR-вердикт обязан быть ошибкой")
	}
	if _, err = parseAccountVerdict("ничего"); err == nil {
		t.Fatal("молчание скрипта обязано быть ошибкой")
	}
	f, err := parseU9Facts("u9:opt=1 fw=0 field=!\n")
	if err != nil || f.optWorld != "1" || f.fwWorld != "0" || f.field != "!" {
		t.Fatalf("parseU9: %+v %v", f, err)
	}
	if _, err = parseU9Facts("мусор"); err == nil {
		t.Fatal("мусор обязан быть ошибкой У9")
	}
}
