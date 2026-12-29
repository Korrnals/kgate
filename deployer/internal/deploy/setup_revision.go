// setup_revision.go — РЕВИЗИЯ ADR-0004 (C1b, архком-ревизия 26.12 под
// доктрину владельца, утверждена владельцем: фазировка A + порт 2222) —
// дельта поверх C1-ядра setup.go.
//
// ЧТО ДОБАВЛЯЕТ РЕВИЗИЯ (аддендум ADR-0004, vesma b449b583/e96db817):
//
//	учётка kgate born-locked → канал учётки :2222 → ключ учётки →
//	verify :2222 свежим dial (ДО дальнейших мутаций) → У9-проба
//	passwd-мира → страж 4 пунктов после каждой мутирующей фазы.
//
// Учётка = SSH-логин КЛИЕНТА (демон остаётся root): прямая append-only
// запись в /opt/etc/passwd с полем пароля «!» — ЗАПЕРТО ПРИ СОЗДАНИИ,
// пароля не существует никогда (окна disable-after нет by construction;
// busybox adduser сознательно не используется — он ведёт свой мир
// теней/промптов). Канал учётки — выделенный openssh-server инстанс :2222:
// конфиг-запрет пароля + запертое поле = ДВОЙНОЙ ПОЯС; свой
// AuthorizedKeysFile (root-owned) = атомарная ротация одним файлом (C2);
// LAN-bind; Subsystem sftp internal-sftp (канал учётки = bootstrap/sftp).
//
// РАСЩЕПЛЕНИЕ ВЛАДЕНИЯ: учётке — только спул/логи (kgate-читаемые
// каталоги); конфиги/ключи — root-owned 0600 (бинарь/init-скрипт —
// root-owned 0755: исполняемость — их функция; инвариант «kgate не пишет»
// соблюдён и там).
//
// У9 (новое условие ревизии): один passwd-мир — эмпирическая верификация,
// не допущение: учётка обязана существовать ТОЛЬКО в /opt/etc/passwd,
// key-auth на :2222 обязан работать и пароль обязан отвергаться — вместе
// это доказывает, что выбранный демон консультирует мир Entware с
// запертым полем. Doctor-ассерт тройки «учётка есть, пароль заперт, ключ
// на месте» — в client/doctor.go (дрейф → подсказка recovery).
//
// RECOVERY: повторный setup с админской учёткой восстанавливает ТОЛЬКО
// kgate-скоп файлы (kgate_authorized_keys, конфиг :2222 — бэкап перед
// записью + verify свежим dial). Владельческие authorized_keys и
// firmware-строки функциями ревизии не читаются и не перезаписываются
// НИКОГДА (их ведут C1-шаги bootstrap со своими гаргами).
//
// НЕ В СРЕЗЕ: --rotate (нога C2 — атомарная замена kgate_authorized_keys);
// API-deploy ре-хост (v1.x); отключение пароль-аута админских каналов
// :22/:222 (recovery-дверь владельца не трогается).
package deploy

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kgate/internal/decl"
	"kgate/internal/model"
)

// ---- константы ревизии (поля роутера, мир Entware /opt/etc) ----

const (
	// KgateUserName — SSH-логин клиента; демон остаётся root (ревизия 26.12).
	// Значение — в едином доме контрактов шва F1 (internal/decl).
	KgateUserName = decl.KgateUserName
	// kgateHomeDir — домашний каталог учётки (sshd chdir-цель), 0700.
	kgateHomeDir = "/opt/home/kgate"
	// kgateSSHDConfigPath — конфиг выделенного openssh-инстанса :2222
	// (kgate-скоп: recovery восстанавливает его, владельческий
	// /opt/etc/ssh/sshd_config не трогается никогда). Значение — decl
	// (шов F1: тот же путь проверяет клиентский doctor У9).
	kgateSSHDConfigPath = decl.KgateSSHDConfigPath
	// kgateSSHDInitPath — init-скрипт автостарта канала (root-owned 0755:
	// исполняемость — его функция; kgate-запись всё равно невозможна).
	// Значение — decl (шов F1).
	kgateSSHDInitPath = decl.KgateSSHDInitPath
	// kgatePidFile — pid-файл выделенного инстанса (не путать с основным).
	kgatePidFile = "/opt/var/run/sshd_kgate.pid"
	// kgateSpoolDir / kgateLogDir — ЕДИНСТВЕННЫЕ kgate-владения
	// (расщепление владения ревизии): спул kgate-owned, логи root-owned
	// но kgate-группа-читаемые.
	kgateSpoolDir = "/opt/var/spool/kgate"
	kgateLogDir   = "/opt/var/log/kgate"
	// kgateBornLock — поле пароля born-locked учётки: «!» означает, что
	// пароля не существует (не «отключён позже» — не существовал никогда).
	kgateBornLock = "!"
	// kgateProbePassword — константный плейсхолдер для открытой проверки
	// «пароль отвергается»: не секрет (секрета не существует by
	// construction), поэтому accept-new на этой пробе допустим.
	kgateProbePassword = "kgate-born-locked-probe"
)

// KgateChannelArtifacts уехал в internal/decl швом F1 (ADR-0006 Phase 1):
// список признаков эпохального канала читает клиентский doctor У9 без
// импорта deploy; сами пути запинены здесь как алиасы decl-значений (см.
// константы выше и kgateKeysFile ниже).

// kgateChannelPort — порт выделенного канала учётки (утверждён владельцем
// 26.12). Переменная — шов тестов (прецедент firmwareSSHPort).
var kgateChannelPort = 2222

// kgateKeysFile — ключи канала учётки: ROOT-OWNED (расщепление владения:
// украденный клиентский ключ не может дописать/стереть файл — ротация
// дешевле, residual ревизии). Переменная — шов тестов SFTP-пути ротации C2
// (настоящий pkg/sftp в тестах пишет временный файл; прецедент
// kgateChannelPort/firmwareSSHPort). Каноническое значение — decl
// (KgateKeysFile, шов F1); ротация теста подменяет только эту var.
var kgateKeysFile = decl.KgateKeysFile

// ---- журнал-имена ревизионных шагов (план setup, router-путь) ----

const (
	revStepAccount = "учётка kgate: born-locked в /opt/etc/passwd (поле «!», пароля нет, /bin/false)"
	revStepChannel = "канал учётки: выделенный openssh :2222 (PasswordAuthentication no, AllowUsers kgate, LAN-bind)"
	revStepKey     = "ключ учётки → kgate_authorized_keys + verify :2222 свежим dial (до мутаций стека)"
	revStepU9      = "У9: эмпирическая проба passwd-мира (один мир) + страж 4 пунктов"
)

// revisionStepNames — шаги дельты ревизии в порядке фаз (возрастание
// необратимости: учётка → канал → ключ → верификации).
func revisionStepNames() []string {
	return []string{revStepAccount, revStepChannel, revStepKey, revStepU9}
}

// ---- учётка: born-locked, append-only, idемпотентность ----

// kgatePasswdLine — строка учётки в /opt/etc/passwd: поле пароля «!»
// (born-locked), shell /bin/false (канал = sftp; internal-sftp shell не
// требует), home /opt/home/kgate. uid==gid (системная пара, без прав на
// владельческие группы).
func kgatePasswdLine(uid string) string {
	return fmt.Sprintf("%s:%s:%s:%s:kgate sftp channel:%s:/bin/false",
		KgateUserName, kgateBornLock, uid, uid, kgateHomeDir)
}

// kgateAccountScript — прямая запись учётки (НЕ busybox adduser):
// append-only с grep-гардом, idемпотентность («present-locked» = ноль
// изменений), own-line re-lock при дрейфе (кто-то снял замок/задал пароль
// — единственная строка kgate переписывается, чужие не трогаются).
// UID/GID авто-выдел от 1000, детерминированно по состоянию passwd.
func kgateAccountScript() string {
	return fmt.Sprintf(`p=/opt/etc/passwd
g=/opt/etc/group
if grep -q '^%[1]s:' "$p" 2>/dev/null; then
  fld=$(grep '^%[1]s:' "$p" 2>/dev/null | head -n 1 | cut -d: -f2)
  case "$fld" in
    \!* ) echo "acct:present-locked" ;;
    * )
      sed -i 's/^%[1]s:[^:]*:/%[1]s:%[2]s:/' "$p" || { echo "acct:ERR-relock"; exit 7; }
      echo "acct:relocked" ;;
  esac
else
  uid=
  for u in $(seq 1000 1500); do
    grep -q "^[^:]*:[^:]*:$u:" "$p" 2>/dev/null || { uid=$u; break; }
  done
  [ -n "$uid" ] || { echo "acct:ERR-nofree-uid"; exit 7; }
  grep -q '^%[1]s:' "$g" 2>/dev/null || echo '%[1]s:x:'"$uid"':' >> "$g"
  echo '%[1]s:%[2]s:'"$uid"':'"$uid"':kgate sftp channel:%[3]s:/bin/false' >> "$p"
  echo "acct:created:$uid"
fi
mkdir -p %[3]s %[4]s %[5]s
# расщепление владения: учётке — только home/спул (его владение), логи —
# root-owned, но kgate-группа-читаемые (чтение логов клиентом)
chown -R %[1]s:%[1]s %[3]s %[4]s 2>/dev/null
chmod 700 %[3]s %[4]s
chgrp -R %[1]s %[5]s 2>/dev/null
chmod 750 %[5]s
echo "acct:done"
`, KgateUserName, kgateBornLock, kgateHomeDir, kgateSpoolDir, kgateLogDir)
}

// parseAccountVerdict — вердикт шага учётки из вывода скрипта.
func parseAccountVerdict(out string) (note string, err error) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "acct:present-locked":
			return "уже на месте (поле «!» — born-lock жив), ноль изменений", nil
		case l == "acct:relocked":
			return "ДРЕЙФ: поле пароля не было заперто — замок возвращён на СВОЕЙ строке (чужие не тронуты)", nil
		case strings.HasPrefix(l, "acct:created:"):
			return "создана born-locked (uid " + strings.TrimPrefix(l, "acct:created:") + ", поле «!»)", nil
		case strings.HasPrefix(l, "acct:ERR"):
			return "", fmt.Errorf("учётка: %s", strings.TrimPrefix(l, "acct:"))
		}
	}
	return "", fmt.Errorf("учётка: скрипт не отчитался (вывод: %q)", strings.TrimSpace(out))
}

// ---- канал учётки: выделенный openssh :2222 ----

// renderKgateSSHDConfig — конфиг выделенного инстанса. Двойной пояс:
// PasswordAuthentication no (конфиг-запрет) + запертое поле passwd.
// Свой AuthorizedKeysFile = атомарная ротация одним файлом (C2). LAN-bind
// обязателен (ревизия: привязка LAN-интерфейс). internal-sftp — канал
// учётки = bootstrap/sftp.
func renderKgateSSHDConfig(lanAddr string) string {
	return fmt.Sprintf(`# kgate dedicated ssh channel (ADR-0004 revision, owner-approved %d).
# Root-owned 0600, written by kgate setup. Double belt with the born-locked
# password field of the kgate account in /opt/etc/passwd: even if this file
# is tampered to re-enable passwords, the account has no password to type.
Port %d
ListenAddress %s
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowUsers %s
AuthorizedKeysFile %s
Subsystem sftp internal-sftp
AllowTcpForwarding no
AllowAgentForwarding no
PidFile %s
HostKey /opt/etc/ssh/ssh_host_ed25519_key
HostKey /opt/etc/ssh/ssh_host_rsa_key
`, kgateChannelPort, kgateChannelPort, lanAddr, KgateUserName, kgateKeysFile, kgatePidFile)
}

// renderKgateInitScript — автостарт канала при буте (root-owned 0755;
// root владелец, kgate не пишет — расщепление владения).
func renderKgateInitScript() string {
	return fmt.Sprintf(`#!/bin/sh
# kgate dedicated ssh channel (:%d) — started by kgate setup (ADR-0004
# revision). Root-owned; the kgate account has no write access here.
CONF=%s
PID=%s
case "$1" in
  start)
    [ -f "$PID" ] && kill "$(cat "$PID" 2>/dev/null)" 2>/dev/null
    rm -f "$PID"
    /opt/sbin/sshd -f "$CONF" ;;
  stop)
    [ -f "$PID" ] && kill "$(cat "$PID" 2>/dev/null)" 2>/dev/null
    rm -f "$PID" ;;
  restart)
    "$0" stop && "$0" start ;;
  *) echo "usage: $0 start|stop|restart"; exit 1 ;;
esac
`, kgateChannelPort, kgateSSHDConfigPath, kgatePidFile)
}

// kgateChannelWriteScript — фаза A2: запись .new-файлов (конфиг+init) через
// heredoc: содержимое — часть команды (один exec; upload-stdin не нужен).
func kgateChannelWriteScript(cfgText, initText string) string {
	return fmt.Sprintf(`cat > %[1]s.new <<'KGCFGEOF'
%[3]sKGCFGEOF
cat > %[2]s.new <<'KGINITEOF'
%[4]sKGINITEOF
echo "chan:written"
`, kgateSSHDConfigPath, kgateSSHDInitPath, cfgText, initText)
}

// kgateChannelPrereqScript — фаза A канала: openssh-server на месте
// (прецедент deploy opkg-стадии), host-ключи на месте, каталоги готовы.
func kgateChannelPrereqScript() string {
	return `test -x /opt/sbin/sshd || { opkg update >/dev/null 2>&1; opkg install openssh-server >/dev/null 2>&1; }
test -x /opt/sbin/sshd || { echo "chan:ERR-sshd-missing"; exit 7; }
if ! test -s /opt/etc/ssh/ssh_host_ed25519_key; then
  if command -v ssh-keygen >/dev/null 2>&1; then ssh-keygen -A >/dev/null 2>&1; else /opt/bin/ssh-keygen -A >/dev/null 2>&1; fi
fi
test -s /opt/etc/ssh/ssh_host_ed25519_key || { echo "chan:ERR-hostkey"; exit 7; }
mkdir -p /opt/var/run /opt/var/log/kgate /opt/etc/init.d /opt/etc/kgate
echo "chan:prereq-ok"
`
}

// kgateChannelCommitScript — фаза B: бэкап ПЕРЕД записью (kgate-скоп),
// md5-сравнение (cmp может отсутствовать — прецедент гварда
// filesUntarScript), запись только при отличии. Владельческие конфиги
// (/opt/etc/ssh/sshd_config, init-скрипты чужие) не читаются и не пишутся.
func kgateChannelCommitScript() string {
	return fmt.Sprintf(`c=%[1]s; n=%[1]s.new; i=%[2]s; ni=%[2]s.new
changed=0
if [ -s "$n" ]; then
  if md5sum < "$n" 2>/dev/null | cut -d' ' -f1 | grep -qxF "$(md5sum < "$c" 2>/dev/null | cut -d' ' -f1)" 2>/dev/null; then
    echo "chan:config-same"
  else
    test -s "$c" && cp -f "$c" "$c.bak"
    mv -f "$n" "$c"; chown root:root "$c" 2>/dev/null; chmod 600 "$c"
    echo "chan:config-updated"; changed=1
  fi
fi
rm -f "$n"
if [ -s "$ni" ]; then
  if md5sum < "$ni" 2>/dev/null | cut -d' ' -f1 | grep -qxF "$(md5sum < "$i" 2>/dev/null | cut -d' ' -f1)" 2>/dev/null; then
    echo "chan:init-same"
  else
    test -s "$i" && cp -f "$i" "$i.bak"
    mv -f "$ni" "$i"; chown root:root "$i" 2>/dev/null; chmod 755 "$i"
    echo "chan:init-updated"; changed=1
  fi
fi
rm -f "$ni"
echo "chan:changed=$changed"
`, kgateSSHDConfigPath, kgateSSHDInitPath)
}

// kgateChannelListenCheck — живой факт: слушает ли :2222.
func kgateChannelListenCheck() string {
	return fmt.Sprintf(`netstat -tln 2>/dev/null | grep -q ':%d ' && echo "chan:listening" || echo "chan:notlistening"
`, kgateChannelPort)
}

// kgateChannelStartScript — фаза C: рестарт выделенного инстанса (kill по
// СВОЕМУ pid-файлу — чужие демоны не трогаются) + живой факт слушания.
func kgateChannelStartScript() string {
	return fmt.Sprintf(`[ -f %[1]s ] && kill "$(cat %[1]s 2>/dev/null)" 2>/dev/null
rm -f %[1]s
/opt/sbin/sshd -f %[2]s
sleep 1
netstat -tln 2>/dev/null | grep -q ':%[3]d ' && echo "chan:listening" || { echo "chan:ERR-notlistening"; exit 7; }
`, kgatePidFile, kgateSSHDConfigPath, kgateChannelPort)
}

// resolveLanAddress — LAN-адрес для ListenAddress: br0 (мост LAN Keenetic),
// фоллбек — первый non-loopback inet. Пусто = громкий отказ (ревизия
// требует LAN-bind; молча слушать все интерфейсы нельзя).
func resolveLanAddress(run func(script string) (string, error)) (string, error) {
	probes := []string{
		`ip -4 addr show dev br0 2>/dev/null | grep 'inet ' | head -n 1 | cut -d' ' -f2 | cut -d/ -f1`,
		`ip -4 addr show 2>/dev/null | grep 'inet ' | grep -v '127.0.0.1' | head -n 1 | cut -d' ' -f2 | cut -d/ -f1`,
	}
	for _, p := range probes {
		out, err := run(p)
		if err != nil {
			continue
		}
		if ip := strings.TrimSpace(out); ip != "" {
			return ip, nil
		}
	}
	return "", errors.New("LAN-адрес не найден (ip -4 addr: ни br0, ни non-loopback inet) — ListenAddress канала :2222 не из чего отрендерить; повтори setup с живой LAN-конфигурацией")
}

// ---- ключ учётки → kgate_authorized_keys ----

// kgateKeyInstallScript — установка ключа учётки в kgate_authorized_keys.
// Файл ROOT-OWNED и монопольно kgate-управляемый (владельческие ключи там
// НЕ живут — расщепление владения), поэтому семантика — У3-расщеплённая
// ревизией: idемпотентность по точной строке (present = ноль изменений),
// при расхождении — БЭКАП непустого прошлого содержимого и КАНОНИЧЕСКАЯ
// перезапись одной маркерной строкой (recovery-сеанс восстанавливает
// kgate-скоп целиком; владельческие authorized_keys функцией не читаются
// и не пишутся — append-only остаётся только на них).
func kgateKeyInstallScript(line string) string {
	return fmt.Sprintf(`f=%[2]s
mkdir -p %[3]s
if grep -qF %[1]q "$f" 2>/dev/null; then echo "key:present"; exit 0; fi
test -s "$f" && cp -f "$f" "$f.bak"
printf '%%s\n' %[1]q > "$f"
chown root:root "$f" 2>/dev/null
chmod 600 "$f"
echo "key:installed"
`, line, kgateKeysFile, filepath.Dir(kgateSSHDConfigPath))
}

// kgateScopeRestoreScript — восстановление ТОЛЬКО kgate-скопа при провале
// verify: keys/конфиг из .bak (если есть) + рестарт канала. Владельческое
// не трогается by construction (скрипт знает только kgate-пути).
func kgateScopeRestoreScript() string {
	return fmt.Sprintf(`f=%[1]s
c=%[2]s
test -s "$f.bak" && { cp -f "$f.bak" "$f"; chown root:root "$f" 2>/dev/null; chmod 600 "$f"; echo "restore:keys"; }
test -s "$c.bak" && { cp -f "$c.bak" "$c"; chmod 600 "$c"; echo "restore:config"; }
[ -f %[3]s ] && kill "$(cat %[3]s 2>/dev/null)" 2>/dev/null
rm -f %[3]s
/opt/sbin/sshd -f "$c" 2>/dev/null && echo "restore:restarted" || echo "restore:ERR-restart"
`, kgateKeysFile, kgateSSHDConfigPath, kgatePidFile)
}

// ---- verify / пробы канала учётки ----

// kgateTarget — цель канала учётки: тот же host, порт :2222, логин kgate,
// ключ КАНАЛА УЧЁТКИ (выделенный после ротации C2 — resolveKgateKeyPath;
// до первой ротации — клиентский ключ, C1b-семантика).
func (s *setupRun) kgateTarget() *model.Config {
	return &model.Config{Host: s.cfg.Host, SSHPort: kgateChannelPort, SSHUser: KgateUserName, SSHKey: resolveKgateKeyPath(s.cfg)}
}

// verifyKgateChannel — свежее соединение ТОЛЬКО с ключом на :2222
// (анти-lockout ревизии: verify ДО дальнейших мутаций). Реюз
// verifyKeyAuth (dial → close, ничего не мутирует).
func verifyKgateChannel(cfg *model.Config, knownPath string) error {
	return verifyKeyAuth(cfg, knownPath)
}

// kgatePasswordRejected — открытая проверка второго пояса: пароль kgate
// ОБЯЗАН отвергаться. born-locked = отвергается по построению, но проверяем
// открыто (ревизия). true = отвергнут (норма); false = ПРИНЯТ (пояс пробит
// — катастрофа); err = транспорт мёртв (точка 1 стража словит отдельно).
// Пароль пробы — константный плейсхолдер (не секрет), поэтому accept-new
// known_hosts здесь допустим (доктрина пинов защищает реальные секреты).
func kgatePasswordRejected(host string, knownPath string) (bool, error) {
	if knownPath == "" {
		knownPath = defaultKnownHostsPath()
	}
	hk, err := tofuCallback(knownPath)
	if err != nil {
		return false, err
	}
	client, derr := ssh.Dial("tcp", fmt.Sprintf("%s:%d", host, kgateChannelPort), &ssh.ClientConfig{
		User:            KgateUserName,
		Auth:            []ssh.AuthMethod{ssh.Password(kgateProbePassword)},
		HostKeyCallback: hk,
		Timeout:         10 * time.Second,
	})
	if derr == nil {
		client.Close()
		return false, nil // пароль ПРИНЯТ — двойной пояс пробит
	}
	if strings.Contains(derr.Error(), "unable to authenticate") {
		return true, nil // отвергнут — норма born-locked
	}
	return false, derr // сеть/транспорт — не вердикт о пароле
}

// ---- У9: эмпирическая проба passwd-мира ----

// kgateU9ProbeScript — факты для У9: сколько строк kgate в каждом passwd-
// мире и каково поле пароля. Эмпирика: ключ работает + пароль отвергается
// + учётка ТОЛЬКО в /opt/etc/passwd ⇒ выбранный демон консультирует мир
// Entware с запертым полем (не допущение, а наблюдаемый факт).
func kgateU9ProbeScript() string {
	return fmt.Sprintf(`o=$(grep -c '^%[1]s:' /opt/etc/passwd 2>/dev/null)
w=$(grep -c '^%[1]s:' /etc/passwd 2>/dev/null)
f=$(grep '^%[1]s:' /opt/etc/passwd 2>/dev/null | head -n 1 | cut -d: -f2)
echo "u9:opt=$o fw=$w field=$f"
`, KgateUserName)
}

type u9Facts struct {
	optWorld string // строк kgate в /opt/etc/passwd
	fwWorld  string // строк kgate в /etc/passwd (firmware tmpfs)
	field    string // поле пароля (ожидаем «!»)
}

func parseU9Facts(out string) (u9Facts, error) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "u9:") {
			continue
		}
		var f u9Facts
		for _, kv := range strings.Fields(strings.TrimPrefix(l, "u9:")) {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) != 2 {
				continue
			}
			switch parts[0] {
			case "opt":
				f.optWorld = parts[1]
			case "fw":
				f.fwWorld = parts[1]
			case "field":
				f.field = parts[1]
			}
		}
		return f, nil
	}
	return u9Facts{}, fmt.Errorf("У9: скрипт не отчитался (вывод: %q)", strings.TrimSpace(out))
}

// probeKgatePasswdWorld — У9-проба в setup: учётка ровно одна в
// /opt/etc/passwd, отсутствует в firmware /etc/passwd (один passwd-мир),
// поле заперто; живые пробы (ключ/пароль) добавляются стражем/пробой
// выше. Любое расхождение = громкий отказ с расшифровкой.
func probeKgatePasswdWorld(run func(script string) (string, error), host, knownPath string) (string, error) {
	out, err := run(kgateU9ProbeScript())
	if err != nil {
		return "", fmt.Errorf("У9: проба не выполнилась: %v", err)
	}
	f, perr := parseU9Facts(out)
	if perr != nil {
		return "", perr
	}
	if f.optWorld != "1" {
		return "", fmt.Errorf("У9: в /opt/etc/passwd %q строк kgate (ожидается 1) — учётка не на месте; повтори kgate setup", f.optWorld)
	}
	if f.fwWorld != "0" {
		return "", fmt.Errorf("У9: kgate обнаружен в firmware /etc/passwd (%q строк) — ВТОРОЙ passwd-мир; убери строку из /etc/passwd руками, ревизия держит один мир", f.fwWorld)
	}
	if !strings.HasPrefix(f.field, kgateBornLock) {
		return "", fmt.Errorf("У9: поле пароля учётки %q не заперто (ожидается «!») — замок снят; повтори kgate setup (re-lock своей строки)", f.field)
	}
	ok, perr := kgatePasswordRejected(host, knownPath)
	if perr != nil {
		return "", fmt.Errorf("У9: проба пароля не выполнилась (транспорт): %v", perr)
	}
	if !ok {
		return "", errors.New("У9: пароль kgate ПРИНЯТ — запертое поле не действует в мире, который консультирует демон; немедленно повтори kgate setup")
	}
	return fmt.Sprintf("один passwd-мир доказан: opt=1 fw=0 поле «%s», пароль отвергнут", f.field), nil
}

// ---- страж 4 пунктов (ревизия) ----

// revisionPhase — фаза стража: пункты включаются по мере появления
// объектов (ключа ещё нет после фазы учётки — пункт «ключ работает» тогда
// неприменим; требование «после каждой мутирующей фазы» исполняется
// пунктом в его области определения).
type revisionPhase int

const (
	revPhaseAccount revisionPhase = iota
	revPhaseChannel
	revPhaseKey
)

// stepGuardRevision — страж ревизии после мутирующей фазы: (1) ключ kgate
// работает на :2222; (2) пароль kgate отвергается (born-locked, проверяем
// открыто); (3) владельческий root-канал :222 жив; (4) firmware :22
// отвечает.
func (s *setupRun) stepGuardRevision(label string, phase revisionPhase) error {
	name := "страж 4 пунктов (" + label + ")"
	s.j.start(name)
	// (1) ключ kgate работает — свежее соединение (только на фазе key:
	// ключ уже установлен и kgate_authorized_keys вступил в силу)
	if phase == revPhaseKey {
		if err := verifyKgateChannel(s.kgateTarget(), s.knownPath); err != nil {
			s.j.fail(name, fmt.Sprintf("ключ kgate МЁРТВ на :%d: %v", kgateChannelPort, err))
			return fmt.Errorf("страж %s: key-auth kgate мёртв (%v) — ревизия не завершена", label, err)
		}
	}
	// (2) пароль kgate отвергается (канал слушает → проба имеет смысл)
	if phase >= revPhaseChannel {
		ok, perr := kgatePasswordRejected(s.cfg.Host, s.knownPath)
		if perr != nil {
			s.j.fail(name, fmt.Sprintf("канал :%d не отвечает: %v", kgateChannelPort, perr))
			return fmt.Errorf("страж %s: канал учётки :%d мёртв (%v)", label, kgateChannelPort, perr)
		}
		if !ok {
			s.j.fail(name, "пароль kgate ПРИНЯТ — второй пояс (born-locked поле) пробит")
			return fmt.Errorf("страж %s: пароль kgate принят на :%d — born-lock нарушен, продолжение запрещено", label, kgateChannelPort)
		}
	}
	// (3) владельческий root-канал :222 жив (свежий dial)
	if err := verifyKeyAuth(s.cfg, s.knownPath); err != nil {
		s.j.fail(name, fmt.Sprintf("root-канал :%d МЁРТВ: %v", s.cfg.SSHPort, err))
		return fmt.Errorf("страж %s: владельческий root-канал мёртв (%v) — lockout-риск, продолжение запрещено", label, err)
	}
	// (4) firmware :22 отвечает (админ-канал прошивки — recovery-дверь)
	if !tcpAlive(s.cfg.Host, firmwareSSHPort) {
		s.j.fail(name, fmt.Sprintf("firmware :22 не отвечает (админ-канал прошивки мёртв)"))
		return fmt.Errorf("страж %s: firmware :22 молчит — recovery-дверь владельца недоступна, продолжение запрещено", label)
	}
	s.j.done(name, fmt.Sprintf("все пункты зелёные (фаза %d: ключ/пароль/root/fw)", phase))
	return nil
}

// ---- оркестрация: stepRevision между базовым стражем и конфигом ----

// stepRevision — дельта ревизии поверх C1-ядра (router-путь; клиент-путь
// учётки на роутере не заводит). Порядок ревизии: учётка → канал → ключ →
// verify :2222 (ДО дальнейших мутаций) → У9; страж 4 пунктов после каждой
// мутирующей фазы. Idемпотентность — verify-семантика C1: present-locked /
// config-same / key:present = ноль изменений.
func (s *setupRun) stepRevision() error {
	if s.path != "router" {
		return nil // клиент-путь: учётка живёт на роутере
	}
	s.requireVerified("ревизия (учётка/канал/ключ kgate)") // порядок фаз C1
	if s.runner == nil {
		s.runner = newSSHRunner(s.cfg)
	}

	// 1. учётка born-locked
	s.j.start(revStepAccount)
	out, err := s.runner.run(kgateAccountScript())
	if err != nil {
		note, _ := parseAccountVerdict(out)
		s.j.fail(revStepAccount, note+" ("+err.Error()+")")
		return fmt.Errorf("учётка kgate: %w (вывод: %q)", err, strings.TrimSpace(out))
	}
	note, aerr := parseAccountVerdict(out)
	if aerr != nil {
		s.j.fail(revStepAccount, aerr.Error())
		return aerr
	}
	s.j.done(revStepAccount, note)
	if gerr := s.stepGuardRevision("после учётки", revPhaseAccount); gerr != nil {
		return gerr
	}

	// 2. канал учётки :2222
	s.j.start(revStepChannel)
	if err := s.stepRevisionChannel(); err != nil {
		s.j.fail(revStepChannel, err.Error())
		return fmt.Errorf("канал :%d: %w", kgateChannelPort, err)
	}
	s.j.done(revStepChannel, "openssh :2222 слушает, PasswordAuthentication no, AllowUsers kgate, свой AuthorizedKeysFile")
	if gerr := s.stepGuardRevision("после канала", revPhaseChannel); gerr != nil {
		return gerr
	}

	// 3. ключ учётки → kgate_authorized_keys + verify ДО дальнейших мутаций
	s.j.start(revStepKey)
	if err := s.stepRevisionKey(); err != nil {
		s.j.fail(revStepKey, err.Error())
		return fmt.Errorf("ключ учётки: %w", err)
	}
	s.j.done(revStepKey, fmt.Sprintf("root-owned файл, key-auth :%d жив", kgateChannelPort))
	if gerr := s.stepGuardRevision("после ключа (полный)", revPhaseKey); gerr != nil {
		return gerr
	}

	// 4. У9: эмпирическая проба passwd-мира
	s.j.start(revStepU9)
	u9note, u9err := probeKgatePasswdWorld(func(script string) (string, error) {
		return s.runner.run(script)
	}, s.cfg.Host, s.knownPath)
	if u9err != nil {
		s.j.fail(revStepU9, u9err.Error())
		return u9err
	}
	s.j.done(revStepU9, u9note)
	s.revisionDone = true
	return nil
}

// channelPrereqStep — фаза A канала под СВОИМ бюджетом (фикс-волна W10
// design F-1, зеркало opkgDepsStep/Files()): ветка `test -x sshd || opkg
// update && opkg install openssh-server` WAN-зависима — второй легитимно
// долгоживущий не-PTY шаг (первый — opkg-стадия деплоя, см. opkgStepBudget
// в deploy.go); на floor stepExecBudget (300s) медленный 3G/satellite линк
// краснел ложно, а семантика шага канала — hard-abort ревизии (ошибка
// прерывает setup). Путь бюджета — общий seam runBudgetSeam: транспорт,
// знающий runWithBudget (прод — sshRunner), гонит под opkgStepBudget; фик
// без шва легально падает на plain run (тот же контракт, что stepBudget).
func (s *setupRun) channelPrereqStep() error {
	out, err := runBudgetSeam(s.runner, kgateChannelPrereqScript(), opkgStepBudget)
	if err != nil || !strings.Contains(out, "chan:prereq-ok") {
		return fmt.Errorf("prereq канала не выполнен (%v): %s", err, strings.TrimSpace(out))
	}
	return nil
}

// stepRevisionChannel — фазы канала: prereq → LAN-резолв → рендер → запись
// .new (heredoc) → commit (бэкап перед записью, md5-сравнение) → рестарт
// только при изменении/не-слушает.
func (s *setupRun) stepRevisionChannel() error {
	if err := s.channelPrereqStep(); err != nil {
		return err
	}
	lan, lerr := resolveLanAddress(func(script string) (string, error) { return s.runner.run(script) })
	if lerr != nil {
		return lerr
	}
	cfgText := renderKgateSSHDConfig(lan)
	initText := renderKgateInitScript()
	if out, err := s.runner.run(kgateChannelWriteScript(cfgText, initText)); err != nil || !strings.Contains(out, "chan:written") {
		return fmt.Errorf("запись .new канала не удалась (%v): %s", err, strings.TrimSpace(out))
	}
	out, err := s.runner.run(kgateChannelCommitScript())
	if err != nil {
		return fmt.Errorf("commit канала: %v (%s)", err, strings.TrimSpace(out))
	}
	changed := strings.Contains(out, "chan:config-updated") || strings.Contains(out, "chan:init-updated")
	listenOut, lerr := s.runner.run(kgateChannelListenCheck())
	if lerr != nil {
		return fmt.Errorf("проверка слушания :%d: %v", kgateChannelPort, lerr)
	}
	listening := strings.Contains(listenOut, "chan:listening")
	if changed || !listening {
		out, err = s.runner.run(kgateChannelStartScript())
		if err != nil || !strings.Contains(out, "chan:listening") {
			return fmt.Errorf("старт канала :%d не удался (%v): %s", kgateChannelPort, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// stepRevisionKey — установка ключа учётки + verify свежим dial; при
// провале — restore kgate-скопа (бэкапы) + рестарт + повторный verify;
// повторный провал = громкий отказ (владельческое не трогалось).
func (s *setupRun) stepRevisionKey() error {
	// ключ канала учётки: выделенный (после ротации C2, файл существует) или
	// основной клиентский (C1b-семантика) — resolveKgateKeyPath решает по
	// факту файла; recovery после ротации переустанавливает ВЫДЕЛЕННЫЙ ключ
	// (идемпотентно), не откатывая ротацию к клиентскому ключу.
	// transportKeyPath — router-пин: $HOME-производные пути на прошивке не
	// живут (squashfs RO + недетерминированный $HOME)
	kgSigner, kerr := ensureKeyPair(transportKeyPath(resolveKgateKeyPath(s.cfg)))
	if kerr != nil {
		return fmt.Errorf("ключ канала учётки: %w", kerr)
	}
	line := markedAuthorizedLine(kgSigner, true)
	out, err := s.runner.run(kgateKeyInstallScript(line))
	if err != nil || !(strings.Contains(out, "key:installed") || strings.Contains(out, "key:present")) {
		return fmt.Errorf("установка ключа учётки (%v): %s", err, strings.TrimSpace(out))
	}
	// verify ДО дальнейших мутаций (анти-lockout ревизии): строка с
	// опциями; при отказе — фоллбек на маркер без опций (прецедент Д2)
	if verr := verifyKgateChannel(s.kgateTarget(), s.knownPath); verr != nil {
		fmt.Printf("  [WARN] test-connect :%d не прошёл СО СТРОКОЙ-С-ОПЦИЯМИ (%s) — фоллбек: маркер без опций\n", kgateChannelPort, kgateKeyOptions)
		line = markedAuthorizedLine(kgSigner, false)
		out, err = s.runner.run(kgateKeyInstallScript(line))
		if err != nil || !(strings.Contains(out, "key:installed") || strings.Contains(out, "key:present")) {
			return fmt.Errorf("установка ключа учётки (фоллбек) (%v): %s", err, strings.TrimSpace(out))
		}
		if verr = verifyKgateChannel(s.kgateTarget(), s.knownPath); verr != nil {
			// restore kgate-скопа из бэкапов + рестарт + последний verify
			rout, _ := s.runner.run(kgateScopeRestoreScript())
			if verr2 := verifyKgateChannel(s.kgateTarget(), s.knownPath); verr2 != nil {
				return fmt.Errorf("verify :%d не прошёл и после restore (%s): %v", kgateChannelPort, strings.TrimSpace(rout), verr2)
			}
			fmt.Printf("  [WARN] канал :%d восстановлен из бэкапа kgate-скопа после провала verify\n", kgateChannelPort)
		}
	}
	return nil
}
