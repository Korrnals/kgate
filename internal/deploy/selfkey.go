// Self-managed ssh keys: kgate generates its own ed25519 pair and installs
// the public key on the router (append-only) using a one-time password —
// the operator never deals with key files by hand.
//
// ДЕЛЬТЫ ADR-0004 (архком 26.12):
//   - Д1: парольные сессии больше НЕ принимают любой host key — callback
//     строится PasswordHostKeyCallback (hostkey.go): отпечаток SHA256 →
//     да/нет ДО пароля → пин per-port.
//   - Д2: authorized_keys только append-only, строка с маркером
//     «kgate-managed» и опциями no-port-forwarding,no-agent-forwarding
//     (no-pty ЗАПРЕЩЁН — ndmc ходит через PTY, инцидент 3de63d9e);
//     runtime test-connect свежим соединением сразу после записи, отказ
//     с опциями → фоллбек на маркер без опций + громкая печать (firmware
//     dropbear может молча игнорировать опции).
//   - Д4: права 0700/0600 на ключ и authorized_keys локально и на роутере
//     (+ 0700 на каталог /opt/etc/ssh).
package deploy

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kgate/internal/decl"
	"kgate/internal/model"
)

// KgateKeyMarker — маркер-комментарий строки kgate в authorized_keys (Д2:
// монопольный маркер; удаление маркированной строки = самодостаточный откат,
// отдельный бэкап-файл отвергнут альтернативами ADR). Значение — в едином
// доме контрактов шва F1 (internal/decl, kgate_channel.go): его же читает
// клиентский doctor У9 без импорта deploy.
const KgateKeyMarker = decl.KgateKeyMarker

// kgateKeyOptions — опции строки ключа (Д2). ВАЖНО: no-pty ЗАПРЕЩЁН —
// ndmc-чтения ходят через PTY (ptyRun); строка с no-pty ломает чтения
// состояния (инцидент 3de63d9e).
const kgateKeyOptions = "no-port-forwarding,no-agent-forwarding"

// defaultKnownHostsPath — единый путь known_hosts для пинов Д1 (router-путь
// пиннится в /opt/etc/kgate — transportKnownHosts).
func defaultKnownHostsPath() string {
	return transportKnownHosts()
}

// pubMaterial — сырая форма публичного ключа ("ssh-ed25519 AAAA…"), по ней
// ведётся дедуп/замена СОБСТВЕННОЙ строки (материал ключа не может
// совпасть с владельческой строкой — хирургия точечная).
func pubMaterial(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// markedAuthorizedLine — полная строка authorized_keys: с опциями (Д2) или
// фоллбек-форма — только маркер.
func markedAuthorizedLine(signer ssh.Signer, withOptions bool) string {
	if withOptions {
		return kgateKeyOptions + " " + pubMaterial(signer) + " " + KgateKeyMarker
	}
	return pubMaterial(signer) + " " + KgateKeyMarker
}

// ensureKeyPair makes sure a private key exists at path (generating a fresh
// ed25519 pair alongside `path.pub` when missing) and returns the signer.
func ensureKeyPair(path string) (ssh.Signer, error) {
	if _, err := os.Stat(path); err == nil {
		key, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return ssh.ParsePrivateKey(key)
	}
	signer, priv, err := generateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := persistKeyPair(path, priv); err != nil {
		return nil, err
	}
	fmt.Printf("  [OK] сгенерирована ssh-пара: %s (+ .pub)\n", path)
	return signer, nil
}

// generateKeyPair — свежая ed25519-пара ТОЛЬКО в памяти (без записи на диск).
// Ротация ключа учётки (C2) использует её до успешного verify: локальная
// запись непроверенного ключа могла бы оставить машину с ключом, которого
// канал не принимает.
func generateKeyPair() (ssh.Signer, crypto.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return signer, priv, nil
}

// persistKeyPair — запись пары на диск: приватный ключ OpenSSH-форматом
// (openssh-key-v1, как ssh-keygen) 0600 + .pub 0644.
// NOTE: MarshalPrivateKey takes the RAW crypto.PrivateKey — passing the
// ssh.Signer here type-switches into "unsupported key type
// *ssh.wrappedSigner" and killed every fresh selfkey bootstrap.
func persistKeyPair(path string, priv crypto.PrivateKey) error {
	pemBlock, err := ssh.MarshalPrivateKey(priv, "kgate")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, pemBlock); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	pubLine := pubMaterial(signer)
	return os.WriteFile(path+".pub", []byte(pubLine+"\n"), 0o644)
}

// verifyKeyAuth — свежее соединение ТОЛЬКО с ключом (анти-lockout ADR-0004
// п.4: verify key-auth ДО любых мутаций; страж обоих каналов). Ничего не
// мутирует: dial → close. known_hosts — TOFU-путь поверх пина Д1
// (tofuCallback: известный хост+мисматч = отказ громко).
func verifyKeyAuth(cfg *model.Config, knownPath string) error {
	keyPath := transportKeyPath(cfg.SSHKey)
	signer, err := ensureKeyPair(keyPath)
	if err != nil {
		return fmt.Errorf("ssh key %s: %w", keyPath, err)
	}
	if knownPath == "" {
		knownPath = defaultKnownHostsPath()
	}
	hk, err := tofuCallback(knownPath)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.SSHPort)
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		return err
	}
	client.Close()
	return nil
}

// passwordSessionHostKey — защитный дефолт callback'а парольной сессии:
// nil-параметр НЕ означает «доверять всем» (дыра Д1 закрыта намертво), а
// неинтерактивный режим: пин обязан существовать, иначе громкий отказ.
func passwordSessionHostKey(hk ssh.HostKeyCallback) ssh.HostKeyCallback {
	if hk != nil {
		return hk
	}
	return PasswordHostKeyCallback(defaultKnownHostsPath(), nil)
}

// installMarkedKey appends the kgate marked line (Д2: marker + options) to
// the router's authorized_keys using a one-time password session, then the
// caller runs verifyKeyAuth. Existing (owner) lines are never touched; our
// own previous line (raw pub from pre-Д2 installs or an options line) is
// replaced BY EXACT pub-material match — surgery only on kgate's own key.
// Both authorized_keys locations are served ($HOME/.ssh for the Entware
// dropbear on :222 — the default ssh_port target — and /opt/etc/ssh for
// openssh-server layouts; field 2026-12-05: writing only one left the other
// refusing pubkey).
func installMarkedKey(cfg *model.Config, signer ssh.Signer, password string, hk ssh.HostKeyCallback, withOptions bool) error {
	line := markedAuthorizedLine(signer, withOptions)
	pub := pubMaterial(signer)
	client, err := ssh.Dial("tcp", fmt.Sprintf("%s:%d", cfg.Host, cfg.SSHPort), &ssh.ClientConfig{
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
	if err != nil {
		return err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	// Surgery per file: skip when the marked line is already present
	// (idempotency); otherwise drop ONLY the lines carrying our own pub
	// material (pre-Д2 raw line / previous options form) and append the
	// marked line. grep -v exit 1 ("no lines selected" — empty result) is a
	// legitimate outcome (file had only our line or was empty): f is then
	// already in the desired shape and the plain append finishes the job.
	// grep exit 2 (real error) leaves f untouched — append-only safety.
	script := fmt.Sprintf(`mkdir -p "$HOME/.ssh" /opt/etc/ssh
touch "$HOME/.ssh/authorized_keys" /opt/etc/ssh/authorized_keys
chmod 700 "$HOME/.ssh" /opt/etc/ssh 2>/dev/null
chmod 600 "$HOME/.ssh/authorized_keys" /opt/etc/ssh/authorized_keys
for f in "$HOME/.ssh/authorized_keys" /opt/etc/ssh/authorized_keys; do
  grep -qF %[1]q "$f" && continue
  if grep -vF %[2]q "$f" > "$f.kgate-tmp"; then cat "$f.kgate-tmp" > "$f"; fi
  rm -f "$f.kgate-tmp"
  echo %[1]q >> "$f"
done
echo key-installed`, line, pub)
	out, err := sess.CombinedOutput(script)
	if err != nil || !strings.Contains(string(out), "key-installed") {
		return keyInstallErr(err, out)
	}
	return nil
}

// keyInstallErr — ошибка установки ключа с роутер-эхом. C10 P3 (security
// P3-6 хвост, задача 2 брифа): вывод ssh-сессии — данные с ЧУЖОЙ машины
// (dropbear/shell могут вернуть BEL/ESC/DEL/C1), в error-строку (её печатает
// CLI оператора) он попадает только через stripRouterControl: читаемая
// причина сохраняется, способность управлять терминалом — нет.
// Микротест — TestKeyInstallErr_Sanitized_C10.
func keyInstallErr(err error, out []byte) error {
	return fmt.Errorf("%v: %s", err, stripRouterControl(strings.TrimSpace(string(out))))
}

// bootstrapInstallKey — полный Д2-цикл через :222 (password session):
// marked line с опциями → runtime test-connect свежим соединением → при
// отказе фоллбек на маркер без опций + громкая печать. Возвращает ошибку
// только если key-auth не заработал ни в одной форме.
func bootstrapInstallKey(cfg *model.Config, signer ssh.Signer, password string, hk ssh.HostKeyCallback, knownPath string) error {
	if err := installMarkedKey(cfg, signer, password, hk, true); err != nil {
		return err
	}
	if verr := verifyKeyAuth(cfg, knownPath); verr == nil {
		return nil
	}
	fmt.Printf("  [WARN] test-connect не прошёл СО СТРОКОЙ-С-ОПЦИЯМИ (%s) — firmware dropbear может не поддерживать опции; фоллбек: маркер без опций (no-pty не добавляется в любом случае)\n", kgateKeyOptions)
	if err := installMarkedKey(cfg, signer, password, hk, false); err != nil {
		return err
	}
	return verifyKeyAuth(cfg, knownPath)
}

// installPubKeyViaFirmwareSftp bootstraps through the FIRMWARE ssh (port 22,
// KeeneticOS users with «Командная строка» + SFTP): appends the operator key
// line to /opt/etc/ssh/authorized_keys. Works even when the Entware
// sshd keys are clobbered/missing — the firmware authenticates its own users
// independently of Entware. Append-only for owner lines; our own previous
// line (if any) is replaced by exact pub-material match. never-clobber:
// unknown read state must NEVER reach the write (v1.4.1 lockout class).
func installPubKeyViaFirmwareSftp(cfg *model.Config, adminLogin, adminPassword, pub, lineToWrite string, hk ssh.HostKeyCallback) error {
	client, err := ssh.Dial("tcp", fmt.Sprintf("%s:%d", cfg.Host, firmwareSSHPort), &ssh.ClientConfig{
		User: adminLogin,
		Auth: []ssh.AuthMethod{
			ssh.Password(adminPassword),
			ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
				return []string{adminPassword}, nil
			}),
		},
		HostKeyCallback: passwordSessionHostKey(hk),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	sftpCli, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("sftp: %w", err)
	}
	defer sftpCli.Close()
	keysPath := firmwareAuthorizedKeys
	existing, readErr := sftpRead(sftpCli, keysPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("чтение %s не удалось (%v) — не рискую перезаписью; отмена", keysPath, readErr)
	}
	if lineAlreadyPresent(existing, lineToWrite) {
		return nil // already installed in this exact form
	}
	content := removeOwnKeyLine(existing, pub)
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n"
	}
	content += lineToWrite + "\n"
	wf, err := sftpCli.OpenFile(keysPath, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		wf, err = sftpCli.OpenFile(keysPath, os.O_WRONLY|os.O_CREATE)
		if err != nil {
			return fmt.Errorf("открыть %s: %w", keysPath, err)
		}
	}
	if _, err := wf.Write([]byte(content)); err != nil {
		wf.Close()
		return err
	}
	if err := wf.Close(); err != nil {
		return err
	}
	_ = sftpCli.Chmod(keysPath, 0o600)
	_ = sftpCli.Chmod("/opt/etc/ssh", 0o700) // Д4: каталог тоже 0700
	return nil
}

// bootstrapInstallKeyViaFirmwareSftp — Д2-цикл через firmware SFTP (:22):
// строка с опциями → test-connect :222 → фоллбек на маркер без опций.
func bootstrapInstallKeyViaFirmwareSftp(cfg *model.Config, adminLogin, adminPassword string, signer ssh.Signer, hk ssh.HostKeyCallback, knownPath string) error {
	pub := pubMaterial(signer)
	if err := installPubKeyViaFirmwareSftp(cfg, adminLogin, adminPassword, pub, markedAuthorizedLine(signer, true), hk); err != nil {
		return err
	}
	if verr := verifyKeyAuth(cfg, knownPath); verr == nil {
		return nil
	}
	fmt.Printf("  [WARN] test-connect не прошёл СО СТРОКОЙ-С-ОПЦИЯМИ (%s) — фоллбек: маркер без опций (no-pty не добавляется в любом случае)\n", kgateKeyOptions)
	return installPubKeyViaFirmwareSftp(cfg, adminLogin, adminPassword, pub, markedAuthorizedLine(signer, false), hk)
}

// lineAlreadyPresent — точное вхождение строки (не материала) в файл.
func lineAlreadyPresent(content, line string) bool {
	for _, l := range strings.Split(content, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

// removeOwnKeyLine — вычищает из content строки, несущие МАТЕРИАЛ НАШЕГО
// ключа (владельческие строки не трогаются — append-only Д2).
func removeOwnKeyLine(content, pub string) string {
	var kept []string
	for _, l := range strings.Split(content, "\n") {
		if pub != "" && strings.Contains(l, pub) {
			continue
		}
		kept = append(kept, l)
	}
	return strings.Join(kept, "\n")
}

func sftpRead(cli *sftp.Client, path string) (string, error) {
	f, err := cli.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}
