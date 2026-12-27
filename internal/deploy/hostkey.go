// hostkey.go — ДЕЛЬТА Д1 (ADR-0004 п.2/У2): подтверждающий host-key callback
// для ПАРОЛЬНЫХ сессий.
//
// Дыра верифицирована комитетом в коде: обе bootstrap-сессии принимали любой
// host key (`HostKeyCallback: return nil` — selfkey.go:85-87, :132-134) —
// класс MITM ровно в том окне, где оператор вводит одноразовый пароль
// (пароль ходит по неаутентифицированному каналу). Тихий accept-new для
// этого окна отвергнут альтернативами ADR («тихий TOFU на setup-парольных
// сессиях»).
//
// Семантика подтверждения:
//   - рендер отпечатка SHA256 → ЯВНОЕ «да/нет» ДО запроса пароля (host-key
//     проверка происходит на key exchange, раньше auth — отказ отменяет dial
//     целиком, пароль не покидает клиента);
//   - пин в known_hosts per-port: [host]:port для нестандартных портов,
//     голый host для :22 (формат ssh(1) — известные записи knownhosts
//     матчатся корректно; firmware :22 и Entware :222 = РАЗНЫЕ host key =
//     разные записи — наход фазы критики архкома);
//   - полный пин печатается при ПЕРВОМ подтверждении и при МИСМАТЧЕ;
//     повторные промпты несут короткий префикс (bootstrap триггерится на
//     отказе auth — скомпрометированный роутер может провоцировать
//     повторный ввод пароля; пин в каждом промпте гасит класс);
//   - accept-new остаётся ТОЛЬКО на беспарольных сессиях (tofuCallback
//     не тронут — известные хосты там продолжают молчать, unknown → TOFU);
//   - неинтерактивный режим (prompt == nil, скрипты): неподпиненный хост =
//     громкий отказ с инструкцией, мисматч = громкий отказ. Пин — якорь
//     доверия: подтверждение нужно ОДИН раз, дальше скрипты идут молча.
package deploy

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// HostKeyPrompt — сеам подтверждения: (первый-ли-промпт, мисматч-ли,
// отпечаток) → да/нет. Прод-реализация — confirmHostKeyTTY (/dev/tty);
// тесты подставляют canned-ответы.
type HostKeyPrompt func(first, mismatch bool, fp string) (bool, error)

// knownHostsEntry строит per-port запись known_hosts для ключа.
// NB: ssh.Dial передаёт полный addr строкой ("host:port") — entry строится
// из remote-адреса (прецедент tofuCallback, ssh.go:68-76).
func knownHostsEntry(remote net.Addr, key ssh.PublicKey) string {
	host, portStr, _ := net.SplitHostPort(remote.String())
	entry := host
	if portStr != "" && portStr != "22" {
		entry = "[" + host + "]:" + portStr
	}
	return entry + " " + key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

// PasswordHostKeyCallback строит подтверждающий callback для парольной
// сессии. knownPath — путь known_hosts (пины дописываются append-only,
// существующие записи не трогаются). prompt == nil → неинтерактивный режим.
func PasswordHostKeyCallback(knownPath string, prompt HostKeyPrompt) ssh.HostKeyCallback {
	if err := os.MkdirAll(filepath.Dir(knownPath), 0o700); err != nil {
		// не могу готовить known_hosts — сессия парольная, работать без пина нельзя
		return func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return fmt.Errorf("known_hosts %s недоступен: %w — парольная сессия без пина запрещена (Д1 ADR-0004)", knownPath, err)
		}
	}
	var db ssh.HostKeyCallback
	if _, err := os.Stat(knownPath); err == nil {
		if d, derr := knownhosts.New(knownPath); derr == nil {
			db = d
		}
	}
	asked := 0 // счётчик промптов: first=false у повторных (префикс у повторных промптов — Д1)
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		mismatch := false
		if db != nil {
			err := db(hostname, remote, key)
			if err == nil {
				return nil // пин есть и совпадает — молча (защищает все последующие подключения)
			}
			var kerr *knownhosts.KeyError
			if !errors.As(err, &kerr) {
				// известный хост, но malformed known_hosts / другой класс ошибки
				return fmt.Errorf("known_hosts %s некорректен: %w", knownPath, err)
			}
			mismatch = len(kerr.Want) > 0
		}
		fp := fingerprint(key)
		if prompt == nil {
			return fmt.Errorf("host key %s не подтверждён (неинтерактивный режим): отпечаток %s; подтверди интерактивно или добавь строку в %s (Д1 ADR-0004)", remote.String(), fp, knownPath)
		}
		ok, perr := prompt(asked == 0, mismatch, fp)
		asked++
		if perr != nil {
			return fmt.Errorf("подтверждение host key: %w", perr)
		}
		if !ok {
			return fmt.Errorf("host key %s ОТКЛОНЁН оператором (%s) — dial отменён до передачи пароля", remote.String(), fp)
		}
		line := knownHostsEntry(remote, key)
		// append-only пин: существующие записи (в т.ч. устаревший пин при
		// мисматче) не удаляются — knownhosts матчит по ЛЮБОЙ известной
		// записи хоста, устаревший пин убирается руками при ротации.
		f, ferr := os.OpenFile(knownPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if ferr != nil {
			return fmt.Errorf("не могу записать пин в known_hosts: %w", ferr)
		}
		defer f.Close()
		if _, werr := f.WriteString(line + "\n"); werr != nil {
			return werr
		}
		// полный пин при первом подтверждении И при мисматче (Д1)
		fmt.Printf("host key запинен: %s -> %s\n", remote.String(), fp)
		return nil
	}
}

// confirmHostKeyTTY — интерактивное подтверждение через /dev/tty (тот же
// канал, что пароль-промпт): полный отпечаток при первом подтверждении и при
// мисматче, короткий префикс у повторных промптов. Нет tty → ошибка с
// инструкцией (неинтерактивный режим требует уже запиненный known_hosts).
func confirmHostKeyTTY(remote string) HostKeyPrompt {
	return func(first, mismatch bool, fp string) (bool, error) {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return false, errors.New("подтверждение host key невозможно: нет терминала — для скриптов подтверди пин интерактивно один раз (kgate setup) или добавь запись в known_hosts вручную")
		}
		defer tty.Close()
		switch {
		case mismatch:
			fmt.Fprintf(tty, "[ВНИМАНИЕ] host key %s НЕ совпадает с пином в known_hosts (возможен MITM или переустановка роутера).\n", remote)
			fmt.Fprintf(tty, "Новый отпечаток: %s\nПродолжить и запинить НОВЫЙ ключ (старый пин останется в known_hosts)? [да/нет]: ", fp)
		case first:
			fmt.Fprintf(tty, "Первое подключение к %s.\nОтпечаток ключа хоста: %s\nДоверять и запинить в known_hosts? [да/нет]: ", remote, fp)
		default:
			fmt.Fprintf(tty, "[повторное подтверждение] отпечаток ключа хоста %s — доверять? [да/нет]: ", fp)
		}
		line, _ := bufio.NewReader(tty).ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		return ans == "y" || ans == "yes" || ans == "д" || ans == "да", nil
	}
}
