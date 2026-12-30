package deploy

// wavee_c10_deploy_test.go — каскад-Е фикс-волна колесо-6 (нога C10-code):
//   P1 [поле 29.12, Netcraze]: applet `timeout` ОТСУТСТВУЕТ в PATH
//     роутера — голые `timeout N ...` в Go-генерируемых ssh-скриптах
//     (enginePinProbeScript, evidenceScript) давали пустые области →
//     «не измерено» → keep-ветка, deploy-путь никогда не писал engine.pin.
//     Фикс — applet-гейт `command -v` + переменные бюджета. Харнесы ниже
//     гоняют probe/evidence на живом sh с ПОДМЕННЫМ PATH (applet скрыт):
//     на голом timeout до фикса кейсы красные (sha не измерена), после —
//     зелёные; контрфакт-подтест воспроизводит старую форму и пиннит
//     красность.
//   P2 [резидуум колеса-6, security P2]: upload-канал — stderr сессии
//     больше не льётся в os.Stderr сырым потоком в обход шва: capped-буфер
//     + stripRouterControl при сборке ошибки (rc≠0), при успехе тишина.
//   P3-5 [security]: enginePinScript различает «mv отказал» (дисковое
//     значение цело) и «mv ок, read-back разошёлся» (прежний пин ЗАМЕНЁН
//     неподтверждёнными байтами) — fake-FS прогон на sh с шимами.
//   P3-6 [security]: сузение S1-формулировки — гейт двойных кавычек
//     write-ветки с Substitute: внутри них только литералы и внутренние
//     переменные генератора ($E/$EVN/$p/$f/$$ + фиксированные printf/date
//     формы).
//   P3 [задача 2 брифа]: keyInstallErr — роутер-вывод в error только через
//     stripRouterControl.

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kgate/internal/engineguard"
)

// ---- P1: харнес «timeout отсутствует» (подменный PATH) ----

// c10BinShim — каталог символьных ссылок на утилиты хоста КРОМЯ except.
// PATH, состоящий только из него, воспроизводит полевой класс «applet
// timeout отсутствует в PATH» без потери утилит, нужных скрипту.
func c10BinShim(t *testing.T, except string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bin-no-"+except)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "head", "tail", "sha256sum", "cut", "tr", "date", "printf", "cp", "mv", "rm", "ls", "sed", "awk", "grep", "cat"} {
		if tool == except {
			continue
		}
		src, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("лаборатории не хватает %s для харнеса: %v", tool, err)
		}
		if err := os.Symlink(src, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, except)); !os.IsNotExist(err) {
		t.Fatalf("шим-каталог %s не чист от %s — харнес врёт", dir, except)
	}
	return dir
}

// c10RunSh — прогон скрипта на живом sh с заданным PATH (иначе окружение
// скрипта детерминировано: только PATH).
func c10RunSh(t *testing.T, pathDir, script string) (string, error) {
	t.Helper()
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	cmd := exec.Command(shp, "-c", script)
	cmd.Env = []string{"PATH=" + pathDir}
	out, rerr := cmd.CombinedOutput()
	return string(out), rerr
}

// TestEnginePinProbeScript_AppletGateC10 — форма пробы: бюджеты живут в
// гейт-присваиваниях T5/T20, вызовы идут через $T5/$T20; ГОЛЫХ `timeout `
// команд не остаётся.
func TestEnginePinProbeScript_AppletGateC10(t *testing.T) {
	probe := enginePinProbeScript()
	if !strings.Contains(probe, `command -v timeout >/dev/null 2>&1`) {
		t.Fatalf("проба без applet-гейта timeout (полевая Netcraze 29.12 — rc127 → «не измерено»):\n%s", probe)
	}
	if strings.Contains(probe, "; timeout ") || strings.HasPrefix(probe, "timeout ") {
		t.Fatalf("в пробе остался голый вызов timeout:\n%s", probe)
	}
	for _, want := range []string{`T5="timeout 5"`, `T20="timeout 20"`, `$T5 ` + engineguard.EnginePath + ` version`, `$T20 sha256sum ` + engineguard.EnginePath} {
		if !strings.Contains(probe, want) {
			t.Fatalf("проба потеряла форму гейта/вызова %q:\n%s", want, probe)
		}
	}
	// гейт-литералы обязаны стоять ПОСЛЕ EGPOK (иначе присваивание
	// «timeout 5» попадает в pin-область и инвертирует смысл c5/c8-пинов)
	if i := strings.Index(probe, "command -v timeout"); i >= 0 && i < strings.Index(probe, `echo "EGPOK-$N"`) {
		t.Fatal("applet-гейт встал до EGPOK-сентинела")
	}
	shSyntaxOK(t, "probe-applet-gate", probe)
}

// TestProbeAppletAbsent_MeasuresShaC10 — КЛЮЧЕВОЙ харнес: probe на живом sh
// с PATH, где timeout НЕТ. До фикса (голый `timeout 20 sha256sum`)
// sha-область пуста → «не измерено» (красное); после — измеряется.
// Контроль с живым applet даёт тот же разбор. Контрфакт-подтест
// воспроизводит ПРЕЖНИЙ текст пробы и пиннит его красность в той же
// лаборатории (доказательство «красное до фикса» без отката дерева).
func TestProbeAppletAbsent_MeasuresShaC10(t *testing.T) {
	dir := t.TempDir()
	eng := filepath.Join(dir, "sing-box")
	// исполняемый фикстурный движок: печатает версию, байты файла — то, что
	// меряет sha256sum
	body := []byte("#!/bin/sh\necho \"sing-box version 1.14.11\"\n")
	if err := os.WriteFile(eng, body, 0o755); err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "engine.pin")
	pinLine := "version=1.14.11 sha256=" + c5Hex64("field")
	if err := os.WriteFile(pinFile, []byte(pinLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSHA := wantEngineSHA(body)

	probe := enginePinProbeScript()
	nonce := strings.TrimPrefix(strings.SplitN(probe, ";", 2)[0], "N=")
	if !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(nonce) {
		t.Fatalf("не извлечён nonce из пробы: %q", nonce)
	}
	scr := strings.NewReplacer(engineguard.EnginePath, eng, engineguard.PinPath, pinFile).Replace(probe)

	c10checkProbe := func(t *testing.T, pathDir, script string) string {
		t.Helper()
		out, rerr := c10RunSh(t, pathDir, script)
		if rerr != nil {
			t.Fatalf("sh-прогон пробы: %v\n%s", rerr, out)
		}
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if !hasPin || pin != pinLine {
			t.Fatalf("pin-область не читается (pin=%q hasPin=%v):\n%s", pin, hasPin, out)
		}
		if !strings.Contains(ver, "1.14.11") {
			t.Fatalf("версия не прочитана (ver=%q):\n%s", ver, out)
		}
		return sha
	}

	t.Run("без applet timeout sha измеряется (полевая форма)", func(t *testing.T) {
		sha := c10checkProbe(t, c10BinShim(t, "timeout"), scr)
		if sha != wantSHA {
			t.Fatalf("sha не измерена без timeout applet (до фикса — голый rc127 → пусто):\nwant %s\ngot  %q", wantSHA, sha)
		}
	})
	t.Run("с applet — тот же результат", func(t *testing.T) {
		if _, terr := exec.LookPath("timeout"); terr != nil {
			t.Skip("хост без timeout: позитивный контроль нечем строить")
		}
		sha := c10checkProbe(t, os.Getenv("PATH"), scr)
		if sha != wantSHA {
			t.Fatalf("sha не измерена с живым timeout applet:\nwant %s\ngot  %q", wantSHA, sha)
		}
	})
	t.Run("контрфакт: голый timeout на PATH без applet НЕ измеряет sha", func(t *testing.T) {
		bare := strings.NewReplacer(
			`T5=""; T20=""; command -v timeout >/dev/null 2>&1 && { T5="timeout 5"; T20="timeout 20"; }; `, "",
			`$T5 `, "timeout 5 ", `$T20 `, "timeout 20 ").Replace(probe)
		if strings.Contains(bare, "command -v") || !strings.Contains(bare, "timeout 20 sha256sum") {
			t.Fatalf("контрфакт не собрал ПРЕЖНЮЮ форму пробы:\n%s", bare)
		}
		bare = strings.NewReplacer(engineguard.EnginePath, eng, engineguard.PinPath, pinFile).Replace(bare)
		out, rerr := c10RunSh(t, c10BinShim(t, "timeout"), bare)
		if rerr != nil && out == "" {
			t.Skipf("sh-оболочка лаборатории не воспроизводит полевую форму: %v", rerr)
		}
		_, _, _, sha := parseEngineProbe(out)
		if sha != "" {
			t.Fatalf("контрфакт сломан: голый timeout без applet измерил sha=%q — харнес не различает формы:\n%s", sha, out)
		}
	})
}

// TestEvidenceScript_AppletAbsentPublishesC10 — та же PATH-хитрость для
// evidenceScript: без applet ре-сверка sha сохранённой копии идёт напрямую,
// сверенная улика публикуется (до фикса E пуст → ветка лжёт «движок
// менялся во время cp» на целом файле).
func TestEvidenceScript_AppletAbsentPublishesC10(t *testing.T) {
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("alien-bin-applet-harness")
	eng := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(eng, body, 0o755); err != nil {
		t.Fatal(err)
	}
	live := wantEngineSHA(body)
	scr := strings.ReplaceAll(evidenceScript(evDir, live), engineguard.EnginePath, eng)
	if !strings.Contains(scr, `command -v timeout`) || strings.Contains(scr, "E=$(timeout 20 ") {
		t.Fatalf("evidenceScript без applet-гейта / с голым timeout:\n%s", scr)
	}
	out, rerr := c10RunSh(t, c10BinShim(t, "timeout"), scr)
	if rerr != nil {
		t.Fatalf("sh-прогон evidenceScript без timeout: %v\n%s", rerr, out)
	}
	if strings.Contains(out, "НЕ совпал с sha пробы") {
		t.Fatalf("без applet evidenceScript лжёт о подмене на целом файле:\n%s", out)
	}
	if !strings.Contains(out, "sha256 копии сверен") {
		t.Fatalf("сверенная улика не опубликована без applet timeout:\n%s", out)
	}
	if _, serr := os.Stat(filepath.Join(evDir, "deploy-sing-box-"+live[:12])); serr != nil {
		t.Fatalf("файл улики не на месте: %v", serr)
	}
	left, _ := filepath.Glob(filepath.Join(evDir, ".deploy-sing-box-*.part"))
	if len(left) != 0 {
		t.Fatalf(".part не съеден публикацией: %v", left)
	}
}

// ---- P2: upload-канал — capped stderr + strip, успех тихий ----

func TestUploadStderrBufferedStrip_C10(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliSigner, err := ssh.NewSignerFromKey(cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	// mk — in-process sshd с РАЗДЕЛЬНЫМ stderr заданного содержимого и
	// кодом выхода; stdin съедается до EOF (семантика `cat > file`).
	mk := func(stderr string, code uint32) *sshRunner {
		srvCfg := &ssh.ServerConfig{
			PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
				return &ssh.Permissions{}, nil
			},
		}
		srvCfg.AddHostKey(hostSigner)
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					sconn, chans, reqs, herr := ssh.NewServerConn(conn, srvCfg)
					if herr != nil {
						conn.Close()
						return
					}
					defer sconn.Close()
					go ssh.DiscardRequests(reqs)
					for newCh := range chans {
						if newCh.ChannelType() != "session" {
							newCh.Reject(ssh.UnknownChannelType, "no")
							continue
						}
						ch, inReqs, cerr := newCh.Accept()
						if cerr != nil {
							continue
						}
						go func(ch ssh.Channel, inReqs <-chan *ssh.Request) {
							defer ch.Close()
							for req := range inReqs {
								switch req.Type {
								case "exec":
									req.Reply(true, nil)
									io.Copy(io.Discard, ch) // drain stdin до EOF (нет гонок на запись)
									fmt.Fprint(ch.Stderr(), stderr)
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: code}))
									return
								default:
									if req.WantReply {
										req.Reply(false, nil)
									}
								}
							}
						}(ch, inReqs)
					}
				}(conn)
			}
		}()
		cli, derr := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			User:            "root",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(cliSigner)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		})
		if derr != nil {
			t.Fatalf("dial in-process sshd: %v", derr)
		}
		t.Cleanup(func() { cli.Close() })
		return &sshRunner{client: cli}
	}

	// контроль «терминал не тронут»: os.Stderr подменён трубой до прогонов
	pipeR, pipeW, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	saved := os.Stderr
	os.Stderr = pipeW

	t.Run("rc≠0: причина в error, control-байты вымыты, спам срезан", func(t *testing.T) {
		spam := strings.Repeat("x\x07", 5000) // 10KB — за потолком capped-буфера
		s := mk("cat: write error: No space left\x1b]0;pwn\x07 on /opt/x\x7f\n"+spam, 1)
		err := s.upload([]byte("payload"), "cat > /opt/etc/kgate/kgate.yaml")
		if err == nil {
			t.Fatal("upload на rc=1 обязан возвращать ошибку")
		}
		msg := err.Error()
		if !strings.Contains(msg, "No space left") {
			t.Fatalf("причина отказа upload не доехала до loud-строки: %q", msg)
		}
		c9NoCtrl(t, "upload error", msg)
		if !strings.Contains(msg, "отброшено capped-буфером") {
			t.Fatalf("capped-срез не заявлен (stderr 10KB > 8KB): %q", msg)
		}
		if len(msg) > uploadStderrCap+1024 {
			t.Fatalf("error-строка прорезала cap: %d байт", len(msg))
		}
	})
	t.Run("rc=0 с OSC-stderr: тишина (nil)", func(t *testing.T) {
		s := mk("warning\x1b]0;quiet\x07\n", 0)
		if err := s.upload([]byte("payload"), "cat > /opt/x"); err != nil {
			t.Fatalf("upload на rc=0 вернул ошибку: %v", err)
		}
	})

	os.Stderr = saved
	pipeW.Close()
	// труба обязана остаться пустой: upload больше не пишет в os.Stderr
	// НИ байта (ни на успехе, ни на отказе — причина только в error).
	pipeR.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf, _ := io.ReadAll(pipeR)
	pipeR.Close()
	if len(buf) != 0 {
		t.Fatalf("upload писал в os.Stderr мимо шва: %q", buf)
	}
}

// ---- P3-5: enginePinScript — три исхода записи пина (fake-FS) ----

func TestEnginePinScript_ThreeOutcomes_C10(t *testing.T) {
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	d := decideEnginePin(engineguard.Pin{Version: "1.14.11", SHA256: c5Hex64("field")}, true, "1.14.12", c5Hex64("payload"), c5Hex64("payload"))
	if d.Action != pinWriteUpgrade {
		t.Fatalf("вердикт %v, want pinWriteUpgrade", d.Action)
	}
	// runCase — прогон write-ветки в песочнице; shims — подменные утилиты
	// (PATH-хитрость); возвращает stdout, содержимое пина на диске, список
	// осевших engine.pin.tmp.*.
	runCase := func(t *testing.T, seedPin string, shims map[string]string) (string, string, []string) {
		t.Helper()
		dir := t.TempDir()
		eng := filepath.Join(dir, "sing-box")
		if err := os.WriteFile(eng, []byte("engine bytes"), 0o755); err != nil {
			t.Fatal(err)
		}
		pinFile := filepath.Join(dir, "engine.pin")
		if seedPin != "" {
			if err := os.WriteFile(pinFile, []byte(seedPin+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		bakDir := filepath.Join(dir, "engine-backup")
		scr := strings.NewReplacer(
			engineguard.PinPath, pinFile,
			engineguard.EnginePath, eng,
			engineguard.BackupPath, filepath.Join(bakDir, "sing-box"),
			filepath.Dir(engineguard.BackupPath), bakDir,
		).Replace(enginePinScript(d))
		shimDir := filepath.Join(dir, "shims")
		if err := os.MkdirAll(shimDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range shims {
			if err := os.WriteFile(filepath.Join(shimDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(shp, "-c", scr)
		// W7 quality (бриф п.9): один хелпер withShimPath — прежний append
		// давал второй PATH в env (os.Environ() уже несёт PATH).
		cmd.Env = withShimPath(shimDir)
		out, rerr := cmd.CombinedOutput()
		if rerr != nil {
			t.Fatalf("sh-прогон write-ветки (%v):\n%s", rerr, out)
		}
		pinBytes, _ := os.ReadFile(pinFile)
		left, _ := filepath.Glob(pinFile + ".tmp.*")
		return string(out), string(pinBytes), left
	}

	t.Run("успех: «пин записан» только по read-back", func(t *testing.T) {
		out, onDisk, left := runCase(t, "", nil)
		if !strings.Contains(out, "пин записан deploy-путём") {
			t.Fatalf("успешная запись не подтверждена read-back:\n%s", out)
		}
		if strings.TrimSpace(onDisk) != d.Line {
			t.Fatalf("дисковый пин не равен декларации: %q want %q", onDisk, d.Line)
		}
		if len(left) != 0 {
			t.Fatalf("tmp-осколок после успеха: %v", left)
		}
	})
	t.Run("mv отказал: ГРОМКИЙ «не записан», диск цел, tmp снят", func(t *testing.T) {
		old := "version=1.14.11 sha256=" + c5Hex64("field")
		out, onDisk, left := runCase(t, old, map[string]string{"mv": "exit 1"})
		if !strings.Contains(out, "пин НЕ записан") {
			t.Fatalf("mv-отказ не громкий:\n%s", out)
		}
		if !strings.Contains(out, "дисковое значение не изменено") {
			t.Fatalf("mv-отказ обязан утверждать неизменность диска:\n%s", out)
		}
		if strings.Contains(out, "read-back разошёлся") || strings.Contains(out, "пин записан deploy-путём") {
			t.Fatalf("mv-отказ веткой врёт про read-back/успех:\n%s", out)
		}
		if strings.TrimSpace(onDisk) != old {
			t.Fatalf("при mv-отказе прежнее значение не цело: %q", onDisk)
		}
		if len(left) != 0 {
			t.Fatalf("tmp не снят после mv-отказа: %v", left)
		}
	})
	t.Run("mv ок, read-back разошёлся: вторая строка честная", func(t *testing.T) {
		out, onDisk, _ := runCase(t, "version=1.14.11 sha256="+c5Hex64("field"), map[string]string{"grep": "exit 1"})
		if !strings.Contains(out, "read-back разошёлся") || !strings.Contains(out, "содержимое пина НЕ подтверждено") {
			t.Fatalf("read-back-расхождение не названо по имени:\n%s", out)
		}
		if strings.Contains(out, "дисковое значение не изменено") {
			t.Fatalf("лживая прежняя формулировка на mv-ОК (mv пройден, диск изменён):\n%s", out)
		}
		if strings.TrimSpace(onDisk) != d.Line {
			t.Fatalf("при mv-ОК пин на диске лежит (гейт врёт, файл есть): %q", onDisk)
		}
	})
}

// ---- P3-6: двойные кавычки write-ветки с Substitute ----

func TestEnginePinScript_SubstituteDoubleQuotes_C10(t *testing.T) {
	const subSHA = "a1b2c3d40000000000000000000000000000000000000000000000000000aa00"
	d := enginePinDecision{
		Action:     pinWriteFirst,
		Line:       "version=1.14.12 sha256=" + strings.Repeat("bb", 32),
		Reason:     "первая запись",
		Substitute: subSHA,
	}
	scr := enginePinScript(d)
	if !strings.Contains(scr, `$T20 sha256sum "`) {
		t.Fatalf("write-ветка с Substitute потеряла applet-гейт evidenceScript:\n%s", scr)
	}
	// `"; ` (закрытие кавытации + оператор) в прежнем гейте запрещался, т.к.
	// write-ветка без Substitute не содержит ДВОЙНЫХ кавычек вовсе; здесь
	// кавычки легальны вокруг литералов, и `"; ` — штатный терминатор
	// строки. Инъекционный канал перекрывает проверкой span'ов ниже +
	// балансом одинарных кавычек.
	for _, meta := range []string{"$(id", "`", "$(("} {
		if strings.Contains(scr, meta) {
			t.Fatalf("shell-мета %q протекла в substitute-скрипт:\n%s", meta, scr)
		}
	}
	if c := strings.Count(strings.ReplaceAll(scr, `'\''`, ""), "'"); c%2 != 0 {
		t.Fatalf("незакрытые одинарные кавычки (%d):\n%s", c, scr)
	}
	shSyntaxOK(t, "substitute-dq", scr)

	spans := regexp.MustCompile(`"[^"\n]*"`).FindAllString(scr, -1)
	if len(spans) == 0 {
		t.Fatal("substitute-ветка потеряла двойные кавычки формы (гейт стал vacuous)")
	}
	for _, full := range spans {
		span := full[1 : len(full)-1]
		if strings.ContainsAny(span, "`;&<>\\\n'!*?~#[]{}\"") {
			t.Fatalf("двойные кавычки держат shell-мета (S1-инвариант нарушен): %q", span)
		}
		s := strings.NewReplacer(`$(printf %s`, "", `$(date +%s)`, "", `$E`, "", `$EVN`, "", `$$`, "", `$p`, "", `$f`, "").Replace(span)
		if strings.Contains(s, "$") {
			t.Fatalf("двойные кавычки держат не-литеральный $-токен (%q → остаток %q): разрешены литералы/$E/$EVN/$p/$f/$$ + printf/date-формы", span, s)
		}
	}
}

// ---- P3 (задача 2 брифа): keyInstallErr ----

func TestKeyInstallErr_Sanitized_C10(t *testing.T) {
	base := fmt.Errorf("Process exited with status 1")
	out := []byte("dropbear: permission denied\x1b]0;pwn\x07 tail\x7f\n")
	ke := keyInstallErr(base, out)
	msg := ke.Error()
	c9NoCtrl(t, "keyInstallErr", msg)
	if !strings.Contains(msg, "permission denied") || !strings.Contains(msg, "tail") {
		t.Fatalf("читаемая причина ключевой установки потеряна вместо санитизации: %q", msg)
	}
	if !strings.Contains(msg, "Process exited with status 1") {
		t.Fatalf("базовая ошибка съедена: %q", msg)
	}
}
