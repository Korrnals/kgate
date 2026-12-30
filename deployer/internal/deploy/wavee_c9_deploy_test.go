package deploy

// wavee_c9_deploy_test.go — каскад-Е фикс-волна колесо-5 (нога C9-deploy):
//   P2-1 [design]: «терминальная гигиена по шву, не по call-site'ам».
//     Шов: sshRunner.exec НЕ-PTY ветка (ssh.go, конкатенация stdout+stderr)
//     возвращает stripRouterControl(...) один раз — весь роутер-вывод пакета
//     приходит уже чистым. Сайты purge.go (lockOut / бэкап-провал / bkLine /
//     retention / маркер) обёрнуты пер-сайтово как идемпотентная вторая
//     линия: фэйковый транспорт харнеса обходит шов, и регресс именно
//     сайтов проверяется через него. PTY-ветка не тронута (легальный CRLF
//     ndmc-рендера; пин rcTopLevelFields_C8).
//     Downstream-разбор (rc — по error; EGPIN/EGSHA/EGSOK/LOCK:/
//     PURGE_BACKUP=/BK_RETENTION=/PURGE-MARKER:) не ломается: в легитимных
//     значениях control-байтов нет — TestSeamDoesNotBreakVerdictParsing_C9.
//   P3-3 [security]: evidenceScript — mv публикует улику или ГРОМКО называет
//     причину и остаток .part (pre-fix обе mv-ветки молчали при отказе mv).
//   P3-3 [security]: запись пина — tmp+mv+read-back (pre-fix `echo > pin`
//     неатомарна), отказ не заявляет «пин записан».
//   P3-1 [security]: build-ipk.sh eg-block — паритет формы улики с
//     deploy-путём (tmp + sha256sum-ре-сверка + mv + -unverified +
//     ротация keep-1 без word-split).

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kgate/internal/engineguard"
)

// c9NoCtrl — фиксация инварианта «в терминал-поток control-байты не едут».
// Поднят из замыкания TestPurge_RouterEchoSanitized_C8: сайты C8 и C9 ловят
// один и тот же ассерт, второе копиирование замыкания — дубль (бриф:
// «расширь сайтами, не дублируй»).
func c9NoCtrl(t *testing.T, tag, out string) {
	t.Helper()
	if got := stripRouterControl(out); got != out {
		i := 0
		for i < len(got) && i < len(out) && got[i] == out[i] {
			i++
		}
		lo := i - 40
		if lo < 0 {
			lo = 0
		}
		hi := i + 40
		if hi > len(out) {
			hi = len(out)
		}
		t.Fatalf("%s: control byte 0x%02x протёк в терминал-поток (P2-1), позиция %d, контекст: …%q…", tag, out[i], i, out[lo:min(hi, len(out))])
	}
}

// ---- P2-1: шов не-PTY ssh.exec санитизирует stdout+stderr один раз ----

func TestExecNonPTY_SeamSanitizer_C9(t *testing.T) {
	// in-process sshd (тот же класс, что sshSim setup_test.go, но с
	// РАЗДЕЛЬНОЙ записью stdout/stderr — шов пиннуется именно на
	// конкатенации двух буферов): stdout несёт DEL, stderr —
	// OSC-титул «ESC-]0;evil-BEL» из брифа. PTY-режим: CRLF обязан выжить.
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
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
						ptyMode := false
						for req := range inReqs {
							switch req.Type {
							case "pty-req":
								ptyMode = true
								req.Reply(true, nil)
							case "exec":
								// reply ДО вывода — семантика живого sshd
								// (sshSim setup_test.go тот же приём)
								req.Reply(true, nil)
								if ptyMode {
									fmt.Fprint(ch, "ndmc-ruler\r\nrendered\r\n")
								} else {
									fmt.Fprint(ch, "ok stdout\x7fline\n")
									fmt.Fprint(ch.Stderr(), "stderr:\x1b]0;evil\x07tail\n")
								}
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: 0}))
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

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(cliSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial in-process sshd: %v", err)
	}
	t.Cleanup(func() { cli.Close() })
	s := &sshRunner{client: cli}

	t.Run("не-PTY run(): OSC из stderr съеден, содержимое читаемо", func(t *testing.T) {
		out, err := s.run("whatever")
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		c9NoCtrl(t, "шов run()", out)
		if !strings.Contains(out, "ok stdout") || !strings.Contains(out, "line") {
			t.Fatalf("stdout-содержимое потеряно вместо санитизации: %q", out)
		}
		if !strings.Contains(out, "stderr:") || !strings.Contains(out, "tail") {
			t.Fatalf("stderr-содержимое потеряно вместо санитизации: %q", out)
		}
		if strings.Contains(out, "evil") {
			t.Fatalf("OSC-титул обязан сниматься вместе с последовательностью целиком (ESC-]0;evil BEL): %q", out)
		}
	})

	t.Run("PTY ptyRun(): CRLF легален и НЕ тронут", func(t *testing.T) {
		out, err := s.ptyRun("show running-config")
		if err != nil {
			t.Fatalf("ptyRun: %v", err)
		}
		if !strings.Contains(out, "ndmc-ruler\r\nrendered\r\n") {
			t.Fatalf("PTY-ветка деградировала (шов обязан её НЕ трогать — легальный CRLF ndmc-рендера): %q", out)
		}
	})
}

// ---- P2-1: разбор вердиктов на санитизированном тексте не ломается ----

func TestSeamDoesNotBreakVerdictParsing_C9(t *testing.T) {
	legitPin := "version=1.14.11 sha256=" + c5Hex64("field")
	probe := "EGN-" + c8Nonce + "\nEGPIN-" + c8Nonce + "-BEGIN\n" + legitPin + "\nEGPIN-" + c8Nonce + "-END\nEGPOK-" + c8Nonce + "\n" +
		"sing-box version 1.14.10\n" +
		c8ShaRegion(c8Nonce, c5Hex64("alien")+"  /opt/sbin/sing-box")

	legits := map[string]string{
		"lock acquired": "LOCK:ACQUIRED pid=4242",
		"lock busy":     "LOCK:BUSY pid=4242 — purge уже идёт",
		"backup ok":     "PURGE_BACKUP=/opt/etc/kgate-backup/kgate-backup-20261227-000000.tar.gz size=20480 digest=abc123\nBK_RETENTION=kept=1 removed=1 expired=0",
		"backup none":   "PURGE_BACKUP=NONE (нечего бэкапить)",
		"marker":        "phase:kgate-purge-marker\nPURGE-MARKER:OK",
		"stack dead":    "stack stopped (verified dead)",
		"acct done":     "acct:done removed=1",
		"chan err":      "chan:ERR-still-listening tcp:2222",
		"window":        "REINSTALL_WINDOW:ABSENT",
		"probe full":    probe,
		"probe purge":   "P:1:/opt/etc/kgate/ca.crt\nP:0:/opt/etc/kgate/kgate.yaml\nKERNEL_LEFT=0\nRCU_LEFT=0\nACCT:opt=0 group=0\nCHAN:stopped-verified\nOWNERKEY:/opt/etc/ssh/authorized_keys:" + c5Hex64("owner"),
		"epoch stamped": "deploy epoch stamped",
		"sha12 echo":    "engine-guard: разбор подмены: сохранённый чужой бинарь — /opt/etc/kgate/engine-backup/deploy-sing-box-" + c5Hex64("a")[:12] + " (sha256 копии сверен с sha пробы)",
	}
	for name, out := range legits {
		if got := stripRouterControl(out); got != out {
			t.Fatalf("P2-1: легитимный эхо (%s) изменён санитайзером — в легитимных значениях control-байтов нет:\nbefore %q\nafter  %q", name, out, got)
		}
	}

	t.Run("parseEngineProbe: вердикты идентичны до/после санитизации", func(t *testing.T) {
		a1, b1, c1, d1 := parseEngineProbe(probe)
		a2, b2, c2d, d2 := parseEngineProbe(stripRouterControl(probe))
		if a1 != a2 || b1 != b2 || c1 != c2d || d1 != d2 {
			t.Fatalf("разбор пробы сломался на санитизированном тексте: (%q,%v,%q,%q) vs (%q,%v,%q,%q)", a1, b1, c1, d1, a2, b2, c2d, d2)
		}
		if !b1 || a1 != legitPin {
			t.Fatalf("фикстура легитимной пробы не читается и до санитизации: (%q,%v)", a1, b1)
		}
	})
	t.Run("parseBackupRetentionLine: идентично", func(t *testing.T) {
		out := legits["backup ok"]
		if a, b := parseBackupRetentionLine(out), parseBackupRetentionLine(stripRouterControl(out)); a != b || a == "" {
			t.Fatalf("retention-разбор сломался: %q vs %q", a, b)
		}
	})
	t.Run("parsePurgeProbe: идентично", func(t *testing.T) {
		out := legits["probe purge"]
		p1, p2 := parsePurgeProbe(out), parsePurgeProbe(stripRouterControl(out))
		if !reflect.DeepEqual(p1, p2) {
			t.Fatalf("purge-probe разбор сломался на санитизированном тексте:\n%+v\n%+v", *p1, *p2)
		}
		if !p1.present["/opt/etc/kgate/ca.crt"] {
			t.Fatal("фикстура не читается и до санитизации (харнес деградировал)")
		}
	})
}

// ---- P2-1: сайтовые эхо purge (расширение паттерна C8 новыми сайтами) ----

func TestPurge_RouterEchoSanitized_C9Sites(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	t.Run("lease-отказ (lockOut)", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.lockErrRaw = "LOCK:BUSY pid=7\x1b]0;evil\x07 — purge уже идёт\x7f\n"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх lease-отказа", out)
		if !strings.Contains(out, "purge не начат") || !strings.Contains(out, "LOCK:BUSY pid=7") || !strings.Contains(out, "purge уже идёт") {
			t.Fatalf("lease-эх потерял содержимое вместо санитизации:\n%q", out)
		}
	})

	t.Run("бэкап-провал (bkOut)", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.backupErrRaw = "PURGE_BACKUP=FAILED tar: \x1b]0;evil\x07cannot write\x9b /opt\x07\n"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх бэкап-провала", out)
		if !strings.Contains(out, "бэкап не создан") || !strings.Contains(out, "tar: cannot write /opt") {
			t.Fatalf("бэкап-эх потерял содержимое вместо санитизации:\n%q", out)
		}
	})

	t.Run("бэкап-успех: атакерское имя тара (bkLine + отчёт БЭКАП:) и хвост retention (ret)", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		// OSC внутри имени: санитайзер снимает последовательность ЦЕЛИКОМ
		// («evil» из титула уходит, «keep» после BEL остаётся)
		rr.backupRawName = "\x1b]0;evil\x07keep\x7f"
		rr.backupRawRetention = "\x07tail\x9b"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх бэкап-успеха", out)
		if !strings.Contains(out, "kgate-backup-20261227-000000keep.tar.gz") {
			t.Fatalf("PURGE_BACKUP-эх потерял tar-имя (dropout обязан оставлять читаемое):\n%q", out)
		}
		if !strings.Contains(out, "BK_RETENTION=kept=1 removed=0 expired=0tail") {
			t.Fatalf("retention-эх потерял инвентарную строку:\n%q", out)
		}
		// итоговый отчёт («БЭКАП:») — второй путь той же bkLine; санитайзер
		// стоит на присваивании, отдельного сайтового хука в отчёте нет
		i := strings.Index(out, "БЭКАП:")
		if i < 0 {
			t.Fatalf("кейс не состоялся: отчёт БЭКАП: не напечатан (харнес деградировал):\n%s", out)
		}
		tail := out[i:]
		if nl := strings.Index(tail, "\n"); nl >= 0 {
			tail = tail[:nl]
		}
		if !strings.Contains(tail, "20261227-000000keep.tar.gz") || strings.Contains(tail, "evil") {
			t.Fatalf("итоговый отчёт БЭКАП: не санитизирован/потерял имя:\n%q", tail)
		}
	})

	t.Run("post-purge маркер: эх отказа (out)", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.markerErrRaw = "mkdir: \x1b]0;evil\x07perm denied\x7f on /opt\x9b\n"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх маркер-отказа", out)
		if !strings.Contains(out, "маркер НЕ записан") || !strings.Contains(out, "perm denied on /opt") {
			t.Fatalf("маркер-эх потерял содержимое вместо санитизации:\n%q", out)
		}
	})
}

// ---- P3-3 [security]: evidenceScript — mv-отказ ГРОМКИЙ на обеих ветках ----

func TestEvidenceScript_C9LoudMvFail(t *testing.T) {
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	// C10 P1: skip «timeout applet недоступен» снят — evidenceScript теперь
	// гейтует бюджет через command -v и живёт без applet (поведенческий
	// харнес отсутствующего applet: TestEvidenceScript_AppletAbsentPublishesC10).
	s := evidenceScript("/opt/etc/kgate/engine-backup", c5Hex64("alien"))
	// обе mv-ветки обязаны иметь ГРОМКУЮ ветку отказа (pre-fix: `mv && echo`
	// при отказе mv молчит — улика не опубликована, ENOSPC не виден)
	if n := strings.Count(s, "улика не опубликована"); n < 2 {
		t.Fatalf("меньше двух ГРОМКИХ mv-отказных строк (обе ветки: сверенная и unverified), найдено %d:\n%s", n, s)
	}
	shSyntaxOK(t, "evidence-c9", s)

	// Поведенчески на живом sh: mv-intercepted (шим в PATH) → обе ветки
	// обязаны напечатать «улика не опубликована … остаётся <part>»; без
	// шима — публикация проходит (позитивный контроль, .part исчезает).
	for _, tc := range []struct {
		name     string
		body     string // содержимое «живого» движка в песочнице
		mismatch bool   // true — sha копии НЕ равна liveSHA (unverified-ветка)
	}{
		{"сверенная ветка", "live-alien-bytes", false},
		{"unverified ветка", "different-bytes", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			evDir := filepath.Join(dir, "engine-backup")
			if err := os.MkdirAll(evDir, 0o700); err != nil {
				t.Fatal(err)
			}
			body := []byte(tc.body)
			live := wantEngineSHA(body)
			if tc.mismatch {
				live = c5Hex64("alien")
			}
			// EnginePath в скрипте — константа роутера; для прогона на хосте
			// переписываем её путь в песочницу (тот же приём, что sed-реврайт
			// mips-native.test.sh), и исполняем скрипт целиком.
			eng := filepath.Join(dir, "sing-box")
			if err := os.WriteFile(eng, body, 0o700); err != nil {
				t.Fatal(err)
			}
			scr := strings.ReplaceAll(evidenceScript(evDir, live), engineguard.EnginePath, eng)
			shims := filepath.Join(dir, "shims")
			if err := os.MkdirAll(shims, 0o700); err != nil {
				t.Fatal(err)
			}
			// mv-шим: отказ с rc=1 (ENOSPC-класс), остальные утилиты — живые
			mvShim := filepath.Join(shims, "mv")
			if err := os.WriteFile(mvShim, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(shp, "-c", scr)
			// W7 quality (бриф п.9): с тем же withShimPath (без дубля PATH).
			cmd.Env = withShimPath(shims)
			out, rerr := cmd.CombinedOutput()
			got := string(out)
			c9NoCtrl(t, "вывод evidenceScript", got) // sh не эмитит control bytes — контроль формы вывода
			if !strings.Contains(got, "улика не опубликована") || !strings.Contains(got, ".part") {
				t.Fatalf("mv-отказ не дал ГРОМКОЙ строки с остатком .part (err=%v):\n%s", rerr, got)
			}
		})
	}

	// Позитив: без шима mv публикует улику и .part не остаётся.
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("clean-alien")
	eng := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(eng, body, 0o700); err != nil {
		t.Fatal(err)
	}
	good := strings.ReplaceAll(evidenceScript(evDir, wantEngineSHA(body)), engineguard.EnginePath, eng)
	out, err := exec.Command(shp, "-c", good).CombinedOutput()
	if err != nil {
		t.Fatalf("позитивный прогон evidenceScript (sh): %v\n%s", err, out)
	}
	if strings.Contains(string(out), "улика не опубликована") {
		t.Fatalf("mv не отказывал, а ГРОМКАЯ строка есть (ветка врёт):\n%s", out)
	}
	if _, serr := os.Stat(filepath.Join(evDir, "deploy-sing-box-"+wantEngineSHA(body)[:12])); serr != nil {
		t.Fatalf("сверенная улика не опубликована: %v\n%s", serr, out)
	}
	left, _ := filepath.Glob(filepath.Join(evDir, ".deploy-sing-box-*.part"))
	if len(left) != 0 {
		t.Fatalf("после публикации остался .part: %v", left)
	}
}

// ---- P3-3 [security]: висячий .part в ротации помечен, а не снесён молча ----

func TestEvidenceRetention_C9PartLoud(t *testing.T) {
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(evDir, ".deploy-sing-box-aaaa.part")
	if err := os.WriteFile(part, []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(shp, "-c", evidenceRetentionLines(evDir)).CombinedOutput()
	if err != nil {
		t.Fatalf("ротация на sh: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), ".deploy-sing-box-aaaa.part") || !strings.Contains(string(out), "не опубликована до конца") {
		t.Fatalf("висячий .part снесён молча (P3-3: хотя бы помечать):\n%s", out)
	}
	if _, serr := os.Stat(part); !os.IsNotExist(serr) {
		t.Fatal(".part после ротации обязан быть снесён (пометка — не отмена чистки)")
	}
	// позитив: без .part — ротация тихая
	out2, err := exec.Command(shp, "-c", evidenceRetentionLines(evDir)).CombinedOutput()
	if err != nil {
		t.Fatalf("ротация без .part: %v\n%s", err, out2)
	}
	if strings.Contains(string(out2), "не опубликована до конца") {
		t.Fatalf("ложная пометка при отсутствии .part:\n%s", out2)
	}
}

// ---- P3-3 [security]: запись пина атомарна (tmp+mv+read-back) ----

func TestEnginePinScript_C9AtomicPinWrite(t *testing.T) {
	// liveSHA == payload (измерен, подмены нет) — иначе C5 S2 ветка
	// unmeasured разворачивает вердикт в pinKeep и запись не происходит
	old := engineguard.Pin{Version: "1.14.11", SHA256: c5Hex64("field")}
	d := decideEnginePin(old, true, "1.14.12", c5Hex64("payload"), c5Hex64("payload"))
	if d.Action != pinWriteUpgrade {
		t.Fatalf("вердикт %v, want pinWriteUpgrade (ветка записи пина)", d.Action)
	}
	s := enginePinScript(d)
	// голая прямая запись `echo ... > PinPath` (pre-fix) недопустима:
	if strings.Contains(s, " > "+engineguard.PinPath+"\n") || strings.Contains(s, "> "+engineguard.PinPath+" 2") {
		t.Fatalf("пин пишется неатомарно (echo > pin без tmp) — security P3-3:\n%s", s)
	}
	for _, want := range []string{
		engineguard.PinPath + ".tmp.$$", // tmp-имя с $$-уникальностью (форма deploy.epoch)
		"mv -f",                         // публикация rename
		`grep -qxF`,                     // read-back точной строкой
		"пин записан deploy-путём", // успех заявляется ТОЛЬКО по read-back
		"пин НЕ записан",           // ГРОМКИЙ отказ (tmp+mv или read-back провалились)
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("атомарная запись пина потеряла %q:\n%s", want, s)
		}
	}
	shSyntaxOK(t, "pin-write-c9", s)

	// keep-ветка пина не пишет вовсе (регресс формы не касается), downgrade —
	// пишет той же атомарной формой:
	dd := decideEnginePin(engineguard.Pin{Version: "1.14.12", SHA256: c5Hex64("field")}, true, "1.14.11", c5Hex64("payload"), c5Hex64("payload"))
	if dd.Action != pinWriteDowngrade {
		t.Fatalf("вердикт %v, want pinWriteDowngrade", dd.Action)
	}
	sd := enginePinScript(dd)
	if !strings.Contains(sd, engineguard.PinPath+".tmp.$$") || !strings.Contains(sd, "пин НЕ записан") {
		t.Fatalf("downgrade-ветка потеряла атомарную форму пина:\n%s", sd)
	}
}

// ---- P3-1 [security]: build-ipk.sh eg-block — паритет формы улики ----

func TestBuildIpk_EvidenceParity_C9(t *testing.T) {
	ipk, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "build-ipk.sh"))
	if err != nil {
		t.Fatalf("build-ipk.sh: %v", err)
	}
	s := string(ipk)
	// C10 P1: sha-ре-сверка — под applet-гейтом EG_T (поле Netcraze:
	// timeout нет в PATH; голого `$(timeout 20 sha256sum`/`$(sha256sum`
	// быть не должно).
	if !strings.Contains(s, ".ipk-sing-box-") || !strings.Contains(s, `EGCP=$($EG_T sha256sum "$EGP"`) {
		t.Fatal("P3-1/C10-P1: ipk-улика пишется без tmp + sha-ре-сверки под EG_T (паритет с deploy-путём требовался)")
	}
	if !strings.Contains(s, `-unverified`) {
		t.Fatal("P3-1: нет -unverified-суффикса при расхождении (форма как deploy)")
	}
	if !strings.Contains(s, `mv -f "$EGP" "$EV"`) || !strings.Contains(s, `mv -f "$EGP" "$EGU"`) {
		t.Fatal("P3-1: публикация улики не через mv -f tmp→имя (обе ветки)")
	}
	if !strings.Contains(s, "улика не опубликована") {
		t.Fatal("P3-1: mv-отказ в ipk-ветке молчит (паритет ГРОМКОЙ строки с deploy)")
	}
	// F-7 гейт ширины (mips-native :257 пинует литерал) — не сломать
	if !strings.Contains(s, `ipk-sing-box-$(echo "$EG_SHA" | cut -c1-12)`) {
		t.Fatal("P3-1: литерал сверенного имени рассинхронизирован с гейтом mips-native (cut -c1-12)")
	}
	if !strings.Contains(s, `ls -t /opt/etc/kgate/engine-backup/ipk-sing-box-* 2>/dev/null | tail -n +2 | while IFS= read -r f; do rm -f "$f" 2>/dev/null; done`) {
		t.Fatal("P3-1: нет ротации семьи ipk-sing-box-* keep-1-предыдущий (POSIX, без word-split)")
	}
	if strings.Contains(s, "for f in $(ls") {
		t.Fatal("ротация ipk-семьи на word-split $(ls)")
	}
	// sed-реврайт харнеса mips-native видит только литеральные префиксы
	// /opt/etc/kgate/engine-backup/... — tmp-путь обязан остаться литералом
	if !strings.Contains(s, `EGP=/opt/etc/kgate/engine-backup/.ipk-sing-box-`) {
		t.Fatal("tmp-улика потеряла литеральный префикс (харнес mips-native не перепишет её в песочницу)")
	}

	// ---- C10 P2 (design D2): паритет атомарности пина/бэкапа ----
	// pin-write: форма deploy-пинов (enginePinScript): echo → tmp.$$, mv,
	// grep -qxF read-back; прямая запись в $EG_PIN запрещена.
	for _, want := range []string{
		`EG_PT="$EG_PIN.tmp.$$"`,
		`mv -f "$EG_PT" "$EG_PIN"`,
		`grep -qxF "version=$EG_DECL_VER sha256=$EG_DECL_SHA" "$EG_PIN"`,
		`rm -f "$EG_PT" 2>/dev/null`,
		// W7 design F-4: исход «mv ок, но read-back разошёлся», каталог-ловушка
		// и честный mv-отказ — три РАЗНЫЕ ГРОМКИЕ строки (была одна слитная
		// «tmp+mv или read-back не прошли», врала про неизменность диска во
		// второй); форма — зеркало enginePinScript (гейт множества ниже).
		`mv temp-пина прошёл, но read-back разошёлся`,
		`— КАТАЛОГ (mv temp-пина положил tmp внутрь`,
		`пин НЕ записан (tmp или mv отказали`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("C10 P2/W7 F-4: pin-write потерял форму tmp+mv+read-back (%q)", want)
		}
	}
	if n := strings.Count(s, `EG_PT="$EG_PIN.tmp.$$"`); n != 2 {
		t.Fatalf("C10 P2: атомарная запись пина обязательна на обеих write-ветках (accept/fresh), найдено %d", n)
	}
	for _, want := range []string{`mv temp-пина прошёл, но read-back разошёлся`, `— КАТАЛОГ (mv temp-пина положил tmp внутрь`, `пин НЕ записан (tmp или mv отказали`} {
		if n := strings.Count(s, want); n != 2 {
			t.Fatalf("W7 F-4: ГРОМКАЯ строка pin-write (%q) обязана стоять на обеих write-ветках, найдено %d", want, n)
		}
	}
	if strings.Contains(s, `sha256=$EG_DECL_SHA" > "$EG_PIN"`) {
		t.Fatal("C10 P2: прямой echo в $EG_PIN остался (неатомарная ветка)")
	}
	if strings.Contains(s, "tmp+mv или read-back не прошли") {
		t.Fatal("W7 F-4: слитая прежняя строка pin-write жива (mv-отказ и read-back не различаются)")
	}

	// ---- W7 design F-4 (бриф п.4): РАВЕНСТВО МНОЖЕСТВ ГРОМКИХ строк
	// pin-write Go↔build-ipk (зеркалирование + ассерт). Нормализация:
	// engineguard.PinPath ↔ "$EG_PIN" (Go embed-ит константу, postinst —
	// переменную с тем же значением). ----
	goSet := c11PinWriteLouds(enginePinScript(enginePinDecision{
		Action: pinWriteUpgrade,
		Line:   "version=1.14.12 sha256=" + strings.Repeat("cd", 32),
		Reason: "parity",
	}))
	ipkSet := c11PinWriteLouds(s)
	if len(goSet) != 3 || len(ipkSet) != 3 {
		t.Fatalf("W7 F-4: множества pin-write-строк неполные (go=%d ipk=%d):\nGO:\n%s\nIPK:\n%s", len(goSet), len(ipkSet), strings.Join(goSet, "\n"), strings.Join(ipkSet, "\n"))
	}
	if !reflect.DeepEqual(goSet, ipkSet) {
		t.Fatalf("W7 F-4: ГРОМКИЕ строки pin-write рассинхронизированы Go↔postinst:\nGO:\n%s\nIPK:\n%s", strings.Join(goSet, "\n---\n"), strings.Join(ipkSet, "\n---\n"))
	}
	// backup-write (ENOSPC-класс design-5): cp → tmp, mv по успеху —
	// refresh/seed в postinst (переменная EG_BAK) и seed в preinst (литерал).
	for _, want := range []string{
		`cp -f /opt/sbin/sing-box "$EG_BT" 2>/dev/null && mv -f "$EG_BT" "$EG_BAK"`,
		`EG_BT=/opt/etc/kgate/engine-backup/sing-box.tmp.$$`,
		`rm -f "$EG_BT" 2>/dev/null`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("C10 P2: backup-write не в форме tmp+mv (%q)", want)
		}
	}
	// ---- C10 P3 (security P3-5): уборка .part поднята над всеми ветвями ----
	// loud-цикл обязан СТОЯТЬ ДО tamper-гейта: accept/«бэкап не совпал» тоже
	// чистят осиротевшие .part (до фикса висели до следующего sha-match).
	iClean := strings.Index(s, `.ipk-sing-box-*.part; do if [ -e "$p" ]`)
	iGate := strings.Index(s, `if [ -n "$EG_OLD_SHA" ]`)
	if iClean < 0 || iGate < 0 || iClean > iGate {
		t.Fatalf("C10 P3: уборка .part не поднята над tamper-гейтом (clean@%d gate@%d)", iClean, iGate)
	}
	// ---- C10 P1: eg-block живёт без applet timeout + не виснет на не-regular ----
	if !strings.Contains(s, `EG_T=""; command -v timeout >/dev/null 2>&1 && EG_T="timeout 20"`) || !strings.Contains(s, `$EG_T sha256sum`) {
		t.Fatal("C10 P1: eg-block не гейтует timeout-applet (голый timeout на роутере без него)")
	}
	if strings.Contains(s, "; timeout ") || strings.Contains(s, "=timeout ") {
		t.Fatal("C10 P1: в eg-block остался голый вызов timeout")
	}
	if !strings.Contains(s, `[ -f /opt/sbin/sing-box ]`) || !strings.Contains(s, `НЕ regular-файл`) {
		t.Fatal("C10 P1: eg-block потерял [ -f ] skip с ГРОМКОЙ строкой (postinst без Go-ctx, FIFO-ловушка)")
	}
}
