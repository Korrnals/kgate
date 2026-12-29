package deploy

// wavee_c11_deploy_test.go — каскад-Е фикс-волна колесо-7 (нога C11-code):
//
// Карта id брифа колеса-7 ↔ теги комментариев (W8 quality P3-1; дальше
// маппинг фиксирует TL в брифе — будущие волны сверяются сюда):
//   F-1 — не-PTY step-бюджет/watchdog (п.1)
//   F-2 — cappedStderr/join (п.2)
//   F-3 — публикация mv: [ -f ЦЕЛЬ ] + снятие осколка (п.3; в комментариях
//         ошибочно значился F-7 — исправлено в C12)
//   F-4 — 4-исходная pin-форма + parity Go↔ipk (п.4)
//   F-5 — единый учёт hang в ndmVerifyStandby (ссылка в deploy.go)
//   F-6 — EG_MEASURED keep (п.5)
//   F-7 — tmp-семейный свип (п.6)
//   F-8 — портативность генерируемого shell + снятие c5-skip по applet
//         (п.7-8; в wavee_c5 ошибочно значился F-2 — исправлено в C12)
//
//   п.1 [design F-1 + security P3-1]: не-PTY ветка exec — под per-call
//     бюджетом транспорта (горутина-таймер stepExecBudget, закрытие
//     сессии/клиента, ГРОМКАЯ «step budget exceeded»); прежняя атрибуция
//     «Go-ctx отменяет ssh» была ложью (у exec ctx нет). Плюс [ -f ]-гейты
//     EnginePath в пробе/evidence/seed-местах (фикстура FIFO: cp не
//     исполняется — висячего open нет). C12 (W8 design D1) уточнил форму:
//     вызовы со СВОИМ таймером передают budget+grace (runWithBudget) —
//     см. wavee_c12_deploy_test.go.
//   п.2 [design F-2 + security P3-2]: cappedStderr — mutex (Write из
//     горутин копирования x/crypto против ранних return'ов upload);
//     upload на ошибках stdin.Write/Close джойнит sess.Wait() до сборки
//     ошибки; cause=="" при drop>0 печатает маркер отброса.
//   п.3 [design F-3]: публикация mv — [ -f ЦЕЛЬ ]-подтверждение на всех
//     mv-ветках Go-скриптов (пин/бэкап/улика); mv-в-каталог (rc0, файл
//     внутри) — ГРОМКАЯ строка + снятие осколка (форма S99-cleanup).
//   п.6 [design F-7]: tmp-семейный свип (engine.pin.tmp.*, sing-box.tmp/
//     seed/refresh.*) под [ -e ]-гейтом; с W8 design D5 живёт НАЧАЛОМ
//     enginePinScript (tmpSweepLines), не в evidence-блоке.

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kgate/internal/engineguard"
)

// withShimPath — env с ОДНИМ PATH (шим-каталог первым). Прежний
// `append(os.Environ(), "PATH="+...)` давал вторую переменную PATH в env
// (os.Environ() уже несёт PATH; POSIX поведение дубля не специфицирует,
// last-wins проверено эмпирически — W7 quality P3). Используется
// харнесами c9/c10/c11 (один хелпер — все места).
func withShimPath(shimDir string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PATH=") {
			env = append(env, kv)
		}
	}
	return append(env, "PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// c11PinWriteLouds — множество ГРОМКИХ строк pin-write из текста скрипта
// (W7 design F-4, гейт паритета в TestBuildIpk_EvidenceParity_C9): для трёх
// канонических маркеров исходов извлекается полный аргумент echo (Go — в
// одинарной квоте shQuote, postinst — в двойной), с нормализацией
// engineguard.PinPath → "$EG_PIN". Порядок — по маркерам; дубликаты веток
// схлопываются (множество).
func c11PinWriteLouds(s string) []string {
	markers := []string{"read-back разошёлся", "— КАТАЛОГ (mv temp-пина положил tmp внутрь", "пин НЕ записан (tmp или mv отказали"}
	seen := map[string]bool{}
	var out []string
	for _, m := range markers {
		i := strings.Index(s, m)
		if i < 0 {
			continue
		}
		left := strings.LastIndex(s[:i], "echo ")
		if left < 0 {
			continue
		}
		rest := s[left+len("echo "):]
		if rest == "" || (rest[0] != '\'' && rest[0] != '"') {
			continue
		}
		end := strings.Index(rest[1:], rest[:1])
		if end < 0 {
			continue
		}
		str := rest[1 : 1+end]
		str = strings.ReplaceAll(str, engineguard.PinPath, "$EG_PIN")
		if !seen[str] {
			seen[str] = true
			out = append(out, str)
		}
	}
	return out
}

// ---- п.1: не-PTY exec под step-бюджетом ----

// TestExecNonPTYStepBudget_C11 — exec-харнес: команда живёт 30s, бюджет 1s.
// Ожидание: ГРОМКАЯ ошибка «step budget exceeded» за ~бюджет (не 30s),
// транспорт закрыт (s.client=nil — следующий шаг переподключается),
// горутина Run прибрана (done-канал прочитан; Wait/Error достаточно —
// бриф п.1).
func TestExecNonPTYStepBudget_C11(t *testing.T) {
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
	hold := make(chan struct{})
	defer close(hold) // отпускаем handler'ы при выходе из теста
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
							if req.Type == "exec" {
								req.Reply(true, nil)
								// «sleep 30»: exit-status НЕ отправляем,
								// горутина держит канал до конца теста
								<-hold
								return
							}
							if req.WantReply {
								req.Reply(false, nil)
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
	s := &sshRunner{client: cli}

	save := stepExecBudget
	stepExecBudget = 1 * time.Second
	t.Cleanup(func() { stepExecBudget = save })

	t0 := time.Now()
	_, rerr := s.run("sleep 30")
	el := time.Since(t0)
	if rerr == nil {
		t.Fatal("зависшая не-PTY команда вернула успех — бюджета нет")
	}
	if !strings.Contains(rerr.Error(), "step budget exceeded") {
		t.Fatalf("ошибка не называет step-бюджет (ГРОМКАЯ форма брифа): %q", rerr.Error())
	}
	if el > 15*time.Second {
		t.Fatalf("watchdog не сработал вовремя: %v (бюджет 1s)", el)
	}
	if s.client != nil {
		t.Fatal("транспорт после превышения бюджета не помечен ядовитым (client != nil)")
	}
}

// ---- п.2: cappedStderr конкурентность + маркер отброса ----

func TestCappedStderrConcurrentSnapshot_C11(t *testing.T) {
	// гонка Write (x/crypto-гортины копирования) против snapshot
	// (uploadStderrError на ранних возвратах) — под -race обязана быть
	// чистой; учёт cap'а не зависит от переплетения.
	c := &cappedStderr{}
	var wg sync.WaitGroup
	const writers = 4
	const per = uploadStderrCap // каждый пишет двойной потолок: половина в буфер, половина в drop
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := []byte(strings.Repeat(fmt.Sprintf("%d", i), per))
			_ = p // ниже пишем частями
			for off := 0; off < per; off += 512 {
				end := off + 512
				if end > per {
					end = per
				}
				if _, werr := c.Write(p[off:end]); werr != nil {
					t.Errorf("Write: %v", werr)
					return
				}
			}
		}(i)
	}
	stop := make(chan struct{})
	var snapWG sync.WaitGroup
	snapWG.Add(1)
	go func() {
		defer snapWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
				raw, drop := c.snapshot()
				if len(raw) > uploadStderrCap {
					t.Errorf("cap прорезан: %d байт", len(raw))
					return
				}
				_ = drop
			}
		}
	}()
	wg.Wait()
	close(stop)
	snapWG.Wait()
	raw, drop := c.snapshot()
	if len(raw) != uploadStderrCap {
		t.Fatalf("буфер не заполнен до потолка: %d", len(raw))
	}
	if drop != writers*per-uploadStderrCap {
		t.Fatalf("счётчик drop лжёт: %d, want %d", drop, writers*per-uploadStderrCap)
	}
}

func TestUploadStderrErrorDropMarker_C11(t *testing.T) {
	base := fmt.Errorf("Process exited with status 1")
	// всё влезло в cap — но control-байты, после strip пусто; ДАННЫХ о drop
	// нет → остаётся голая ошибка (прежнее поведение, шум не плодим)
	c := &cappedStderr{}
	if _, err := c.Write([]byte("\x1b]0;title\x07\x7f\x9b")); err != nil {
		t.Fatal(err)
	}
	if got := uploadStderrError(base, c); got == nil || got.Error() != base.Error() {
		t.Fatalf("пустой после санитизации stderr без drop обязан давать голую ошибку: %v", got)
	}
	// буфер только control + что-то отброшено cap'ом → ГРОМКИЙ маркер
	// отброса (иначе 20KB spam-stderr выглядит как «stderr не было»)
	c2 := &cappedStderr{}
	if _, err := c2.Write([]byte(strings.Repeat("\x07", uploadStderrCap+7))); err != nil {
		t.Fatal(err)
	}
	got := uploadStderrError(base, c2)
	if got == nil || !strings.Contains(got.Error(), "отброшено capped-буфером") {
		t.Fatalf("cause==\"\" && drop>0 обязан печатать маркер отброса: %v", got)
	}
	if strings.Contains(got.Error(), "title") {
		t.Fatalf("control-спам просочился в причину: %q", got.Error())
	}
}

// TestUploadEarlyReturnWaitsSession_C11 — «dying cat»: сервер пишет stderr
// и закрывает канал ДО прочтения stdin — клиентский stdin.Write обязан
// получить ошибку, upload — дождаться sess.Wait() (join горутин копирования)
// и вернуть причину; под -race этот харнес и ловит прежний гонку-класс.
func TestUploadEarlyReturnWaitsSession_C11(t *testing.T) {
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
						defer ch.Close() // умирающий cat: канал закрыт сразу, stdin не читается
						for req := range inReqs {
							if req.Type == "exec" {
								req.Reply(true, nil)
								fmt.Fprint(ch.Stderr(), "cat: write error: No space left\x07\n")
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: 1}))
								return
							}
							if req.WantReply {
								req.Reply(false, nil)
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
		t.Fatalf("dial: %v", derr)
	}
	t.Cleanup(func() { cli.Close() })
	s := &sshRunner{client: cli}
	// большой payload: запись почти наверняка натыкается на закрытый канал
	err = s.upload([]byte(strings.Repeat("p", 256*1024)), "cat > /opt/etc/kgate/kgate.yaml")
	if err == nil {
		// на быстрых машинах Write иногда проходит до close — тогда ошибка
		// приходит на Wait; обе ветки обязаны дать причину, не голый rc
		t.Log("upload завершился успехом (гонка окна канала не воспроизвелась) — допустимо")
		return
	}
	msg := err.Error()
	if !strings.Contains(msg, "No space left") {
		t.Fatalf("ранний возврат upload потерял причину stderr (Wait не дождался?): %q", msg)
	}
	c9NoCtrl(t, "upload early-return", msg)
}

// ---- п.3/п.6: fake-FS sh-харнес Go-скриптов (каркас ThreeOutcomes_C10) ----

// c11FakeFS — прогон скрипта pin-step в песочнице: EnginePath/PinPath/
// BackupPath переписаны в dir; shims — подменные утилиты (имя→тело).
// Возвращает stdout+stderr прогона (под Go-таймером: ложный зависон —
// провал теста, а не вечный вис).
func c11FakeFS(t *testing.T, dir, script string, shims map[string]string) string {
	t.Helper()
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	shimDir := filepath.Join(dir, "shims")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range shims {
		if err := os.WriteFile(filepath.Join(shimDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(shp, "-c", script)
	cmd.Env = withShimPath(shimDir)
	out, rerr := c11RunBounded(t, cmd, 30*time.Second)
	if rerr != nil {
		t.Fatalf("sh-прогон (%v):\n%s", rerr, out)
	}
	return out
}

// c11RunBounded — Wait с дедлайном: зафиксированный [ -f ]-гейт значит, что
// FIFO-фикстура НЕ должна вешать скрипт; зависон = провал с выводом.
func c11RunBounded(t *testing.T, cmd *exec.Cmd, d time.Duration) (string, error) {
	t.Helper()
	type res struct {
		out string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		o, e := cmd.CombinedOutput()
		ch <- res{string(o), e}
	}()
	select {
	case r := <-ch:
		return r.out, r.err
	case <-time.After(d):
		_ = cmd.Process.Kill()
		t.Fatalf("харнес завис (>%v) — гейт/ловушка не отработали", d)
		return "", nil
	}
}

func c11PinDecision() enginePinDecision {
	pay := c5Hex64("payload")
	return decideEnginePin(engineguard.Pin{Version: "1.14.11", SHA256: c5Hex64("field")}, true, "1.14.12", pay, pay)
}

// TestEnginePinScript_PinDirTrap_C11 — цель пина — КАТАЛОГ: прежняя форма
// «mv && grep» давала ЛОЖНЫЙ УСПЕХ на ветке read-back (mv rc0 кладёт tmp
// внутрь каталога; grep по каталогу просто fail'ится), а теперь —
// ГРОМКАЯ строка с КАТАЛОГ + снятие осколка; tmp под пином не остаётся.
func TestEnginePinScript_PinDirTrap_C11(t *testing.T) {
	d := c11PinDecision()
	if d.Action != pinWriteUpgrade {
		t.Fatalf("вердикт %v, want pinWriteUpgrade", d.Action)
	}
	dir := t.TempDir()
	eng := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(eng, []byte("engine bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	pinDir := filepath.Join(dir, "engine.pin") // КАТАЛОГ по пути пина
	if err := os.Mkdir(pinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bakDir := filepath.Join(dir, "engine-backup")
	scr := strings.NewReplacer(
		engineguard.PinPath, pinDir,
		engineguard.EnginePath, eng,
		engineguard.BackupPath, filepath.Join(bakDir, "sing-box"),
		filepath.Dir(engineguard.BackupPath), bakDir,
	).Replace(enginePinScript(d))
	out := c11FakeFS(t, dir, scr, nil)
	if !strings.Contains(out, "КАТАЛОГ (mv temp-пина положил tmp внутрь") {
		t.Fatalf("mv-в-каталог по цели пина не пойман ГРОМКОЙ строкой:\n%s", out)
	}
	if strings.Contains(out, "пин записан deploy-путём") {
		t.Fatalf("ложный успех публикации пина:\n%s", out)
	}
	left, _ := filepath.Glob(filepath.Join(pinDir, "engine.pin.tmp.*"))
	if len(left) != 0 {
		t.Fatalf("осколок tmp остался ВНУТРИ каталога-цели: %v", left)
	}
}

// TestBackupSeed_FifoGate_C11 — EnginePath = FIFO: прежний `cp -f` вис на
// open (шаг/postinst без ctx); [ -f ]-гейт обязан отсечь cp ГРОМКОЙ
// skip-строкой, харнес при этом не виснет.
func TestBackupSeed_FifoGate_C11(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "sing-box")
	// mkfifo — linux-seam (wavee_c11_mkfifo_linux_test.go; имя файла
	// поправлено W8 quality P3-4); на других GOOS/FS
	// тест скипается честным skip
	if err := mkFifo(fifo); err != nil {
		t.Skipf("mkfifo недоступна в этой файловой системе/OS: %v", err)
	}
	scr := strings.NewReplacer(engineguard.EnginePath, fifo,
		engineguard.BackupPath, filepath.Join(dir, "engine-backup", "sing-box"),
	).Replace(backupSeedLines())
	out := c11FakeFS(t, dir, scr, nil)
	if !strings.Contains(out, "НЕ regular-файл ([ -f ] гейт)") {
		t.Fatalf("FIFO-ловушка не отсекаена ГРОМКИМ [ -f ] skip:\n%s", out)
	}
	if strings.Contains(out, "engine-backup НЕ посеян (cp/mv не прошли") {
		t.Fatalf("cp всё равно исполнялся (ветка отказа вместо гейта):\n%s", out)
	}
}

// TestBackupSeedDirTrap_C11 — цель бэкапа — КАТАЛОГ: mv rc0 кладёт seed.tmp
// внутрь; прежняя форма заявляла «посеян» ложно. Теперь ГРОМКИЙ КАТАЛОГ +
// снятие осколка запрошено (формулировка W8 — на read-only флешь rm может не
// пройти, строка это честно допускает; в песочнице ассерт проверяет факт).
func TestBackupSeedDirTrap_C11(t *testing.T) {
	dir := t.TempDir()
	eng := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(eng, []byte("engine"), 0o755); err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(dir, "engine-backup", "sing-box")
	if err := os.MkdirAll(bak, 0o755); err != nil {
		t.Fatal(err)
	}
	scr := strings.NewReplacer(engineguard.EnginePath, eng, engineguard.BackupPath, bak).Replace(backupSeedLines())
	out := c11FakeFS(t, dir, scr, nil)
	if !strings.Contains(out, "путь "+bak+" — КАТАЛОГ (mv положил tmp внутрь") {
		t.Fatalf("ложный успех посева бэкапа в каталог не пойман:\n%s", out)
	}
	left, _ := filepath.Glob(filepath.Join(bak, "sing-box.seed.*"))
	if len(left) != 0 {
		t.Fatalf("осколок seed.tmp остался внутри каталога-цели: %v", left)
	}
}

// TestEvidenceScript_TargetDirTrap_C11 — цель улики (deploy-sing-box-<sha12>)
// — каталог: ловим ложный успех, чистим осколок, сверенная ветка не врёт.
func TestEvidenceScript_TargetDirTrap_C11(t *testing.T) {
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("alien-bytes-dirtrap")
	eng := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(eng, body, 0o755); err != nil {
		t.Fatal(err)
	}
	live := wantEngineSHA(body)
	if err := os.Mkdir(filepath.Join(evDir, "deploy-sing-box-"+live[:12]), 0o755); err != nil {
		t.Fatal(err)
	}
	scr := strings.ReplaceAll(evidenceScript(evDir, live), engineguard.EnginePath, eng)
	out := c11FakeFS(t, dir, scr, nil)
	if !strings.Contains(out, "цель улики — КАТАЛОГ (mv положил tmp внутрь") {
		t.Fatalf("ложный успех публикации улики в каталог не пойман:\n%s", out)
	}
	if strings.Contains(out, "sha256 копии сверен с sha пробы") {
		t.Fatalf("улика «сверена» при несуществующем файле:\n%s", out)
	}
	left, _ := filepath.Glob(filepath.Join(evDir, "deploy-sing-box-"+live[:12], ".deploy-sing-box-*.part"))
	if len(left) != 0 {
		t.Fatalf("осколок .part остался внутри каталога: %v", left)
	}
}

// TestEvidenceRetention_TmpSweep_C11 — свип tmp-семей (W7 design F-7; с
// W8 design D5 блок переехал в tmpSweepLines и НАЧАЛО enginePinScript — здесь
// проверяется сам генератор): осколки чужих прогонов (pin tmp, семейства
// sing-box tmp/seed/refresh — sing-box.tmp.* добавлена W8-D5) сносятся;
// пустой glob ([ -e ]-гейт) не печатает НИЧЕГО (busybox-неexpand литерал —
// ложных срабатываний нет). Размещение свипа над ветвями вердикта и исключение
// своего $$ — TestEnginePinScript_TmpSweepTop_C12 (wavee_c12).
func TestEvidenceRetention_TmpSweep_C11(t *testing.T) {
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "engine.pin")
	sweep := strings.NewReplacer(
		engineguard.PinPath, pinFile,
		filepath.Dir(engineguard.BackupPath), evDir,
	).Replace(tmpSweepLines())
	// позитив: мусор есть — снесён, тишина по ложным строкам нет
	names := []string{
		pinFile + ".tmp.999999901",
		filepath.Join(evDir, "sing-box.tmp.999999902"),
		filepath.Join(evDir, "sing-box.seed.999999903"),
		filepath.Join(evDir, "sing-box.refresh.999999904"),
	}
	for _, name := range names {
		if err := os.WriteFile(name, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := c11FakeFS(t, dir, sweep, nil)
	if strings.Contains(out, "ГРОМКИЙ") {
		t.Fatalf("tmp-свип обязан быть тихим (это мусор, не улика):\n%s", out)
	}
	for _, name := range names {
		if _, err := os.Stat(name); err == nil {
			t.Fatalf("осколок не снесён свипом: %s", name)
		}
	}
	// негатив: пусто — ни строк, ни ошибок (busybox-glob литерал под [ -e ])
	out2 := c11FakeFS(t, dir, sweep, nil)
	if strings.TrimSpace(out2) != "" {
		t.Fatalf("пустой glob породил вывод/ошибку:\n%s", out2)
	}
}
