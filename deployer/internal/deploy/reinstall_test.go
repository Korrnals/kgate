// reinstall_test.go — тесты `kgate reinstall` (волна D, фаза P2 контракта
// ADR-0005 / архком KGATE/P3). Роутер — in-memory эмулятор reinstallRouter
// (транспортный сеам; консольная механика Runner продовая — прецедент
// purgeRouter/purge_test.go). Пины:
//
//	happy-path  — порядок вербов: пробы/CA/снапшот/бэкап/staging в ЗЕЛЁНОЙ
//	              фазе, ndm-дельты ИСПРАВИТЕЛЬНО в окне (zero-delta пин),
//	              swap → старт → гейт → СНОС blue → save → client-kit;
//	broken-green — гейт красный: blue восстановлен байт-в-байт, Proxy0 в
//	              running-config, честный fail-loud, СНОСА нет (zero-teardown);
//	backup-fail — abort ДО окна (ноль мутаций);
//	CA          — MustReuse: расхождение/отсутствие/неполнота = fail-loud ДО
//	              окна; zero ndm в зелёной фазе; штампы окна clear-on-done.
//
// Слепые зоны эмулятора (честно, зеркало purge_test.go): ssh-обрывы посреди
// скрипта не эмулируются (fault-injection по фазовым маркерам); pty-нюансы
// ndmc-рендера не моделируются (ptyRun==run по семантике); реальный shell
// скриптов не исполняется — диспетчер исполняет Go-зеркало эффектов.
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
	"kgate/internal/osc"
)

// ---- эмулятор роутера ----

const (
	blueKgateContent = "BLUE-BIN-KGATE"
	blueSbContent    = "BLUE-BIN-SINGBOX"
	blueNdmContent   = "BLUE-NDM-SCRIPT"
	blueS99Content   = "BLUE-S99"
	blueConfigJSON   = "LIVE-CONFIG-JSON-OPERATOR"
	blueKgateYAML    = "LIVE-KGATE-YAML-OPERATOR"
	routerCAContent  = "ROUTER-CA-PEM"
)

// reinstallRouter — in-memory роутер: файлы, ndm running-config/route,
// процессы, fault-injection по фазовым маркерам reinstall. Неизвестный
// скрипт = fail-loud (зеркало purgeRouter).
type reinstallRouter struct {
	t             *testing.T
	files         map[string]string
	events        []string
	runningCfg    []string
	routeRows     []string
	psEngineAlive bool
	stackUp       bool
	// unameArch — ответ эмулятора на read-only пробу «uname -m» (гейт H6 в
	// reinstallGreenPhase g3b, payload_arch_test.go). Пусто = проба ничего не
	// вернула («не прочитано»). Гейт активен только при реальном (>1MiB)
	// Payload, которого в остальных reinstall-тестах нет (embed-заглушка) —
	// ветка затрагивает только H6-тесты.
	unameArch string
	// greenInstalled — swap состоялся, restore ещё нет (модель «green на диске»);
	// brokenGreen — green-поколение битое: его Proxy0 читается down.
	greenInstalled bool
	brokenGreen    bool
	leaseBusy      bool
	failWinprobe   bool // ошибка транспорта пробы штампа окна (fail-open пин A1 #2)
	failBlueprobe  bool // ошибка транспорта пробы blue-асайда (5A design F2)
	failBackup     bool
	failStage      bool
	failStop       bool
	failSwap       bool
	failRestore    bool
	failNdmDelta   bool
	stagingDir     string
	// --- P4 персистентный бэкап ---
	hasBackupTar   bool   // персистентный тар есть на флеше (от прошлого прогона)
	backupTarCA    string // ca.crt-член тара (источник пина P4)
	backupDigestOK bool   // digest-чек state↔тар (false = mismatch-фейк)
	// --- каскад A1: координация (lease/штамп окна) ---
	windowStampBody string // тело штампа reinstall.window, видимое пробе ("" = нет)
	windowOpened    int64  // opened из последнего тела взвода (пин A1 #1)
	// armFakeOk — эмуляция прежнего false-armed скрипта (фикс-волна 5A design
	// F1): текст «armed» напечатан, штамп на диске НЕ появился (EROFS/ENOSPC
	// под mv); caller read-back обязан это поймать.
	armFakeOk bool
	// armCatFails — эмуляция ENOSPC mid-write (фикс-волна 5C security P2):
	// cat обрезает тело, mv переносит обрезок успешно («armed» rc=0) —
	// read-back обязан отказать по классу, не по presence.
	armCatFails bool
	// blueProbeRaw — верbatim-ответ blue-зонда при rc=0 (фикс-волна 5C
	// security P3: вывод без REINSTALL_BLUE:ABSENT/PRESENT = материал
	// отката НЕ доказан как отсутствующий → гейт обязан отказать).
	// nil = поведение по умолчанию (по seeded-файлам).
	blueProbeRaw *string
	// --- фикс-волна 4A design P2-1: симметричный гейт deploy.epoch ---
	deployEpochBody string // тело штампа deploy.epoch, видимое пробе ("" = нет)
	failEpochprobe  bool   // ошибка транспорта пробы deploy.epoch (fail-open пин)
	failEpochstamp  bool   // ошибка транспорта взвода epoch (5C design P2-1: провал = отказ входа)
}

func newReinstallRouter(t *testing.T) *reinstallRouter {
	return &reinstallRouter{t: t, files: map[string]string{}}
}

func (rr *reinstallRouter) event(e string) { rr.events = append(rr.events, e) }

func (rr *reinstallRouter) saw(e string) bool {
	for _, x := range rr.events {
		if x == e {
			return true
		}
	}
	return false
}

func (rr *reinstallRouter) eventIndex(e string) int {
	for i, x := range rr.events {
		if x == e {
			return i
		}
	}
	rr.t.Fatalf("событие %q не найдено", e)
	return -1
}

// seedReinstallInstalled — роутер ПОСЛЕ полной установки (живой blue).
func (rr *reinstallRouter) seedReinstallInstalled() {
	rr.files["/opt/sbin/kgate"] = blueKgateContent
	rr.files["/opt/sbin/sing-box"] = blueSbContent
	rr.files["/opt/etc/ndm-commands.sh"] = blueNdmContent
	rr.files["/opt/etc/init.d/S99kgate"] = blueS99Content
	rr.files["/opt/etc/sing-box/config.json"] = blueConfigJSON
	rr.files["/opt/etc/kgate/kgate.yaml"] = blueKgateYAML
	rr.files["/opt/etc/kgate/ca.crt"] = routerCAContent
	rr.files["/opt/etc/kgate/client.crt"] = "CLIENT-CRT"
	rr.files["/opt/etc/kgate/client.key"] = "CLIENT-KEY"
	rr.files["/opt/etc/kgate/server.crt"] = "SERVER-CRT"
	rr.files["/opt/etc/kgate/server.key"] = "SERVER-KEY"
	rr.stackUp = true
	rr.psEngineAlive = true
	rr.runningCfg = []string{
		"! $$ config",
		"ip route 0.0.0.0/0 Proxy0",
		"ip route 77.88.8.8 Proxy0",
		"interface Proxy0",
		"  description kgate-tunnel",
	}
	rr.routeRows = []string{
		"Destination Gateway Interface",
		"0.0.0.0/0 192.168.1.1 Proxy0",
		"77.88.8.8/32 192.168.1.1",
	}
}

// localCADir — локальный клиентский комплект: ca.crt с заданным содержимым.
func localCADir(t *testing.T, caContent string) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte(caContent), 0o600); err != nil {
		t.Fatalf("локальный ca.crt: %v", err)
	}
	return dir
}

func reinstallTestConfig(t *testing.T, caContent string) *model.Config {
	c := seedClientConfig()
	c.API.CA = filepath.Join(localCADir(t, caContent), "ca.crt")
	return c
}

func newReinstallTestRunner(t *testing.T, rr *reinstallRouter, c *model.Config) *Runner {
	return &Runner{c: c, dry: false, color: false, ssh: rr}
}

// stubReinstallTimers — нулевые паузы гейтов/проб (сеамы var, прецедент
// gateProbePause); возвращает restore-функцию.
func stubReinstallTimers(t *testing.T) func() {
	savedGatePause, savedPreSleep := gateProbePause, oscPreStabilizeSleep
	savedSettleSleep, savedBootSleep := oscSettleSleep, oscAxesBootSleep
	gateProbePause = 0
	oscPreStabilizeSleep = func(time.Duration) {}
	oscSettleSleep = func(time.Duration) {}
	oscAxesBootSleep = func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = savedGatePause
		oscPreStabilizeSleep = savedPreSleep
		oscSettleSleep = savedSettleSleep
		oscAxesBootSleep = savedBootSleep
	})
	return func() {}
}

// reinstallGreenAxes — зелёный health-снапшот осей (прод — client.HealthSnapshot).
func reinstallGreenAxes() osc.Snapshot {
	green := func(det string) osc.Axis { return osc.Axis{OK: true, Detail: det} }
	return osc.Snapshot{
		Schema: osc.SnapshotSchema, Cmd: "deploy", TakenAt: "2026-12-27T00:00:00Z",
		Proxy0:   green("proxy0 up"),
		DNSIn:    green("dns-in ok"),
		NdnProxy: green("ndnproxy ok"),
		NDM:      green("ndm ok"),
		Bindings: map[string]string{},
	}
}

// stubReinstallPull — перехват client-kit pull (сеть не диалится) + снятие
// чека payload (тестовый бинарь несёт заглушку — behavioral-тесты её снимают).
func stubReinstallPull(t *testing.T) *bool {
	pulled := false
	saved := reinstallPullClientKitFn
	reinstallPullClientKitFn = func(r *Runner) error {
		pulled = true
		return nil
	}
	t.Cleanup(func() { reinstallPullClientKitFn = saved })
	savedCheck := reinstallPayloadCheck
	reinstallPayloadCheck = func() bool { return false }
	t.Cleanup(func() { reinstallPayloadCheck = savedCheck })
	return &pulled
}

func (rr *reinstallRouter) proxy0Render() string {
	if rr.brokenGreen && rr.greenInstalled {
		return "interface Proxy0\n  state: down"
	}
	return "interface Proxy0\n  state: up"
}

func (rr *reinstallRouter) oscPreOutput() string {
	return strings.Join([]string{
		"KGATE_OSC_PRE=start",
		strings.Join(rr.runningCfg, "\n"),
		oscHotspotSplit,
		"",
		oscTailSplit,
		"KGATE_OSC_BAK=present",
		"KGATE_OSC_RT=absent",
	}, "\n") + "\n"
}

func (rr *reinstallRouter) probeOutput() string {
	stack := "down"
	if rr.stackUp {
		stack = "up"
	}
	return fmt.Sprintf(`phase:kgate-reinstall-probe
KGATE_STACK=%s
KGATE_VERSION=kgate version vTest
SB_VERSION=sb version 1.0
Filesystem 1K-blocks Used Available Use%% Mounted on
tmpfs 262144 2048 260000 1%% /tmp
overlay 8123 4096 4000 51%% /opt`, stack)
}

func (rr *reinstallRouter) caOutput() string {
	var b strings.Builder
	b.WriteString("phase:kgate-reinstall-ca\n")
	switch {
	case rr.hasBackupTar && !rr.backupDigestOK:
		// P4: тар есть, digest-чек провален. КАСКАД A1 #5: скрипт выдаёт и
		// ЖИВОЙ отпечаток — preflight делает fallback на живой комплект (WARN).
		b.WriteString("REINSTALL_CA=DIGEST-MISMATCH\n")
		if ca, ok := rr.files["/opt/etc/kgate/ca.crt"]; ok {
			live := sha256.Sum256([]byte(ca))
			fmt.Fprintf(&b, "%s  /opt/etc/kgate/ca.crt\n", hex.EncodeToString(live[:]))
		}
	case rr.hasBackupTar:
		// P4: источник пина — персистентный тар (digest сошёлся). КАСКАД A1 #4:
		// отпечаток члена тара ПЕРВЫЙ, отпечаток ЖИВОГО ca.crt ВТОРОЙ (порядок =
		// семантика fps[0]/fps[1] в preflight: тройной-матч tar==live==local).
		b.WriteString("REINSTALL_CA_SOURCE=backup-tar\n")
		sum := sha256.Sum256([]byte(rr.backupTarCA))
		fmt.Fprintf(&b, "%s  opt/etc/kgate/ca.crt\n", hex.EncodeToString(sum[:]))
		if ca, ok := rr.files["/opt/etc/kgate/ca.crt"]; ok {
			live := sha256.Sum256([]byte(ca))
			fmt.Fprintf(&b, "%s  /opt/etc/kgate/ca.crt\n", hex.EncodeToString(live[:]))
		}
	default:
		if ca, ok := rr.files["/opt/etc/kgate/ca.crt"]; ok {
			sum := sha256.Sum256([]byte(ca))
			fmt.Fprintf(&b, "%s  /opt/etc/kgate/ca.crt\n", hex.EncodeToString(sum[:]))
		} else {
			b.WriteString("REINSTALL_CA=absent\n")
		}
	}
	for _, f := range []string{"ca.crt", "client.crt", "client.key", "server.crt", "server.key"} {
		if c, ok := rr.files["/opt/etc/kgate/"+f]; ok && c != "" {
			fmt.Fprintf(&b, "REINSTALL_CERT:%s=present\n", f)
		} else {
			fmt.Fprintf(&b, "REINSTALL_CERT:%s=absent\n", f)
		}
	}
	return b.String()
}

// stageGreen — создаёт staged-файлы нового поколения (эффект untar скрипта).
func (rr *reinstallRouter) stageGreen() {
	green := map[string]string{
		"kgate-arm64":                          "GREEN-BIN-KGATE",
		"sing-box":                             "GREEN-BIN-SINGBOX",
		"ndm-commands.sh":                      "GREEN-NDM-SCRIPT",
		"S99kgate":                             "GREEN-S99",
		"root/opt/etc/sing-box/rulesets/a.srs": "GREEN-SRS",
	}
	for k, v := range green {
		rr.files[rr.stagingDir+"/"+k] = v
	}
}

func (rr *reinstallRouter) run(script string) (string, error) {
	return rr.dispatch(script)
}

func (rr *reinstallRouter) ptyRun(script string) (string, error) {
	switch {
	case strings.Contains(script, oscPreMarker):
		return rr.oscPreOutput(), nil
	case strings.Contains(script, "show running-config"):
		return strings.Join(rr.runningCfg, "\n") + "\nNDMC_RC=0", nil
	case strings.Contains(script, "show ip route"):
		return strings.Join(rr.routeRows, "\n") + "\nNDMC_RC=0", nil
	case strings.Contains(script, "show interface Proxy0"):
		return rr.proxy0Render() + "\nNDMC_RC=0", nil
	}
	return rr.dispatch(script)
}

func (rr *reinstallRouter) upload(data []byte, remoteCmd string) error {
	switch {
	case strings.Contains(remoteCmd, oscStateArtifact):
		rr.event("osc-state-artifact")
		return nil
	case strings.Contains(remoteCmd, "cat > /tmp/kgate-reinstall-payload"):
		rr.event("payload-upload")
		rr.files["payload.tgz"] = string(data)
		return nil
	}
	rr.t.Fatalf("upload в reinstall не ожидается: %q", remoteCmd)
	return nil
}

var reinstallStagingDirRe = regexp.MustCompile(`mkdir -p (/tmp/kgate-reinstall-staging-\d+)`)

// reinstallWindowOpenedRe — opened из тела взвода штампа (пин A1 #1).
var reinstallWindowOpenedRe = regexp.MustCompile(`(?m)^opened=(\d+)$`)

// reinstallArmHeredocRe — тело штампа из heredoc скрипта арма (Go-зеркало
// эффекта `cat > "$T" <<'KGREWEOF' … KGREWEOF` для эмулятора; фикс-волна 5A
// design F1 — read-back проба после взвода видит ровно это тело).
// 5C security P2: после маркера может идти хвост `|| { rm …; exit 1; }`
// (heredoc читается до строки-терминатора независимо от хвоста) — `[^\n]*`
// в начале строки-терминатора.
var reinstallArmHeredocRe = regexp.MustCompile(`(?s)<<'KGREWEOF'[^\n]*\n(.*)\nKGREWEOF`)

func reinstallArmScriptBody(script string) string {
	if m := reinstallArmHeredocRe.FindStringSubmatch(script); m != nil {
		return m[1] + "\n"
	}
	return ""
}

// reinstallBlueProbeDirRe — blue-путь из пробы материала (первое вхождение
// `[ -e "<dir>/<member>" ]`) — эмулятор читает тот же путь, что и роутер.
var reinstallBlueProbeDirRe = regexp.MustCompile(`\[ -e "?([^" ]+)/[A-Za-z0-9._-]+"? \]`)

func (rr *reinstallRouter) dispatch(script string) (string, error) {
	switch {
	case strings.Contains(script, "phase:kgate-reinstall-probe"):
		rr.event("probe")
		return rr.probeOutput(), nil

	case strings.Contains(script, "phase:kgate-reinstall-ca"):
		rr.event("ca-read")
		return rr.caOutput(), nil

	case strings.Contains(script, "KGATE_OSC_RT="):
		return "KGATE_OSC_RT=absent", nil

	case strings.Contains(script, "PURGE_LEASE:"):
		rr.event("lease-check")
		if rr.leaseBusy {
			return "PURGE_LEASE:BUSY pid=4242 — purge уже идёт", nil
		}
		return "PURGE_LEASE:FREE", nil

	case strings.Contains(script, "phase:kgate-purge-backup"):
		rr.event("backup")
		if rr.failBackup {
			return "PURGE_BACKUP=FAILED", fmt.Errorf("tar failed")
		}
		// P4: персистентный тар + digest-стейт (Go-зеркало эффектов; слепая
		// зона: retention/lifetime-логика shell не исполняется)
		bk := backupPersistentDir + "/kgate-backup-20261227.tar.gz"
		ca := rr.files["/opt/etc/kgate/ca.crt"]
		rr.backupTarCA = ca
		rr.backupDigestOK = true
		rr.hasBackupTar = true
		digest := fakeTarDigest(&fakeBackupTar{Members: []string{"opt/etc/kgate/ca.crt"}, Data: map[string]string{"opt/etc/kgate/ca.crt": ca}})
		rr.files[backupStatePath] = fmt.Sprintf("format=%s\nfloor=%s\ncreator=1.19.6-test\ncreated=1767000000\ntar=%s\ndigest=%s\n", backupStateFormat, backupFormatFloor, bk, digest)
		rr.event("backup-state")
		return fmt.Sprintf("PURGE_BACKUP=%s size=4096 digest=%s\nBK_RETENTION=kept=0 removed=0 expired=0", bk, digest), nil

	case strings.Contains(script, "KGATE_SNAP_EOF"):
		rr.event("snapshot-persist")
		return "snapshot saved", nil

	case strings.Contains(script, "OWNERKEY:"):
		return "OWNERKEY:/opt/etc/ssh/authorized_keys:abc\nOWNERKEY:/root/.ssh/authorized_keys:def", nil

	case strings.Contains(script, "KGATE_YAML_ABSENT"):
		return "KGATE_YAML_ABSENT", nil

	case strings.Contains(script, "KGATE_SUB_STATE="):
		return "KGATE_SUB_STATE=absent", nil

	case strings.Contains(script, "policy-baseline.json"):
		return "", nil

	case strings.Contains(script, "opkg list-installed"):
		return "kgate - 1.19.5\n", nil

	case strings.Contains(script, "/etc/openwrt_release"):
		return "non-openwrt", nil

	case strings.Contains(script, "phase:kgate-reinstall-staging"):
		m := reinstallStagingDirRe.FindStringSubmatch(script)
		if m == nil {
			rr.t.Fatalf("staging-скрипт без каталога: %.120q", script)
		}
		rr.stagingDir = m[1]
		rr.event("staging")
		if rr.failStage {
			return "FATAL: staging без kgate-arm64", fmt.Errorf("tar failed")
		}
		rr.stageGreen()
		return "staged: kgate=100 singbox=100 ndm=100 s99=100 srs=1", nil

	case strings.Contains(script, "phase:kgate-reinstall-stop"):
		rr.event("stop")
		if rr.failStop {
			rr.stackUp = true
			return "FAILED: пережили killall", fmt.Errorf("stop failed")
		}
		rr.stackUp = false
		rr.psEngineAlive = false
		return "stack stopped (verified dead)", nil

	case strings.Contains(script, "phase:kgate-reinstall-swap"):
		rr.event("swap")
		if rr.failSwap {
			return "FATAL: swap не совпал", fmt.Errorf("swap failed")
		}
		// blue-aside (cp -p live → aside) только для существующих
		for _, p := range ReinstallSwapPairs {
			if live, ok := rr.files[p[0]]; ok {
				rr.files[rr.blueAsideDir()+"/"+p[1]] = live
			}
		}
		// install green (.new+mv): live = staged
		for _, p := range ReinstallSwapPairs {
			src := rr.stagingDir + "/" + p[1]
			if p[1] == "kgate" {
				src = rr.stagingDir + "/kgate-arm64"
			}
			rr.files[p[0]] = rr.files[src]
		}
		rr.greenInstalled = true
		return "swap-ok (blue в aside, green на диске)", nil

	case strings.Contains(script, "phase:kgate-reinstall-start"):
		rr.event("start")
		rr.stackUp = true
		rr.psEngineAlive = true
		return "S99kgate running", nil

	case strings.Contains(script, "phase:kgate-reinstall-restore"):
		rr.event("restore")
		if rr.failRestore {
			return "FATAL: restore не совпал", fmt.Errorf("restore failed")
		}
		for _, p := range ReinstallSwapPairs {
			if aside, ok := rr.files[rr.blueAsideDir()+"/"+p[1]]; ok {
				rr.files[p[0]] = aside
			}
		}
		rr.greenInstalled = false
		return "restore-ok (blue возвращён)", nil

	case strings.Contains(script, "phase:kgate-reinstall-teardown"):
		rr.event("teardown")
		for _, p := range ReinstallSwapPairs {
			delete(rr.files, rr.blueAsideDir()+"/"+p[1])
		}
		for k := range rr.files {
			if strings.HasPrefix(k, rr.stagingDir+"/") || k == "payload.tgz" {
				delete(rr.files, k)
			}
		}
		return "blue torn down", nil

	case strings.Contains(script, "phase:kgate-reinstall-save"):
		rr.event("ndm-save")
		return "ndm switched to green (saved + intent up)", nil

	case strings.Contains(script, "KGATE_SERVER_IP=") && strings.Contains(script, "ndm-commands.sh"):
		rr.event("ndm-delta")
		if rr.failNdmDelta {
			return "ndm delta FAILED", fmt.Errorf("ndm failed")
		}
		return "ndm deltas applied (idempotent present-locked)", nil

	case strings.Contains(script, `mv "$T" /opt/etc/kgate/reinstall.window`):
		rr.event("window-arm")
		if m := reinstallWindowOpenedRe.FindStringSubmatch(script); m != nil {
			rr.windowOpened, _ = strconv.ParseInt(m[1], 10, 64)
		}
		// Фикс-волна 5A design F1: эмуляция РЕАЛЬНОГО эффекта арма — mv
		// публикует штамп, и последующая read-back проба обязана видеть
		// тело. armFakeOk имитирует прежний false-armed (текст есть, файла
		// нет) — на нём caller-assert обязан отказывать.
		if !rr.armFakeOk {
			rr.windowStampBody = reinstallArmScriptBody(script)
			// фикс-волна 5C security P2: обрезанное cat-тело (ENOSPC mid-write)
			// — mv переносит обрезок, проба видит PRESENT с неполным телом.
			if rr.armCatFails {
				rr.windowStampBody = "opened=1700000000\nop=reinsta"
			}
		}
		return "reinstall window stamp armed", nil

	case strings.Contains(script, "rm -f /opt/etc/kgate/reinstall.window"):
		rr.event("window-clear")
		rr.windowStampBody = ""
		return "reinstall window stamp cleared", nil

	case strings.Contains(script, "REINSTALL_BLUE:"):
		// материал отката в aside — по seeded-файлам эмулятора (Go-зеркало
		// survivorAsideMembers демона: ЛЮБОЙ член поколения, фикс-волна 5A
		// design F2); путь берётся из самой пробы, как на роутере.
		rr.event("blue-probe")
		if rr.failBlueprobe {
			return "", fmt.Errorf("transport broken")
		}
		// blueProbeRaw — верbatim-вывод зонда rc=0 (фикс-волна 5C security
		// P3: пустой/обрезанный вывод без обоих маркеров).
		if rr.blueProbeRaw != nil {
			return *rr.blueProbeRaw, nil
		}
		m := reinstallBlueProbeDirRe.FindStringSubmatch(script)
		if m != nil {
			for _, p := range ReinstallSwapPairs {
				if _, ok := rr.files[m[1]+"/"+p[1]]; ok {
					return "REINSTALL_BLUE:PRESENT", nil
				}
			}
		}
		return "REINSTALL_BLUE:ABSENT", nil

	case strings.Contains(script, "phase:kgate-reinstall-winprobe"):
		rr.event("window-probe")
		if rr.failWinprobe {
			return "", fmt.Errorf("transport broken")
		}
		if rr.windowStampBody != "" {
			return rr.windowStampBody + "\nREINSTALL_WINDOW:PRESENT", nil
		}
		return "REINSTALL_WINDOW:ABSENT", nil

	case strings.Contains(script, "phase:kgate-reinstall-epochprobe"):
		rr.event("epoch-probe")
		if rr.failEpochprobe {
			return "", fmt.Errorf("transport broken")
		}
		if rr.deployEpochBody != "" {
			return rr.deployEpochBody + "\nDEPLOY_EPOCH:PRESENT", nil
		}
		return "DEPLOY_EPOCH:ABSENT", nil

	case strings.Contains(script, "phase:kgate-purge-lock"):
		rr.event("lease-acquire")
		if rr.leaseBusy {
			return "LOCK:BUSY pid=4242 — purge уже идёт", fmt.Errorf("lease busy")
		}
		return "LOCK:ACQUIRED pid=4242", nil

	case strings.Contains(script, "LOCK:RELEASED"):
		rr.event("lease-release")
		return "LOCK:RELEASED", nil

	case strings.Contains(script, "date +%s > /opt/etc/kgate/deploy.epoch"):
		// Подстрока намеренно без «.tmp»: матчит и взвод, и refresh (оба несут
		// tmp+mv-форму как префикс); развилка «взвод vs перезабив» ниже — по
		// маркеру «deploy epoch stamped», который есть только у взвода.
		rr.event("epoch-stamp")
		// фикс-волна 5C design P2-1: взвод на входе деплоя обязан уметь
		// падать честно (провал = отказ входа ДО мутаций).
		if rr.failEpochstamp && strings.Contains(script, "deploy epoch stamped") {
			return "deploy epoch stamp FAILED", fmt.Errorf("transport: no space left on device")
		}
		// фикс-волна 5C design P2-1: запись честна — штамп виден следующей
		// пробе (реальная ФС; прежде write-case публиковал только событие,
		// и пин «reinstall под ранним деплоем» был бы самообманом).
		if strings.Contains(script, "deploy epoch stamped") {
			rr.deployEpochBody = fmt.Sprintf("%d", time.Now().Unix())
		}
		return "", nil

	case strings.Contains(script, "rm -f /opt/etc/kgate/deploy.epoch"):
		rr.event("epoch-clear")
		// реальная ФС: снятие убирает штамп — следующий probe видит ABSENT
		// (фикс-волна 5C design P2-1: пин «reinstall прошёл после снятия»).
		rr.deployEpochBody = ""
		return "", nil

	case strings.Contains(script, "gate-toggle-ok"):
		rr.event("toggle")
		return "gate-toggle-ok", nil

	case strings.Contains(script, "rm -rf /tmp/kgate-reinstall-staging-"):
		rr.event("staging-cleanup")
		return "", nil

	case strings.Contains(script, "KGATE_STACK="):
		rr.event("stack-probe")
		if rr.stackUp {
			return "KGATE_STACK=up", nil
		}
		return "KGATE_STACK=down", nil

	case strings.Contains(script, "ndmc -c \"show interface Proxy0\""):
		rr.event("proxy0-probe")
		return rr.proxy0Render(), nil

	case strings.Contains(script, "ps w"):
		if rr.psEngineAlive {
			return "  123 ? S 0:00 /opt/sbin/sing-box -c /opt/etc/sing-box/config.json", nil
		}
		return "  456 ? S 0:00 sshd", nil

	case strings.TrimSpace(script) == "uname -m":
		// H6 (гейт g3b): read-only проба архитектуры цели payload-гейтом.
		rr.event("uname-probe")
		return rr.unameArch + "\n", nil
	}
	rr.t.Fatalf("эмулятор reinstall: неизвестный скрипт (первые 120 байт): %.120q", script)
	return "", nil
}

// blueAsideDir — aside-каталог последнего прогона (выводится из staging ts).
func (rr *reinstallRouter) blueAsideDir() string {
	m := regexp.MustCompile(`\d+$`).FindString(rr.stagingDir)
	return "/tmp/kgate-reinstall-blue-" + m
}

// ---- хелперы фаз для assertion'ов ----

// eventsBeforeWindow — события до взвода окна (зелёная фаза).
func eventsBeforeWindow(events []string) []string {
	for i, e := range events {
		if e == "window-arm" {
			return events[:i]
		}
	}
	return events
}

// reinstallOptionsFor — дефолтные зелёные сеамы гейта (тесты переопределяют
// поля точечно: WaitUp/Probe/DaemonUp; сеам осей заводится через
// r.SetOscAxesFn — тот же стиль, что у прод main.go).
func reinstallOptionsFor() ReinstallOptions {
	return ReinstallOptions{
		Yes:      true,
		DaemonUp: func() bool { return true },
		WaitUp:   func() bool { return true },
		Probe:    func() bool { return true },
	}
}

// TestReinstall_HappyPath — зелёная фаза → окно → swap → гейт зелёный → done.
// Пины порядка: пробы/CA/снапшот/бэкап/staging — в ЗЕЛЁНОЙ фазе; ndm-дельты
// ИСПРАВИТЕЛЬНО в окне (после взвода штампов); swap → старт → гейт → СНОС blue
// → save → client-kit; штампы сняты; green на диске, конфиги/серты не тронуты.
func TestReinstall_HappyPath(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	pulled := stubReinstallPull(t)

	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	c := reinstallTestConfig(t, routerCAContent) // отпечаток совпадает
	r := newReinstallTestRunner(t, rr, c)
	o := reinstallOptionsFor()

	if err := r.Reinstall(o); err != nil {
		t.Fatalf("Reinstall() вернул ошибку: %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d, ожидался чистый прогон", r.Failures())
	}

	// порядок: бэкап и staging ДО окна; ndm-дельты ПОСЛЕ взвода окна
	backup := rr.eventIndex("backup")
	staging := rr.eventIndex("staging")
	arm := rr.eventIndex("window-arm")
	delta := rr.eventIndex("ndm-delta")
	stop := rr.eventIndex("stop")
	swap := rr.eventIndex("swap")
	start := rr.eventIndex("start")
	teardown := rr.eventIndex("teardown")
	save := rr.eventIndex("ndm-save")

	if !(backup < staging && staging < arm) {
		t.Fatalf("зелёная фаза обязана завершиться до окна: %v", rr.events)
	}
	if delta < arm {
		t.Fatalf("zero-delta пин: ndm-дельты обязаны идти в ОКНЕ (после взвода): %v", rr.events)
	}
	if !(arm < delta && delta < stop && stop < swap && swap < start) {
		t.Fatalf("порядок окна сломан: %v", rr.events)
	}
	// каскад A1 #6: save ДО сноса — провал save не оставляет green с
	// незафиксированными дельтами без материала отката
	if !(start < save && save < teardown) {
		t.Fatalf("save обязан идти после гейта (start) и ДО сноса blue: %v", rr.events)
	}
	// zero-delta pin: ни одного ndm-верба в зелёной фазе
	for i, e := range eventsBeforeWindow(rr.events) {
		switch e {
		case "ndm-delta", "ndm-save", "toggle":
			t.Errorf("зелёная фаза исполнила ndm-мутацию %q (событие #%d) — zero-delta пин нарушен", e, i)
		}
	}
	// MustReuse: ca-read ДО любых мутаций окна
	if ca := rr.eventIndex("ca-read"); ca > arm {
		t.Fatalf("CA-пин обязан читаться до окна: %v", rr.events)
	}
	// green на диске, blue-aside снесён, конфиги/серты байт-инвариантны
	if got := rr.files["/opt/sbin/kgate"]; got != "GREEN-BIN-KGATE" {
		t.Errorf("green не установлен: /opt/sbin/kgate=%q", got)
	}
	if got := rr.files["/opt/etc/sing-box/config.json"]; got != blueConfigJSON {
		t.Errorf("config.json перетёрт reinstall'ом (конфиг — не поколение!): %q", got)
	}
	if got := rr.files["/opt/etc/kgate/kgate.yaml"]; got != blueKgateYAML {
		t.Errorf("kgate.yaml перетёрт reinstall'ом: %q", got)
	}
	if got := rr.files["/opt/etc/kgate/ca.crt"]; got != routerCAContent {
		t.Errorf("CA перетёрт (MustReuse нарушен): %q", got)
	}
	// штампы окна сняты (clear-on-done)
	if !rr.saw("window-clear") || !rr.saw("epoch-clear") {
		t.Fatalf("штампы окна не сняты по вердикту: %v", rr.events)
	}
	// client-kit по :222 до закрытия окна
	if !*pulled {
		t.Fatal("client-kit pull не выполнен")
	}
	if rr.saw("restore") {
		t.Fatalf("happy-path не должен звать restore: %v", rr.events)
	}
}

// TestReinstall_ZeroDeltaNdmPinnedInGreen — отдельный пин zero-delta: на живом
// шлюзе зелёная фаза не исполняет НИ ОДНОГО ndm-верба; дельта живёт в окне.
func TestReinstall_ZeroDeltaNdmPinnedInGreen(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("Reinstall(): %v", err)
	}
	green := eventsBeforeWindow(rr.events)
	forbidden := map[string]bool{"ndm-delta": true, "ndm-save": true, "toggle": true, "teardown": true, "stop": true, "swap": true}
	for i, e := range green {
		if forbidden[e] {
			t.Errorf("зелёная фаза (до окна) исполнила разрушающее/ndm-событие %q (#%d) — ноль разрушений нарушен", e, i)
		}
	}
	// и при этом дельта реально была — в окне
	if !rr.saw("ndm-delta") {
		t.Fatal("ndm-дельта не исполнена вовсе — окно не полное")
	}
}

// TestReinstall_BrokenGreenKeepsBlue — гейт красный: blue НЕТРОНУТ (байт-в-байт),
// Proxy0 в running-config, честный fail-loud, СНОСА нет (zero-teardown).
func TestReinstall_BrokenGreenKeepsBlue(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.brokenGreen = true // green-поколение битое: Proxy0 читается down
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	o := reinstallOptionsFor()
	o.WaitUp = func() bool { return false }
	o.Probe = func() bool { return false }
	o.DaemonUp = func() bool { return false }

	err := r.Reinstall(o)
	if err == nil {
		t.Fatal("сломанная замена обязана дать fail-loud, got nil")
	}
	var gf *ReinstallGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ожидалась *ReinstallGateFailure, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "zero-teardown") || !strings.Contains(err.Error(), "blue восстановлен") {
		t.Fatalf("вердикт обязан честно назвать авто-возврат blue: %v", err)
	}
	// blue восстановлен байт-в-байт
	for path, want := range map[string]string{
		"/opt/sbin/kgate":               blueKgateContent,
		"/opt/sbin/sing-box":            blueSbContent,
		"/opt/etc/ndm-commands.sh":      blueNdmContent,
		"/opt/etc/init.d/S99kgate":      blueS99Content,
		"/opt/etc/sing-box/config.json": blueConfigJSON,
		"/opt/etc/kgate/ca.crt":         routerCAContent,
	} {
		if got := rr.files[path]; got != want {
			t.Errorf("blue повреждён: %s=%q (ожидалось %q)", path, got, want)
		}
	}
	// Proxy0 в running-config (blue цел) + авто-возврат исполнен
	if !strings.Contains(strings.Join(rr.runningCfg, "\n"), "interface Proxy0") {
		t.Error("Proxy0 исчез из running-config — blue не цел")
	}
	if !rr.saw("restore") {
		t.Fatal("авто-возврат blue не выполнен (нет события restore)")
	}
	// СНОСА нет: zero-teardown
	if rr.saw("teardown") {
		t.Fatalf("broken-green снёс blue-aside — zero-teardown нарушен: %v", rr.events)
	}
	if rr.saw("ndm-save") {
		t.Fatalf("broken-green зафиксировал ndm save — дельты не подтверждались: %v", rr.events)
	}
	// штампы сняты (окно закрыто вердиктом)
	if !rr.saw("window-clear") || !rr.saw("epoch-clear") {
		t.Fatalf("штампы окна не сняты после красного вердикта: %v", rr.events)
	}
	// staging-мусор убран, aside НЕ снесён (extra-безопасность)
	if !rr.saw("staging-cleanup") {
		t.Fatal("staging не почищен после возврата blue")
	}
}

// TestReinstall_SaveBeforeTeardown — каскад A1 #6: снос blue-aside — ПОСЛЕДНИЙ
// мутирующий акт окна, строго после save. Порядок прежний (снос → save) при
// провале save оставлял green с незафиксированными дельтами и БЕЗ материала
// отката.
func TestReinstall_SaveBeforeTeardown(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("Reinstall(): %v", err)
	}
	save := rr.eventIndex("ndm-save")
	teardown := rr.eventIndex("teardown")
	if !(save < teardown) {
		t.Fatalf("save обязан предшествовать сносу blue-aside (каскад A1 #6): %v", rr.events)
	}
}

// TestReinstall_BackupFailAbortsBeforeWindow — провал бэкап-тара = abort ДО
// окна: ноль мутаций (нет staging/штампов/ndm/stop/swap), туннель ещё жив.
func TestReinstall_BackupFailAbortsBeforeWindow(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.failBackup = true
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "бэкап не создан") {
		t.Fatalf("ожидался честный abort по бэкапу, got: %v", err)
	}
	for _, forbidden := range []string{"payload-upload", "staging", "window-arm", "ndm-delta", "stop", "swap", "start", "teardown"} {
		if rr.saw(forbidden) {
			t.Errorf("abort по бэкапу исполнил %q — мутация до окна", forbidden)
		}
	}
}

// TestReinstall_CADivergenceFailLoudBeforeWindow — MustReuse: расхождение
// отпечатков = fail-loud ДО окна (ноль мутаций).
func TestReinstall_CADivergenceFailLoudBeforeWindow(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, "LOCAL-DIFFERENT-CA"))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "РАСХОДЯТСЯ") {
		t.Fatalf("ожидался fail-loud по расхождению CA, got: %v", err)
	}
	for _, forbidden := range []string{"osc-state-artifact", "backup", "payload-upload", "staging", "window-arm", "ndm-delta", "stop", "swap"} {
		if rr.saw(forbidden) {
			t.Errorf("CA-divergence исполнил %q до отказа", forbidden)
		}
	}
}

// TestReinstall_CATarLiveDivergenceFailLoud — каскад A1 #4: ротация CA после
// бэкапа (тар несёт старый корень, живой ca.crt уже новый, локальный
// выровнен с живым) = fail-loud ДО окна. Тройной-матч tar==live==local:
// доверять тару для MustReuse нельзя — restore после ребута вернул бы старый
// CA (инцидент x509).
func TestReinstall_CATarLiveDivergenceFailLoud(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.hasBackupTar = true
	rr.backupDigestOK = true
	rr.backupTarCA = "OLD-CA-PEM-ROTATED-AWAY" // тар прошлого прогона
	rr.files["/opt/etc/kgate/ca.crt"] = "NEW-CA-PEM-ROTATED-LIVE"
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, "NEW-CA-PEM-ROTATED-LIVE"))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ЖИВОГО ca.crt") || !strings.Contains(err.Error(), "ротация CA после бэкапа") {
		t.Fatalf("ожидался named отказ по расхождению тар↔живой (ротация), got: %v", err)
	}
	for _, forbidden := range []string{"backup", "payload-upload", "staging", "window-arm", "ndm-delta", "stop", "swap"} {
		if rr.saw(forbidden) {
			t.Errorf("расхождение тар↔живой исполнило %q до отказа", forbidden)
		}
	}
}

// TestReinstall_CATarLiveTripleMatchGreen — тар==живой==локальный: прогон
// зелёный (пин семантики тройного-матча A1 #4; живой ca.crt = seed).
func TestReinstall_CATarLiveTripleMatchGreen(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.hasBackupTar = true
	rr.backupDigestOK = true
	rr.backupTarCA = routerCAContent
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("тройной-матч обязан быть зелёным: %v", err)
	}
}

// TestReinstall_CAAbsentFailLoud — отсутствие роутерного ca.crt = не
// reinstall-ситуация: fail-loud, генерация НЕ вызывается (вето архкома).
func TestReinstall_CAAbsentFailLoud(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	delete(rr.files, "/opt/etc/kgate/ca.crt")
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, "LOCAL-ANY"))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ca.crt НЕТ") || !strings.Contains(err.Error(), "ЗАПРЕЩЕНА") {
		t.Fatalf("ожидался fail-loud об отсутствии CA и запрете генерации, got: %v", err)
	}
	if rr.saw("backup") || rr.saw("staging") {
		t.Error("отказ по CA исполнил мутации")
	}
}

// TestReinstall_CAIncompleteFailLoud — неполный комплект (нет server.key) =
// fail-loud ДО окна.
func TestReinstall_CAIncompleteFailLoud(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	delete(rr.files, "/opt/etc/kgate/server.key")
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "server.key") || !strings.Contains(err.Error(), "неполон") {
		t.Fatalf("ожидался fail-loud о неполном комплекте, got: %v", err)
	}
}

// TestReinstall_DeadStackRefuses — reinstall предназначен для живого шлюза:
// стек не работает = отказ ДО любых мутаций (это работа kgate deploy).
func TestReinstall_DeadStackRefuses(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.stackUp = false
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "живой стек не подтверждён") {
		t.Fatalf("ожидался отказ на мёртвом стеке, got: %v", err)
	}
	if rr.saw("backup") || rr.saw("staging") || rr.saw("window-arm") {
		t.Error("отказ на мёртвом стеке исполнил мутации")
	}
}

// TestReinstall_LeaseBusyRefuses — идущий purge блокирует reinstall (две пары
// рук на одни файлы/ndm).
func TestReinstall_LeaseBusyRefuses(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.leaseBusy = true
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "purge") {
		t.Fatalf("ожидался отказ по lease purge, got: %v", err)
	}
	if rr.saw("backup") || rr.saw("window-arm") {
		t.Error("lease-BUSY исполнил мутации")
	}
}

// TestReinstall_WindowStampOpenedIsArmMoment — каскад A1 #1: opened штампа =
// момент взвода окна (w0), НЕ вход в зелёную фазу. Зелёная фаза может длиться
// минуты; TTL сторожа (12 мин, код демона) от входа в зелёную фазу стрелял бы
// ВО ВРЕМЯ живого окна после протухания deploy.epoch — «две пары рук». Часы
// взвода подменены далёким будущим: если бы call site передавал plan.ts
// (вход в зелёную фазу ≈ сейчас), пин был бы красным.
// TestReinstall_WindowStampScriptAtomicArm — фикс-волна 4A design P3-3:
// тело штампа пишется tmp+mv (атомарный арм). Прежний `cat > path` давал
// сторожу torn-write окно («штамп пуст/битая форма» на полутеле) — корень
// находки P3-2. Пин формы + негативный пин прямого cat, + sh -n синтаксис
// (busybox-совместимость: никаких bash-измов в шапке арма).
func TestReinstall_WindowStampScriptAtomicArm(t *testing.T) {
	s := reinstallWindowStampScript(1700000000, "/tmp/kgate-reinstall-blue-1")
	for _, want := range []string{
		`T=/opt/etc/kgate/reinstall.window.tmp.$$`,
		`cat > "$T" <<'KGREWEOF'`,
		`mv "$T" /opt/etc/kgate/reinstall.window`,
		"opened=1700000000",
		"op=reinstall",
		"blue=/tmp/kgate-reinstall-blue-1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("в скрипте арма нет %q (tmp+mv форма):\n%s", want, s)
		}
	}
	if strings.Contains(s, "cat > /opt/etc/kgate/reinstall.window") {
		t.Error("прямого cat > path нет быть — torn-write корень 4A P3-2/P3-3")
	}
	if testing.Short() {
		return
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "arm.sh")
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"sh", "dash", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		if out, err := exec.Command(shell, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("%s -n не проходит: %v\n%s", shell, err, out)
		}
	}
}

// TestReinstall_WindowStampArm_ROCatalog_IsNotFakeArmed — фикс-волна 5A
// design F1 + security P3-1 (КОНВЕРГЕНТНО, класс инцидента ADR-0005): прежний
// хвост скрипта `mv … \necho armed` давал rc=0 и строку «armed» при EROFS/
// ENOSPC/EACCES на mv — мутирующее окно открывалось БЕЗ survivor-гарда, гейты
// deploy/purge слепли. Поведенческий sh-зонд: каталог штампа read-only
// (chmod 555 — эмуляция RO-ФС для непозида), эффект — ошибка rc, печать
// FAIL, штамп НЕ создан, tmp НЕ оставлен. Красный до фикса (rc=0 + armed).
func TestReinstall_WindowStampArm_ROCatalog_IsNotFakeArmed(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "kgate")
	if err := os.MkdirAll(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // TempDir-уборка на RO-каталоге
	s := strings.ReplaceAll(reinstallWindowStampScript(1700000000, "/tmp/kgate-reinstall-blue-1"), "/opt/etc/kgate", dir)
	f := filepath.Join(base, "arm.sh")
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	if testing.Short() {
		t.Skip("ш-зонд")
	}
	out, err := exec.Command("sh", f).CombinedOutput()
	stripped := policyStrip(string(out))
	if strings.Contains(stripped, "reinstall window stamp armed") {
		t.Errorf("false-armed: печать «armed» при неизданном mv (RO каталог):\n%s", out)
	}
	if err == nil {
		t.Errorf("false-armed: rc=0 при незаписанном штампе — вызывающий слепо к окну без гарда:\n%s", out)
	}
	if !strings.Contains(stripped, "FAILED") {
		t.Errorf("провал арма обязан печататься громко (FAILED): %s", out)
	}
	if _, serr := os.Stat(filepath.Join(dir, "reinstall.window")); serr == nil {
		t.Error("штамп всё же создан под RO-каталогом — зонд нерабочий")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "reinstall.window.tmp.*")); len(leftovers) > 0 {
		t.Errorf("мусорный tmp не убран: %v", leftovers)
	}
}

// TestReinstall_WindowStampArm_FakeArmed_ReadBackRefuses — та же находка,
// уровень вызывающего: эмулятор печатает «armed» (как прежний скрипт при
// EROFS), но штамп на диске НЕ появляется. Caller обязан asserted маркер
// PRESENT read-back'ом и ОТКАЗАТЬ взвод (окно не открывается). Красный до
// фикса: прежний caller смотрел только err → nil.
func TestReinstall_WindowStampArm_FakeArmed_ReadBackRefuses(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.armFakeOk = true
	r := &Runner{color: false, ssh: rr}
	err := reinstallArmWindowStampFn(r, time.Now().Unix(), "/tmp/kgate-reinstall-blue-1")
	if err == nil {
		t.Fatal("armed-текст без подтверждённого PRESENT — окно без survivor-гарда (ADR-0005 класс); caller обязан отказывать")
	}
	if !rr.saw("window-arm") || !rr.saw("window-probe") {
		t.Errorf("read-back не выполнен: %v", rr.events)
	}
	if rr.windowStampBody != "" {
		t.Error("отказанное окно не должно публиковать штамп")
	}
}

// TestReinstallWindowArm_CatPartialWriteFails — фикс-волна 5C security P2.
// Две линии: (прод-скрипт) cat > tmp при ENOSPC mid-write обязан рвать rc
// (rm tmp + FAILED + exit 1) — раньше обрезанное тело переносилось mv,
// «armed» печатался с rc=0, и caller смотрел только presence (PRESENT),
// не класс. (caller) PRESENT с обрезанным/битым телом read-back обязан
// ОТКАЗАТЬ — тело уже в выводе пробы, вторая сессия не открывается.
// Red до фикса: sh-ветка даёт rc=0+armed с обрезанным штампом; caller с
// presence-проверкой возвращает nil.
func TestReinstallWindowArm_CatPartialWriteFails(t *testing.T) {
	// — линия скрипта: эмуляция ENOSPC mid-write — потребитель heredoc
	//   пишет первый байт и рвётся с rc=1. Прежний скрипт: cat НЕ проверен
	//   → mv переносит обрезок → «armed» rc=0 (red). Фикс: тот же хвост
	//   `|| { rm -f "$T"; echo FAILED; exit 1; }`, что у mv → rc=1, FAILED,
	//   штамп не издан, tmp убран.
	script := strings.ReplaceAll(
		reinstallWindowStampScript(1700000000, "/tmp/kgate-reinstall-blue-1"),
		`cat > "$T" <<'KGREWEOF'`,
		`( dd bs=1 count=1; exit 1 ) >"$T" <<'KGREWEOF'`)
	dir := t.TempDir()
	s := strings.ReplaceAll(script, "/opt/etc/kgate", dir)
	f := filepath.Join(dir, "arm.sh")
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	if testing.Short() {
		t.Skip("sh-зонд")
	}
	out, err := exec.Command("sh", f).CombinedOutput()
	stripped := policyStrip(string(out))
	if err == nil {
		t.Errorf("red (до фикса): cat-провал не отражён rc — скрипт вернул 0 и «armed» при обрезанном теле:\n%s", out)
	}
	if strings.Contains(stripped, "reinstall window stamp armed") {
		t.Errorf("false-armed: «armed» напечатан при обрезанном теле:\n%s", out)
	}
	if !strings.Contains(stripped, "FAILED") {
		t.Errorf("провал арма обязан печататься громко (FAILED): %s", out)
	}
	if _, serr := os.Stat(filepath.Join(dir, "reinstall.window")); serr == nil {
		t.Error("обрезанное тело издано (mv прошёл) — окно открыто без полной формы")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "reinstall.window.tmp.*")); len(leftovers) > 0 {
		t.Errorf("мусорный tmp не убран: %v", leftovers)
	}

	// — линия caller: PRESENT, но тело битое (class != strict) → отказ.
	//   Прежний caller проверял наличие PRESENT — обрезанное тело
	//   проходило как «окно взведено» (false-armed того же класса).
	rr := newReinstallRouter(t)
	rr.armCatFails = true
	r := &Runner{color: false, ssh: rr}
	err = reinstallArmWindowStampFn(r, 1700000000, "/tmp/kgate-reinstall-blue-1")
	if err == nil {
		t.Fatal("битое тело при PRESENT read-back не отвергнуто — presence ≠ strict-класс (5C security P2)")
	}
	if !strings.Contains(err.Error(), "класс") {
		t.Errorf("отказ обязан называть класс read-back, не presence: %v", err)
	}
}

func TestReinstall_WindowStampOpenedIsArmMoment(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	armMoment := time.Now().Add(time.Hour).Unix() // «длинная зелёная фаза»: взвод ≠ вход
	saved := reinstallWindowOpenedFn
	reinstallWindowOpenedFn = func() int64 { return armMoment }
	t.Cleanup(func() { reinstallWindowOpenedFn = saved })

	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("Reinstall(): %v", err)
	}
	if !rr.saw("window-arm") {
		t.Fatal("окно не взводилось — пин недействителен")
	}
	if rr.windowOpened != armMoment {
		t.Fatalf("opened штампа = %d, момент взвода окна = %d — TTL сторожа считается НЕ от взвода (каскад A1 #1)", rr.windowOpened, armMoment)
	}
	// и тело штампа несёт этот opened (форма писателя)
	if !strings.Contains(reinstallWindowStampScript(armMoment, "/tmp/x"), fmt.Sprintf("opened=%d", armMoment)) {
		t.Fatal("тело штампа не несёт opened момента взвода")
	}
}

// TestReinstall_LeaseHeldForWholeOperation — каскад A1 #2: reinstall ЗАНИМАЕТ
// lease (по образцу purge-лока) на всю операцию — acquire ДО зелёной фазы,
// release ПОСЛЕ окна (clear-on-done), а не до конца зелёной фазы.
func TestReinstall_LeaseHeldForWholeOperation(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("Reinstall(): %v", err)
	}
	acquire := rr.eventIndex("lease-acquire")
	backup := rr.eventIndex("backup")
	arm := rr.eventIndex("window-arm")
	release := rr.eventIndex("lease-release")
	if !(acquire < backup && backup < arm && arm < release) {
		t.Fatalf("lease обязан жить acquire→зелёная фаза→окно→release: %v", rr.events)
	}
}

// TestReinstall_LeaseReleasedOnGreenAbort — clear-on-done и по error-выходу:
// abort зелёной фазы (провал бэкапа) всё равно снимает lease.
func TestReinstall_LeaseReleasedOnGreenAbort(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.failBackup = true
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err == nil {
		t.Fatal("ожидался abort по бэкапу")
	}
	if !rr.saw("lease-acquire") || !rr.saw("lease-release") {
		t.Fatalf("lease не освобождён по error-выходу (clear-on-done нарушен): %v", rr.events)
	}
}

// TestReinstall_SecondReinstallRefusedWhileWindowLive — каскад A1 #2: живой
// штамп окна (другой reinstall) отказывает второй reinstall ДО мутаций и ДО
// захвата lease (durable-гейт — штамп живёт в /opt между командами).
func TestReinstall_SecondReinstallRefusedWhileWindowLive(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1\n", time.Now().Add(-time.Minute).Unix())
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЕ окно reinstall") {
		t.Fatalf("ожидался отказ по живому окну reinstall, got: %v", err)
	}
	if rr.saw("lease-acquire") || rr.saw("backup") || rr.saw("staging") || rr.saw("window-arm") {
		t.Errorf("живое окно другого reinstall пропустило мутации: %v", rr.events)
	}
}

// TestReinstall_StaleWindowStampRefuses — протухший штамп (crash-leftover)
// тоже отказывает: сторож может вот-вот выстрелить откатом (консервативное
// направление); в сообщении — рецепт разбора.
func TestReinstall_StaleWindowStampRefuses(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ПРОТУХШИЙ") {
		t.Fatalf("ожидался отказ по протухшему штампу, got: %v", err)
	}
}

// TestReinstall_WindowStampRefusalFailOpenOnTransport — ошибка транспорта
// пробы = координационная проверка пропущена (fail-open, прецедент
// PurgeLeaseBusy), reinstall продолжается.
func TestReinstall_WindowStampRefusalFailOpenOnTransport(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.failWinprobe = true
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("fail-open на транспорте пробы: %v", err)
	}
}

// ---- фикс-волна 4A design P2-1 б: симметричный гейт deploy.epoch ----

// TestReinstall_DeployEpochLiveRefuses — живой штамп деплоя (возраст < TTL
// 270 с) отказывает reinstall ДО захвата lease и ДО мутаций (0 мутаций,
// 双向-пин к TestDeployWindowRefusal_Table).
func TestReinstall_DeployEpochLiveRefuses(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.deployEpochBody = fmt.Sprintf("%d", time.Now().Unix()-60)
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЙ штамп deploy.epoch") {
		t.Fatalf("ожидался отказ по живому deploy.epoch, got: %v", err)
	}
	if rr.saw("lease-acquire") || rr.saw("backup") || rr.saw("staging") || rr.saw("window-arm") {
		t.Fatalf("живое окно деплоя пропустило мутации: %v", rr.events)
	}
	if idxW, idxE := rr.eventIndex("window-probe"), rr.eventIndex("epoch-probe"); idxW < 0 || idxE < 0 || idxE < idxW {
		t.Fatalf("гейты окна обязаны идти до epoch-гейта и lease: %v", rr.events)
	}
}

// TestReinstall_DeployEpochStalePasses — протухший deploy.epoch (TTL
// супервизора истёк) ≠ живое окно: гейт проходит, reinstall продолжается
// (контракт 4A: «протухшие оба → проходят»).
func TestReinstall_DeployEpochStalePasses(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.deployEpochBody = fmt.Sprintf("%d", time.Now().Add(-2*DeployInFlightTTL).Unix())
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("протухший deploy.epoch не должен отказывать reinstall: %v", err)
	}
}

// TestReinstall_DeployEpochParseParityEdges — фикс-волна 5A quality P3-1 +
// design F3 (КОНВЕРГЕНТНО): разбор deploy.epoch разъехался CLI↔демон.
// Демон (deployInFlight) парсит ПОЛНОЕ поле после TrimSpace; прежний CLI
// брал firstLine — на «\nN» (пустая первая строка + число) штамп ЖИВОЙ у
// демона, а reinstall проходил (отказоопасная сторона дыры — две пары рук),
// на «N\nмусор» — наоборот, CLI отказывал там, где демон окно не видит.
// CLI приведён к демонскому whole-field; кросс-пакетный паритет тела
// пинится таблицей на стороне демона (TestDeployEpochParseParityWithDaemon).
func TestReinstall_DeployEpochParseParityEdges(t *testing.T) {
	live := time.Now().Unix() - 60
	stale := time.Now().Add(-2 * time.Duration(DeployInFlightTTL.Seconds()) * time.Second).Unix()
	for _, tc := range []struct {
		name       string
		body       string
		wantRefuse bool
	}{
		{"пустая первая строка + живое число (живой у демона)", fmt.Sprintf("\n%d", live), true},
		{"число + мусор второй строкой (не парсится у демона)", fmt.Sprintf("%d\njunk", live), false},
		{"пробелы вокруг числа", fmt.Sprintf("  %d  ", live), true},
		{"пустая первая строка + протухшее число", fmt.Sprintf("\n%d", stale), false},
		{"мусор", "не-число", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := newReinstallRouter(t)
			rr.deployEpochBody = tc.body
			r := &Runner{color: false, ssh: rr}
			err := r.DeployEpochRefusal()
			if tc.wantRefuse {
				if err == nil || !strings.Contains(err.Error(), "ЖИВОЙ штамп deploy.epoch") {
					t.Fatalf("ожидался отказ (whole-field паритет с демоном), got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("пропуск ожидался (не-окно по демонской семантике), got: %v", err)
			}
		})
	}
}

// TestReinstall_DeployEpochBrokenOrTransportFailOpen — паритет с
// daemon.deployInFlight: мусорное тело штампа = НЕ окно; ошибка транспорта
// пробы = координация пропущена (fail-open, прецедент ReinstallWindowRefusal).
func TestReinstall_DeployEpochBrokenOrTransportFailOpen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		failTra bool
	}{
		{"мусорное тело", "не-число", false},
		{"ошибка транспорта", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := stubReinstallTimers(t)
			defer restore()
			stubReinstallPull(t)
			rr := newReinstallRouter(t)
			rr.seedReinstallInstalled()
			rr.deployEpochBody = tc.body
			rr.failEpochprobe = tc.failTra
			r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
			if err := r.Reinstall(reinstallOptionsFor()); err != nil {
				t.Fatalf("%s не должен отказывать reinstall (fail-open): %v", tc.name, err)
			}
		})
	}
}

// TestReinstall_WindowAndEpochStaleBothPass —双向 «протухшие оба → проходят»:
// протухшие reinstall.window И deploy.epoch одновременно — reinstall идёт
// (штамп окна reinstall протух — для самого reinstall это отдельная, уже
// пиненная ветка отказа; здесь — живой чужой window отсутствует, оба
// кросс-гейта чистые).
func TestReinstall_BothCrossGatesStalePass(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.deployEpochBody = fmt.Sprintf("%d", time.Now().Add(-2*DeployInFlightTTL).Unix())
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("протухший deploy.epoch при отсутствии reinstall.window: %v", err)
	}
	// деплой при том же протухшем окне reinstall тоже проходит (гейт-таблица
	// покрывает; здесь — тот же вход через DeployWindowRefusal напрямую)
	rr2 := newReinstallRouter(t)
	rr2.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/b\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	if err := (&Runner{color: false, ssh: rr2}).DeployWindowRefusal(); err != nil {
		t.Fatalf("протухший reinstall.window не должен отказывать deploy: %v", err)
	}
}

// TestReinstall_ReportSwitchToGreenField — волна 3B design P3-2: отчёт
// обязан печатать число, сопоставимое с целью ≤60с ADR-0005 — стоп→зелёное
// ядро гейта (proxy0 up + egress жив), снятое в reinstallGate ДО осей OSC
// и автотоггла. «Вердикт гейта» (tGate−tStart, до ≤10мин) ≤60с не измеряет;
// без отдельного таймстемпа приёмка ADR была неверифицируема (≤60с слепая
// зона в gateD). Пин: поле присутствует в stdout прогона и несёт
// измеренную длительность.
func TestReinstall_ReportSwitchToGreenField(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	out := captureStdout(t, func() {
		if err := r.Reinstall(reinstallOptionsFor()); err != nil {
			t.Fatalf("Reinstall(): %v", err)
		}
	})
	li := strings.Index(out, "switch→green")
	if li < 0 {
		t.Fatalf("отчёт потерял поле switch→green (стоп → proxy0 up + egress жив):\n%s", out)
	}
	if !regexp.MustCompile(`switch→green[^\n]*?\d+(\.\d+)?(ns|µs|ms|s|m)`).MatchString(out[li:]) {
		t.Errorf("switch→green без измеренной длительности: %q", out[li:li+140])
	}
}

// TestReinstall_ProbeScriptShape — волна 3B quality P3-3: зелёная проба
// печатает ТОЛЬКО потребляемые поля. Мёртвый echo UPTIME= вырезан
// (консьюмера не было; uptime роутера — не возраст стека). Пин: живые
// маркеры на месте, UPTIME не возвращается.
func TestReinstall_ProbeScriptShape(t *testing.T) {
	s := reinstallProbeScript()
	for _, want := range []string{
		reinstallPhaseMarker + "probe",
		"KGATE_STACK=up",
		"KGATE_VERSION=",
		"SB_VERSION=",
		"df -k /tmp /opt",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("проба потеряла элемент %q", want)
		}
	}
	if strings.Contains(s, "UPTIME") {
		t.Error("эхо UPTIME= вернулось в пробу без консьюмера (волна 3B quality P3-3)")
	}
}

// TestReinstall_RetentionPolicyTextInterpolated — волна 3B quality P3-4:
// текстовые копии retention разведены по константе; reinstall-сайты
// (план/banner) интерполируют BackupRetentionPolicyText, литеральная копия
// в плане не восстаёт.
func TestReinstall_RetentionPolicyTextInterpolated(t *testing.T) {
	if !strings.Contains(ReinstallPlan(seedClientConfig()), BackupRetentionPolicyText) {
		t.Error("ReinstallPlan не интерполирует константу retention")
	}
	if !strings.Contains(strings.Join(ReinstallOutageBannerLines(), "\n"), BackupRetentionPolicyText) {
		t.Error("banner reinstall не интерполирует константу retention")
	}
}

// TestReinstall_CAScriptShape — QA-пин формы CA-скрипта (каскад A1 #12,
// прецедент TestPurge_BackupScriptShape/TestBackup_ScriptShapePersistent):
// правки тела не должны молча потерять ни источник пина (digest-путь тара,
// тройной-матч A1 #4 — обе sha256sum-строки), ни именованные ветки отказа,
// ни fallback-ветку живого корня.
func TestReinstall_CAScriptShape(t *testing.T) {
	body := reinstallCARouterReadScript()
	for _, want := range []string{
		"phase:kgate-reinstall-ca",        // фазовый маркер (потребитель readState/эмулятор)
		"-s /opt/etc/kgate/ca.crt",        // presence-гейт живой корня передdigest-веткой
		"tar -xzOf",                       // чтение члена ca.crt из персистентного тара
		"REINSTALL_CA_SOURCE=backup-tar",  // именованный источник пина (A1 #4: preflight ждёт fps=[тар,живой])
		"sha256sum /opt/etc/kgate/ca.crt", // отпечаток ЖИВОГО корня (тройной-матч A1 #4, fallback A1 #5)
		"REINSTALL_CA=DIGEST-MISMATCH",    // именованная ветка digest-вето
		"REINSTALL_CA=TAR-MEMBER-ABSENT",  // именованная ветка неполного тара
		"REINSTALL_CA=absent",             // именованная ветка живого отсутствия (fail-loud в preflight)
		"REINSTALL_CERT:",                 // presence всех пяти членов (неполный комплект = отказ)
		backupStatePath,                   // digest-путь читается из стейта
		`for f in ca.crt client.crt client.key server.crt server.key`, // состав комплекта
	} {
		if !strings.Contains(body, want) {
			t.Errorf("CA-скрипт потерял пин формы %q", want)
		}
	}
	// порядок отпечатков в backup-tar-ветке: тар ПЕРВЫЙ, живой ВТОРОЙ
	// (семантика fps[0]/fps[1] в reinstallCAPreflight — каскад A1 #4)
	iTar := strings.Index(body, "REINSTALL_CA_SOURCE=backup-tar")
	iTarSum := strings.Index(body[iTar:], "tar -xzOf \"$bktar\" opt/etc/kgate/ca.crt 2>/dev/null | sha256sum")
	iLive := strings.Index(body[iTar:], "sha256sum /opt/etc/kgate/ca.crt\n")
	if iTar < 0 || iTarSum < 0 || iLive < 0 || iTarSum > iLive {
		t.Errorf("backup-tar-ветка: порядок отпечатков tar→live нарушен (iTarSum=%d iLive=%d) — preflight читает fps[0]=тар, fps[1]=живой", iTarSum, iLive)
	}
}

// TestReinstall_StopScriptSharedBuilder — каскад A1 #10: копии стоп-скрипта
// purge и reinstall собираются ЕДИНЫМ билдером StackStopVerifiedDeadScript
// (разъехавшиеся рукописные копии — дефект волны); различие ровно в
// фазовом маркере и refresh deploy-маркера.
func TestReinstall_StopScriptSharedBuilder(t *testing.T) {
	wantReinstall := StackStopVerifiedDeadScript(reinstallPhaseMarker+"stop", true)
	wantPurge := StackStopVerifiedDeadScript(purgePhaseMarker+"stack", false)
	if reinstallStopScript() != wantReinstall {
		t.Fatal("reinstallStopScript не собран единым билдером (каскад A1 #10)")
	}
	if purgeStopStackScript() != wantPurge {
		t.Fatal("purgeStopStackScript не собран единым билдером (каскад A1 #10)")
	}
	if !strings.Contains(reinstallStopScript(), "date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$") {
		t.Error("reinstall-вариант потерял refresh deploy-маркера атомарной формой tmp+mv (окно рестарта = «внешнее выключение»; колесо 8 design P3-1)")
	}
	if !strings.Contains(reinstallStopScript(), "mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch") {
		t.Error("refresh в стоп-скрипте не атомален (нет mv-шага) — голый truncate при обрыве = «не окно» (колесо 8 design P3-1)")
	}
	if strings.Contains(purgeStopStackScript(), "deploy.epoch") {
		t.Error("purge-вариант не должен трогать deploy-маркер")
	}
}

// TestReinstall_ArmStampFailAbortsBeforeMutations — провал взвода штампа окна
// = отмена ДО первой shared-state мутации (инвариант survivor: взвод до дельт).
func TestReinstall_ArmStampFailAbortsBeforeMutations(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	savedArm := reinstallArmWindowStampFn
	reinstallArmWindowStampFn = func(r *Runner, opened int64, blueDir string) error { return errors.New("disk full") }
	t.Cleanup(func() { reinstallArmWindowStampFn = savedArm })

	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "штамп окна") {
		t.Fatalf("ожидался отказ по взводу штампа, got: %v", err)
	}
	if rr.saw("ndm-delta") || rr.saw("stop") || rr.saw("swap") {
		t.Error("провал взвода штампа пропустил мутации окна")
	}
	if rr.saw("window-clear") {
		t.Error("снятие штампа при несостоявшемся взводе")
	}
}

// TestReinstall_NdmDeltaFailClosesWindowBeforeSwap — провал ndm-дельт закрывает
// окно ДО свопа: blue файлы не тронуты (zero-swap).
func TestReinstall_NdmDeltaFailClosesWindowBeforeSwap(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.failNdmDelta = true
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil || !strings.Contains(err.Error(), "ndm-дельты не пройдены") {
		t.Fatalf("ожидался отказ по ndm-дельтам, got: %v", err)
	}
	if rr.saw("swap") || rr.saw("stop") {
		t.Error("провал ndm-дельт дошёл до свопа")
	}
	if got := rr.files["/opt/sbin/kgate"]; got != blueKgateContent {
		t.Errorf("blue файл повреждён при провале ndm-дельт: %q", got)
	}
	if !rr.saw("window-clear") {
		t.Fatal("штамп окна не снят после отказа")
	}
}

// TestReinstall_DryRunRefuses — конвенция deploy: dry не связывается с роутером.
func TestReinstall_DryRunRefuses(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := &Runner{c: reinstallTestConfig(t, routerCAContent), dry: true, color: false, ssh: rr}
	if err := r.Reinstall(reinstallOptionsFor()); err == nil {
		t.Fatal("Reinstall() при dry-run обязан отказать")
	}
	if len(rr.events) != 0 {
		t.Fatalf("dry-run не должен выполнять скриптов, события: %v", rr.events)
	}
}

// TestReinstall_NilGateSeamsRefuse — гейт обязателен: nil-сеамы = отказ ДО
// действий (тихий пропуск недопустим).
func TestReinstall_NilGateSeamsRefuse(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(ReinstallOptions{}); err == nil || !strings.Contains(err.Error(), "сеамы") {
		t.Fatalf("ожидался отказ по nil-сеамам, got: %v", err)
	}
	if len(rr.events) != 0 {
		t.Fatalf("nil-сеамы не должны трогать роутер: %v", rr.events)
	}
}

// TestReinstall_GateAxesRedRestoresBlue — оси OSC красные при живом proxy0/egress
// = красный вердикт (fail-closed) → blue восстановлен, сноса нет.
func TestReinstall_GateAxesRedRestoresBlue(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		s := reinstallGreenAxes()
		s.DNSIn = osc.Axis{OK: false, Detail: "dns-in red"}
		return s, nil
	})
	err := r.Reinstall(reinstallOptionsFor())
	if err == nil {
		t.Fatal("красные оси обязаны дать красный вердикт")
	}
	if !rr.saw("restore") || rr.saw("teardown") {
		t.Fatalf("красные оси: restore=%v teardown=%v (ожидалось true/false)", rr.saw("restore"), rr.saw("teardown"))
	}
	if got := rr.files["/opt/sbin/kgate"]; got != blueKgateContent {
		t.Errorf("blue не восстановлен: %q", got)
	}
}

// ---- пины CLI-поверхности (plan/banner/confirm) ----

func TestReinstallPlanSections(t *testing.T) {
	plan := ReinstallPlan(seedClientConfig())
	for _, want := range []string{"ЗЕЛЁНАЯ ФАЗА", "ОКНО ПЕРЕКЛЮЧЕНИЯ", "MustReuse", "swap-after-confirm", "zero-delta", "СЛОМАННАЯ ЗАМЕНА", "survivor"} {
		if !strings.Contains(plan, want) {
			t.Errorf("план reinstall без секции %q", want)
		}
	}
	lower := strings.ToLower(plan)
	for _, forbidden := range []string{"password", "пароль", "token", "secret"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("план содержит подозрение на секрет: %q", forbidden)
		}
	}
}

func TestReinstallOutageBannerPins(t *testing.T) {
	lines := ReinstallOutageBannerLines()
	joined := strings.Join(lines, "\n")
	border := strings.Repeat("=", 88)
	if n := strings.Count(joined, border); n != 2 {
		t.Errorf("banner без рамки сверху/снизу (границ=%d)", n)
	}
	for _, want := range []string{
		"включая --yes",
		"Цель ≤60с",
		"≤10мин",
		"≤15мин",
		"BLUE ЖИВ ДО ПОДТВЕРЖДЁННОГО GREEN",
		"zero-teardown",
		"MustReuse",
		"scp по :222",
		":22/:222",
		"Watchdog потерянного окна — P3 (survivor)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner reinstall без обязательного элемента %q", want)
		}
	}
	lower := strings.ToLower(joined)
	for _, forbidden := range []string{"password", "пароль", "token", "secret", "private key", "authorization"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("banner содержит подозрение на секрет: %q", forbidden)
		}
	}
}

func TestReinstallOutageBannerDeterministicAndIndependent(t *testing.T) {
	a := ReinstallOutageBannerLines()
	b := ReinstallOutageBannerLines()
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatal("сеам banner'а недетерминирован")
	}
	if len(a) > 0 {
		a[0] = "MUTATED"
		if b[0] == "MUTATED" {
			t.Fatal("вызовы сеама разделяют слайс — мутация вызывающего портит banner")
		}
	}
}

// TestReinstall_ConfirmGate — без TTY и без --yes = отказ; typed-ответы.
func TestReinstall_ConfirmGate(t *testing.T) {
	if _, err := ReinstallConfirm(false, strings.NewReader("y\n")); err == nil {
		t.Fatal("non-TTY подтверждение должно отказать (для скриптов — --yes)")
	} else if !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("отказ без TTY обязан подсказывать --yes, got: %v", err)
	}
	for _, answer := range []string{"y\n", "yes\n", "д\n", "да\n", "  Y  \n"} {
		ok, err := ReinstallConfirm(true, strings.NewReader(answer))
		if err != nil || !ok {
			t.Fatalf("ответ %q должен подтверждать: ok=%v err=%v", answer, ok, err)
		}
	}
	for _, answer := range []string{"n\n", "no\n", "reinstall\n", "\n"} {
		ok, err := ReinstallConfirm(true, strings.NewReader(answer))
		if err != nil || ok {
			t.Fatalf("ответ %q должен отклонять (typed-гейт): ok=%v err=%v", answer, ok, err)
		}
	}
}
