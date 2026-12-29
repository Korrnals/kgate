package daemon

// Тесты survivor-гарда окна reinstall (ADR-0005 P3, волна 1.19.6): TTL-
// истечение штампа → локальный откат к blue; здоровое окно — ноль срабатываний;
// рестарт демона в окне; битый/чужой штамп — fail-loud без отката; re-arm
// свежим штампом сбрасывает TTL; один выстрел на штамп. Хост-независимость
// (шов-правило 433ae78c): t.TempDir + intentPath-сеам + фейк запуска
// исполнителя — никакого реального sh/S99kgate/ndm.

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/opwindow" // test-only: парити-пины зеркал (бинарь демона не растёт)
)

// survHarness — демон с intentPath в t.TempDir + перехваченные швы гарда
// (время, запуск исполнителя). Возвращает dir (каталог штампа) и записи
// запусков.
type survHarness struct {
	d         *Daemon
	dir       string
	launch    []string // "script|blue|sha|stamp|log" на каждый запуск
	logs      []string
	launchErr error
}

func newSurvHarness(t *testing.T) *survHarness {
	t.Helper()
	h := &survHarness{}
	h.d, _ = testDaemon(t, "203.0.113.10")
	h.dir = t.TempDir()
	h.d.intentPath = filepath.Join(h.dir, "intent")
	// first-seen латчи (legacy/чужая-битая форма/нечитаемый асайд) —
	// package-level память гарда; харнес изолирует тесты, сбрасывая их при
	// создании (в проде аналог — рестарт демона, тоже честный сброс).
	reinstallSurvivorLegacyLogged.Lock()
	reinstallSurvivorLegacyLogged.seen = map[string]time.Time{}
	reinstallSurvivorLegacyLogged.Unlock()
	reinstallSurvivorForeignSeen.Lock()
	reinstallSurvivorForeignSeen.first = map[string]time.Time{}
	reinstallSurvivorForeignSeen.Unlock()
	reinstallSurvivorAsideUnreadSeen.Lock()
	reinstallSurvivorAsideUnreadSeen.first = map[string]time.Time{}
	reinstallSurvivorAsideUnreadSeen.Unlock()

	savedNow := reinstallSurvivorNowFn
	savedLaunch := reinstallSurvivorLaunch
	t.Cleanup(func() { reinstallSurvivorNowFn = savedNow; reinstallSurvivorLaunch = savedLaunch })

	h.shiftNow(time.Now())
	reinstallSurvivorLaunch = func(scriptPath, blueDir, stampSHA, stampPath, logPath string) error {
		// Эмуляция первого акта исполнителя (security P3-1, фикс-волна 3A:
		// rename-claim, как в скрипте): штамп атомарно перемещается в claim,
		// сверка идёт ПО CLAIM. Сходится отпечаток — claim удалён (потребление);
		// разошёлся — чужой свежий штамп возвращён на original, исполнитель
		// отозван. Провал запуска = исполнитель НЕ стартовал: ничего не потреблено.
		if h.launchErr == nil {
			claim := stampPath + ".taken.test"
			if err := os.Rename(stampPath, claim); err == nil {
				if raw, rerr := os.ReadFile(claim); rerr == nil && fmt.Sprintf("%x", sha256.Sum256(raw)) == stampSHA {
					_ = os.Remove(claim)
				} else if lerr := os.Link(claim, stampPath); lerr == nil {
					// эксклюзивный возврат (форма ln из скрипта, 4A P3-3):
					// Link падает на занятом слоте — свежая печать не затирается
					_ = os.Remove(claim)
				} else {
					_ = os.Remove(claim) // слот занят — возврат отменён, claim снят
				}
			}
		}
		h.launch = append(h.launch, strings.Join([]string{scriptPath, blueDir, stampSHA, stampPath, logPath}, "|"))
		return h.launchErr
	}
	return h
}

// shiftNow — сдвиг «сейчас» гарда (вместо сна в TTL).
func (h *survHarness) shiftNow(now time.Time) {
	reinstallSurvivorNowFn = func() time.Time { return now }
}

// writeStamp — тело штампа в каталоге окна (форма писателя P2).
func (h *survHarness) writeStamp(t *testing.T, opened int64, blue string) string {
	t.Helper()
	body := fmt.Sprintf("opened=%d\nop=reinstall\nblue=%s\n", opened, blue)
	path := filepath.Join(h.dir, "reinstall.window")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeRawStamp — произвольное тело (битые/чужие формы).
func (h *survHarness) writeRawStamp(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(h.dir, "reinstall.window")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// seedAside — blue-aside с заданными членами (манифест поколения).
func (h *survHarness) seedAside(t *testing.T, blue string, members ...string) {
	t.Helper()
	if err := os.MkdirAll(blue, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := os.WriteFile(filepath.Join(blue, m), []byte("blue-bytes-"+m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func (h *survHarness) tick() {
	h.d.reinstallSurvivorTick(func(s string) { h.logs = append(h.logs, s) })
}

func (h *survHarness) stampPath() string { return filepath.Join(h.dir, "reinstall.window") }

// ---- 0c. Фикс-волна 4A QA P3-2: probe ↔ operationWindowOwns на ОДНОЙ
// таблице входов (общий прогон, паритет verdict'ов) ----

// TestWindowProbeParityWithOperationWindowOwns — fileOperationWindowProbe
// (dnshealth.go, мониторный близнец) и Daemon.operationWindowOwns обязаны
// давать ОДИНАКОВЫЙ вердикт на одинаковых состояниях state-каталога:
// живой/протухший/битый/LEGACY/чужой reinstall.window, живой/протухший/
// мусорный/нечитаемый deploy.epoch и их комбинации. До этого пина зеркало
// сверялось только с «документированной семантикой» (pre-existing находка
// QA), а не с оригиналом на том же входе. who сравнивается после нормализации
// возраста (time.Since между двумя вызовами может пересечь грань Round).
func TestWindowProbeParityWithOperationWindowOwns(t *testing.T) {
	now := time.Now().Unix()
	wLive := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/var/rollback/blue\n", now-60)
	wLegacyLive := fmt.Sprintf("opened=%d\nop=reinstall\n", now-60)
	wStale := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now-int64(reinstallSurvivorTTL.Seconds())-10)
	wLegacyStale := fmt.Sprintf("opened=%d\nop=reinstall\n", now-int64(reinstallSurvivorTTL.Seconds())-10)
	eLive := strconv.FormatInt(now-10, 10)
	eStale := strconv.FormatInt(now-int64(deployInFlightWindow.Seconds())-10, 10)

	rows := []struct {
		name     string
		epoch    string        // "" = нет файла; "DIR" = нечитаемый (каталог)
		win      string        // "" = нет; "DIR" = нечитаемый
		winMT    time.Duration // возраст mtime window-файла (0 = как записан)
		winMTSet bool          // форсировать mtime даже для ""/DIR-слотов не пишется
	}{
		{"пусто", "", "", 0, false},
		{"живой epoch", eLive, "", 0, false},
		{"протухший epoch", eStale, "", 0, false},
		{"мусорный epoch", "не-число", "", 0, false},
		{"нечитаемый epoch", "DIR", "", 0, false},
		{"живой strict window", "", wLive, 0, false},
		{"LEGACY живой window", "", wLegacyLive, 0, false},
		{"протухший strict window", "", wStale, 0, false},
		{"LEGACY протухший window", "", wLegacyStale, 0, false},
		{"битый window", "", "total junk {{{", 0, false},
		{"чужой op window", "", fmt.Sprintf("opened=%d\nop=deploy\nblue=/x\n", now), 0, false},
		{"нечитаемый window", "", "DIR", 0, false},
		{"оба живые (epoch старший)", eLive, wLive, 0, false},
		{"протухший epoch + живой window", eStale, wLive, 0, false},
		{"живой epoch + битый window", eLive, "total junk {{{", 0, false},
		{"мусор epoch + живой LEGACY window", "junk", wLegacyLive, 0, false},
		// C4 (общий примитив, quality W2-2 + design F-2 + TL-хвост F6):
		// прежние ряды все писались СВЕЖИМ mtime → таблица была слепа к
		// mtime-рядам: dnshealth-близнец без mtime-границы вечно врал
		// owns=true и паритет проходил. Теперь — протухший mtime.
		{"битый window + mtime>TTL", "", "total junk {{{", reinstallSurvivorTTL + 2*time.Minute, true},
		{"битый window + mtime свежий=живое", "", "total junk {{{", time.Minute, true},
		{"LEGACY часы вперёд + mtime>TTL", "", fmt.Sprintf("opened=%d\nop=reinstall\n", now+3600), reinstallSurvivorTTL + 2*time.Minute, true},
		{"LEGACY часы вперёд + mtime свежий", "", fmt.Sprintf("opened=%d\nop=reinstall\n", now+3600), time.Minute, true},
		{"strict часы вперёд + mtime>TTL", "", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now+3600), reinstallSurvivorTTL + 2*time.Minute, true},
		{"нечитаемый window DIR + mtime>TTL", "", "DIR", reinstallSurvivorTTL + 3*time.Minute, true},
		{"протухший strict + mtime>TTL (паритет по телу)", "", wStale, reinstallSurvivorTTL + 2*time.Minute, true},
		// C8 (design F-1, колесо-4): mtime ВПЕРЕДИ часов (отрицательный
		// mtAge — «часы вперёд на записи, потом назад»). Прежняя таблица
		// знала только просроченный mtime; симметричный коридор −TTL<mtAge<
		// TTL на reader-стороне — тот же seam windowMTLive, и близнецы
		// обязаны сходиться и здесь (иначе future-mtime ряд паритета слеп,
		// как были слепы прежние «свежие» фикстуры к mtime-рядам).
		{"strict часы вперёд + mtime впереди ≥TTL", "", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now+3600), -(reinstallSurvivorTTL + 2*time.Minute), true},
		{"strict часы вперёд + mtime впереди <TTL", "", fmt.Sprintf("opened=%d\nop=reinstall\nblue=/opt/x\n", now+3600), -(reinstallSurvivorTTL - 3*time.Minute), true},
		{"LEGACY часы вперёд + mtime впереди ≥TTL", "", fmt.Sprintf("opened=%d\nop=reinstall\n", now+3600), -(reinstallSurvivorTTL + 2*time.Minute), true},
		{"битый window + mtime впереди ≥TTL", "", "total junk {{{", -(reinstallSurvivorTTL + 2*time.Minute), true},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.epoch == "DIR" {
				if err := os.MkdirAll(filepath.Join(dir, "deploy.epoch"), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if tc.epoch != "" {
				if err := os.WriteFile(filepath.Join(dir, "deploy.epoch"), []byte(tc.epoch), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.win == "DIR" {
				if err := os.MkdirAll(filepath.Join(dir, "reinstall.window"), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if tc.win != "" {
				if err := os.WriteFile(filepath.Join(dir, "reinstall.window"), []byte(tc.win), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// C4: управление mtime (граница доверия при НЕдоверенном теле
			// и future-opened ставится ядром при записи — в тесте её задаёт
			// Chtimes; слепые прежде «свежие» фикстуры не различали вечное
			// окно от живого).
			if tc.winMTSet && tc.win != "" {
				wp := filepath.Join(dir, "reinstall.window")
				ts := time.Now().Add(-tc.winMT)
				if err := os.Chtimes(wp, ts, ts); err != nil {
					t.Fatal(err)
				}
			}
			probe := fileOperationWindowProbe(dir)
			d, _ := testDaemon(t, "203.0.113.10")
			d.intentPath = filepath.Join(dir, "intent")

			pWho, pOwns := probe()
			oWho, oOwns := d.operationWindowOwns()
			norm := regexp.MustCompile(`открыто \S+ назад`)
			if pOwns != oOwns {
				t.Fatalf("verdict разошёлся: probe=%v (%s), operationWindowOwns=%v (%s)", pOwns, pWho, oOwns, oWho)
			}
			if norm.ReplaceAllString(pWho, "открыто <AGE> назад") != norm.ReplaceAllString(oWho, "открыто <AGE> назад") {
				t.Fatalf("формулировка владельца разошлась: probe=%q daemon=%q", pWho, oWho)
			}
		})
	}
}

// Нечитаемый reinstall.window (EISDIR) — отдельная строка (в общей таблице
// «DIR»-слот только для epoch; зеркало fail-closed обязана совпасть и тут).
func TestWindowProbeParityUnreadableWindow(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "reinstall.window"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, _ := testDaemon(t, "203.0.113.10")
	d.intentPath = filepath.Join(dir, "intent")
	pWho, pOwns := fileOperationWindowProbe(dir)()
	oWho, oOwns := d.operationWindowOwns()
	if !pOwns || !oOwns {
		t.Fatalf("нечитаемый window обязан быть fail-closed у обоих: probe=%v daemon=%v", pOwns, oOwns)
	}
	if !strings.Contains(pWho, "не читается") || !strings.Contains(oWho, "не читается") {
		t.Fatalf("класс ошибки разошёлся: %q / %q", pWho, oWho)
	}
}

// ---- 0. Парити зеркал с deploy (test-only импорт; каскад A1 #2/#3) ----

// TestReinstallSurvivor_TTLMatchesDeployMirror — TTL сторожа и TTL
// CLI-гейтов взаимного исключения (opwindow.ReinstallWindowTTL — единый дом с deploy, F3) обязаны
// совпадать: рассинхрон = «живой» по CLI штамп уже стреляет у сторожа.
func TestReinstallSurvivor_TTLMatchesDeployMirror(t *testing.T) {
	if reinstallSurvivorTTL != opwindow.ReinstallWindowTTL {
		t.Fatalf("TTL сторожа %s ≠ зеркалу deploy %s — рассинхрон классификации живого окна (каскад A1 #2)", reinstallSurvivorTTL, opwindow.ReinstallWindowTTL)
	}
	// фикс-волна 4A design P2-1: симметричный CLI-гейт reinstall по
	// deploy.epoch считает живость по ЭТОМУ ЖЕ TTL, что deployInFlight, —
	// рассинхрон = «живой по CLI штамп уже отпущен демоном» (и наоборот).
	if deployInFlightWindow != opwindow.DeployInFlightTTL {
		t.Fatalf("deployInFlightWindow %s ≠ зеркалу opwindow.DeployInFlightTTL %s — рассинхрон взаимного исключения deploy↔reinstall", deployInFlightWindow, opwindow.DeployInFlightTTL)
	}
}

// TestReinstallWindowBodyClassParityWithDaemon — фикс-волна 4A design P2-1:
// CLI-гейты deploy (DeployWindowRefusal/refusal-core) классифицируют тело
// штампа strict/legacy/broken по тем же правилам, что сторож
// (parseReinstallWindowStamp + legacyReinstallWindowStampBody). Таблица —
// сверх штатных форм ещё и граниclass-разделителей: legacy vs broken
// («opened+op без blue» — своё; с чужим ключом — уже чужое), полные/пустые
// тела, мусорные пути blue. Рассинхрон = разные verdict'ы CLI и демона на
// одном роутере (класс дефекта каскада A1 #2).
func TestReinstallWindowBodyClassParityWithDaemon(t *testing.T) {
	bodies := []string{
		"opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1700000000\n",
		"opened=1700000000\nop=reinstall\n",
		"opened=1700000000\nop=deploy\nblue=/tmp/b\n",
		"opened=abc\nop=reinstall\nblue=/tmp/x\n",
		"opened=1700000000\nop=reinstall\nblue=/tmp/x; rm -rf /\n",
		"opened=1700000000\nop=reinstall\nblue=/tmp/../etc\n",
		"opened=1700000000\nop=reinstall\nblue=/tmp/x\ncmd=reboot\n",
		"opened=1700000000\nopened=1700000001\nop=reinstall\nblue=/tmp/x\n",
		"",
		"total junk {{{",
		"op=reinstall\nblue=/tmp/x\n",
		"opened=1700000000\nblue=/tmp/x\n",
		"  opened=1700000000  \n  op=reinstall  \n  blue=/tmp/x  \n",
	}
	for _, body := range bodies {
		wantClass := opwindow.WindowClassBroken
		if _, err := parseReinstallWindowStamp([]byte(body)); err == nil {
			wantClass = opwindow.WindowClassStrict
		} else if _, ok := legacyReinstallWindowStampBody([]byte(body)); ok {
			wantClass = opwindow.WindowClassLegacy
		}
		if _, got := opwindow.ClassifyReinstallWindowBody(body); got != wantClass {
			t.Errorf("класс тела %q: CLI=%s, демон=%s — парсеры разъехались", body, got, wantClass)
		}
	}
}

// TestDeployEpochParseParityWithDaemon — фикс-волна 5A quality P3-1 + design
// F3 (КОНВЕРГЕНТНО): табличный пин body→verdict для ОБОИХ реализаций
// разбора deploy.epoch — демон (deployInFlight: TrimSpace + ParseInt по
// ПОЛНУЮ полю, реальное время) и CLI (opwindow.ParseDeployEpochBody + тот же
// TTL). Прежний CLI брал firstLine: «\nN» — живой у демона, проходимый у
// reinstall (отказоопасная сторона); «N\njunk» — наоборот. Пишем тело в
// штатный путь штампа харнеса, verdict'ы сравниваем построчно (форма пина
// классов окна выше; импорт deploy — test-only).
func TestDeployEpochParseParityWithDaemon(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{intentPath: filepath.Join(dir, "intent")}
	ep := filepath.Join(dir, "deploy.epoch")
	now := time.Now().Unix()
	fresh, stale := now-60, now-int64(deployInFlightWindow.Seconds())-130
	for _, tc := range []struct {
		name string
		body string
	}{
		{"целое + перевод строки", fmt.Sprint(fresh) + "\n"},
		{"пробелы вокруг", "  " + fmt.Sprint(fresh) + "  "},
		{"пустая первая строка + число", "\n" + fmt.Sprint(fresh)},
		{"число + мусор второй строкой", fmt.Sprint(fresh) + "\njunk"},
		{"мусор", "не-число"},
		{"пусто", ""},
		{"протухшее целое", fmt.Sprint(stale) + "\n"},
		{"часы писателя впереди", fmt.Sprint(now + 60)},
	} {
		if err := os.WriteFile(ep, []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		want := d.deployInFlight()
		epoch, err := opwindow.ParseDeployEpochBody(tc.body)
		got := err == nil && time.Since(time.Unix(epoch, 0)) < opwindow.DeployInFlightTTL
		if got != want {
			t.Errorf("verdict тела %q (%s): CLI=%v, демон=%v — разбор разъехался (5A quality P3-1)", tc.body, tc.name, got, want)
		}
	}
}

// TestReinstallSwapManifestParityWithDeploy — каскад A1 #3: манифест
// поколения в демоне (reinstallSwapPairs) обязан быть ПОЭЛЕМЕНТНО равен
// первичнику opwindow.ReinstallSwapPairs; строки restore_member исполнителя
// выводятся из того же манифеста (единственный источник состава в пакете).
// Импорт deploy — test-only: бинарь демона не растёт.
func TestReinstallSwapManifestParityWithDeploy(t *testing.T) {
	dep := opwindow.ReinstallSwapPairs
	if len(dep) != len(reinstallSwapPairs) {
		t.Fatalf("манифест поколения разъехался: deploy=%d пар, daemon=%d пар (каскад A1 #3)", len(dep), len(reinstallSwapPairs))
	}
	for i := range dep {
		if dep[i][0] != reinstallSwapPairs[i][0] || dep[i][1] != reinstallSwapPairs[i][1] {
			t.Fatalf("пара #%d разъехалась: deploy=%v daemon=%v (каскад A1 #3)", i, dep[i], reinstallSwapPairs[i])
		}
	}
	for _, p := range reinstallSwapPairs {
		want := fmt.Sprintf("restore_member %s %s", p[1], p[0])
		if !strings.Contains(reinstallSurvivorRestoreScript, want) {
			t.Errorf("в исполнителе нет строки %q — состав восстановлен не из манифеста", want)
		}
	}
	if strings.Count(reinstallSurvivorRestoreScript, "restore_member ") != len(reinstallSwapPairs) {
		t.Errorf("число restore_member в исполнителе ≠ размеру манифеста (лишняя рукописная копия состава?)")
	}
}

// TestReinstallSurvivor_StopScriptParityWithDeploy — каскад A1 #10: копия
// verified-dead механики в исполнителе демона (демон сознательно не
// импортирует deploy) сверена ПОСТРОЧНО с единым билдером
// opwindow.StackStopVerifiedDeadScript: каждая не-echo строка билдера обязана
// присутствовать в исполнителе (echo-строки сознательно различаются —
// фазовые маркеры и человеческие тексты разных путей).
func TestReinstallSurvivor_StopScriptParityWithDeploy(t *testing.T) {
	core := opwindow.StackStopVerifiedDeadScript("phase:test-stop", false)
	for _, l := range strings.Split(core, "\n") {
		tl := strings.TrimSpace(l)
		switch {
		case tl == "" || strings.HasPrefix(tl, "echo "):
			// эхо-строки различаются намеренно (фазовые маркеры/журнал путей)
			continue
		case tl == "set -e":
			// исполнитель намеренно БЕЗ set -e: контрольный поток строит
			// явные || guard'ы (стартовавший-не-встал blue не должен обрывать
			// скрипт до verify). Негативный пин ниже.
			continue
		case strings.HasPrefix(tl, "command -v pidof"):
			// guard pidof есть и здесь, но с survivor-текстом в log-строке
			// (атрибуция журнала); сам факт fail-closed пинится ниже.
			continue
		}
		if !strings.Contains(reinstallSurvivorRestoreScript, tl) {
			t.Errorf("механика стопа демона разошлась с билдером deploy: строка %q отсутствует в исполнителе (каскад A1 #10)", tl)
		}
	}
	// отдельные пины исключений: pidof-guard (смерть недоказуема = отказ) и
	// отсутствие set -e (иначе правка билдера молча «узаконит» расхождение).
	if !strings.Contains(reinstallSurvivorRestoreScript, "command -v pidof") ||
		!strings.Contains(reinstallSurvivorRestoreScript, "pidof недоступен") {
		t.Error("исполнитель потерял pidof-guard (fail-closed на недоказуемой смерти стека, каскад A1 #10)")
	}
	if strings.Contains(reinstallSurvivorRestoreScript, "set -e") {
		t.Error("исполнитель подхватил set -e — контрольный поток restore построен на явных || guard'ах, семантика поедет")
	}
	// исполнитель не пишет deploy.epoch (чужая семантика супервизора —
	// скоуп-гвард; builder(refresh=false) тоже не содержит)
	if strings.Contains(reinstallSurvivorRestoreScript, "deploy.epoch") {
		t.Error("исполнитель трогает deploy.epoch — чужая семантика")
	}
}

// ---- 1. TTL-истечение → откат к blue (mock исполнителя, штамп снят, лог громкий) ----

func TestReinstallSurvivor_TTLExpiryRollsBackToBlue(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-123")
	h.seedAside(t, blue, "kgate", "sing-box")
	path := h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)

	h.tick()

	if len(h.launch) != 1 {
		t.Fatalf("ожидался один запуск исполнителя, got %d: %v", len(h.launch), h.launch)
	}
	parts := strings.Split(h.launch[0], "|")
	if parts[1] != blue {
		t.Errorf("исполнителю передан не тот асайд: %q", parts[1])
	}
	if _, err := os.Stat(parts[0]); err != nil {
		t.Errorf("скрипт исполнителя не записан (%s): %v", parts[0], err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("штамп не снят исполнителем (fake эмулировал первый акт): %v", err)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "ОТКАТ К BLUE ПО TTL") {
		t.Errorf("громкий лог отката отсутствует: %v", h.logs)
	}
}

// ---- 2. Здоровое окно: clear-on-done до TTL → ноль откатов ----

func TestReinstallSurvivor_HealthyWindowClearsBeforeTTL_NoFire(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-124")
	h.seedAside(t, blue, "kgate")
	h.writeStamp(t, now.Add(-time.Minute).Unix(), blue)

	h.tick() // окно молодо
	if len(h.launch) != 0 {
		t.Fatalf("молодое окно не должно стрелять: %v", h.launch)
	}

	// clear-on-done P2 (вердикт получен): штамп снят CLI
	if err := os.Remove(h.stampPath()); err != nil {
		t.Fatal(err)
	}
	h.shiftNow(now.Add(reinstallSurvivorTTL + time.Hour)) // время ушло далеко вперёд
	h.tick()                                              // окна нет — ноль запусков
	if len(h.launch) != 0 {
		t.Fatalf("снятое окно не должно стрелять: %v", h.launch)
	}
	if strings.Join(h.logs, "\n") != "" {
		t.Errorf("здоровое окно шумит в лог: %v", h.logs)
	}
}

// ---- 3. Потерянное окно: рестарт демона в окне, штамп старше TTL при следующем тике ----

func TestReinstallSurvivor_DaemonRestartSeesStaleStamp_Fires(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-125")
	h.seedAside(t, blue, "kgate")
	path := h.writeStamp(t, now.Add(-2*reinstallSurvivorTTL).Unix(), blue)

	// РЕСТАРТ: новый инстанс демона (тот же каталог state), штамп переживёт
	// рестарт (persistent /opt/etc/kgate) — первый тик нового демона откатывает.
	fresh, _ := testDaemon(t, "203.0.113.10")
	fresh.intentPath = filepath.Join(h.dir, "intent")
	var freshLogs []string
	fresh.reinstallSurvivorTick(func(s string) { freshLogs = append(freshLogs, s) })

	if len(h.launch) != 1 { // h.launch — тот же сеам (пакетная переменная)
		t.Fatalf("после рестарта гард не стрелял по пережившему штампу: %v", h.launch)
	}
	if !strings.Contains(strings.Join(freshLogs, "\n"), "ОТКАТ К BLUE ПО TTL") {
		t.Errorf("громкий лог в новом инстансе отсутствует: %v", freshLogs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("штамп переживший рестарт не снят исполнителем: %v", err)
	}
}

// ---- 4. Битый/чужой штамп → fail-loud БЕЗ отката, файл остаётся ----

func TestReinstallSurvivor_BrokenOrForeignStamp_FailLoudNoRollback(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"мусор", "не штамп вовсе\n", "чужая/битая форма"},
		{"чужой класс операции", "opened=1700000000\nop=deploy\nblue=/tmp/kgate-reinstall-blue-1\n", "чужой класс операции"},
		{"не-цифры в opened", "opened=abc\nop=reinstall\nblue=/tmp/x\n", "не unix-секунда"},
		{"отрицательный opened", "opened=-5\nop=reinstall\nblue=/tmp/x\n", "не unix-секунда"},
		// NB: случай «opened+op валидны, blue отсутствует» — НЕ битая форма,
		// а LEGACY-формат (каскад A1 #9, отдельный тест ниже): одноразовый лог
		// + потребление после TTL.
		{"blue с метасимволами", "opened=1700000000\nop=reinstall\nblue=/tmp/x; rm -rf /\n", "безопасной формы"},
		{"blue с подъёмом по дереву", "opened=1700000000\nop=reinstall\nblue=/tmp/../etc\n", "безопасной формы"},
		{"неизвестный ключ", "opened=1700000000\nop=reinstall\nblue=/tmp/x\ncmd=reboot\n", "неизвестный ключ"},
		{"дублирующийся ключ", "opened=1700000000\nopened=1700000001\nop=reinstall\nblue=/tmp/x\n", "дублирующийся ключ"},
		{"пустое тело", "", "штамп окна пуст"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			h := newSurvHarness(t)
			path := h.writeRawStamp(t, tc.body)
			h.shiftNow(now.Add(2 * reinstallSurvivorTTL)) // даже «истёкшее» время не помогает битой форме

			h.tick()

			if len(h.launch) != 0 {
				t.Fatalf("битая форма вызвала откат: %v", h.launch)
			}
			joined := strings.Join(h.logs, "\n")
			if !strings.Contains(joined, "survivor") || !strings.Contains(joined, tc.want) {
				t.Fatalf("fail-loud лог не содержит %q: %v", tc.want, h.logs)
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != tc.body {
				t.Fatalf("штамп повреждён/изменён гарда: %v, %q", err, string(raw))
			}
		})
	}
}

// ---- 4b. Legacy-формат штампа: одноразовый лог + потребление после TTL (каскад A1 #9) ----

func TestReinstallSurvivor_LegacyStamp_OneShotLogThenConsumedAfterTTL(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	path := h.writeRawStamp(t, fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-time.Minute).Unix())) // валидные opened+op, blue нет

	h.shiftNow(now)
	h.tick() // первый тик: одноразовый лог, штамп жив (TTL не истёк)
	if len(h.launch) != 0 {
		t.Fatalf("legacy-штамп молодого окна не откатывается: %v", h.launch)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "LEGACY-формате") {
		t.Fatalf("одноразовый лог legacy-формата отсутствует: %v", h.logs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("штамп потреблён раньше TTL: %v", err)
	}

	h.tick() // второй тик ДО TTL: щеколда — новых логов нет
	if logs := strings.Join(h.logs, "\n"); strings.Count(logs, "LEGACY-формате") != 1 {
		t.Fatalf("лог legacy-штампа не одноразовый (щеколда нарушена): %v", h.logs)
	}

	h.shiftNow(now.Add(reinstallSurvivorTTL + time.Minute))
	h.tick() // TTL истёк: потребление с печатью
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("legacy-штамп не потреблён после TTL: %v", err)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "потреблён после TTL") {
		t.Fatalf("потребление без громкой печати: %v", h.logs)
	}
	if len(h.launch) != 0 {
		t.Fatalf("legacy-ветка не запускает откат: %v", h.launch)
	}
}

func TestReinstallSurvivor_LegacyStamp_AlreadyExpiredConsumedOnFirstTick(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	path := h.writeRawStamp(t, fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-2*reinstallSurvivorTTL).Unix()))
	h.shiftNow(now)

	h.tick()

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("уже протухший legacy-штамп потреблён первым тиком: %v", err)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "LEGACY-формате") || !strings.Contains(joined, "потреблён после TTL") {
		t.Fatalf("первый тик обязан дать одноразовый лог + печать потребления: %v", h.logs)
	}
}

// Перепин волны 4A (design P3-2): «никогда» честнее как «не до grace» —
// чужой ключ НЕ legacy, потребления ни на первом тике, ни в пределах
// bootSurvivorForeignGrace нет; после grace — громкое потребление БЕЗ
// отката (следующий тест).
func TestReinstallSurvivor_ForeignKeysStamp_NotConsumedBeforeGrace(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	body := "opened=1700000000\nop=reinstall\nblue=/tmp/x\ncmd=reboot\n" // чужой ключ — НЕ legacy
	path := h.writeRawStamp(t, body)
	h.shiftNow(now)

	h.tick() // first-seen: одноразовая печать, файл цел
	h.shiftNow(now.Add(bootSurvivorForeignGrace - time.Minute))
	h.tick() // в пределах grace: тишина, файл цел

	if _, err := os.Stat(path); err != nil || string(mustRead(t, path)) != body {
		t.Fatalf("чужая форма с неизвестным ключом потреблена до grace: %v", err)
	}
	if strings.Contains(strings.Join(h.logs, "\n"), "LEGACY-формате") {
		t.Fatalf("чужая форма ошибочно классифицирована как legacy: %v", h.logs)
	}
	if len(h.launch) != 0 {
		t.Fatalf("чужая форма не запускает откат никогда: %v", h.launch)
	}
	if n := strings.Count(strings.Join(h.logs, "\n"), "чужая форма"); n == 0 {
		// fail-loud печать first-seen обязана быть (формулировка парсера)
		if !strings.Contains(strings.Join(h.logs, "\n"), "неизвестный ключ") {
			t.Fatalf("first-seen печать чужой формы отсутствует: %v", h.logs)
		}
	}
}

// Фикс-волна 4A design P3-2 (поведенческий red→green на старом коде):
// чужая/битая форма логируется ОДИН РАЗ на тело (не каждые 15 с вечно) и
// потребляется по grace с громкой строкой; откат не делается ни на одной
// ветке; новое тело = новый цикл first-seen; потребление снимает латч.
func TestReinstallSurvivor_ForeignStamp_OneShotLogThenGraceConsume(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	body := fmt.Sprintf("opened=%d\nop=keystone-sync\nblue=/tmp/x\n", now.Unix()) // чужой op
	path := h.writeRawStamp(t, body)

	h.shiftNow(now)
	h.tick()
	if n := strings.Count(strings.Join(h.logs, "\n"), "чужой класс операции"); n != 1 {
		t.Fatalf("first-seen печать чужого класса отсутствует: %v", h.logs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("штамп удалён раньше grace: %v", err)
	}

	// вечный шум мёртв: десять тиков в пределах grace — та же одна строка
	for i := 0; i < 10; i++ {
		h.shiftNow(now.Add(time.Duration(i) * time.Minute))
		h.tick()
	}
	if n := strings.Count(strings.Join(h.logs, "\n"), "чужой класс операции"); n != 1 {
		t.Fatalf("лог чужой формы не одноразовый (щеколда нарушена, тиков 11): %d", n)
	}

	h.shiftNow(now.Add(bootSurvivorForeignGrace + time.Second))
	h.tick()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("чужая/битая форма не потреблена по grace: %v", err)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "чужая/битая форма окна потреблена по grace") ||
		!strings.Contains(joined, "гард разряжен") || !strings.Contains(joined, "авторазбор не делался") {
		t.Fatalf("потребление по grace без громкой строки контрактной формы: %v", h.logs)
	}
	if len(h.launch) != 0 {
		t.Fatalf("grace-потребление не запускает откат (state — данные): %v", h.launch)
	}

	// латч снят потреблением: та же форма, вернувшаяся на диск, — новый
	// цикл с первой печати (рестарт-семантика щеколды)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if n := strings.Count(strings.Join(h.logs, "\n"), "чужой класс операции"); n != 2 {
		t.Fatalf("вернувшееся тело не получило новый first-seen (латч не снят потреблением): %v", h.logs)
	}
}

// Новое тело (другой sha) — независимый цикл щеколды: переписанный чужой
// штамп логируется заново и получает СВОЙ grace (от своего first-seen,
// не наследует возраст прежнего тела).
func TestReinstallSurvivor_ForeignStamp_ChangedBodyResetsLatch(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	path := h.writeRawStamp(t, "junk-A\n")
	h.shiftNow(now)
	h.tick() // first-seen A
	h.writeRawStamp(t, "junk-B\n")
	h.shiftNow(now.Add(10 * time.Minute))
	h.tick() // first-seen B (своего тела)
	if n := strings.Count(strings.Join(h.logs, "\n"), "first-seen зафиксирован"); n != 2 {
		t.Fatalf("смена тела не запустила новый цикл first-seen: %v", h.logs)
	}
	// время пересекло grace-точку A, но на диске — B со своим отсчётом
	// (возраст от first-seen B = 10 мин < grace): потреблять нечего
	h.shiftNow(now.Add(bootSurvivorForeignGrace + 30*time.Second))
	h.tick()
	if string(mustRead(t, path)) != "junk-B\n" {
		t.Fatalf("свежее чужое тело съедено старым grace-отсчётом")
	}
	if strings.Contains(strings.Join(h.logs, "\n"), "потреблена по grace") {
		t.Fatalf("потребление раньше СВОЕГО grace: %v", h.logs)
	}
}

// ---- 4c. Фикс-волна 5A quality P3-3: once-латчи обязаны убираться ----

// TestReinstallSurvivor_LegacyLatchPrunedOnConsume — legacy-щеколда
// (reinstallSurvivorLegacyLogged) до фикса не чистилась НИКОГДА: после
// потребления штампа запись тела оставалась навсегда, и то же тело при
// повторном появлении (переарм тем же контентом) не логировалось заново —
// «первый раз» уже отмечено. После prune при потреблении повторное
// появление легаси-тела снова даёт first-seen лог (это новая находка).
// Красный до фикса: вторая печать отсутствует.
func TestReinstallSurvivor_LegacyLatchPrunedOnConsume(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	legacy := fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-reinstallSurvivorTTL-time.Minute).Unix()) // сразу за TTL
	h.shiftNow(now)
	h.writeRawStamp(t, legacy)
	h.tick() // первый тик: лог + потребление (просрочен)
	if strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате") != 1 {
		t.Fatalf("первый legacy-лог потерян: %v", h.logs)
	}
	if _, err := os.Stat(h.stampPath()); !os.IsNotExist(err) {
		t.Fatalf("просроченный legacy не потреблён: %v", err)
	}
	// то же тело появляется снова — это новое событие, латч обязан был
	// быть снят при потреблении.
	h.writeRawStamp(t, legacy)
	h.tick()
	if strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате") != 2 {
		t.Fatalf("legacy-латч не убран при потреблении — повторное тело промолчало: %v", h.logs)
	}
}

// TestReinstallSurvivor_ForeignLatchBounded — foreign-латч (first-seen по
// sha256 тела): замещённые тела текут без ограничения (каждое новое битое
// тело = запись, старых никто не убирает). Cap: при вставке сверх лимита
// выпаривается самое старое first-seen. Пин: размер карты остаётся в норме
// после серии замещений.
func TestReinstallSurvivor_ForeignLatchBounded(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	h.shiftNow(now)
	for i := 0; i < survivorLatchCap+5; i++ {
		h.writeRawStamp(t, fmt.Sprintf("junk-%d\n", i))
		h.tick()
	}
	reinstallSurvivorForeignSeen.Lock()
	n := len(reinstallSurvivorForeignSeen.first)
	reinstallSurvivorForeignSeen.Unlock()
	if n > survivorLatchCap {
		t.Fatalf("foreign-латч разросся до %d > cap %d — замещённые тела текут", n, survivorLatchCap)
	}
}

// ---- 5. Re-arm свежим штампом сбрасывает TTL (старый штамп не возрождается) ----

func TestReinstallSurvivor_ReArmFreshStampResetsTTL(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-126")
	h.seedAside(t, blue, "kgate")

	// Старое окно просрочено, но ДО тика P2-нога перезарядила штамп новым
	// окном (re-arm: перезапись тела целиком) — свежий opened, TTL сброшен.
	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
	h.writeStamp(t, now.Unix(), blue)
	h.shiftNow(now.Add(time.Minute))
	h.tick() // свежий штамп молод — ноль выстрелов
	if len(h.launch) != 0 {
		t.Fatalf("re-arm свежим штампом не сбросил TTL: %v", h.launch)
	}

	// Свежий штамп сам дозреет до СВОЕГО TTL и выстрелит (re-arm живой).
	h.shiftNow(now.Add(reinstallSurvivorTTL + time.Minute))
	h.tick()
	if len(h.launch) != 1 {
		t.Fatalf("перезаряженное окно не выстрелило по своему TTL: %v", h.launch)
	}
}

// ---- 5b. security P3-1 (фикс-волна 3A): атомарность потребления штампа ----
//
// Прежняя форма «сверка по пути → Remove» теряла гард НОВОГО окна при re-arm
// в этом зазоре (Remove бил по чужому свежему штампу). Renam-claim: сверка и
// удаление идут по .taken; чужое содержимое возвращается на original.

func TestReinstallSurvivor_ConsumeStampReArmBetweenReadAndRemove_FreshSurvives(t *testing.T) {
	h := newSurvHarness(t)
	path := h.stampPath()
	authored := "opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1700000000\n"
	fresh := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-fresh\n", time.Now().Unix())
	// Состояние гонки: тик решил по authored, а к моменту снятия на диске —
	// уже свежий штамп чужого окна (re-arm между ReadFile решения и Remove).
	if err := os.WriteFile(path, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if h.d.reinstallSurvivorConsumeStamp(path, []byte(authored), func(s string) { logs = append(logs, s) }) {
		t.Fatal("потребление при изменившемся штампе недопустимо")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != fresh {
		t.Fatalf("новый штамп не выжил на original: %q (%v)", b, err)
	}
	if _, err := os.Stat(path + ".taken"); !os.IsNotExist(err) {
		t.Fatalf("claim .taken остался в каталоге: %v", err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "изменился с момента решения") {
		t.Fatalf("отказ обязан быть громким: %v", logs)
	}
}

// Фикс-волна 4A design P3-3/security F8: нечитаемый claim возвращается на
// original ЭКСКЛЮЗИВНО (Link): свободный слот — байты вернулись на
// original, claim снят; занятый — возврат отменён, чужая печать не затёрта.
func TestReinstallSurvivor_ConsumeStampUnreadableClaim_ReturnedExclusive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("под root chmod 000 не блокирует чтение (прецедент волны 3A item 7)")
	}
	h := newSurvHarness(t)
	path := h.stampPath()
	body := "opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-9\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := reinstallSurvivorConsumeHook
	reinstallSurvivorConsumeHook = func(_, claim string) {
		if err := os.Chmod(claim, 0o000); err != nil {
			t.Errorf("claim не сделан нечитаемым: %v", err)
		}
	}
	t.Cleanup(func() {
		reinstallSurvivorConsumeHook = saved
		_ = os.Chmod(path, 0o600)
	})
	var logs []string
	if h.d.reinstallSurvivorConsumeStamp(path, []byte(body), func(s string) { logs = append(logs, s) }) {
		t.Fatal("нечитаемый claim не может считаться потреблённым")
	}
	// Link = тот же inode: режим 000 пережил возврат (claim удалён, права на
	// общем inode) — снимаем их перед сверкой байтов.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("вернутого original нет на месте: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != body {
		t.Fatalf("нечитаемый claim не вернулся на original байт-в-байт: %q (%v)", b, err)
	}
	if _, err := os.Stat(path + ".taken"); !os.IsNotExist(err) {
		t.Fatalf("возвращённый claim остался в каталоге окна: %v", err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "штамп возвращён на original") {
		t.Fatalf("ветка нечитаемого claim без громкой строки: %v", logs)
	}
}

// Тот же re-arm в ветке БЕЗ МАТЕРИАЛА (гард снимает штамп сам): инъекция
// перезарядки — в логгер между решением тика и reinstallSurvivorConsumeStamp.
func TestReinstallSurvivor_NoMaterialBranchReArmMidConsume_FreshSurvives(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-141") // асайда нет — ветка без материала
	path := h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
	fresh := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-fresh\n", now.Unix())
	rearmed := false
	h.d.reinstallSurvivorTick(func(s string) {
		h.logs = append(h.logs, s)
		if strings.Contains(s, "материал отката отсутствует") && !rearmed {
			// re-arm чужой руки прилетает ровно в зазор «решение → снятие»
			rearmed = true
			if err := os.WriteFile(path, []byte(fresh), 0o600); err != nil {
				t.Errorf("re-arm не записан: %v", err)
			}
		}
	})
	if !rearmed {
		t.Fatalf("инъекция re-arm не сработала (ветка без материала не залогиждена): %v", h.logs)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != fresh {
		t.Fatalf("re-arm между сверкой и удалением съеден (новый штамп обязан выжить на original): %q (%v)", b, err)
	}
	if _, err := os.Stat(path + ".taken"); !os.IsNotExist(err) {
		t.Fatalf("claim .taken остался в каталоге окна: %v", err)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "изменился с момента решения") {
		t.Fatalf("гард обязан отложить снятие с печатью: %v", h.logs)
	}
}

// Совпадение тела: потребление идёт через claim — штамп снят, .taken не
// оставляет мусора (гард legacy/без-материала веток жив).
func TestReinstallSurvivor_ConsumeStampMatchRemovesClaimCleanly(t *testing.T) {
	h := newSurvHarness(t)
	path := h.stampPath()
	body := "opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1700000000\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if !h.d.reinstallSurvivorConsumeStamp(path, []byte(body), func(s string) { h.logs = append(h.logs, s) }) {
		t.Fatalf("совпавший штамп не потреблён: %v", h.logs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("штамп не снят: %v", err)
	}
	if _, err := os.Stat(path + ".taken"); !os.IsNotExist(err) {
		t.Fatalf("claim остался: %v", err)
	}
}

// Двойной re-arm (слот занят ещё более свежей печатью к моменту возврата):
// чужой живой штамп на original не трогается, устаревший claim снимается.
// Второй re-arm инъецируется швом гонки — без injection ветка недостижима.
func TestReinstallSurvivor_ConsumeStampSlotOccupiedByNewer_PrintUntouched(t *testing.T) {
	h := newSurvHarness(t)
	path := h.stampPath()
	authored := "opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1700000000\n"
	second := "opened=1700000001\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-second\n"
	third := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-third\n", time.Now().Unix())
	// Первый re-arm: к моменту потребления на диске — second (не authored).
	if err := os.WriteFile(path, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := reinstallSurvivorConsumeHook
	reinstallSurvivorConsumeHook = func(p, claim string) {
		// второй re-arm: ещё свежая печать прилетает на original ПОСЛЕ того,
		// как claim уже взят, до решения о возврате
		if err := os.WriteFile(p, []byte(third), 0o600); err != nil {
			t.Errorf("третий штамп не записан: %v", err)
		}
	}
	t.Cleanup(func() { reinstallSurvivorConsumeHook = saved })
	var logs []string
	if h.d.reinstallSurvivorConsumeStamp(path, []byte(authored), func(s string) { logs = append(logs, s) }) {
		t.Fatal("несовпавший штамп потреблён")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != third {
		t.Fatalf("ещё более свежая печать (уже чужое окно) задета: %q (%v)", b, err)
	}
	if _, err := os.Stat(path + ".taken"); !os.IsNotExist(err) {
		t.Fatalf("устаревший claim не снят (мусор в каталоге окна): %v", err)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "изменился с момента решения") {
		t.Fatalf("нет честной строки отказа: %v", logs)
	}
	// 4A P3-3: контрактная формулировка занятого слота (тот же текст,
	// что в ln-ветке sh-исполнителя).
	if !strings.Contains(joined, "слот занят свежим окном — возврат отменён, claim снят") {
		t.Fatalf("ветка занятого слота без контрактной строки: %v", logs)
	}
}

// ---- 6. Единственный тик: повторный тик после отката = no-op ----

func TestReinstallSurvivor_SingleShot_SecondTickNoOp(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-127")
	h.seedAside(t, blue, "kgate")
	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)

	h.tick()
	if len(h.launch) != 1 {
		t.Fatalf("первый тик не выстрелил: %v", h.launch)
	}
	h.shiftNow(now.Add(time.Hour))
	h.tick() // штамп снят исполнителем — второй тик обязан молчать
	if len(h.launch) != 1 {
		t.Fatalf("повторный тик выстрелил (цикл автооткатов): %v", h.launch)
	}
}

// ---- 7. Потеря материала (асайда нет): громкая развилка, штамп снят, ноль спавнов ----

func TestReinstallSurvivor_MissingAside_LoudConsumeNoSpawn(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-128") // своп не начинался — асайда нет
	path := h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)

	h.tick()

	if len(h.launch) != 0 {
		t.Fatalf("без материала откат не запускается: %v", h.launch)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "материал отката отсутствует") {
		t.Fatalf("громкая развилка не в логе: %v", h.logs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("штамп не снят в ветке без материала: %v", err)
	}
}

// ---- 7b. Ребут посреди окна ≠ «откат не требуется» (каскад A1 #7) ----

func survivorNoMaterialCase(t *testing.T, h *survHarness, now time.Time, blue string) {
	t.Helper()
	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
}

func TestReinstallSurvivor_RebootMidWindow_DistinctLoudLog(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-131") // асайда нет (tmpfs умер с ребутом)
	survivorNoMaterialCase(t, h, now, blue)
	saved := reinstallSurvivorUptimeFn
	reinstallSurvivorUptimeFn = func() (time.Duration, bool) { return 3 * time.Minute, true } // аптайм << возраста штампа
	t.Cleanup(func() { reinstallSurvivorUptimeFn = saved })

	h.tick()

	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "РЕБУТ ПОСРЕДИ ОКНА") || !strings.Contains(joined, "ПЕРСИСТЕНТНОГО ТАРА") {
		t.Fatalf("ребут-посреди-окна обязан логироваться отдельной громкой веткой с путём restore из тара: %v", h.logs)
	}
	if strings.Contains(joined, "откат невозможен и не требуется") {
		t.Fatalf("ребут посреди окна не должен маскироваться под «откат не требуется»: %v", h.logs)
	}
	if len(h.launch) != 0 {
		t.Fatalf("ребут-ветка не запускает откат: %v", h.launch)
	}
	if _, err := os.Stat(h.stampPath()); !os.IsNotExist(err) {
		t.Errorf("штамп не снят в ветке ребута: %v", err)
	}
}

func TestReinstallSurvivor_SameBootNoMaterial_GenericLoudLog(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-132")
	survivorNoMaterialCase(t, h, now, blue)
	saved := reinstallSurvivorUptimeFn
	reinstallSurvivorUptimeFn = func() (time.Duration, bool) { return 48 * time.Hour, true } // аптайм >> возраста — тот же бут
	t.Cleanup(func() { reinstallSurvivorUptimeFn = saved })

	h.tick()

	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "материал отката отсутствует") || !strings.Contains(joined, "откат невозможен и не требуется") {
		t.Fatalf("тот же бут обязан дать честный общий текст: %v", h.logs)
	}
	if strings.Contains(joined, "РЕБУТ ПОСРЕДИ ОКНА") {
		t.Fatalf("тот же бут ошибочно классифицирован как ребут: %v", h.logs)
	}
}

func TestReinstallSurvivor_UptimeUnreadable_GenericLoudLog(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-133")
	survivorNoMaterialCase(t, h, now, blue)
	saved := reinstallSurvivorUptimeFn
	reinstallSurvivorUptimeFn = func() (time.Duration, bool) { return 0, false } // /proc/uptime нечитаем — ветка ребута недоказуема
	t.Cleanup(func() { reinstallSurvivorUptimeFn = saved })

	h.tick()

	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "откат невозможен и не требуется") || strings.Contains(joined, "РЕБУТ ПОСРЕДИ ОКНА") {
		t.Fatalf("нечитаемый аптайм = консервативный общий текст: %v", h.logs)
	}
}

// ---- 7d. Нечитаемый материал (stat ≠ ENOENT): TTL НЕ потребляется, штамп
// остаётся, одноразовая печать (колесо 7 design P3-2, круг колеса 8) ----

// TestReinstallSurvivor_UnreadableAside_NotConsumedOnceLatched — грань из
// паттерна nit-1 колеса 7 QA: blue указывает на путь с файловым родителем →
// stat членов даёт ENOTDIR при ЛЮБОМ uid (unconditional, root-CI не слепнет;
// EACCES-грань через chmod 000 под root невыносима — прецедент
// TestRoutesRollbackGate_StaleWithUnresolvableAside, faf5684). Прежняя форма
// глушила stat-ошибку в «членов нет» и съедала TTL без отката против
// ADR-0005 §3; теперь — не потреблено, штамп на месте, печать однократная
// на тело (латч по sha), без спима каждые 15 с.
func TestReinstallSurvivor_UnreadableAside_NotConsumedOnceLatched(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	// отдельный MkdirTemp + файл-родитель: blue=/.../blocker/aside → ENOTDIR
	bd, err := os.MkdirTemp("", "kgate-surv-notdir-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bd) })
	blocker := filepath.Join(bd, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	blue := filepath.Join(blocker, "aside")
	path := h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)

	h.tick()

	if len(h.launch) != 0 {
		t.Fatalf("вслепую без доказанного состава материала откат не запускается: %v", h.launch)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("штамп обязан ОСТАВАТЬСЯ при нечитаемом материале (TTL не потреблён): %v", err)
	}
	joined := strings.Join(h.logs, "\n")
	if !strings.Contains(joined, "материал не прочитан — штамп остаётся до ручного разбора") {
		t.Fatalf("одноразовая печать обязательна: %v", h.logs)
	}
	if strings.Contains(joined, "откат невозможен и не требуется") || strings.Contains(joined, "РЕБУТ ПОСРЕДИ ОКНА") {
		t.Fatalf("нечитаемый материал не должен классифицироваться ветками «материала нет»: %v", h.logs)
	}

	// щеколда: второй/третий тик на том же теле — тишина (тик гарда = 15 с)
	before := len(h.logs)
	h.tick()
	h.tick()
	if len(h.logs) != before {
		t.Fatalf("латч по sha тела нарушен — спам печатью: %v", h.logs[before:])
	}

	// окно исчезло (rm оператора) → survivorLatchesReset; та же форма позже =
	// новый цикл с честной одноразовой печатью (прецедент foreign-латча)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if len(h.logs) != before {
		t.Fatalf("ENOENT-тик обязан молчать и сбрасывать латч без печати: %v", h.logs[before:])
	}
	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
	h.tick()
	if !strings.Contains(strings.Join(h.logs[before:], "\n"), "материал не прочитан — штамп остаётся до ручного разбора") {
		t.Fatalf("после сброса латча печать обязана вернуться (однократно): %v", h.logs[before:])
	}
	n := len(h.logs)
	h.tick()
	if len(h.logs) != n {
		t.Fatalf("после сброса латча спам всё равно запрещён: %v", h.logs[n:])
	}
}

// TestReinstallSurvivor_ReadableEmptyAside_Consumed — зеркальная грань той же
// развилки: асайд-каталог СУЩЕСТВУЕТ И ЧИТАЕМ, но пуст (все члены ENOENT —
// отсутствие ДОКАЗАНО) → штатное потребление TTL веткой «материала нет»
// (существующие пины MissingAside/Reboot не ослаблены, этот пин добавляет
// именно «читаемый пустой» класс).
func TestReinstallSurvivor_ReadableEmptyAside_Consumed(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-134")
	h.seedAside(t, blue) // каталог есть, членов нет
	saved := reinstallSurvivorUptimeFn
	reinstallSurvivorUptimeFn = func() (time.Duration, bool) { return 48 * time.Hour, true }
	t.Cleanup(func() { reinstallSurvivorUptimeFn = saved })

	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
	h.tick()

	if len(h.launch) != 0 {
		t.Fatalf("пустой читаемый асайд — откат не запускается: %v", h.launch)
	}
	if _, err := os.Stat(h.stampPath()); !os.IsNotExist(err) {
		t.Errorf("доказанно пустой читаемый материал обязан потреблять TTL (штамп снят): %v", err)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "материал отката отсутствует") {
		t.Fatalf("читаемый пустой асайд = штатная ветка «материала нет»: %v", h.logs)
	}
}

// ---- 8. Чужое живое окно (deployInFlight) — гар молчит до его снятия ----

func TestReinstallSurvivor_DeployInFlightDefersFire(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-129")
	h.seedAside(t, blue, "kgate")
	h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)

	// Чужая операция штампует deploy.epoch СЕЙЧАС (живое окно супервизора) —
	// пострелейшн владеет машиной, гар откладывает выстрел.
	epoch := filepath.Join(h.dir, "deploy.epoch")
	if err := os.WriteFile(epoch, []byte(fmt.Sprintf("%d\n", now.Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if len(h.launch) != 0 {
		t.Fatalf("гар выстрелил в чужое живое окно: %v", h.launch)
	}

	// Чужое окно кончилось (crash-fallback TTL): штамп reinstall по-прежнему
	// просрочен — гар стреляет.
	if err := os.WriteFile(epoch, []byte(fmt.Sprintf("%d\n", now.Add(-2*deployInFlightWindow).Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if len(h.launch) != 1 {
		t.Fatalf("после снятия чужого окна гар не выстрелил: %v", h.launch)
	}
}

// ---- 7c. Не-ENOENT ошибки чтения штампа не глотаются молча (каскад A1 #8) ----

func TestReinstallSurvivor_UnreadableStampLoggedLoudly(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	h.shiftNow(now)
	// каталог на месте штампа = гарантированная не-ENOENT ошибка чтения (EISDIR)
	if err := os.MkdirAll(h.stampPath(), 0o700); err != nil {
		t.Fatal(err)
	}

	h.tick()

	if !strings.Contains(strings.Join(h.logs, "\n"), "не читается") {
		t.Fatalf("не-ENOENT ошибка чтения штампа обязана быть в логе (тихий разоружённый сторож — каскад A1 #8): %v", h.logs)
	}

	// recovered: препятствие убрано — следующий тик молчалив (ENOENT-штат)
	if err := os.RemoveAll(h.stampPath()); err != nil {
		t.Fatal(err)
	}
	before := len(h.logs)
	h.tick()
	if len(h.logs) != before {
		t.Fatalf("ENOENT обязан молчать: %v", h.logs[before:])
	}
}

// ---- 8b. Провал запуска исполнителя: штамп ОСТАЁТСЯ, следующий тик повторит (self-heal) ----

func TestReinstallSurvivor_LaunchFailureRetriesNextTick(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	blue := filepath.Join(h.dir, "aside-blue-130")
	h.seedAside(t, blue, "kgate")
	path := h.writeStamp(t, now.Add(-reinstallSurvivorTTL-time.Minute).Unix(), blue)
	h.shiftNow(now)
	h.launchErr = fmt.Errorf("spawn failed")

	h.tick()
	if len(h.launch) != 1 {
		t.Fatalf("первая попытка запуска не сделана: %v", h.launch)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("провал запуска съел штамп (self-heal потерян): %v", err)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "штамп ОСТАЁТСЯ") {
		t.Fatalf("громкий лог self-heal отсутствует: %v", h.logs)
	}

	// Инфраструктура ожила — следующий тик повторяет выстрел, штамп снимается.
	h.launchErr = nil
	h.shiftNow(now.Add(time.Minute))
	h.tick()
	if len(h.launch) != 2 {
		t.Fatalf("повторный выстрел не сделан: %v", h.launch)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("штамп не снят после удавшегося запуска: %v", err)
	}
}

// ---- 9. Парсер принимает тело писателя P2 (heredoc-форма с blue) ----

func TestParseReinstallWindowStamp_AcceptsP2Body(t *testing.T) {
	st, err := parseReinstallWindowStamp([]byte("opened=1700000000\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1700000000\n"))
	if err != nil {
		t.Fatalf("тело P2-писателя отвергнуто: %v", err)
	}
	if st.opened != 1700000000 || st.blue != "/tmp/kgate-reinstall-blue-1700000000" {
		t.Fatalf("разобрано неверно: %+v", st)
	}
}

// ---- 10. Пины исполнителя (single-shot Consumption, манифест, zero-teardown) ----

func TestReinstallSurvivor_ScriptPins(t *testing.T) {
	pins := []string{
		// single-shot: снятие штампа первым актом через rename-claim (security
		// P3-1, фикс-волна 3A) — сверка/удаление идут ПО claim, чужой свежий
		// штамп возвращается на original ЭКСКЛЮЗИВНО (ln — фикс-волна 4A
		// design P3-3/security F8: занятый слот — возврат отменён, claim
		// снят, свежая печать не затёрта); отзыв при re-arm.
		`TAKEN="$STAMP.taken.$$"`,
		`mv "$STAMP" "$TAKEN"`,
		`echo "$2  $TAKEN" | sha256sum -c -`,
		`rm -f "$TAKEN"`,
		`elif ln "$TAKEN" "$STAMP" 2>/dev/null; then`,
		"слот занят свежим окном — возврат отменён, claim снят",
		"авторизация отозвана",
		"возвращён на место эксклюзивно (ln)",
		// стоп verified-dead (зеркало reinstallStopScript: скоуп kgate-путей, kill-loop, ассерт смерти)
		"KGSCOPE='[s]ing-box|[k]gate serve|[x]ray'",
		"пережили killall",
		// restore .new+mv+cmp (зеркало reinstallRestoreScript) + манифест поколения
		"restore_member kgate /opt/sbin/kgate",
		"restore_member sing-box /opt/sbin/sing-box",
		"restore_member ndm-commands.sh /opt/etc/ndm-commands.sh",
		"restore_member S99kgate /opt/etc/init.d/S99kgate",
		"cmp -s",
		// старт + poll (зеркало reinstallStartScript)
		"/opt/etc/init.d/S99kgate start",
		// verify + zero-teardown
		"ОТКАТ К BLUE ЗАВЕРШЁН",
		"снос НЕ выполнялся",
	}
	for _, pin := range pins {
		if !strings.Contains(reinstallSurvivorRestoreScript, pin) {
			t.Errorf("в исполнителе отсутствует пин %q", pin)
		}
	}
	// негативный пин 4A P3-3: прежняя «тест свободен → mv» форма запрещена
	// (между тестом и mv свежая печать затиралась).
	if strings.Contains(reinstallSurvivorRestoreScript, `[ ! -e "$STAMP" ] && mv "$TAKEN" "$STAMP"`) {
		t.Error("return-claim снова не-эксклюзивен (stat-then-mv) — фикс 4A P3-3 разъехался")
	}
	// Исполнитель не пишет deploy.epoch (чужая семантика супервизора — скоуп-гвард).
	if strings.Contains(reinstallSurvivorRestoreScript, "deploy.epoch") {
		t.Error("исполнитель трогает deploy.epoch — чужая семантика")
	}
}

// TestReinstallSurvivor_RestoreScript_TakeLnHead_ShProbe — фикс-волна 5A
// QA P3-1: ln-ветка головы исполнителя (rename-claim + hash-гвард +
// ЭКСКЛЮЗИВНЫЙ возврат) была закреплена только СТРОКОВЫМИ пинами выше;
// поведенческий прогон — прецедент capacity_test.go:153 (реальный sh в
// TempDir). Голова берётся ИЗ САМОГО скрипта (срезы по маркерам — правка
// формы сломает срез, тест покраснеет, а не разойдётся с продом); sha256sum
// — фейк через PATH (детерминированный verdict + инъекция re-arm в момент
// сверки). Кейсы: совпало → потребление; разошлось, слот свободен → ln-
// возврат на original; разошлось, слот занят свежей печатью → возврат
// отменён, claim снят, чужой штамп НЕ затёрт.
func TestReinstallSurvivor_RestoreScript_TakeLnHead_ShProbe(t *testing.T) {
	if testing.Short() {
		t.Skip("sh-зонд")
	}
	src := reinstallSurvivorRestoreScript
	iStart := strings.Index(src, `TAKEN="$STAMP.taken.$$"`)
	iEnd := strings.Index(src, "\nBLUE=\"$1\"")
	if iStart < 0 || iEnd < 0 || iEnd <= iStart {
		t.Fatal("маркеры среза головы TAKEN/ln перемещены — обновите зонд вместе со скриптом")
	}
	head := "STAMP=\"$3\"\n" + src[iStart:iEnd] + "\n"

	dir := t.TempDir()
	headPath := filepath.Join(dir, "head.sh")
	if err := os.WriteFile(headPath, []byte(head), 0o755); err != nil {
		t.Fatal(err)
	}
	// фейковый sha256sum: exit=$FAKE_RC; если FAKE_REARM задан — в момент
	// сверки пишет СВЕЖИЙ штамп по пути (эмуляция гонки re-arm между mv и ln).
	fakeSha := filepath.Join(dir, "sha256sum")
	if err := os.WriteFile(fakeSha, []byte(`#!/bin/sh
cat >/dev/null 2>&1
if [ -n "$FAKE_REARM" ]; then printf 'opened=999\nop=reinstall\nblue=/tmp/fresh\n' > "$FAKE_REARM"; fi
exit "$FAKE_RC"
`), 0o755); err != nil {
		t.Fatal(err)
	}
	runHead := func(t *testing.T, shaArg, rearm string, rc string) (string, error) {
		t.Helper()
		stamp := filepath.Join(dir, "reinstall.window")
		_ = os.Remove(stamp)
		if err := os.WriteFile(stamp, []byte("opened=1\nop=reinstall\nblue=/tmp/old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", headPath, "/tmp/blue-aside", shaArg, stamp)
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_RC="+rc)
		if rearm != "" {
			cmd.Env = append(cmd.Env, "FAKE_REARM="+stamp)
		} else {
			cmd.Env = append(cmd.Env, "FAKE_REARM=")
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// (а) hash совпал (прод-форма: sha аргумент = sha256 тела) → штамп
	// потреблён single-shot, TAKEN не оставлен.
	body := "opened=1\nop=reinstall\nblue=/tmp/old\n"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	out, rerr := runHead(t, sum, "", "0")
	if rerr != nil {
		t.Fatalf("совпадение hash: голова упала: %s (%v)", out, rerr)
	}
	if !strings.Contains(out, "single-shot consumption") {
		t.Errorf("нет ветки потребления:\n%s", out)
	}
	if _, serr := os.Stat(filepath.Join(dir, "reinstall.window")); serr == nil {
		t.Error("штамп не потреблён (mv claim → rm по claim)")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "reinstall.window.taken.*")); len(leftovers) > 0 {
		t.Errorf("claim не снят после потребления: %v", leftovers)
	}

	// (б) разошлось, слот СВОБОДЕН → эксклюзивный ln-возврат: original живёт
	// с телом claim-а, TAKEN снят, авторизация отозвана exit 0.
	out, rerr = runHead(t, "0000000000000000000000000000000000000000000000000000000000000000", "", "1")
	if rerr != nil {
		t.Fatalf("ln-возврат: голова упала (exit должен быть 0): %s (%v)", out, rerr)
	}
	if !strings.Contains(out, "возвращён на место эксклюзивно (ln)") {
		t.Errorf("нет ветки ln-возврата:\n%s", out)
	}
	back, rerr2 := os.ReadFile(filepath.Join(dir, "reinstall.window"))
	if rerr2 != nil || string(back) != body {
		t.Errorf(" штамп не возвращён на original: %q (%v)", back, rerr2)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "reinstall.window.taken.*")); len(leftovers) > 0 {
		t.Errorf("claim не снят после возврата: %v", leftovers)
	}

	// (в) разошлось, слот ЗАНЯТ (re-arm в момент сверки) → ln падает EEXIST:
	// возврат ОТМЕНЁН, claim снят, свежая печать НЕ затёрта, exit 0.
	out, rerr = runHead(t, "0000000000000000000000000000000000000000000000000000000000000000", "yes", "1")
	if rerr != nil {
		t.Fatalf("занятый слот: голова упала: %s (%v)", out, rerr)
	}
	if !strings.Contains(out, "слот занят свежим окном — возврат отменён, claim снят") {
		t.Errorf("нет ветки занятого слота:\n%s", out)
	}
	fresh, ferr := os.ReadFile(filepath.Join(dir, "reinstall.window"))
	if ferr != nil || !strings.Contains(string(fresh), "blue=/tmp/fresh") {
		t.Errorf("свежая печать затёрта возвратом — эксклюзивность ln сломана: %q (%v)", fresh, ferr)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, "reinstall.window.taken.*")); len(leftovers) > 0 {
		t.Errorf("устаревший claim не снят: %v", leftovers)
	}
}

// ---- фикс-волна 5C design P3-1 + QA P3: legacy-латч = единый механизм ----

// TestReinstallSurvivor_LegacyLatchBounded — legacy-щеколда после 5A чистилась
// при потреблении, но карта была БЕЗ cap (в отличие от foreign): писатель с
// root на /opt/etc/kgate, ротирующий legacy-тела, наращивал её бесконечно.
// Единый survivorLatchCap с тем же выпариванием самого старого first-seen.
// Red на базе: размер = N (cap не применялся к legacy-карте, она вообще была
// map[string]bool без времен).
func TestReinstallSurvivor_LegacyLatchBounded(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	h.shiftNow(now)
	for i := 0; i < survivorLatchCap+5; i++ {
		h.writeRawStamp(t, fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-time.Minute).Unix()-int64(i)))
		h.tick()
	}
	reinstallSurvivorLegacyLogged.Lock()
	n := len(reinstallSurvivorLegacyLogged.seen)
	reinstallSurvivorLegacyLogged.Unlock()
	if n > survivorLatchCap {
		t.Fatalf("legacy-латч разросся до %d > cap %d — ротация тел бесконечна", n, survivorLatchCap)
	}
}

// TestReinstallSurvivor_LegacyFutureOpenedConsumedByGrace — «вечнит ожидание»
// в чистом виде: root-writer ставит legacy-тело с opened в БУДУЩЕМ (age
// отрицателен — TTL-порог не наступает никогда). После 5C вторая линия —
// grace от первого обнаружения памятью демона: до grace тишина (щеколда),
// после — потребление с печатью (без отката: legacy-пути асайда нет).
// Red на базе: вечное ожидание (ни при каком сдвиге часов не потребляется).
func TestReinstallSurvivor_LegacyFutureOpenedConsumedByGrace(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	future := fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(24*time.Hour).Unix())
	h.shiftNow(now)
	path := h.writeRawStamp(t, future)
	h.tick() // first-seen
	if strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате") != 1 {
		t.Fatalf("первая печать потеряна: %v", h.logs)
	}
	h.shiftNow(now.Add(bootSurvivorForeignGrace - time.Minute))
	h.tick()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("потребление раньше grace (открытый future-stamp ещё на месте): %v", err)
	}
	h.shiftNow(now.Add(bootSurvivorForeignGrace + time.Minute))
	h.tick()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("frozen legacy body не потреблено по grace — ожидание вечно: %v", h.logs)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "потреблён после TTL") {
		t.Errorf("потребление обязано печататься: %v", h.logs)
	}
}

// TestReinstallSurvivor_LegacyLatchPrunedOnConsumeFuturePath — потребление по
// grace-линии тоже обязано снимать щеколду (prune), иначе вернувшееся тело
// молчит. Тот же путь, что TTL-ветка (пин LegacyLatchPrunedOnConsume).
func TestReinstallSurvivor_LegacyLatchPrunedOnConsumeFuturePath(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	future := fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(24*time.Hour).Unix())
	h.shiftNow(now)
	h.writeRawStamp(t, future)
	h.tick()
	h.shiftNow(now.Add(bootSurvivorForeignGrace + time.Minute))
	h.tick() // потребление по grace + prune
	reinstallSurvivorLegacyLogged.Lock()
	n := len(reinstallSurvivorLegacyLogged.seen)
	reinstallSurvivorLegacyLogged.Unlock()
	if n != 0 {
		t.Fatalf("grace-потребление не сняло legacy-латч: %d записей", n)
	}
}

// ---- фикс-волна 5C QA P3: survivorLatchesReset запинен поведением ----

// TestReinstallSurvivor_LegacyLatchesResetOnENoEntTick — ветка ENOENT-тика
// (reinstallSurvivorTick при os.IsNotExist) сбрасывает ОБА латча. Сценарий:
// legacy-тело first-seen (печать), окно исчезает (clear-on-done/rm оператора)
// — тик без файла; то же тело возвращается (переарм прежней формой) — печать
// снова one-shot, не тишина (запись про исчезнувшее тело относилась к нему,
// новая форма = новый цикл). Red до пина: delete-нет — молчание.
func TestReinstallSurvivor_LegacyLatchesResetOnENoEntTick(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	body := fmt.Sprintf("opened=%d\nop=reinstall\n", now.Add(-time.Minute).Unix()) // молодо: не потребляется
	h.shiftNow(now)
	h.writeRawStamp(t, body)
	h.tick()
	if strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате") != 1 {
		t.Fatalf("первый legacy-лог потерян: %v", h.logs)
	}
	h.tick() // тот же тело — щеколда держит тишину
	if strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате") != 1 {
		t.Fatalf("one-shot нарушен до исчезновения: %v", h.logs)
	}
	if err := os.Remove(h.stampPath()); err != nil {
		t.Fatal(err)
	}
	h.tick() // ENOENT-тик: survivorLatchesReset
	h.shiftNow(now.Add(2 * time.Minute))
	h.writeRawStamp(t, body) // то же тело вернулось
	h.tick()
	if got := strings.Count(strings.Join(h.logs, "\n"), "LEGACY-формате"); got != 2 {
		t.Fatalf("латч не сброшен на ENOENT-тике — возврат тела промолчал (печатай=%d, хочу 2): %v", got, h.logs)
	}
}

// TestReinstallSurvivor_ForeignFirstSeenReprintedAfterENoEntReset — то же для
// foreign-латча: исчезновение окна обнуляет first-seen, возврат того же
// чужого тела снова даёт одноразовую печать (а не молчание до grace).
func TestReinstallSurvivor_ForeignFirstSeenReprintedAfterENoEntReset(t *testing.T) {
	now := time.Now()
	h := newSurvHarness(t)
	h.shiftNow(now)
	h.writeRawStamp(t, "junk-reset-A\n")
	h.tick()
	h.tick()
	if strings.Count(strings.Join(h.logs, "\n"), "first-seen зафиксирован") != 1 {
		t.Fatalf("foreign one-shot нарушен: %v", h.logs)
	}
	if err := os.Remove(h.stampPath()); err != nil {
		t.Fatal(err)
	}
	h.tick() // ENOENT-тик: survivorLatchesReset
	h.writeRawStamp(t, "junk-reset-A\n")
	h.tick()
	if got := strings.Count(strings.Join(h.logs, "\n"), "first-seen зафиксирован"); got != 2 {
		t.Fatalf("foreign-латч не сброшен на ENOENT-тике — возврат тела промолчал (печатай=%d, хочу 2): %v", got, h.logs)
	}
}

// TestDaemonDocPointer_OstatokD6 — фикс-волна 5C quality P9: комментарий
// daemon.go (ride-through/uptime-шапка) шлёт оператора в operations.md, блок
// «Остаток честности (D6)» раздела «Диагностика по boot-логу». Прежний
// указатель называл раздел «Лестница дожития движка (autoup)» — блока там
// нет, grep-префикс оператора уходил в пустыню. Contains-пин связки
// (комментарий ↔ фактические заголовки docs) — форма micro_w13_test.go.
func TestDaemonDocPointer_OstatokD6(t *testing.T) {
	docs, err := os.ReadFile("../../docs/admin/operations.md")
	if err != nil {
		t.Skipf("docs недоступны в этом дереве: %v", err)
	}
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docs), "## 🩻 Диагностика по boot-логу") ||
		!strings.Contains(string(docs), "Остаток честности (D6)") {
		t.Fatal("operations.md: заголовок раздела или блок D6 переименованы — обновляй УКАЗАТЕЛЬ в daemon.go вместе с пином")
	}
	c := string(src)
	if !strings.Contains(c, "«Остаток честности (D6)» раздела") || !strings.Contains(c, "Диагностика по boot-логу") {
		t.Error("daemon.go: указатель на раздел D6 потерял связку с реальным заголовком operations.md")
	}
}
