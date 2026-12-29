package deploy

// wavee_c4_test.go — каскад-Е фикс-итерация C4 (нога deploy/S99):
//   N3 [P2, security]: r.step печатал вывод роутера СЫРЫМ — head -1 живого
//     пина и head -2 чужого `sing-box version` (threat-класс S1: атакерские
//     файлы) несут ESC/OSC/BEL/CR, которыми подменный бинарь затирает или
//     подделывает громкие строки терминала оператора («пин смещён вниз»,
//     «держим»). F6sec-доктрина была применена только к yaml-notice
//     (strconv.Quote в notice()) — эх-шаг оставался незакрыт. Фикс:
//     stripRouterControl в общем эхе printStepEcho, r.step идёт через него.
//   F-3 [P2, design]: downgrade-sha-gate — подмена в окне unpack→pin-step
//     (секунды, ровно threat-окно гарда) смещала пин по ВЕРСИИ чужого
//     бинаря И жгла engine-backup его байтами. Фикс-векторы ниже
//     (files-level; табличные/скриптовые — в engine_pin_test.go).
//   F-4 [P3, design]: структурный пин публикации self-stop штампа в
//     examples/S99kgate (read-back после mv); функциональный busybox-вектор
//     «каталог на STOPSTAMP → WARN-ветка» — scripts/tests/s99-restart.test.sh
//     (кейс c4d).
//   F-9 [P3, design]: общий классификатор «объект присутствует в
//     running-config» + правило stderr-глушения Proxy0-верба (только
//     доказанное отсутствие; при присутствии/недоказуемости реальный отказ
//     сноса обязан быть виден) + паритет purge-близнеца.
//   V-7 [QA]: матрица pinVerDisplay с вектором "" («без-label»).

import (
	"os"
	"strings"
	"testing"

	"kgate/internal/engineguard"
)

// ---- N3: эх шага не печатает управление роутера ----

// unit: форма санитайзера. Полоса пробы: ESC-последовательности (CSI/OSC)
// съедаются целиком (не «буквы остаются»), одиночные C0/DEL вычищаются,
// переводы строк и табы живут, UTF-8 не трогается.
func TestStripRouterControl(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"обычный текст", "sing-box version 1.14.10", "sing-box version 1.14.10"},
		{"CSI экран клирится", "A\x1b[2JB", "AB"},
		{"OSC с BEL", "\x1b]0;pwn\x07ok", "ok"},
		{"OSC с ST (ESC \\)", "\x1b]0;pwn\x1b\\ok", "ok"},
		{"CR доедает строку", "pin 1.14.11\rсмещён вниз", "pin 1.14.11смещён вниз"},
		{"BEL/BS/NUL", "a\x07b\x08c\x00d", "abcd"},
		{"таб и newline живут", "a\tb\nc", "a\tb\nc"},
		{"висячий ESC в конце", "x\x1b", "x"},
		{"ESC перед обычным байтом — ESC снят, байт решается по своим правилам", "x\x1by", "xy"},
		{"CSI без финала (клип транспорта)", "x\x1b[1;2", "x"},
		{"DEL", "a\x7fb", "ab"},
		{"UTF-8 не трогать", "пин смещён вниз — держим ✓", "пин смещён вниз — держим ✓"},
		{"уже чистая строка — тот же объект (fast path)", "abc", "abc"},
	}
	for _, tc := range cases {
		if got := stripRouterControl(tc.in); got != tc.want {
			t.Errorf("%s: stripRouterControl(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// Сквозной регресс threat-канала: эх r.step с ESC/OSC/BEL/CR в выводе
// «роутера» не оставляет control bytes в терминал-захвате, но сохраняет
// человекочитаемое содержимое (evidence шага объяснима).
func TestStepEcho_RouterControlBytesNeverReachTerminal(t *testing.T) {
	r, tr := enginePinRunner(t)
	r.color = false
	tr.respond = func(script string) (string, error) {
		return "version=1.14.11\x1b[2J\x1b]0;pwn\x07 sha256=aa\r\nsing-box version 1.14.10\x08\x00\x7f\n", nil
	}
	out := captureStdout(t, func() { r.step("probe", "echo hi") })
	for _, bad := range []string{"\x1b", "\x07", "\r", "\x00", "\x08", "\x7f"} {
		if strings.Contains(out, bad) {
			t.Fatalf("control byte %q протёк в терминал-захват (S1-канал: затирание/подделка громких строк):\n%q", bad, out)
		}
	}
	for _, want := range []string{"1.14.11", "sha256=aa", "1.14.10"} {
		if !strings.Contains(out, want) {
			t.Fatalf("санитайзер сжёг содержимое %q (evidence должна оставаться читаемой):\n%q", want, out)
		}
	}
	// и прямой seam: printStepEcho — общий рендер ndmStep/standby/r.step
	out2 := captureStdout(t, func() { printStepEcho("a\x1b[2Jb\rc") })
	if strings.Contains(out2, "\x1b") || strings.Contains(out2, "\r") {
		t.Fatalf("printStepEcho печатает control bytes:\n%q", out2)
	}
}

// ---- F-3: downgrade sha-gate (files-level) ----

// Подмена в окне unpack→pin-step: живой EnginePath отчитался СТАРОЙ версией
// (вердикт downgrade) и СВОИМ sha, не равным payload. Прежний скрипт mv-ит
// (cp -f движок→backup) без гейта: пин смещается вниз по версии подмены, а
// restore-подсказка ведёт к отравленному бэкапу. Фикс: доказанная подмена —
// pinKeep, пин/бэкап не тронуты, чужой сохранён уликой в
// engine-backup/deploy-sing-box-* (зеркало ipk-формы build-ipk.sh:134).
func TestFiles_EnginePin_LiveShaGateOnDowngrade(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("older-engine")) // payload СТАРШЕ живого пина
	t.Cleanup(func() { Payload = old })

	livePin := "version=1.14.11 sha256=" + wantEngineSHA([]byte("newer-engine"))
	alienSHA := wantEngineSHA([]byte("alien-swap-in")) // живой бинарь — НЕ payload
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			// C5 (S1): области nonce-маркированы; форж static-маркерами —
			// TestFiles_EnginePin_StaticForgeIgnoredEndToEnd
			return c5ProbeRender(t, script, livePin, "sing-box version 1.14.10", alienSHA+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)

	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, engineguard.PinPath+".tmp") {
		t.Fatal("подмена сместила пин ВНИЗ по версии чужого бинаря — live sha не гейтит запись (D-F3/F-3)")
	}
	if strings.Contains(joined, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath) {
		t.Fatal("подмена затёрла engine-backup (restore-подсказка ведёт к отравленному бэкапу)")
	}
	if !strings.Contains(joined, "engine-backup/deploy-sing-box-"+alienSHA[:12]) {
		t.Fatalf("чужой бинарь не сохранён для разбора (зеркало ipk-sing-box-*):\n%s", joined)
	}
	if !strings.Contains(out, "ГРОМКИЙ") || !strings.Contains(out, "подмена") {
		t.Fatalf("нет громкой консоли о доказанной подмене (отличимой от tamper-keep):\n%s", out)
	}
	if r.failures != 0 {
		t.Fatalf("подмена — вердикт, не провал шага: failures=%d", r.failures)
	}
}

// Легитимный даунгрейд (живой sha == payload sha): пин смещается вниз по
// D-F3, бэкап refresh — но НЕ без следа: mv backup→backup.prev перед cp
// (не сжигать последний хороший материал, F-3 «как минимум»).
func TestFiles_EnginePin_DowngradeRotatesBackupPrev(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("older-engine"))
	t.Cleanup(func() { Payload = old })

	payloadSHA := wantEngineSHA([]byte("older-engine"))
	livePin := "version=1.14.11 sha256=" + wantEngineSHA([]byte("newer-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			return c5ProbeRender(t, script, livePin, "sing-box version 1.14.10", payloadSHA+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	filesQuiet(t, r)

	joined := strings.Join(tr.scripts, "\n")
	iPrev := strings.Index(joined, "mv -f "+engineguard.BackupPath+" "+engineguard.BackupPath+".prev")
	iCP := strings.Index(joined, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath)
	if iPrev < 0 {
		t.Fatalf("downgrade-запись сжигает engine-backup без prev-ротации (последний хороший материал):\n%s", joined)
	}
	if iCP < 0 {
		t.Fatal("легитимный downgrade обязан обновить бэкап (принятый движок = restore-источник)")
	}
	if iPrev > iCP {
		t.Fatal("prev-ротация ПОСЛЕ cp — старый backup уже потерян")
	}
	if !strings.Contains(joined, "смещён вниз") {
		t.Fatal("легитимное смещение потеряло громкость D-F3")
	}
}

// Подмена при ПЕРВОЙ записи (свежий deploy с подменённым unpack): пин-
// декларация payload записать ОБЯЗАН (без него гард демона слеп — контракт
// deploy-пути), но бэкап сеять байтами чужого нельзя, и чужой сохраняется
// уликой (разбор post factum).
func TestFiles_EnginePin_SubstitutionFirstWriteSeedsNoBackup(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("payload-engine"))
	t.Cleanup(func() { Payload = old })

	alienSHA := wantEngineSHA([]byte("alien-swap-in"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			return c5ProbeRender(t, script, "", "sing-box version 1.14.10", alienSHA+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")

	if !strings.Contains(joined, engineguard.PinPath+".tmp") {
		t.Fatal("подмена на первой записи оставила гард слепым — пин(payload) писать обязан (контракт v1.19.6)")
	}
	if strings.Contains(joined, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath) {
		t.Fatal("write-once бэкап посеян байтами ДОКАЗАННОГО чужого (отравленный restore-источник)")
	}
	if !strings.Contains(joined, "engine-backup/deploy-sing-box-"+alienSHA[:12]) {
		t.Fatalf("улика не сохранена:\n%s", joined)
	}
	if !strings.Contains(out, "подмена") {
		t.Fatalf("нет громкой консоли о подмене при первой записи:\n%s", out)
	}
}

// ---- F-4: публикация self-stop штампа (структурный пин S99) ----

// examples/S99kgate: `date +%s > tmp && mv -f tmp STOPSTAMP` — если
// STOPSTAMP уже КАТАЛОГ, mv даёт rc=0 и кладёт файл ВНУТРЬ (пробой на
// живом shell доказан, design F-4), а `|| WARN` не исполняется: stop идёт
// без штампа, flapSelfHeal угоняет intent (KN-дыра с ПОТЕРЕЙ
// предупреждения). Фикс — read-back публикации после mv в WARN-цепочку.
// Структурный пин здесь; функциональный busybox-вектор —
// scripts/tests/s99-restart.test.sh (кейс c4d).
func TestS99Stop_DirTargetPublishCheck(t *testing.T) {
	text := readS99Example(t)
	iMV := strings.Index(text, `mv -f "$STOPSTAMP.tmp" "$STOPSTAMP"`)
	if iMV < 0 {
		t.Fatal(`нет атомарной tmp+mv формы (C2/S2 parity-пин selfstop_v1196_test.go жив)`)
	}
	// design F-2 (каскад-Е C6): read-back без ERE-интервала {6,} (minimal
	// busybox grep может не иметь интервалов; прецедент — чистый BRE у
	// deploy.epoch в deploy.go)
	iRB := strings.Index(text, `grep -q "[0-9][0-9][0-9][0-9][0-9][0-9]" "$STOPSTAMP"`)
	if iRB < 0 {
		t.Fatal(`нет read-back публикации штампа интервальным эквивалентом (F-4: mv-в-каталог даёт rc=0 без числа в STOPSTAMP — WARN не срабатывает)`)
	}
	if iRB < iMV {
		t.Fatal("read-back стоит ДО mv — публикуемый файл ещё не на месте, проверка бессмысленна")
	}
	// Колесо-5 (design P3-5): форма группы стала `if ! { date>tmp && mv &&
	// read-back; }; then <cleanup+повтор+WARN>` — семантика прежняя
	// (read-back ВНУТРИ условия, ложный успех mv в него не проглатывается),
	// ноliteral'а `|| {` больше нет. Пин: вся первичная тройка — на ОДНОЙ
	// строке, порядок date → mv → grep, `; }; then` за read-back; WARN-текст
	// — внутри then-блока отказа (до конца stop-секции).
	iHead := strings.Index(text, `if ! { date +%s > "$STOPSTAMP.tmp"`)
	if iHead < 0 {
		t.Fatal("первичная тройка штампа не оформлена как if ! { …; }; then (P3-5-форма потеряна?)")
	}
	line := text[iHead:]
	if nl := strings.Index(line, "\n"); nl >= 0 {
		line = line[:nl]
	}
	iDate := strings.Index(line, `date +%s > "$STOPSTAMP.tmp"`)
	iMVl := strings.Index(line, `mv -f "$STOPSTAMP.tmp" "$STOPSTAMP"`)
	iRBl := strings.Index(line, `grep -q "[0-9][0-9][0-9][0-9][0-9][0-9]" "$STOPSTAMP"`)
	iThen := strings.Index(line, "; }; then")
	if iMVl < 0 || iRBl < 0 || iThen < 0 || !(iDate < iMVl && iMVl < iRBl && iRBl < iThen) {
		t.Fatalf("read-back не внутри WARN-условия (порядок date→mv→grep→then нарушен):\n%s", line)
	}
	// WARN-текст сохраняет префикс, спиненный харнесом/парой читателя;
	// в колесе-5 он gated повтором тройки — ищем по всему stop-блоку
	warnBlock := text[iHead:]
	if end := strings.Index(warnBlock, "ndmc -c \"interface Proxy0 down\""); end >= 0 {
		warnBlock = warnBlock[:end]
	}
	if !strings.Contains(warnBlock, "self-stop штамп не записан") {
		t.Fatal("WARN-формулировка потеряла пин-префикс KN-1810")
	}
}

// ---- F-9: общий классификатор присутствия объекта в running-config ----

func TestRcHasNdmObject(t *testing.T) {
	rc := strings.Join([]string{
		"! $$0 8.0 [config]",
		"!",
		"! ip policy Proxy0 фантом в комментарийной строке",
		"interface eth0",
		"  ip address dhcp",
		"interface Proxy0 socks5 upstream 127.0.0.1:1090",
		"  ip global 1200",
		"interface Proxy00",
		"    ip bogus Proxy0",
		"NDMC_RC=0",
	}, "\n")
	if !rcHasNdmObject(rc, "interface", "Proxy0") {
		t.Fatal("top-level голова interface Proxy0 не найдена")
	}
	if rcHasNdmObject(rc, "interface", "Proxy00Extra") {
		t.Fatal("префиксный bleed (Proxy00 != искомое) пропущен")
	}
	if !rcHasNdmObject(rc, "interface", "Proxy00") {
		t.Fatal("Proxy00 как самостоятельный объект не найден")
	}
	if rcHasNdmObject(rc, "ip", "bogus") {
		t.Fatal("индент-строка (тело блока) классифицирована как top-level объект")
	}
	if rcHasNdmObject(rc, "ip", "policy", "Proxy0") {
		t.Fatal("объект из '!'-комментария признан присутствующим")
	}
	// CRLF-рендер (pty-образцы) не должен ломать маркер конца имени
	if !rcHasNdmObject("interface Proxy0\r\n!", "interface", "Proxy0") {
		t.Fatal("CRLF-форма running-config не читается классификатором")
	}
	if rcHasNdmObject("", "interface", "Proxy0") {
		t.Fatal("пустой выборка матчит объект")
	}
}

// F-9: правило stderr-глушения — `2>/dev/null` легален ТОЛЬКО при доказанном
// ОТСУТСТВИИ объекта; при доказанном отсутствии верб не эмитится вовсе —
// значит на эмитируемом вербе (присутствие или недоказуемая выборка) stderr
// обязан идти в эх шага: реальный отказ сноса Proxy0 не имеет права
// становиться тихим. Пин трёх векторов.
func TestProxy0RevertVerb_StderrOnlySuppressedOnProvenAbsence(t *testing.T) {
	// доказанное отсутствие → верба нет вовсе
	if v := proxy0RevertVerb(true, rcNoProxy0Sample()); v != "" {
		t.Fatalf("на доказанно чистом rc верб эмитится (шум[7405602]): %q", v)
	}
	// присутствие → верб ЕСТЬ, stderr НЕ заглушён
	v := proxy0RevertVerb(true, rcWithProxy0(validRCSample("VPN")))
	if !strings.Contains(v, `ndmc -c "no interface Proxy0"`) {
		t.Fatalf("при присутствии Proxy0 верб потерян: %q", v)
	}
	if strings.Contains(v, "2>/dev/null") {
		t.Fatalf("при доказанном ПРИСУТСТВИИ stderr заглушён — реальный отказ сноса станет тихим:\n%q", v)
	}
	// недоказуемая выборка (rc не прочитан) → верб остаётся (недоудаление
	// хуже шума, архком E2) и тоже без глушения
	v = proxy0RevertVerb(false, "")
	if !strings.Contains(v, `ndmc -c "no interface Proxy0"`) || strings.Contains(v, "2>/dev/null") {
		t.Fatalf("слепая выборка: верб должен остаться и не глушить stderr: %q", v)
	}
}

func rcNoProxy0Sample() string { return "! $$0 8.0\ninterface eth0\n!\nNDMC_RC=0\n" }

// Паритет близнецов (канон «близнецов чиним ОБА»): purge-скрипт держит то же
// правило Proxy0-верба, что destroy, на том же rc.
func TestPurgeNdmObjects_Proxy0VerbParityWithDestroy(t *testing.T) {
	cases := []struct {
		name        string
		rcOK        bool
		rc          string
		wantPresent bool
	}{
		{"читаемый rc без Proxy0", true, rcNoProxy0Sample(), false},
		{"читаемый rc с Proxy0", true, rcWithProxy0(validRCSample()), true},
		{"нечитаемый rc", false, "", true},
	}
	for _, c := range cases {
		s := purgeNdmObjectsScript(map[string]bool{}, c.rcOK, c.rc)
		has := strings.Contains(s, "no interface Proxy0")
		if has != c.wantPresent {
			t.Fatalf("%s: эмит Proxy0-верба = %v, хочу %v:\n%s", c.name, has, c.wantPresent, s)
		}
		if has && strings.Contains(s, `no interface Proxy0" 2>/dev/null`) {
			t.Fatalf("%s: purge-близнец заглушает stderr, destroy — нет (паритет сломан, F-9):\n%s", c.name, s)
		}
	}
}

// ---- V-7 (QA): матрица pinVerDisplay ----

func TestPinVerDisplay_Matrix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "без-label"},      // QA V-7: sha-only пин без label
		{"1.14.10", "1.14.10"}, // беллист
		{"99.0.0$(id>/tmp/x)", "нечитаемая версия"}, // S1 placeholder
		{"1.14", "нечитаемая версия"},               // неполная semver
		{"1.2.3.4", "нечитаемая версия"},            // хвост-мусор
		{"-1.0.0", "нечитаемая версия"},             // отрицательный токен
		{"1.14.10\x1b[2J", "нечитаемая версия"},     // ESC-токен атакерского пина — placeholder, не сырьё
	}
	for _, c := range cases {
		if got := pinVerDisplay(c.in); got != c.want {
			t.Errorf("pinVerDisplay(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func readS99Example(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	return string(b)
}
