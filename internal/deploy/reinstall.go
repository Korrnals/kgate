// reinstall.go — `kgate reinstall` (волна kgate 1.19.6, фаза P2 контракта
// ADR-0005 / архком KGATE/P3): переустановка поколения стека на живом шлюзе
// без разрыва туннеля — overlap-окно / swap-after-confirm (ADR-0005 «Решение»
// п.2/п.4/п.7/п.8).
//
// ФОРМУЛА (непересматриваемая, вето-список §8): прежнее поколение (blue)
// сносится ТОЛЬКО после подтверждённого подъёма замены (green). Шаблон —
// setup_rotate (stage-in → verify → swap-out). Параллельных стеков нет и не
// будет: ndm монопольно владеет Proxy0/политиками/DNS-мостом, второй sing-box
// упирается в занятые :1080/:1090/:5354 и tun utkg — единственная исполнимая
// blue-green-гарантия на платформе = «снос после подтверждённого подъёма».
//
// ФАЗЫ:
//
//	ЗЕЛЁНАЯ ФАЗА (до окна, ноль разрушений): read-only пробы (живой стек,
//	версии, место) → MustReuse CA-пин (ДО любых удалений) → OSC pre-HS →
//	бэкап-тар (P4: ПЕРСИСТЕНТНЫЙ /opt/etc/kgate-backup — переживает ребут,
//	РЕЮЗ helpers P1 purge.go) + NVRAM-снапшот в /tmp → staging payload
//	нового поколения в /tmp; ndm-commands.sh записывается на диск КАК ФАЙЛ.
//	ЖЁСТКИЙ ПИН zero-delta: на живом шлюзе ndm-дельты зелёной фазы
//	present-locked = no-op — зелёная фаза НЕ ИСПОЛНЯЕТ ни одного ndm-верба;
//	если проба видит реальную дельту, её исполнение уходит В ОКНО.
//
//	ОКНО ПЕРЕКЛЮЧЕНИЯ = ndm-дельты + Services stop/start + ГЕЙТ (реюз
//	автогейта 1.19.4 deploy/rollback: proxy0+egress+оси) + reinstall-свитч:
//	staging → поднять green (swap blue-aside → green на диск) → verify гейтом
//	→ switch ndm на green (system configuration save только после
//	подтверждённого green) → СНОС blue (каскад A1 #6: save ДО сноса —
//	провал save не оставляет green с незафиксированными дельтами без
//	материала отката).
//
//	СЛОМАННАЯ ЗАМЕНА (гейт красный): blue НЕТРОНУТ — восстанавливается из
//	aside и верифицируется; честный fail-loud; снос НЕ выполняется
//	(zero-teardown). Это P2-гарантия авто-возврата при живом канале;
//	watchdog потерянного окна — P3 (survivor), ЗДЕСЬ НЕ ПИШЕТСЯ.
//
// MUSTREUSE CA (инвариант, вето «молчаливая генерация» навсегда): reinstall
// реюзнирует СУЩЕСТВУЮЩИЙ комплект сертов роутера, читается ДО любых
// удалений; расхождение/отсутствие = fail-loud класса OscCAPreflight
// (deploy.go:590-595). certs.Ensure на пути reinstall НЕ вызывается НИКОГДА.
// P4: источник пина — персистентный тар с digest-пином (reinstallCARouterReadScript
// читает отпечаток из /opt/etc/kgate-backup с digest-чеком стейта; fallback на
// живой комплект — первый reinstall на роутере, тара ещё нет). Это верифицирует
// ДО окна доверие к артефакту, которым rollback после ребута будет
// восстанавливать CA: несовпадение тара с клиентским корнем = отказ до окна.
//
// КЛИЕНТ-КИТ пуллится по :222 до закрытия окна (прецедент setup.go
// stepClientKit/pullClientKit) — серты MustReuse, пулл = освежение комплекта
// оператора без ручного scp.
//
// ШТАМП ОКНА SURVIVOR (открытый вопрос контракта №1 — deploy.epoch vs
// отдельный state-файл). ВЫБОР: ОТДЕЛЬНЫЙ ФАЙЛ /opt/etc/kgate/reinstall.window.
// Обоснование по инвариантам ADR-0005 §3: state = ДАННЫЕ (штамп несёт op-класс
// и момент взвода; deploy.epoch несёт голую unix-секунду с семантикой
// «супервизор молчит»); TTL в коде (P3 считает его от opened; deploy.epoch
// имеет СВОЙ демон-TTL 270s и снимается clear-on-done КАЖДОГО deploy/apply —
// конкурирующая операция стёрла бы штамп чужого окна); re-arm только свежим
// штампом (писатель с 4A идёт через tmp.$$+mv с cat-rc, «mv && armed» и
// read-back — см. reinstallWindowStampScript: rваное тело не доходит до
// гарда; сам файл читается как данные). deploy.epoch в окне ТОЖЕ пишется
// и снимается clear-on-done —
// но это семантика супервизора, не survivor'а. Точка взвода/снятия — сеам
// (reinstallArmWindowStampFn / reinstallClearWindowStampFn); P3 потребляет
// файл как данные, его логика здесь не пишется. Состав штампа (P3, минимальное
// расширение): opened / op / blue — путь blue-aside как ДАННЫЕ (сторож
// восстанавливает из записанного писателем пути, не деривирует константой —
// см. комментарий reinstallWindowStampScript). opened — момент ВЗВОДА ОКНА
// (w0, reinstallWindowOpenedFn), НЕ вход в зелёную фазу: каскад A1 #1.
//
// ЧТО НЕ ДЕЛАЕТСЯ (скоуп P2): sing-box config.json / kgate.yaml НЕ перетираются
// (конфиг — не поколение: его владеют оператор/подписка, прецедент
// filesUntarScript «config.json: сохранён»); kernel/iptables не трогаются;
// ride-through-окно не открывается (не в контракте P2; окно переключения и так
// названо баннером); OscPostGateVerdict (частичный конфиг-откат deploy) не
// реюзнится — reinstall не меняет config.json, красный вердикт = ПОЛНЫЙ
// file-level возврат blue (сильнее частичного конфиг-отката).
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// policyStrip — локальное имя StripANSI (читаемость скриптовых парсеров).
func policyStrip(s string) string { return policy.StripANSI(s) }

// ---- имена/пути окна ----

const (
	reinstallPhaseMarker = "phase:kgate-reinstall-"

	// reinstallWindowStampPath — штамп окна survivor (см. доку выбора в шапке).
	reinstallWindowStampPath = "/opt/etc/kgate/reinstall.window"
	// reinstallWindowStampOp — класс операции в штампе (TTL считает P3 в коде).
	reinstallWindowStampOp = "reinstall"
)

func reinstallStagingTgz(ts int64) string {
	return fmt.Sprintf("/tmp/kgate-reinstall-payload-%d.tgz", ts)
}
func reinstallStagingDir(ts int64) string { return fmt.Sprintf("/tmp/kgate-reinstall-staging-%d", ts) }
func reinstallBlueDir(ts int64) string    { return fmt.Sprintf("/tmp/kgate-reinstall-blue-%d", ts) }

// ReinstallSwapPairs — МАНИФЕСТ ПОКОЛЕНИЯ = 4 файла (бинари, ndm-скрипт,
// init-скрипт). live → имя в blue-aside. Конфиги (config.json/kgate.yaml) и
// серты СЮДА НЕ ВХОДЯТ осознанно (см. шапку: config не поколение, CA
// MustReuse). ЭКСПОРТ (каскад A1 #3): daemon-пакет не может импортировать
// deploy, его копия-зеркало сверяется парити-пином
// TestReinstallSwapManifestParityWithDeploy (test-only импорт deploy —
// бинарь демона не растёт); ЛЮБОЕ изменение состава поколения правит ОБЕ
// стороны. Участники свопа/restore/сноса выводятся ТОЛЬКО из этого
// манифеста — рукописных копий состава в пакете больше нет.
var ReinstallSwapPairs = [][2]string{
	{"/opt/sbin/kgate", "kgate"},
	{"/opt/sbin/sing-box", "sing-box"},
	{"/opt/etc/ndm-commands.sh", "ndm-commands.sh"},
	{"/opt/etc/init.d/S99kgate", "S99kgate"},
}

// ---- сеамы (тесты; прод — реализации по умолчанию) ----

// reinstallPayloadCheck — сеам тестов: чек заглушки payload (прод —
// payloadIsPlaceholder; тестовый бинарь несёт заглушку — behavioral-тесты
// reinstall переопределяют, роутер эмулируется).
var reinstallPayloadCheck = payloadIsPlaceholder

// reinstallPullClientKitFn — client-kit pull по :222 до закрытия окна
// (прецедент setup.go pullClientKit: mTLS непригоден по построению — клиентский
// серт часть комплекта; диал по cfg.SSHPort корневым ключом, ca/client ключи
// кладутся в ~/.kgate 0700/0600). Секреты через скрипт не ходят — SFTP.
var reinstallPullClientKitFn = func(r *Runner) error {
	home, _ := os.UserHomeDir()
	return pullClientKit(r.c, filepath.Join(home, ".kgate"), false, os.Stdout)
}

// reinstallArmWindowStampFn — взвод штампа окна (ДО первой shared-state
// мутации; провал = отмена окна). Сеам: P3 может уточнить формат, семантика
// «свежий штамп = живое окно» — инвариант ADR. blueDir — путь blue-aside
// (P3-нога: штамп несёт источник отката КАК ДАННЫЕ — демон-сторож не
// угадывает артефактные пути, см. шапку штампа ниже).
// Взвод считается состоявшимся ТОЛЬКО когда штамп виден на роутере после
// записи (фикс-волна 5A design F1 + security P3-1): прежде caller смотрел
// исключительно err, а скрипт при EROFS/ENOSPC/EACCES на mv печатал «armed»
// с rc=0 — окно открывалось без survivor-гарда (класс ADR-0005: мутирующее
// окно без пути возврата, гейты deploy/purge слепы). Две линии: честный rc
// скрипта (mv && armed || FAILED+exit 1) И read-back проба PRESENT — вторая
// ловит даже «тихий» провал транспорта (rc не доехал, вывод пуст). Провал
// = окно НЕ открывается (вызывающий отменяет окно ДО мутаций).
var reinstallArmWindowStampFn = func(r *Runner, opened int64, blueDir string) error {
	out, err := r.ssh.run(reinstallWindowStampScript(opened, blueDir))
	if err != nil {
		return err
	}
	if !strings.Contains(policyStrip(out), "reinstall window stamp armed") {
		return fmt.Errorf("взвод штампа окна не подтверждён выводом (%s) — окно НЕ открывается", strings.TrimSpace(firstLine(policyStrip(out))))
	}
	probeOut, err := r.ssh.run(reinstallWindowStampProbeScript())
	if err != nil {
		// read-back НЕ читается — отказом не является (прецедент fail-open на
		// flaky-транспорте координационных проб, PurgeLeaseBusy/A1 #2): сам
		// взвод подтверждён честным rc+«armed» (фикс скрипта выше), а
		// транспортная ошибка отдельного чтения — не доказательство отсутствия.
		// Громкий WARN: окно открыто с подтверждением по rc, без read-back.
		fmt.Printf("  %s read-back штампа окна не читается (%v) — взвод подтверждён rc/«armed», окно открыто (fail-open на транспорте, прецедент A1 #2)\n", r.warnMark(), err)
		return nil
	}
	if !strings.Contains(policyStrip(probeOut), "REINSTALL_WINDOW:PRESENT") {
		return fmt.Errorf("штамп окна после взвода НЕ виден на роутере (read-back: ABSENT при armed rc=0) — окно НЕ открывается (false-armed, фикс-волна 5A design F1)")
	}
	// Фикс-волна 5C security P2: presence («PRESENT») — не класс. Тело уже
	// в выводе пробы (вторая сессия не открывается): обрезанное/чужое тело
	// при mv-успехе давало бы «окно взведено» без survivor-гарда (класс
	// ADR-0005). Read-back проверяет class==strict тем же парсером, что
	// гейты (CLI↔демон паритет классов — TestReinstallWindowBodyClassParityWithDaemon).
	body, ok := reinstallWindowStampBodyFromProbe(policyStrip(probeOut))
	if !ok {
		return fmt.Errorf("штамп окна после взвода НЕ читается как тело (PRESENT без извлекаемого тела при armed rc=0) — окно НЕ открывается (фикс-волна 5C security P2)")
	}
	if _, class := ClassifyReinstallWindowBody(body); class != WindowClassStrict {
		return fmt.Errorf("штамп окна после взвода имеет класс %q, а не strict (тело: %q) — взвод НЕ подтверждён, окно НЕ открывается (фикс-волна 5C security P2: presence ≠ строгая форма; чужая/битая форма под видом окна — false-armed)", class, strings.TrimSpace(body))
	}
	return nil
}

// reinstallWindowOpenedFn — часы МОМЕНТА ВЗВОДА окна (прод — time.Now в точке
// w0; тесты подменяют). КАСКАД A1 #1: opened штампа = момент взвода окна, НЕ
// вход в зелёную фазу — зелёная фаза (пробы/бэкап/staging) может длиться
// минуты и в TTL сторожа не укладывается; штамп, считающий TTL от входа в
// зелёную фазу, стрелял бы ВО ВРЕМЯ живого окна после протухания
// deploy.epoch (270s) — «две пары рук». Пин: TestReinstall_WindowStampOpenedIsArmMoment.
var reinstallWindowOpenedFn = func() int64 { return time.Now().Unix() }

// reinstallClearWindowStampFn — снятие штампа по ЛЮБОМУ вердикту окна
// (clear-on-done, прецедент ClearDeployEpoch). Провал — WARN: TTL (код P3)
// — crash-fallback смерти CLI.
var reinstallClearWindowStampFn = func(r *Runner) error {
	if _, err := r.ssh.run(reinstallWindowStampClearScript); err != nil {
		return err
	}
	return nil
}

// reinstallWindowStampScript — тело штампа окна: opened (unix-секунда МОМЕНТА
// ВЗВОДА ОКНА — точка w0, НЕ вход в зелёную фазу: зелёная фаза может длиться
// минуты, TTL сторожа обязан отсчитываться от живого окна — каскад A1 #1;
// от этого opened TTL считает P3 в коде), op=reinstall (класс операции —
// чужая форма демоном-сторожем отвергается fail-loud) и blue (путь
// blue-aside; МИНИМАЛЬНОЕ РАСШИРЕНИЕ P3: сторож восстанавливает blue из
// асайда, путь которого знает писатель — штамп несёт его как ДАННЫЕ, демон
// не деривирует артефактные пути константой, которая разъехалась бы с
// переездом persist в P4; staging-пути сознательно НЕ несутся — откату они
// не нужны, мусор tmpfs умирает сам).
// Атомарность взвода (фикс-волна 4A, design P3-3; корень находки P3-2):
// тело пишется в tmp и переносится mv — прежний `cat > path` оставлял
// сторожу окно torn-write (полное/обрезанное тело читалось как «битая
// форма» и до 4A вешало гард на вечный лог/заморозку). Суффикс $$ —
// параллельные прогоны не затирают tmp друг друга; mv в тот же каталог —
// одна ФС, rename атомарен.
// УСПЕХ ПЕЧАТАЕТСЯ ТОЛЬКО ПОСЛЕ ИЗДАНИЯ mv (фикс-волна 5A design F1 +
// security P3-1, конвергентно; класс инцидента ADR-0005): прежний хвост
// `mv …; echo armed` давал rc=0 и «armed» при EROFS/ENOSPC/EACCES —
// мутирующее окно открывалось БЕЗ survivor-гарда (слепые гейты
// deploy/purge). Теперь: mv&&armed, провал — rm tmp, печать FAILED, rc=1.
// Фикс-волна 5C security P2: та же форма применена к ЗАПИСИ тела —
// `cat > "$T"` при ENOSPC в середине записи оставляет обрезанное тело,
// mv переносит его успешно, и прежний сценарий печатал «armed» rc=0
// (окно «взведено» с неполным штампом). Теперь провал cat = rm tmp,
// печать FAILED, rc=1 — та же дисциплина, что у mv. Caller дополнительно
// сверяет read-back (см. seam ниже).
func reinstallWindowStampScript(opened int64, blueDir string) string {
	return fmt.Sprintf(`umask 077; mkdir -p /opt/etc/kgate
T=%s.tmp.$$
cat > "$T" <<'KGREWEOF' || { rm -f "$T"; echo "reinstall window stamp arm FAILED"; exit 1; }
opened=%d
op=%s
blue=%s
KGREWEOF
mv "$T" %s && echo "reinstall window stamp armed" || { rm -f "$T"; echo "reinstall window stamp arm FAILED"; exit 1; }`, reinstallWindowStampPath, opened, reinstallWindowStampOp, blueDir, reinstallWindowStampPath)
}

const reinstallWindowStampClearScript = `rm -f ` + reinstallWindowStampPath + ` && echo "reinstall window stamp cleared"`

// ReinstallWindowTTL — зеркало TTL сторожа окна (reinstallSurvivorTTL в
// internal/daemon/reinstall_survivor.go; парити-пин
// TestReinstallSurvivor_TTLMatchesDeployMirror — рассинхрон = дефект:
// классификация «живой/протухший» в CLI-гейтах разъедется со сторожем).
// Используется координационными гейтами взаимного исключения (каскад A1 #2).
const ReinstallWindowTTL = 12 * time.Minute

// reinstallWindowStampProbeScript — read-only чтение штампа окна
// (координация, не мутация): тело штампа + именованный маркер presence.
func reinstallWindowStampProbeScript() string {
	return `echo "` + reinstallPhaseMarker + `winprobe"
if [ -f ` + reinstallWindowStampPath + ` ]; then
  cat ` + reinstallWindowStampPath + `
  echo "REINSTALL_WINDOW:PRESENT"
else
  echo "REINSTALL_WINDOW:ABSENT"
fi`
}

// reinstallBlueAsideProbeScript — read-only зонд МАТЕРИАЛА отката в blue-aside
// (фикс-волна 5A design F2): живой ли хоть один член поколения по пути из
// strict-штампа. Состав — из манифеста ReinstallSwapPairs (единственный
// источник, каскад A1 #3; aside-имена — вторые элементы пар), зеркало
// survivorAsideMembers демона: тот же критерий «материал есть». Путь вставлен
// после safeReinstallWindowPath (метасимволов нет) — inline легален.
func reinstallBlueAsideProbeScript(blue string) string {
	var b strings.Builder
	b.WriteString(`echo "` + reinstallPhaseMarker + `blueprobe"` + "\nif ")
	for i, p := range ReinstallSwapPairs {
		if i > 0 {
			b.WriteString(" || ")
		}
		fmt.Fprintf(&b, `[ -e "%s/%s" ]`, blue, p[1])
	}
	b.WriteString(`; then
  echo "REINSTALL_BLUE:PRESENT"
else
  echo "REINSTALL_BLUE:ABSENT"
fi`)
	return b.String()
}

// reinstallWindowBlueFromBody — blue-путь из тела strict-штампа ("" если
// класс не strict / ключа нет): тело уже проверено ClassifyReinstallWindowBody
// (safeReinstallWindowPath), читатель не перепроверяет форму.
func reinstallWindowBlueFromBody(body string) string {
	for _, ln := range strings.Split(strings.TrimSpace(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok && k == "blue" {
			return v
		}
	}
	return ""
}

// ---- классификация тела штампа reinstall.window (фикс-волна 4A, design P2-1) ----
//
// Парсеры-зеркала демона (internal/daemon/reinstall_survivor.go:
// parseReinstallWindowStamp / legacyReinstallWindowStampBody /
// safeReinstallWindowPath): тот же strict-набор (ровно opened/op/blue,
// op=reinstall, blue — безопасная форма пути) и та же LEGACY-форма
// (opened+op без blue, промежуточный P2-коммит). Равенство классов на
// общем входе пинится со стороны демона (test-only импорт deploy):
// TestReinstallWindowBodyClassParityWithDaemon — рассинхрон CLI-гейтов и
// сторожа = «живой по CLI штамп уже стреляет у гарда» (тот же класс
// дефекта, что TTL-рассинхрон, каскад A1 #2).

// Классы тела штампа (возврат ClassifyReinstallWindowBody).
const (
	WindowClassStrict = "strict" // штатная форма писателя P2 (opened/op/blue)
	WindowClassLegacy = "legacy" // LEGACY-форма (opened/op, без blue) — тоже своё
	WindowClassBroken = "broken" // чужая/битая форма — класс операции неизвестен
)

func safeReinstallWindowPath(s string) bool {
	if s == "" || len(s) > 4096 || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '/':
		default:
			return false
		}
	}
	return true
}

// parseReinstallWindowStrict — strict-разбор тела (зеркало daemon-парсера):
// три известных ключа без дублей, op=reinstall, opened — положительная
// unix-секунда, blue — безопасная форма пути. Ошибка формулирует причину.
func parseReinstallWindowStrict(body string) (int64, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return 0, errors.New("штамп окна пуст (окно записи/обрыв) — чужая/битая форма")
	}
	var opened int64
	seen := map[string]bool{}
	for _, ln := range strings.Split(trimmed, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok || k == "" || v == "" {
			return 0, fmt.Errorf("строка штампа %q вне формы key=value — чужая/битая форма", ln)
		}
		if seen[k] {
			return 0, fmt.Errorf("дублирующийся ключ %q в штампе — чужая/битая форма", k)
		}
		seen[k] = true
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("opened=%q не unix-секунда — чужая/битая форма", v)
			}
			opened = n
		case "op":
			if v != reinstallWindowStampOp {
				return 0, fmt.Errorf("op=%q — чужой класс операции (жду %q)", v, reinstallWindowStampOp)
			}
		case "blue":
			if !safeReinstallWindowPath(v) {
				return 0, fmt.Errorf("blue=%q вне безопасной формы пути — чужая/битая форма", v)
			}
		default:
			return 0, fmt.Errorf("неизвестный ключ %q в штампе — чужая форма", k)
		}
	}
	if !seen["opened"] || !seen["op"] || !seen["blue"] {
		return 0, fmt.Errorf("штамп неполон (opened/op/blue: %v/%v/%v) — чужая/битая форма", seen["opened"], seen["op"], seen["blue"])
	}
	return opened, nil
}

// legacyReinstallWindowOpened — LEGACY-форма (промежуточный P2-коммит: ровно
// opened+op=reinstall, blue ОТСУТСТВУЕТ, чужих ключей нет). Зеркало
// daemon-legacyReinstallWindowStampBody.
func legacyReinstallWindowOpened(body string) (int64, bool) {
	var opened int64
	sawOpened, sawOp := false, false
	for _, ln := range strings.Split(strings.TrimSpace(body), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			return 0, false
		}
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return 0, false
			}
			opened, sawOpened = n, true
		case "op":
			if v != reinstallWindowStampOp {
				return 0, false
			}
			sawOp = true
		case "blue":
			return 0, false // blue есть — это не legacy
		default:
			return 0, false // чужой ключ — broken, не legacy
		}
	}
	if !sawOpened || !sawOp {
		return 0, false
	}
	return opened, true
}

// ClassifyReinstallWindowBody — класс тела штампа + opened валидных форм.
// Экспортирован для парити-пина со стороны демона (test-only).
func ClassifyReinstallWindowBody(body string) (int64, string) {
	if opened, err := parseReinstallWindowStrict(body); err == nil {
		return opened, WindowClassStrict
	}
	if opened, ok := legacyReinstallWindowOpened(body); ok {
		return opened, WindowClassLegacy
	}
	return 0, WindowClassBroken
}

// stampBodyFromProbe — ОБЩИЙ экстрактор тела штампа из вывода пробы
// (фикс-волна 5A quality P3-2: прежде — две побуквенные копии с разными
// маркерами). Строки ДО маркера PRESENT (маркерные/phase-строки
// исключаются — strict-парсер обязан видеть ТОЛЬКО тело). Отсутствие строки
// PRESENT (обрыв вывода) = false — вызывающий трактует консервативно
// (fail-closed), молчаливый пропуск гейта недопустим.
func stampBodyFromProbe(out, presentMarker, absentMarker string) (string, bool) {
	var b []string
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.Contains(t, presentMarker):
			return strings.Join(b, "\n"), true
		case strings.Contains(t, absentMarker):
			return "", false
		case strings.Contains(t, reinstallPhaseMarker):
			// phase-маркер пробы — не тело
		default:
			b = append(b, l)
		}
	}
	return "", false
}

// reinstallWindowStampBodyFromProbe — тело reinstall.window из вывода пробы
// (тонкая обёртка общего экстрактора, см. stampBodyFromProbe).
func reinstallWindowStampBodyFromProbe(out string) (string, bool) {
	return stampBodyFromProbe(out, "REINSTALL_WINDOW:PRESENT", "REINSTALL_WINDOW:ABSENT")
}

// ReinstallWindowRefusal — координационный гейт по штампу окна reinstall
// (каскад A1 #2) для reinstall: отказ при живом окне ДРУГОГО reinstall.
// Ошибка транспорта = fail-open + громкий WARN (координация, прецедент
// PurgeLeaseBusy: recovery-операции не кирпичатся от flaky-чтения).
func (r *Runner) ReinstallWindowRefusal() error {
	return r.reinstallWindowRefusal(false)
}

// purgeWindowRefusal — тот же гейт штампа окна для ДЕСТРУКТИВНОГО purge,
// но с fail-closed политикой транспорта (волна 3B, security P3-2 + design
// P3-4): «штамп не прочитан» не доказывает отсутствие живого окна, а под
// живым окном purge = две пары рук на файлах стека. Ложного кирпича нет:
// purge и так контактирует с роутером в каждой фазе — отказ при битом
// транспорте честный, с хинтом повтора; паритет с daemon-сторожем
// (reinstallWindowLive fail-closed), асимметрия с reinstall устранена
// по направлению опасности операции, а не по месту вызова.
func (r *Runner) purgeWindowRefusal() error {
	return r.reinstallWindowRefusal(true)
}

// reinstallWindowRefusal — ядро гейта. Штамп живёт в /opt/etc/kgate МЕЖДУ
// командами — это durable доказательство «окно владеет файлами стека»,
// которого межкомандный lease не даёт (pid лока умирает вместе с
// ssh-командой). Потребители: Runner.Reinstall (fail-open на транспорде) и
// Runner.Purge (fail-closed, см. purgeWindowRefusal) — ОБА самогейтятся,
// вызов с choke'а internal/deployer/stages.go больше не единственная линия защиты. Отказывают ОБА
// состояния окна: живой штамп (возраст < ReinstallWindowTTL) и протухший
// crash-leftover — консервативное направление: протухший штамп может
// вот-вот выстрелить откатом сторожа. Ошибка транспорта: fail-open для
// reinstall, отказ (strict) для purge. ПРИСУТСТВУЮЩИЙ, но непарсируемый
// штамп = отказ всегда (битая форма — разбор руками). dry-runner не
// контактирует (nil).
//
// Фикс-волна 4A (design P2-1 + QA P3-1): классификация strict/legacy/broken
// вместо частичного «любая строка opened=» — чужой класс операции
// (op=deploy и т.п.) красится как битая/чужая форма (НЕПАРСИРУЕМЫЙ), а не
// как живое reinstall-окно; LEGACY-форма живого окна остаётся живым окном.
// Фикс-волна 5A quality P3-2: read-only конвейер (проба→тело→класс→возраст)
// — общий (readReinstallWindowGate), здесь и в DeployWindowRefusal живут
// только политики вердиктов/тексты (асимметрия по опасности операции).
func (r *Runner) reinstallWindowRefusal(strictTransport bool) error {
	if r.dry {
		return nil
	}
	f := r.readReinstallWindowGate()
	if f.transportErr != nil {
		if strictTransport {
			r.failures++
			return fmt.Errorf("штамп окна reinstall на роутере не прочитан (%v) — отсутствие окна НЕ доказано, деструктивный purge отказан (fail-closed: транспортная ошибка пробы ≠ «окна нет»; роутер нужен purge-фазам в любом случае — ложного кирпича не будет): повтори kgate purge после восстановления транспорта", f.transportErr)
		}
		fmt.Printf("  %s штамп окна reinstall не прочитан (%v) — координационная проверка пропущена (fail-open, прецедент PurgeLeaseBusy); параллельная операция недоказуема\n", r.warnMark(), f.transportErr)
		return nil
	}
	if f.absent {
		return nil
	}
	if f.class == WindowClassBroken {
		r.failures++
		return fmt.Errorf("на роутере лежит НЕПАРСИРУЕМЫЙ штамп окна reinstall (%s) — битая/чужая форма: операция запрещена; разбери и сними штамп осознанно (rm %s; журнал сторожа /opt/etc/kgate/survivor.log)", reinstallWindowStampPath, reinstallWindowStampPath)
	}
	if f.age < ReinstallWindowTTL {
		r.failures++
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall (штамп %s, возраст %s из TTL %s%s) — окно владеет файлами стека и ndm (две пары рук запрещены, каскад A1 #2): дождись закрытия окна (вердикт гейта ≤10 мин) или поглощения штампа сторожем",
			reinstallWindowStampPath, f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class))
	}
	r.failures++
	return fmt.Errorf("на роутере лежит ПРОТУХШИЙ штамп окна reinstall (%s, возраст %s > TTL %s%s) — crash-leftover: сторож поглотит его своим тиком (≤15 с) или уже откатил; проверь kgate status и /opt/etc/kgate/survivor.log, сними штамп осознанно (rm %s) и повтори",
		reinstallWindowStampPath, f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class), reinstallWindowStampPath)
}

// windowGateFacts — результат ОБЩЕГО read-only конвейера гейтов штампа
// reinstall.window (фикс-волна 5A quality P3-2: «проба→тело→класс→решение»
// был скопирован дословно в reinstallWindowRefusal/DeployWindowRefusal —
// разъезд решений допустим по опасности операции, разъезд ЧТЕНИЯ — нет):
// transportErr — ошибка транспорта пробы (решение о вердикте у семьи своё);
// absent — маркер ABSENT (окна точно нет); иначе class/opened/age/blue —
// классификация тела (blue заполнен только для strict). Решение НЕ здесь.
type windowGateFacts struct {
	transportErr error
	absent       bool
	class        string
	opened       int64
	age          time.Duration
	blue         string
}

func (r *Runner) readReinstallWindowGate() windowGateFacts {
	out, err := r.ssh.run(reinstallWindowStampProbeScript())
	if err != nil {
		return windowGateFacts{transportErr: err}
	}
	stripped := policyStrip(out)
	if strings.Contains(stripped, "REINSTALL_WINDOW:ABSENT") {
		return windowGateFacts{absent: true}
	}
	body, present := reinstallWindowStampBodyFromProbe(stripped)
	if !present {
		// PRESENT без извлекаемого тела (неожиданный вывод транспорта) —
		// fail-closed консервативно: штамп есть, форма неизвестна.
		body = stripped
	}
	opened, class := ClassifyReinstallWindowBody(body)
	f := windowGateFacts{class: class, opened: opened, age: time.Since(time.Unix(opened, 0))}
	if class == WindowClassStrict {
		f.blue = reinstallWindowBlueFromBody(body)
	}
	return f
}

// windowClassNote — пометка LEGACY-формы в текст отказа (пустая для strict).
func windowClassNote(class string) string {
	if class == WindowClassLegacy {
		return ", LEGACY-форма без blue="
	}
	return ""
}

// DeployWindowRefusal — гейт входа деплоя по штампу окна reinstall
// (фикс-волна 4A, design P2-1; зеркало purgeWindowRefusal по форме
// отказа): живой reinstall.window владеет файлами стека и ndm — deploy
// (все мутирующие стадии; setup делегирует deploy — накрывается тем же
// choke'ом internal/deployer/stages.go:runDeployStages) отказан ДО первой мутации. Чужая/битая
// форма и нечитаемый штамп — отказ fail-closed («окно не доказано как
// отсутствующее»); ПРОТУХШЕЕ окно — пропускается с громким WARN: в отличие
// от purge-сноса, deploy-стадии совместимы с дозакрытием окна сторожем по
// TTL, а брификс-контракт волны 4A («протухшие оба → проходят») фиксирует
// именно эту асимметрию. Фикс-волна 5A design F2 сужает пропуск: для
// strict-штампа протухание НЕ снимает обязанность гарда откатить (ADR §3),
// поэтому живой blue-асайд (материал на диске) — отказ; пуст/LEGACY —
// WARN-pass. Ошибка транспорта — отказ (fail-closed). Реализация — общее
// ядро windowGate (фикс-волна 5A quality P3-2 + design F4: та же политика
// теперь и на входах apply/rollback; тексты для noun «деплой» байтово
// сохранены, пины 4A живы).
func (r *Runner) DeployWindowRefusal() error { return r.windowGate(deployWindowOp) }

// windowGateOp — слоты текста гейта семьи мутирующих операций
// (фикс-волна 5A design F4): политики вердиктов у деплой/apply/откат
// ОДНА (windowGate ниже), различаются только название операции в текстах,
// хинт команды и имя инварианта исключения.
type windowGateOp struct {
	noun string
	cmd  string
	pair string
}

var (
	deployWindowOp   = windowGateOp{noun: "деплой", cmd: "kgate deploy", pair: "deploy↔reinstall"}
	applyWindowOp    = windowGateOp{noun: "apply", cmd: "kgate subscribe update", pair: "apply↔reinstall"}
	rollbackWindowOp = windowGateOp{noun: "откат", cmd: "kgate rollback", pair: "rollback↔reinstall"}
)

// windowGate — общее ядро отказа семьи мутирующих входов (деплой/apply/
// откат) по штампу reinstall.window (фикс-волна 5A design F4 замыкает
// обратную дыру: apply/rollback пишут deploy.epoch и под ними reinstall
// отказывался, а живой reinstall.window ИМ не отказывал — хотя владеет
// ndm/файлами стека; честнее отказ, чем carve-out). Транспорт — fail-closed;
// живой/битый штамп — отказ; протухший strict с живым материалом — отказ
// (5A design F2, см. комментарий в теле); протухший без материала/LEGACY —
// громкий WARN-pass. dry не контактирует.
func (r *Runner) windowGate(op windowGateOp) error {
	if r.dry {
		return nil
	}
	f := r.readReinstallWindowGate()
	if f.transportErr != nil {
		r.failures++
		return fmt.Errorf("штамп окна reinstall на роутере не прочитан (%v) — отсутствие окна НЕ доказано, %s отказан (fail-closed, форма purgeWindowRefusal, фикс-волна 4A design P2-1): повтори %s после восстановления транспорта", f.transportErr, op.noun, op.cmd)
	}
	if f.absent {
		return nil
	}
	// W3q-7 (каскад-Е): вечный отказ по битому штампу — сознательная асимметрия
	// к демону: CLI-входы человек-оперируемы, remedy (rm) виден оператору;
	// автоматические читатели остаются на примитиве readWindowStamp.
	if f.class == WindowClassBroken {
		r.failures++
		return fmt.Errorf("на роутере лежит НЕПАРСИРУЕМЫЙ штамп окна reinstall (%s) — битая/чужая форма: окно reinstall может владеть машиной, %s отказан (фикс-волна 4A design P2-1); разбери и сними штамп осознанно (rm %s; журнал сторожа /opt/etc/kgate/survivor.log)", reinstallWindowStampPath, op.noun, reinstallWindowStampPath)
	}
	if f.age < ReinstallWindowTTL {
		r.failures++
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall (штамп %s, возраст %s из TTL %s%s) — окно reinstall владеет файлами стека и ndm, %s отказан ДО первой мутации (взаимное исключение %s, фикс-волна 4A design P2-1): дождись закрытия окна (вердикт гейта ≤10 мин) или поглощения штампа сторожем",
			reinstallWindowStampPath, f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class), op.noun, op.pair)
	}
	// ПРОТУХШЕЕ окно пропускается НЕ безусловно (фикс-волна 5A design F2):
	// strict-штамп несёт blue — если материал отката ещё жив в асайде,
	// своп начинался и сторож ОБЯЗАН откатить (ADR-0005 §3 «тайм-аут
	// ВСЕГДА откат»): вход в деплой посреди неразвёрнутого окна — вторая
	// пара рук поверх чужого отката. Материала нет (или LEGACY без пути) —
	// WARN-pass как пинено в 4A. Нечитаемая проба материала — отказ
	// (fail-closed, тот же принцип, что транспорт основного зонда).
	if f.class == WindowClassStrict && f.blue != "" {
		bout, berr := r.ssh.run(reinstallBlueAsideProbeScript(f.blue))
		if berr != nil {
			r.failures++
			return fmt.Errorf("штамп окна reinstall протух (возраст %s > TTL %s), но blue-асайд %s НЕ читается (%v) — наличие материала отката не доказано, %s отказан (fail-closed, фикс-волна 5A design F2): дождись вердикта сторожа (тик ≤15 с) или разбери осознанно (survivor.log)",
				f.age.Round(time.Second), ReinstallWindowTTL, f.blue, berr, op.noun)
		}
		stripped := policyStrip(bout)
		if strings.Contains(stripped, "REINSTALL_BLUE:PRESENT") {
			r.failures++
			return fmt.Errorf("на роутере ПРОТУХШИЙ strict-штамп окна reinstall (возраст %s > TTL %s), но blue-асайд ЖИВОЙ (%s) — своп начинался, материал отката на диске: сторож обязан поглотить штамп и откатить к blue (ADR-0005 §3 «тайм-аут ВСЕГДА откат»), %s отказан ДО первой мутации (фикс-волна 5A design F2): дождись вердикта гарда (тик ≤15 с + restore), разбор — survivor.log / kgate status",
				f.age.Round(time.Second), ReinstallWindowTTL, f.blue, op.noun)
		}
		// Фикс-волна 5C security P3: WARN-pass легален ТОЛЬКО при доказанном
		// ABSENT. Пустой/обрезанный вывод (rc=0 без обоих маркеров) —
		// «материала нет» НЕ доказано: та же дисциплина, что у основного
		// зонда (readReinstallWindowGate: PRESENT без тела → fail-closed).
		// Прежняя ветка красила такой вывод как пустой асайд и пропускала
		// вход поверх потенциально живого материала отката.
		if !strings.Contains(stripped, "REINSTALL_BLUE:ABSENT") {
			r.failures++
			return fmt.Errorf("штамп окна reinstall протух (возраст %s > TTL %s), а blue-асайд %s НЕ классифицирован (проба вернулась без REINSTALL_BLUE:ABSENT/PRESENT — пустой/обрезанный вывод) — отсутствие материала отката НЕ доказано, %s отказан (fail-closed, фикс-волна 5C security P3): проверь транспорт/диск и дождись вердикта сторожа",
				f.age.Round(time.Second), ReinstallWindowTTL, f.blue, op.noun)
		}
	}
	fmt.Printf("  %s на роутере ПРОТУХШИЙ штамп окна reinstall (возраст %s > TTL %s%s) — окно не живое, blue-асайд пуст или LEGACY без пути (материала отката нет), %s продолжается; если reinstall всё ещё идёт — останови его, сторож может поглотить штамп своим тиком\n",
		r.warnMark(), f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class), op.noun)
	return nil
}

// ---- гейт reinstall по штампу deploy.epoch (фикс-волна 4A, design P2-1 б) ----

// deployEpochStampPath — путь штампа окна деплоя (зеркало литералов
// Services-стадии и rollback; тот же каталог /opt/etc/kgate, что пишет
// reinstall-штамп). Semantiку ведёт деплой/круг мутации — reinstall только
// читает (скоуп-гвард, прецедент survivor-шапки).
const deployEpochStampPath = "/opt/etc/kgate/deploy.epoch"

// DeployInFlightTTL — зеркало daemon-константы deployInFlightWindow
// (internal/daemon/daemon.go:1636 = 270 с). Парити-пин
// TestReinstallSurvivor_TTLMatchesDeployMirror (daemon, test-only импорт):
// рассинхрон = «живой по CLI штамп уже протух у демона» и наоборот.
const DeployInFlightTTL = 270 * time.Second

// deployEpochProbeScript — read-only проба штампа деплоя (координация, не
// мутация): тело + именованный маркер presence (форма reinstall-пробы).
func deployEpochProbeScript() string {
	return `echo "` + reinstallPhaseMarker + `epochprobe"
if [ -f ` + deployEpochStampPath + ` ]; then
  cat ` + deployEpochStampPath + `
  echo "DEPLOY_EPOCH:PRESENT"
else
  echo "DEPLOY_EPOCH:ABSENT"
fi`
}

// deployEpochBodyFromProbe — тело deploy.epoch из вывода пробы (тонкая
// обёртка общего экстрактора, см. stampBodyFromProbe; фикс-волна 5A
// quality P3-2).
func deployEpochBodyFromProbe(out string) (string, bool) {
	return stampBodyFromProbe(out, "DEPLOY_EPOCH:PRESENT", "DEPLOY_EPOCH:ABSENT")
}

// ParseDeployEpochBody — разбор тела deploy.epoch (фикс-волна 5A quality
// P3-1 + design F3): ТО ПОЛЕ после TrimSpace, зеркало daemon.deployInFlight
// (internal/daemon/daemon.go — strconv.ParseInt(strings.TrimSpace(string(b)),
// 10, 64)). Прежний CLI-разбор брал firstLine — вердикты расходились на
// «\nN» (живой у демона, проходимый у CLI = reinstall в чужое окно) и на
// «N\njunk» (мёртвый у демона, отказываемый CLI). Кросс-пакетный паритет
// пинится таблицей body→verdict на стороне демона
// (TestDeployEpochParseParityWithDaemon; демон не может импортировать deploy
// в проде, deploy не импортирует демон — зеркало + пин, прецедент классов
// окна). Экспортирован для пина (test-only потребитель), как
// ClassifyReinstallWindowBody.
func ParseDeployEpochBody(body string) (int64, error) {
	s := strings.TrimSpace(body)
	if s == "" {
		return 0, errors.New("пустое тело deploy.epoch — не окно")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("deploy.epoch %q не читается как единое целое — не окно", s)
	}
	return n, nil
}

// DeployEpochRefusal — симметричный гейт reinstall (вход Reinstall, g2) по
// живому штампу деплоя: живой deploy.epoch (возраст < DeployInFlightTTL —
// strict-разбор единственного целого, как daemon.deployInFlight/
// operationWindowOwns) = окно деплоя/мутирующего круга владеет машиной,
// reinstall отказан ДО захвата lease и ДО любых мутаций. Протухший/битый
// штамп и ошибка транспорта — НЕ отказ: зеркало fail-open семантики
// deployInFlight (мусор = не окно) и координационного прецедента
// ReinstallWindowRefusal (recovery-операции не кирпичатся от flaky-чтения).
// Чтение штампа — общий конвейер readDeployEpochGate (фикс-волна W9
// security P3-5, конвейер перестал быть одноразовым: у гейта purge своя
// политика вердикта); тексты вердиктов байтово сохранены (пины 4A и
// deploy_window_gate живы).
func (r *Runner) DeployEpochRefusal() error {
	if r.dry {
		return nil
	}
	f := r.readDeployEpochGate()
	if f.transportErr != nil {
		fmt.Printf("  %s штамп деплоя deploy.epoch не прочитан (%v) — координационная проверка пропущена (fail-open, прецедент ReinstallWindowRefusal); параллельный деплой недоказуем\n", r.warnMark(), f.transportErr)
		return nil
	}
	if f.live {
		r.failures++
		return fmt.Errorf("на роутере ЖИВОЙ штамп deploy.epoch (окно деплоя/мутирующего круга, возраст %s из TTL %s) — деплой владеет файлами стека и ndm, reinstall отказан (симметричное взаимное исключение, фикс-волна 4A design P2-1): дождись снятия маркера (clear-on-done) или истечения TTL",
			f.age.Round(time.Second), DeployInFlightTTL)
	}
	return nil
}

// deployEpochFacts — результат ОБЩЕГО read-only конвейера пробы deploy.epoch
// (тот же класс, что windowGateFacts; фикс-волна W9 security P3-5):
// transportErr — ошибка транспорта пробы (решение о вердикте у семьи своё);
// live — тело распарсилось целым И возраст < DeployInFlightTTL; age — возраст
// живого штампа. ABSENT и мусорное/непарсящееся тело = НЕ окно (не live) —
// паритет daemon.deployInFlight: «мусор/истёкшее = не окно», parse-error не
// latch'ит (мусор живёт в ведении супервизора, клиенты штампа не судят).
type deployEpochFacts struct {
	transportErr error
	age          time.Duration
	live         bool
}

func (r *Runner) readDeployEpochGate() deployEpochFacts {
	out, err := r.ssh.run(deployEpochProbeScript())
	if err != nil {
		return deployEpochFacts{transportErr: err}
	}
	stripped := policyStrip(out)
	if strings.Contains(stripped, "DEPLOY_EPOCH:ABSENT") {
		return deployEpochFacts{}
	}
	body, present := deployEpochBodyFromProbe(stripped)
	if !present {
		body = stripped
	}
	epoch, perr := ParseDeployEpochBody(body)
	if perr != nil {
		return deployEpochFacts{}
	}
	age := time.Since(time.Unix(epoch, 0))
	return deployEpochFacts{age: age, live: age < DeployInFlightTTL}
}

// deployEpochGateOp — слоты текста гейта деструктивной семьи по штампу
// деплоя (фикс-волна W10 design F-2): вход Destroy зеркалит вход Purge —
// тот же danger-класс (rm -rf /opt/etc/kgate сносит и чужие маркеры), та же
// политика вердиктов, различаются только название операции, хинт повтора и
// имя инварианта исключения (прецедент windowGateOp для reinstall.window).
type deployEpochGateOp struct {
	noun string
	cmd  string
	pair string
}

var (
	purgeDeployEpochOp   = deployEpochGateOp{noun: "purge", cmd: "kgate purge", pair: "purge↔deploy"}
	destroyDeployEpochOp = deployEpochGateOp{noun: "destroy", cmd: "kgate destroy", pair: "destroy↔deploy"}
)

// destructiveDeployEpochRefusal — общее ядро деструктивной пары гейтов
// (purgeDeployEpochRefusal / destroyDeployEpochRefusal): живой deploy.epoch =
// деплой/мутирующий круг владеет файлами стека и ndm, а снос сносит и маркер
// чужого окна — «идёт deploy — <op> отложен» ДО фаз/мутаций. Форма — зеркало
// DeployEpochRefusal, ПОЛИТИКА транспорта — purgeWindowRefusal (тот же
// danger-класс, прецедент волны 3B security P3-2):
//   - ошибка транспорта — ОТКАЗ (fail-closed): «отсутствие окна деплоя не
//     доказано» при битом транспорте не даёт зелёного сноса; reinstall как
//     recovery-операция остаётся на fail-open — асимметрия по опасности
//     операции, не по месту вызова;
//   - протухший/мусорный штамп — НЕ отказ: паритет daemon.deployInFlight,
//     иначе обрыв деплоера кирпичил бы снос до ручного rm штампа;
//   - снос после УСПЕШНОГО deploy не блокируется ложно: штамп снимается
//     clear-on-done по любому вердикту (healthgate defer / хвост internal/deployer/stages.go,
//     v1.19.0 leg-1) — при живом завершённом круге проба видит ABSENT.
//
// Оговорка будущего штампа (фикс-волна W10 security П3-1, честно про
// clock-skew): «окно ≤TTL» верно для штампа из прошлого; штамп ПЕРЕД собой
// (часы писателя впереди) держит блок до stamp+TTL — писатель штампа живёт в
// root-owned /opt/etc/kgate (угроза ниже границы KGATE/P11 не падает), но
// ожидание может быть длиннее TTL, и текст говорит это прямо.
//
// --force у purge/destroy НЕТ (CLI-семантика проверена на дереве: флаги —
// только --yes/--dry-run); --yes — подавление ПОДТВЕРЖДЕНИЯ, не оверрайд
// инварианта взаимного исключения (тот же класс, что reinstall.window-гейт
// под --yes): обход открыл бы ровно «две пары рук», ради закрытия которых
// гейт введён.
func (r *Runner) destructiveDeployEpochRefusal(op deployEpochGateOp) error {
	if r.dry {
		return nil
	}
	f := r.readDeployEpochGate()
	if f.transportErr != nil {
		r.failures++
		return fmt.Errorf("штамп деплоя deploy.epoch на роутере не прочитан (%v) — отсутствие окна деплоя НЕ доказано, деструктивный %s отказан (fail-closed, форма purgeWindowRefusal: роутер нужен %s-фазам в любом случае — ложного кирпича не будет): повтори %s после восстановления транспорта", f.transportErr, op.noun, op.noun, op.cmd)
	}
	if f.live {
		r.failures++
		return fmt.Errorf("идёт deploy — %s отложен (окно ≤TTL, для штампа из будущего блок тянется до stamp+TTL): на роутере ЖИВОЙ штамп deploy.epoch (возраст %s из TTL %s) — деплой/мутирующий круг владеет файлами стека и ndm (взаимное исключение %s, зеркало гейта reinstall): дождись снятия маркера (clear-on-done по вердикту) или истечения TTL",
			op.noun, f.age.Round(time.Second), DeployInFlightTTL, op.pair)
	}
	return nil
}

// purgeDeployEpochRefusal — взаимный гейт деструктивного purge по штампу
// деплоя (фикс-волна W9 security P3-5): закрывает пару purge↔живой деплой —
// живое reinstall-окно и purge-lease мутирующие входы уже гейтят (носитель
// — internal/deployer/stages.go: runDeployStages/deployLeaseBusy, самогейты Purge/Reinstall), а живой
// deploy.epoch purge раньше НЕ видел. Политика и тексты — общее ядро
// destructiveDeployEpochRefusal (W10 design F-2, пины C13 байтово живы).
func (r *Runner) purgeDeployEpochRefusal() error {
	return r.destructiveDeployEpochRefusal(purgeDeployEpochOp)
}

// destroyDeployEpochRefusal — тот же гейт на входе Destroy (фикс-волна W10
// design F-2): destroy ровно с тем же danger-классом (rm -rf /opt/etc/kgate
// + ndm-снос) жил без зеркала — живой deploy.epoch отказывал purge, но не
// destroy. Сухой остаток пары: destroy сносил деплою маркер чужого круга
// (deploy.epoch/intent) посреди мутирующего прогона — те же «две пары рук».
func (r *Runner) destroyDeployEpochRefusal() error {
	return r.destructiveDeployEpochRefusal(destroyDeployEpochOp)
}

// setupCoordinationRefusal — координация ВХОДА setup/rotate (фикс-волна W10
// design F-3; с круга 11 ядро подключено и к RunRotate — setup_rotate.go,
// где bootstrap/ревизии нет, поэтому тексты отказа entry-agnostic: «вход
// setup/rotate … ДО первой мутации», C16 A12): bootstrap и ревизия
// (учётка/канал/ключ) мутируют роутер ДО choke'а
// runDeployStages — на setup-пути общего гейта не было вовсе. Дешёвые
// read-only пробы, вердикт ГРОМКИЙ только на ДОКАЗАННЫХ параллелях: живой
// reinstall.window и доказанный BUSY purge-lease. Политика транспорта —
// fail-open (асимметрия с purge/destroy сознательная, по опасности
// операции): setup/rotate — recovery-путь, он не сносит состояние, и кирпичить
// его flaky-чтением или мусорным штампом нельзя; протухший/битый штамп =
// громкий WARN-проход (окно не живое). PurgeLeaseBusy сам fail-open
// (прецедент там же).
func (r *Runner) setupCoordinationRefusal() error {
	if r.dry {
		return nil
	}
	if r.PurgeLeaseBusy() {
		r.failures++
		// C16 A12: тело гейта общее для входов setup и setup --rotate
		// (круг 11 подключил ядро к RunRotate, bootstrap/ревизии там нет) —
		// wording обобщён до «вход setup/rotate … ДО первой мутации», чтобы
		// ротация не видела чужой флоу.
		return fmt.Errorf("на роутере идёт kgate purge (lease /opt/var/run/kgate-purge.lock, живой pid) — вход setup/rotate отказан ДО первой мутации (две пары рук на одни файлы/ndm/passwd, зеркало гейтов purge/destroy): дождись окончания purge")
	}
	f := r.readReinstallWindowGate()
	if f.transportErr != nil {
		fmt.Printf("  %s штамп окна reinstall не прочитан (%v) — координационная проверка пропущена (fail-open: setup/rotate — recovery-путь и состояние не сносит, в отличие от fail-closed формы purgeWindowRefusal); параллельная операция недоказуема\n", r.warnMark(), f.transportErr)
		return nil
	}
	if f.absent {
		return nil
	}
	if f.class == WindowClassBroken {
		fmt.Printf("  %s на роутере НЕПАРСИРУЕМЫЙ штамп окна reinstall (%s) — трактуется как не-окно (setup/rotate — recovery-путь, fail-open; разбери штамп осознанно, журнал сторожа /opt/etc/kgate/survivor.log)\n", r.warnMark(), reinstallWindowStampPath)
		return nil
	}
	if f.age < ReinstallWindowTTL {
		r.failures++
		return fmt.Errorf("на роутере ЖИВОЕ окно reinstall (штамп %s, возраст %s из TTL %s%s) — окно владеет файлами стека и ndm, вход setup/rotate отказан ДО первой мутации (взаимное исключение setup/rotate↔reinstall, фикс-волна W10 design F-3 + круг 11 security P2-1, зеркало гейтов purge/destroy): дождись закрытия окна (вердикт гейта ≤10 мин) или поглощения штампа сторожем",
			reinstallWindowStampPath, f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class))
	}
	fmt.Printf("  %s на роутере ПРОТУХШИЙ штамп окна reinstall (возраст %s > TTL %s%s) — окно не живое, вход setup/rotate продолжается; если reinstall всё ещё идёт — останови его, сторож может поглотить штамп своим тиком\n",
		r.warnMark(), f.age.Round(time.Second), ReinstallWindowTTL, windowClassNote(f.class))
	return nil
}

// ---- CLI-поверхность: план / banner / confirm ----

// ReinstallPlan — полный план переустановки (печатается ВСЕГДА первым —
// и в dry-run, и перед подтверждением; прецедент PurgePlan).
func ReinstallPlan(c *model.Config) string {
	pins := c.ServerIP
	if pins == "" {
		pins = "—"
	}
	return fmt.Sprintf(`План ПЕРЕУСТАНОВКИ поколения стека на живом шлюзе %s (ADR-0005 P2, overlap-окно / swap-after-confirm):
Маршруты/пины ndm: data-driven множество kgate (server_ip %s + Resolved + 77.88.8.8).
Взаимное исключение: reinstall занимает lease-лок на ВСЮ операцию (зелёная фаза →
  закрытие окна); живой штамп окна reinstall (reinstall.window) отказывает и второй
  reinstall, и purge, и deploy/setup (setup делегирует то же тело деплоя —
  тот же choke, стадии apply/rollback ядром), и destroy,
  и локальный kgate routes rollback (5C design P2-2 / quality P10); живой штамп
  деплоя (deploy.epoch, TTL 4.5 мин)
  отказывает reinstall — две пары рук на одни файлы/ndm запрещены (каскад A1 #2,
  фикс-волна 4A design P2-1).

ЗЕЛЁНАЯ ФАЗА (до окна, ноль разрушений):
  - read-only пробы: живой стек, версии, место в /tmp и /opt;
  - MustReuse CA: комплект сертов роутера читается ДО любых удалений;
    расхождение/отсутствие = отказ; генерация сертов на этом пути НЕВОЗМОЖНА
    (certs.Ensure не вызывается — вето архкома);
  - бэкап-тар ПЕРСИСТЕНТНЫЙ (P4: /opt/etc/kgate-backup — переживает ребут,
    digest-пин, %s) + NVRAM-снапшот в /tmp;
  - staging payload нового поколения в /tmp (файлы); ndm-commands.sh —
    на диск КАК ФАЙЛ, исполнение ТОЛЬКО в окне (zero-delta ndm на живом шлюзе).

ОКНО ПЕРЕКЛЮЧЕНИЯ (цель ≤60с; полный вердикт гейта ≤10мин — числа приёмки
ADR-0005 фиксируются как ИЗМЕРЕННЫЕ величины, факт печатается в отчёте):
  1. штампы окна: deploy.epoch (супервизор молчит) + reinstall.window (survivor P3);
  2. ndm-дельты поколения (идемпотентный прогон staged ndm-commands.sh);
  3. стоп стека (verified dead) → swap (blue в /tmp aside, green на диск) → старт;
  4. гейт автогейта 1.19.4: proxy0 up + egress жив + оси OSC (dns-in/ndnproxy/ndm/биндинги);
  5. green подтверждён → system configuration save (switch ndm на green) → снос
     blue-aside (каскад A1 #6: save ДО сноса — при провале save материал отката цел);
  6. client-kit по :222 до закрытия окна (серты переиспользуются — комплект остаётся валидным).

СЛОМАННАЯ ЗАМЕНА (гейт красный): blue восстанавливается из aside и верифицируется,
  честный fail-loud, снос НЕ выполняется. Watchdog потерянного окна — P3 (survivor).

НЕ ТРОГАЕТСЯ: sing-box config.json и kgate.yaml (конфиг — не поколение), серты
(MustReuse), kernel/iptables, владельческие authorized_keys, firmware ssh :22 /
Entware dropbear :222 (путь управления не рвётся ни одной фазой).
`, c.Host, pins, BackupRetentionPolicyText)
}

// ReinstallOutageBannerLines — строки banner громкого предупреждения confirm-пути
// reinstall (сеам в духе PurgeOutageBannerLines, волна D P2 контракта ADR-0005).
// Печатается internal/deployer (reinstallConfirmGate/stages.go) ВСЕГДА, включая --yes, ДО решения
// гейта. Информационный: решение гейта, flow и rc не меняет (liveness-гейт:
// recovery-путь операции не блокируется). Содержание честно для reinstall:
// окно = переключение (цель ≤60с), blue жив до подтверждённого green, CA
// переиспользуется, путь возврата = blue aside/rollback-гейт + тар.
func ReinstallOutageBannerLines() []string {
	border := strings.Repeat("=", 88)
	return []string{
		border,
		"ВНИМАНИЕ: reinstall переключает поколение стека на живом шлюзе (ADR-0005 P2;",
		"печатается всегда, включая --yes).",
		"ОКНО = ПЕРЕКЛЮЧЕНИЕ: стоп стека → swap файлов → старт замены → гейт. Цель ≤60с",
		"  (фактическое измерение печатается в отчёте прогона); полный вердикт гейта ≤10мин,",
		"  худший случай операции ≤15мин — числа приёмки ADR-0005, измеряются lab/полем.",
		"BLUE ЖИВ ДО ПОДТВЕРЖДЁННОГО GREEN: прежнее поколение работает до подтверждённого",
		"  подъёма замены; гейт красный → blue восстанавливается из aside автоматически,",
		"  снос НЕ выполняется (zero-teardown). Watchdog потерянного окна — P3 (survivor).",
		"CA ПЕРЕИСПОЛЬЗУЕТСЯ (MustReuse): генерации сертов нет — клиентские комплекты",
		"  остаются валидными; client-kit по :222 освежается до закрытия окна.",
		"ПУТЬ ВОЗВРАТА: blue-aside в /tmp + NVRAM-снапшот в /tmp (tmpfs: при затянутом",
		"  окне перенеси на клиент — scp по :222) + бэкап-тар ПЕРСИСТЕНТНЫЙ",
		"  (/opt/etc/kgate-backup — переживает ребут; digest-пин в backup.state —",
		"  restore только после digest-чека; " + BackupRetentionPolicyText + "); путь управления",
		"  (:22/:222) не рвётся ни одной фазой.",
		border,
	}
}

// ReinstallConfirm — гейт подтверждения reinstall (зеркало PurgeConfirm).
// Без TTY и без --yes = отказ (скриптовая инвокация обязана передать --yes явно).
func ReinstallConfirm(stdinTTY bool, in io.Reader) (bool, error) {
	if !stdinTTY {
		return false, errors.New("stdin — не терминал: подтверждение reinstall невозможно; для скриптов добавь --yes")
	}
	fmt.Print("\nПЕРЕУСТАНОВКА поколения стека на живом шлюзе (именованное окно переключения; ADR-0005 P2). Введи y для продолжения: ")
	answer, _ := io.ReadAll(io.LimitReader(in, 128))
	s := strings.ToLower(strings.TrimSpace(string(answer)))
	if s != "y" && s != "yes" && s != "д" && s != "да" {
		fmt.Println("отменено — ничего не изменено")
		return false, nil
	}
	return true, nil
}

// ---- опции / план прогона ----

// ReinstallOptions — сеамы гейта (прод-замыкания internal/deployer/deployer.go, моки тестов).
// daemonUp/waitUp/probe ОБЯЗАТЕЛЬНЫ (nil = отказ ДО действий — тихий пропуск
// гейта недопустим по построению; прецедент ApplyConfigWithGate). Сеам осей
// OSC заводится вызывающим ДО Reinstall через Runner.SetOscAxesFn (тот же
// стиль, что у deploy — oscAxesFn нужен OscPreSnapshot уже в зелёной фазе).
type ReinstallOptions struct {
	// Yes — CLI --yes (скриптовый режим): осциллирует только строгость OSC
	// pre-HS (--yes = осознанный эскейп «защита ослаблена», TL §8.4).
	Yes bool
	// DaemonUp — одноразовая проба mTLS API демона (client.PingDaemon).
	DaemonUp func() bool
	// WaitUp — консультация подъёма через API (client.WaitProxyUp); НЕдоступность
	// API вердиктом не является — решают ssh/egress-пробы гейта.
	WaitUp func() bool
	// Probe — egress-проба через роутерный socks5 (client.FetchExitIP).
	Probe func() bool
}

// reinstallPlan — материальное состояние прогона между фазами.
type reinstallPlan struct {
	ts         int64
	serverIP   string
	stagingTgz string
	stagingDir string
	blueDir    string
	backupLine string // строка PURGE_BACKUP=… (путь+размер) или «нечего бэкапить»
	snapPath   string // NVRAM-снапшот (persistPurgeSnapshot)
	// таймстемпы фаз для отчёта (числа приёмки ADR-0005 — измеренные величины)
	tEntry  time.Time
	tWindow time.Time // взвод штампов
	tStop   time.Time // стоп подтверждён (начало фактического разрыва туннеля)
	tStart  time.Time // старт green подтверждён
	// tCoreGreen — момент, когда ядро гейта (proxy0 up + egress жив) дало
	// зелёное решение, ДО осей OSC и автотоггла (волна 3B design P3-2:
	// цель ≤60с ADR-0005 измерима только на этом отрезке; вердикт гейта
	// целиком включает waitUp/оси и до ≤10мин — отдельное число).
	// Нулевой = ядро не зелёное (гейт красный — отчёт не печатается).
	tCoreGreen time.Time
	tGate      time.Time // вердикт гейта (окончательный, с осями)
}

// ReinstallGateFailure — вердикт reinstall «замена не подтверждена»: blue
// восстановлен и верифицирован, поколение НЕ обновлено, снос НЕ выполнялся.
// errors.As-различим в CLI — рендерит громкий итоговый блок.
type ReinstallGateFailure struct{ Err error }

func (e *ReinstallGateFailure) Error() string { return e.Err.Error() }
func (e *ReinstallGateFailure) Unwrap() error { return e.Err }

// stepFailureOrTimeout — завернуть nil-ошибку ndmStep (провал rc скрипта,
// сигнализированный счётчиком failures) в явную ошибку для %w-обёртки.
func stepFailureOrTimeout(err error) error {
	if err != nil {
		return err
	}
	return errors.New("шаг ndm провален (rc/маркер — см. красные строки выше)")
}

// ---- оркестрация ----

// Reinstall — вход `kgate reinstall` (ADR-0005 P2).
func (r *Runner) Reinstall(o ReinstallOptions) error {
	if o.DaemonUp == nil || o.WaitUp == nil || o.Probe == nil {
		return errors.New("reinstall: сеамы daemonUp/waitUp/probe не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	if r.dry {
		return errors.New("reinstall: dry-run не исполняется (конвенция deploy: dry не связывается с роутером); план — kgate reinstall --dry-run")
	}
	// дешёвые гейты первыми (CR-079): локальный payload-чек до любого ssh
	if reinstallPayloadCheck() {
		return errors.New("reinstall: встроенный payload — заглушка; релизный бинарь не несёт стек. Собери локально: make payload, затем повтори kgate reinstall")
	}

	// g2 (переехало из зелёной фазы, каскад A1 #2): взаимное исключение
	// ОБОИМИ сторонами. Раньше reinstall только ПРОВЕРЯЛ lease purge, сам не
	// ставя его — два параллельных reinstall не исключались. Теперь: (а)
	// busy-проба с честным сообщением (purge ИЛИ другой reinstall); (б)
	// durable-гейт штампа окна (reinstall.window живёт в /opt между командами
	// — закрывает то, чего lease межкомандно не доказывает: pid лока умирает
	// вместе с ssh-командой); (в) reinstall ЗАНИМАЕТ lease (по образцу
	// purge-лока, те же скрипты) на всю операцию — зелёная фаза → clear-on-done.
	if r.PurgeLeaseBusy() {
		r.failures++
		return errors.New("на роутере идёт kgate purge или другой reinstall (lease /opt/var/run/kgate-purge.lock, живой pid) — reinstall запрещён (две пары рук на одни файлы/ndm); дождись окончания операции")
	}
	if err := r.ReinstallWindowRefusal(); err != nil {
		return err
	}
	// фикс-волна 4A design P2-1 б: симметрия гейтов — живой deploy.epoch
	// (окно деплоя/мутирующего круга демона, TTL 270 с, strict-разбор как
	// operationWindowOwns) отказывает reinstall до захвата lease.
	if err := r.DeployEpochRefusal(); err != nil {
		return err
	}
	lockOut, lerr := r.ssh.run(purgeLeaseAcquireScript())
	if lerr != nil || !strings.Contains(lockOut, "LOCK:ACQUIRED") {
		r.failures++
		return fmt.Errorf("reinstall: lease не захвачен (%s, %v) — на роутере идёт purge или другой reinstall; дождись окончания (stale-лок берётся takeover по мёртвому pid, прецедент purge)", strings.TrimSpace(firstLine(lockOut)), lerr)
	}
	fmt.Printf("  %s lease занят (reinstall владеет взаимным исключением до закрытия окна)\n", r.mark(true))
	defer func() {
		if _, err := r.ssh.run(purgeLeaseReleaseScript()); err != nil {
			fmt.Printf("  %s release lease reinstall не удался (%v) — /opt/var/run/kgate-purge.lock остался; следующий прогон сделает takeover по мёртвому pid\n", r.warnMark(), err)
		}
	}()

	plan, err := r.reinstallGreenPhase(o)
	if err != nil {
		return err
	}
	return r.reinstallWindowPhase(plan, o)
}

// reinstallGreenPhase — зелёная фаза (до окна, ноль разрушений): пробы →
// MustReuse CA → OSC pre-HS → состояние+NVRAM-снапшот (P1 helpers) → бэкап-тар
// (P1) → staging payload + ndm-commands.sh НА ДИСК КАК ФАЙЛ. Любой провал =
// честный abort ДО окна (роутер не тронут).
func (r *Runner) reinstallGreenPhase(o ReinstallOptions) (*reinstallPlan, error) {
	ts := time.Now().Unix()
	plan := &reinstallPlan{
		ts: ts, stagingTgz: reinstallStagingTgz(ts), stagingDir: reinstallStagingDir(ts),
		blueDir: reinstallBlueDir(ts), tEntry: time.Now(),
	}

	// g1: платформа (зеркало purge фаза 0a — rm /opt/* на OpenWrt идёт мимо симлинков)
	out := r.step("детект платформы (OpenWrt → честный отказ)", `[ -f /etc/openwrt_release ] && echo openwrt || echo non-openwrt`)
	if !platformDetectKnown(out) {
		r.failures++
		return nil, fmt.Errorf("reinstall: не удалось определить платформу роутера: %q — reinstall отменён (пустой/непарсируемый вывод = сбой транспорта)", strings.TrimSpace(out))
	}
	if platformIsOpenWrt(out) {
		r.failures++
		return nil, errors.New("reinstall на OpenWrt НЕ поддержан (reinstall описан под Keenetic/Entware — инвентарь, ndm и init-скрипты Entware)")
	}

	// g2 (lease/штамп-гейты взаимного исключения) переехал в Reinstall —
	// lease обязан жить от взвода до clear-on-done ВСЕЙ операции, а не до
	// конца зелёной фазы (каскад A1 #2).

	// g3: read-only пробы живого шлюза (стек/версии/место)
	out = r.step("пробы живого шлюза (стек/версии/место — read-only)", reinstallProbeScript())
	stripped := strings.TrimSpace(policyStrip(out))
	if !strings.Contains(stripped, "KGATE_STACK=up") {
		r.failures++
		return nil, errors.New("reinstall: живой стек не подтверждён (KGATE_STACK!=up) — reinstall предназначен для ЖИВОГО шлюза (blue обязан работать до подтверждённого green); на мёртвом стеке это работа kgate deploy")
	}
	fmt.Printf("  %s стек жив (версии: %s)\n", r.mark(true), reinstallProbeVersions(stripped))
	if warn := reinstallDiskWarn(stripped, len(Payload)); warn != "" {
		fmt.Printf("  %s %s\n", r.warnMark(), warn)
	}

	// g4: MustReuse CA (ДО любых удалений/записей; вето «молчаливая генерация»;
	// счётчик failures красится внутри preflight на месте диагностики)
	certDir := filepath.Dir(r.c.API.CA)
	if err := r.reinstallCAPreflight(certDir); err != nil {
		return nil, err
	}

	// g5: база egress + OSC pre-HS (до первой мутации — осям гейта; OSC-1)
	r.SetOscPreAlive(o.Probe())
	if err := r.OscPreSnapshot(r.c, o.Yes); err != nil {
		return nil, err
	}

	// g6: состояние + NVRAM-снапшот (РЕЮЗ helpers P1 purge.go: collectPurgeState
	// читает ВСЕ data-driven источники ДО мутаций, persistPurgeSnapshot пишет
	// running-config/routes в /tmp 0600)
	st, serr := r.collectPurgeState()
	if serr != nil {
		r.failures++
		return nil, fmt.Errorf("reinstall: инвентарное чтение состояния не удалось (%v) — окно не открывается на неизвестных данных", serr)
	}
	r.persistPurgeSnapshot(st)
	plan.snapPath = st.snapPath
	plan.serverIP = st.serverIP

	// g7: бэкап-тар (РЕЮЗ sharedBackupScript — тот же инвентарь, umask 077,
	// integrity-чек tar -tzf; P4: персистентный каталог /opt/etc/kgate-backup
	// с digest-пином в root-only стейт — тар переживает ребут, restore только
	// после digest-чека; провал = abort до окна, fail-loud)
	fmt.Println("→ reinstall зелёная фаза: бэкап (до окна и разрушений; персистентный каталог)")
	bkOut, bkErr := r.ssh.run(sharedBackupScript())
	bkLine := ""
	for _, l := range strings.Split(bkOut, "\n") {
		if strings.HasPrefix(l, "PURGE_BACKUP=") {
			bkLine = strings.TrimSpace(l)
		}
	}
	if bkErr != nil || strings.Contains(bkOut, "PURGE_BACKUP=FAILED") || strings.Contains(bkOut, "PURGE_BACKUP=EMPTY") || strings.Contains(bkOut, "PURGE_BACKUP=INTEGRITY") {
		r.failures++
		fmt.Printf("  %s бэкап не создан (%v): %s — reinstall ОТМЕНЕН до окна (без тара разрушения не начинаются; туннель ещё жив)\n", r.mark(false), bkErr, strings.TrimSpace(bkOut))
		return nil, errors.New("reinstall: бэкап не создан — окно не открывается")
	}
	plan.backupLine = bkLine
	fmt.Printf("  %s %s\n", r.mark(true), bkLine)

	// g8: staging payload нового поколения в /tmp (файлы, не исполнение)
	if err := r.uploadErr(Payload, `cat > `+plan.stagingTgz, "staging: payload нового поколения в /tmp (файл)"); err != nil {
		return nil, fmt.Errorf("reinstall: payload не застейджен — окно отменено: %w", err)
	}
	out = r.step("staging payload в /tmp (kgate/sing-box/ndm-commands.sh/S99kgate/rulesets)", reinstallStageScript(plan.stagingTgz, plan.stagingDir))
	if !strings.Contains(policyStrip(out), "staged:") {
		r.failures++
		return nil, fmt.Errorf("reinstall: staging не верифицирован на диске (%q) — окно отменено (fail-loud)", strings.TrimSpace(firstLine(out)))
	}
	// ЖЁСТКИЙ ПИН zero-delta: ndm-commands.sh записан на диск КАК ФАЙЛ;
	// исполнение — ТОЛЬКО в окне (зелёная фаза не исполняет ни одного ndm-верба).
	fmt.Printf("  %s ndm-commands.sh записан на диск КАК ФАЙЛ (%s/ndm-commands.sh) — исполнение только в окне (zero-delta ndm зелёной фазы)\n", r.mark(true), plan.stagingDir)
	return plan, nil
}

// reinstallWindowPhase — окно переключения: штампы → ndm-дельты → стоп →
// swap → старт → гейт → [green] снос blue + save + client-kit | [red] возврат
// blue + честный fail-loud.
func (r *Runner) reinstallWindowPhase(plan *reinstallPlan, o ReinstallOptions) error {
	plan.tWindow = time.Now()
	fmt.Println("→ reinstall ОКНО ПЕРЕКЛЮЧЕНИЯ (blue жив до подтверждённого green)")

	// w0: штампы окна — ДО первой shared-state мутации (инвариант survivor).
	// deploy.epoch: семантика супервизора (переворот intent не при чём —
	// окно рестарта выглядит как «внешнее выключение», поле 2026-11-11);
	// reinstall.window: семантика survivor (P3), state = данные.
	if err := r.stepErr("deploy-маркер: супервизор/автообновление молчат ≤4.5 мин (deploy.epoch)", deployEpochScript); err != nil {
		return fmt.Errorf("reinstall: deploy-маркер не записан — окно отменено ДО мутаций (без маркера демон может вмешаться в окно): %w", err)
	}
	r.deployEpochStamped = true
	defer r.ClearDeployEpoch()
	if err := reinstallArmWindowStampFn(r, reinstallWindowOpenedFn(), plan.blueDir); err != nil {
		return fmt.Errorf("reinstall: штамп окна %s не записан — окно отменено ДО мутаций (взвод до первой shared-state мутации — инвариант survivor): %w", reinstallWindowStampPath, err)
	}
	defer func() {
		if cerr := reinstallClearWindowStampFn(r); cerr != nil {
			fmt.Printf("  %s снятие штампа окна не удалось (%v) — TTL (код survivor P3) — crash-fallback: окно погаснет само\n", r.warnMark(), cerr)
		} else {
			fmt.Printf("  %s штамп окна снят (окно закрыто — вердикт получен)\n", r.mark(true))
		}
	}()

	// w1: ndm-дельты — ЕДИНСТВЕННОЕ ndm-исполнение операции (zero-delta пин:
	// зелёная фаза ndm не трогала; здесь идемпотентный прогон staged-скрипта,
	// прецедент NDM-стадии deploy). Свершилось ДО свопа файлов — на живом blue
	// present-locked вербы no-op, реальные дельты готовят ndm к green.
	// ВНИМАНИЕ: ndmStep возвращает ошибку ТОЛЬКО по watchdog-таймауту; провал
	// rc скрипта сигнализируется счётчиком failures (семантика Runner.step) —
	// окно обязано закрываться по ОБОИМ сигналам (fail-closed до свопа).
	before := r.failures
	if _, err := r.ndmStep("ndm-дельты поколения (staged ndm-commands.sh, идемпотентный прогон — только в окне)",
		fmt.Sprintf(`{ test -f %s/ndm-commands.sh || { echo "staged ndm-commands.sh missing — staging бит"; exit 1; }; KGATE_SERVER_IP=%q sh %s/ndm-commands.sh 2>&1; }`, plan.stagingDir, plan.serverIP, plan.stagingDir), ndmScriptBudget); err != nil || r.failures > before {
		return fmt.Errorf("reinstall: ndm-дельты не пройдены — окно закрыто ДО свопа, blue файлы не тронуты (zero-swap): %w", stepFailureOrTimeout(err))
	}
	// presence-проба Proxy0 (зеркало NDM; fallback-режим легитимен — решает гейт)
	before = r.failures
	probeOut, perr := r.ndmStep("проба интерфейса Proxy0 (после ndm-дельт)", `ndmc -c "show interface Proxy0"`, ndmProbeBudget)
	if perr != nil || r.failures > before {
		return fmt.Errorf("reinstall: проба Proxy0 после ndm-дельт не выполнилась — окно закрыто ДО свопа, blue файлы не тронуты: %w", stepFailureOrTimeout(perr))
	}
	if proxy0Missing(probeOut) {
		fmt.Printf("  %s PROXY0-MISSING: компонент ndm «Клиент прокси» не докачался — fallback-режим легитимен; вердикт останется за egress-пробами гейта\n", r.warnMark())
	}

	// w2: стоп стека (verified dead — зеркало purgeStopStackScript: pidof-
	// механика смерти, kill по kgate-скоупу путей). Это НАЧАЛО именованного
	// окна недоступности туннеля.
	if err := r.stepErr("стоп стека (verified dead) — окно переключения открыто", reinstallStopScript()); err != nil {
		return fmt.Errorf("reinstall: стоп стека не подтверждён — swap отменён, blue файлы целы (fail-closed на полумёртвом стеке): %w", err)
	}
	plan.tStop = time.Now()

	// w3: swap (stage-in): blue целиком в aside (/tmp) → green на диск через
	// .new+mv (атомарность в каталоге, прецедент rotate/passwd) → байт-верификация
	if err := r.stepErr(fmt.Sprintf("swap: blue → %s (aside), green на диск (.new+mv, байт-verify)", filepath.Base(plan.blueDir)), reinstallSwapScript(plan.stagingDir, plan.blueDir)); err != nil {
		r.reinstallRestoreBlue(plan, "swap не завершился")
		return fmt.Errorf("reinstall: swap не завершился — blue восстановлен (см. строки restore выше): %w", err)
	}

	// w4: старт green
	if err := r.stepErr("старт green (S99 start + poll status)", reinstallStartScript()); err != nil {
		r.reinstallRestoreBlue(plan, "green не стартовал")
		return fmt.Errorf("reinstall: green не стартовал — blue восстановлен (см. строки restore выше): %w", err)
	}
	plan.tStart = time.Now()

	// w5: гейт (реюз автогейта 1.19.4: proxy0+egress+оси). Красный = полный
	// file-level возврат blue (частичный конфиг-откат OscPostGateVerdict НЕ
	// реюзнится — config.json reinstall не менял; см. шапку).
	green, why := r.reinstallGate(o, plan)
	plan.tGate = time.Now()
	if !green {
		r.reinstallRestoreBlue(plan, why)
		return &ReinstallGateFailure{fmt.Errorf("reinstall: замена НЕ подтверждена (%s) — blue восстановлен из aside и верифицирован, поколение НЕ обновлено, снос НЕ выполнялся (zero-teardown; P2-гарантия авто-возврата при живом канале; watchdog потерянного окна — P3/survivor); бэкап %s; диагностика: kgate status, kgate verify, kgate logs", why, plan.backupLine)}
	}

	// w6: switch ndm на green — save ТОЛЬКО после подтверждённого green
	// (дельты ndm фиксируются во flash, когда замена доказана; зеркало хвоста
	// NDM-стадии deploy: save → intent=up с громким предупреждением переворота).
	// Детект провала — по обоим сигналам ndmStep (watchdog-ошибка ИЛИ failures),
	// как в w1. ПОРЯДОК (каскад A1 #6): save ИДЁТ ДО сноса blue-aside —
	// провал save после сноса оставлял бы green с незафиксированными дельтами
	// БЕЗ материала отката; теперь aside цел, пока дельты не зафиксированы.
	before = r.failures
	if _, err := r.ndmStep("system configuration save (switch ndm на green; дельты фиксируются после подтверждённого green)", reinstallNdmSaveScript(), ndmSaveBudget); err != nil || r.failures > before {
		return fmt.Errorf("reinstall: save ndm не подтвердился — green работает, но ndm-дельты НЕ зафиксированы во flash (ребут воскресит pre-дельты); blue-aside %s СОХРАНЁН — материал отката на месте (откат вручную: стоп → файлы из aside на места → старт; или повтори save: ndmc -c \"system configuration save\"): %w", plan.blueDir, stepFailureOrTimeout(err))
	}

	// w7: СНОС blue — ТОЛЬКО после подтверждённого подъёма замены (формула)
	// И зафиксированных save-дельт (каскад A1 #6: снос — последний акт окна).
	if err := r.stepErr("снос blue-aside (замена подтверждена гейтом, дельты зафиксированы save)", reinstallTeardownScript(plan.blueDir, plan.stagingDir, plan.stagingTgz)); err != nil {
		return fmt.Errorf("reinstall: green подтверждён и работает, но снос blue-aside не подтвердился — снеси руками: rm -rf %s %s %s (fail-loud на недоказанной уборке)", plan.blueDir, plan.stagingDir, plan.stagingTgz)
	}

	// w8: client-kit pull по :222 до закрытия окна (MustReuse: комплект
	// оператора уже валиден — пулл = освежение без ручного scp)
	if err := reinstallPullClientKitFn(r); err != nil {
		fmt.Printf("  %s client-kit по :222 не вытянут (%v) — серты переиспользованы, клиентский комплект валиден; свежая копия при желании: scp -P %d роутер:/opt/etc/kgate/{ca.crt,client.crt,client.key} ~/.kgate/\n", r.warnMark(), err, r.c.SSHPort)
	}

	r.reinstallReport(plan)
	return nil
}

// reinstallGate — вердикт замены: реюз механики автогейта 1.19.4 (waitUp-
// консультация → gateAttempt [proxy0 PTY + egress-стрик] → оси OSC через
// waitOscAxesAPI/oscGateAxes → ОДИН автотоггл-ретрай). Красный = (false, why).
// В зелёных ветках пишет plan.tCoreGreen — таймстемп ядра вердикта (proxy0 up
// + egress жив), ДО осей/автотоггла: волна 3B design P3-2, отчёт печатает
// измеренный «switch→green» (стоп→ядро-зелёное) — только он сопоставим с
// целью ≤60с ADR-0005, вердикт гейта целиком (tGate−tStart, до ≤10мин) — нет.
// OscPostGateVerdict сознательно НЕ вызывается (частичный конфиг-откат deploy —
// чужая семантика для file-level свопа; см. шапку).
func (r *Runner) reinstallGate(o ReinstallOptions, plan *reinstallPlan) (bool, string) {
	fmt.Println("→ reinstall-гейт: жду демона и подъём туннеля (proxy0 up + egress жив + оси)")
	raised := o.WaitUp()
	if !raised {
		fmt.Printf("  %s демон не подтвердил подъём за %v (API недоступен или движок не поднялся) — решают пробы гейта\n", r.warnMark(), GateWaitUpTimeout)
	}
	first := r.gateAttempt(o.Probe)
	if first.pass {
		plan.tCoreGreen = time.Now()
		if ax, why := r.reinstallAxes(o); !ax {
			return false, why
		}
		if first.state == "unknown" {
			fmt.Printf("  %s reinstall-гейт ПРОЙДЕН по финальной сверке с egress: чтение Proxy0 недостоверно (класс %s) — класс ndm-PTY-флака, зафиксирован в вердикте\n", r.warnMark(), first.quality)
		}
		fmt.Println("  ✓ reinstall-гейт пройден: proxy0 up, egress жив — green подтверждён")
		return true, ""
	}
	// ОДИН автотоггл-ретрай (тот же слой, что у deploy/rollback: ровно то
	// действие, которое в поле делали руками — шторм toggles недопустим)
	fmt.Printf("  %s reinstall-гейт: туннель не подтверждён — авто-toggle on (ретрай 1/1)\n", r.warnMark())
	if err := r.gateToggleOn(); err != nil {
		return false, fmt.Sprintf("автотоггл не удался (%v)", err)
	}
	second := r.gateAttempt(o.Probe)
	if second.pass {
		plan.tCoreGreen = time.Now() // ядро зелёное после автотоггла — тоже «switch→green»
		if ax, why := r.reinstallAxes(o); !ax {
			return false, why
		}
		if second.state == "unknown" {
			fmt.Printf("  %s reinstall-гейт пройден после авто-toggle по сверке с egress: чтение Proxy0 по-прежнему недостоверно (класс %s)\n", r.warnMark(), second.quality)
		} else {
			fmt.Println("  ✓ reinstall-гейт пройден после авто-toggle (ретрай 1/1): proxy0 up, egress жив")
		}
		return true, ""
	}
	if first.state == "down" || second.state == "down" {
		return false, "proxy0 прочитан down (класс чтения ok), egress мёртв и после автотоггла"
	}
	return false, fmt.Sprintf("состояние Proxy0 не прочитано достоверно (класс %s после %d свежих PTY-сессий) И egress мёртв после автотоггла — неубедительное чтение, вероятен флаг ndm-PTY", second.quality, second.attempts)
}

// reinstallAxes — оси OSC вердикта замены (реюз waitOscAxesAPI/oscGateAxes —
// полный круг 1.19.4: API-first ступени, settling, per-axis вердикт). HS не
// снят (--yes-эскейп) или сеам осей не подан — решают proxy0+egress (семантика
// deploy-гейта). Оси красные/не выполненные = красный вердикт (fail-closed,
// зеркало oscAxesNotReadyVerdict) — консервативный возврат blue.
func (r *Runner) reinstallAxes(o ReinstallOptions) (bool, string) {
	if !r.osc.taken {
		fmt.Printf("  %s osc: оси PV пропущены — HS не снят (--yes-эскейп, защита ослаблена); решают proxy0+egress\n", r.warnMark())
		return true, ""
	}
	if r.oscAxesFn == nil {
		fmt.Printf("  %s osc: сеам осей не подан — dns-in/ndnproxy/ndm/биндинги не проверены, решают proxy0+egress\n", r.warnMark())
		return true, ""
	}
	r.restampDeployEpoch() // хвост осей длиннее остатка TTL 270s (F5, зеркало deploy)
	if !r.waitOscAxesAPI(o.DaemonUp) {
		return false, "API демона не ожил за оба бюджета API-first пробы — оси не выполнялись (fail-closed, зеркало oscAxesNotReadyVerdict deploy)"
	}
	ok, res := r.oscGateAxes()
	if ok {
		r.markOSCGreen(res)
		return true, ""
	}
	return false, "оси OSC красные (dns-in/ndnproxy/биндинги/ndm) при живом туннеле — консервативный полный возврат blue (config.json не менялся, частичный конфиг-откат deploy неприменим)"
}

// reinstallRestoreBlue — авто-возврат blue из aside (P2-гарантия при живом
// канале): стоп → restore (.new+mv, байт-verify против aside) → старт →
// verify (стек жив + Proxy0 в running-config). СНОС НЕ ВЫПОЛНЯЕТСЯ никогда.
// Провал restore = громкий fail-loud с ручным рецептом (aside + тар).
func (r *Runner) reinstallRestoreBlue(plan *reinstallPlan, why string) {
	fmt.Printf("  %s reinstall: замена не подтверждена (%s) — авто-возврат blue из %s (снос НЕ выполняется)\n", r.warnMark(), why, filepath.Base(plan.blueDir))
	if err := r.stepErr("авто-возврат: стоп (verified dead)", reinstallStopScript()); err != nil {
		fmt.Printf("  %s ВОЗВРАТ ПОД УГРОЗОЙ: стоп перед restore не подтвердился (%v) — восстанови blue руками: файлы в %s (каждый на своё место), бэкап %s\n", r.mark(false), err, plan.blueDir, plan.backupLine)
		return
	}
	if err := r.stepErr("авто-возврат: restore blue (.new+mv, байт-verify против aside)", reinstallRestoreScript(plan.blueDir)); err != nil {
		fmt.Printf("  %s ВОЗВРАТ НЕ ПОДТВЕРЖДЁН: restore не завершился (%v) — стек стоит; восстанови blue руками из %s (каждый файл на своё место из пар live→имя), бэкап %s; путь управления :22/:222 жив\n", r.mark(false), err, plan.blueDir, plan.backupLine)
		return
	}
	if err := r.stepErr("авто-возврат: старт blue (S99 start + poll status)", reinstallStartScript()); err != nil {
		fmt.Printf("  %s blue возвращён НА ДИСК, но рестарт НЕ подтверждён (%v) — супервизор демона поднимет движок сам; проверь kgate status; бэкап %s\n", r.warnMark(), err, plan.backupLine)
		return
	}
	// verify blue: стек жив (read-only) + Proxy0 в running-config (pty) —
	// честное доказательство «blue цел» без полного автогейта (туннель blue
	// не менялся; полный гейт вернётся следующим осознанным прогоном)
	stackOut, err := r.ssh.run(gateStackProbeScript)
	proxy0Out, pok := r.readState(`ndmc -c "show interface Proxy0"`)
	switch {
	case err != nil || !strings.Contains(policyStrip(stackOut), "KGATE_STACK=up"):
		fmt.Printf("  %s blue возвращён, но стек не читается живым (%v) — проверь kgate status; бэкап %s\n", r.warnMark(), err, plan.backupLine)
	case !pok || proxy0Missing(proxy0Out):
		fmt.Printf("  %s blue возвращён и стартовал, но Proxy0 в running-config не читается/present-отсутствует — проверь ndmc (fallback-режим легитимен); бэкап %s\n", r.warnMark(), plan.backupLine)
	default:
		fmt.Printf("  %s blue восстановлен и верифицирован: стек жив, Proxy0 в running-config; поколение НЕ обновлено\n", r.mark(true))
	}
	// staging-мусор нового поколения не нужен (воспроизводим из payload) —
	// aside НЕ сносится (zero-teardown: extra-копии blue остаются оператору до ребута)
	_, _ = r.ssh.run(`rm -rf ` + plan.stagingDir + ` ` + plan.stagingTgz)
}

// reinstallReport — финальный отчёт с ИЗМЕРЕННЫМИ таймстемпами фаз (числа
// приёмки ADR-0005 ≤60с/≤10мин/≤15мин фиксируются как измеренные величины
// lab/полевого прогона; этот вывод — факт конкретного прогона).
func (r *Runner) reinstallReport(plan *reinstallPlan) {
	green := plan.tWindow.Sub(plan.tEntry).Round(100 * time.Millisecond)
	switchD := plan.tStart.Sub(plan.tStop).Round(100 * time.Millisecond)
	gateD := plan.tGate.Sub(plan.tStart).Round(100 * time.Millisecond)
	window := plan.tGate.Sub(plan.tWindow).Round(100 * time.Millisecond)
	total := time.Since(plan.tEntry).Round(100 * time.Millisecond)
	fmt.Println("→ reinstall: отчёт (числа — ИЗМЕРЕННЫЕ этого прогона; бюджеты приёмки ADR-0005 ≤60с переключение / ≤10мин полный вердикт / ≤15мин всего уточняются стадией lab/поля)")
	fmt.Printf("  зелёная фаза (пробы/бэкап/staging, ноль разрушений): %v\n", green)
	fmt.Printf("  окно: переключение стоп→старт %v; вердикт гейта %v; окно до вердикта %v; всего %v\n", switchD, gateD, window, total)
	// волна 3B design P3-2: сопоставимое с целью ≤60с число — стоп→зелёное
	// ядро гейта (proxy0 up + egress жив), без waitUp/осей (те — в вердикте
	// гейта ≤10мин). Печатается только когда ядро реально зелёное.
	if !plan.tCoreGreen.IsZero() {
		fmt.Printf("  switch→green (стоп → proxy0 up + egress жив, ядро без осей): %v — цель ADR-0005 ≤60с\n", plan.tCoreGreen.Sub(plan.tStop).Round(100*time.Millisecond))
	}
	fmt.Printf("  бэкап: %s (персистентный — переживает ребут; %s); NVRAM-снапшот: %s (tmpfs — перенеси на клиент, если нужен дольше ребута)\n", plan.backupLine, BackupRetentionPolicyText, plan.snapPath)
	fmt.Println("  поколение обновлено: blue снесён ТОЛЬКО после подтверждённого гейтом green; CA переиспользован (MustReuse); штампы окна сняты")
}

// ---- скрипты фаз ----

// reinstallProbeScript — read-only пробы зелёной фазы: живой стек (тот же
// маркер, что gateStackProbeScript), версии, место (df -k /tmp /opt).
// волна 3B quality P3-3: echo UPTIME= вырезан — поле печаталось, но не
// потреблялось НИКЕМ (мёртвый вывод), а uptime роутера из /proc/uptime —
// не возраст стека (S99kgate переживает ребут, kgate может быть перезапущен
// внутри апа); печатать его в «возрасте стека» = ложная метрика. Форму
// скрипта пинит TestReinstall_ProbeScriptShape (маркеры + отсутствие
// мёртвых полей).
func reinstallProbeScript() string {
	return `echo "` + reinstallPhaseMarker + `probe"
if [ -f /opt/etc/sing-box/config.json ] && ps w | grep -q "[s]ing-box"; then echo "KGATE_STACK=up"; else echo "KGATE_STACK=down"; fi
v=$(/opt/sbin/kgate version 2>/dev/null | head -n 1); echo "KGATE_VERSION=${v:-unknown}"
echo "SB_VERSION=$(/opt/sbin/sing-box version 2>/dev/null | head -n 1)"
df -k /tmp /opt 2>/dev/null`
}

// reinstallProbeVersions — извлечь версии из пробы для зелёной строки.
func reinstallProbeVersions(out string) string {
	v, s := "unknown", "unknown"
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "KGATE_VERSION=") {
			v = strings.TrimPrefix(strings.TrimSpace(l), "KGATE_VERSION=")
		}
		if strings.HasPrefix(l, "SB_VERSION=") {
			s = strings.TrimPrefix(strings.TrimSpace(l), "SB_VERSION=")
		}
	}
	return fmt.Sprintf("kgate %s, sing-box %s", v, s)
}

// reinstallDiskWarn — предупреждение о месте в /tmp (tmpfs): staging + payload
// + blue-aside + NVRAM-снапшот должны поместиться (бэкап-тар с P4 живёт в
// персистентном /opt/etc/kgate-backup — в /tmp не тратится). Порог =
// 2×payload + 8MB запас.
func reinstallDiskWarn(out string, payloadLen int) string {
	need := payloadLen*2/1024 + 8*1024 // KB
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		// форма df -k: Filesystem 1K-blocks Used Available Use% Mounted
		if len(f) >= 6 && f[len(f)-1] == "/tmp" {
			var avail int
			if _, err := fmt.Sscanf(f[len(f)-3], "%d", &avail); err == nil && avail < need {
				return fmt.Sprintf("место в /tmp (%dKB свободно) меньше ожидаемой потребности staging+aside+снапшот (~%dKB) — провал по месту отменит окно ДО разрушений, но зелёную фазу лучше перенести после чистки /tmp (бэкап-тар персистентный, /tmp не тратит)", avail, need)
			}
		}
	}
	return ""
}

// reinstallCARouterReadScript — MustReuse CA: чтение комплекта сертов роутера
// ДО любых удалений (верб отпечатка + presence всех пяти членов).
// P4 ПЕРЕ-ПИН (сеам контракта P2): источник отпечатка — ПЕРСИСТЕНТНЫЙ тар с
// digest-пином, когда он есть (state→digest-чек→отпечаток члена ca.crt из
// тара); fallback на живой /opt/etc/kgate/ca.crt — первый reinstall на
// роутере (тара ещё нет). Отпечаток из тара = доверие к артефакту, которым
// rollback после ребута вернёт CA, верифицируется ДО окна; digest-чек тара
// до доверия его содержимому — вето «restore без digest» соблюдено и здесь.
// КАСКАД A1 #4: в ветке backup-tar читается ОТПЕЧАТОК И ЖИВОГО ca.crt
// (вторая sha256sum-строка) — тройной-матч tar==live==local проверяет
// preflight: ротация CA после бэкапа (тар несёт старый корень, живой уже
// новый) = fail-loud ДО окна, а не зелёный префлайт по устаревшему
// отпечатку. Presence-члены продолжают читаться из ЖИВОГО дерева (MustReuse
// обязан доказать полноту работающего комплекта, а не бэкапа). КАСКАД A1 #5:
// ветка DIGEST-MISMATCH тоже выдаёт отпечаток ЖИВОГО ca.crt — preflight
// делает fallback на живой комплект с громким WARN (рецепт «зелёная фаза
// обновит стейт» был циклическим: CA-preflight стоит ДО бэкапа). Формат
// вывода: 64-hex строки в порядке [тар, живой] при backup-tar; [живой] иначе
// (oscFPFromSum).
func reinstallCARouterReadScript() string {
	return `echo "` + reinstallPhaseMarker + `ca"
state=` + backupStatePath + `
if [ -f "$state" ] && [ -s /opt/etc/kgate/ca.crt ]; then
  bktar=$(sed -n 's/^tar=//p' "$state" | head -n 1)
  want=$(sed -n 's/^digest=//p' "$state" | head -n 1)
  got=$(sha256sum "$bktar" 2>/dev/null | cut -d' ' -f1)
  if [ -n "$bktar" ] && [ -n "$want" ] && [ "$got" = "$want" ]; then
    mem=$(tar -xzOf "$bktar" opt/etc/kgate/ca.crt 2>/dev/null | wc -c)
    if [ "$mem" -gt 0 ]; then
      echo "REINSTALL_CA_SOURCE=backup-tar"
      tar -xzOf "$bktar" opt/etc/kgate/ca.crt 2>/dev/null | sha256sum
      sha256sum /opt/etc/kgate/ca.crt
    else
      echo "REINSTALL_CA=TAR-MEMBER-ABSENT"
    fi
  else
    echo "REINSTALL_CA=DIGEST-MISMATCH"
    sha256sum /opt/etc/kgate/ca.crt
  fi
else
  if [ -f /opt/etc/kgate/ca.crt ]; then sha256sum /opt/etc/kgate/ca.crt; else echo "REINSTALL_CA=absent"; fi
fi
for f in ca.crt client.crt client.key server.crt server.key; do
  if [ -s /opt/etc/kgate/$f ]; then echo "REINSTALL_CERT:$f=present"; else echo "REINSTALL_CERT:$f=absent"; fi
done`
}

// reinstallCAPreflight — MustReuse-гейт (класс OscCAPreflight deploy.go:590-595,
// но СТРОЖЕ: reinstall идёт по живому стеку — отсутствие роутерного комплекта
// = отказ, а не «чистая установка»). ВЕТО-ТОЧКА: certs.Ensure (reuse/created)
// на пути reinstall НЕ вызывается НИКОГДА — расхождение/отсутствие = fail-loud
// ДО любых записей; локальный комплект обязан существовать и совпадать отпечатком.
func (r *Runner) reinstallCAPreflight(certDir string) error {
	out, ok := r.readState(reinstallCARouterReadScript())
	if !ok {
		return errors.New("reinstall MustReuse CA: состояние сертов роутера не прочитано — сверка не доказуема, окно отменено ДО изменений (fail-current)")
	}
	stripped := policyStrip(out)
	localCA := certDir + "/ca.crt"
	var fps []string
	srcTar, digestMismatch := false, false
	certsAbsent := []string{}
	for _, l := range strings.Split(stripped, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "REINSTALL_CA=absent") {
			r.failures++
			return errors.New("reinstall MustReuse CA: роутерного ca.crt НЕТ — reinstall идёт по живому стеку с комплектом сертов; отсутствие = не reinstall-ситуация (это kgate deploy). Генерация корня на этом пути ЗАПРЕЩЕНА (вето архкома: молчаливая генерация = «курица-яйцо» ночи 27.12)")
		}
		if strings.Contains(l, "REINSTALL_CA=DIGEST-MISMATCH") {
			digestMismatch = true // каскад A1 #5: fallback на живой комплект (WARN ниже), не отказ
		}
		if strings.Contains(l, "REINSTALL_CA=TAR-MEMBER-ABSENT") {
			r.failures++
			return fmt.Errorf("reinstall MustReuse CA: в персистентном бэкап-таре нет члена opt/etc/kgate/ca.crt — тар неполон как источник пина доверия; создай свежий бэкап или сверяй CA осознанно (kgate certs), потом reinstall (fail-loud ДО окна)")
		}
		if strings.Contains(l, "REINSTALL_CA_SOURCE=backup-tar") {
			srcTar = true
		}
		if strings.HasPrefix(l, "REINSTALL_CERT:") && strings.HasSuffix(l, "=absent") {
			certsAbsent = append(certsAbsent, strings.TrimSuffix(strings.TrimPrefix(l, "REINSTALL_CERT:"), "=absent"))
		}
		if fp := oscFPFromSum(l); fp != "" {
			fps = append(fps, fp) // порядок вывода скрипта: [тар, живой] при backup-tar; [живой] иначе
		}
	}
	if digestMismatch {
		// КАСКАД A1 #5: рецепт «зелёная фаза обновит стейт» был циклическим
		// (CA-preflight стоит ДО бэкапа — самообновление невозможно). Fallback
		// на живой комплект (тот же механизм, что absent-ветка) с громким WARN:
		// пин доверия = живой ca.crt (его MustReuse и переиспользует), тар
		// пересоздаётся зелёной фазой ниже (g7) — провал пересоздания = abort
		// до окна. Digest-вето RESTORE (backup.go) не тронуто.
		fmt.Printf("  %s MustReuse CA: персистентный бэкап-тар НЕ прошёл digest-чек (backup.state ≠ файл) — пин доверия берётся с ЖИВОГО ca.crt (fallback); тар пересоздаётся зелёной фазой (провал = abort до окна); разбирай повреждённый тар осознанно после прогона\n", r.warnMark())
	}
	if len(fps) == 0 {
		r.failures++
		return fmt.Errorf("reinstall MustReuse CA: отпечаток роутерного ca.crt не разобран (%q) — сверка не доказуема, окно отменено ДО изменений", strings.TrimSpace(firstLine(stripped)))
	}
	routerFP := fps[0]
	if srcTar {
		// КАСКАД A1 #4: тройной-матч tar==live==local. Ротация CA после бэкапа
		// = тар несёт старый корень при живом новом — доверять тару для
		// MustReuse нельзя (restore после ребута вернул бы старый CA).
		if len(fps) < 2 {
			r.failures++
			return fmt.Errorf("reinstall MustReuse CA: источник backup-tar, но живой отпечаток ca.crt не прочитан (%q) — сверка не доказуема, окно отменено ДО изменений (fail-current)", strings.TrimSpace(firstLine(stripped)))
		}
		liveFP := fps[1]
		if liveFP != routerFP {
			r.failures++
			return fmt.Errorf("reinstall MustReuse CA: отпечаток ca.crt В ТАРЕ (%s…) ≠ ЖИВОГО ca.crt роутера (%s…) — ротация CA после бэкапа: тар несёт устаревший корень, restore с него вернул бы старый CA (инцидент x509); отмена ДО окна — создай свежий бэкап осознанно (kgate purge/reinstall зелёная фаза) или сверяй CA (kgate certs) и повтори", shortFP(routerFP), shortFP(liveFP))
		}
	}
	if len(certsAbsent) > 0 {
		r.failures++
		return fmt.Errorf("reinstall MustReuse CA: в роутерном комплекте отсутствуют %s — комплект неполон, переустановка поверх него запретом защиты клиента (fail-loud, класс OscCAPreflight); разбирай CA осознанно (kgate certs / setup), потом reinstall", strings.Join(certsAbsent, ", "))
	}
	local, err := os.ReadFile(localCA)
	if err != nil {
		r.failures++
		return fmt.Errorf("reinstall MustReuse CA: локальный %s не читается (%v), а роутер живёт со своим корнем (fp %s…) — переустановка без сверенного CA отминтила бы доверие клиентов: выровняй CA (scp -P %d роутер:/opt/etc/kgate/ca.crt %s) и повтори", localCA, err, shortFP(routerFP), r.c.SSHPort, localCA)
	}
	sum := sha256.Sum256(local)
	localFP := hex.EncodeToString(sum[:])
	if localFP != routerFP {
		r.failures++
		return fmt.Errorf("reinstall MustReuse CA: отпечатки ca.crt РАСХОДЯТСЯ (локальный %s…, роутерный %s…) — замена поколения при разъехавшемся корне перетёрла бы доверие клиентов (инцидент x509): отмена ДО окна; выровняй CA (scp -P %d роутер:/opt/etc/kgate/ca.crt %s или kgate certs с осознанной ротацией) и повтори", shortFP(localFP), shortFP(routerFP), r.c.SSHPort, localCA)
	}
	if srcTar {
		fmt.Printf("  %s MustReuse CA: комплект роутера полон (5/5), тройной-матч отпечатков ca.crt (тар==живой==локальный, %s…) — генерации не будет, клиентские серты остаются валидными\n", r.mark(true), shortFP(routerFP))
	} else {
		fmt.Printf("  %s MustReuse CA: комплект роутера полон (5/5), отпечатки ca.crt сходятся (%s…) — генерации не будет, клиентские серты остаются валидными\n", r.mark(true), shortFP(routerFP))
	}
	return nil
}

// reinstallStageScript — staging payload в /tmp: распаковка в каталог staging
// + верификация состава на диске. ndm-commands.sh попадает на диск КАК ФАЙЛ
// (исполнение только в окне — zero-delta пин). Никаких записей в /opt.
func reinstallStageScript(tgz, staging string) string {
	return `echo "` + reinstallPhaseMarker + `staging"
set -e
mkdir -p ` + staging + ` && cd ` + staging + ` && rm -rf ./*
tar -xzf ` + tgz + `
test -s kgate-arm64 || { echo "FATAL: staging без kgate-arm64"; exit 1; }
test -s sing-box || { echo "FATAL: staging без sing-box"; exit 1; }
test -s ndm-commands.sh || { echo "FATAL: staging без ndm-commands.sh"; exit 1; }
test -s S99kgate || { echo "FATAL: staging без S99kgate"; exit 1; }
ls root/opt/etc/sing-box/rulesets/*.srs >/dev/null 2>&1 || { echo "FATAL: staging без rule_sets (rulesets/)"; exit 1; }
echo "staged: kgate=$(wc -c < kgate-arm64) singbox=$(wc -c < sing-box) ndm=$(wc -c < ndm-commands.sh) s99=$(wc -c < S99kgate) srs=$(ls root/opt/etc/sing-box/rulesets/*.srs | wc -l)"`
}

// reinstallStopScript — стоп стека с verified-dead ассертом: ЕДИНЫЙ билдер
// StackStopVerifiedDeadScript (каскад A1 #10: копии purge/reinstall разъезжались
// бы) с refresh deploy-маркера (окно рестарта = «внешнее выключение» для
// супервизора, поле 2026-11-11). Полная семантика и полевые уроки — в доке
// билдера (purge.go).
func reinstallStopScript() string {
	return StackStopVerifiedDeadScript(reinstallPhaseMarker+"stop", true)
}

// reinstallSwapScript — stage-in свопа: blue ЦЕЛИКОМ в aside (/tmp, cp -p),
// green на диск через .new + mv (атомарность в каталоге-получателе, прецедент
// rotate/passwd), chmod, rulesets, байт-верификация каждого файла на диске
// (cmp) пока staging ещё не убран. config.json/kgate.yaml/серты НЕ трогаются.
func reinstallSwapScript(staging, blue string) string {
	var b strings.Builder
	b.WriteString(`echo "` + reinstallPhaseMarker + `swap"
set -e
mkdir -p ` + blue + "\n")
	for _, p := range ReinstallSwapPairs {
		fmt.Fprintf(&b, `if [ -e %q ]; then cp -p %q %q || { echo "FATAL: blue-aside %s не удался"; exit 1; }; echo "blue-aside: %s"; fi
`, p[0], p[0], blue+"/"+p[1], p[1], p[1])
	}
	for _, p := range ReinstallSwapPairs {
		src := staging + "/" + p[1]
		if p[1] == "kgate" {
			src = staging + "/kgate-arm64"
		}
		fmt.Fprintf(&b, `cp -p %q %q.new && mv -f %q.new %q || { echo "FATAL: install %s не удался"; exit 1; }
`, src, p[0], p[0], p[0], p[1])
	}
	b.WriteString(`chmod +x /opt/sbin/kgate /opt/sbin/sing-box /opt/etc/init.d/S99kgate
mkdir -p /opt/etc/sing-box/rulesets
for f in ` + staging + `/root/opt/etc/sing-box/rulesets/*.srs; do
  cp -f "$f" /opt/etc/sing-box/rulesets/ || { echo "FATAL: копия rule_set не удалась: $f"; exit 1; }
done
`)
	for _, p := range ReinstallSwapPairs {
		src := staging + "/" + p[1]
		if p[1] == "kgate" {
			src = staging + "/kgate-arm64"
		}
		fmt.Fprintf(&b, `cmp -s %q %q || { echo "FATAL: swap %s не совпал с staging (байт-verify)"; exit 1; }
`, src, p[0], p[1])
	}
	b.WriteString(`echo "swap-ok (blue в aside, green на диске байт-верифицирован; config.json/kgate.yaml/серты не тронуты)"`)
	return b.String()
}

// reinstallStartScript — старт green с poll-статусом (зеркало хвоста Services()
// deploy: poll вместо фиксированного sleep — свежий движок инициализируется
// дольше 4с, поле v1.4.4).
func reinstallStartScript() string {
	return `echo "` + reinstallPhaseMarker + `start"
set -e
/opt/etc/init.d/S99kgate start
i=0
while [ $i -lt 20 ]; do
  /opt/etc/init.d/S99kgate status >/dev/null 2>&1 && break
  sleep 1
  i=$((i+1))
done
/opt/etc/init.d/S99kgate status`
}

// reinstallRestoreScript — возврат blue из aside: каждый существующий член
// aside → своё live-место через .new + mv + байт-verify против aside.
// Члены, которых в aside нет (не существовали на blue), не создаются.
func reinstallRestoreScript(blue string) string {
	var b strings.Builder
	b.WriteString(`echo "` + reinstallPhaseMarker + `restore"
set -e
`)
	for _, p := range ReinstallSwapPairs {
		fmt.Fprintf(&b, `if [ -e %q ]; then
  cp -p %q %q.new && mv -f %q.new %q || { echo "FATAL: restore %s не удался"; exit 1; }
  cmp -s %q %q || { echo "FATAL: restore %s не совпал с aside (байт-verify)"; exit 1; }
  echo "restored: %s"
fi
`, blue+"/"+p[1], blue+"/"+p[1], p[0], p[0], p[0], p[1], blue+"/"+p[1], p[0], p[1], p[1])
	}
	b.WriteString(`chmod +x /opt/sbin/kgate /opt/sbin/sing-box /opt/etc/init.d/S99kgate 2>/dev/null || true
echo "restore-ok (blue возвращён, байт-верифицирован против aside)"`)
	return b.String()
}

// reinstallTeardownScript — СНОС blue-aside + staging: выполняется ТОЛЬКО
// после подтверждённого гейтом green (формула swap-after-confirm).
func reinstallTeardownScript(blue, staging, tgz string) string {
	return `echo "` + reinstallPhaseMarker + `teardown"
rm -rf ` + blue + ` ` + staging + ` ` + tgz + `
[ -e ` + blue + ` ] && { echo "FATAL: blue-aside не снесён"; exit 1; }
[ -e ` + staging + ` ] && { echo "FATAL: staging не снесён"; exit 1; }
echo "blue torn down (замена подтверждена гейтом; бэкап-тар остаётся в персистентном каталоге)"`
}

// reinstallNdmSaveScript — switch ndm на green: save + intent=up (зеркало
// хвоста NDM-стадии deploy: save до записи intent — провал save НЕ фиксирует
// intent ложью; громкое предупреждение при перевороте владельческого intent=down).
func reinstallNdmSaveScript() string {
	return `echo "` + reinstallPhaseMarker + `save"
set -e
ndmc -c "system configuration save" || { echo "ndmc save FAILED — дельты НЕ фиксируются"; exit 1; }
echo saved
mkdir -p /opt/etc/kgate
if [ -f /opt/etc/kgate/intent ] && [ "$(cat /opt/etc/kgate/intent 2>/dev/null)" = "down" ]; then
  echo "WARNING: существовал intent=down (туннель явно выключен владельцем) — reinstall ПЕРЕВОРАЧИВАЕТ его в up"
  echo "WARNING: если это не ожидаемо — после reinstall выполни: kgate toggle off"
fi
echo up > /opt/etc/kgate/intent
echo "ndm switched to green (saved + intent up)"`
}
