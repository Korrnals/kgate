// engine_pin.go — E4-F1 (поле Netcraze 28.12): deploy-путь писал пин движка.
// Инцидент-класс: гард подмены (engineguard, v1.19.4 P1-2) живёт на объявлении
// /opt/etc/kgate/engine.pin; писал его только ipk postinst, и деплой-установка
// оставляла гард слепым (подмена /opt/sbin/sing-box невидима) — асимметрия
// путей сборки, семья ca-bundle/config (filesUntarScript).
// Формат — паритет с ipk (источник — engineguard.FormatPin/ParsePin, пин
// TestEnginePinFormatParityIPK): «version=<v> sha256=<hex>», sha ИЗ PAYLOAD
// (декларация артефакта, не полевое измерение), label — из пробы
// `sing-box version` (semver-скан семьи demos probes); бэкап — write-once +
// refresh при принятии пина.
// Поверх живого пина — D-F3 (арбитраж каскада-Е, ipk-зеркало заменено):
// равный sha — идемпотентно; payload строго НОВЕЕ пина — принимаем (апгрейд);
// payload строго СТАРШЕ — пин смещается ВНИЗ ГРОМКО (deploy владеет стеком;
// вечный mismatch «движок≠пин» с откатной подсказкой дороже шума); равная
// версия/другие байты (tamper 25.12), sha-мусор — держим.
// F-3 (design, каскад-Е C4): тот же вердикт живёт по ВЕРСИИ ЖИВОГО бинаря,
// а между unpack и pin-step есть окно подмены (секунды — ровно threat-окно
// гарда). Поэтому проба меряет и sha256 EnginePath: ДОКАЗАННАЯ подмена
// (live sha ≠ payload sha) не смещает пин ни вверх, ни вниз и НЕ пишет
// бэкап — pinKeep + сохранение чужого уликой в engine-backup/deploy-sing-box-*
// (зеркало ipk-формы build-ipk.sh:134; на первой/идемпотентной записи пин-
// декларация payload всё равно пишется — без неё гард демона слеп, но бэкап
// чужими байтами не сеется). Легитимный downgrade/upgrade перед refresh
// бэкапа ротирует его в .prev — последний хороший материал не сжигается.
// S1 (security, каскад-Е C5): области пробы — NONCE-маркированные. До
// фикса парсер брал ПЕРВОЕ статическое EGSHA-/EGPIN-совпадение, а вывод
// `EnginePath version` (контролируется подменённым бинарём) идёт ДО
// легитимных областей: атакующий, знающий sha payload (файл лежал на
// роутере), печатал «EGSHA-BEGIN\n<payload-sha> x\nEGSHA-END» — parse брал
// подделку, substituted=false, и upgrade refresh'ил бэкап чужими байтами.
// Фикс: скрипт пробы получает nonce (8 hex, crypto/rand на стороне CLI) и
// ПЕРВОЙ командой печатает его строку EGN-<nonce>; парсер ищет области
// ТОЛЬКО по nonce-маркерам. Подделка требует знания runtime-nonce: вывод
// бинаря/файла появляется в потоке ПОСЛЕ строки EGN (первая команда скрипта),
// поэтому первый совпавший EGN — легитимный, а статические или чужоnonce-
// области игнорируются полностью. Резидуум (осознанный): локальный root
// видит argv `sh -c` с nonce — но это уже за границей доверия пина (тот же
// root пишет pin-файл 0600); класс «заранее сочинённый фикстурой форж»,
// который и открывался зондом,nonce убивает целиком. Тот же механизм
// закрывает EGPIN (head -n 1 пина): строка пина не может содержать
// runtime-маркер закрытия области.
// F-3-продолжение (C5, security S2): НЕИЗМЕРЕННЫЙ live sha (подавленная
// ветка: FIFO/нет applet/таймаут) больше НЕ fail-open на ветках, меняющих
// пин: upgrade/downgrade при liveSHA=="" → pinKeep + ГРОМКАЯ строка
// «подмена не исключена» (первая запись/та же декларация остаются — без
// них гард слеп; контракт брифа сохранён).
// S8+N8 (C5): cp улики — через tmp + sha256sum сохранённой копии + mv:
// живым файлом владеет атакующий (TOCTOU), а суффикс sha8 сталкивался у
// двух разных чужих (затирали друг друга) → sha12 + loud-строка сверки;
// семья deploy-sing-box-* ротируется (держать 1 предыдущий — ~30МБ на
// флешь роутера; ipk-sing-box-* в build-ipk.sh: C6 design F-7 выровнял
// ТОЛЬКО ширину суффикса (12), форма паритета — tmp+.part, sha256sum-
// ре-сверка, mv с ГРОМКИМ отказом, -unverified и ротация keep-1 —
// закрыта в C9 (security P3-1, колесо-5)). F-4 (security, C6): unverified-имя с mtime+$$
// (пустой E был коллизионен), ротация — построчный read без word-splitting.
// design-5 (C5): refresh/write-once бэкапа — cp в tmp+mv (атомарно после
// .prev-ротации): cp -f на ENOSPC оставлял обрезанный (truncated) backup, который
// считался хорошим; при отказе — ГРОМКАЯ строка с hint на .prev. Бюджет
// записи не вырос: один полновесный cp + два rename (rename однофайловые,
// на том же fs — /opt/etc/kgate).
// Расхождение с ipk (осознанное): ipk при отказе откатывает движок из бэкапа;
// deploy только что сам выложил payload — откатывать «свои же руки» скриптом
// нельзя, в keep-ветке mismatch видит демон на тике гарда (шум intended,
// restore-подсказка в loud-строке).
// S1 (security, каскад-Е): old.Version из атакерского пина проходит ParsePin без
// валидации — в Reason/echo/терминал он едет только через pinVerDisplay.

package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kgate/internal/engineguard"
)

// payloadEngineFileName — имя entry движка в payload-таре (Makefile
// payload-common/payload-mipsel-common: tar -C build ... sing-box ...;
// mipsle-бинарь лежит в том же слоте — пин следует за артефактом).
const payloadEngineFileName = "sing-box"

// payloadEngineSHA — sha256 sing-box ИЗ payload-ара (декларация deploy-пути).
// Ошибка = payload без entry/битый тар — честный вердикт «пин написать
// нечем», а не пустой пин.
func payloadEngineSHA(payload []byte) (string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("payload: gzip: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("payload: tar: %w", err)
		}
		if h.Name != payloadEngineFileName {
			continue
		}
		hh := sha256.New()
		if _, err := io.Copy(hh, tr); err != nil {
			return "", fmt.Errorf("payload: чтение entry sing-box: %w", err)
		}
		return hex.EncodeToString(hh.Sum(nil)), nil
	}
	return "", fmt.Errorf("payload: entry %q не найдена", payloadEngineFileName)
}

// engineProbeNonce — генератор nonce областей пробы. Seam пакета (как
// deployExitFn): интеграционные тесты могут фиксировать значение; проде —
// crypto/rand 4 байта. Фоллбэк при исчерпании энтропии — nanotime: для
// заранее сочинённой форж-фикстуры всё равно непредсказуем.
var engineProbeNonce = func() string {
	var b [4]byte
	if _, err := crand.Read(b[:]); err != nil {
		v := uint32(time.Now().UnixNano())
		b = [4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
	return hex.EncodeToString(b[:])
}

// enginePinProbeScript — ОДНА проба: живой пин (первая строка) + версия
// движка + sha256 живого EnginePath (F-3, каскад-Е C4 — гейт подмены в
// окне unpack→pin-step). S1 (C5): области nonce-маркированы — скрипт ПЕРВОЙ
// командой печатает EGN-<nonce>, и все маркеры несут тот же nonce; вывод
// движка (атакерского бинаря) идёт строго между закрытием области пина и
// легитимной sha-областью, поэтому статическая/чужоnonce-подделка областей
// парсером не читается. EGPIN-* деляют область пина; вывод движка
// best-effort (head -n 2) под бюджетом timeout 5 (F5, каскад-Е: чужой/битый
// бинарь не вешает ssh-сессию деплоя; семья execEngineVersion ctx 5s).
// EGSHA-* — область sha: timeout 20 на само
// измерение (sha256sum ~30MB на mipsel-классе железа не влезает в 5s-бюджет
// версии; висячий /dev/zero-симлинг гасится тем же timeout; sha НЕ под
// бюджетом версии — область пина и sha читаются всегда). C10 P1: applet
// timeout есть не на всех роутерах (Netcraze 29.12: его НЕТ в PATH) —
// бюджеты гейтятся `command -v` в $T5/$T20; без applet команды идут
// напрямую под [ -f ]-stat-гейтом EnginePath (W7 design F-1: stat не
// открывает файл, FIFO/chardev/каталог отсекаются до open — симметрия с
// postinst build-ipk.sh), а остаточный TOCTOU-зависон отсекается бюджетом
// шага транспорта (ssh.exec watchdog, НЕ ctx — прежняя атрибуция про
// «Go-ctx» была ложью: у не-PTY exec ctx не было). head -n 1 —
// однофайловая проба, хвост-шум (чужой вывод из PATH) не нужен.
// F-3 (C6, security S1-продолжение, колесо-4): C5 закрыл СТАТИЧЕСКИЕ форжи,
// но подменный бинарь того же прогона читает nonce из argv shell'а
// (/proc/*/cmdline world-readable на стоковых ядрах) и печатает СВОЮ
// nonce-область РАНЬШЕ легитимной: в бюджете head -n 2 хватает двух строк
// («BEGIN» + «sha …»), а ленивый first-match дотягивается до легитимного
// END — ворует закрытие области (зонд probe2new live-nonce forge=pass на
// 5ceb2e3). Фикс: trailing-сентинелы — скрипт после каждого легитимного
// закрытия печатает EGPOK-$N / EGSOK-$N, и парсер заслуживает доверия
// только ПОСЛЕДНЮЮ nonce-область, чьё закрытие стоит перед её сентинелом
// (маркеры — целые строки, тело — не более одной строки: оба источника
// head -n 1). Форж без будущего (скриптного) сентинела не проходит вовсе —
// состояние «не измерено», fail-closed.
//
// C10 P1 (поле 29.12, Netcraze): applet `timeout` ОТСУТСТВУЕТ в PATH
// роутера (`/opt/bin/sh: timeout: not found`) — голый `timeout N cmd`
// давал rc127 с stderr-подавленной ПУСТОЙ областью → «не измерено» →
// keep-ветка, и deploy-путь НИКОГДА не писал engine.pin (на поле файла нет).
// Форма ниже: applet гейтуется `command -v` в переменные бюджета (гейт —
// ПОСЛЕ закрытия pin-области и её EGPOK-сентинела: литералы бюджетов не
// должны вставать перед сентинелом, пины c5/c8 индексов это и требуют);
// T5/T20 — литералы, вызовы — $T5/$T20 БЕЗ кавычек; S1-инвариант
// «данные — только в одинарной квоте» не затронут. Без applet
// sha256sum/version идут напрямую под [ -f ]-гейтом (W7 design F-1: stat
// не открывает файл — FIFO/chardev отсекаются; TOCTOU-резидуум ограничен
// бюджетом шага транспорта ssh.exec, не ctx).
// W7 design F-8 (портативность генерируемого shell): `head -N` —
// obsolescent-форма (POSIX снимает с поддержки; старые busybox/dash
// вариативны), `head -n N` — во ВСЕХ генерируемых роутерных shell пакета
// (engine-семья проба/пин/evidence + postinst/preinst; W9 design P3-3
// закрыл оставшиеся сайты-долги: opkg-зависимости, version-evidence
// раскладки и components-хвост в deploy.go, reinstallProbeScript,
// kgateAccountScript/resolveLanAddress/kgateU9ProbeScript в
// setup_revision.go). В классе-долге KGATE/P15 остался единственный сайт:
// examples/ndm-commands.sh (payload-скрипт вне internal/deploy; харнес
// mips-native:386 пинует его литерал — правка только вместе с харнесом).
func enginePinProbeScript() string {
	return `N=` + engineProbeNonce() + `; echo "EGN-$N"; echo "EGPIN-$N-BEGIN"; [ -f ` + engineguard.PinPath + ` ] && head -n 1 ` + engineguard.PinPath + ` 2>/dev/null; echo "EGPIN-$N-END"; echo "EGPOK-$N"; T5=""; T20=""; command -v timeout >/dev/null 2>&1 && { T5="timeout 5"; T20="timeout 20"; }; [ -f ` + engineguard.EnginePath + ` ] && $T5 ` + engineguard.EnginePath + ` version 2>/dev/null | head -n 2; echo "EGSHA-$N-BEGIN"; [ -f ` + engineguard.EnginePath + ` ] && $T20 sha256sum ` + engineguard.EnginePath + ` 2>/dev/null | head -n 1; echo "EGSHA-$N-END"; echo "EGSOK-$N"`
}

// probeNonceRE — строка nonce пробы (первая команда скрипта). Первый
// совпавший EGN — легитимный: атакерское содержимое (head -n 1 пина, вывод
// бинаря) появляется в потоке позже и не может встать перед ней;
// 8 hex = ровно то, что генерирует engineProbeNonce.
var probeNonceRE = regexp.MustCompile(`(?m)^EGN-([0-9a-f]{8})$`)

// probeNonce — nonce из вывода пробы ("" — строка не прочитана: транспорт
// обрезал/мусор перед первой командой; состояние пина НЕИЗВЕСТНО).
func probeNonce(out string) string {
	if m := probeNonceRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// pinLiveSHA_RE — первое поле вывода sha256sum (ровно 64 hex, дальше
// разделитель или конец строки — хвост-мусор в форму не проходит;
// busybox/coreutils печатают строчные hex). Go RE2 не несёт lookahead —
// разделитель захвачен группой 2, sha — группа 1.
var pinLiveSHA_RE = regexp.MustCompile(`(?m)^([0-9a-f]{64})([ \t]|$)`)

// probeRegion — заслуживающая доверия nonce-область пробы (kind = "PIN" |
// "SHA") с trailing-сентинелом (F-3, C6). Форма: маркеры BEGIN/END — целые
// строки, тело — ровно одна строка (оба источника head -n 1), закрытие
// строго перед сентинелом EGPOK-$N / EGSOK-$N; среди кандидатов берётся
// ПОСЛЕДНИЙ. Сентинел для пина — ПЕРВЫЙ EGPOK (легитимный EGPOK печатается
// скриптом до вызова бинаря, любой форж — только позже него); для sha —
// ПОСЛЕДНИЙ EGSOK (форж мог встать РАНЬШЕ легитимной области и притащить
// свой ранний сентинел — он не должен убивать легитимный разбор).
// Возвращает (тело, индекс конца END-маркера, заслуживает ли доверия).
// Одиночный «BEGIN» без закрытия следующей строкой легитимный END не
// вораует (END привязан к строке), однострочный форж маркеров не матчится
// вовсе. Резидуум (осознанный, тот же класс S1): root того же прогона через
// /proc/<sh>/fd/1 дублирует легитимный хвост целиком — парсингом не
// отличим и лежит за границей доверия пина (тот же root пишет pin 0600).
func probeRegion(out, kind, nonce string) (string, int, bool) {
	sentPrefix := "EGPOK-"
	firstSentinel := true
	if kind == "SHA" {
		sentPrefix = "EGSOK-"
		firstSentinel = false
	}
	sIdx := -1
	if ix := regexp.MustCompile(`(?m)^`+sentPrefix+nonce+`$`).FindAllStringIndex(out, -1); ix != nil {
		if firstSentinel {
			sIdx = ix[0][0]
		} else {
			sIdx = ix[len(ix)-1][0]
		}
	}
	if sIdx < 0 {
		return "", 0, false // сентинела нет — область не заслуживает доверия
	}
	beginLine := "EG" + kind + "-" + nonce + "-BEGIN"
	endLine := "EG" + kind + "-" + nonce + "-END"
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(beginLine) + `\n(?:[^\n]*\n)?^` + regexp.QuoteMeta(endLine) + `$`)
	body, endAt, ok := "", 0, false
	for _, m := range re.FindAllStringSubmatchIndex(out, -1) {
		if m[1] > sIdx {
			break
		}
		// тело — одна строка между маркерами (отсутствует в пустой области)
		inner := out[m[0]+len(beginLine)+1 : m[1]-len(endLine)]
		body = strings.TrimSuffix(inner, "\n")
		endAt, ok = m[1], true
	}
	return body, endAt, ok
}

// parseEngineProbe — разбор вывода enginePinProbeScript: (строка пина,
// пин есть, версия движка, измеренный sha256 живого EnginePath).
// S1 (C5): области ищутся ТОЛЬКО по nonce-маркерам из строки EGN; без
// nonce-строки разбор = «ничего не измерено» (решает step-гейт: запись
// пропускается, живой пин не регрессится). F-3 (C6): область пина/SHA
// читается только через probeRegion (trailing-сентинел + построчные
// маркеры); область пина без заслуживающей доверия формы = состояние
// неизвестно (нулевой разбор, step-гейт пропускает запись). Пустая
// заслуживающая доверия область пина = пина нет (штатная первая запись);
// EGSHA пуста/без формы = sha НЕ измерен ("" — не «подмена», а
// «не доказано»; решит decideEnginePin: на ветках смены версии
// неизмеренный держит пин).
func parseEngineProbe(out string) (string, bool, string, string) {
	n := probeNonce(out)
	if n == "" {
		return "", false, "", ""
	}
	pinBody, pinEnd, pinOK := probeRegion(out, "PIN", n)
	if !pinOK {
		return "", false, "", ""
	}
	pin := strings.TrimSpace(pinBody)
	// версия — из потока ПОСЛЕ легитимного закрытия области пина (окно
	// вывода движка); контроль бинаря по-прежнему не доказывает возраст —
	// это решает sha-гейт decideEnginePin
	ver := engineguard.EngineVersionFromOutput(out[pinEnd:])
	liveSHA := ""
	if shaBody, _, shaOK := probeRegion(out, "SHA", n); shaOK {
		if s := pinLiveSHA_RE.FindStringSubmatch(shaBody); s != nil {
			liveSHA = s[1]
		}
	}
	return pin, pin != "", ver, liveSHA
}

type enginePinAction int

const (
	pinWriteFirst     enginePinAction = iota // пина нет/нечитается/без sha — пишем, бэкап write-once
	pinWriteSame                             // sha payload == sha пина — та же декларация (идемпотентно)
	pinWriteUpgrade                          // payload строго НОВЕЕ пина — принимаем, бэкап refresh (+ .prev, C5)
	pinWriteDowngrade                        // payload строго СТАРШЕ — D-F3: пишем ГРОМКО (смещён вниз), бэкап refresh (+ .prev-ротация, F-3)
	pinKeep                                  // tamper (равная версия/другие байты) / sha-мусор / возраст не измерен / доказанная подмена (F-3) / sha живого не измерен на ветке смены версии (C5 S2)
)

// enginePinDecision — вердикт писателя deploy-пути. Line — строка пина
// (пусто для pinKeep), Reason — человекочитаемая причина (loud-строки).
// Substitute — измеренный sha256 живого EnginePath, ДОКАЗАННО отличающийся
// от payload (F-3, каскад-Е C4): подмена в окне unpack→pin-step. Пусто —
// подмена не доказана (равенство или не измерено).
type enginePinDecision struct {
	Action     enginePinAction
	Line       string
	Reason     string
	Substitute string
}

// pinVerRE / pinSHA_RE — беллист подстановки в sh-скрипт
// (та же дисциплина барьера, что у unbind-скриптов: токен в верб едет
// только после проверки формы; инъекция в echo-строку невозможна).
var (
	pinVerRE  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	pinSHA_RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// pinVersionGT — «a строго НОВЕЕ b» по трём semver-компонентам (зеркало
// eg_ver_gt из build-ipk.sh: awk-сравнение x[i]+0 vs y[i]+0 на трёх полях;
// равные → false — «равная версия с другими байтами» это класс инцидента).
// Пустой/неполный ввод = недостающие компоненты 0.
func pinVersionGT(a, b string) bool {
	pa, pb := pinVerParts(a), pinVerParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func pinVerParts(v string) [3]int {
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		if i >= 3 {
			break
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out[i] = n
	}
	return out
}

// decideEnginePin — чистое решение (табличные тесты): живой пин old
// (oldOK=false — файла нет/нечитаем/без sha по вкусу вызывающего) против
// payload-декларации (newVer — измеренная на роутере версия, может быть "";
// newSHA — sha entry из payload) и liveSHA — измеренного sha256 живого
// EnginePath ("" — не измерено). D-F3 (каскад-Е): смещение вниз на
// deploy-пути — write loud; keep остаётся за tamper/sha-мусором/возрастом.
// F-3 (каскад-Е C4): liveSHA измерен и ≠ newSHA ⇒ подмена в окне
// unpack→pin-step ДОКАЗАНА — версионный вердикт (upgrade/downgrade/
// equal-tamper) посчитан по чужим байрам и недействителен: pinKeep +
// Substitute (пин/бэкап не тронуты, чужой — улика). Первая запись и
// та же декларация пин писать обязаны (без него гард слеп), но Substitute
// запрещает сеять/refresh бэкап.
// S2 (каскад-Е C5): неизмеренный liveSHA на ветках, МЕНЯЮЩИХ версию пина
// (upgrade/downgrade), больше не fail-open: вердикт «новее/старше» по
// неподтверждённым байрам недействителен так же, как при доказанной подмене,
// — pinKeep + ГРОМКАЯ строка «подмена не исключена». Fail-open сохранён
// только там, где пин от неизмеренности не меняет смысл: первая запись,
// замена легаси-пина без sha, та же декларация (по записанному пину тик
// демона mismatch увидит в любой момент).
func decideEnginePin(old engineguard.Pin, oldOK bool, newVer, newSHA, liveSHA string) enginePinDecision {
	oldVer := pinVerDisplay(old.Version) // S1: сырой old.Version в Reason не едет
	if !pinSHA_RE.MatchString(newSHA) {
		// sha из payloadEngineSHA всегда валидный hex64; ветка — страховка
		// против вызова с пустой декларацией (мусор в пин не пишется).
		return enginePinDecision{Action: pinKeep, Reason: "sha256 payload не вычислен — пин не пишется"}
	}
	unmeasured := !pinSHA_RE.MatchString(liveSHA)
	substituted := !unmeasured && liveSHA != newSHA
	if !oldOK {
		d := enginePinDecision{Action: pinWriteFirst, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: "пина поля нет/нечитаем — первая запись deploy-путём"}
		if substituted {
			d.Substitute = liveSHA
			d.Reason += "; подмена в окне unpack→pin (live sha ≠ payload) — бэкап чужими байтами не сеется"
		}
		return d
	}
	if old.SHA256 == "" {
		d := enginePinDecision{Action: pinWriteFirst, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: "живой пин без sha256 (легаси/рука) — заменяется декларацией"}
		if substituted {
			d.Substitute = liveSHA
			d.Reason += "; подмена в окне unpack→pin (live sha ≠ payload) — бэкап чужими байтами не сеется"
		}
		return d
	}
	if old.SHA256 == newSHA {
		ver := newVer
		if ver == "" {
			ver = old.Version // sha тот же, версия не измерена — label не теряем
		}
		d := enginePinDecision{Action: pinWriteSame, Line: engineguard.FormatPin(ver, newSHA),
			Reason: "sha256 payload совпадает с пином — та же декларация"}
		if substituted {
			d.Substitute = liveSHA
			d.Reason += "; подмена в окне unpack→pin (live sha ≠ payload) — бэкап не refresh"
		}
		return d
	}
	if substituted {
		// ВЕРСИОННЫЙ вердикт по чужим байрам недействителен: не смещаем пин
		// (вверх или вниз) и не пишем бэкап. Разбор — по улике.
		return enginePinDecision{Action: pinKeep, Substitute: liveSHA,
			Reason: fmt.Sprintf("доказанная подмена в окне unpack→pin: sha256 живого EnginePath (%s…) ≠ payload (%s…) — вердикт по версии чужого бинаря отменён, пин и бэкап не тронуты, чужой сохранён в engine-backup/deploy-sing-box-%s…", liveSHA[:12], newSHA[:12], liveSHA[:12])}
	}
	if unmeasured {
		// S2 (C5): sha живого движка НЕ измерен (нет applet / FIFO-ловушка /
		// таймаут пробы / подавленный вывод) — подмена не исключена, и
		// вердикт «payload новее/старше», посчитанный по версии возможного
		// чужого бинаря, недействителен. Пин и бэкап не трогаются; тик
		// демона по действующему пину картину не меняет.
		return enginePinDecision{Action: pinKeep,
			Reason: "sha256 живого EnginePath НЕ ИЗМЕРЕН (нет applet sha256sum / FIFO-ловушка / таймаут пробы) — подмена в окне unpack→pin не исключена, вердикт «новее/старше» по неподтверждённому бинарю отменён: пин и бэкап не тронуты"}
	}
	if newVer == "" {
		return enginePinDecision{Action: pinKeep,
			Reason: "version payload-движка не измерена (проба `sing-box version` пуста) — возраст не доказать, живой пин держим"}
	}
	if pinVersionGT(newVer, old.Version) {
		return enginePinDecision{Action: pinWriteUpgrade, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: fmt.Sprintf("движок payload %s строго новее пина поля %s — принят как новый пин", newVer, oldVer)}
	}
	if pinVersionGT(old.Version, newVer) {
		// D-F3: пин смещается вниз вместе со стеком — осознанно и громко;
		// вечный mismatch «движок≠пин» с откатной подсказкой дороже этого шага.
		return enginePinDecision{Action: pinWriteDowngrade, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: fmt.Sprintf("пин смещён вниз %s→%s (deploy-путь, осознанно) — бэкап refresh", oldVer, newVer)}
	}
	return enginePinDecision{Action: pinKeep,
		Reason: fmt.Sprintf("движок payload (%s) равной версии с пином поля (%s), sha differs — класс инцидента 25.12: живой пин держим (no regress)", newVer, oldVer)}
}

// evidenceRetentionLines — S8+N8/C5: семья deploy-sing-box-* до ~30МБ за
// штуку на флешь роутера без ротации — накопление. Дисциплина: перед
// записью новой улики удалить прежние, КРОМЕ одного последнего (свежие
// разборы инцидентов идут парами «было/стало»); имена файлов — фиксированный
// префикс + hex-срез (метасимволов нет по построению), glob-утилизация
// безопасна; служебный .part скрыт точкой и в glob не попадает.
// F-4 (security, C6 колесо-4): прежний `for f in $(ls -t ...)` разрезал
// пословами (word-splitting) attackerские имена с роутера (семья glob
// читается с файловой системы): файл
// "deploy-sing-box-z victim" резался на два аргумента rm, второй —
// произвольный относительный путь (rm-примитив). Форма ниже: ls -t
// (mtime-порядок), tail -n +2 (keep 1), построчный IFS= read -r — имя с
// пробелами доходит до rm целым; имена с переводом строки разбиваются в
// несуществующие пути (молчаливый пропуск вместо чужого удаления).
// P3-3 (security, колесо-5): висячий .part — след ОБОРВАННОЙ публикации
// (cp прошёл, mv нет: ENOSPC/обрыв соединения) — раньше сносился молча, и
// улика терялась без единой строки. Теперь сначала ГРОМКАЯ пометка (имя
// печатается как есть; attackerские control-байты из него не едут — шов
// sshRunner.exec, P2-1), затем снятие. if-[ -e ]-страховка: не-expand
// глоба оставляет литерал, ложной пометки нет.
// W8 design D5 (W8-D5): tmp-семейный свип переехал отсюда в tmpSweepLines —
// НАЧАЛО enginePinScript, до ветвей вердикта (прежняя позиция внутри
// evidence-блока означала «keep без улики не свипит»); здесь остались только
// уликовые очереди (.part-пометка+снятие, keep-1 ротация семейства
// deploy-sing-box-*).
func evidenceRetentionLines(evDir string) string {
	return `for p in ` + evDir + `/.deploy-sing-box-*.part; do if [ -e "$p" ]; then echo "engine-guard:   ГРОМКИЙ: предыдущая улика не опубликована до конца (остался .part): $p — снимается ротацией"; fi; done` + "\n" +
		"rm -f " + evDir + "/.deploy-sing-box-*.part 2>/dev/null\n" +
		"ls -t " + evDir + `/deploy-sing-box-* 2>/dev/null | tail -n +2 | while IFS= read -r f; do rm -f "$f" 2>/dev/null; done` + "\n"
}

// tmpSweepLines — tmp-семейный свип (W7 design F-7, позиция над ветвями —
// W8 design D5, паритет с postinst build-ipk.sh): осколки служебных tmp
// прошлого оборванного/зависшего прогона — engine.pin.tmp.* (пинователь),
// sing-box.tmp.* (preinst/ipk бэкап-семья — добавлена W8-D5: раньше на
// Go-стороне не мелась), sing-box.seed.* / sing-box.refresh.* (deploy
// бэкап-семья). Сносятся тихо (это мусор, не улика) под [ -e ]-гейтом:
// busybox-глоб без совпадения остаётся литералом — rm по нему ошибки не
// печатает и ложной строки нет.
// Текущий прогон исключён: `case "$p" in *.$$) continue;; esac` — инвариант
// tmp.$$ («имя unique на вызов, две гонки не затирают друг друга», см.
// enginePinScript write-ветку) не должен означать, что любой свип того же sh
// стирает ЖИВОЙ tmp своей же записи при перестановке блоков; для чужого pid
// свип best-effort: потеря tmp в полёте публикации покрыта PIN_MV/PIN_OK
// ветками (ГРОМКО, дисковое значение цело).
func tmpSweepLines() string {
	ev := path.Dir(engineguard.BackupPath)
	return `for p in ` + engineguard.PinPath + `.tmp.* ` + ev + `/sing-box.tmp.* ` + ev + `/sing-box.seed.* ` + ev + `/sing-box.refresh.*; do case "$p" in *.$$) continue;; esac; if [ -e "$p" ]; then rm -rf "$p" 2>/dev/null; fi; done` + "\n"
}

// evidenceScript — сохранение чужого уликой (pinKeep/Substitute и
// декларационные ветки при подмене). S8 (C5): до фикса `cp -f EnginePath
// evdir/deploy-sing-box-<sha8> || true` — TOCTOU (живой файл подменяется
// во время cp; копия молча отличалась от измеренной) + sha8-коллизии двух
// чужих. Форма: cp → скрытый .part, sha256sum сохранённой копии (тот же
// бюджет timeout 20, C10 P1 — applet-гейт $T20), сравнение с sha пробы
// (значение пришло через pinSHA_RE —
// embed валидирован), mv по итогу: совпало → deploy-sing-box-<sha12>
// («сверено»), иначе → -unverified + ГРОМКАЯ строка (улика остаётся, но
// честно помечена); вывод sha256sum в echo не едет сырым — только
// tr-очищенный 12-срез. P3-3 (security, колесо-5): обе mv-ветки — через
// if/then/else: прежняя `mv && echo` МОЛЧАЛА при отказе mv (ENOSPC/обрыв),
// улика терялась без строки; теперь отказ ГРОМКИЙ с точным остатком .part.
func evidenceScript(evDir, liveSHA string) string {
	ev := evDir + "/deploy-sing-box-" + liveSHA[:12]
	part := evDir + "/.deploy-sing-box-" + liveSHA[:12] + ".part"
	// $EVN формируется на роутере из tr-очищенного (только hex) sha256sum
	// сохранённой копии — сырой вывод chapplet в echo не едет. F-4 (security,
	// C6): при пустом E (sha-applet мёртв/таймаут) 12-срез пуст, и прежнее
	// имя «deploy-sing-box--unverified» коллизионно: второй чужой затирает
	// первую улику (и retention keep-1 съедал её же). Суффикс mtime+$$
	// делает unverified-имя уникальным на прогон (сверка при этом честно
	// отсутствует — двойной дефис остаётся маркером «сверки нет»).
	// C10 P1: тот же applet-гейт, что в пробе (Netcraze 29.12 — timeout нет в
	// PATH роутера; без гейта E остался бы пуст, и сверка ушла бы в
	// unverified-ветку с ложной этикеткой «движок менялся во время cp»).
	// Без applet sha256sum идёт напрямую под [ -f ]-гейтом (W7 design F-1:
	// stat не открывает файл — FIFO/chardev отсекаются до висячего open cp;
	// TOCTOU-резидуум ограничен бюджетом шага транспорта ssh.exec, не ctx —
	// прежняя атрибуция «Go-ctx отменяет зависание» была ложью).
	// W7 design F-3 (публикация; тег исправлен W8 quality P3-1 — прежде
	// ошибочно подписывалось F-7): после КАЖДОЙ mv-ветки — [ -f ЦЕЛЬ ]
	// подтверждение: mv на существующий КАТАЛОГ даёт rc0 и кладёт tmp
	// ВНУТРЬ (ложный успех «опубликовано» при отсутствующей цели) —
	// отдельная ГРОМКАЯ строка + снятие осколка из каталога (форма
	// S99-cleanup с ${ЦЕЛЬ##*/}-параметризацией); честный mv-отказ хранит
	// прежнюю строку с остатком part (улика на диске — её заберёт
	// следующая ротация).
	partBase := path.Base(part)
	return evidenceRetentionLines(evDir) +
		`T20=""; command -v timeout >/dev/null 2>&1 && T20="timeout 20"; ` +
		`if [ ! -f ` + engineguard.EnginePath + ` ]; then echo ` + shQuote("engine-guard:   ГРОМКИЙ: cp живого EnginePath не прошёл ([ -f ] гейт — НЕ regular-файл: FIFO/устройство/каталог? — cp завис бы на open) — разбор подмены по файлу не выйдет") + `; elif cp -f ` + engineguard.EnginePath + ` "` + part + `" 2>/dev/null; then ` +
		`E=$($T20 sha256sum "` + part + `" 2>/dev/null | cut -d' ' -f1 | tr -cd 0-9a-f); ` +
		`if [ "$E" = "` + liveSHA + `" ]; then ` +
		`if mv -f "` + part + `" "` + ev + `" 2>/dev/null; then if [ -f "` + ev + `" ]; then echo ` + shQuote("engine-guard:   разбор подмены: сохранённый чужой бинарь — "+ev+" (sha256 копии сверен с sha пробы)") + `; else rm -rf "` + ev + `/` + partBase + `" 2>/dev/null; echo ` + shQuote("engine-guard:   ГРОМКИЙ: цель улики — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), улика НЕ опубликована по пути "+ev) + `; fi; else echo ` + shQuote("engine-guard:   ГРОМКИЙ: улика не опубликована (mv отказал — ENOSPC?), остаётся "+part) + `; fi; else ` +
		`EVN="` + evDir + `/deploy-sing-box-$(printf %s "$E" | cut -c1-12)-$(date +%s)-$$-unverified"; ` +
		`if mv -f "` + part + `" "$EVN" 2>/dev/null; then if [ -f "$EVN" ]; then echo "engine-guard:   ГРОМКИЙ: sha256 сохранённой копии НЕ совпал с sha пробы — живой движок менялся во время cp (улика помечена, sha копии в имени): $EVN"; else rm -rf "$EVN/` + partBase + `" 2>/dev/null; echo ` + shQuote("engine-guard:   ГРОМКИЙ: цель unverified-улики — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), улика НЕ опубликована") + `; fi; else echo ` + shQuote("engine-guard:   ГРОМКИЙ: улика не опубликована (mv отказал — ENOSPC?), остаётся "+part) + `; fi; fi; ` +
		`else echo ` + shQuote("engine-guard:   ГРОМКИЙ: улика НЕ сохранена (cp живого EnginePath не прошёл — пустой/ENOSPC?) — разбор подмены по файлу не выйдет") + `; fi` + "\n"
}

// backupRefreshLines — design-5 (C5): refresh бэкапа принятых upgrade/
// downgrade. .prev-ротация теперь на ОБЕИХ ветках (pre-Fix жёг последний
// хороший материал на upgrade), публикация — cp в tmp + mv: прямой
// cp -f на ENOSPC оставлял обрезанный (truncated) engine-backup как «хороший»
// restore-источник; при отказе — tmp снесён, ГРОМКАЯ строка ведёт на .prev.
// W7 design F-1/F-3 (обе backup-функции; F-7→F-3 — W8 quality P3-1): [ -f ]-гейт источника cp (stat не
// открывает — FIFO/chardev-ловушка EnginePath отсекается ГРОМКОЙ skip-строкой,
// иначе opkg/шаг виснет на open; симметрия с postinst build-ipk.sh); после
// mv — [ -f ЦЕЛЬ ]-подтверждение публикации: mv на КАТАЛОГ даёт rc0 и
// кладёт tmp ВНУТРЬ — ложный успех «бэкап обновлён/посеян» с несуществующей
// целью. Ловушка отдельной ГРОМКОЙ строкой + снятие осколка (форма
// S99-cleanup: ЦЕЛЬ/$(basename tmp)); честный cp/mv-отказ — прежняя строка.
// Размер-сверка бэкапа намерено НЕ добавлена: wc -c читает файл целиком
// (это не stat), двойной проход 30MB на флеш postinst/шага не бесплатен, а
// rename после успешного cp байт не меняет. Честная граница аргумента
// (W8 design D6): «усечение ловится rc cp» верно для полного заполнения
// (ENOSPC посреди записи — cp вернёт ненулевой rc); класс delayed-alloc
// (fs откладывает аллокацию, rc=0 при недостижимых блоках — XFS/overlay/
// NFS-подобные fs) НЕ ловится ни rc, ни размером без повторного чтения —
// принятый риск KGATE/P17 (реестрную строку ведёт TL). Каталог-ловушку
// цели ловит [ -f ЦЕЛЬ ] (W7 design F-3).
func backupRefreshLines() string {
	b := engineguard.BackupPath
	return "mv -f " + b + " " + b + ".prev 2>/dev/null || true\n" +
		`if [ ! -f ` + engineguard.EnginePath + ` ]; then echo ` + shQuote("engine-guard: ГРОМКИЙ: EnginePath НЕ regular-файл ([ -f ] гейт) — engine-backup НЕ обновлён (cp на FIFO/устройство завис бы на open) — restore-источник: "+b+".prev (если был)") + `; elif cp -f ` + engineguard.EnginePath + ` ` + b + `.refresh.$$ 2>/dev/null && mv -f ` + b + `.refresh.$$ ` + b + ` 2>/dev/null && [ -f ` + b + ` ]; then :; else ` +
		`rm -f ` + b + `.refresh.$$ 2>/dev/null; if [ -d ` + b + ` ]; then rm -rf ` + b + `/` + path.Base(b) + `.refresh.$$; echo ` + shQuote("engine-guard: ГРОМКИЙ: путь "+b+" — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), бэкап НЕ обновлён") + `; else echo ` + shQuote("engine-guard: ГРОМКИЙ: engine-backup НЕ обновлён (cp/mv не прошли — ENOSPC/чтение EnginePath?) — restore-источник: "+b+".prev (если был)") + "; fi; fi\n"
}

// backupSeedLines — write-once первой/идемпотентной записи; та же
// tmp+mv-дисциплина design-5: частичный посев не должен становиться
// «существующим» бэкапом (гейт [ -f ] на следующий пропуск засчитал бы
// трамвай).
func backupSeedLines() string {
	b := engineguard.BackupPath
	return "[ -f " + b + ` ] || { if [ ! -f ` + engineguard.EnginePath + ` ]; then echo ` + shQuote("engine-guard: ГРОМКИЙ: EnginePath НЕ regular-файл ([ -f ] гейт) — engine-backup НЕ посеян (cp на FIFO/устройство завис бы на open) — у гарда нет restore-источника") + `; elif cp -f ` + engineguard.EnginePath + ` ` + b + `.seed.$$ 2>/dev/null && mv -f ` + b + `.seed.$$ ` + b + ` 2>/dev/null && [ -f ` + b + ` ]; then :; else ` +
		`rm -f ` + b + `.seed.$$ 2>/dev/null; if [ -d ` + b + ` ]; then rm -rf ` + b + `/` + path.Base(b) + `.seed.$$; echo ` + shQuote("engine-guard: ГРОМКИЙ: путь "+b+" — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), бэкап НЕ посеян") + `; else echo ` + shQuote("engine-guard: ГРОМКИЙ: engine-backup НЕ посеян (cp/mv не прошли — ENOSPC?) — у гарда нет restore-источника") + `; fi; fi; }` + "\n"
}

// enginePinScript — sh-исполнение вердикта. Line валидируется беллистами
// (splitValidPinLine); S1 (каскад-Е, C10 P3-6 — формулировка сужена до
// факта): ДАННЫЕ (Reason, строка пина) embed-ятся ТОЛЬКО через shQuote —
// квота гасит $()/backtick; «двойных кавычек в скрипте не остаётся» было
// шире правды: write-ветка с Substitute легально несёт двойные кавычки
// вокруг Литералов и внутренних переменных ($E/$EVN/$part-путь улики) —
// через них роутер-данные не едут; гейт
// TestEnginePinScript_KeepReasonInjection проверяет именно это.
// P3-3 (security, колесо-5): запись пина на всех write-ветках (first/same/
// upgrade/downgrade) — tmp+mv+read-back; «пин записан» печатается только по
// подтверждённому read-back (прежний `echo > pin` неатомарен и врал о
// результате при ENOSPC).
// F-3 (каскад-Е C4): при Substitute (доказанная подмена) байты живого
// EnginePath в backup НЕ едут ни на одной ветке; чужой сохраняется уликой
// в engine-backup/deploy-sing-box-<liveSha12> — та же форма, что у ipk
// (build-ipk.sh:134), суффикс с C5 — sha12 (S8: sha8 сталкивался у двух
// чужих). Суффикс — срез pinSHA_RE-валидного hex (shell-мет там
// невозможны по построению). pinWriteDowngrade/pinWriteUpgrade (легитимные,
// live sha == payload): перед refresh — mv backup→backup.prev (последний
// хороший restore-материал не сжигается, C5: ротация и на upgrade).
func enginePinScript(d enginePinDecision) string {
	var b strings.Builder
	evDir := path.Dir(engineguard.BackupPath)
	fmt.Fprintf(&b, "mkdir -p %s 2>/dev/null\n", evDir)
	// W8 design D5 (W8-D5): tmp-семейный свип НАЧАЛОМ скрипта, до ветвей
	// вердикта — на любой ветке (keep без улики в том числе) прошлый
	// оборванный прогон не оставляет мусора; паритет с postinst
	// (build-ipk.sh, свип над гейтами). ВНИМАНИЕ гейдам формы: строки свипа
	// — константы пакета (данные в них не embed-ятся), но несут двойные
	// кавычки при-loop-дисциплины (rm без word-splitting, класс F-4) —
	// TestEnginePinScript_KeepReasonInjection снимает блок перед проверкой.
	b.WriteString(tmpSweepLines())
	// Суффикс имени улики валидирован (pinSHA_RE на входе вердикта),
	// инъекции в shell нет по построению (C5: sha12 вместо sha8 — S8).
	evidence := ""
	if d.Substitute != "" && pinSHA_RE.MatchString(d.Substitute) {
		evidence = evidenceScript(evDir, d.Substitute)
	}
	switch d.Action {
	case pinKeep:
		b.WriteString("echo " + shQuote("engine-guard: ГРОМКИЙ WARN: живой пин НЕ перезаписан (deploy-путь) — "+d.Reason) + "\n")
		if evidence != "" {
			// точный путь улики (сверенный или -unverified) печатает сам
			// evidenceScript — дубль пути здесь только запутывал бы
			b.WriteString(evidence)
		}
		b.WriteString("echo " + shQuote("engine-guard:   restore-подсказка: "+engineguard.RestoreHint) + "\n")
		return b.String()
	case pinWriteFirst, pinWriteSame, pinWriteUpgrade, pinWriteDowngrade:
		ver, sha, ok := splitValidPinLine(d.Line)
		if !ok {
			return "echo " + shQuote("engine-guard: ГРОМКИЙ WARN: форма пина вне беллиста — пин НЕ записан ("+d.Reason+")") + "\n"
		}
		// P3-3 (security, колесо-5): запись пина — tmp+mv+read-back (форма
		// deployEpochStampScript, deploy.go): прежний `echo > engine.pin`
		// неатомарен (truncate-then-write: наблюдатель/демон на тике гарда
		// ловит ПУСТОЕ тело в окне перезаписи; обрыв = рваный пин). PIN_OK
		// решает и итоговую строку: «пин записан» печатается ТОЛЬКО по
		// read-back точной строкой, отказ — ГРОМКИЙ, прежнее значение на
		// диске цело. tmp.$$: имя unique на вызов (две гонки не затирают
		// друг друга), при осечке mv — снят, под пин не ложится.
		// C10 P3-5 (security P3-5): PIN_MV разделяет «mv отказал» (tmp снят,
		// дисковое значение ЦЕЛО) от «mv ок, read-back разошёлся» (прежний
		// пин ЗАМЕНЁН неподтверждёнными байтами) — прежняя одна строка на оба
		// случая врала про «значение не изменено» во второй.
		// W7 design F-3 (публикация; тег исправлен W8 quality P3-1): mv rc0 сам по себе не доказывает, что
		// пин лежит по цели — mv на КАТАЛОГ даёт rc0 и кладёт tmp ВНУТРЬ
		// (ложный успех «записан/подтверждён» при несуществующей цели).
		// [ -f PinPath ]-подтверждение после mv: нет файла → PIN_DIR —
		// отдельная ГРОМКАЯ строка вердикта + снятие осколка
		// (PinPath/<basename>.tmp.$$ — форма S99-cleanup).
		pin := engineguard.FormatPin(ver, sha)
		pinTmp := engineguard.PinPath + ".tmp.$$"
		fmt.Fprintf(&b, "PIN_MV=0; PIN_DIR=0; PIN_OK=0; if echo %s > %s 2>/dev/null && mv -f %s %s 2>/dev/null; then if [ -f %s ]; then PIN_MV=1; else PIN_DIR=1; rm -rf %s/%s.tmp.$$ 2>/dev/null; fi; else rm -f %s 2>/dev/null; fi; if [ $PIN_MV = 1 ] && grep -qxF %s %s 2>/dev/null; then PIN_OK=1; fi\n",
			shQuote(pin), pinTmp, pinTmp, engineguard.PinPath, engineguard.PinPath, engineguard.PinPath, path.Base(engineguard.PinPath), pinTmp, shQuote(pin), engineguard.PinPath)
		switch {
		case d.Substitute != "":
			// первая/та же декларация пишется (гард не должен остаться слепым),
			// но бэкап чужими байтами не сеется и не refresh'ится; улика —
			// в deploy-sing-box-* (версионные ветки сюда не доходят:
			// decideEnginePin переводит их в pinKeep).
			b.WriteString(evidence)
			b.WriteString("echo " + shQuote("engine-guard: подмена в окне unpack→pin (live sha ≠ payload): пин-декларация payload записана, бэкап НЕ тронут, чужой бинарь сохранён в engine-backup/deploy-sing-box-"+d.Substitute[:12]) + "\n")
		case d.Action == pinWriteUpgrade || d.Action == pinWriteDowngrade:
			// бэкап = объявленный движок (ipk accept-ветка: refresh при принятом пине);
			// C5: .prev-ротация на обеих ветках + tmp+mv (design-5).
			b.WriteString(backupRefreshLines())
		default:
			// write-once (preinst-семантика ipk): существующий restore-исходник не сжигаем
			b.WriteString(backupSeedLines())
		}
		// P3-3: вердикт записи — по read-back (PIN_OK), не по пути к нему.
		// C10 P3-6: S1-инвариант формулируется как «данные — только в
		// одинарной квоте»; $PIN_OK/$PIN_MV без кавычек — литералы 0/1 от
		// первых команд блока, split нереализуем (гейт
		// TestEnginePinScript_KeepReasonInjection).
		// C10 P3-5: три исхода вместо двух — «mv отказал» и «mv ок, но
		// read-back разошёлся» печатают РАЗНЫЕ строки (второй честно говорит,
		// что прежнее значение ЗАМЕНЕНО неподтверждёнными байтами).
		// W7 design F-3 + W7 design F-4 (parity, задача 4 брифа; F-7→F-3 —
		// W8 quality P3-1): четвёртый
		// исход — mv-в-каталог; набор ГРОМКИХ строк pin-write теперь
		// зеркалится в postinst build-ipk.sh побайтово (с нормализацией
		// PinPath↔$EG_PIN) — гейт TestBuildIpk_EvidenceParity_C9.
		fmt.Fprintf(&b, "if [ $PIN_OK = 1 ]; then echo %s; elif [ $PIN_MV = 1 ]; then echo %s; elif [ $PIN_DIR = 1 ]; then echo %s; else echo %s; fi\n",
			shQuote("engine-guard: пин записан deploy-путём: "+pin+" ("+d.Reason+")"),
			shQuote("engine-guard: ГРОМКИЙ WARN: mv temp-пина прошёл, но read-back разошёлся — содержимое пина НЕ подтверждено (проверь cat "+engineguard.PinPath+"); прежняя декларация перезаписана неподтверждёнными байтами"),
			shQuote("engine-guard: ГРОМКИЙ WARN: путь "+engineguard.PinPath+" — КАТАЛОГ (mv temp-пина положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), пин НЕ опубликован, проверь ls -ld "+engineguard.PinPath),
			shQuote("engine-guard: ГРОМКИЙ WARN: пин НЕ записан (tmp или mv отказали — ENOSPC/flash read-only?) — дисковое значение не изменено, гард остаётся на прежнем пине"))
		return b.String()
	}
	return ""
}

// splitValidPinLine — разбор и валидация строки пина для подстановки в
// скрипт: оба поля обязана проходить беллистам (пустая версия легальна —
// sha-only пин читается гардом).
func splitValidPinLine(line string) (ver, sha string, ok bool) {
	if line == "" {
		return "", "", false
	}
	p, err := engineguard.ParsePin(line)
	if err != nil {
		return "", "", false
	}
	if p.SHA256 != "" && !pinSHA_RE.MatchString(p.SHA256) {
		return "", "", false
	}
	if p.Version != "" && !pinVerRE.MatchString(p.Version) {
		return "", "", false
	}
	return p.Version, p.SHA256, true
}

// shQuote — одиночное квотирование для констант из беллиста (внутренних
// кавычек в валидных значениях не бывает; страховка от будущих правок —
// одинарная кавычка экранируется разрывом кавотации).
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// enginePinStep — стадия Files(): записать/удержать engine.pin поверх
// выложенного payload. Красная ветка sha-ошибки = failures++ (пин —
// контракт deploy-пути с v1.19.6: без него гард слеп, это не «шум»).
func (r *Runner) enginePinStep() {
	if r.dry {
		fmt.Printf("  %s engine-guard: пин движка (dry-run, пропущен)\n", r.mark(true))
		return
	}
	// L6 (v1.19.8): пин считаем с ВЫБРАННОЙ ветки payload (r.payload()) —
	// sha движка должен описывать тот sing-box, что реально лег на роутер
	// (иначе гард пинует чужую ветку).
	sha, err := payloadEngineSHA(r.payload())
	if err != nil {
		r.failures++
		fmt.Printf("  %s engine-guard: sha256 sing-box из payload не вычислен (%v) — engine.pin НЕ записан: подмена движка на этом стеке невидима гарду\n", r.mark(false), err)
		return
	}
	out := r.step("engine-guard: проба пина и версии движка", enginePinProbeScript())
	nonce := probeNonce(out)
	// Маркеры пробы потеряны (клип транспорта между BEGIN/END) или nonce-
	// строка не прочитана (мусор/обрыв до первой команды скрипта) — состояние
	// пина НЕИЗВЕСТНО: «пина нет» от «пина не дочитали» отличается ровно
	// наличием закрытия nonce-области. Запись при неизвестности могла бы
	// тихо сместить живой пин (тот же класс регресса, что upgrade-over-live)
	// — пропускаем громко; следующий прогон/гард демона повторит картину.
	// S1 (C5): проверка nonce-маркированная — статическая подделка маркеров
	// из атакерского вывода больше не имитирует «полную пробу».
	// F-3 (C6): полнота области пина = заслуживающая доверия форма из
	// probeRegion (END до сентинела EGPOK-$N) — маркеры есть, но сентинел
	// отрезан/подменён без будущего закрытия = та же «неизвестность»,
	// запись пропущена.
	if _, _, pinOK := probeRegion(out, "PIN", nonce); nonce == "" || !pinOK {
		fmt.Printf("  %s engine-guard: проба пина обрезана (nonce-маркеры/сентинел EGPIN-*,EGPOK-* не дочитаны) — состояние engine.pin неизвестно, запись пропущена (живой пин не регрессится)\n", r.warnMark())
		return
	}
	pinStr, hasPin, ver, liveSHA := parseEngineProbe(out)
	var old engineguard.Pin
	oldOK := false
	if hasPin {
		if p, perr := engineguard.ParsePin(pinStr); perr == nil {
			old, oldOK = p, true
		} else {
			// нечитаемый живой пин = «нет истории» — зеркало ipk (EG_OLD_SHA
			// пуст → декларация принимает), ГРОМКО, а не тихо поверх мусора
			oldOK = false
		}
	}
	d := decideEnginePin(old, oldOK, ver, sha, liveSHA)
	if hasPin && !oldOK && d.Action == pinWriteFirst {
		d.Reason = "живой пин нечитаем — " + d.Reason
	}
	// W9 security P3-1 (Go-зеркало ipk write-ветки, build-ipk.sh «sha движка
	// НЕ замерен …»): неизмеренная sha живого движка на WRITE-клетках
	// deploy-пути (первая запись / та же декларация) больше не молчит в
	// консоли: пин пишется декларацией payload (гард без него слеп — это
	// осознанный fail-open), но детект подмены слеп, и write-once seed
	// бэкапа берётся из непроверенных байров. Стиль строки — зеркало ipk
	// (причины тем же перечнем), НЕ гром-keep: keep-ветка печатает свою
	// форму ниже. Это консоль step-контура (fmt.Printf), не генерируемый
	// скрипт: множество pin-write loud-строк enginePinScript↔postinst
	// (гейт TestBuildIpk_EvidenceParity_C9) не затронут.
	if (d.Action == pinWriteFirst || d.Action == pinWriteSame) && !pinSHA_RE.MatchString(liveSHA) {
		fmt.Printf("  %s engine-guard: ГРОМКИЙ: sha живого движка не замерена ([ -f ] гейт / нет applet sha256sum / обрезка timeout пробы) — детект чужого не работоспособен; пин пишется декларацией payload (deploy-путь), сверь руками: sha256sum %s и cat %s\n",
			r.warnMark(), engineguard.EnginePath, engineguard.PinPath)
	}
	name := "engine-guard: engine.pin (version+sha256, формат ipk)"
	if d.Substitute != "" && d.Action != pinKeep {
		// F-3: подмена доказана, но декларация пишется (первая/та же) —
		// оператор обязан видеть это ДО шага: бэкап не посеян/не refresh'нут,
		// на поле живёт чужой бинарь (разбор — по улике deploy-sing-box-*).
		fmt.Printf("  %s engine-guard: ГРОМКИЙ: подмена в окне unpack→pin — sha256 живого EnginePath ≠ payload; пин-декларация payload записана, бэкап НЕ тронут, чужой сохранён в engine-backup/deploy-sing-box-%s\n",
			r.warnMark(), d.Substitute[:12])
	}
	if d.Action == pinKeep {
		// ГРОМКАЯ консольная строка до шага: удержание пина видно в stdout
		// независимо от того, что эхо живёт в скрипте роутера (шаг зелёный —
		// верб не падал; предупреждение не «провал», а вердикт).
		fmt.Printf("  %s engine-guard: ГРОМКИЙ: живой пин НЕ перезаписан (deploy-путь) — %s; restore-подсказка: %s\n",
			r.warnMark(), d.Reason, engineguard.RestoreHint)
		name = "engine-guard: пин держится — " + d.Reason
	}
	if d.Action == pinWriteDowngrade {
		// D-F3 (каскад-Е): смещение пина вниз видно оператору в консоли ДО
		// шага (эхо живёт в скрипте роутера) — верб не падал, это вердикт.
		fmt.Printf("  %s engine-guard: ГРОМКИЙ: живой пин смещён вниз deploy-путём — %s\n", r.warnMark(), d.Reason)
		name = "engine-guard: пин смещён вниз — " + d.Reason
	}
	if script := enginePinScript(d); script != "" {
		r.step(name, script)
	}
}

// pinVerDisplay — санитизированный view версии живого пина для loud-строк
// (S1, каскад-Е): поле гарда ParsePin принимает произвольный токен
// version=… (engineguard.go:209-211), а Reason embed-ится и в sh-echo
// роутера, и в терминал оператора. Сырой токен = канал инъекции
// (скомпрометированный pin-файл — ровно threat-класс гарда); вне
// pinVerRE — placeholder, числовой смысл сравнения при этом не теряется
// (pinVerParts и так читает только цифры).
func pinVerDisplay(v string) string {
	if v == "" {
		return "без-label"
	}
	if !pinVerRE.MatchString(v) {
		return "нечитаемая версия"
	}
	return v
}
