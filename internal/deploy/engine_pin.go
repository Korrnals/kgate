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
// версия/другие байты (tamper 25.12), sha-мусор, возраст не измерен — держим.
// Расхождение с ipk (осознанное): ipk при отказе откатывает движок из бэкапа;
// deploy только что сам выложил payload — откатывать «свои же руки» скриптом
// нельзя, в keep-ветке mismatch видит демон на тике гарда (шум intended,
// restore-подсказка в loud-строке).
// S1 (security, каскад-Е): old.Version из врайтего пина проходит ParsePin без
// валидации — в Reason/echo/терминал он едет только через pinVerDisplay.

package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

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

// enginePinProbeScript — ОДНА проба: живой пин (первая строка) + версия
// движка. EGPIN-* деляют области; вывод движка best-effort (head -2) под
// бюджетом timeout 5 (F5, каскад-Е: чужой/битый бинарь не вешает ssh-сессию
// деплоя; busybox timeout есть — семья execEngineVersion ctx 5s).
const enginePinProbeScript = `echo "EGPIN-BEGIN"; [ -f ` + engineguard.PinPath + ` ] && head -1 ` + engineguard.PinPath + ` 2>/dev/null; echo "EGPIN-END"; timeout 5 ` + engineguard.EnginePath + ` version 2>/dev/null | head -2`

// pinProbeRE — области пробы (DOTALL-режим не нужен: маркеры на своих
// строках, флаг (?s) для тела пина, если cat вернёт несколько строк).
var pinProbeRE = regexp.MustCompile(`(?s)EGPIN-BEGIN\n?(.*?)EGPIN-END`)

// parseEngineProbe — разбор вывода enginePinProbeScript: (строка пина,
// пин есть, версия движка). Отсутствие маркеров = транспорт обрезал
// вывод: пина нет, версия не измерена (дальше решит decide/step-гейт).
func parseEngineProbe(out string) (string, bool, string) {
	m := pinProbeRE.FindStringSubmatch(out)
	if m == nil {
		return "", false, ""
	}
	pin := ""
	for _, l := range strings.Split(m[1], "\n") {
		if t := strings.TrimSpace(l); t != "" {
			pin = t
			break
		}
	}
	ver := engineguard.EngineVersionFromOutput(out[strings.Index(out, "EGPIN-END")+len("EGPIN-END"):])
	return pin, pin != "", ver
}

type enginePinAction int

const (
	pinWriteFirst     enginePinAction = iota // пина нет/нечитается/без sha — пишем, бэкап write-once
	pinWriteSame                             // sha payload == sha пина — та же декларация (идемпотентно)
	pinWriteUpgrade                          // payload строго НОВЕЕ живого пина — принимаем, бэкап refresh
	pinWriteDowngrade                        // payload строго СТАРШЕ — D-F3: пишем ГРОМКО (смещён вниз), бэкап refresh
	pinKeep                                  // tamper (равная версия/другие байты) / sha-мусор / возраст не измерен
)

// enginePinDecision — вердикт писателя deploy-пути. Line — строка пина
// (пусто для pinKeep), Reason — человекочитаемая причина (loud-строки).
type enginePinDecision struct {
	Action enginePinAction
	Line   string
	Reason string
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
// newSHA — sha entry из payload). D-F3 (каскад-Е): смещение вниз на
// deploy-пути — write loud; keep остаётся за tamper/sha-мусором/возрастом.
func decideEnginePin(old engineguard.Pin, oldOK bool, newVer, newSHA string) enginePinDecision {
	oldVer := pinVerDisplay(old.Version) // S1: сырой old.Version в Reason не едет
	if !pinSHA_RE.MatchString(newSHA) {
		// sha из payloadEngineSHA всегда валидный hex64; ветка — страховка
		// против вызова с пустой декларацией (мусор в пин не пишется).
		return enginePinDecision{Action: pinKeep, Reason: "sha256 payload не вычислен — пин не пишется"}
	}
	if !oldOK {
		return enginePinDecision{Action: pinWriteFirst, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: "пина поля нет/нечитаем — первая запись deploy-путём"}
	}
	if old.SHA256 == "" {
		return enginePinDecision{Action: pinWriteFirst, Line: engineguard.FormatPin(newVer, newSHA),
			Reason: "живой пин без sha256 (легаси/рука) — заменяется декларацией"}
	}
	if old.SHA256 == newSHA {
		ver := newVer
		if ver == "" {
			ver = old.Version // sha тот же, версия не измерена — label не теряем
		}
		return enginePinDecision{Action: pinWriteSame, Line: engineguard.FormatPin(ver, newSHA),
			Reason: "sha256 payload совпадает с пином — та же декларация"}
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

// enginePinScript — sh-исполнение вердикта. Line валидируется беллистами
// (splitValidPinLine); S1 (каскад-Е): Reason embed-ится ТОЛЬКО через shQuote —
// квота гасит $()/backtick, двойных кавычек в скрипте не остаётся.
func enginePinScript(d enginePinDecision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mkdir -p /opt/etc/kgate/engine-backup 2>/dev/null\n")
	switch d.Action {
	case pinKeep:
		b.WriteString("echo " + shQuote("engine-guard: ГРОМКИЙ WARN: живой пин НЕ перезаписан (deploy-путь) — "+d.Reason) + "\n")
		b.WriteString("echo " + shQuote("engine-guard:   restore-подсказка: "+engineguard.RestoreHint) + "\n")
		return b.String()
	case pinWriteFirst, pinWriteSame, pinWriteUpgrade, pinWriteDowngrade:
		ver, sha, ok := splitValidPinLine(d.Line)
		if !ok {
			return "echo " + shQuote("engine-guard: ГРОМКИЙ WARN: форма пина вне беллиста — пин НЕ записан ("+d.Reason+")") + "\n"
		}
		fmt.Fprintf(&b, "echo %s > %s\n", shQuote(engineguard.FormatPin(ver, sha)), engineguard.PinPath)
		switch d.Action {
		case pinWriteUpgrade, pinWriteDowngrade:
			// бэкап = объявленный движок (ipk accept-ветка: безусловный refresh)
			fmt.Fprintf(&b, "cp -f %s %s 2>/dev/null || true\n", engineguard.EnginePath, engineguard.BackupPath)
		default:
			// write-once (preinst-семантика ipk): существующий restore-исходник не сжигаем
			fmt.Fprintf(&b, "[ -f %s ] || cp -f %s %s 2>/dev/null || true\n", engineguard.BackupPath, engineguard.EnginePath, engineguard.BackupPath)
		}
		fmt.Fprintf(&b, "echo %s\n", shQuote("engine-guard: пин записан deploy-путём: "+engineguard.FormatPin(ver, sha)+" ("+d.Reason+")"))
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
	sha, err := payloadEngineSHA(Payload)
	if err != nil {
		r.failures++
		fmt.Printf("  %s engine-guard: sha256 sing-box из payload не вычислен (%v) — engine.pin НЕ записан: подмена движка на этом стеке невидима гарду\n", r.mark(false), err)
		return
	}
	out := r.step("engine-guard: проба пина и версии движка", enginePinProbeScript)
	// Маркеры пробы потеряны (клип транспорта между BEGIN/END) — состояние
	// пина НЕИЗВЕСТНО: «пина нет» от «пина не дочитали» отличается ровно
	// наличием EGPIN-END. Запись при неизвестности могла бы тихо сместить
	// живой пин (тот же класс регресса, что upgrade-over-live) — пропускаем
	// громко; следующий прогон/гард демона повторит картину.
	if !strings.Contains(out, "EGPIN-BEGIN") || !strings.Contains(out, "EGPIN-END") {
		fmt.Printf("  %s engine-guard: проба пина обрезана (маркеры EGPIN-* не дочитаны) — состояние engine.pin неизвестно, запись пропущена (живой пин не регрессится)\n", r.warnMark())
		return
	}
	pinStr, hasPin, ver := parseEngineProbe(out)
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
	d := decideEnginePin(old, oldOK, ver, sha)
	if hasPin && !oldOK && d.Action == pinWriteFirst {
		d.Reason = "живой пин нечитаем — " + d.Reason
	}
	name := "engine-guard: engine.pin (version+sha256, формат ipk)"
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
