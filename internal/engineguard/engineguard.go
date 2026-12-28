// Package engineguard — гард полевого движка (k8-план v1.19.4, P1-2).
//
// Инцидент 25.12: релизный ipk 1.19.3 подменил полевой движок
// /opt/sbin/sing-box 1.14.11 на 1.14.10 — восстановлен вручную из бэкапа ДО
// рестарта. Гард делает подмену ВИДИМОЙ и восстановимой:
//
//   - объявленный пин живёт в установленной конфиг-точке
//     /opt/etc/kgate/engine.pin («version=X sha256=Y»), пишет его ipk-постинст
//     из СБОРОЧНЫХ деклараций (Makefile SB_DECL_VER + sha256 упакованного
//     бинаря) — источник пина не зависит от порядка мерджей ног поезда;
//   - проверка (sha256 + версия) выполняется при старте демона и в
//     `kgate update` (перед рестартом сервиса); расхождение = ГРОМКИЙ WARN
//   - restore-подсказка;
//   - бэкап последнего объявленного движка /opt/etc/kgate/engine-backup/
//     sing-box: write-once при установке (preinst), refresh демоном при
//     совпадении с пином — restore-источник при подмене.
//
// Гард — наблюдаемость, НЕ kill-switch: расхождение не глушит туннель
// (availability first), решение за оператором.
package engineguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Пути — var, не const (seam каскад-Е C5-deploy): значения каноничны, в
// проде не меняются; var нужен интеграционным тестам пробы/скрипта пина
// на живом sh (форж-фикстуры в песочнице вместо /opt). Дефолты ниже —
// единственный источник.
var (
	// PinPath — установленная конфиг-точка объявленного пина движка
	// (пишется ipk-постинстом из сборочных деклараций).
	PinPath = "/opt/etc/kgate/engine.pin"
	// EnginePath — полевой движок (дефолт daemon.singbox_bin).
	EnginePath = "/opt/sbin/sing-box"
	// BackupPath — бэкап последнего объявленного движка (restore-источник).
	BackupPath = "/opt/etc/kgate/engine-backup/sing-box"
)

const (
	// StatePath — файл-щеколда loud-эмиссии гарда (v1.19.5 B3): ключ
	// последнего ГРОМКОГО mismatch-вердикта, чтобы тик гарда при НЕИЗМЕННОМ
	// состоянии не клал в kgate.log повторный полный WARN-блок (log-once per
	// state, re-arm на смене состояния). Пишет только демон; одна строка.
	StatePath = "/opt/etc/kgate/engine.guard-state"
)

// RestoreHint — подсказка восстановления (одно действие + рестарт сервиса).
const RestoreHint = "cp /opt/etc/kgate/engine-backup/sing-box /opt/sbin/sing-box && /opt/etc/init.d/S99kgate restart"

// Status — вердикт гарда. Match — движок подтверждён пином; Mismatch —
// НЕ подтверждён (ГРОМКИЙ WARN); NoPin — легаси-инсталляция без пина
// (тихий пропуск); NoEngine/BadPin — громкие аномалии окружения.
type Status string

const (
	StatusMatch    Status = "match"
	StatusMismatch Status = "mismatch"
	StatusNoPin    Status = "no-pin"
	StatusNoEngine Status = "no-engine"
	StatusBadPin   Status = "bad-pin"
)

// Pin — объявленный пин: версия и/или sha256 движка. Оба поля опциональны
// по отдельности (пин с одним version слабее — чек по версии); валидный
// пин несёт хотя бы одно.
type Pin struct {
	Version string
	SHA256  string
}

// String — рендер пина для логов (sha — 12-символьный префикс).
func (p Pin) String() string {
	switch {
	case p.Version != "" && p.SHA256 != "":
		return fmt.Sprintf("version=%s sha256=%s…", p.Version, ShortSHA(p.SHA256))
	case p.Version != "":
		return "version=" + p.Version
	case p.SHA256 != "":
		return "sha256=" + ShortSHA(p.SHA256) + "…"
	default:
		return "(пустой пин)"
	}
}

// Result — итог проверки. Reason — человекочитаемая причина (для WARN).
type Result struct {
	Status       Status
	Pin          Pin
	FoundSHA     string // sha256 полевого бинаря ("" если не вычислен)
	FoundVersion string // версия из вывода движка (best-effort, может быть пуста)
	Reason       string
}

// Match reports whether the guard confirmed the field engine against the pin.
func (r Result) Match() bool { return r.Status == StatusMatch }

// Loud renders the loud WARN verdict (multi-line, ready for logging).
func (r Result) Loud() []string {
	lines := []string{
		"engine-guard: ГРОМКИЙ WARN: полевой движок " + EnginePath + " НЕ соответствует объявленному пину (" + r.Reason + ")",
		"engine-guard:   пин:  " + r.Pin.String(),
	}
	found := "sha256="
	if r.FoundSHA != "" {
		found += ShortSHA(r.FoundSHA) + "…"
	} else {
		found += "?"
	}
	if r.FoundVersion != "" {
		found += " version=" + r.FoundVersion
	}
	lines = append(lines, "engine-guard:   поле: "+found)
	lines = append(lines, "engine-guard:   restore: "+RestoreHint)
	return lines
}

// ShortSHA — префикс sha для логов (отпечаток, не значение — правило секретов
// здесь не про секреты, а про ширину строки в журнале).
func ShortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// stateKey — ключ состояния loud-эмиссии: статус + sha пина + sha находки.
// Sha авторитетнее version-label (Check считает так же); version в ключ не
// входит — пин с тем же sha и переписанным label не должен перезвонить
// полным WARN-блоком на каждом тике.
func (r Result) stateKey() string {
	return "status=" + string(r.Status) + " pin=" + r.Pin.SHA256 + " found=" + r.FoundSHA
}

// repeatLine — одна строка-повтор для тика над НЕИЗМЕННЫМ состоянием
// (v1.19.5 B3: «одна строка на тик гарда»): состояние по-прежнему сломано,
// restore-подсказка сохраняется — тик обязан остаться наблюдаемым.
func (r Result) repeatLine() string {
	return "engine-guard: повтор: полевой движок всё ещё НЕ соответствует пину (" + r.Reason +
		") — без изменений с прошлой проверки; restore: " + RestoreHint
}

// LoudTick — строки громкого mismatch-вердикта для ОДНОГО тика гарда с
// log-once-щеколдой (v1.19.5 B3, поле: restart-окна штормов клали в kgate.log
// полный 4-строчный WARN-блок повторно на каждый старт демона — гард был
// stateless). Первое появление состояния или его СМЕНА — полный рендер
// Loud() + запись ключа в statePath; ПОВТОР того же состояния — одна строка
// repeatLine(). Причина дубля устранена в источнике — вердикт гарда получает
// память о последней эмиссии (щеколда), а не фильтр на выводе.
//
// Щеколда нечитаема/чужая/битая → трактуется как «истории нет» (полный
// громкий рендер): громкость предупреждения важнее дедупликации. Ошибка
// ЗАПИСИ щеколды вердикт не меняет (следующий тик снова громкий — fail-loud
// в сторону шума). Match/NoPin снимают щеколду через ClearState (re-arm:
// следующий mismatch снова громкий с первого тика).
func (r Result) LoudTick(statePath string) []string {
	key := r.stateKey()
	if st, err := os.ReadFile(statePath); err == nil && strings.TrimSpace(string(st)) == key {
		return []string{r.repeatLine()}
	}
	_ = os.WriteFile(statePath, []byte(key), 0o644) // ошибка не валит тик (см. доку)
	return r.Loud()
}

// ClearState — снять щеколду (re-arm): вызывается при Match/NoPin — состояние
// больше не mismatch, следующая громкая аномалия обязана прозвенеть полным
// блоком с первого тика. Отсутствие файла — не ошибка; ошибка удаления
// (права/ROFS) молча игнорируется: щеколда — оптимизация шума, её провал
// не может сломать тик гарда.
func ClearState(statePath string) {
	_ = os.Remove(statePath)
}

// FormatPin — каноническая строка пина («version=<v> sha256=<hex>»), тот же
// шаблон, что пишет ipk postinst (scripts/build-ipk.sh: echo
// "version=$EG_DECL_VER sha256=$EG_DECL_SHA" > $EG_PIN). Оба поля могут быть
// пустыми по отдельности (weak-пин читается ReadPin/ParsePin); паритет
// двух писателей (ipk + deploy, E4-F1) пиннит тестами формат.
func FormatPin(version, sha string) string {
	return "version=" + version + " sha256=" + sha
}

// ReadPin parses the pin file: one line "version=<v> sha256=<hex>", both
// tokens optional, at least one required. Extra whitespace tolerated; keys
// are matched by prefix anywhere on the line (busybox-sh writers, future
// fields appended must not break the parser).
func ReadPin(path string) (Pin, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Pin{}, err
	}
	line := strings.TrimSpace(string(b))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i]) // одна строка пина; хвост игнорируем
	}
	return ParsePin(line)
}

// ParsePin — разбор ОДНОЙ строки пина (та же семантика, что у файла в
// ReadPin): второй писатель пина (deploy-путь) получает тот же парсер без
// файловых сеамов.
func ParsePin(line string) (Pin, error) {
	line = strings.TrimSpace(line)
	var p Pin
	for _, tok := range strings.Fields(line) {
		switch {
		case strings.HasPrefix(tok, "version="):
			p.Version = strings.TrimPrefix(tok, "version=")
		case strings.HasPrefix(tok, "sha256="):
			p.SHA256 = strings.ToLower(strings.TrimPrefix(tok, "sha256="))
		}
	}
	if p.Version == "" && p.SHA256 == "" {
		return Pin{}, fmt.Errorf("пин без ключей version/sha256: %q", line)
	}
	if p.SHA256 != "" && len(p.SHA256) != 64 {
		return Pin{}, fmt.Errorf("sha256 пина не 64 hex-символа (%d)", len(p.SHA256))
	}
	return p, nil
}

// SHA256File — sha256 файла потоком (движок ~11МБ; aarch64/mipsle считают
// за доли секунды — чек при каждом старте демона допустим).
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// engineVersionFn — сеам тестов: как получить версию движка (nil = прод-exec).
var engineVersionFn func(bin string) (string, error)

// engineVersionRE — первый semver-токен в выводе `sing-box version`
// ("version 1.14.11" / "sing-box version 1.14.11 …"). Паттерн — константа,
// MustCompile на нём не падает.
var engineVersionRE = regexp.MustCompile(`\d+\.\d+\.\d+`)

// engineVersion — версия из вывода `<bin> version` (первая строка, semver-
// токен). Best-effort: провал exec не валит чек — sha авторитетнее.
func engineVersion(bin string) (string, error) {
	if engineVersionFn != nil {
		return engineVersionFn(bin)
	}
	return execEngineVersion(bin)
}

// EngineVersionFromOutput — первый semver-токен в выводе `sing-box version`
// (тот же скан, что у execEngineVersion: демоновская проба и deploy-проба
// (E4-F1) парсят вывод ОДИНАКОВО — близнецы, чиним вместе). Пусто = токен
// не найден (битый/чужой вывод — не ошибка, а «версия не измерена»).
func EngineVersionFromOutput(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if m := engineVersionRE.FindString(line); m != "" {
			return m
		}
	}
	return ""
}

// execEngineVersion — прод-получение версии: запуск движка с аргументом
// version (read-only), бюджет 5с (чужой/битый бинарь может висеть — бюджет
// не даёт старту демона застрять на гарде).
func execEngineVersion(bin string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return "", err
	}
	if m := EngineVersionFromOutput(string(out)); m != "" {
		return m, nil
	}
	return "", fmt.Errorf("semver-токен не найден в выводе %q version", bin)
}

// Check — вердикт гарда для движка enginePath против пина pinPath. Никогда
// не паникует и не возвращает error-механику: аномалии окружения — статусы,
// решение (глушить/менять/рестартить) всегда за вызывающим.
func Check(enginePath, pinPath string) Result {
	if _, err := os.Stat(enginePath); err != nil {
		return Result{Status: StatusNoEngine, Reason: "файл движка не найден: " + err.Error()}
	}
	pin, err := ReadPin(pinPath)
	if os.IsNotExist(err) {
		return Result{Status: StatusNoPin, Reason: "пин отсутствует (легаси-инсталляция; пин пишет ipk ≥ v1.19.4)"}
	}
	if err != nil {
		return Result{Status: StatusBadPin, Reason: "пин нечитаем: " + err.Error()}
	}
	foundSHA, shaErr := SHA256File(enginePath)
	foundVer, verErr := engineVersion(enginePath)
	if shaErr != nil {
		// sha не вычислен — тождество движка не подтверждено ничем: fail-loud.
		return Result{Status: StatusMismatch, Pin: pin, FoundVersion: foundVer,
			Reason: "sha256 движка не вычислен: " + shaErr.Error()}
	}
	res := Result{Status: StatusMatch, Pin: pin, FoundSHA: foundSHA, FoundVersion: foundVer}
	if pin.SHA256 != "" && foundSHA != pin.SHA256 {
		res.Status = StatusMismatch
		res.Reason = "sha256 расходится"
		return res
	}
	if pin.Version != "" && foundVer != "" && foundVer != pin.Version {
		if pin.SHA256 != "" {
			// sha совпал, а version-label пина нет: пин внутренне противоречив
			// (метаданные устарели) — движок при этом ТОТ САМЫЙ артефакт.
			res.Reason = "sha256 совпал, но version-label пина (" + pin.Version +
				") не равен версии бинаря (" + foundVer + ") — пин устарел, переустанови ipk"
			return res
		}
		res.Status = StatusMismatch
		res.Reason = "версия расходится (пин без sha256 — чек по version-label)"
		return res
	}
	if verErr != nil && pin.Version != "" && pin.SHA256 == "" {
		// единственный критерий — версия, а исполнить движок не удалось:
		// тождество не подтверждено.
		res.Status = StatusMismatch
		res.Reason = "версия движка не получена: " + verErr.Error()
		return res
	}
	res.Reason = "движок подтверждён пином"
	return res
}

// EnsureBackup — refresh бэкапа последнего объявленного движка. Вызывается
// ТОЛЬКО при Match (движок подтверждён пином — он и есть restore-источник);
// при Mismatch бэкап не трогается никогда. Бэкап, уже равный движку по
// sha256, не переписывается (каждый бут демона не жжёт flash впустую).
// tmp+rename — атомарная замена (обрыв посреди копии не оставляет
// полусохранённый restore-исходник).
func EnsureBackup(enginePath, backupPath string) error {
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
		return err
	}
	if same, err := sameFileContent(enginePath, backupPath); err == nil && same {
		return nil
	}
	tmp := backupPath + ".tmp"
	src, err := os.Open(enginePath)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, st.Mode()|0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, backupPath)
}

// sameFileContent — дешёвая сверка двух файлов по sha256; ошибки чтения
// (в т.ч. отсутствие файла) = «не равны».
func sameFileContent(a, b string) (bool, error) {
	sa, errA := SHA256File(a)
	sb, errB := SHA256File(b)
	if errA != nil || errB != nil {
		return false, fmt.Errorf("сверка файлов не удалась (%v / %v)", errA, errB)
	}
	return sa == sb, nil
}
