package daemon

// logs_api.go — тело GET /api/v1/logs (волна C C4b, вишлист №10, карточка
// 68a885ef: ночной TL смотрел логи ssh-tail'ом — `kgate logs` не покрывал
// singbox.log и не умел следить/фильтровать).
//
// Контракт:
//   - БЕЗ параметров — прежний вывод байт-в-байт (kgate.log tail 40 +
//     '--- boot ---' + boot tail 10): панель и старые клиенты не видят
//     разницы (surface-декларация, CR-075);
//   - file=kgate|singbox|boot|all — выбор sink'ов (дефолт kgate);
//   - lines=N — хвост каждого sink'а (дефолт 40, потолок 500);
//   - offset=N + ОДИН sink — дельта байт от offset (follow-протокол клиента:
//     размер файла возвращается в X-Kgate-Log-Size, клиент ведёт offset
//     следующего опроса; ротация на лету исключена — размер приходит с
//     каждым ответом). Размер ставится при ОДНОМ sink НЕЗАВИСИМО от offset:
//     ПЕРВЫЙ poll follow клиента шлёт file=&lines= без offset и сразу
//     требует заголовок (internal/client/opsview.go logsFollow) — без него
//     клиент уходит в ветку «демон без follow-протокола» и follow молча
//     деградирует в one-shot tail (находка P1 аудита 1.19.6, карточка
//     a9903148; пин-проба logs_follow_header_probe_test.go).
//
// Ловушки поля учтены на КЛИЕНТЕ (internal/client/logs.go): ANSI/CR/NUL
// вычищаются при выводе (полевые логи несут \x1b[K — grep по сырым байтам
// молча матчит «binary file»); транспорт чтения — тот же sh с таймаутом
// (seam shFn для тестов), пути — только из конфига/procManager, не из ввода.
//
// b83f0d40-граница не задета: это операторский verb чтения файлов (прецедент
// прежнего handler'а), не status() — но и здесь ноль ndm-вербов.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"kgate/internal/logclass"
)

// sbLogSummary — строка-сводка ERROR-стены движка для НАШИХ проекций
// (волна G, нога D, G5-2; поле v1.19.6: singbox.log 43 МБ с ~0.5
// `ERROR … direct-ru … timeout` в минуту — ожидаемый шум провайдерских
// блокировок прямого RU-пути, под которым тонут реальные сбои).
//
// Дисциплина: сырой лог НЕ вычищается (это файл sing-box, не артефакт
// kgate) — классификация только на проекции: `kgate logs singbox` / all
// (этот путь) и панель (logsHandler зовёт ту же функцию). Критерии —
// internal/logclass + docs/admin/operations.md (секция «Гигиена логов»).
// Возвращает пустую строку, когда ERROR-строк нет вообще: тихий хвост не
// заслуживает дополнительной строки (шум не лечим шумом).
func sbLogSummary(raw string) string {
	s := logclass.ScanSingbox(strings.Split(raw, "\n"))
	if s.Errors == 0 {
		return ""
	}
	sum := s.Line()
	if s.Actionable > 0 {
		// реальный сбой не должен тонуть в стене: сводка звучит громче
		// («actionable» без нуля — это уже red-flag, пометка подчёркивает)
		sum += " — ГРОМКО: actionable ERROR в хвосте, разбор kgate logs singbox"
	}
	return "(" + sum + " — классификация kgate, сырой лог не изменён; критерии: docs/admin/operations.md)\n"
}

// logSink — один файл лога: метка (заголовок блока) + путь.
type logSink struct {
	label string
	path  string
}

// logsSinkPath — путь sink'а sing-box: logfile procManager'а (источник,
// которым пишет сам движок); mgr без procs (тестовые демоны) — поле конфига.
func (d *Daemon) logsSinkPath() string {
	if d.mgr != nil && len(d.mgr.procs) > 0 && d.mgr.procs[0].logfile != "" {
		return d.mgr.procs[0].logfile
	}
	return d.cfg.Daemon.SingBoxLog
}

// logsAPI — сборка тела ответа. hdr — заголовки ответа (follow-размер).
func (d *Daemon) logsAPI(q url.Values, hdr http.Header) string {
	lines := 40
	if raw := q.Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			lines = n
		}
	}
	if lines < 1 {
		lines = 1
	}
	if lines > 500 {
		lines = 500
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			offset = n
		}
	}
	file := q.Get("file")

	// ЛЕГАСИ: ни одного параметра — прежние байты (kgate 40 + boot 10).
	if file == "" && q.Get("lines") == "" && q.Get("offset") == "" {
		boot := strings.Replace(d.cfg.Daemon.Log, "kgate.log", "kgate-boot.log", 1)
		return sh(fmt.Sprintf("tail -40 %s; echo '--- boot ---'; tail -10 %s",
			strconv.Quote(d.cfg.Daemon.Log), strconv.Quote(boot)))
	}

	boot := strings.Replace(d.cfg.Daemon.Log, "kgate.log", "kgate-boot.log", 1)
	all := []logSink{
		{label: "kgate", path: d.cfg.Daemon.Log},
		{label: "singbox", path: d.logsSinkPath()},
		{label: "boot", path: boot},
	}
	var sinks []logSink
	switch file {
	case "", "kgate", "singbox", "boot", "all":
	default:
		return fmt.Sprintf("(неизвестный sink %q — file=kgate|singbox|boot|all)", file)
	}
	if file == "" || file == "all" {
		sinks = all
	} else {
		for _, s := range all {
			if s.label == file {
				sinks = append(sinks, s)
			}
		}
	}

	// follow-протокол: ровно один sink — размер файла идёт в X-Kgate-Log-Size
	// с КАЖДЫМ ответом, НЕЗАВИСИМО от offset: ПЕРВЫЙ poll follow клиента шлёт
	// file=&lines= без offset и сразу требует заголовок (находка P1 аудита
	// 1.19.6; пин-проба logs_follow_header_probe_test.go). offset > 0 — тело
	// байтовый хвост от offset (мульти-sink дельта одним числом не выражается —
	// заголовок и дельта только при одном sink; мульти-sink отказ клиенту даёт
	// его собственная валидация перед запросом). Файла нет — sink ещё не писал:
	// размер 0 (follow ведёт счёт с нуля), тело ниже честно скажет «файла нет».
	if len(sinks) == 1 {
		p := sinks[0].path
		size := -1
		rawErr := ""
		if _, serr := os.Stat(p); serr != nil {
			size = 0
		} else {
			sizeOut := d.shp(fmt.Sprintf("wc -c < %s", shQuote(p)))
			if n, cerr := strconv.Atoi(strings.TrimSpace(sizeOut)); cerr == nil && n >= 0 {
				size = n
			} else {
				rawErr = strings.TrimSpace(sizeOut)
			}
		}
		if size >= 0 {
			hdr.Set("X-Kgate-Log-Size", strconv.Itoa(size))
		}
		if offset > 0 {
			if size < 0 {
				return fmt.Sprintf("(размер %s не читается: %s)", p, rawErr)
			}
			if offset >= size {
				return "" // новых байт нет — пустое тело честнее повторного хвоста
			}
			return d.shp(fmt.Sprintf("tail -c +%d %s", offset+1, shQuote(p)))
		}
		// offset == 0 (первый poll follow / обычный lines-хвост): тело ниже —
		// обычный хвост lines.
	}

	var b strings.Builder
	for _, s := range sinks {
		b.WriteString(fmt.Sprintf("=== %s (%s) ===\n", s.label, s.path))
		if _, err := os.Stat(s.path); err != nil {
			b.WriteString("(файла нет — sink ещё не писал)\n")
			continue
		}
		body := d.shp(fmt.Sprintf("tail -n %d %s", lines, shQuote(s.path)))
		b.WriteString(body)
		b.WriteString("\n")
		if s.label == "singbox" {
			// G5-2: сводка классов ERROR под хвостом (raw-строки не тронуты)
			b.WriteString(sbLogSummary(body))
		}
	}
	return b.String()
}
