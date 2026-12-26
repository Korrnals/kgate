package client

// opsview.go — relay-ручка и логи (волна C C4b, вишлист №9/№10).
//
//   kgate relay status|restart — состояние релея (listening/stats/guard-
//                              сводка) и ручной рестарт accept-листенера
//                              БЕЗ рестарта демона (сессии не рвутся);
//   kgate logs [target]        — kgate|singbox|boot|all, --lines, --grep,
//                              --follow (byte-offset протокол демона,
//                              X-Kgate-Log-Size).
//
// Ловушки поля (уроки ANSI-логов): вывод вычищается от ANSI/CR/NUL ДО
// печати — grep по сырым байтам молча падал в «binary file matches», а
// нулевые байты проходили сквозь StripANSI (ndmread.hasControlGarbage класс).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- relay (позиция 5) ----

// RelayStatusView — kgate relay status: listening-флаг (tracked relayDead),
// сессии/причины закрытий, guard-сводка. Из /api/v1/status — тот же кэш,
// ноль живых проб (b83f0d40).
func RelayStatusView(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/status", nil)
	b = apiAssertOK(code, b)
	var st struct {
		Relay      string `json:"relay"`
		RelayStats struct {
			Active          int64 `json:"active"`
			CloseIdle       int64 `json:"close_idle"`
			CloseEOF        int64 `json:"close_eof"`
			CloseReset      int64 `json:"close_reset"`
			UDPActive       int64 `json:"udp_active"`
			CloseUDPIdle    int64 `json:"close_udp_idle"`
			CloseUDPTimeout int64 `json:"close_udp_timeout"`
			CloseUDPEOF     int64 `json:"close_udp_eof"`
		} `json:"relay_stats"`
		RelayGuard string `json:"relay_guard"`
		Version    string `json:"version"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		fatal("relay status: ответ не разобран: %v", err)
	}
	fmt.Printf("=== relay (%s) ===\n", dash(st.Version))
	fmt.Printf("listening: %s (accept-листенер; «да» = tracked-состояние, не socket-проба)\n", relayAliveRu(st.Relay))
	fmt.Printf("tcp:       активных %d | закрыто idle %d, eof %d, reset %d\n",
		st.RelayStats.Active, st.RelayStats.CloseIdle, st.RelayStats.CloseEOF, st.RelayStats.CloseReset)
	fmt.Printf("udp:       ассоциаций %d | закрыто idle %d, timeout %d, eof %d\n",
		st.RelayStats.UDPActive, st.RelayStats.CloseUDPIdle, st.RelayStats.CloseUDPTimeout, st.RelayStats.CloseUDPEOF)
	fmt.Printf("guard:     %s\n", dash(st.RelayGuard))
	fmt.Println("рестарт без демона: kgate relay restart (сессии не рвутся)")
}

// relayAliveRu — строка статуса релея в человеческий вид (пусто = dash).
func relayAliveRu(s string) string {
	switch s {
	case "да":
		return "да"
	case "нет":
		return "НЕТ (accept-горутина вышла; relayHealthTick переподняет на тике — или kgate relay restart)"
	default:
		return dash(s)
	}
}

// RelayRestart — kgate relay restart: POST /api/v1/relay/restart. Печатает
// ответ демона (verb-мапа) ; rc 0 у принятого рестарта, не-0 у отказа
// (apiAssertOK завершает c rc 1 на HTTP ≥400 — гвард/отказ bind честно громкие).
func RelayRestart(c *model.Config) int {
	fmt.Println("=== relay restart (без рестарта демона; живые сессии не рвутся) ===")
	b, code := api(c, "POST", "/api/v1/relay/restart", nil)
	b = apiAssertOK(code, b)
	fmt.Println(pretty(b))
	fmt.Println("проверка: kgate relay status")
	return 0
}

// ---- logs (позиция 6) ----

// LogTarget — селектор sink'а логов (валидация — на границе CLI).
var logTargets = map[string]bool{"kgate": true, "singbox": true, "boot": true, "all": true}

// LogsFollowInterval — каденс poll-follow (tail -f-аппроксимация опросом:
// byte-offset протокол демона делает дельту точной, интервал — только
// задержка реакции).
const LogsFollowInterval = 2 * time.Second

// LogsOpts — параметры kgate logs (после валидации на CLI-границе).
type LogsOpts struct {
	Target string // kgate|singbox|boot|all ("" = all)
	Lines  int    // хвост первого опроса (1..500; 0 = 40)
	Grep   string // подстрока-фильтр ("" = без фильтра)
	Follow bool   // poll-follow (нужен ОДИН target, не all)
}

// Logs — kgate logs. Возвращает ошибку (транспорт/валидация); печать — на ней.
// follow: первый опрос — хвост lines, дальше дельты по X-Kgate-Log-Size
// (offset-протокол демона) — повторы строк и пропуски ротации исключены
// конструкцией, не фильтрацией.
func Logs(c *model.Config, o LogsOpts) error {
	target := o.Target
	if target == "" {
		target = "all"
	}
	if !logTargets[target] {
		return fmt.Errorf("цель %q не поддержана — kgate|singbox|boot|all", target)
	}
	if o.Follow && target == "all" {
		return fmt.Errorf("--follow требует ОДИН файл (kgate|singbox|boot): дельта нескольких файлов одним offset не выражается")
	}
	lines := o.Lines
	if lines == 0 {
		lines = 40
	}
	if lines < 1 || lines > 500 {
		return fmt.Errorf("--lines: %d вне 1..500", lines)
	}
	q := fmt.Sprintf("file=%s&lines=%d", url.QueryEscape(target), lines)
	if o.Follow {
		return logsFollow(c, target, q)
	}
	b, _, err := logsFetch(c, q)
	if err != nil {
		return err
	}
	printLogChunk(sanitizeLogChunk(string(b)), o.Grep)
	return nil
}

// logsFollow — poll-loop с byte-offset: первый опрос — хвост, дальше offset
// = прошлый X-Kgate-Log-Size. Старый демон (заголовка нет) — честный отказ
// follow после первого хвоста, не молчаливое дублирование.
func logsFollow(c *model.Config, target, q string) error {
	offset := 0
	first := true
	for {
		fq := q
		if !first {
			fq = q + fmt.Sprintf("&offset=%d", offset)
		}
		b, hdr, err := logsFetch(c, fq)
		if err != nil {
			return err
		}
		size, sizeOK := 0, false
		if hs := hdr.Get("X-Kgate-Log-Size"); hs != "" {
			if n, perr := strconv.Atoi(hs); perr == nil {
				size, sizeOK = n, true
			}
		}
		if first && !sizeOK {
			fmt.Println("(демон без follow-протокола (X-Kgate-Log-Size нет) — хвост показан, следить нечем; обнови kgate на роутере: deploy/S99kgate restart)")
			printLogChunk(sanitizeLogChunk(string(b)), "")
			return nil
		}
		printLogChunk(sanitizeLogChunk(string(b)), "")
		if first {
			fmt.Printf("(следу за %s, опрос каждые %s, Ctrl-C — выход)\n", target, LogsFollowInterval)
			first = false
		}
		if !sizeOK {
			return fmt.Errorf("follow: размер файла не пришёл (X-Kgate-Log-Size пуст при offset-режиме) — транспорт/версия демона не тот")
		}
		offset = size
		time.Sleep(LogsFollowInterval)
	}
}

// logsFetch — GET /api/v1/logs?q: тело + заголовки (follow-протокол).
func logsFetch(c *model.Config, q string) ([]byte, http.Header, error) {
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s:%d/api/v1/logs?%s", c.Host, c.API.Port, q), nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := httpc(c).Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("демон %s:%d недоступен: %v — на роутере жив ли S99kgate?", c.Host, c.API.Port, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, resp.Header, nil
}

// sanitizeLogChunk — вывод логов к чистому тексту: StripANSI (ESC/CR —
// truth table 08.11) + вычистка control-байтов кроме \n/\t (NUL прошёл
// сквозь StripANSI в полевом инциденте 23.12 — тот же класс, что
// ndmread.hasControlGarbage). Итог — grep-safe строки.
func sanitizeLogChunk(s string) string {
	s = policy.StripANSI(s)
	if !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' }) {
		return s
	}
	var bld strings.Builder
	bld.Grow(len(s))
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' {
			continue
		}
		bld.WriteRune(r)
	}
	return bld.String()
}

// printLogChunk — печать чанка с опциональным substring-фильтром (--grep:
// подстрока, регистрозависимо — предсказуемо для скриптов; пусто = без
// фильтра). Рендер построчный через bufio: большие хвосты не копируются
// зря (лимит тела 16MB — ротационный хвост крупного singbox.log).
func printLogChunk(chunk, grep string) {
	fmt.Print(renderLogChunk(chunk, grep))
}

// renderLogChunk — строковая форма печати (сепарация от stdout для тестов):
// пустой grep = чанк как есть, с grep — только совпавшие строки.
func renderLogChunk(chunk, grep string) string {
	if grep == "" {
		return chunk
	}
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(chunk))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		if strings.Contains(sc.Text(), grep) {
			b.WriteString(sc.Text())
			b.WriteString("\n")
		}
	}
	return b.String()
}
