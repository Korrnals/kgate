// Package client is the mTLS client for the kgate daemon running on the router.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"kgate/internal/build"
	"kgate/internal/model"
	"kgate/internal/osc"
)

func httpc(c *model.Config) *http.Client {
	ca, err := os.ReadFile(c.API.CA)
	if err != nil {
		fatal("CA не найден (%s): %v — сначала `kgate apply`", c.API.CA, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		fatal("CA файл битый: %s", c.API.CA)
	}
	cert, err := tls.LoadX509KeyPair(c.API.Cert, c.API.Key)
	if err != nil {
		fatal("клиентский сертификат: %v — сначала `kgate apply`", err)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS12,
		}},
	}
}

func fatal(f string, a ...any) {
	fmt.Printf("FAIL: "+f+"\n", a...)
	os.Exit(1)
}

func api(c *model.Config, method, path string, body io.Reader) ([]byte, int) {
	b, code, err := apiRaw(c, method, path, body, 0)
	if err != nil {
		fatal("daemon %s:%d недоступен: %v — на роутере жив ли `S99kgate status`?", c.Host, c.API.Port, err)
	}
	return b, code
}

// apiRaw — api с настраиваемым таймаутом (0 = прод-дефолт httpc 30s).
// Возвращает ошибку вызывающему: toggle ждёт OSC-круг дольше дефолта
// (TL §8.1 «CLI ждёт окно») и на таймауте обязан напечатать подсказку про
// асинхронный вердикт, а не generic-фатал.
func apiRaw(c *model.Config, method, path string, body io.Reader, timeout time.Duration) ([]byte, int, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("https://%s:%d%s", c.Host, c.API.Port, path), body)
	if err != nil {
		fatal("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	hc := httpc(c)
	if timeout > 0 {
		hc.Timeout = timeout
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		// аудит контрактов 1.19.6 P3: обрыв тела не маскировался — вызывающий
		// получал урезанное тело как успех; теперь это транспортная ошибка
		// (api → fatal, apiRaw-вызывающие решают сами, паттерн toggle-окна)
		return nil, resp.StatusCode, fmt.Errorf("тело ответа не дочитано: %w", rerr)
	}
	return out, resp.StatusCode, nil
}

// apiAssertOK fails loud on daemon rejections (wave-1 C3): the client used
// to print the error body and exit 0, so scripts saw success on HTTP >=400.
func apiAssertOK(code int, b []byte) []byte {
	if code >= 400 {
		fmt.Printf("FAIL: daemon вернул HTTP %d:\n%s\n", code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	return b
}

func pretty(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) == nil {
		lines := []string{}
		for k, v := range m {
			lines = append(lines, fmt.Sprintf("%-9s %v", k+":", v))
		}
		return strings.Join(lines, "\n")
	}
	return string(b)
}

func Status(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/status", nil)
	fmt.Println(statusRule("═", fmt.Sprintf("status (mTLS %d)", code)))
	fmt.Println(prettyStatus(b))
	if blk := formatDNSChain(b); blk != "" {
		fmt.Println(blk)
	}
	warnVersionMismatch(c)
}

// prettyStatus — pretty() без dns_chain: вложенная структура однострочным
// map-дампом нечитаема (её формат — formatDNSChain ниже). Ответ старого
// демона (поля нет) выводит как pretty(b) байт-в-байт.
func prettyStatus(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) == nil && isModernStatusShape(m) {
		// H7 (v1.19.8, п.7): секционный рендер нового демона; легаси-форма
		// идёт прежним flat-путём ниже (деградация рендера, не паника).
		if sec, ok := renderStatusSections(b); ok {
			return sec
		}
	}
	if _, ok := m["dns_chain"]; !ok {
		return pretty(b)
	}
	delete(m, "dns_chain")
	out, err := json.Marshal(m)
	if err != nil {
		return pretty(b)
	}
	return pretty(out)
}

// ---- dns chain-view (task:dns-dwell-v1190, вишлист №4) ----
// Зеркало JSON-структуры daemon.dnsChainView (прецедент policyHostView):
// клиент не импортирует daemon (daemon импортирует client — цикла не будет).

type cliDnsChain struct {
	TickAt string `json:"tick_at"`
	Stale  string `json:"stale"`
	DnsIn  struct {
		Addr    string `json:"addr"`
		Mode    string `json:"mode"`
		Answers string `json:"answers"`
		At      string `json:"at"`
		Listen  string `json:"listen"` // yes|no|unknown — tracked-живость движка × dns-in в конфиге (C4b)
	} `json:"dns_in"`
	Detour    string `json:"detour"`
	Upstreams []struct {
		ID      string `json:"id"`
		Detour  string `json:"detour"`
		State   string `json:"state"`
		Since   string `json:"since"`
		Last    string `json:"last_probe"`
		P50Ms   int64  `json:"p50_ms"`
		Loss    string `json:"loss"`
		Backoff int    `json:"backoff_rounds"`
	} `json:"upstreams"`
	Ndn struct {
		State string `json:"state"`
		Since string `json:"since"`
		P50Ms int64  `json:"p50_ms"`
		Fails int    `json:"streak_fails"`
	} `json:"ndn"`
	Failover *struct {
		Monitor bool   `json:"monitor"`
		On      bool   `json:"on"`
		Since   string `json:"since"`
		Pending string `json:"pending"`
		Last    string `json:"last_probe"`
		Stale   string `json:"stale"`
	} `json:"failover"`
	// Cache — отрендеренные параметры dns-кэша движка (C4b: serve-stale
	// наблюдаем; hit/miss-счётчики движок наружу не несёт — честный рендер).
	Cache struct {
		Mode       string `json:"mode"` // optimistic | legacy
		Capacity   int    `json:"capacity"`
		ServeStale string `json:"serve_stale"`
		Strategy   string `json:"strategy"`
	} `json:"cache"`
}

// hhmmss — RFC3339 → локальный HH:MM:SS для панели/терминала (пусто/нераспознано
// как есть: честнее тишины).
func hhmmss(ts string) string {
	if ts == "" {
		return "—"
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Local().Format("15:04:05")
	}
	return ts
}

// formatDNSChain — текстовый dns-блок `kgate status`: первичная строка машины
// + цепочка. Пустной "" — когда демон chain-view не прислал (старый демон /
// unmanaged без данных): никакой выдуманной цепочки.
func formatDNSChain(b []byte) string {
	var top struct {
		DNSState string       `json:"dns_state"`
		DNSChain *cliDnsChain `json:"dns_chain"`
	}
	if json.Unmarshal(b, &top) != nil || (top.DNSState == "" && top.DNSChain == nil) {
		return ""
	}
	var lines []string
	lines = append(lines, "=== dns chain-view ===")
	if ch := top.DNSChain; ch != nil {
		head := "машина:   " + top.DNSState
		if top.DNSState == "" {
			head = "машина:   (нет dns_state)"
		}
		lines = append(lines, fmt.Sprintf("%s   [tick %s, %s]", head, hhmmss(ch.TickAt), ch.Stale))
		if ch.DnsIn.Mode == "detour" {
			lines = append(lines, fmt.Sprintf("dns-in:   %s — %s (проба %s)", ch.DnsIn.Addr, dnsInAnswerRu(ch.DnsIn.Answers), hhmmss(ch.DnsIn.At)))
			// C4b (вишлист №4): «слушает ли порт» — из tracked-живости движка,
			// не socket-проба (класс b83f0d40). unknown не печатаем: dns-in
			// строка выше уже сказала, что inbound в конфиге нет.
			switch ch.DnsIn.Listen {
			case "yes":
				lines = append(lines, "слушает:  да (движок жив, dns-in отрендерен)")
			case "no":
				lines = append(lines, "слушает:  НЕТ — процесс движка мёртв (tracked), порт не принимает")
			}
		} else {
			lines = append(lines, "dns-in:   нет в конфиге (detour-апстримов нет)")
		}
		// H7 (v1.19.8, п.3): таблица апстримов через text/tabwriter
		// (дисциплина dnsview.go) вместо ручных %-Ns — колонки не разъезжаются
		// на длинных id; все прежние поля целы (state/since/p50/ring/backoff).
		// Пустой список — никакой таблицы: header без строк только шумит.
		if len(ch.Upstreams) > 0 {
			var ub strings.Builder
			tw := tabwriter.NewWriter(&ub, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "  АПСТРИМ\tПУТЬ\tСОСТОЯНИЕ\tP50\tКОЛЬЦО\tБЭКОФФ\tПРОБА")
			for _, u := range ch.Upstreams {
				since := ""
				if u.Since != "" {
					since = " since " + hhmmss(u.Since)
				}
				p50 := "—"
				if u.P50Ms > 0 {
					p50 = fmt.Sprintf("%dms", u.P50Ms)
				}
				backoff := "—"
				if u.Backoff > 0 {
					backoff = fmt.Sprintf("backoff %dр", u.Backoff)
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s%s\t%s\t%s\t%s\t%s\n",
					u.ID, u.Detour, u.State, since, p50, dash(u.Loss), backoff, hhmmss(u.Last))
			}
			tw.Flush()
			lines = append(lines, strings.TrimRight(ub.String(), "\n"))
		}
		if ch.Ndn.State == "degraded" {
			lines = append(lines, fmt.Sprintf("ndn:      degraded since %s (p50 %dms, провалов подряд %d)", hhmmss(ch.Ndn.Since), ch.Ndn.P50Ms, ch.Ndn.Fails))
		}
		lines = append(lines, "detour:   "+ch.Detour)
		// C4b (вишлист №4): serve-stale/кэш — рендер движка, за который отвечает
		// rebuildDNSBlock; hit/miss-счётчиков движок не отдаёт — честная
		// конфигурация, а не выдуманная статистика.
		switch ch.Cache.Mode {
		case "optimistic":
			lines = append(lines, fmt.Sprintf("кэш:      optimistic, %d записей, serve-stale да (мёртвый апстрим отвечает из кэша до ~3d)%s",
				ch.Cache.Capacity, cacheStrategySuffix(ch.Cache.Strategy)))
		case "legacy":
			lines = append(lines, "кэш:      legacy (детур-режима нет — serve-stale не включён)")
		}
		if f := ch.Failover; f != nil && f.Monitor {
			on := "off"
			if f.On {
				on = "ON"
			}
			pend := ""
			if f.Pending != "" {
				pend = "  pending " + f.Pending
			}
			sm := ""
			if f.Since != "" {
				sm = "  since " + hhmmss(f.Since)
			}
			lines = append(lines, fmt.Sprintf("failover: %s%s%s (проба %s, %s)", on, pend, sm, hhmmss(f.Last), f.Stale))
		}
	} else {
		lines = append(lines, "машина:   "+top.DNSState)
	}
	return strings.Join(lines, "\n")
}

func dnsInAnswerRu(a string) string {
	switch a {
	case "yes":
		return "отвечает"
	case "no":
		return "цепь молчит (dns-in→туннель без ответа)"
	case "unknown":
		return "ответ неизвестен (нет свежих проб по этой цели)"
	default:
		return a
	}
}

// cacheStrategySuffix — strategy рендера в строке кэша (пусто = не задан).
func cacheStrategySuffix(strategy string) string {
	if strategy == "" {
		return ""
	}
	return ", strategy " + strategy
}

// warnVersionMismatch: инцидент 16.11 — бинарник апгрейднули, демон остался
// на старом коде на 4 дня. Версия демона приходит из mTLS /status (её вшил
// ldflags ЕГО сборки), локальная — из build.Version ЭТОГО бинаря.
func warnVersionMismatch(c *model.Config) {
	var st struct {
		Version string `json:"version"`
	}
	b, code := api(c, "GET", "/api/v1/status", nil)
	if code >= 400 || json.Unmarshal(b, &st) != nil || st.Version == "" {
		return // недоступность демона здесь не диагноз — status выше уже отчитался
	}
	if st.Version != build.Version {
		fmt.Printf("ПРЕДУПРЕЖДЕНИЕ: бинарник %s, демон %s — рестарт не активировал апгрейд; выполни на роутере: S99kgate restart\n",
			build.Version, st.Version)
	}
}

// PingDaemon — ОДНОРАЗОВАЯ проба доступности daemon mTLS API (сеам daemonUp
// автогейта деплоя, v1.18.10): ЛЮБОЙ HTTP-ответ (включая 4xx/5xx) = демон
// жив/поднимается; транспортная ошибка (connection refused в окне бута) =
// недоступен. Без fatal() в отличие от api(): проба обязана быть мягкой —
// она различает «демон ещё бутится» и «демона нет (staged-установка)».
func PingDaemon(c *model.Config) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("https://%s:%d/api/v1/status", c.Host, c.API.Port), nil)
	if err != nil {
		return false
	}
	resp, err := httpc(c).Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// WaitProxyUp polls the daemon until Proxy0 is up (deploy uses it to wait out
// the autoup delay instead of failing the battery at +5s). Soft-fails on
// transient connection errors and keeps polling.
func WaitProxyUp(c *model.Config, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	client := httpc(c)
	url := fmt.Sprintf("https://%s:%d/api/v1/status", c.Host, c.API.Port)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(b), "state: up") {
				return true
			}
		}
		time.Sleep(5 * time.Second)
	}
	return false
}

func Verify(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/verify", nil)
	b = apiAssertOK(code, b) // аудит контрактов 1.19.6 P2: HTTP-отказ (например 500 при ndmc-проблеме) раньше печатался как обычный отчёт при rc=0
	fmt.Println("=== verify daemon (mTLS", code, ") ===")
	fmt.Println(pretty(b))
	ip, err := socksFetchIP(c)
	if err != nil {
		fatal("локальный socks-тест: %v", err)
	}
	fmt.Printf("%-9s %s (ожидаем NL exit)\n", "socks:", ip)
}

// socksFetchIP asks api.ipify.org through the router's SOCKS5 (port 1080)
// and returns the exit IP — the pure-Go replacement of the curl battery.
func socksFetchIP(c *model.Config) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	conn, err := socksConnect(ctx, fmt.Sprintf("%s:1080", c.Host), "api.ipify.org", 443)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "api.ipify.org", MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("tls через туннель: %w", err)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.ipify.org/", nil)
	tr := &http.Transport{DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return tlsConn, nil // single-purpose client: the tunnelled conn is pre-established
	}}
	resp, err := (&http.Client{Timeout: 12 * time.Second, Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("api.ipify.org: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// HealthSnapshotRaw — GET /api/v1/health-snapshot без fatal-обёртки (деплой
// дергает его сеамом осей финального PV; ошибка = бут-окно/API недоступен,
// решает вызывающий, паттерн apiRaw).
func HealthSnapshotRaw(c *model.Config) ([]byte, int, error) {
	return apiRaw(c, "GET", "/api/v1/health-snapshot", nil, 0)
}

// HealthSnapshot — типизированный забор осей демона (GET /api/v1/health-
// snapshot): транспорт → HTTP-код → разбор КОНВЕРТА {schema, snapshot}
// (osc.ParseSnapshotEnvelope). Голый ParseSnapshot на конверте — ловушка
// «оси пустые» (v1.19.5): schema-чек проходил по верхнему полю конверта,
// оси молча терялись в zero-value → ложный маркер OSC-2 с атрибуцией
// «ndmc-таймаут». Потребитель: сеам осей деплоя (internal/deployer/stages.go —
// re-пин F2; до F2 — main.go), pre-оси там же.
func HealthSnapshot(c *model.Config) (osc.Snapshot, error) {
	b, code, err := HealthSnapshotRaw(c)
	if err != nil {
		return osc.Snapshot{}, err
	}
	if code >= 400 {
		return osc.Snapshot{}, fmt.Errorf("health-snapshot: HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
	return osc.ParseSnapshotEnvelope(b)
}

// ToggleOscWait — окно ожидания OSC-круга toggle (фаза-1 К2, TL §8.1):
// PV до 60s + возможный откат с повторным PV + вербы ≈ бюджет демона с
// запасом. FALLBACK для старого демона без честного бюджета (osc_budget):
// новый путь ждёт budget+запас (toggleBudget + ToggleOscMargin, К7-A).
// var — сеам тестов.
var ToggleOscWait = 4 * time.Minute

// ToggleOscMargin — запас поверх честного бюджета круга (К7-A, лег A-2в:
// полевой rc=143 — протокол убивал клиента на 120s при круге 120-130s;
// budget+запас снимает «тихую смерть»: при истечении клиент печатает, где
// будет вердикт, вместо молчаливого обрыва). var — сеам тестов.
var ToggleOscMargin = 90 * time.Second

// toggleBudget — честный бюджет круга демона (поле osc_budget статуса,
// К7-A); (0, false) = старый демон без поля / транспорт-отказ — вызывающий
// ждёт ToggleOscWait как прежде.
func toggleBudget(c *model.Config) (time.Duration, bool) {
	b, code, err := apiRaw(c, "GET", "/api/v1/status", nil, 0)
	if err != nil || code >= 400 {
		return 0, false
	}
	return parseOscBudget(b)
}

// parseOscBudget — разбор поля osc_budget из тела статуса (чистая функция —
// тест-поверхность): (0, false) = поле нет/битое/неположительное — старый
// демон или чужой ответ, вызывающий ждёт ToggleOscWait как прежде.
func parseOscBudget(b []byte) (time.Duration, bool) {
	var st struct {
		OscBudget string `json:"osc_budget"`
	}
	if json.Unmarshal(b, &st) != nil || st.OscBudget == "" {
		return 0, false
	}
	d, err := time.ParseDuration(st.OscBudget)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

// toggleReply — ответ /api/v1/toggle с OSC-полями (фаза-1 К2): osc — вердикт
// («green» | «rolled_back» | «rollback_failed» | «kept» |
// «rolled_back_degraded»; словарь osc.Verdict, К5-hardening п.5 + К7-A),
// osc_report — рендер конверта §1.3 (печатается в stdout как есть;
// rc = ExitCode конверта), osc_budget — честный бюджет круга (К7-A:
// дублирует статус — конверт несёт ожидаемую длительность). Демон старой
// версии полей не несёт — все optional.
type toggleReply struct {
	Ndmc      string `json:"ndmc"`
	Proxy0    string `json:"proxy0"`
	Osc       string `json:"osc"`
	OscReport string `json:"osc_report"`
	OscBudget string `json:"osc_budget"`
}

// toggleWaitMessage — совет оператору при исчерпании окна круга toggle
// (К5-hardening п.12, quality F9/design F9): ДВЕ ветки. Отказ транспорта
// («connection refused» — демон мёртв/не слушает) ≠ таймаут окна круга
// (демон жив, круг мог продолжаться — поле osc статуса покажет «running»
// + osc_taken_at из п.4, вердикт доедет по завершении круга).
func toggleWaitMessage(err error) string {
	if err != nil && strings.Contains(err.Error(), "connection refused") {
		return fmt.Sprintf("демон недоступен (%v) — жив ли S99kgate? проверь: kgate status; рестарт: /opt/etc/init.d/S99kgate start", err)
	}
	return fmt.Sprintf("вердикт: см. kgate status поле osc — osc=\"running\" + osc_taken_at значит круг ещё идёт (до ~12 мин), вердикт появится по завершении (ожидание круга не уложилось: %v)", err)
}

// errTransportStalled — страховочная ошибка окна (страховка timer сработала
// раньше возврата apiRaw; на проде практически недостижима — hc.Timeout=wait).
func errTransportStalled(w time.Duration) error {
	return fmt.Errorf("окно ожидания круга (+10с запаса) исчерпано (wait=%v)", w)
}

// toggleBeatEvery / toggleBeatProbeTimeout — seams heartbeat-окна toggle
// (E4-F5): период heartbeat-пробы статуса и бюджет одной пробы. var — швы
// тестов (прецедент ToggleOscWait/ToggleOscMargin).
var (
	toggleBeatEvery        = 20 * time.Second
	toggleBeatProbeTimeout = 5 * time.Second
)

// toggleHeartbeat — ОДНА heartbeat-строка ожидания OSC-круга. Фазы — то, что
// клиент честно видит из статуса: недоступный статус («жду API… проба k/N»),
// круг в работе (osc=running + сколько идёт, оси PV: proxy0/dns-in/ndnproxy/
// биндинги/egress/ndm — осевой прогресс доедет в конверте вердикта),
// не-running без ответа POST (ждем конверт; поле статуса показываем как есть).
func toggleHeartbeat(c *model.Config, k, n int) {
	b, code, err := apiRaw(c, "GET", "/api/v1/status", nil, toggleBeatProbeTimeout)
	if err != nil || code >= 400 {
		fmt.Printf("osc: жду API… проба %d/%d (команда уже отправлена; ответ статуса не дошёл)\n", k, n)
		return
	}
	var st struct {
		Osc        string `json:"osc"`
		OscTakenAt string `json:"osc_taken_at"`
	}
	if json.Unmarshal(b, &st) != nil {
		fmt.Printf("osc: жду вердикт… проба %d/%d (статус нечитаем)\n", k, n)
		return
	}
	switch st.Osc {
	case "running":
		since := ""
		if t, perr := time.Parse(time.RFC3339, st.OscTakenAt); perr == nil && !t.IsZero() {
			since = ", идёт " + time.Since(t).Truncate(time.Second).String()
		}
		fmt.Printf("osc: PV-круг идёт%s (оси: proxy0/dns-in/ndnproxy/биндинги/egress/ndm)… проба %d/%d\n", since, k, n)
	case "":
		fmt.Printf("osc: жду вердикт… проба %d/%d (круг принимается, поле osc статуса пусто)\n", k, n)
	default:
		fmt.Printf("osc: жду вердикт… проба %d/%d (в статусе последний вердикт: %s)\n", k, n, st.Osc)
	}
}

// Toggle выполняет полный круг toggle: печатает ndmc/proxy0 как прежде,
// затем конверт OSC (зелёный = ровно одна строка «✓ PV», не-зелёный = блок
// ROLLED BACK / ROLLBACK FAILED / KEPT) и возвращает rc (OSC-4: rc≠0 у любого
// не-зелёного). Таймаут ожидания: вердикт неизвестен ≠ успех — rc≠0 и
// человеческий совет toggleWaitMessage (К5-hardening п.12: отказ транспорта
// и таймаут окна круга — разные советы).
func Toggle(c *model.Config, state string) int {
	fmt.Println("=== toggle", state, "===")
	// Честный бюджет круга (К7-A, лег A-2в): демон объявляет osc_budget —
	// клиент ждёт budget+запас; полевой протокол, читающий stdout, видит
	// длительность ЗАРАНЕЕ (полевой rc=143: тихая смерть на 120s без вердикта).
	wait := ToggleOscWait
	if budget, ok := toggleBudget(c); ok {
		wait = budget + ToggleOscMargin
		fmt.Printf("osc: бюджет круга до ~%s (+запас %s) — жду вердикт; при обрыве вердикт будет в kgate status поле osc\n",
			budget.Round(time.Second), ToggleOscMargin)
	}
	// E4-F5 (KN-1810, mipsel 28.12): POST круга блокирует клиента до
	// вердикта (круг до ~12 мин на mipsel; поле: >4 мин ни строки в stdout —
	// «буферизовано до вердикта»). Mutating-запрос остаётся ОДНИМ (круг
	// идемпотен только целиком — ретрай запрещён доктриной OSC); поверх
	// ожидания — heartbeat-пробы статуса по тикам: «жду API… проба k/N»
	// при недоступном статусе, «PV-круг идёт …» при osc=running (семья
	// лестницы waitOscAxesAPI 1e2d35b: наблюдаемость окна вместо тишины).
	type togglePost struct {
		b    []byte
		code int
		err  error
	}
	res := make(chan togglePost, 1)
	go func() {
		b, code, err := apiRaw(c, "POST", "/api/v1/toggle",
			strings.NewReader(`{"state":"`+state+`"}`), wait)
		res <- togglePost{b, code, err}
	}()
	var b []byte
	var code int
	var err error
	// страховка против транспортного зависания поверх окна apiRaw (10с запаса):
	// истечение = непроверенный исход (rc≠0, вердикт в kgate status поле osc)
	timer := time.NewTimer(wait + 10*time.Second)
	defer timer.Stop()
	maxBeats := int(wait / toggleBeatEvery)
	if maxBeats < 1 {
		maxBeats = 1
	}
	beats := 0
	tick := time.NewTicker(toggleBeatEvery)
	defer tick.Stop()
	for {
		select {
		case out := <-res:
			b, code, err = out.b, out.code, out.err
			goto done
		case <-tick.C:
			if beats >= maxBeats {
				tick.Stop() // потолок счётчика: дальше тишина до исхода POST
				continue
			}
			beats++
			toggleHeartbeat(c, beats, maxBeats)
		case <-timer.C:
			fmt.Println(toggleWaitMessage(errTransportStalled(wait)))
			return 1
		}
	}
done:
	if err != nil {
		// окно круга исчерпано (или демон недоступен): круг мог продолжаться —
		// вердикт смотрят в статусе, rc≠0 (непроверенный исход ≠ успех, OSC-4)
		fmt.Println(toggleWaitMessage(err))
		return 1
	}
	b = apiAssertOK(code, b) // wave-2 F3: 500 от демона не должен выглядеть успехом
	var rep toggleReply
	if json.Unmarshal(b, &rep) != nil {
		// аудит контрактов 1.19.6 P3: не-JSON при живом ответе — мусор, а не
		// «старый демон» (легаси отвечает валидным JSON без osc-полей);
		// молчаливый rc=0 на мусоре — ложный успех мутации
		fmt.Printf("FAIL: daemon вернул не-JSON (мусор — не легаси-демон, легаси отвечает JSON без osc):\n%s\n", strings.TrimSpace(string(b)))
		return 1
	}
	if rep.Osc == "" && rep.OscReport == "" {
		// демон без OSC-полей (старая версия) — прежний вывод байт-в-байт
		fmt.Println(pretty(b))
		return 0
	}
	fmt.Printf("%-9s %v\n", "ndmc:", rep.Ndmc)
	fmt.Printf("%-9s %v\n", "proxy0:", rep.Proxy0)
	fmt.Printf("%-9s %s\n", "osc:", rep.Osc)
	if rep.OscReport != "" {
		fmt.Println(rep.OscReport)
	}
	if rep.Osc == "green" {
		return 0 // ExitCode зелёного конверта (OSC-4: 0 только у доказанного «не сломано»)
	}
	return 1
}

// ---- policy-v2 (kgate policy …) ----

// dash renders empty values in the policy tables (ndm: пустое поле = не привязано).
func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

type policyHostView struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Segment  string `json:"segment"`
	Policy   string `json:"policy"`
	Active   bool   `json:"active"`
}

type policySegmentView struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Policy      string `json:"policy"`
	Active      bool   `json:"active"`
	Hosts       int    `json:"hosts"`
}

type policyListReply struct {
	Policies []string            `json:"policies"`
	Hosts    []policyHostView    `json:"hosts"`
	Segments []policySegmentView `json:"segments"`
}

func policyFetchList(c *model.Config) (policyListReply, bool) {
	var rep policyListReply
	b, code := api(c, "GET", "/api/v1/policy/list", nil)
	b = apiAssertOK(code, b)
	if json.Unmarshal(b, &rep) != nil {
		fmt.Println(string(b)) // не-JSON (ошибка mTLS/демона) — покажи как есть
		return rep, false
	}
	return rep, true
}

// PolicyList: устройства + сегменты + политики одним экраном (kgate policy list).
// После таблиц — WARN доктринального затенения (явный none наследует сегмент,
// нога C3/U4 26.12) и WARN панельных привязок вне декларации (area-6, Т-1Б) в
// stderr: stdout остаётся машинным, rc не меняется (read-only справка).
func PolicyList(c *model.Config) {
	rep, ok := policyFetchList(c)
	if !ok {
		return
	}
	// H7 (v1.19.8, п.2): один объект = одна строка вместо comma-join.
	if len(rep.Policies) == 0 {
		fmt.Println("политики (0): нет объектов ndm policy")
	} else {
		fmt.Printf("политики (%d):\n", len(rep.Policies))
		for _, p := range rep.Policies {
			fmt.Println("  " + p)
		}
	}
	policyPrintHosts(rep.Hosts, rep.Segments)
	policyPrintSegments(rep.Segments)
	policyShadowWarn(c.Policies.Devices, rep)
	policyWarnDrift(c)
}

// PolicyDevices: только устройства (kgate policy devices).
func PolicyDevices(c *model.Config) {
	rep, ok := policyFetchList(c)
	if !ok {
		return
	}
	policyPrintHosts(rep.Hosts, rep.Segments)
	policyShadowWarn(c.Policies.Devices, rep)
}

// PolicySegments: только сегменты (kgate policy segments).
func PolicySegments(c *model.Config) {
	rep, ok := policyFetchList(c)
	if !ok {
		return
	}
	policyPrintSegments(rep.Segments)
}

// policyPrintHosts renders the device table. An unbound host (Policy="")
// INHERITS its segment's policy (ndm verb `ip hotspot policy <segment> <name>`
// covers every host of the segment without own bindings), so the effective
// policy column says "(сегмент Home: VPN)" — not "(дефолт: напрямую)", which
// is only honest when the segment itself is unbound (P2-6).
func policyPrintHosts(hosts []policyHostView, segs []policySegmentView) {
	segPol := make(map[string]string, len(segs))
	for _, s := range segs {
		segPol[s.Name] = strings.TrimSpace(s.Policy)
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ИМЯ\tIP\tMAC\tСЕГМЕНТ\tПОЛИТИКА\tАКТИВНО")
	for _, h := range hosts {
		pol := dash(h.Policy)
		if pol == "-" {
			if sp := segPol[h.Segment]; sp != "" {
				pol = fmt.Sprintf("(сегмент %s: %s)", h.Segment, sp)
			} else {
				pol = "(дефолт: напрямую)"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(h.Hostname), dash(h.IP), dash(h.MAC), dash(h.Segment), pol, yesno(h.Active))
	}
	w.Flush()
}

func policyPrintSegments(segs []policySegmentView) {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "СЕГМЕНТ\tОПИСАНИЕ\tПОЛИТИКА\tУСТРОЙСТВ\tАКТИВНО")
	for _, s := range segs {
		pol := dash(s.Policy)
		if pol == "-" {
			pol = "(дефолт: напрямую)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n",
			s.Name, dash(s.Description), pol, s.Hosts, yesno(s.Active))
	}
	w.Flush()
}

func yesno(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

// PolicySet: привязка устройства/сегмента к VPN/NO-VPN или снятие (none).
// OSC-круг (К3): ответ несёт osc/osc_report вербатимом; rc = ExitCode
// конверта (OSC-4: 0 только у зелёного; демон без osc-поля — прежняя
// семантика, rc 0).
func PolicySet(c *model.Config, kind, target, pol string) int {
	path := "/api/v1/policy/set-" + kind
	body, _ := json.Marshal(map[string]string{"target": target, "policy": pol})
	b, code := api(c, "POST", path, bytes.NewReader(body))
	b = apiAssertOK(code, b)
	fmt.Printf("=== policy set %s %s → %s ===\n", kind, target, pol)
	fmt.Println(pretty(b))
	// K7-B (единый авторитет декларации): то же значение — в декларацию
	// НОУТБУКА через единый дом decl, чтобы drift читал то, что set написал
	// (полевой факт Т-4). Отказ — громкий WARN, rc не меняет.
	setDeclAdopt(c, kind, b, os.Stderr)
	return oscExitCode(b)
}

// PolicyAllVPN / PolicyAllDirect: массовые режимы (все активные в VPN / снять
// все привязки). OSC фаза-1: не-зелёный конверт = rc≠0 (OSC-4).
func PolicyAllVPN(c *model.Config) int {
	b, code := api(c, "POST", "/api/v1/policy/all-vpn", nil)
	b = apiAssertOK(code, b)
	fmt.Println("=== policy all-vpn ===")
	fmt.Println(pretty(b))
	return oscExitCode(b)
}

func PolicyAllDirect(c *model.Config) int {
	b, code := api(c, "POST", "/api/v1/policy/all-direct", nil)
	b = apiAssertOK(code, b)
	fmt.Println("=== policy all-direct ===")
	fmt.Println(pretty(b))
	return oscExitCode(b)
}

// oscExitCode — rc из osc-полей ответа (зеркало toggleReply-логики Toggle):
// зелёный = 0, словарный не-зелёный = 1 (рендер конверта печатается следом),
// поле отсутствует (старый демон, валидный JSON) = 0 — прежнее поведение;
// не-JSON (мусор при живом ответе) = 1 с громким FAIL — мусор не легаси-демон,
// молчаливый rc=0 был ложным успехом (аудит контрактов 1.19.6 P3).
func oscExitCode(b []byte) int {
	var rep struct {
		Osc       string `json:"osc"`
		OscReport string `json:"osc_report"`
	}
	if json.Unmarshal(b, &rep) != nil {
		fmt.Printf("FAIL: daemon вернул не-JSON (мусор — не легаси-демон, легаси отвечает JSON без osc):\n%s\n", strings.TrimSpace(string(b)))
		return 1
	}
	if rep.Osc == "" {
		return 0
	}
	if rep.OscReport != "" {
		fmt.Println(rep.OscReport)
	}
	if rep.Osc == "green" {
		return 0
	}
	return 1
}

// RUStatus печатает режим российского выхода. URI не запрашивается и не печатается.
func RUStatus(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/ru", nil)
	b = apiAssertOK(code, b)
	fmt.Println(formatRU(b))
}

// RUApply включает/выключает российский выход или выбирает узел.
// uri — уже прочитанная учётка; пустая строка не подставляется. В лог не пишется.
func RUApply(c *model.Config, op, node, uri string) {
	payload := map[string]string{"op": op}
	if node != "" {
		payload["node"] = node
	}
	if strings.TrimSpace(uri) != "" {
		payload["uri"] = strings.TrimSpace(uri)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		fatal("не собрал запрос")
	}
	b, code := api(c, "POST", "/api/v1/ru", bytes.NewReader(body))
	b = apiAssertOK(code, b)
	fmt.Println(formatRU(b))
}

// RUDevices — kgate ru devices list|add|remove (v1.18.9, тик 1c5b33c5):
// переключатель владельца opt-in списка exit_devices. list — dedicated
// view списка (RUDevicesList, KGATE/P35: НЕ режим-view родителя);
// add/remove — POST op devices-add/devices-remove (список виден в ответе).
// Имя валидируется на клиенте рано (тот же hostname-токен, что сервер и
// писатель), барьер сервера остаётся истиной.
func RUDevices(c *model.Config, action, name string) {
	switch action {
	case "list":
		RUDevicesList(c)
		return
	case "add", "remove":
		name = strings.TrimSpace(name)
		if !model.ValidEntryToken(name) {
			fatal("%q — не имя устройства (hostname-токен: буквы/цифры/./-, 1..253)", name)
		}
	default:
		fatal("ru devices %s: действие не поддержано (list|add|remove)", action)
	}
	body, err := json.Marshal(map[string]string{"op": "devices-" + action, "device": name})
	if err != nil {
		fatal("не собрал запрос")
	}
	b, code := api(c, "POST", "/api/v1/ru", bytes.NewReader(body))
	b = apiAssertOK(code, b)
	fmt.Println(formatRU(b))
}

// RUDevicesList — dedicated view «kgate ru devices list» (KGATE/P35,
// ночной полигон F-1): печатает ТОЛЬКО текущий список exit_devices — то,
// что обещает help. Прежняя реализация делегировала в RUStatus, из-за чего
// вывод был байт-идентичен родительскому режим-view (kgate ru), а
// обещанного «текущий список» не существовало. GET read-only, мутаций нет.
func RUDevicesList(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/ru", nil)
	b = apiAssertOK(code, b)
	fmt.Println(formatRUDevices(b))
}

// formatRUDevices — pure-рендер списка-view. Пустой список леголен (по
// умолчанию все устройства RU напрямую) — констатация, не аларм
// (прецедент строки ru-exit в formatRU). Поле отсутствует (легаси-демон) —
// честная констатация, не тихая подмена пустотой.
func formatRUDevices(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return string(b) // не-JSON (мусор) — как есть, без украшений
	}
	devs, ok := m["exit_devices"].([]any)
	if !ok {
		return "exit_devices: поле не отдаётся демоном (легаси-демон или ru-exit не инициализирован) — проверьте kgate на роутере (kgate doctor)"
	}
	var names []string
	for _, raw := range devs {
		if n, ok := raw.(string); ok {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "exit_devices: список пуст — ru-exit-правил нет (по умолчанию все устройства RU напрямую)"
	}
	lines := []string{fmt.Sprintf("exit_devices: %d устройств через российский узел (остальные — RU напрямую):", len(names))}
	for _, n := range names {
		lines = append(lines, "  "+n)
	}
	lines = append(lines, ruExitDriftRender(m)...)
	return strings.Join(lines, "\n")
}

// ruExitDriftRender — блок дрейфа ru-exit-списка (v1.19.8 H8, И3): строки
// exit_devices_drift от демона (declared VPN ∩ живая NO-VPN — живой гард
// глушит правило 97/гранулу). Пустое поле — ничего не печатаем (список
// чист или демон старше поля); нечитаемый live — честная строка ошибки.
func ruExitDriftRender(m map[string]any) []string {
	var out []string
	if errStr, ok := m["exit_devices_drift_error"].(string); ok && errStr != "" {
		out = append(out, "  [WARN] живой дрейф ru-exit не проверить (host-таблица/running-config не читается): "+errStr)
	}
	drift, _ := m["exit_devices_drift"].([]any)
	for _, raw := range drift {
		if line, ok := raw.(string); ok && line != "" {
			out = append(out, "  ДРЕЙФ: "+line)
		}
	}
	return out
}

func formatRU(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return string(b)
	}
	delete(m, "uri")
	delete(m, "password")
	var lines []string
	mode, _ := m["mode"].(string)
	switch mode {
	case "on":
		lines = append(lines, "режим:     включен — RU через российский узел, зарубежное через внешние узлы")
	case "off":
		lines = append(lines, "режим:     выключен — RU напрямую через живой интерфейс, зарубежное через туннель")
	default:
		lines = append(lines, "режим:     "+mode)
	}
	if v, ok := m["node"].(string); ok {
		lines = append(lines, "узел:      "+v)
	}
	if v, ok := m["address"].(string); ok && v != "" {
		lines = append(lines, "адрес:     "+v)
	}
	if v, ok := m["account"].(string); ok {
		lines = append(lines, "учётка:    "+v)
	}
	if v, ok := m["account_ref"].(string); ok && v != "" {
		lines = append(lines, "ссылка:    "+v)
	}
	if v, ok := m["iface"].(string); ok && v != "" {
		lines = append(lines, "интерфейс: "+v)
	}
	// per-device RU-EXIT v1.18.8 (P3-1 ревью): список виден без чтения yaml.
	// Пустой список ЛЕГАЛЕН (по умолчанию все устройства RU напрямую) —
	// констатация, не аларм.
	if devs, ok := m["exit_devices"].([]any); ok {
		var names []string
		for _, raw := range devs {
			if n, ok := raw.(string); ok {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			lines = append(lines, "ru-exit:    список устройств пуст — ru-exit-правил нет (по умолчанию все устройства RU напрямую)")
		} else {
			// H7 (v1.19.8, п.2): построчно (тот же view, что dedicated
			// formatRUDevices), comma-join списка устройств не читаем.
			lines = append(lines, fmt.Sprintf("ru-exit:    %d устройств через российский узел (остальные — RU напрямую):", len(names)))
			for _, n := range names {
				lines = append(lines, "            "+n)
			}
		}
		lines = append(lines, ruExitDriftRender(m)...)
	}
	if reject, _ := m["reject"].(bool); reject {
		lines = append(lines, "прямой путь: мёртв — RU в reject (включите route ru auto|ru-node)")
	}
	if v, ok := m["note"].(string); ok && v != "" {
		lines = append(lines, "пометка:   "+v)
	}
	if fronts, ok := m["fronts"].([]any); ok {
		lines = append(lines, "узлы:")
		for _, raw := range fronts {
			fm, _ := raw.(map[string]any)
			name, _ := fm["name"].(string)
			addr, _ := fm["address"].(string)
			auto, _ := fm["auto"].(bool)
			note, _ := fm["note"].(string)
			line := "  " + name + "  " + addr
			if auto {
				line += "  auto=да"
			} else {
				line += "  auto=нет"
			}
			if note != "" {
				line += "  " + note
			}
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// ---- kgate route: каноничная команда маршрутизации (v1.18.5) ----
// Сегменты: ru, exit, media, all. В этом слайсе переключается только ru;
// остальные — заготовка иерархии, громкий отказ. Синонимы: kgate ru off ==
// route ru direct, kgate ru on == route ru ru-node.

var routeSegments = []string{"ru", "exit", "media", "all"}

// RouteSet — kgate route <сегмент> direct|proxy|ru-node|auto.
func RouteSet(c *model.Config, segment, mode string) {
	if segment != "ru" {
		fatal("route %s: сегмент не входит в этот слайс — переключается только ru (exit/media/all — заготовка иерархии)", segment)
	}
	switch mode {
	case "direct":
		RUApply(c, "off", "", "")
	case "ru-node":
		RUApply(c, "on", "", "")
	case "auto":
		RUApply(c, "on", "auto", "")
	default:
		fatal("route ru %s: режим не поддержан — RU идёт direct или на российский узел (ru-node); proxy для RU — это kgate ruexit, не этот путь", mode)
	}
}

// RouteNode — kgate route <сегмент> node auto|cloud.ru|beget.
func RouteNode(c *model.Config, segment, node string) {
	if segment != "ru" {
		fatal("route %s: сегмент не входит в этот слайс — переключается только ru", segment)
	}
	RUApply(c, "node", node, "")
}

// RouteTable — kgate route без аргументов: сегмент → режим + здоровье.
func RouteTable(c *model.Config) {
	b, code := api(c, "GET", "/api/v1/ru", nil)
	b = apiAssertOK(code, b)
	var m struct {
		Mode  string `json:"mode"`
		Node  string `json:"node"`
		Iface string `json:"iface"`
	}
	if json.Unmarshal(b, &m) != nil {
		fatal("статус /api/v1/ru не разобрать")
	}
	if m.Node == "" {
		m.Node = "auto"
	}
	health := m.Iface
	if health == "" {
		health = "нет живого интерфейса"
	}
	fmt.Println("=== route: сегмент → режим + здоровье ===")
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "СЕГМЕНТ\tРЕЖИМ\tУЗЕЛ\tЗДОРОВЬЕ")
	fmt.Fprintf(w, "ru\t%s\t%s\t%s\n", m.Mode, m.Node, health)
	for _, seg := range routeSegments {
		if seg == "ru" {
			continue
		}
		fmt.Fprintf(w, "%s\t—\t—\t— (не в этом слайсе)\n", seg)
	}
	w.Flush()
	fmt.Println()
	fmt.Println(formatRU(b))
}

func Ruexit(c *model.Config, mode string) {
	b, code := api(c, "POST", "/api/v1/ruexit",
		strings.NewReader(`{"mode":"`+mode+`"}`))
	b = apiAssertOK(code, b) // wave-2 F3
	fmt.Println("=== ruexit (", mode, ") ===")
	fmt.Println(pretty(b))
}

func Reboot(c *model.Config) {
	b, code, err := apiRaw(c, "POST", "/api/v1/reboot", nil, 0)
	if err != nil {
		// Честное различение refused/обрыв (аудит контрактов 1.19.6 P2):
		// connection refused — за портом нет слушателя, команда ДО демона не
		// дошла и «принята» была бы ложью; прочий обрыв уже начавшегося
		// обмена — ожидаемая ветка ребута (демон уходит вместе с ndm, ответ
		// успел стартовать). Форма запинена TestReboot_Refused_LoudNotAccepted.
		if errors.Is(err, syscall.ECONNREFUSED) {
			fatal("reboot: %s:%d отказ в соединении (никого не слушает) — команда НЕ принята; жив ли демон (`S99kgate status`)?", c.Host, c.API.Port)
		}
		fmt.Println("reboot: команда принята (обрыв соединения нормален, роутер ребутается ~2 мин); затем: kgate status")
		return
	}
	b = apiAssertOK(code, b) // 500 при ndmc-отказе: демон жив и НЕ ребутится — громкий FAIL, rc≠0
	fmt.Println("reboot:", strings.TrimSpace(string(b)))
}
