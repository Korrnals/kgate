// kgate doctor — самодиагностика НА РОУТЕРЕ (v1.10.0). Все проверки кодифицируют
// реальные инциденты поля ноября 2026:
//   - версия (инцидент 16.11: бинарник апгрейднули до 1.9.3, демон крутил
//     старый код 4 дня) — диск vs работающий демон;
//   - туннель (инциденты x509 12.11/16.11: egress умирал/серт-мисматч, а
//     `state: up` продолжал гореть) — реальный запрос через socks-релей;
//   - серт сервера — TLS-рукопожатие до сервера с проверкой SAN ДО того,
//     как туннель умрёт при следующем handle;
//   - политики / dns.hosts — dry-прогон декларативных планов (реюз
//     internal/deploy): дрейф = «кто-то правил ndm руками»;
//   - панель — логин-страница отвечает, если панель включена.
//
// doctor ТОЛЬКО ЧИТАЕТ (ndmc show + mTLS /status + сетевые проб): ndm-записей
// не делает by design. Сеам doctorDeps позволяет гонять проверки в тестах
// с моками без живого роутера.
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kgate/internal/bindings"
	"kgate/internal/build"
	"kgate/internal/decl"
	"kgate/internal/dnsprobe"
	"kgate/internal/logclass"
	"kgate/internal/model"
)

// doctorDeps — сеам внешних эффектов доктора; каждая функция мокается в тестах.
type doctorDeps struct {
	daemonStatus func() (version string, err error)    // mTLS /api/v1/status
	ndmcShow     func(cmd string) (string, error)      // локальный read-only ndmc show
	tunnelProbe  func(proxy string) (int, error)       // socks5 → generate_204
	certProbe    func(server string, sni string) error // TLS-рукопожатие + SAN
	panelProbe   func(url string) (int, error)         // GET login-страницы
	// DNS-пробы (kgate-015): те же canary-запросы, что у health-монитора
	// (internal/dnsprobe) — read-only, мутаций нет by design.
	dnsProbe func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) // udp|dot|doh → латентность
	ndnProbe func(timeout time.Duration) (time.Duration, error)                       // ndnproxy 127.0.0.1:53
	// dnsInProbe — canary по dns-in мосту (C4b позиция 4, хвост слайса
	// v1.18.0): dns-in→туннель→апстрим end-to-end. Адрес — bridge:5354.
	dnsInProbe func(addr string, timeout time.Duration) (time.Duration, error)
	// TC-0 / платформа (ADR-0002 п. 8): пробы только-чтение, на живом
	// роутере мутаций нет by design.
	procRead   func(path string) (string, error)                 // /proc-файлы (ip6_tables_names)
	binVersion func(path string, args ...string) (string, error) // версии инструментов (/opt/sbin/*)
	linkTarget func(path string) (string, error)                 // разрешение симлинков (Entware vs системный путь)
	// fileRead — чтение текстового файла (У9 ревизии ADR-0004: тройка
	// «учётка есть, пароль заперт, ключ на месте» — read-only fs-факты
	// миров passwd и ключей канала учётки).
	fileRead func(path string) (string, error)
	// fileTail — хвостовой read лога (не более maxBytes с конца, на границе
	// строк): волна G нога D G5-2. Отдельный шов, а не fileRead: полевой
	// singbox.log — 43 МБ, целиком его в RAM доктора нельзя; nil-шов (тесты
	// без среза) = проверка пропускается, не краснеет.
	fileTail func(path string, maxBytes int64) (string, error)
}

type checkResult struct {
	name   string
	ok     bool
	detail string
	hint   string // подсказка только для FAIL
	warn   bool   // WARN: виден в выводе, но НЕ валит exit-код (degrade вне роутера / отложенная проба M1)
}

func defaultDoctorDeps(c *model.Config) doctorDeps {
	return doctorDeps{
		daemonStatus: func() (string, error) {
			// Двухступенчатый доступ к версии РАБОТАЮЩЕГО демона (инцидент 16.11):
			// 1) mTLS API — control-node case (клиентские серты есть);
			// 2) fallback: панель с паролем из конфига — router-local case:
			//    CA-ключ живёт на control-node, локальных клиентских сертов
			//    на роутере нет by construction, mTLS сам-к-себе невозможен.
			if v, err := mtlsDaemonVersion(c); err == nil {
				return v, nil
			}
			v, err := panelDaemonVersion(fmt.Sprintf("https://127.0.0.1:%d", c.Panel.Port), c.Panel.Password)
			if err != nil {
				return "", fmt.Errorf("mTLS и панель недоступны: %w", err)
			}
			return v, nil
		},
		ndmcShow: func(cmd string) (string, error) {
			out, err := exec.Command("/bin/ndmc", "-c", cmd).CombinedOutput()
			if err != nil && strings.TrimSpace(string(out)) == "" {
				return "", fmt.Errorf("ndmc %q: %v", cmd, err)
			}
			return string(out), nil
		},
		tunnelProbe: func(proxy string) (int, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := socksConnect(ctx, proxy, "www.google.com", 443)
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			tr := &http.Transport{DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return tls.Client(conn, &tls.Config{ServerName: "www.google.com", MinVersion: tls.VersionTLS12}), nil
			}}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.google.com/generate_204", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				return 0, err
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64))
			return resp.StatusCode, nil
		},
		certProbe: func(server, sni string) error {
			conn, err := tls.Dial("tcp", server+":443", &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
			if err != nil {
				return err
			}
			defer conn.Close()
			// явная SAN-проверка: сообщение понятнее голой verify-ошибки
			cert := conn.ConnectionState().PeerCertificates[0]
			for _, n := range cert.DNSNames {
				if n == sni || (strings.HasPrefix(sni, "*.") && strings.HasSuffix(n, strings.TrimPrefix(sni, "*"))) {
					return nil
				}
			}
			if sni == cert.Subject.CommonName {
				return nil
			}
			return fmt.Errorf("серт не покрывает SNI %q (SAN: %v)", sni, cert.DNSNames)
		},
		panelProbe: func(url string) (int, error) {
			cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // self-signed панельный серт
			}}
			resp, err := cl.Get(url)
			if err != nil {
				return 0, err
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64))
			return resp.StatusCode, nil
		},
		procRead: func(path string) (string, error) {
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		dnsProbe: func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error) {
			switch up.Proto {
			case model.DNSProtoDOT:
				return dnsprobe.ProbeDOT(dnsprobe.JoinPort(up.Server, up.EffPort()), up.SNI, up.SPKI, timeout)
			case model.DNSProtoDOH:
				return dnsprobe.ProbeDOH(up.Server, up.SNI, up.SPKI, timeout)
			default:
				return dnsprobe.ProbeUDP(dnsprobe.JoinPort(up.Server, 53), timeout)
			}
		},
		ndnProbe: func(timeout time.Duration) (time.Duration, error) {
			return dnsprobe.ProbeUDP("127.0.0.1:53", timeout)
		},
		dnsInProbe: func(addr string, timeout time.Duration) (time.Duration, error) {
			// Анти-петля dnsprobe соблюдена: dport 5354 ≠ 53 — OUTPUT
			// SBREDIRECT-правило пробу не матчит (dnsprobe.go шапка).
			return dnsprobe.ProbeUDP(addr, timeout)
		},
		binVersion: func(path string, args ...string) (string, error) {
			out, err := exec.Command(path, args...).CombinedOutput()
			if s := strings.TrimSpace(string(out)); s != "" {
				// Непустой вывод информативен даже с ненулевым кодом (busybox
				// печатает usage на неподдерживаемый -V) — версия/наличие доказаны.
				return s, nil
			}
			if err != nil {
				return "", fmt.Errorf("%s: %w", path, err)
			}
			return "", nil
		},
		linkTarget: filepath.EvalSymlinks,
		fileRead: func(path string) (string, error) {
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		fileTail: fileTail,
	}
}

// fileTail — последние ~maxBytes байт файла, урезанные до границы строк
// (паттерн daemon.tailLines, клиентская копия без лишнего импорта).
func fileTail(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	off := st.Size() - maxBytes
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return "", err
	}
	s := string(buf)
	if off > 0 {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:] // первая строка хвоста обрезана посередине
		}
	}
	return s, nil
}

// serverEndpoint достаёт из живого конфига sing-box первый outbound с TLS
// (hy2/vless/...): server + tls.server_name — цель серт-проверки доктора.
func serverEndpoint(singboxConfig string) (server, sni string, err error) {
	raw, err := os.ReadFile(singboxConfig)
	if err != nil {
		return "", "", fmt.Errorf("читаю %s: %w", singboxConfig, err)
	}
	var cfg struct {
		Outbounds []struct {
			Type   string `json:"type"`
			Server string `json:"server"`
			TLS    struct {
				ServerName string `json:"server_name"`
			} `json:"tls"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", "", fmt.Errorf("парсю %s: %w", singboxConfig, err)
	}
	for _, ob := range cfg.Outbounds {
		if ob.Server != "" && ob.TLS.ServerName != "" {
			return ob.Server, ob.TLS.ServerName, nil
		}
	}
	return "", "", fmt.Errorf("в %s нет outbound с tls.server_name", singboxConfig)
}

// tc0Checks — блок «TC-0 / платформа» (ADR-0002 п. 8: «kgate doctor проверяет
// наличие ip6tables и ip6t_REDIRECT — иначе G4-v6 проверяет пустость дампа,
// а не механизм»). Всё READ-ONLY: мутационную пробу ip6t_REDIRECT doctor на
// живом роутере НЕ делает — только fail-loud пометка WARN, сама проба ждёт
// окно обслуживания M1 (фазовая таблица ADR-0002). Проверки, недоступные вне
// роутера (нет /opt, нет /proc-файла), деградируют в WARN с понятным текстом —
// doctor не падает (паттерн router-local fallback 1.10.1/1.10.2).
func tc0Checks(deps doctorDeps) []checkResult {
	const (
		ip6tablesPath   = "/opt/sbin/ip6tables"
		ip6TablesNames  = "/proc/net/ip6_tables_names"
		entwareIP       = "/opt/sbin/ip"
		redirectPending = "мутационную пробу doctor не делает — требуется окно M1 (TC-0, живой роутер)"
	)
	var out []checkResult

	// (a) юзерленд: бинарник + версия в выводе
	v6ver, v6err := deps.binVersion(ip6tablesPath, "-V")
	userspace := v6err == nil
	switch {
	case userspace:
		out = append(out, checkResult{"ip6tables", true, firstLine(v6ver), "", false})
	case isNotExist(v6err):
		out = append(out, checkResult{"ip6tables", false,
			"не найден (" + ip6tablesPath + ") — не роутер или Entware ip6tables не установлен", "", true})
	default:
		out = append(out, checkResult{"ip6tables", false, ip6tablesPath + ": " + v6err.Error(),
			"юзерленд-инструмент есть, но не отвечает — v6-механизм проверить нельзя", false})
	}

	// (b) ядерная поддержка: таблицы filter/nat в ip6_tables_names —
	// вербальный вердикт «юзерленд есть, ядро filter/nat: да/нет»
	names, perr := deps.procRead(ip6TablesNames)
	switch {
	case perr == nil:
		have := map[string]bool{}
		for _, t := range strings.Fields(names) {
			have[t] = true
		}
		var missing []string
		for _, t := range []string{"filter", "nat"} {
			if !have[t] {
				missing = append(missing, t)
			}
		}
		if len(missing) == 0 {
			out = append(out, checkResult{"ядро v6", true, "юзерленд есть, ядро filter/nat: да", "", false})
		} else {
			out = append(out, checkResult{"ядро v6", false,
				"юзерленд есть, ядро filter/nat: нет (нет " + strings.Join(missing, ", ") + ")",
				"G4-v6 проверит пустость дампа, а не механизм (ADR-0002 п. 8) — ip6_tables не несёт таблицы", false})
		}
	case userspace:
		out = append(out, checkResult{"ядро v6", false,
			"юзерленд есть, ядро filter/nat: нет (" + ip6TablesNames + " не читается: " + perr.Error() + ")",
			"модуль ip6_tables не загружен — v6-цепочки не построить", false})
	default:
		out = append(out, checkResult{"ядро v6", false,
			"файл недоступен (" + ip6TablesNames + ") — вне роутера ядерную поддержку v6 не видно", "", true})
	}

	// (b2) ip6t_REDIRECT — только вербальная пометка (fail-loud, каждый прогон)
	out = append(out, checkResult{"ip6t_REDIRECT", false, redirectPending, "", true})

	// (c) ip: наличие + Entware-путь (не системный busybox — сравни пути) + версия
	target, lerr := deps.linkTarget(entwareIP)
	switch {
	case lerr == nil && strings.HasPrefix(target, "/opt/"):
		detail := "→ " + target
		if ver, verr := deps.binVersion(entwareIP, "-V"); verr == nil && firstLine(ver) != "" {
			detail += ": " + firstLine(ver)
		} else if strings.Contains(filepath.Base(target), "busybox") {
			if bb, berr := deps.binVersion(target); berr == nil && firstLine(bb) != "" {
				detail += ": " + firstLine(bb)
			}
		}
		out = append(out, checkResult{"ip (Entware)", true, detail, "", false})
	case lerr == nil:
		out = append(out, checkResult{"ip (Entware)", false,
			"→ " + target + ": путь ВНЕ /opt — системный busybox/iproute2, а не Entware",
			"маршрутизация tun (ADR-0002 п. 5) зовёт /opt/sbin/ip — проверь установку Entware ip-full", true})
	case isNotExist(lerr):
		out = append(out, checkResult{"ip (Entware)", false,
			"не найден (" + entwareIP + ") — не роутер или Entware не установлен", "", true})
	default:
		out = append(out, checkResult{"ip (Entware)", false, entwareIP + ": " + lerr.Error(),
			"маршрутизация tun (ADR-0002 п. 5) зовёт этот путь — путь не разрешается", false})
	}
	return out
}

// isNotExist — файл/бинарь отсутствует (degrade вне роутера).
func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// dnsChecks — блок «DNS / резолверы» (kgate-015, read-only): латентность
// ndnproxy (canary, timeout 2s), латентность КАЖДОГО декларативного
// апстрима (те же пробы, что у health-монитора — ndnproxy гонка, плечи
// независимы), вербальный вердикт degraded (latency ≥ dns.health.degraded_ms).
//
// Деградация вне роутера: если 127.0.0.1:53 не отвечает, мы почти наверняка
// не на роутере — ndnproxy и апстримы деградируют в WARN (doctor не падает,
// паттерн tc0Checks); ответивший ndnproxy доказывает роутер — тогда
// недоступный апстрим это настоящий FAIL (LAN DNS деградировал).
func dnsChecks(deps doctorDeps, c *model.Config) []checkResult {
	if !c.DNS.Managed() {
		return []checkResult{{"dns: upstreams", true, "секция dns.upstreams пуста — не управляется (unmanaged)", "", false}}
	}
	_, timeout, degradedMs := c.DNS.Health.Params()
	degraded := time.Duration(degradedMs) * time.Millisecond
	var out []checkResult

	ndnLat, ndnErr := deps.ndnProbe(2 * time.Second)
	onRouter := ndnErr == nil
	switch {
	case onRouter:
		verdict := "OK"
		if ndnLat >= degraded {
			verdict = "degraded (порог " + fmt.Sprint(degradedMs) + "ms)"
		}
		out = append(out, checkResult{"dns: ndnproxy", ndnLat < degraded,
			"127.0.0.1:53 → " + ndnLat.Round(time.Millisecond).String() + " — " + verdict, "", ndnLat >= degraded})
	default:
		out = append(out, checkResult{"dns: ndnproxy", false,
			"127.0.0.1:53 не отвечает (" + ndnErr.Error() + ") — вероятно, не роутер; пробы апстримов будут WARN", "", true})
	}

	for _, up := range c.DNS.Upstreams {
		name := "dns: " + up.Proto + " " + up.Server
		lat, err := deps.dnsProbe(up, timeout)
		switch {
		case err != nil:
			out = append(out, checkResult{name, false, err.Error(),
				"апстрим не отвечает: LAN-DNS теряет это плечо (ndnproxy гонка компенсирует, пока живы другие)", !onRouter})
		case lat >= degraded:
			out = append(out, checkResult{name, false,
				"ответ за " + lat.Round(time.Millisecond).String() + " — degraded (порог " + fmt.Sprint(degradedMs) + "ms)", "", true})
		default:
			out = append(out, checkResult{name, true,
				"ответ за " + lat.Round(time.Millisecond).String(), "", false})
		}
	}

	// DNS-TUN цепь (C4b позиция 4, вишлист №8 — хвост слайса v1.18.0):
	// doctor не мерял dns-in→туннель→апстрим. Канарейка в мост bridge:5354
	// доказывает плечо ЦЕЛИКОМ (LAN-проба ndnproxy выше её не покрывает —
	// инцидент «цепь DNS-TUN невидима», семья b83f0d40). Только в detour-
	// режиме (в легаси плеча не существует).
	if c.DNS.DetourMode() {
		bridge, berr := c.DNSBridgeHost()
		if berr != nil {
			out = append(out, checkResult{"dns: dns-in (tun)", false,
				"мост ndnproxy→dns-in не разрешён из декларации: " + berr.Error(),
				"detour заявлен, а host: не годится — туннельного плеча нет; чини декларацию и деплой", true})
		} else {
			name := "dns: dns-in (tun) " + model.DNSInboundAddr(bridge)
			lat, err := deps.dnsInProbe(model.DNSInboundAddr(bridge), timeout)
			switch {
			case err != nil:
				out = append(out, checkResult{name, false, err.Error(),
					"движок не отвечает на dns-in: туннельное плечо цепи мертво (ndnproxy-плечо при этом может жить) — sing-box жив? конфиг dns-in отрендерен?", !onRouter})
			case lat >= degraded:
				out = append(out, checkResult{name, false,
					"ответ за " + lat.Round(time.Millisecond).String() + " — degraded (порог " + fmt.Sprint(degradedMs) + "ms)", "", true})
			default:
				out = append(out, checkResult{name, true,
					"канарейка dns-in→туннель→апстрим за " + lat.Round(time.Millisecond).String(), "", false})
			}
		}
	}
	return out
}

// kgateAccountChecks — У9 ревизии ADR-0004 (C1b): тройка «учётка есть,
// пароль заперт, ключ на месте» + один passwd-мир. Read-only fs-факты
// (файлы миров passwd и ключей канала учётки); дрейф — FAIL с подсказкой
// recovery (повторный kgate setup трогает только kgate-скоп).
func kgateAccountChecks(deps doctorDeps) []checkResult {
	const (
		optPasswd = "/opt/etc/passwd"
		fwPasswd  = "/etc/passwd"
		keysFile  = "/opt/etc/kgate/kgate_authorized_keys"
	)
	optPw, optErr := deps.fileRead(optPasswd)
	fwPw, fwErr := deps.fileRead(fwPasswd)
	keys, keysErr := deps.fileRead(keysFile)

	findKgate := func(content string) (string, bool) {
		for _, l := range strings.Split(content, "\n") {
			if strings.HasPrefix(l, decl.KgateUserName+":") {
				return l, true
			}
		}
		return "", false
	}
	recoveryHint := "повторите kgate setup — recovery восстанавливает ТОЛЬКО kgate-скоп (учётку, ключи канала, конфиг :2222), владельческие ключи и firmware-строки не трогает"

	acctLine, hasAcct := findKgate(optPw)
	if isNotExist(optErr) && isNotExist(keysErr) {
		// не роутер или ревизия ещё не применялась — degrade, не провал
		return []checkResult{{"учётка kgate (У9)", false,
			"нет " + optPasswd + " и " + keysFile + " — не роутер или ревизия не применена",
			"первая установка: kgate setup (учётка+канал :2222 создаются им)", true}}
	}
	if optErr != nil {
		return []checkResult{{"учётка kgate (У9)", false, optPasswd + " не читается: " + optErr.Error(), recoveryHint, false}}
	}
	var out []checkResult
	// (1) учётка существует
	if !hasAcct {
		// E4-F5b (KN-1810, ipk-поле 28.12): происхождение — по ФАКТИЧЕСКИМ
		// артефактам канала, не угадыванию. Ни одного артефакта эпохи
		// (учётка, её ключи, выделенный sshd :2222 и конфиг) — стек приехал
		// ipk-пакетом и `kgate setup` никогда не запускался: тройка У9 вне
		// контракта такой установки. N/A (WARN, exit не валит) с
		// примечанием; «повтори setup» как recovery-драйв здесь ложный
		// совет (он заводил бы эпохальные артефакты на пакетном роутере).
		if absent, _ := kgateChannelArtifactsAbsent(deps); absent {
			return []checkResult{{"учётка kgate (У9)", false,
				"учётки нет, но нет и ни одного артефакта канала (N/A: ipk-происхождение — kgate setup не запускался, :2222 вне контракта ipk)",
				"роутерный канал :2222 по желанию: kgate setup (для ipk-пути это не дефект)", true}}
		}
		out = append(out, checkResult{"учётка kgate (У9)", false,
			"строки kgate нет в " + optPasswd, recoveryHint, false})
		return out
	}
	// (2) пароль заперт (born-locked: поле «!», пароля не существует)
	field := strings.Split(acctLine, ":")[1]
	if !strings.HasPrefix(field, "!") {
		out = append(out, checkResult{"учётка kgate (У9)", false,
			"поле пароля учётки «" + field + "» НЕ заперто (ожидалось «!») — замок снят, парольный вход возможен", recoveryHint, false})
	} else {
		out = append(out, checkResult{"учётка kgate (У9)", true, "учётка есть, поле пароля «!» (born-locked)", "", false})
	}
	// (3) один passwd-мир (kgate отсутствует в firmware /etc/passwd)
	if fwErr == nil {
		if _, inFw := findKgate(fwPw); inFw {
			out = append(out, checkResult{"passwd-мир (У9)", false,
				"kgate есть и в firmware /etc/passwd — ВТОРОЙ passwd-мир",
				"убери строку kgate из /etc/passwd руками (firmware tmpfs) — ревизия держит один мир", false})
		} else {
			out = append(out, checkResult{"passwd-мир (У9)", true, "kgate только в /opt/etc/passwd (один мир Entware)", "", false})
		}
	} else if !isNotExist(fwErr) {
		out = append(out, checkResult{"passwd-мир (У9)", false, "/etc/passwd не читается: " + fwErr.Error(), "", true})
	}
	// (4) ключ на месте (root-owned файл канала непуст и несёт маркер)
	switch {
	case keysErr == nil && strings.Contains(keys, decl.KgateKeyMarker):
		out = append(out, checkResult{"ключ канала (У9)", true, keysFile + " на месте (маркер «" + decl.KgateKeyMarker + "»)", "", false})
	case keysErr == nil:
		out = append(out, checkResult{"ключ канала (У9)", false,
			keysFile + " без маркера «" + decl.KgateKeyMarker + "» — содержимое не канон", recoveryHint, false})
	case isNotExist(keysErr):
		out = append(out, checkResult{"ключ канала (У9)", false, keysFile + " отсутствует", recoveryHint, false})
	default:
		out = append(out, checkResult{"ключ канала (У9)", false, keysFile + ": " + keysErr.Error(), recoveryHint, false})
	}
	return out
}

// firstLine — первая строка вывода инструмента (однострочный стиль doctor).
// kgateChannelArtifactsAbsent — N/A-зонд ipk-происхождения (E4-F5b): все
// артефакты эпохального канала (decl.KgateChannelArtifacts: init-скрипт
// выделенного sshd, его конфиг, ключи учётки) отсутствуют по-настоящему
// (ENOENT). Ошибка чтения ПРАВАМИ — не «отсутствие» (fail-safe к честному
// FAIL): не-роутер/полуприменённая ревизия ловятся верхней веткой.
func kgateChannelArtifactsAbsent(deps doctorDeps) (bool, error) {
	for _, art := range decl.KgateChannelArtifacts() {
		if _, err := deps.fileRead(art); err == nil {
			return false, nil // артефакт жив — происхождение эпохальное
		} else if !isNotExist(err) {
			return false, err
		}
	}
	return true, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// singboxLogTailBytes — размер хвоста singbox.log для классификации (волна
// G нога D G5-2). 256 KiB ≈ 2–3 часа поля при ~0.5 строки/мин; больше —
// RAM-ценность на Entware не оправдана (своя правка — var, шов тестов).
var singboxLogTailBytes int64 = 256 << 10

// singboxLogChecks — классификация ERROR-стены движка (G5-2, поле v1.19.6:
// 43 МБ singbox.log с `ERROR … direct-ru … timeout` ~0.5/мин — ожидаемый
// шум провайдерских блокировок прямого RU-пути, под которым реальные сбои
// не видны). Read-only: только хвост файла, сырой лог не трогаем. Вердикт
// loud-строкой-сводкой: «singbox: N expected-blocked timeout, M actionable»;
// actionable > 0 — FAIL с remedy, ноль — OK.
func singboxLogChecks(deps doctorDeps, c *model.Config) []checkResult {
	if deps.fileTail == nil {
		return nil // тестовый контур без шва — пропускаем, не красним
	}
	path := c.Daemon.SingBoxLog
	raw, err := deps.fileTail(path, singboxLogTailBytes)
	if err != nil {
		if isNotExist(err) {
			return []checkResult{{"singbox-лог", false, path + " не найден — движок ещё не писал лог (или вне роутера)",
				"норма до первого спавна sing-box; иначе проверь daemon.singbox_log", true}}
		}
		return []checkResult{{"singbox-лог", false, path + ": " + err.Error(),
			"хвост лога не читается — разбор через kgate logs singbox", true}}
	}
	s := logclass.ScanSingbox(strings.Split(raw, "\n"))
	if s.Errors == 0 {
		return []checkResult{{"singbox-лог", true, "ERROR-строк нет в хвосте (" + humanBytes(singboxLogTailBytes) + ")", "", false}}
	}
	if s.Actionable == 0 {
		return []checkResult{{"singbox-лог", true, s.Line() + " (хвост " + humanBytes(singboxLogTailBytes) + ")", "", false}}
	}
	return []checkResult{{"singbox-лог", false, s.Line() + " (хвост " + humanBytes(singboxLogTailBytes) + ")",
		"есть реальные сбои: kgate logs singbox --lines 200, критерии expected-blocked — docs/admin/operations.md", false}}
}

// humanBytes — компактная форма размера для таблицы доктора.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.FormatInt(n/(1<<20), 10) + " MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.FormatInt(n/(1<<10), 10) + " KiB"
	default:
		return strconv.FormatInt(n, 10) + " B"
	}
}

// runDoctor выполняет все проверки, печатает таблицу и возвращает код выхода
// (1 = есть FAIL; WARN не влияет). Инъекция deps — точка моков в тестах.
func runDoctor(c *model.Config, deps doctorDeps, w io.Writer) int {
	var results []checkResult
	fail := func(r checkResult) {
		results = append(results, r)
	}

	// a. версия: диск vs работающий демон
	dv, err := deps.daemonStatus()
	if err != nil {
		fail(checkResult{"версия демона", false, "mTLS /status: " + err.Error(),
			"проверь, жив ли демон: S99kgate status", false})
	} else if dv == build.Version {
		fail(checkResult{"версия демона", true, dv + " (= бинарнику " + build.Version + ")", "", false})
	} else {
		fail(checkResult{"версия демона", false,
			"бинарник " + build.Version + ", демон " + dv + " — рестарт не активировал апгрейд",
			"на роутере: S99kgate restart", false})
	}

	// b. туннель: socks → generate_204 (инцидент x509 12.11/16.11)
	code, err := deps.tunnelProbe(c.Daemon.RelayListen)
	if err != nil {
		fail(checkResult{"туннель (egress)", false, c.Daemon.RelayListen + ": " + err.Error(),
			"туннель не несёт трафик: S99kgate status, логи sing-box (kgate logs singbox), сервер жив?", false})
	} else if code == http.StatusNoContent {
		fail(checkResult{"туннель (egress)", true, fmt.Sprintf("%s → generate_204", c.Daemon.RelayListen), "", false})
	} else {
		fail(checkResult{"туннель (egress)", false,
			fmt.Sprintf("%s → HTTP %d (ожидался 204)", c.Daemon.RelayListen, code),
			"прокси отвечает, но egress ведёт не туда — проверь сервер/серты", false})
	}

	// c. серт сервера: рукопожатие + SAN ДО смерти туннеля
	server, sni, err := serverEndpoint(c.Daemon.SingBoxConfig)
	if err != nil {
		fail(checkResult{"серт сервера", false, err.Error(),
			"конфиг sing-box не читается/без tls.server_name — проверь " + c.Daemon.SingBoxConfig, false})
	} else if err := deps.certProbe(server, sni); err != nil {
		fail(checkResult{"серт сервера", false, fmt.Sprintf("%s:443 SNI=%s: %v", server, sni, err),
			"серт не покрывает SNI → туннель умрёт при следующем handle — обнови серт/подписку заранее", false})
	} else {
		fail(checkResult{"серт сервера", true, fmt.Sprintf("%s:443 SNI=%s OK", server, sni), "", false})
	}

	// d/e. политики + dns.hosts: dry-прогон декларативных планов
	// (policy-drift-diff: полный классификатор стадии Policies требует
	// baseline с роутера, которого у read-only доктора нет — здесь класс
	// всегда «B неизвестен»: любая расходящаяся строка = дрейф без
	// разделения «декларация изменилась» / «руки»; подробности — kgate deploy)
	runCfg, rcErr := deps.ndmcShow("show running-config")
	_, ipErr := deps.ndmcShow("show ip policy")
	if rcErr != nil || ipErr != nil {
		fail(checkResult{"политики (дрейф)", false, firstErr(rcErr, ipErr),
			"ndmc не отвечает — read-only show не должен падать", false})
	} else {
		drift := bindings.DecisionRows(bindings.Classify(bindings.Snapshots{
			D:             bindings.DeclaredSnapshot(c.Policies),
			B:             bindings.Snapshot{},
			L:             bindings.LiveSnapshot(runCfg),
			BaselineKnown: false,
		}, nil))
		if len(drift) == 0 {
			fail(checkResult{"политики (дрейф)", true, "живое сходится с декларацией", "", false})
		} else {
			fail(checkResult{"политики (дрейф)", false, fmt.Sprintf("дрейф: %d строк (baseline доктора недоступен — классы и решения: kgate deploy)", len(drift)),
				"расхождение живого с декларацией — разбор и решения: kgate deploy", false})
		}
		dnsPlan := decl.DNSHostsPlan(runCfg, c.DNS.Hosts)
		if len(dnsPlan) == 0 {
			fail(checkResult{"dns.hosts (дрейф)", true, "план пуст — декларация сходится", "", false})
		} else {
			fail(checkResult{"dns.hosts (дрейф)", false, fmt.Sprintf("дрейф: %d вербов", len(dnsPlan)),
				"выполни kgate apply", false})
		}
	}

	// e2. DNS / резолверы (kgate-015): ndnproxy + каждый декларативный
	// апстрим canary-пробой, вербальный вердикт degraded — read-only
	dnsStart := len(results)
	results = append(results, dnsChecks(deps, c)...)

	// f. панель: логин-страница, если панель включена
	if c.Panel.Password == "" {
		fail(checkResult{"панель", true, "выключена (panel.password не задан)", "", false})
	} else if code, err := deps.panelProbe(fmt.Sprintf("https://127.0.0.1:%d/kgate/login", c.Panel.Port)); err != nil {
		fail(checkResult{"панель", false, err.Error(),
			"панель включена, но не отвечает — S99kgate status, порт " + fmt.Sprint(c.Panel.Port), false})
	} else if code != http.StatusOK {
		fail(checkResult{"панель", false, fmt.Sprintf("HTTP %d (ожидался 200)", code),
			"логин-страница панели отвечает не-200 — проверь S99kgate логи", false})
	} else {
		fail(checkResult{"панель", true, fmt.Sprintf("https://127.0.0.1:%d/kgate/login → 200", c.Panel.Port), "", false})
	}

	// g. TC-0 / платформа (ADR-0002 п. 8): юзерленд ip6tables, ядро filter/nat,
	// ip6t_REDIRECT (вербальная пометка), ip Entware — read-only
	tc0Start := len(results)
	results = append(results, tc0Checks(deps)...)

	// h. SSH-канал учётки (У9 ревизии ADR-0004): тройка «учётка есть, пароль
	// заперт, ключ на месте» + один passwd-мир — read-only fs-факты
	revStart := len(results)
	results = append(results, kgateAccountChecks(deps)...)

	// i. гигиена логов (волна G нога D G5-2): классификация хвоста
	// singbox.log (expected-blocked vs actionable) — read-only, хвост
	sbStart := len(results)
	results = append(results, singboxLogChecks(deps, c)...)

	fmt.Fprintln(w, "=== kgate doctor ===")
	okAll, warnN := true, 0
	for i, r := range results {
		if i == dnsStart {
			fmt.Fprintln(w, "--- DNS / резолверы ---")
		}
		if i == tc0Start {
			fmt.Fprintln(w, "--- TC-0 / платформа ---")
		}
		if i == revStart {
			fmt.Fprintln(w, "--- SSH-канал учётки (ревизия ADR-0004) ---")
		}
		if i == sbStart {
			fmt.Fprintln(w, "--- Гигиена логов ---")
		}
		mark, cls := "OK  ", ""
		if !r.ok {
			if r.warn {
				mark, cls, warnN = "WARN", " (!)", warnN+1
			} else {
				mark, cls, okAll = "FAIL", " (!!)", false
			}
		}
		fmt.Fprintf(w, "%s %-20s %s%s\n", mark, r.name, r.detail, cls)
		if r.hint != "" {
			fmt.Fprintf(w, "     ↳ %s\n", r.hint)
		}
	}
	if okAll {
		if warnN > 0 {
			fmt.Fprintf(w, "итог: критичных проблем нет, предупреждений: %d — см. WARN выше\n", warnN)
		} else {
			fmt.Fprintln(w, "итог: все проверки зелёные")
		}
		return 0
	}
	fmt.Fprintln(w, "итог: есть проблемы — см. подсказки выше")
	return 1
}

func firstErr(errs ...error) string {
	for _, e := range errs {
		if e != nil {
			return e.Error()
		}
	}
	return ""
}

// Doctor — CLI-команда; запускается НА РОУТЕРЕ (kgate.yaml с секцией daemon).
func Doctor(c *model.Config) {
	os.Exit(runDoctor(c, defaultDoctorDeps(c), os.Stdout))
}

// MTLS_PATCHED marker
// mtlsDaemonVersion — версия работающего демона через mTLS API (control-node:
// клиентские серты есть). Ошибки возвращаются, не фаталятся — вызывающий
// деградирует на панельный fallback. ВАЖНО: httpc() здесь нельзя — он
// фаталить на отсутствии локальных сертов, а на роутере их нет by
// construction (инцидент 16.11: doctor умирал до любых проверок).
func mtlsDaemonVersion(c *model.Config) (string, error) {
	for _, p := range []string{c.API.CA, c.API.Cert, c.API.Key} {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("локальных клиентских сертов нет (%s) — router-local fallback", c.API.CA)
		}
	}
	caPEM, err := os.ReadFile(c.API.CA)
	if err != nil {
		return "", err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", errors.New("CA файл битый: " + c.API.CA)
	}
	cert, err := tls.LoadX509KeyPair(c.API.Cert, c.API.Key)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s:%d/api/v1/status", c.Host, c.API.Port), nil)
	if err != nil {
		return "", err
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS12,
	}}}
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var st struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return "", err
	}
	if st.Version == "" {
		return "", errors.New("демон без поля version — старый код, рестартуй S99kgate")
	}
	return st.Version, nil
}

// panelDaemonVersion — версия через панель (router-local fallback: локальных
// клиентских mTLS-сёртов на роутере нет by construction — CA-ключ на
// control-node). Логин паролем из конфига → cookie → /kgate/api/status.
func panelDaemonVersion(base, password string) (string, error) {
	if password == "" {
		return "", errors.New("panel.password не задан — панель выключена")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", err
	}
	cl := &http.Client{
		Timeout:   8 * time.Second,
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	loginURL := base + "/kgate/login"
	form := url.Values{"password": {password}}
	lr, err := cl.Post(loginURL, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	lr.Body.Close()
	if lr.StatusCode != http.StatusSeeOther && lr.StatusCode != http.StatusOK {
		return "", fmt.Errorf("панель login: HTTP %d (пароль верен?)", lr.StatusCode)
	}
	sr, err := cl.Get(base + "/kgate/api/status")
	if err != nil {
		return "", err
	}
	defer sr.Body.Close()
	if sr.StatusCode >= 400 {
		return "", fmt.Errorf("панель status: HTTP %d", sr.StatusCode)
	}
	var st struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(sr.Body).Decode(&st); err != nil {
		return "", err
	}
	if st.Version == "" {
		return "", errors.New("панель без поля version — демон старого кода (до 1.10.0), рестартуй S99kgate")
	}
	return st.Version, nil
}
