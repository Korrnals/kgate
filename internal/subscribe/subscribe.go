// Package subscribe parses VPN-provider subscriptions (base64 URI lists:
// vless://, hysteria2://, trojan://, ss:// — and sing-box JSON configs) and
// merges the resulting outbounds into the kgate sing-box skeleton, keeping
// kgate's own inbounds and RU-split routing intact.
package subscribe

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	urlpkg "net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Node is one parsed subscription entry, ready to become a sing-box outbound.
type Node struct {
	Tag       string         `json:"tag"`
	Type      string         `json:"type"` // vless|hysteria2|trojan|shadowsocks
	Outbound  map[string]any `json:"outbound"`
	RawServer string         `json:"raw_server"`
	// ServerHost — исходный hostname узла из URI/фида (subscribe-bootstrap
	// 19.12, HYST-058): цель резолва CLI/демона. Пин меняет только
	// Outbound["server"] (туда идёт IP), ServerHost остаётся hostname —
	// источник пере-резолва при следующем apply/refresh. IP-литерал даёт ""
	// (omitempty): JSON и фид-хэш старых IP-фидов байт-в-байт прежние.
	// Непустой ServerHost на hostname-узлах МЕНЯЕТ канонический JSON — хэш
	// NodesFeedHash старых hostname-фидов расходится с прежним state, это
	// ОДНОРАЗОВАЯ пере-применка (задокументировано в operations.md).
	ServerHost string `json:"server_host,omitempty"`
	// ServerPorts — порт-хоппинг hysteria2 в формате sing-box `server_ports`:
	// «start:end», end ИНКЛЮЗИВНЫЙ (сверено с пиннутым sing-box 1.14.4:
	// sing-quic hysteria.ParsePorts расширяет `i := start; i <= end`),
	// одиночные порты как «p:p» (ParsePorts отклоняет записи без «:»).
	// nil у обычных одно-портовых узлов; omitempty держит маршал (а значит
	// и фид-хэш NodesFeedHash) старых подписок байт-в-байт прежним.
	ServerPorts []string `json:"server_ports,omitempty"`
}

const selectorTag = "sub-proxy" // selector outbound kgate's route rules point at
const legacyTag = "hy2-out"     // static skeleton's tunnel tag (rewritten)
const directTag = "direct"      // kept as-is
const tagPrefix = "sub"         // node tag prefix

// RuntimeTagFallback — тег reality-аутбаунда транспортного фолбэка
// (vless+REALITY): аутбаунд создаётся ОПЕРАТОРОМ по документированной
// процедуре (operations.md «транспортный фолбэк»); гарантия requirements.md
// «ручной reality-out не стирается и заново не заливается; проба fallback
// находит его по живому конфигу». У kgate НОЛЬ эмиттеров этого outbound —
// демон управляет только его ИСПОЛЬЗОВАНИЕМ: перепонтирование правил живого
// конфига на него при деградации hy2 (entry-failover, entry_fallback.go) и
// точечный server-rewrite при кольцевом свитче (entryRewriteServer — токен
// «server» меняется в т.ч. в этом аутбаунде, если он указывает на тот же
// мёртвый вход). Владение тегом — операторское: passthrough переносит его
// в merged как операторский, коллизия «live vs merged-копия» решается
// идемпотентным no-op по контент-сравнению (см. Passthrough). Единственный
// источник тега — эта константа: демон объявляет алиас fallbackOutbound =
// subscribe.RuntimeTagFallback (расхождение = ошибка компиляции).
const RuntimeTagFallback = "reality-out"

// RuntimeTagRUExit — тег ru-exit аутбаунда, который демон РЕНДЕРИТ сам из
// декларации subscription.ru_exit (augmentRUExitOutbound — единственный
// эмиттер, приоритет декларации) и перепинивает фронтом (pinRUExitFront —
// поле server меняется на выбранный фронт при route ru on/node). Владение
// тегом — kgate-рендер: деплой подписочного дома не должен ни ронять на
// нём (fail-loud «расхождение версий» бил по собственному рендеру демона —
// полевой самострел, тикет f1e759e8/деплой v1.18.6 22.12), ни молча
// откатывать свежий рендер устаревшей apply-копией. Semantics —
// managed-набор PassthroughManaged: коллизия «live vs копия» с
// РАЗЛИЧАЮЩИМСЯ телом = тело из живого конфига + громкая строка Refreshed;
// без декларации ru_exit тег НЕ managed — ручной операторский аутбаунд с
// этим тегом охраняется прежним fail-loud. Единственный источник строки —
// эта константа; демон-эмиттер пинится тестом против ruExitTag
// (internal/daemon), расхождение = красная сюита.
const RuntimeTagRUExit = "ru-exit"

// serverHostFor — исходный server → ServerHost: hostname даёт непустой
// ServerHost (цель bootstrap-резолва, resolve.go), IP-литерал — ""
// (машинке резолвить нечего; omitempty держит JSON и фид-хэш IP-фидов
// байт-в-байт прежними). Bracketed IPv6 сюда не доходит: Hostname()
// парсеров отдаёт литерал без скобок.
func serverHostFor(server string) string {
	if server == "" || net.ParseIP(server) != nil {
		return ""
	}
	return server
}

// Parse detects the payload format and returns nodes.
// Formats: sing-box JSON (object with "outbounds"), or base64/plain URI list
// (vless:// hysteria2:// trojan:// ss:// lines).
func Parse(payload []byte) ([]Node, error) {
	trimmed := strings.TrimSpace(string(payload))
	if strings.HasPrefix(trimmed, "{") {
		return parseSingboxJSON([]byte(trimmed))
	}
	// base64? (subscription servers commonly return base64 of the URI list)
	if !strings.Contains(trimmed, "://") {
		if dec, err := base64.StdEncoding.DecodeString(trimmed); err == nil &&
			strings.Contains(string(dec), "://") {
			trimmed = strings.TrimSpace(string(dec))
		} else if dec, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil &&
			strings.Contains(string(dec), "://") {
			trimmed = strings.TrimSpace(string(dec))
		}
	}
	return parseURIList(trimmed)
}

func parseURIList(list string) ([]Node, error) {
	var nodes []Node
	seen := map[string]bool{}
	for i, rawLine := range strings.Split(list, "\n") {
		line := strings.TrimSpace(rawLine)
		lineNo := i + 1 // 1-based: нумерация строк фида для сообщений об ошибках
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var (
			n   Node
			err error
		)
		switch {
		case strings.HasPrefix(line, "vless://"):
			n, err = parseVLESS(line)
		case strings.HasPrefix(line, "hysteria2://"), strings.HasPrefix(line, "hy2://"):
			n, err = parseHysteria2(line)
		case strings.HasPrefix(line, "trojan://"):
			n, err = parseTrojan(line)
		case strings.HasPrefix(line, "ss://"):
			n, err = parseSS(line)
		default:
			continue // vmess:// и прочие — позже
		}
		if err != nil {
			// Security (P2-2 фикс-волны 19.12): сырая строка фида несёт креды
			// (uuid vless, пароль hysteria2, ss-base64) — в сообщении ошибки
			// опознаём строку НОМЕРОМ и схемой, содержимое не печатается
			// (демон пишет ошибку парсинга в постоянный лог 0644).
			return nil, fmt.Errorf("строка %d (%s): %w", lineNo, lineScheme(line), err)
		}
		if seen[n.Tag] {
			continue
		}
		seen[n.Tag] = true
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("подписка не содержит поддерживаемых узлов (vless/hysteria2/trojan/ss)")
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Tag < nodes[j].Tag })
	return nodes, nil
}

// lineScheme — схема строки URI-листа для сообщений об ошибках: только
// имя схемы, БЕЗ содержимого строки (строка несёт креды — см. parseURIList).
// Не-URI строка = «без схемы».
func lineScheme(line string) string {
	i := strings.Index(line, "://")
	if i <= 0 {
		return "без схемы"
	}
	s := line[:i]
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.') {
			return "без схемы"
		}
	}
	return s + "://…"
}

// parseSingboxJSON extracts usable outbounds from a sing-box client config.
func parseSingboxJSON(b []byte) ([]Node, error) {
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		// синтакс-ошибки encoding/json печатают первый некорректный символ
		// входа — контент-фри замена (в JSON-фиде тоже есть креды)
		return nil, fmt.Errorf("sing-box JSON: некорректный JSON")
	}
	skip := map[string]bool{"direct": true, "block": true, "dns": true, "selector": true, "urltest": true}
	var nodes []Node
	seen := map[string]bool{} // дедуп по финальному тегу: кривые фиды кладут тег дважды → дубль outbound валит sing-box на старте
	kept := map[string]bool{} // исходные теги сохранённых узлов — для разбора detour
	for _, ob := range cfg.Outbounds {
		tag, _ := ob["tag"].(string)
		typ, _ := ob["type"].(string)
		if tag == "" || skip[typ] {
			continue
		}
		full := tagPrefix + "-" + tag
		if seen[full] {
			continue // поздний дубль молча выбрасываем
		}
		// passthrough-поле порт: чужой JSON может нести строку/мусор/вне 1..65535
		// — sing-box такой конфиг не примет; ругаемся сразу, с именем узла
		if sp, ok := ob["server_port"].(float64); !ok || sp < 1 || sp > 65535 {
			return nil, fmt.Errorf("узел %s: server_port %v — ожидалось число 1..65535", tag, ob["server_port"])
		}
		server, _ := ob["server"].(string)
		seen[full] = true
		kept[tag] = true
		nodes = append(nodes, Node{Tag: full, Type: typ,
			Outbound: ob, RawServer: server, ServerHost: serverHostFor(server)})
	}
	// detour из passthrough может ссылаться на отфильтрованный outbound
	// (selector/urltest/пустой тег) — висячая ссылка валит старт sing-box;
	// ссылку на сохранённый узел переписываем на его финальный тег, битую — сносим
	for _, n := range nodes {
		if dv, ok := n.Outbound["detour"].(string); ok {
			if kept[dv] {
				n.Outbound["detour"] = tagPrefix + "-" + dv
			} else {
				delete(n.Outbound, "detour")
			}
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("в JSON-подписке нет клиентских outbounds")
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Tag < nodes[j].Tag })
	return nodes, nil
}

// ---- URI parsers ----

func parseVLESS(uri string) (Node, error) {
	u, err := urlpkg.Parse(uri)
	if err != nil {
		// net/url эхоит сырую строку (креды) — контент-фри замена,
		// см. errHysteria2BadURI (дефект утечки 19.12, свип по семейству)
		return Node{}, fmt.Errorf("vless: некорректный формат URI")
	}
	if u.Scheme != "vless" {
		return Node{}, fmt.Errorf("не vless")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return Node{}, fmt.Errorf("vless: нет host/port")
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	name := shortName(u.Fragment)
	// uuid: userinfo или query
	uuid := u.User.Username()
	if uuid == "" {
		uuid = get("uuid")
	}
	if uuid == "" {
		return Node{}, fmt.Errorf("vless: нет uuid")
	}
	security := get("security") // tls|reality|none
	out := map[string]any{
		"type":            "vless",
		"tag":             "",
		"server":          host,
		"server_port":     atoi(port, 443),
		"uuid":            uuid,
		"packet_encoding": "xudp",
	}
	if flow := get("flow"); flow != "" {
		out["flow"] = flow // xtls-rprx-vision
	}
	if security == "tls" || security == "reality" || get("sni") != "" {
		tls := map[string]any{"enabled": true}
		if sni := get("sni"); sni != "" {
			tls["server_name"] = sni
		}
		if ins := get("allowInsecure"); ins == "1" || ins == "true" {
			tls["insecure"] = true
		}
		if fp := get("fp"); fp != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if security == "reality" {
			reality := map[string]any{"enabled": true}
			if pbk := get("pbk"); pbk != "" {
				reality["public_key"] = pbk
			}
			if sid := get("sid"); sid != "" {
				reality["short_id"] = sid
			}
			tls["reality"] = reality
		}
		out["tls"] = tls
	}
	net_ := get("type")
	switch net_ {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if p := get("path"); p != "" {
			tr["path"] = p
		}
		if h := get("host"); h != "" {
			tr["headers"] = map[string]any{"Host": h}
		}
		out["transport"] = tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if sn := get("serviceName"); sn != "" {
			tr["service_name"] = sn
		}
		out["transport"] = tr
	}
	out["tag"] = name
	return Node{Tag: name, Type: "vless", Outbound: out, RawServer: host, ServerHost: serverHostFor(host)}, nil
}

// Контент-фри ошибки разбора (дефект утечки 19.12): строка фида несёт креды
// (пароль в userinfo hysteria2, uuid vless), а внутренние ошибки net/url
// (url.Error) печатают сырую строку ЦЕЛИКОМ — владелец получил URI с паролем
// в терминале. Наружу выходит только схема (обёртка parseURIList: «строка N
// (схема)») и класс проблемы — без host, портов и пароля.
var (
	errHysteria2BadURI   = errors.New("hysteria2: некорректный формат URI (порты?)")
	errHysteria2BadPorts = errors.New("hysteria2: некорректный список портов")
	errHysteria2NoHost   = errors.New("hysteria2: нет host/port")
)

// parseHysteria2 parses hysteria2:// (and the hy2:// alias) URIs.
//
// Порт-хоппинг (поле 19.12): фиды несут мультипортовую authority
//
//	hysteria2://<user>%3A<pass>@host:443,20000-50000/?obfs=…&obfs-password=…&sni=…
//
// которую net/url отвергает («invalid port … after host»). До url.Parse
// authority разбирается вручную (точки split'а — «сырые» символы: userinfo
// percent-encoded по спецификации URI hysteria2, поэтому последний '@'
// закрывает userinfo, последний ':' отделяет список портов; IPv6 в скобках
// хранит свои ':' до последнего). Список портов валидируется и уходит в
// Node.ServerPorts / outbound `server_ports`, а канонический URI с ОДНИМ
// портом идёт через url.Parse (auth/query/fragment — как раньше).
//
// Семантика sing-box (проверено по пиннутому 1.14.4: бинарник принимает
// поле — `sing-box check`; sing-quic@7e0a5869 hysteria.ParsePorts расширяет
// start..end ИНКЛЮЗИВНО и отклоняет записи без «:»): форма URI «a-b» тоже
// инклюзивна с обоих концов, поэтому числа переносятся как есть
// («20000-50000» → «20000:50000»), одиночные — «p:p». Полный список,
// включая одиночные, образует hop-набор; server_port несёт первый порт
// списка (при заданном server_ports sing-box его не использует — оставлен
// для совместимости/читаемости конфига).
//
// Любая ошибка — контент-фри (errHysteria2*): внутренние ошибки url.Parse
// эхоят сырой URI с кредами и наружу не проходят.
func parseHysteria2(uri string) (Node, error) {
	canonical := strings.Replace(uri, "hy2://", "hysteria2://", 1)
	serverPorts, canonical, err := hysteria2PortHopping(canonical)
	if err != nil {
		return Node{}, err
	}
	u, err := urlpkg.Parse(canonical)
	if err != nil {
		return Node{}, errHysteria2BadURI
	}
	if u.Scheme != "hysteria2" {
		return Node{}, fmt.Errorf("не hysteria2")
	}
	host := u.Hostname()
	port := u.Port()
	password := u.User.Username()
	if host == "" || port == "" {
		return Node{}, errHysteria2NoHost
	}
	q := u.Query()
	name := shortName(u.Fragment)
	out := map[string]any{
		"type":        "hysteria2",
		"tag":         name,
		"server":      host,
		"server_port": atoi(port, 443),
		"password":    password,
	}
	if len(serverPorts) > 0 {
		out["server_ports"] = serverPorts
	}
	if sni := q.Get("sni"); sni != "" {
		tls := map[string]any{"enabled": true, "server_name": sni}
		if q.Get("insecure") == "1" || q.Get("insecure") == "true" {
			tls["insecure"] = true
		}
		out["tls"] = tls
	}
	if obfs := q.Get("obfs"); obfs != "" {
		o := map[string]any{"type": obfs}
		if op := q.Get("obfs-password"); op != "" {
			o["password"] = op
		}
		out["obfs"] = o
	}
	return Node{Tag: name, Type: "hysteria2", Outbound: out, RawServer: host, ServerHost: serverHostFor(host), ServerPorts: serverPorts}, nil
}

// hysteria2PortHopping detects the port-hopping authority form
// «host:443,20000-50000» and rewrites the URI into a single-port canonical
// form, returning the sing-box-format server_ports entries. Non-multi-port
// URIs pass through untouched (nil list) — их путь через url.Parse не
// меняется ни на бит. Ошибки валидации списка контент-фри: список — часть
// URI с кредами и в тексты ошибок не эхоится.
func hysteria2PortHopping(canonical string) (ports []string, single string, err error) {
	rest, ok := strings.CutPrefix(canonical, "hysteria2://")
	if !ok {
		return nil, canonical, nil
	}
	auth := rest
	tail := ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		auth, tail = rest[:i], rest[i:]
	}
	hp := auth
	userinfo := ""
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		userinfo, hp = auth[:at+1], auth[at+1:]
	}
	colon := strings.LastIndexByte(hp, ':')
	if colon < 0 || !strings.ContainsAny(hp[colon+1:], ",-") {
		return nil, canonical, nil // одиночный порт (или его отсутствие) — обычная форма
	}
	host := hp[:colon]
	if host == "" {
		return nil, "", errHysteria2NoHost
	}
	// P3-1 ревью hy2-porthop: unbracketed-хост с «:» (мусор вида
	// «fe80::1-443», «host::443-500») — прежний код отвергал весь URI
	// на url.Parse, сплиттер же молча принял бы узел с хвостовым «:»
	// и фиктивным hop-набором. Fail-loud как прежде; валидный bracketed
	// IPv6 («[fe80::1]:443,500») начинается с «[» и проходит.
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return nil, "", errHysteria2BadURI
	}
	ports, primary, err := hysteria2PortList(hp[colon+1:])
	if err != nil {
		return nil, "", err
	}
	return ports, "hysteria2://" + userinfo + host + ":" + strconv.Itoa(primary) + tail, nil
}

// hysteria2PortList validates a comma-separated port list («443,20000-50000»)
// and converts it to sing-box server_ports entries. Обе нотации инклюзивны
// с обоих концов — URI по конвенции порт-хоппинга hysteria2, sing-box по
// sing-quic hysteria.ParsePorts (`i <= end`, пиннутые сорцы 1.14.4) — числа
// переносятся без изменений; server_port = первый элемент списка (первый
// одиночный, иначе начало первого диапазона). Ошибки контент-фри: элементы
// списка в текст не попадают.
func hysteria2PortList(list string) (ports []string, primary int, err error) {
	for _, elem := range strings.Split(list, ",") {
		lo, hi, ok := hysteria2PortRange(elem)
		if !ok {
			return nil, 0, errHysteria2BadPorts
		}
		ports = append(ports, strconv.Itoa(lo)+":"+strconv.Itoa(hi))
		if primary == 0 {
			primary = lo
		}
	}
	if len(ports) == 0 {
		return nil, 0, errHysteria2BadPorts
	}
	return ports, primary, nil
}

// hysteria2PortRange validates one list element — «443» или «20000-50000»:
// только цифры, 1..65535, lo<=hi (границы инклюзивны). Возвращает границы;
// для одиночного порта lo==hi.
func hysteria2PortRange(elem string) (lo, hi int, ok bool) {
	loS, hiS := elem, elem
	if i := strings.IndexByte(elem, '-'); i >= 0 {
		loS, hiS = elem[:i], elem[i+1:]
	}
	lo, ok = hysteria2PortNum(loS)
	if !ok {
		return 0, 0, false
	}
	hi, ok = hysteria2PortNum(hiS)
	if !ok || hi < lo {
		return 0, 0, false
	}
	return lo, hi, true
}

func hysteria2PortNum(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, false
	}
	return v, true
}

func parseTrojan(uri string) (Node, error) {
	u, err := urlpkg.Parse(uri)
	if err != nil {
		// контент-фри: см. errHysteria2BadURI (дефект утечки 19.12)
		return Node{}, fmt.Errorf("trojan: некорректный формат URI")
	}
	if u.Scheme != "trojan" {
		return Node{}, fmt.Errorf("не trojan")
	}
	host, port := u.Hostname(), u.Port()
	password := u.User.Username()
	if host == "" || port == "" || password == "" {
		return Node{}, fmt.Errorf("trojan: неполный URI")
	}
	q := u.Query()
	name := shortName(u.Fragment)
	out := map[string]any{
		"type": "trojan", "tag": name,
		"server": host, "server_port": atoi(port, 443),
		"password": password,
	}
	tls := map[string]any{"enabled": true}
	if sni := q.Get("sni"); sni != "" {
		tls["server_name"] = sni
	}
	out["tls"] = tls
	if t := q.Get("type"); t == "ws" {
		tr := map[string]any{"type": "ws"}
		if p := q.Get("path"); p != "" {
			tr["path"] = p
		}
		out["transport"] = tr
	}
	return Node{Tag: name, Type: "trojan", Outbound: out, RawServer: host, ServerHost: serverHostFor(host)}, nil
}

func parseSS(uri string) (Node, error) {
	u, err := urlpkg.Parse(uri)
	if err != nil {
		// контент-фри: см. errHysteria2BadURI (дефект утечки 19.12)
		return Node{}, fmt.Errorf("ss: некорректный формат URI")
	}
	if u.Scheme != "ss" {
		return Node{}, fmt.Errorf("не ss")
	}
	host, port := u.Hostname(), u.Port()
	name := shortName(u.Fragment)
	method, password := "", ""
	if u.User != nil {
		// ss://base64(method:pass)@host:port
		if info, err := base64.RawStdEncoding.DecodeString(u.User.Username()); err == nil {
			parts := strings.SplitN(string(info), ":", 2)
			if len(parts) == 2 {
				method, password = parts[0], parts[1]
			}
		} else if info, err := base64.StdEncoding.DecodeString(u.User.Username()); err == nil {
			parts := strings.SplitN(string(info), ":", 2)
			if len(parts) == 2 {
				method, password = parts[0], parts[1]
			}
		}
	}
	// альтернативная форма: ss://base64(method:pass@host:port)#name
	if method == "" {
		body := strings.SplitN(uri, "//", 2)[1]
		if q := strings.IndexAny(body, "?#"); q != -1 {
			body = body[:q]
		}
		if dec, err := base64.RawStdEncoding.DecodeString(body); err == nil && strings.Contains(string(dec), ":") {
			last := strings.LastIndex(string(dec), "@")
			if last == -1 {
				// base64("m:p")#x — в userinfo нет @: наивный dec[:last] == dec[:-1] паникует
				return Node{}, fmt.Errorf("ss: в userinfo нет @ (ожидался base64(method:pass@host:port))")
			}
			parts := strings.SplitN(string(dec[:last]), ":", 2)
			hp := strings.Split(string(dec[last+1:]), ":")
			if len(parts) != 2 || len(hp) != 2 {
				// base64("m:p@host") без порта — hp короче двух, индексация вслепую паникует
				return Node{}, fmt.Errorf("ss: не method:pass@host:port")
			}
			method, password = parts[0], parts[1]
			host, port = hp[0], hp[1]
		}
	}
	if method == "" || password == "" || host == "" {
		return Node{}, fmt.Errorf("ss: не удалось разобрать URI")
	}
	return Node{
		Tag:  name,
		Type: "shadowsocks",
		Outbound: map[string]any{
			"type": "shadowsocks", "tag": name,
			"server": host, "server_port": atoi(port, 443),
			"method": method, "password": password,
		},
		RawServer:  host,
		ServerHost: serverHostFor(host),
	}, nil
}

// ---- merge ----

// FilterNodes removes nodes whose Type is listed in drop (case-insensitive)
// and returns the filtered slice plus the removed count. mipsle builds ship
// sing-box without QUIC: hysteria2/tuic nodes must be dropped BEFORE Merge
// or the engine FATALs at start (field 2026-12-05: a hysteria2-only feed on
// a KN-1810).
func FilterNodes(nodes []Node, drop []string) ([]Node, int) {
	dropSet := map[string]bool{}
	for _, d := range drop {
		dropSet[strings.ToLower(strings.TrimSpace(d))] = true
	}
	kept := nodes[:0]
	dropped := 0
	for _, n := range nodes {
		if dropSet[strings.ToLower(n.Type)] {
			dropped++
			continue
		}
		kept = append(kept, n)
	}
	return kept, dropped
}

// Merge injects node outbounds into the kgate sing-box skeleton: drops the
// static tunnel outbound (hy2-out), adds nodes + a selector, and rewrites
// route references so RU-split rules keep working unchanged.
func Merge(skeleton []byte, nodes []Node) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(skeleton, &cfg); err != nil {
		return nil, fmt.Errorf("скелет конфига: %w", err)
	}
	var obs []any
	// direct из скелета сохраняем
	if sk, ok := cfg["outbounds"].([]any); ok {
		for _, o := range sk {
			om, _ := o.(map[string]any)
			if t, _ := om["tag"].(string); t == directTag {
				obs = append(obs, o)
			}
		}
	}
	var candidates []string
	// имя селектора святое: узел, чей тег совпал с selectorTag или уже занят
	// (фрагмент "proxy" → shortName → "sub-proxy"), переименуется в -2/-3 —
	// дубль тега валит sing-box на старте
	used := map[string]bool{selectorTag: true}
	for _, n := range nodes {
		om := n.Outbound
		tag := n.Tag // shortName уже дал префикс sub-
		for i := 2; used[tag]; i++ {
			tag = fmt.Sprintf("%s-%d", n.Tag, i)
		}
		used[tag] = true
		om["tag"] = tag
		candidates = append(candidates, tag)
		obs = append(obs, om)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("нет узлов для selector")
	}
	selector := map[string]any{
		"type":      "selector",
		"tag":       selectorTag,
		"outbounds": candidates,
		"default":   candidates[0],
	}
	obs = append(obs, selector)
	cfg["outbounds"] = obs

	// route: переписать ссылки legacyTag -> selectorTag; final тоже
	if route, ok := cfg["route"].(map[string]any); ok {
		if route["final"] == legacyTag {
			route["final"] = selectorTag
		}
		if rules, ok := route["rules"].([]any); ok {
			for _, rr := range rules {
				if rm, ok := rr.(map[string]any); ok {
					if rm["outbound"] == legacyTag {
						rm["outbound"] = selectorTag
					}
				}
			}
		}
		cfg["route"] = route
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	return out, err
}

// ---- passthrough операторских аутбаундов (design-P2 ревью 17.12, backlog
// V1161; WARN 1.16.1 о стирании заменён полной передачей) ----

// PassthroughResult — отчёт о передаче операторских аутбаундов: CLI печатает
// его при apply/деплое — ни один операторский артефакт не проходит молча.
type PassthroughResult struct {
	Kept    []string // теги операторских аутбаундов, переживших merge
	Detours []string // теги аутбаундов, у которых снесён висячий detour
	Members []string // теги аутбаундов, у которых почищен member-список selector/urltest
	Skipped []string // kgate-owned теги живого конфига, НЕ перенесённые (заменялись свежим парсом/скелетом) — правки оператора по этим тегам теряются, поэтому отчёт

	// Refreshed — теги kgate-рендера (managed-набор, см. PassthroughManaged),
	// чьё тело в ЖИВОМ конфиге отличается от копии: деплой НЕ роняет и НЕ
	// откатывает рендер демона устаревшей копией — тело берётся из живого
	// конфига (приоритет декларации, augmentRUExitOutbound), громкая строка
	// в отчёте каждого потребителя. Полевой самострел (тикет f1e759e8,
	// деплой v1.18.6 22.12): демон перепинил фронт ru-exit → apply-копия
	// отстала → прежний fail-loud «расхождение версий» бил по собственному
	// рендеру. Пустой список = копия синхронна с рендером.
	Refreshed []string

	// SkippedUnchanged — подмножество Skipped с глубоко идентичным телом
	// live-vs-merged (outboundsEqual): замена ШТАТНАЯ, правке оператора
	// нечего терять. Потребители отчёта печатают для них одну агрегатную
	// строку вместо per-tag «потеря» — иначе каждый refresh-цикл кричал бы
	// о потере на рутинных тегах (direct переносится в merged из
	// live-скелета байт-в-байт): кри-волф канала потери (мр-10 W12b-sec).
	SkippedUnchanged []string
	// CopyOnly — НЕ-скелетные теги merged-копии, отсутствующие в живом
	// конфиге (и не узлы свежего фида — freshTags на refresh-пути): копия
	// вернёт их в загружаемый конфиг БЕЗ passthrough-переноса — оператор,
	// выведший тег из живого конфига (например удалил reality-out), тихо
	// получил бы его обратно; «никаких тихих перезаписей» — громкая строка
	// CopyOnlyNotice (мр-10 W12b-sec). Отсортирован для детерминизма.
	CopyOnly []string
}

// SkippedChanged — Skipped минус SkippedUnchanged: теги с НАСТОЯЩЕЙ потерей
// тела (различается с merged или тег не пережил merge вовсе). Потребители
// отчёта печатают per-tag «потерю» только по этому списку.
func (r PassthroughResult) SkippedChanged() []string {
	var out []string
	for _, tg := range r.Skipped {
		unchanged := false
		for _, u := range r.SkippedUnchanged {
			if u == tg {
				unchanged = true
				break
			}
		}
		if !unchanged {
			out = append(out, tg)
		}
	}
	return out
}

// CopyOnlyNotice — громкая строка отчёта для CopyOnly-тегов («никаких тихих
// перезаписей», мр-10 W12b-sec); пустой список = пустая строка (не спам).
func (r PassthroughResult) CopyOnlyNotice() string {
	if len(r.CopyOnly) == 0 {
		return ""
	}
	return fmt.Sprintf("в merged-копии есть не-скелетные теги, отсутствующие в живом конфиге (%d): %q — деплой вернёт их в конфиг из копии (выведенный оператором аутбаунд переедет обратно; если выведен намеренно — обнови копию: kgate subscribe update)", len(r.CopyOnly), r.CopyOnly)
}

// ownedTags — множество kgate-владельческих тегов: скелетные константы
// (статичный туннельный hy2-out, селектор sub-proxy, direct) + теги узлов
// ПРОШЛОЙ подписки (prevNodes — состояние subscribe.json). Всё остальное в
// outbounds живого конфига роутера — операторское (источник истины по
// outbounds — текущий конфиг на роутере, см. шапку internal/daemon/configgen.go)
// и обязано переживать subscribe add/update/apply и деплой подписочного дома;
// reality-out (RuntimeTagFallback) тоже операторский — демон лишь
// перепонтирует на него правила при деградации hy2, коллизия «live vs
// merged-копия» охраняется идемпотентным no-op в Passthrough (не
// классификацией).
func ownedTags(prevNodes []string) map[string]bool {
	owned := map[string]bool{legacyTag: true, selectorTag: true, directTag: true}
	for _, tg := range prevNodes {
		owned[tg] = true
	}
	return owned
}

// Passthrough переносит операторские аутбаунды из живого конфига роутера
// (live) в merged-конфиг подписки: каждый outbound, чей тег не kgate-owned,
// дописывается к outbounds как есть — ручной операторский аутбаунд
// (в т.ч. reality-out, установленный оператором по документированной
// процедуре и перепонтируемый демоном при деградации hy2) переживает
// subscribe add/update/apply и деплой подписочного дома (requirements.md).
//
// Правила отказа/валидации (никаких тихих перезаписей и тихих выкидываний):
//   - коллизия тега операторского аутбаунда с тегом merged-конфига решается
//     ИДЕМПОТЕНТНО по контент-сравнению: live-аутбаунд глубоко идентичен
//     телу из merged (порядок JSON-ключей не важен) → no-op keep, тег
//     остаётся с телом merged (громкая строка «идемпотентно» — так выглядит
//     повторный деплой того же ручного аутбаунда и живой конфиг поверх
//     apply-копии, полевой инцидент 20.12);
//   - тег из managed-набора (PassthroughManaged — kgate-рендер: ru-exit при
//     задекларированном subscription.ru_exit) с РАЗЛИЧАЮЩИМСЯ телом — не
//     fail-loud, а refresh: тело живого конфига (рендер демона — приоритет
//     декларации) замещает устаревшее тело копии, тег в отчёте Refreshed
//     (самострел f1e759e8: перепиненный фронт ронял деплой своим же гейтом);
//   - контент РАЗЛИЧАЕТСЯ → fail-loud, ремеди по источнику тела merged:
//     тело из apply-копии (deploy.Files — Passthrough напрямую) =
//     «расхождение версий … ручная сверка» (ручная правка после apply не
//     разрешается автоматически); тело из свежей подписки (MergeLive) =
//     «коллизия тега … переименуйте аутбаунд» (requirements.md:54;
//     контракт дополнен идемпотент-исключением — мр-10);
//   - outbound живого конфига без тега — fail-loud (владение не
//     классифицировать);
//   - висячий detour операторского аутбаунда (ссылка на тег, не переживший
//     merge) сносится по образцу parseSingboxJSON — ссылка на убывший тег
//     валит старт sing-box; факт сноса попадает в отчёт;
//   - member-списки selector/urltest ("outbounds": [...]) чистятся зеркально:
//     члены-ссылки на не-surviving теги убираются из списка с отчётом; опустевший
//     список = fail-loud (пустой selector движок не стартует, тихо оставить
//     нельзя);
//   - kgate-owned тег живого конфига (скелетный/узел прошлой подписки) —
//     НЕ переносится (заменяется свежим парсом/скелетом), но попадает в
//     отчёт Skipped: правка оператора по этому тегу теряется молча нельзя;
//   - дубли тегов в живом конфиге — fail-loud (живой движок такого не
//     допускает; дубль — признак мусорного/чужого файла).
//
// Ссылки НА операторские аутбаунды не ломаются: detour на другой
// операторский аутбаунд переживает merge. Правила маршрутизации kgate не
// трогаются (узлы подписки = пул выходов, requirements.md). live пуст
// (чистый роутер, subscribe до deploy) — merged без изменений.
func Passthrough(live, merged []byte, prevNodes []string) ([]byte, PassthroughResult, error) {
	return passthroughLive(live, merged, prevNodes, nil, nil)
}

// PassthroughManaged — Passthrough с managed-набором: теги kgate-рендера
// (RuntimeTagRUExit при задекларированном subscription.ru_exit), чья
// коллизия «live vs копия» с различающимся телом — НЕ fail-loud, а
// refresh: тело берётся из живого конфига (демон — источник рендера,
// приоритет декларации; копия отстала), тег в отчёте Refreshed. Вызывает
// deploy.Files: набор строится из декларации на ноутбуке — без декларации
// демон ru-exit не рендерит, тег остаётся операторским с прежней защитой.
// Унификация с apply-путём (тикет c8b3d94a): apply регенерирует merged
// каждый раз и на теге рендера демона не фейлит никогда — enforce-путь
// теперь переносит свежий рендер так же, не требуя ручной сверки.
func PassthroughManaged(live, merged []byte, prevNodes []string, managed map[string]bool) ([]byte, PassthroughResult, error) {
	return passthroughLive(live, merged, prevNodes, nil, managed)
}

// passthroughLive — тело Passthrough; freshTags — теги УЗЛОВ СВЕЖЕЙ подписки
// (заполняет только MergeLive): colliding-тег свежей подписки при
// расходящемся контенте получает ремеди requirements.md:54 («переименуйте
// аутбаунд»), colliding-тег apply-копии (deploy.Files — Passthrough напрямую,
// freshTags=nil) — «расхождение версий… ручная сверка». managed — теги
// kgate-рендера (PassthroughManaged): их расходящееся тело заменяется телом
// живого конфига (refresh, громкая строка) ДО проверок freshTags.
func passthroughLive(live, merged []byte, prevNodes []string, freshTags map[string]bool, managed map[string]bool) ([]byte, PassthroughResult, error) {
	var res PassthroughResult
	if len(live) == 0 {
		return merged, res, nil
	}
	var liveCfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(live, &liveCfg); err != nil {
		return nil, res, fmt.Errorf("живой конфиг роутера: %w", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(merged, &cfg); err != nil {
		return nil, res, fmt.Errorf("merged конфиг подписки: %w", err)
	}
	obs, _ := cfg["outbounds"].([]any)
	mergedByTag := map[string]map[string]any{} // узлы свежей подписки + скелетные в merged
	for _, o := range obs {
		om, _ := o.(map[string]any)
		if tg, _ := om["tag"].(string); tg != "" {
			mergedByTag[tg] = om
		}
	}
	owned := ownedTags(prevNodes)
	var extras []map[string]any
	seen := map[string]bool{}
	for _, om := range liveCfg.Outbounds {
		tg, _ := om["tag"].(string)
		if tg == "" {
			return nil, res, fmt.Errorf("живой конфиг роутера: outbound без тега — владение не классифицировать (fail-loud), apply отменён")
		}
		if owned[tg] {
			// kgate-owned артефакт прошлой жизни конфига: заменяется свежим
			// парсом/скелетом, но ручная правка оператора по этому тегу
			// теряется — факт в отчёт (молча нельзя)
			res.Skipped = append(res.Skipped, tg)
			// дискриминация кри-волфа (мр-10 W12b-sec): тело live == телу
			// merged → замена штатная, потребитель отчёта печатает одну
			// агрегатную строку, не per-tag «потерю»; различается → тег
			// остаётся в SkippedChanged с настоящей строкой потери
			if mb, inMerged := mergedByTag[tg]; inMerged && outboundsEqual(om, mb) {
				res.SkippedUnchanged = append(res.SkippedUnchanged, tg)
			}
			continue
		}
		if seen[tg] {
			return nil, res, fmt.Errorf("живой конфиг роутера: дубль тега %q — файл не похож на валидный конфиг движка (fail-loud)", tg)
		}
		seen[tg] = true
		if mb, coll := mergedByTag[tg]; coll {
			// идемпотент-Kept (requirements.md:54 — ручной reality-out не
			// стирается и заново не заливается): live-тег совпал с тегом
			// merged. Глубоко идентичное тело → no-op keep: тег остаётся с
			// телом merged (копия не тронута), громкая строка в лог — это
			// повторный деплой поверх apply-копии, не конфликт (полевой
			// инцидент 20.12: прежний fail-loud «коллизии тега» ронял деплой
			// подписочного дома на живом роутере). Различие → fail-loud с
			// ремеди по источнику тела merged (см. passthroughLive); теги
			// kgate-рендера (managed) — исключение: различие = refresh телом
			// живого конфига (рендер демона новее копии — самострел
			// f1e759e8), громкая строка, не fatal.
			if outboundsEqual(om, mb) {
				log.Printf("passthrough: идемпотентно: аутбаунд %q без изменений (совпадает с копией, apply-время) — no-op keep", tg)
				res.Kept = append(res.Kept, tg)
				continue
			}
			if managed[tg] {
				log.Printf("passthrough: аутбаунд %q — kgate-рендер обновился на роутере (декларация/фронт), тело взято из живого конфига (копия отстала)", tg)
				res.Refreshed = append(res.Refreshed, tg)
				for i, o := range obs {
					m, _ := o.(map[string]any)
					if tgx, _ := m["tag"].(string); tgx == tg {
						obs[i] = om
						break
					}
				}
				continue
			}
			if freshTags[tg] {
				return nil, res, fmt.Errorf("коллизия тега: операторский аутбаунд %q живого конфига совпадает с тегом merged-конфига (узел свежей подписки или скелетный) — переименуйте аутбаунд и повторите (тихие перезаписи запрещены)", tg)
			}
			return nil, res, fmt.Errorf("расхождение версий аутбаунда %q: живой конфиг отличается от копии (ручная правка после apply?) — ручная сверка, замена отменена; ремеди: обнови копию — kgate subscribe update, затем повтори deploy", tg)
		}
		extras = append(extras, om)
	}
	// detour-валидация ПОСЛЕ сбора всех операторских тегов: цепочка
	// операторских аутбаундов (detour на свой же) переживает merge
	surviving := map[string]bool{}
	for tg := range mergedByTag {
		surviving[tg] = true
	}
	for _, om := range extras {
		tg, _ := om["tag"].(string)
		surviving[tg] = true
	}
	for _, om := range extras {
		tg, _ := om["tag"].(string)
		if dv, ok := om["detour"].(string); ok && dv != "" && !surviving[dv] {
			delete(om, "detour")
			res.Detours = append(res.Detours, tg)
		}
		// member-списки selector/urltest: зеркально detour — ссылка на
		// не-surviving тег валит старт движка; опустевший список = fail-loud
		if raw, ok := om["outbounds"].([]any); ok {
			var kept []any
			for _, m := range raw {
				mt, ok := m.(string)
				if !ok {
					return nil, res, fmt.Errorf("живой конфиг роутера: member %v списка %q не строка — файл не похож на валидный конфиг движка (fail-loud)", m, tg)
				}
				if surviving[mt] {
					kept = append(kept, mt)
				}
			}
			if len(kept) == 0 && len(raw) > 0 {
				return nil, res, fmt.Errorf("живой конфиг роутера: member-список %q опустел (все члены ссылаются на убывшие теги) — такой selector/urltest движок не стартует; пересоберите список руками и повторите", tg)
			}
			if len(kept) != len(raw) {
				om["outbounds"] = kept
				res.Members = append(res.Members, tg)
			}
		}
		res.Kept = append(res.Kept, tg)
		obs = append(obs, om)
	}
	// CopyOnly (мр-10 W12b-sec): не-скелетные теги merged, которых нет в
	// живом конфиге. Исключения: владельческие (скелет+prevNodes — owned),
	// теги, живущие в live (seen), узлы свежего фида (freshTags — на
	// refresh-пути каждый новый узел отсутствовал бы в live и строка
	// спамила бы). Оставшееся = контент копии, который молча вернётся в
	// загружаемый конфиг мимо passthrough — оператор обязан увидеть
	// громкую строку (CopyOnlyNotice), не тишину.
	for tg := range mergedByTag {
		if owned[tg] || seen[tg] || freshTags[tg] {
			continue
		}
		res.CopyOnly = append(res.CopyOnly, tg)
	}
	sort.Strings(res.CopyOnly)
	cfg["outbounds"] = obs
	out, err := json.MarshalIndent(cfg, "", "  ")
	return out, res, err
}

// outboundsEqual — глубокое равенство двух outbound-объектов по
// каноническому JSON: encoding/json сортирует ключи map[string]any
// лексикографически, числа с обеих сторон — float64 из json.Unmarshal,
// поэтому порядок ключей исходных байтов сравнение не ломает. Ошибка
// маршаля (на данных из json.Unmarshal не возникает) трактуется «не равны»
// → fail-loud расхождение версий (безопаснее ложного no-op).
func outboundsEqual(a, b map[string]any) bool {
	ab, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

// MergeLive — Merge + passthrough операторских аутбаундов живого конфига
// роутера: путь subscribe add/update/apply. prevNodes — теги узлов прошлой
// подписки (состояние subscribe.json) — они заменяются свежим парсом, а не
// считаются операторскими. live пуст (чистый роутер) — поведение Merge.
func MergeLive(live, skeleton []byte, nodes []Node, prevNodes []string) ([]byte, PassthroughResult, error) {
	merged, err := Merge(skeleton, nodes)
	if err != nil {
		return nil, PassthroughResult{}, err
	}
	// теги узлов свежей подписки — для ремеди коллизий requirements.md:54
	// («переименуйте аутбаунд») в отличии от apply-копии («расхождение
	// версий», см. passthroughLive)
	fresh := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		fresh[n.Tag] = true
	}
	return passthroughLive(live, merged, prevNodes, fresh, nil)
}

// ---- состояние подписки (~/subscribe.json) ----

// StatePath — путь состояния подписки (~/subscribe.json): единственный
// источник имени файла (CLI пишет, deploy Files() и passthrough читают).
func StatePath() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "subscribe.json")
}

// stateNodeTagsAt — теги узлов из файла состояния по пути p. Нет файла —
// (nil, nil) (подписка не добавлялась); нечитаемый/битый — ошибка: без
// владельческого списка прошлые узлы подписки выглядят операторскими, и
// passthrough врёт (wave-1 MINOR-3: битое состояние — не «не настроена»).
// Нестроковый элемент в nodes — тоже ошибка (тихий пропуск исказил бы
// владельческий список).
func stateNodeTagsAt(p string) ([]string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st struct {
		Nodes []string `json:"nodes"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("файл состояния %s не читается как JSON — разберитесь вручную или удалите его: %w", p, err)
	}
	return st.Nodes, nil
}

// StateNodeTags — теги узлов АКТИВНОЙ подписки из локального состояния
// (~/subscribe.json): kgate-owned список для passthrough (design-P2 17.12).
// Канонический читатель состояния — и путь apply (main), и деплой подписочного
// дома (deploy Files) используют только его.
func StateNodeTags() ([]string, error) { return stateNodeTagsAt(StatePath()) }

// ---- состояние подписки НА РОУТЕРЕ (/opt/etc/kgate/subscribe-state.json) ----
//
// Роутерного состояния у подписки до v1.17.0 не было: владение прошлой
// подписки (prevNodes для passthrough) жило только на ноутбуке
// (~/subscribe.json), поэтому демон не мог самообновляться — merge без
// владельческого списка превращает старые узлы подписки в «операторские»
// (мусор выживает) или ловит fail-loud коллизии тегов навсегда. Файл пишет
// CLI apply (subscribe-вход internal/deployer/deployer.go — re-пин F2, до
// F2 — main.go; после успешного PushConfig) и переписывает демон
// после каждого подтверждённого refresh (internal/daemon). Содержимое
// конвергентно (теги последнего применённого фида), окно гонки writers
// ничтожно — два писателя это осознанный компромисс дизайн-спеки.

// routerStatePath — путь состояния на роутере; var (не const) — seam тестов.
func RouterStatePath() string { return routerStatePath }

var routerStatePath = "/opt/etc/kgate/subscribe-state.json"

// RouterState — файл состояния подписки на роутере (0600, атомарная запись).
// Времена — RFC3339 UTC строки; битая дата трактуется читателем как ноль
// (state — данные, не истина: неверный формат не валит refresh, а
// сбрасывает планирование на «пора»).
type RouterState struct {
	URL         string            `json:"url"`                    // URL применённой подписки
	Nodes       []string          `json:"nodes"`                  // владельческие теги узлов (prevNodes passthrough)
	FeedHash    string            `json:"feed_hash,omitempty"`    // sha256 канонического JSON узлов — change detection
	Resolved    map[string]string `json:"resolved,omitempty"`     // пины hostname→IP последних резолвов (subscribe-bootstrap)
	UpdatedAt   string            `json:"updated_at,omitempty"`   // момент записи состояния (CLI apply или refresh)
	LastAttempt string            `json:"last_attempt,omitempty"` // последний цикл refresh (включая неудачный)
	LastSuccess string            `json:"last_success,omitempty"` // последний ПОДТВЕРЖДЁННЫЙ (health-green) apply
	LastResult  string            `json:"last_result,omitempty"`  // исход последнего цикла (applied-cli/no-change/rolled-back/divergent/…)
	FailStreak  int               `json:"fail_streak,omitempty"`  // подряд неудачных циклов — backoff
	// Конвергенция поколения (архком 23.12 п.7, b587fe0d): feed_fp —
	// GenerationFp СЫРОГО тела применённого фида (sha256+len), отдельный
	// от FeedHash (канонический JSON распарсенных узлов): fp ловит
	// расхождение САМОЙ выдачи до парсинга. Сбрасывается только при
	// подтверждённом применении нового поколения — расхождение проб его НЕ
	// трогает (старое поколение активно).
	FeedFp string `json:"feed_fp,omitempty"`
	// DivergedSince/DivergedPairs — счётчик пар, не сошедшихся ПОДРЯД
	// (вердикт feed=divergent для `kgate subscribe status`: since +
	// attempts; обнуляется первой совпавшей парой).
	DivergedSince string `json:"diverged_since,omitempty"`
	DivergedPairs int    `json:"diverged_pairs,omitempty"`
}

// ReadRouterState читает состояние по пути p: файла нет → (nil, nil) — это
// НЕ ошибка (bootstrap: демон откладывает apply с громким логом); битый JSON —
// ошибка (тихая трактовка «не настроена» исказила бы владение, зеркало
// wave-1 MINOR-3 лаптопного состояния).
func ReadRouterState(p string) (*RouterState, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	st, perr := ParseRouterState(b)
	if perr != nil {
		return nil, fmt.Errorf("файл состояния %s %w", p, perr)
	}
	return st, nil
}

// ParseRouterState разбирает ТЕЛО состояния (subscribe-bootstrap 19.12):
// CLI читает состояние по ssh (deploy FetchSubscriptionState) и разбирает
// тем же кодом, что и файл с диска. Отсутствие поля resolved (старые state)
// = nil-карта — обратная совместимость по построению.
func ParseRouterState(b []byte) (*RouterState, error) {
	var st RouterState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("не читается как JSON: %w", err)
	}
	return &st, nil
}

// WriteRouterState пишет состояние атомарно (0600, .new O_EXCL|O_NOFOLLOW +
// rename в том же каталоге — дисциплина writeConfigAtomic демона): параллельный
// читатель/краш посреди записи не видят пол-файла.
func WriteRouterState(p string, st *RouterState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".new"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	// O_NOFOLLOW — не строка для галочки: tmp в общем каталоге /opt/etc,
	// симлинк-подмена = запись состояния с токеном в чужой файл (P3-2)
	tf, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := tf.Write(b)
	cerr := tf.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// NodesFeedHash — sha256 канонического JSON узлов: change detection
// daemon-side refresh. Кредиты едут ВНУТРИ outbound (пароль hysteria/vless
// uuid), поэтому хэш контента, а не только тегов: ротация с теми же тегами
// обязана приводить к apply. json.Marshal детерминирован (ключи map
// сортируются), порядок узлов отсортирован Parse'ом — одинаковый фид даёт
// одинаковый хэш независимо от порядка строк URI-листа.
//
// КОНТРАКТ (subscribe-bootstrap 19.12): хэш считается по СЫРЫМ распарсенным
// узлам, ДО hostname-пинов — и CLI apply, и демон зовут его сразу после
// Parse/FilterNodes. Пин меняет только Outbound["server"] (IP вместо
// hostname) и в хэш не попадает: вариативность резолва (несколько A-записей,
// разные ответы CLI и демона) не может разорвать change detection (иначе
// демона ждал бы churn — swap+рестарт на каждом цикле). Ротация меняет
// КРЕДЫ в outbound — хэш меняется, apply происходит. Добавление
// ServerHost (hostname-узлы) меняет канонический JSON против старых state —
// одноразовая пере-применка hostname-фидов (см. Node.ServerHost).
func NodesFeedHash(nodes []Node) (string, error) {
	b, err := json.Marshal(nodes)
	if err != nil {
		return "", fmt.Errorf("канонизация узлов для хэша: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// HTTPSClient — клиент фетча с https-only/same-host-redirect политикой
// fetchClient() и явным таймаутом (демон фетчит из цикла, окно короче
// лаптопного 60s — SIGTERM не должен ждать минуту).
func HTTPSClient(timeout time.Duration) *http.Client {
	c := fetchClient()
	c.Timeout = timeout
	return c
}

// FetchWithClient — Fetch с поданным клиентом (демон: свой таймаут + при
// отсутствии системного ca-bundle — Transport с RootCAs из
// /opt/etc/kgate/ca-bundle.crt). CLI продолжает звать Fetch (60s, system pool).
func FetchWithClient(url string, client *http.Client) ([]byte, error) {
	if !strings.Contains(url, "://") {
		return os.ReadFile(url) // локальный путь: оператор поручился за файл (см. Fetch)
	}
	return fetch(url, client)
}

func atoi(s string, def int) int {
	// порт сингбокса — 1..65535; вне диапазона (кривой фид с :99999) считается
	// отсутствующим, как и не-число: падаем на дефолт, а не в конфиг
	if v, err := strconv.Atoi(s); err == nil && v >= 1 && v <= 65535 {
		return v
	}
	return def
}

// fetchClient builds the subscription HTTP client with a redirect policy
// (wave-2 F9): only https, same host as the original URL — an https→http
// downgrade or a bounce to a foreign host would leak the subscription URL
// (credentials) and fetch configs over plaintext.
func fetchClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 { // стандартный потолок http.Client
				return fmt.Errorf("остановлен после %d редиректов", len(via))
			}
			if req.URL.Scheme != "https" {
				// P1-1 фикс-волны 19.12: цель редиректа печатается маскированной
				// (схема://host/…) — в пути может быть токен подписки
				return fmt.Errorf("редирект на %s отклонён: только https (downgrade = утечка фида)", MaskedURL(req.URL.String()))
			}
			if req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("редирект на чужой host %s отклонён", req.URL.Host)
			}
			return nil
		},
	}
}

// Fetch downloads a subscription payload (provider endpoint).
func Fetch(url string) ([]byte, error) {
	// local file path: an operator-downloaded feed (WAF-protected panels
	// block Go's TLS fingerprint; field 2026-12-05). The https-only policy
	// does not apply — the operator vouches for the file contents.
	if !strings.Contains(url, "://") {
		return os.ReadFile(url)
	}
	return fetch(url, fetchClient())
}

func fetch(url string, client *http.Client) ([]byte, error) {
	// wave-3 N-9: начальный URL тоже https-only — http:// фид утащил бы
	// credentials (вшитые в URL) plaintext'ом ещё до политики редиректов.
	// P1-1 фикс-волны 19.12: отказ печатает URL МАСКИРОВАННЫМ — токен живёт
	// в пути (/sub/<SUBID>), %q полного url утащил бы его в лог.
	if u, perr := urlpkg.Parse(url); perr != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("подписка только по https — credentials в URL: %s отклонён", MaskedURL(url))
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	// UA-aware panels (Remnawave-style, field 2026-12-05: sub.srwx.app)
	// route the response FORMAT by User-Agent: the /singbox path returns
	// the sing-box JSON for UA "sing-box/..." and 404s a generic UA.
	req.Header.Set("User-Agent", "sing-box/1.14.10 (kgate)")
	req.Header.Set("Accept", "*/*")
	// cache-busting (полуротация 23.12, протокол 8d94ea2a): CDN-edge может
	// отдать закэшированный СТАРЫЙ конверт («лотерея фронтов» — разные edges
	// отдают разные поколения кред). no-cache требует ревалидации у origin
	// перед выдачей; конвергенция выдачи ДО отзыва старых кред — серверный
	// гейт ротации (hysteria-сторона), клиент лишь не усугубляет её кэшем.
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		// P1-1: *url.Error (транспортные ошибки И отказы redirect-политики)
		// несёт исходный URL целиком — санитизация в точке выхода из fetch,
		// чтобы ни один вызывающий (CLI-консоль, лог демона) не получил токен
		return nil, sanitizeFetchErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Fail-loud при превышении капа (Security 5ead0d7f п.7): прежний
	// io.LimitReader(8MiB) МОЛЧА усечь переполненный конверт — байтовый
	// префикс чужого поколения, который прошёл бы и парсинг (обрыв после
	// последнего валидного узла), и конвергенцию проб (усечение
	// детерминировано). Читаем кап+1: факт «+1» доказывает переполнение —
	// усечённое ПОКОЛЕНИЕ неприменимо, цикл проваливается громко.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFetchBytes {
		return nil, fmt.Errorf("конверт подписки превышает %d МиБ — усечение недопустимо (усечённый конверт = неполное поколение), цикл отложен", maxFetchBytes>>20)
	}
	return body, nil
}

// maxFetchBytes — кап размера конверта фида (был встроен в LimitReader).
const maxFetchBytes = 8 << 20

// sanitizeFetchErr — ошибка фетча БЕЗ полного URL (см. SanitizeFetchErr).
func sanitizeFetchErr(err error) error {
	var ue *urlpkg.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %v", ue.Op, MaskedURL(ue.URL), ue.Err)
	}
	return err
}

// SanitizeFetchErr — текст ошибки фетча БЕЗ полного URL: net/http заворачивает
// транспортные ошибки и отказы redirect-политики в *url.Error, чей Error()
// содержит исходный URL целиком (с токеном в пути). Демон санитизирует им
// текст ДО handoff в лог (вторая линия обороны после sanitizeFetchErr в fetch).
func SanitizeFetchErr(err error) string {
	return sanitizeFetchErr(err).Error()
}

// MaskedURL — безопасная форма URL для логов: схема://host/… БЕЗ пути,
// userinfo и query. Токен подписки живёт в ПУТИ (/sub/<SUBID>), поэтому
// путь не печатается вовсе (P1-1 фикс-волны 19.12; stripPassword маскирует
// только userinfo-пароль и не годится). Неразбираемый URL не печатается
// никак.
func MaskedURL(raw string) string {
	u, err := urlpkg.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<url не разбирается — не печатаю>"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// MaskedURLField — маскированная форма поля состояния: пустое значение
// печатается как «—» (отсутствие — это не «неразбираемо»), непустое —
// MaskedURL. Единая форма stdout-печатей подписки (subscribe status,
// renderRouterState) — KGATE/P36.
func MaskedURLField(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "—"
	}
	return MaskedURL(raw)
}

// MaskURLInText — маскирование подписочного URL ВНУТРИ печатаемого текста
// (stdout-путь config view печатает yaml как есть — KGATE/P36): каждое
// буквальное вхождение значения url заменяется формой MaskedURL. Пустой
// url — текст без изменений, found=true (маскировать нечего — легально).
// found=false означает, что значение не встречается в тексте буквально
// (складка/экранирование yaml): вызывающий обязан НЕ печатать
// непроверенное — fail-closed, токен наружу не пустим.
func MaskURLInText(text []byte, rawURL string) (masked []byte, found bool) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return text, true
	}
	if !bytes.Contains(text, []byte(u)) {
		return text, false
	}
	return bytes.ReplaceAll(text, []byte(u), []byte(MaskedURL(u))), true
}

func shortName(frag string) string {
	n := strings.TrimSpace(frag)
	if n == "" {
		n = "node"
	}
	if r := []rune(n); len(r) > 64 {
		n = string(r[:64]) // потолок тега: MB-фрагмент из фида не станет MB-тегом в конфиге
	}
	// тег сингбокса: буквы/цифры/-/_/.
	var b strings.Builder
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return tagPrefix + "-" + b.String()
}
