// Package ruexit — продуктовый выбор российского выхода (v1.18.5).
//
// Секретов пакет не печатает и не генерирует: пустая учётка — громкий отказ,
// не тихий fallback на NL. auto не балансирует mid-flow и не выбирает мёртвый
// узел; beget с cdn_hy2=down в auto не входит (HYST-050).
package ruexit

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"kgate/internal/subscribe"
)

const (
	// AccountMissing — вербатим отказа включения без реально прочитанной учётки.
	AccountMissing = "учётка российского выхода не задана"
	// AccountRef — ссылка на учётку, не секрет (sha256[:12] subid).
	AccountRef = "sub:60147712cdea"
	// ProbeYaRU — пиновый IP ya.ru. Один TCP сюда НЕ доказывает живой direct:
	// поле 2026-12-21 11:57 UTC — 10 успехов при мёртвых ya.ru и lenta.ru.
	ProbeYaRU = "77.88.55.242:443"
	// ProbeLentaName — вторая цель набора. Без неё вердикт здоровья запрещён.
	ProbeLentaName = "lenta.ru"
	// MinProbeTargets — меньше двух успешных целей = путь не жив.
	MinProbeTargets = 2
	// DeadBegetIP — старый резерв, мёртв. В селектор не входит.
	DeadBegetIP = "193.176.79.79"
	// BegetAddr — текущий прямой адрес резерва (не секрет).
	BegetAddr = "45.147.176.185"
	// CloudAddr — живой фронт cloud.ru (не секрет).
	CloudAddr = "176.109.101.84"
	// BegetNote — пометка селектора: прямой набор жив, cdn hy2 нет.
	BegetNote = "прямой адрес жив, через cdn hy2 нет"

	NodeAuto  = "auto"
	NodeCloud = "cloud.ru"
	NodeBeget = "beget"
	ModeOn    = "on"
	ModeOff   = "off"
)

// ErrAccountMissing — включение без учётки.
var ErrAccountMissing = errors.New(AccountMissing)

// Front — адрес фронта без секрета.
type Front struct {
	Name    string
	Address string
	Port    int
	CDNHY2  string
	Note    string
}

// DefaultFronts — декларация, которую команда пишет в локальный yaml.
// Старый beget 193.176.79.79 сюда не входит.
func DefaultFronts() []Front {
	return []Front{
		{Name: NodeCloud, Address: CloudAddr, Port: 443},
		{Name: NodeBeget, Address: BegetAddr, Port: 443, CDNHY2: "down", Note: BegetNote},
	}
}

// AutoEligible — узел можно выбрать в auto. down-флаг и мёртвый IP исключают.
func (f Front) AutoEligible() bool {
	if strings.EqualFold(strings.TrimSpace(f.CDNHY2), "down") {
		return false
	}
	if strings.TrimSpace(f.Address) == "" || f.Address == DeadBegetIP {
		return false
	}
	return true
}

// PathHealthy — прямой путь жив только если набор из минимум двух целей
// целиком зелёный. Один успех (в том числе TCP к 77.88.55.242:443) — не здоровье.
func PathHealthy(ok map[string]bool) bool {
	if len(ok) < MinProbeTargets {
		return false
	}
	for _, v := range ok {
		if !v {
			return false
		}
	}
	return true
}

// IsVPNInterface — tun-in и туннельные имена. eth*/ppp* не VPN: их судит проба.
// utkg — входной tun, не direct и не опечатка.
func IsVPNInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "lo" || n == "utkg" {
		return true
	}
	for _, p := range []string{"tun", "tap", "wg", "awg", "tailscale", "zt", "ipsec", "ovpn", "warp", "nordlynx", "singbox"} {
		if n == p || strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// SelectInterface — живой не-VPN интерфейс. current, если он ещё жив
// (без дребезга). Ни одного живого — ошибка, не дефолтный WAN.
// Имена eth3/ppp не предпочтены: решает проба.
func SelectInterface(names []string, probe func(string) bool, current string) (string, error) {
	if probe == nil {
		return "", errors.New("нет пробы интерфейса")
	}
	var cands []string
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || IsVPNInterface(n) {
			continue
		}
		seen[n] = true
		cands = append(cands, n)
	}
	if current != "" && seen[current] && probe(current) {
		return current, nil
	}
	for _, n := range cands {
		if probe(n) {
			return n, nil
		}
	}
	return "", errors.New("живого не-VPN интерфейса нет")
}

// SelectNode — cloud.ru | beget | auto. auto держит sticky, пока он здоров
// и допустим; мёртвый и beget с cdn hy2 down не выбирает. Явный узел — выбор
// владельца (даже если проба красная), подмена на другой узел или NL запрещена.
func SelectNode(fronts []Front, want, sticky string, probe func(Front) bool) (Front, error) {
	if len(fronts) == 0 {
		fronts = DefaultFronts()
	}
	want = strings.TrimSpace(want)
	if want == "" {
		want = NodeAuto
	}
	if want != NodeAuto && want != NodeCloud && want != NodeBeget {
		return Front{}, errors.New("узел: cloud.ru | beget | auto")
	}
	if want != NodeAuto {
		for _, f := range fronts {
			if f.Name == want {
				if f.Address == DeadBegetIP {
					return Front{}, errors.New("узел beget: старый адрес мёртв, в селекторе его нет")
				}
				return f, nil
			}
		}
		return Front{}, errors.New("узел " + want + " не объявлен")
	}
	healthy := func(f Front) bool {
		if !f.AutoEligible() {
			return false
		}
		if probe == nil {
			return false
		}
		return probe(f)
	}
	if sticky != "" {
		for _, f := range fronts {
			if f.Name == sticky && healthy(f) {
				return f, nil
			}
		}
	}
	for _, f := range fronts {
		if healthy(f) {
			return f, nil
		}
	}
	return Front{}, errors.New("auto: нет здорового узла (мёртвый не выбираю; beget исключён, пока cdn hy2 down)")
}

// NormalizeAccount — реально прочитанная учётка: URI или base64 hysteria2.
// Пустое и неразборчивое — ошибка без эха значения.
func NormalizeAccount(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrAccountMissing
	}
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && !strings.HasPrefix(ln, "#") {
			lines = append(lines, ln)
		}
	}
	if len(lines) == 0 {
		return "", ErrAccountMissing
	}
	blob := lines[0]
	if !strings.Contains(blob, "://") {
		if dec, err := base64.StdEncoding.DecodeString(blob); err == nil && strings.Contains(string(dec), "://") {
			blob = strings.TrimSpace(string(dec))
		} else if dec, err := base64.RawStdEncoding.DecodeString(blob); err == nil && strings.Contains(string(dec), "://") {
			blob = strings.TrimSpace(string(dec))
		}
	}
	picked := ""
	for _, ln := range strings.Split(blob, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "hysteria2://") || strings.HasPrefix(ln, "hy2://") {
			picked = ln
			break
		}
		if picked == "" && strings.Contains(ln, "://") {
			picked = ln
		}
	}
	if picked == "" || !strings.Contains(picked, "://") {
		return "", errors.New("учётка российского выхода не разбирается")
	}
	return picked, nil
}

// RewriteServer подставляет адрес фронта в URI, учётку не трогает и не логирует.
// Валидация — машиной kgate (subscribe.Parse, тот же путь, что ест подписку):
// hop-список портов в authority легален (ADR-0030/0033, решение владельца),
// голый url.Parse такой URI отвергает — из гейта убран (поле, SRE-вердикт).
func RewriteServer(raw, address string, port int) (string, error) {
	account, err := NormalizeAccount(raw)
	if err != nil {
		return "", err
	}
	if address == "" || address == DeadBegetIP {
		return "", errors.New("адрес фронта пуст или мёртв")
	}
	rewritten, err := rewriteURIHost(account, address, port)
	if err != nil {
		return "", err
	}
	nodes, err := subscribe.Parse([]byte(rewritten))
	if err != nil || len(nodes) != 1 {
		return "", errors.New("учётка российского выхода не разбирается машиной подписки")
	}
	ob := nodes[0].Outbound
	if ob == nil {
		return "", errors.New("учётка российского выхода не разбирается машиной подписки")
	}
	if pw, _ := ob["password"].(string); strings.TrimSpace(pw) == "" {
		return "", errors.New("в учётке российского выхода нет пароля")
	}
	if ob["server"] != address {
		return "", errors.New("подмена адреса фронта не подтвердилась")
	}
	return rewritten, nil
}

// rewriteURIHost меняет ТОЛЬКО host в authority; порт-спецификация — включая
// hop-список «443,20000-50000» — и хвост URI сохраняются байт-в-байт.
// Руками ничего не валидируем до конца: итог разбирает subscribe.Parse.
func rewriteURIHost(uri, address string, port int) (string, error) {
	schemeEnd := strings.Index(uri, "://")
	if schemeEnd < 0 {
		return "", errors.New("учётка российского выхода не разбирается")
	}
	rest := uri[schemeEnd+3:]
	authority, tail := rest, ""
	if slash := strings.Index(rest, "/"); slash >= 0 {
		authority, tail = rest[:slash], rest[slash:]
	}
	userinfo := ""
	hostspec := authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostspec = authority[:at+1], authority[at+1:]
	}
	host, spec := hostspec, ""
	if strings.HasPrefix(hostspec, "[") { // IPv6-литерал в скобках
		end := strings.Index(hostspec, "]")
		if end < 0 {
			return "", errors.New("учётка российского выхода не разбирается")
		}
		host, spec = hostspec[:end+1], hostspec[end+1:]
	} else if c := strings.Index(hostspec, ":"); c >= 0 {
		host, spec = hostspec[:c], hostspec[c:]
	}
	if host == "" {
		return "", errors.New("в учётке российского выхода пустой адрес узла")
	}
	if spec == "" {
		if port <= 0 {
			port = 443
		}
		spec = ":" + strconv.Itoa(port)
	}
	return uri[:schemeEnd+3] + userinfo + address + spec + tail, nil
}

// State — то, что команда пишет в yaml. URI — секрет, в ответ команды не входит.
type State struct {
	URI        string
	Enabled    bool
	Node       string
	Sticky     string
	AccountRef string
	Fronts     []Front
}

// Result — публичный статус. URI нет.
type Result struct {
	Mode    string
	Node    string
	Address string
	Account string
	Note    string
	Iface   string
	Fronts  []Front
}

// Apply — on/off/node/status. on без учётки не меняет state.
func Apply(st State, op, node, uri string, probe func(Front) bool) (State, Result, error) {
	op = strings.TrimSpace(op)
	if op == "" || op == "status" {
		return st, publicResult(st, ""), nil
	}
	if len(st.Fronts) == 0 {
		st.Fronts = DefaultFronts()
	}
	if strings.TrimSpace(st.AccountRef) == "" {
		st.AccountRef = AccountRef
	}
	switch op {
	case ModeOff:
		st.Enabled = false
		if node != "" {
			if _, err := SelectNode(st.Fronts, node, "", probe); err != nil && node != NodeAuto && node != NodeCloud && node != NodeBeget {
				return st, Result{}, err
			}
			if node == NodeAuto || node == NodeCloud || node == NodeBeget {
				st.Node = node
			}
		}
		if st.Node == "" {
			st.Node = NodeAuto
		}
		return st, publicResult(st, ""), nil
	case ModeOn:
		account := strings.TrimSpace(uri)
		if account == "" {
			account = st.URI
		}
		if _, err := NormalizeAccount(account); err != nil {
			return st, Result{}, err
		}
		want := strings.TrimSpace(node)
		if want == "" {
			want = st.Node
		}
		if want == "" {
			want = NodeAuto
		}
		selected, err := SelectNode(st.Fronts, want, st.Sticky, probe)
		if err != nil {
			return st, Result{}, err
		}
		rewritten, err := RewriteServer(account, selected.Address, selected.Port)
		if err != nil {
			return st, Result{}, err
		}
		st.URI = rewritten
		st.Enabled = true
		st.Node = want
		st.Sticky = selected.Name
		res := publicResult(st, selected.Address)
		res.Note = selected.Note
		return st, res, nil
	case "node":
		want := strings.TrimSpace(node)
		if want != NodeAuto && want != NodeCloud && want != NodeBeget {
			return st, Result{}, errors.New("узел: cloud.ru | beget | auto")
		}
		st.Node = want
		if !st.Enabled {
			return st, publicResult(st, ""), nil
		}
		return Apply(st, ModeOn, want, "", probe)
	default:
		return st, Result{}, errors.New("команда: on | off | node | status")
	}
}

func publicResult(st State, address string) Result {
	mode := ModeOff
	if st.Enabled {
		mode = ModeOn
	}
	account := "не задана"
	if strings.TrimSpace(st.URI) != "" {
		account = "задана"
	}
	node := st.Node
	if node == "" {
		node = NodeAuto
	}
	fronts := st.Fronts
	if len(fronts) == 0 {
		fronts = DefaultFronts()
	}
	return Result{
		Mode:    mode,
		Node:    node,
		Address: address,
		Account: account,
		Fronts:  fronts,
	}
}
