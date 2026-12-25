package daemon

// configgen_test — контент-ассерты генератора sing-box tun-режима (kgate-009,
// ADR-0002 п.2/5/14). sing-box binary в тестах НЕ вызывается: структурные
// ассерты по unmarshal скелетных примеров и маршрутной матрицы.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// testSkeleton — shipped-шаблон из examples (тот же скелет, что кладёт deploy
// на чистый роутер; подписочный merge отличается только outbounds/final).
// Дисковая нога verifyRuleSets (eb5fe082) здесь НЕДЕЙСТВИТЕЛЬНА: шаблон несёт
// роутерные пути (/opt/etc/sing-box/rulesets/*.srs), которых на dev/CI нет —
// без сеама тесты зависели бы от содержимого хоста. Диск — отдельная ось,
// покрытая TestVerifyRuleSets_DiskFiles и end-to-end подветками там же.
func testSkeleton(t *testing.T) []byte {
	t.Helper()
	ruleSetDiskProbe = func(string) (int64, error) { return 1, nil }
	t.Cleanup(func() { ruleSetDiskProbe = prodRuleSetDiskProbe })
	b, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон examples/etc/sing-box/config.json: %v", err)
	}
	return b
}

// stubRuleSetDiskFixture — сеам ruleSetDiskProbe на TMP-фикстуру для ног,
// гонящих генерацию из shipped-шаблона МИМО testSkeleton (драйвер tunTick,
// applyGeneratedConfig, rollback-скрипты): проба делает реальный os.Stat по
// существующему непустому файлу в t.TempDir() — герметичная модель «.srs на
// диске есть» (класс шапки testSkeleton: без сеама тесты зависели бы от
// содержимого хоста — на dev-боксе /opt/etc/sing-box/rulesets есть и сюита
// зелёная слепо, в чистой среде генерация fail-closed падает: verify-гейт
// поезда v1.18.2, GWS-под). t.Cleanup возвращает прод-пробу. Gen-fail-ноги
// ставят свой отсутствующий/нечитаемый путь отдельным стабом (os.ErrNotExist
// / os.ErrPermission) — см. TestTunTick_GenFailStillMaintainsChains.
func stubRuleSetDiskFixture(t *testing.T) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "geosite-category-ru.srs")
	if err := os.WriteFile(f, []byte("kgate-test-rule-set-stub"), 0600); err != nil {
		t.Fatalf("tmp-фикстура rule_set: %v", err)
	}
	old := ruleSetDiskProbe
	ruleSetDiskProbe = func(string) (int64, error) {
		st, err := os.Stat(f)
		if err != nil {
			return 0, err
		}
		return st.Size(), nil
	}
	t.Cleanup(func() { ruleSetDiskProbe = old })
}

// tunRule — урезанная view route-правила для структурных ассертов.
type tunRule struct {
	SourceIPCIDR []string `json:"source_ip_cidr"`
	DestIP       []string `json:"dest_ip"`
	IPCIDR       []string `json:"ip_cidr"`
	Network      []string `json:"network"`
	RuleSet      []string `json:"rule_set"`
	Outbound     string   `json:"outbound"`
	Action       string   `json:"action"`
	ClashMode    string   `json:"clash_mode"`
	IPIsPrivate  bool     `json:"ip_is_private"`
}

type tunConfigView struct {
	Outbounds []struct {
		Type          string `json:"type"`
		Tag           string `json:"tag"`
		Server        string `json:"server"`
		BindInterface string `json:"bind_interface"`
	} `json:"outbounds"`
	Inbounds []struct {
		Type          string   `json:"type"`
		Tag           string   `json:"tag"`
		Listen        string   `json:"listen"`
		ListenPort    int      `json:"listen_port"`
		InterfaceName string   `json:"interface_name"`
		Address       []string `json:"address"`
		MTU           int      `json:"mtu"`
		AutoRoute     bool     `json:"auto_route"`
	} `json:"inbounds"`
	Route struct {
		Rules   []tunRule `json:"rules"`
		Final   string    `json:"final"`
		RuleSet []struct {
			Tag string `json:"tag"`
		} `json:"rule_set"`
	} `json:"route"`
	Experimental struct {
		CacheFile struct {
			Enabled bool `json:"enabled"`
		} `json:"cache_file"`
	} `json:"experimental"`
}

func unmarshalGen(t *testing.T, out []byte) tunConfigView {
	t.Helper()
	var v tunConfigView
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("сгенерированный конфиг не парсится: %v\n%s", err, out)
	}
	return v
}

func baseSeg() tunSegmentInput {
	return tunSegmentInput{
		Name: "Home", Iface: "Bridge0",
		CIDR4s: []string{"192.168.1.0/24"}, CIDR6s: []string{"fd72:1a2b::/64"},
		IPv6: "tunnel", Protocols: "all", Split: "geo", RU: "direct",
	}
}

// rulesWithSource — правила, чей source_ip_cidr СОДЕРЖИТ src (сегментная
// гранула — одиночный CIDR; relay — ОТДЕЛЬНАЯ выделенная гранула
// [127.0.0.0/8] в голове матрицы; /32 устройства — одиночное значение).
// Точную форму списка пин-ят строгие ассерты конкретных тестов
// (RelayLoopbackSource, RelayGranuleDeclarationOrder, DeviceOverride).
func rulesWithSource(v tunConfigView, src string) []tunRule {
	var out []tunRule
	for _, r := range v.Route.Rules {
		for _, s := range r.SourceIPCIDR {
			if s == src {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// isSegmentRule — точная форма сегментного правила: source_ip_cidr ровно
// [cidr] — своя подсеть БЕЗ loopback (владелец семантики relay — выделенная
// гранула, каскад DevWave-20.12; одинаковый вход = одинаковый конфиг).
func isSegmentRule(r tunRule, cidr string) bool {
	return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == cidr
}

// isRelayRule — точная форма выделенной relay-гранулы: source_ip_cidr ровно
// [127.0.0.0/8], подсети сегментов в списке нет.
func isRelayRule(r tunRule) bool {
	return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == relayLoopbackCIDR
}

func ruleIndex(v tunConfigView, match func(tunRule) bool) int {
	for i, r := range v.Route.Rules {
		if match(r) {
			return i
		}
	}
	return -1
}

func TestBuildTunConfig_LegacyByteForByte(t *testing.T) {
	skel := testSkeleton(t)
	out, err := buildTunSingBoxConfig(skel, nil, tunMTU)
	if err != nil {
		t.Fatalf("легаси-путь вернул ошибку: %v", err)
	}
	if !bytes.Equal(out, skel) {
		t.Fatalf("легаси-вывод НЕ байт-в-байт: %d vs %d байт", len(out), len(skel))
	}
}

func TestBuildTunConfig_TunSkeleton(t *testing.T) {
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)

	var sawTun, sawRedirect, sawMixed bool
	for _, in := range v.Inbounds {
		switch in.Type {
		case "tun":
			sawTun = true
			if in.Tag != tunInboundTag {
				t.Errorf("tun tag = %q, хочу %q", in.Tag, tunInboundTag)
			}
			if in.InterfaceName != tunIfaceName {
				t.Errorf("interface_name = %q, хочу %q (ADR-0002 п.5: dev utkg)", in.InterfaceName, tunIfaceName)
			}
			if in.AutoRoute {
				t.Error("auto_route = true — ратифицировано false (ADR-0002 п.5)")
			}
			if in.MTU != tunMTU {
				t.Errorf("mtu = %d, хочу %d (дефолт рендера при tunMTU)", in.MTU, tunMTU)
			}
			if len(in.Address) != 2 || in.Address[0] != tunInetAddress4 || in.Address[1] != "fd5a:1f:5401::1/126" {
				t.Errorf("address = %v, хочу [%s fd5a:1f:5401::1/126] (ULA ратифицирован)", in.Address, tunInetAddress4)
			}
		case redirectInboundType:
			sawRedirect = true
		case "mixed":
			sawMixed = in.ListenPort == 1080
		}
	}
	if !sawTun {
		t.Fatal("tun-инбаунд не сгенерирован")
	}
	if sawRedirect {
		t.Error("redirect-in (:1081) сгенерирован — в tun-режиме его быть не должно (ADR-0002 п.5/7)")
	}
	if !sawMixed {
		t.Error("mixed :1080 потерян — rollback-хвост до фазы L (ADR-0002 п.7)")
	}
	// sniff/cache_file остаются
	if len(v.Route.Rules) == 0 || v.Route.Rules[0].Action != "sniff" {
		t.Error("первое правило sniff потеряно")
	}
	if !v.Experimental.CacheFile.Enabled {
		t.Error("experimental.cache_file потерян")
	}
	if v.Route.Final != "hy2-out" {
		t.Errorf("route.final = %q, хочу hy2-out", v.Route.Final)
	}
	if len(v.Route.RuleSet) != 3 {
		t.Errorf("rule_set declarations = %d, хочу 3 (geoip/geosite скелета)", len(v.Route.RuleSet))
	}
}

// TestBuildTunConfig_SubscribeHouseKeepsOperatorOutbound — passthrough
// (design-P2 17.12): в подписочном доме скелетом генератора служит живой
// конфиг роутера (шапка configgen.go — источник истины по outbounds):
// регенерация tun-матрицы обязана сохранить операторский reality-out
// как есть — fallback-слой авто-детектит его по живому конфигу.
func TestBuildTunConfig_SubscribeHouseKeepsOperatorOutbound(t *testing.T) {
	skel := []byte(`{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "sub-Exit-1", "server": "198.51.100.21", "server_port": 443},
    {"type": "selector", "tag": "sub-proxy", "outbounds": ["sub-Exit-1"], "default": "sub-Exit-1"},
    {"type": "vless", "tag": "reality-out", "server": "198.51.100.20", "server_port": 443}
  ],
  "route": {"final": "sub-proxy", "rules": [{"outbound": "sub-proxy"}],
            "rule_set": [{"tag": "geosite-category-ru"}, {"tag": "geoip-ru"}]},
  "inbounds": [{"type": "mixed", "tag": "proxy-in", "listen": "127.0.0.1", "listen_port": 1080}]
}`)
	out, err := buildTunSingBoxConfig(skel, []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	tags := map[string]string{} // tag → server
	for _, ob := range v.Outbounds {
		tags[ob.Tag] = ob.Server
	}
	for _, want := range []string{"direct", "sub-Exit-1", "sub-proxy", "reality-out"} {
		if _, ok := tags[want]; !ok {
			t.Fatalf("аутбаунд %q потерян регенерацией tun-матрицы: %v", want, tags)
		}
	}
	if tags["reality-out"] != "198.51.100.20" {
		t.Fatalf("поле операторского reality-out перекроено: server = %q", tags["reality-out"])
	}
	if v.Route.Final != "sub-proxy" {
		t.Fatalf("route.final = %q, хочу sub-proxy (маршрутизация kgate не меняется)", v.Route.Final)
	}
}

// --- поле 16.12: tun.mtu — рендер из декларации (эксперимент 9000) --------

// tunMTUOf — MTU tun-инбаунда сгенерированного конфига.
func tunMTUOf(t *testing.T, out []byte) int {
	t.Helper()
	v := unmarshalGen(t, out)
	for _, in := range v.Inbounds {
		if in.Type == "tun" {
			return in.MTU
		}
	}
	t.Fatal("tun-инбаунд не сгенерирован")
	return 0
}

func TestBuildTunConfig_MTUFromDeclaration(t *testing.T) {
	seg := []tunSegmentInput{baseSeg()}
	// явная декларация 9000 (эксперимент Ultra arm64) рендерится в инбаунд
	out, err := buildTunSingBoxConfig(testSkeleton(t), seg, 9000)
	if err != nil {
		t.Fatalf("генерация mtu 9000: %v", err)
	}
	if got := tunMTUOf(t, out); got != 9000 {
		t.Errorf("mtu = %d, хочу 9000 (декларация tun.mtu)", got)
	}
	// 0 (легаси: поле не задано/пусто после fillDefaults) → дефолт 1500,
	// поведение байт-в-байт как сегодня
	out, err = buildTunSingBoxConfig(testSkeleton(t), seg, 0)
	if err != nil {
		t.Fatalf("генерация mtu 0: %v", err)
	}
	if got := tunMTUOf(t, out); got != tunMTU {
		t.Errorf("mtu = %d, хочу дефолт %d (легаси байт-в-байт)", got, tunMTU)
	}
	// дрифт-пин: константа рендера = константа модели (двойной источник
	// истины дефолта 1500 — расхождение = тихая смена поведения)
	if tunMTU != model.TunDefaultMTU {
		t.Errorf("tunMTU(рендер) = %d ≠ model.TunDefaultMTU = %d", tunMTU, model.TunDefaultMTU)
	}
}

func TestBuildTunConfig_TCPSegmentNetworkRules(t *testing.T) {
	seg := baseSeg()
	seg.Protocols = model.ProtocolsTCP // split geo, ru direct — дефолт
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4s[0])
	if len(gr) != 3 {
		t.Fatalf("tcp-сегмент: %d правил с source %s, хочу 3 (geo tcp ×2 + udp direct):\n%s", len(gr), seg.CIDR4s[0], out)
	}
	var sawGeoSite, sawGeoIP, sawUDPDirect bool
	for _, r := range gr {
		switch {
		case len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet:
			sawGeoSite = len(r.Network) == 1 && r.Network[0] == "tcp" && r.Outbound == "direct"
		case len(r.RuleSet) == 1 && r.RuleSet[0] == geoipRURuleSet:
			sawGeoIP = len(r.Network) == 1 && r.Network[0] == "tcp" && r.Outbound == "direct"
		case len(r.RuleSet) == 0 && r.Outbound == directOutbound:
			sawUDPDirect = len(r.Network) == 1 && r.Network[0] == "udp"
		}
	}
	if !sawGeoSite || !sawGeoIP {
		t.Errorf("гео-правила ru:direct гранулы tcp-сегмента не найдены (network tcp → direct): %v", gr)
	}
	if !sawUDPDirect {
		t.Errorf("не-завёрнутый протокол (udp) не уведён в direct: %v", gr)
	}
	// ru-ось ДО общего category-ru→direct (ADR-0002 п.14); матрица опознаётся
	// по ЛЮБОМУ source_ip_cidr (сегментные правила: loopback + подсеть)
	matIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) > 0 && len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet
	})
	globIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 0 && len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet
	})
	if matIdx < 0 || globIdx < 0 || matIdx > globIdx {
		t.Errorf("матрица (idx %d) обязана стоять ДО общего category-ru→direct (idx %d)", matIdx, globIdx)
	}
	// RU-blocked-media: порядок базовых правил не сломан — media-правило остаётся
	// в суффиксе, т.е. ПОСЛЕ матрицы, но ДО category-ru
	mediaIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.RuleSet) == 1 && r.RuleSet[0] == "geosite-category-media-ru-blocked"
	})
	if mediaIdx < 0 || mediaIdx > globIdx {
		t.Errorf("RU-blocked-media (idx %d) потерял позицию перед category-ru (idx %d)", mediaIdx, globIdx)
	}
	// private → direct остаётся до матрицы
	privIdx := ruleIndex(v, func(r tunRule) bool { return r.IPIsPrivate })
	if privIdx < 0 || privIdx > matIdx {
		t.Errorf("private → direct (idx %d) обязан стоять до матрицы (idx %d)", privIdx, matIdx)
	}
}

func TestBuildTunConfig_RUTunnelNoGeoRulesForRU(t *testing.T) {
	seg := baseSeg()
	seg.RU = model.RUTunnel
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4s[0])
	if len(gr) != 1 {
		t.Fatalf("ru=tunnel сегмент: %d правил с source %s, хочу 1 (catch-all):\n%s", len(gr), seg.CIDR4s[0], out)
	}
	r := gr[0]
	if r.Outbound != "hy2-out" {
		t.Errorf("catch-all outbound = %q, хочу hy2-out (RU-класс в tun вместе с foreign)", r.Outbound)
	}
	if len(r.Network) != 0 {
		t.Errorf("catch-all при protocols=all не должен нести network: %v", r.Network)
	}
	for _, rl := range gr {
		if len(rl.RuleSet) > 0 {
			t.Errorf("ru=tunnel: гео-правила сегмента для RU отсутствуют — найдено rule_set %v", rl.RuleSet)
		}
	}
}

func TestBuildTunConfig_SplitOffNoGeoRules(t *testing.T) {
	seg := baseSeg()
	seg.Split = model.SplitOff
	seg.Protocols = model.ProtocolsTCP
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4s[0])
	if len(gr) != 2 {
		t.Fatalf("split=off tcp-сегмент: %d правил, хочу 2 (tcp→tun + udp→direct):\n%s", len(gr), out)
	}
	sawTun, sawUDPDirect := false, false
	for _, r := range gr {
		if len(r.RuleSet) > 0 {
			t.Errorf("split=off: гео-правила сегмента не генерятся (всё в tun) — найдено %v", r.RuleSet)
		}
		if r.Outbound == "hy2-out" && len(r.Network) == 1 && r.Network[0] == "tcp" {
			sawTun = true
		}
		if r.Outbound == "direct" && len(r.Network) == 1 && r.Network[0] == "udp" {
			sawUDPDirect = true
		}
	}
	if !sawTun || !sawUDPDirect {
		t.Errorf("split=off tcp: хочу tcp→tun + udp→direct, получено %v", gr)
	}
}

func TestBuildTunConfig_DeviceOverrideAboveSegment(t *testing.T) {
	seg := baseSeg()
	seg.Devices = []tunDeviceInput{{
		MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.50",
		Protocols: "all", Split: "geo", RU: model.RUTunnel, // оверрайд: RU-узел через туннель
	}}
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	devIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == "192.168.1.50/32"
	})
	segIdx := ruleIndex(v, func(r tunRule) bool {
		return isSegmentRule(r, seg.CIDR4s[0])
	})
	if devIdx < 0 || segIdx < 0 || devIdx > segIdx {
		t.Fatalf("/32 устройства (idx %d) обязано стоять СТРОЖЕ сегментного (idx %d) — выше по порядку", devIdx, segIdx)
	}
	dr := v.Route.Rules[devIdx]
	if dr.Outbound != "hy2-out" || len(dr.Network) != 0 || len(dr.RuleSet) != 0 {
		t.Errorf("ru=tunnel устройство: хочу голый catch-all в tun, получено %+v", dr)
	}
}

// TestBuildTunConfig_RelayLoopbackSource — relay-путь (ADR-0001, ADR-0002
// п.8): релей loopback-only, весь его трафик — LAN-клиенты tun2socks и
// роутер-локальные потоки — входит в sing-box с source 127.0.0.1. ВЛАДЕЛЕЦ
// семантики relay — ВЫДЕЛЕННАЯ гранула в голове матрицы (каскад
// DevWave-20.12: клон loopback в каждой сегментной грануле при ≥2 сегментах
// с разными осями отдавал relay первому сегменту ПО СОРТИРОВКЕ ИМЁН —
// неявная политика). Сегментная гранула несёт ТОЛЬКО свою подсеть.
// /32-оверрайд устройства loopback НЕ несёт: sing-box не атрибуцирует
// relay-трафик устройству (SOCKS несёт только назначение), а loopback в
// первом /32-правиле перехватил бы весь relay-путь (first match wins).
func TestBuildTunConfig_RelayLoopbackSource(t *testing.T) {
	seg := baseSeg()
	seg.Devices = []tunDeviceInput{{
		MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.50",
		Protocols: "all", Split: "geo", RU: model.RUTunnel,
	}}
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	var relayGeo, relayGeoDirect int
	for _, r := range v.Route.Rules {
		if isRelayRule(r) {
			if len(r.RuleSet) > 0 {
				relayGeo++
				if r.Outbound == directOutbound {
					relayGeoDirect++
				}
			}
		}
		// loopback в ЧУЖИХ гранулах запрещён: ни сегментное [loopback, подсеть]
		// (прошлая форма), ни /32 с loopback недопустимы
		for _, s := range r.SourceIPCIDR {
			if s == relayLoopbackCIDR && len(r.SourceIPCIDR) != 1 {
				t.Errorf("loopback вне выделенной гранулы (список %v): %+v", r.SourceIPCIDR, r)
			}
		}
	}
	if relayGeo != 2 {
		t.Errorf("правил выделенной relay-гранулы [127.0.0.0/8]: %d, хочу 2 (geoPair при geo/direct/all):\n%s", relayGeo, out)
	}
	if relayGeoDirect != 2 {
		t.Errorf("relay-гео-правила обязаны вести в direct (политика первого сегмента, RU relay-пути): %d из 2:\n%s", relayGeoDirect, out)
	}
	// сегментная гранула: РОВНО [подсеть] — loopback в ней не живёт
	segRules := 0
	for _, r := range v.Route.Rules {
		if isSegmentRule(r, seg.CIDR4s[0]) && len(r.RuleSet) > 0 && r.Outbound == directOutbound {
			segRules++
		}
	}
	if segRules != 2 {
		t.Errorf("сегментных гео-правил [подсеть]: %d, хочу 2 (geoPair, без loopback в списке):\n%s", segRules, out)
	}
	// устройство: РОВНО [IP/32] — без loopback (иначе first match wins
	// перехватил бы весь relay-путь политикой первого устройства)
	dev := 0
	for _, r := range v.Route.Rules {
		if len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == "192.168.1.50/32" {
			dev++
		}
	}
	if dev != 1 {
		t.Errorf("/32-правил устройства: %d, хочу 1 (точный источник, без loopback):\n%s", dev, out)
	}
	// выделенная гранула стоит В ГОЛОВЕ матрицы: первое source_ip_cidr-правило
	// конфига — relay-гранула (до сегментных и /32)
	firstSrc := ruleIndex(v, func(r tunRule) bool { return len(r.SourceIPCIDR) > 0 })
	if firstSrc < 0 || !isRelayRule(v.Route.Rules[firstSrc]) {
		t.Errorf("первое source-правило матрицы не relay-гранула (idx %d):\n%s", firstSrc, out)
	}
	// relay-гео-правило матрицы стоит ДО глобального category-ru→direct:
	// relay-трафик ru:direct сегмента матчится матрицей, а не глобалью
	matIdx := ruleIndex(v, func(r tunRule) bool {
		return isRelayRule(r) && len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet
	})
	globIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 0 && len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet
	})
	if matIdx < 0 || globIdx < 0 || matIdx > globIdx {
		t.Errorf("relay-матрица (idx %d) обязана стоять ДО глобального category-ru (idx %d)", matIdx, globIdx)
	}
	// идемпотентность: пересборка из сгенерированного не плодит копий
	// (чистка артефактов по наличию source_ip_cidr)
	gen2, err := buildTunSingBoxConfig(out, []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("перегенерация из сгенерированного: %v", err)
	}
	if !bytes.Equal(out, gen2) {
		t.Fatalf("пересборка с relay-гранулой не идемпотентна")
	}
}

// TestBuildTunConfig_RelayGranuleLegacyArtifacts — идемпотентность пересборки
// ловит артефакты ОБОИХ форм: прошлая сегментная форма [127.0.0.0/8, подсеть]
// (дозволновая волна P0b) вычищается той же ногой (любое source_ip_cidr) и
// заменяется выделенной гранулой; результат байт-в-байт равен чистой генерации.
func TestBuildTunConfig_RelayGranuleLegacyArtifacts(t *testing.T) {
	seg := baseSeg()
	clean, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	// скелет с ЗАПЕЧЁННЫМ артефактом прежней формы (то, что лежит на живом
	// роутере, собранном волной P0b до этого фикса)
	var cfg map[string]any
	if err := json.Unmarshal(clean, &cfg); err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	rules := route["rules"].([]any)
	legacy := []any{
		map[string]any{"source_ip_cidr": []string{relayLoopbackCIDR, seg.CIDR4s[0]}, "outbound": "hy2-out"},
		map[string]any{"source_ip_cidr": []string{seg.CIDR4s[0]}, "rule_set": []string{geositeRURuleSet}, "outbound": "direct"},
	}
	route["rules"] = append(legacy, rules...)
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := buildTunSingBoxConfig(append(b, '\n'), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("перегенерация из легаси-артефакта: %v", err)
	}
	if !bytes.Equal(clean, rebuilt) {
		t.Fatalf("чистка не свела артефакты прежней формы к чистой генерации:\n--- clean ---\n%s\n--- rebuilt ---\n%s", clean, rebuilt)
	}
}

// TestBuildTunConfig_RelayGranule_DeclarationOrder — арбитраж relay-трафика
// при ≥2 сегментах (каскад DevWave-20.12, cross-confirm ×3): выделенная
// гранула ОДНА, стоит в голове матрицы, политика = ПЕРВЫЙ сегмент ПОРЯДКА
// ДЕКЛАРАЦИИ tun.segments — не сортировки имён (Home/Guests: по сортировке
// первым был бы Guests — прежняя форма отдала бы relay его политике tunnel).
func TestBuildTunConfig_RelayGranule_DeclarationOrder(t *testing.T) {
	home := baseSeg() // geo/direct, 192.168.1.0/24
	guests := tunSegmentInput{
		Name: "Guests", Iface: "Bridge1",
		CIDR4s: []string{"192.168.9.0/24"},
		IPv6:   "tunnel", Protocols: "all", Split: "geo", RU: model.RUTunnel,
	}
	// декларация [Home, Guests]; сортировка имён дала бы [Guests, Home]
	segs := []tunSegmentInput{home, guests}
	out, err := buildTunSingBoxConfig(testSkeleton(t), segs, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	var relayRules []tunRule
	for _, r := range v.Route.Rules {
		if isRelayRule(r) {
			relayRules = append(relayRules, r)
		}
	}
	// гранула ровно одна: политика Home (ru:direct, protocols all) =
	// geoPair, обе в direct; ни одного relay-правила в tunnel (это была бы
	// политика Guests, выигравшая по сортировке имён)
	if len(relayRules) != 2 {
		t.Fatalf("relay-правил в матрице: %d, хочу 2 (geoPair Home, единая гранула):\n%s", len(relayRules), out)
	}
	for _, r := range relayRules {
		if r.Outbound != directOutbound {
			t.Errorf("relay-правило ушло в %q — политика обязанна быть от ПЕРВОГО сегмента декларации (Home=direct), не от отсортированного (Guests=tunnel): %+v", r.Outbound, r)
		}
		if len(r.RuleSet) != 1 || (r.RuleSet[0] != geositeRURuleSet && r.RuleSet[0] != geoipRURuleSet) {
			t.Errorf("relay-правило без гео-оси Home (ru:direct → geoPair): %+v", r)
		}
	}
	firstSrc := ruleIndex(v, func(r tunRule) bool { return len(r.SourceIPCIDR) > 0 })
	if firstSrc < 0 || !isRelayRule(v.Route.Rules[firstSrc]) {
		t.Errorf("выделенная гранула не в голове матрицы (первое source-правило idx %d):\n%s", firstSrc, out)
	}
	// сегментные гранулы — только свои подсети, без loopback
	for _, seg := range segs {
		n := 0
		for _, r := range v.Route.Rules {
			if isSegmentRule(r, seg.CIDR4s[0]) {
				n++
				for _, s := range r.SourceIPCIDR {
					if s == relayLoopbackCIDR {
						t.Errorf("loopback клонирован в сегментную гранулу %s: %+v", seg.Name, r)
					}
				}
			}
		}
		if n == 0 {
			t.Errorf("подсеть %s (%s) не попала в матрицу", seg.CIDR4s[0], seg.Name)
		}
	}
	// идемпотентность двухсегментной формы
	gen2, err := buildTunSingBoxConfig(out, segs, tunMTU)
	if err != nil {
		t.Fatalf("перегенерация из сгенерированного: %v", err)
	}
	if !bytes.Equal(out, gen2) {
		t.Fatalf("пересборка двухсегментной матрицы не идемпотентна")
	}
}

func TestBuildTunConfig_IdempotentRebuild(t *testing.T) {
	segs := []tunSegmentInput{baseSeg()}
	gen1, err := buildTunSingBoxConfig(testSkeleton(t), segs, tunMTU)
	if err != nil {
		t.Fatalf("первая генерация: %v", err)
	}
	// пересборка ИЗ сгенерированного (тик за тиком на живом роутере)
	gen2, err := buildTunSingBoxConfig(gen1, segs, tunMTU)
	if err != nil {
		t.Fatalf("перегенерация из сгенерированного: %v", err)
	}
	if !bytes.Equal(gen1, gen2) {
		t.Fatalf("пересборка не идемпотентна:\n--- gen1 ---\n%s\n--- gen2 ---\n%s", gen1, gen2)
	}
}

// ---- дисковая нога verifyRuleSets (ночной инцидент 20.12, тикет eb5fe082):
// sing-box с отсутствующим/пустым .srs СТАРТУЕТ — правило матчит ничего,
// трафик молча уходит не туда. Генерация обязана падать ДО записи конфига.
// Файлы живут только на роутере — диск через сеам ruleSetDiskProbe. ----

// ruleSetDiskTestSetup — подменяет сеам на карту путь→(размер, ошибка).
func ruleSetDiskTestSetup(t *testing.T, files map[string]struct {
	size int64
	err  error
}) {
	t.Helper()
	old := ruleSetDiskProbe
	ruleSetDiskProbe = func(path string) (int64, error) {
		if f, ok := files[path]; ok {
			return f.size, f.err
		}
		return 0, fmt.Errorf("нет такого файла: %s", path)
	}
	t.Cleanup(func() { ruleSetDiskProbe = old })
}

func TestVerifyRuleSets_DiskFiles(t *testing.T) {
	const p1 = "/opt/etc/sing-box/rulesets/geosite-category-ru.srs"
	const p2 = "/opt/etc/sing-box/rulesets/geoip-ru.srs"
	skel := func(extra map[string]any) map[string]any {
		rs := []any{
			map[string]any{"type": "local", "tag": geositeRURuleSet, "format": "binary", "path": p1},
			map[string]any{"type": "local", "tag": geoipRURuleSet, "format": "binary", "path": p2},
		}
		route := map[string]any{"rule_set": rs}
		for k, v := range extra {
			route[k] = v
		}
		return map[string]any{"route": route}
	}
	need := []string{geositeRURuleSet, geoipRURuleSet}

	t.Run("все файлы на диске — ок", func(t *testing.T) {
		ruleSetDiskTestSetup(t, map[string]struct {
			size int64
			err  error
		}{p1: {size: 100}, p2: {size: 200}})
		if err := verifyRuleSets(skel(nil)["route"].(map[string]any), need); err != nil {
			t.Fatalf("валидная пара файл+тег не должна падать: %v", err)
		}
	})

	t.Run("файл отсутствует — error с тегом и путём", func(t *testing.T) {
		ruleSetDiskTestSetup(t, map[string]struct {
			size int64
			err  error
		}{p1: {size: 100}}) // p2 нет
		err := verifyRuleSets(skel(nil)["route"].(map[string]any), need)
		if err == nil {
			t.Fatal("отсутствующий .srs обязан валить генерацию (fail-closed)")
		}
		if !strings.Contains(err.Error(), geoipRURuleSet) || !strings.Contains(err.Error(), p2) {
			t.Errorf("ошибка обязана называть тег и путь: %v", err)
		}
	})

	t.Run("файл нулевого размера — error", func(t *testing.T) {
		ruleSetDiskTestSetup(t, map[string]struct {
			size int64
			err  error
		}{p1: {size: 100}, p2: {size: 0}})
		if err := verifyRuleSets(skel(nil)["route"].(map[string]any), need); err == nil {
			t.Fatal("пустой .srs обязан валить генерацию (правило матчит ничего)")
		}
	})

	t.Run("local без path — fail-closed", func(t *testing.T) {
		ruleSetDiskTestSetup(t, nil)
		route := map[string]any{"rule_set": []any{
			map[string]any{"type": "local", "tag": geositeRURuleSet},
		}}
		if err := verifyRuleSets(route, []string{geositeRURuleSet}); err == nil {
			t.Fatal("local-объявление без path обязано падать (не проверить = не собирать)")
		}
	})

	t.Run("объявления без type (легаси-фикстуры) — диск не проверяется", func(t *testing.T) {
		ruleSetDiskTestSetup(t, nil) // на диске НЕТ файлов — и не должно
		route := map[string]any{"rule_set": []any{
			map[string]any{"tag": geositeRURuleSet}, map[string]any{"tag": geoipRURuleSet},
		}}
		if err := verifyRuleSets(route, need); err != nil {
			t.Fatalf("не-local объявления не должны идти в дисковую проверку: %v", err)
		}
	})

	t.Run("end-to-end: buildTunSingBoxConfig падает на отсутствующем файле", func(t *testing.T) {
		ruleSetDiskTestSetup(t, map[string]struct {
			size int64
			err  error
		}{p1: {size: 100}}) // p2 отсутствует
		b, _ := json.Marshal(skel(nil))
		seg := baseSeg() // Split=geo, RU=direct — geo-матрица нужна
		if _, err := buildTunSingBoxConfig(b, []tunSegmentInput{seg}, tunMTU); err == nil {
			t.Fatal("конфиг с отсутствующим .srs не должен собираться (до записи на диск)")
		} else if !strings.Contains(err.Error(), "eb5fe082") {
			t.Errorf("ошибка обязана нести ссылку на тикет-контекст: %v", err)
		}
	})

	t.Run("end-to-end: непустые файлы — конфиг собирается", func(t *testing.T) {
		ruleSetDiskTestSetup(t, map[string]struct {
			size int64
			err  error
		}{p1: {size: 100}, p2: {size: 200}})
		b, _ := json.Marshal(skel(nil))
		seg := baseSeg()
		if _, err := buildTunSingBoxConfig(b, []tunSegmentInput{seg}, tunMTU); err != nil {
			t.Fatalf("валидная конфигурация не должна падать: %v", err)
		}
	})
}

func TestBuildTunConfig_FailClosed(t *testing.T) {
	if _, err := buildTunSingBoxConfig([]byte("{broken"), []tunSegmentInput{baseSeg()}, tunMTU); err == nil {
		t.Error("битый скелет обязан дать ошибку")
	}
	bad := map[string]any{"route": map[string]any{}}
	b, _ := json.Marshal(bad)
	if _, err := buildTunSingBoxConfig(b, []tunSegmentInput{baseSeg()}, tunMTU); err == nil {
		t.Error("скелет без rule_set обязан дать ошибку (geo-правила не собираются)")
	}
	seg := baseSeg()
	seg.CIDR4s = nil
	b2, _ := json.Marshal(map[string]any{
		"route": map[string]any{"rule_set": []map[string]string{
			{"tag": geositeRURuleSet}, {"tag": geoipRURuleSet},
		}},
	})
	// скелет с ПОЛНЫМ набором rule_set: ошибка обязана прийти именно от
	// пустой подсети, а не от отсутствующего тега
	if _, err := buildTunSingBoxConfig(b2, []tunSegmentInput{seg}, tunMTU); err == nil {
		t.Error("сегмент без v4-подсети обязан дать ошибку (fail-closed)")
	} else if !strings.Contains(err.Error(), "без v4-подсети") {
		t.Errorf("ошибка не называет причину (v4-подсеть): %v", err)
	}
	seg2 := baseSeg()
	seg2.Iface = ""
	if _, err := buildTunSingBoxConfig(b2, []tunSegmentInput{seg2}, tunMTU); err == nil {
		t.Error("сегмент без ndm-id моста обязан дать ошибку (v6 fail-fast не строится)")
	} else if !strings.Contains(err.Error(), "моста") {
		t.Errorf("ошибка не называет причину (мост): %v", err)
	}
}

// ---- резолвер (seam ndmcFn) ----

// hotspotRender — design-рендер `show ip hotspot` (interface: Bridge0 +
// description: Home → ndm-имя Home, id Bridge0; hosts после сегмента).
const hotspotRender = `          interface: Bridge0
             description: "Home"
                  active: yes

              hostname: "pc"
                   mac: aa:bb:cc:dd:ee:01
                    ip: 192.168.1.50
                 policy: VPN
                  active: yes

              hostname: "phone"
                   mac: aa:bb:cc:dd:ee:02
                    ip: 192.168.1.51
                 policy:
                  active: yes
`

// subnetRender — живой вывод `ip addr show dev Bridge0` (единый источник
// подсетей с route-engine, каскад P2): две v6-глобальные, link-local
// отсеивается, host-форма v4 переводится в сетевую.
const subnetRender = `2: Bridge0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.168.1.1/24 brd 192.168.1.255 scope global Bridge0
    inet6 fd72:1a2b:c3d4::1/64 scope global
    inet6 fe80::1/10 scope link
`

func testTunDaemon(t *testing.T, hotspot, subnets string) *Daemon {
	t.Helper()
	cfg := &model.Config{}
	cfg.Tun.Segments = []string{"Home"}
	cfg.Policies.SegmentBindings = map[string]model.SegmentPolicy{
		"Home": {Policy: policy.PolicyVPN, Protocols: model.ProtocolsTCP},
	}
	cfg.Policies.Devices = []model.DevicePolicy{{
		MAC: "aa:bb:cc:dd:ee:01", Policy: policy.PolicyVPN, RU: model.RUTunnel,
	}}
	d := &Daemon{cfg: cfg}
	d.ndmcFn = func(cmd string) string {
		if cmd == policy.ShowHotspotCmd {
			return hotspot
		}
		return ""
	}
	d.subnetRunFn = func(script string) string {
		if strings.HasPrefix(script, ipBinFor()+" addr show dev ") {
			return subnets
		}
		return "ERR(mock-ip: no such script): " + script
	}
	return d
}

func TestResolveTunSegments_Seams(t *testing.T) {
	d := testTunDaemon(t, hotspotRender, subnetRender)
	tbl := policy.ParseHotspot(hotspotRender)
	segs, warns, err := d.resolveTunSegments(tbl)
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(warns) != 0 {
		t.Errorf("предупреждений быть не должно: %v", warns)
	}
	if len(segs) != 1 {
		t.Fatalf("сегментов: %d, хочу 1", len(segs))
	}
	s := segs[0]
	if s.Iface != "Bridge0" {
		t.Errorf("Iface = %q, хочу Bridge0 (ключ v6 fail-fast)", s.Iface)
	}
	if len(s.CIDR4s) != 1 || s.CIDR4s[0] != "192.168.1.0/24" {
		t.Errorf("CIDR4s = %v, хочу сетевую форму [192.168.1.0/24]", s.CIDR4s)
	}
	if len(s.CIDR6s) != 1 || s.CIDR6s[0] != "fd72:1a2b:c3d4::/64" {
		t.Errorf("CIDR6s = %v, хочу [fd72:1a2b:c3d4::/64] (link-local fe80::/10 отсеивается)", s.CIDR6s)
	}
	if s.Protocols != model.ProtocolsTCP {
		t.Errorf("Protocols = %q, хочу tcp (сегментная ось)", s.Protocols)
	}
	if s.Split != model.SplitGeo || s.RU != model.RUDirect {
		t.Errorf("дефолты осей: split=%q ru=%q, хочу geo/direct", s.Split, s.RU)
	}
	if s.IPv6 != model.IPv6Block {
		t.Errorf("EffectiveIPv6 = %q, хочу block (глобальный дефолт ADR-0002 п.1)", s.IPv6)
	}
	if len(s.Devices) != 1 {
		t.Fatalf("устройств: %d, хочу 1 (MAC→IP по host-таблице)", len(s.Devices))
	}
	dev := s.Devices[0]
	if dev.IP != "192.168.1.50" || dev.MAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("MAC→IP резолв: %+v", dev)
	}
	if dev.Protocols != model.ProtocolsTCP {
		t.Errorf("device protocols = %q, хочу tcp (inherit от сегмента)", dev.Protocols)
	}
	if dev.RU != model.RUTunnel {
		t.Errorf("device ru = %q, хочу tunnel (оверрайд узла)", dev.RU)
	}
}

func TestResolveTunSegments_FailClosed(t *testing.T) {
	// не-VPN сегмент в tun.segments
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Policies.SegmentBindings["Home"] = model.SegmentPolicy{Policy: policy.PolicyNoVPN}
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender)); err == nil {
		t.Error("NO-VPN сегмент в tun.segments обязан дать ошибку (ADR-0002 п.14)")
	}
	// подсеть не резолвится
	d = testTunDaemon(t, hotspotRender, "2: Bridge0: <UP> mtu 1500\n    (адресов нет)")
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender)); err == nil {
		t.Error("сегмент без v4-подсети обязан дать ошибку (fail-closed)")
	}
	// offline-устройство → предупреждение, сегмент собирается
	d = testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Policies.Devices[0].MAC = "aa:bb:cc:dd:ee:ff"
	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("offline-устройство не должно валить резолв: %v", err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "не резолвится в IP") {
		t.Errorf("хочу честное предупреждение о нерезолвленном узле: %v", warns)
	}
	if len(segs[0].Devices) != 0 {
		t.Errorf("offline-устройство не должно давать /32-правило: %v", segs[0].Devices)
	}
}

// ---- per-device RU-EXIT v1.18.8: резолв exit_devices (шов resolveTunSegments) ----

// Список по именам: устройство БЕЗ записи в policies.devices получает /32-
// гранулу с effective-осями; устройство с оверрайдом и в списке — одну
// гранулу (нет дубля /32); off не ставит маркер (правил нет независимо
// от списка).
func TestResolveTunSegments_ExitDevices(t *testing.T) {
	// exit: "phone" (записи в policies.devices нет) при on
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"phone"}
	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(warns) != 0 {
		t.Errorf("валидный список не должен шуметь: %v", warns)
	}
	var phone, pc *tunDeviceInput
	for i := range segs[0].Devices {
		switch segs[0].Devices[i].MAC {
		case "aa:bb:cc:dd:ee:02":
			phone = &segs[0].Devices[i]
		case "aa:bb:cc:dd:ee:01":
			pc = &segs[0].Devices[i]
		}
	}
	if phone == nil {
		t.Fatalf("списочное устройство без записи в policies.devices не получило /32: %+v", segs[0].Devices)
	}
	if phone.IP != "192.168.1.51" || !phone.RUExit {
		t.Errorf("phone: %+v, хочу IP 192.168.1.51 и маркер RUExit", phone)
	}
	if phone.Split != model.SplitGeo || phone.RU != model.RUDirect || phone.Protocols != model.ProtocolsTCP {
		t.Errorf("effective-оси списочного устройства: %+v, хочу tcp/geo/direct (сегмент)", phone)
	}
	if pc == nil || pc.RUExit {
		t.Errorf("устройство вне списка: %+v — маркера RUExit быть не должно", pc)
	}

	// то же при off: маркера нет; списочное устройство БЕЗ оверрайдов гранулы
	// не получает вовсе (сегментная гранула покрывает)
	d.cfg.Subscription.RUExit.Enabled = false
	segs, _, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв (off): %v", err)
	}
	for _, dev := range segs[0].Devices {
		if dev.RUExit {
			t.Errorf("off перекрывает список: маркер RUExit на %+v", dev)
		}
		if dev.MAC == "aa:bb:cc:dd:ee:02" {
			t.Errorf("off: списочное устройство без оверрайдов не должно получать /32: %+v", dev)
		}
	}

	// устройство И с оверрайдом, И в списке — ровно одна /32-гранула
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Policies.Devices = append(d.cfg.Policies.Devices,
		model.DevicePolicy{MAC: "aa:bb:cc:dd:ee:02", Policy: policy.PolicyVPN, Protocols: model.ProtocolsUDP})
	segs, _, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	n := 0
	for _, dev := range segs[0].Devices {
		if dev.MAC == "aa:bb:cc:dd:ee:02" {
			n++
			if !dev.RUExit || dev.Protocols != model.ProtocolsUDP {
				t.Errorf("списочное устройство с оверрайдом: %+v, хочу RUExit + udp", dev)
			}
		}
	}
	if n != 1 {
		t.Errorf("дубль /32-гранулы списочного устройства: %d", n)
	}
}

// Громкие строки вместо молчаливого пропуска: фантомное имя, не-VPN
// политика списка, имя в сегменте вне tun.segments, opt-in при оси
// ru=tunnel/split=off. Резолв не валится (offline — транзиент).
func TestResolveTunSegments_ExitDevicesLoudWarns(t *testing.T) {
	d := testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"ghost", "phone"}
	segs, warns, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("нерезолвленное имя не должно валить резолв: %v", err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "ghost") || !strings.Contains(warns[0], "не резолвится в host-таблицу/IP") {
		t.Errorf("хочу громкую строку с именем фантома: %v", warns)
	}
	if len(segs) != 1 || len(segs[0].Devices) != 2 {
		t.Errorf("рендер при фантомном имени должен собираться (pc-оверрайд + phone из списка): %+v", segs)
	}

	// устройство списка с явной NO-VPN политикой: громкая строка, гранулы нет
	d = testTunDaemon(t, hotspotRender, subnetRender)
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"phone"}
	d.cfg.Policies.Devices = append(d.cfg.Policies.Devices,
		model.DevicePolicy{MAC: "aa:bb:cc:dd:ee:02", Policy: policy.PolicyNoVPN})
	_, warns, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("NO-VPN устройство списка не должно валить резолв: %v", err)
	}
	found := false
	for _, w := range warns {
		if strings.Contains(w, "phone") && strings.Contains(w, "NO-VPN") {
			found = true
		}
	}
	if !found {
		t.Errorf("хочу громкую строку о не-VPN политике списочного устройства: %v", warns)
	}

	// opt-in при оси ru=tunnel (оверарайд владельца): opt-in неприменим по
	// форме гранулы — громко, не молча
	d = testTunDaemon(t, hotspotRender, subnetRender) // pc имеет RU: tunnel оверрайд
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"pc"}
	_, warns, err = d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("ru=tunnel устройство списка не должно валить резолв: %v", err)
	}
	found = false
	for _, w := range warns {
		if strings.Contains(w, "ru=tunnel") && strings.Contains(w, "не рендерится") {
			found = true
		}
	}
	if !found {
		t.Errorf("хочу громкую строку о неприменимости opt-in при ru=tunnel: %v", warns)
	}

	// P3-3: silent IP-shadowing — IP списочного устройства уже несёт чужую
	// гранулу (два MAC на один IP, первое правило приоритетно): громкая
	// строка с именем, гранулы у списочного устройства нет
	shadow := `          interface: Bridge0
             description: "Home"
                  active: yes

              hostname: "pc"
                   mac: aa:bb:cc:dd:ee:01
                    ip: 192.168.1.50
                 policy: VPN
                  active: yes

              hostname: "clonelap"
                   mac: aa:bb:cc:dd:ee:09
                    ip: 192.168.1.50
                 policy: VPN
                  active: yes
`
	d = testTunDaemon(t, shadow, subnetRender) // pc-оверрайд собирает /32 первым
	d.cfg.Subscription.RUExit.Enabled = true
	d.cfg.Subscription.RUExit.ExitDevices = []string{"clonelap"}
	segs, warns, err = d.resolveTunSegments(policy.ParseHotspot(shadow))
	if err != nil {
		t.Fatalf("IP-shadowing не должен валить резолв: %v", err)
	}
	found = false
	for _, w := range warns {
		if strings.Contains(w, "clonelap") && strings.Contains(w, "занят другим MAC") {
			found = true
		}
	}
	if !found {
		t.Errorf("хочу громкую строку о занятом IP списочного устройства: %v", warns)
	}
	if len(segs) != 1 || len(segs[0].Devices) != 1 || segs[0].Devices[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("shadow-устройство не должно давать /32-гранулу: %+v", segs[0].Devices)
	}
}

// Рендер матрицы: RUExit-гранула с валидированным тегом целятся в него
// (ru-exit), без тега — громкий reject (fail-closed, не молча direct);
// не-списочные гранулы сегментную ногу не теряют.
func TestTunMatrixRules_ExitDevicesGranule(t *testing.T) {
	seg := baseSeg()
	seg.Devices = []tunDeviceInput{
		{MAC: "aa:bb:cc:dd:ee:01", IP: "192.0.2.10", Protocols: model.ProtocolsAll, Split: model.SplitGeo, RU: model.RUDirect, RUExit: true},
	}
	seg.ExitDevicesTag = ruExitTag
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	dev := rulesWithSource(v, "192.0.2.10/32")
	if len(dev) == 0 {
		t.Fatalf("RUExit-гранула не найдена: %+v", v.Route.Rules)
	}
	for _, r := range dev {
		if len(r.RuleSet) > 0 && r.Outbound != ruExitTag {
			t.Fatalf("RUExit-гранула: geo-ветка → %q, хочу %q", r.Outbound, ruExitTag)
		}
	}
	// без тега: маркер есть, outbound недоступен — reject (не молча direct)
	seg.ExitDevicesTag = ""
	out, err = buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg}, tunMTU)
	if err != nil {
		t.Fatalf("генерация без тега: %v", err)
	}
	v = unmarshalGen(t, out)
	for _, r := range rulesWithSource(v, "192.0.2.10/32") {
		if len(r.RuleSet) > 0 && r.Action != "reject" {
			t.Fatalf("RUExit-гранула без тега: geo-ветка → outbound %q, хочу action:reject (fail-closed)", r.Outbound)
		}
	}
}

func TestReadIfaceSubnets_Parse(t *testing.T) {
	// единый источник подсетей (каскад P2): все v4-CIDR + глобальные v6,
	// link-local отсеян, host-форма → сетевая
	run := func(script string) string {
		if strings.HasPrefix(script, "/opt/sbin/ip addr show dev Bridge0") {
			return subnetRender
		}
		return "ERR(mock-ip): " + script
	}
	v4, v6, err := readIfaceSubnets(run, "/opt/sbin/ip", "Bridge0")
	if err != nil {
		t.Fatalf("чтение подсетей: %v", err)
	}
	if len(v4) != 1 || v4[0] != "192.168.1.0/24" {
		t.Errorf("v4 = %v, хочу [192.168.1.0/24] (сетевая форма)", v4)
	}
	if len(v6) != 1 || v6[0] != "fd72:1a2b:c3d4::/64" {
		t.Errorf("v6 = %v, хочу [fd72:1a2b:c3d4::/64] (link-local отсеян)", v6)
	}
	// exec-сбой ip — честная ошибка (fail-closed у вызывающего)
	run = func(string) string { return "ERR(mock-ip): no such iface" }
	if _, _, err := readIfaceSubnets(run, "/opt/sbin/ip", "Bridge0"); err == nil {
		t.Error("exec-сбой ip обязан дать ошибку чтения подсетей")
	}
	// не-токен iface — верб не строится
	if _, _, err := readIfaceSubnets(run, "/opt/sbin/ip", "Bridge0;reboot"); err == nil {
		t.Error("не-токен iface обязан дать ошибку (charset-барьер)")
	}
}

// TestReadIfaceSubnets_BridgeFallback — ndm-бридж BridgeN живёт в kernel как
// brN (конвенция, поле 16.12 Ultra, kgate-008 M1-окно): `ip addr show dev
// Bridge0` фейлит not found, фолбэк на br0 отдаёт подсети ndm-сегмента Home.
// Фейл ОБЕИХ проб — честная ошибка; не-бридж имена фолбэка не получают.
func TestReadIfaceSubnets_BridgeFallback(t *testing.T) {
	br0 := `5: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.168.1.1/24 brd 192.168.1.255 scope global br0
`
	const notFound = "ERR(mock-ip): Device \"Bridge0\" does not exist."
	run := func(script string) string {
		switch script {
		case "/opt/sbin/ip addr show dev Bridge0":
			return notFound
		case "/opt/sbin/ip addr show dev br0":
			return br0
		}
		return "ERR(mock-ip): " + script
	}
	v4, v6, err := readIfaceSubnets(run, "/opt/sbin/ip", "Bridge0")
	if err != nil {
		t.Fatalf("фолбэк Bridge0→br0 обязан прочитать подсети: %v", err)
	}
	if len(v4) != 1 || v4[0] != "192.168.1.0/24" {
		t.Errorf("v4 = %v, хочу [192.168.1.0/24] из br0 (сетевая форма)", v4)
	}
	if len(v6) != 0 {
		t.Errorf("v6 = %v, хочу пусто", v6)
	}
	// маппинг конвенции: Bridge1 → br1; не-бридж/кривой хвост — без маппинга
	for iface, want := range map[string]string{
		"Bridge1": "br1", "Bridge23": "br23", "eth3": "", "Bridge": "", "BridgeAbc": "",
	} {
		if got := ndmBridgeKernelName(iface); got != want {
			t.Errorf("ndmBridgeKernelName(%q) = %q, хочу %q", iface, got, want)
		}
	}
	// обе пробы фейлят — ошибка называет оба имени (честная диагностика)
	both := func(string) string { return "ERR(mock-ip): Device does not exist." }
	if _, _, err := readIfaceSubnets(both, "/opt/sbin/ip", "Bridge0"); err == nil ||
		!strings.Contains(err.Error(), "br0") {
		t.Errorf("фейл Bridge0+br0 обязан дать ошибку с kernel-именем: %v", err)
	}
	// не-бридж iface — без фолбэка, ошибка сразу
	if _, _, err := readIfaceSubnets(both, "/opt/sbin/ip", "eth3"); err == nil {
		t.Error("eth3 без фолбэка обязан дать ошибку")
	}
}

// TestResolveTunSegments_MultiSubnet — два v4-CIDR на интерфейсе (PD/алиас)
// обе попадают в матрицу (каскад P2: резолв по слайсам, не первая подсеть).
func TestResolveTunSegments_MultiSubnet(t *testing.T) {
	two := `2: Bridge0: <UP> mtu 1500
    inet 192.168.1.1/24 brd 192.168.1.255 scope global Bridge0
    inet 192.168.9.1/24 brd 192.168.9.255 scope global Bridge0
    inet6 fd72:1a2b:c3d4::1/64 scope global
`
	d := testTunDaemon(t, hotspotRender, two)
	segs, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender))
	if err != nil {
		t.Fatalf("резолв: %v", err)
	}
	if len(segs) != 1 || len(segs[0].CIDR4s) != 2 {
		t.Fatalf("CIDR4s = %v, хочу обе подсети", segs[0].CIDR4s)
	}
	out, err := buildTunSingBoxConfig(testSkeleton(t), segs, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	for _, want := range []string{"192.168.1.0/24", "192.168.9.0/24"} {
		if ruleIndex(v, func(r tunRule) bool {
			return isSegmentRule(r, want)
		}) < 0 {
			t.Errorf("подсеть %s не попала в матрицу", want)
		}
	}
}

// ---- applyGeneratedConfig: подмена конфига + check-гейт (без iptables) ----

func tunApplyDaemon(t *testing.T, bin string) (*Daemon, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := dir + "/config.json"
	b, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон: %v", err)
	}
	if err := os.WriteFile(cfgPath, b, 0644); err != nil {
		t.Fatal(err)
	}
	stubRuleSetDiskFixture(t) // shipped-шаблон несёт роутерные .srs — диск герметичен
	cfg := &model.Config{}
	cfg.Daemon.SingBoxConfig = cfgPath
	cfg.Daemon.SingBoxBin = bin
	d := &Daemon{cfg: cfg, mgr: newProcManager(cfg)}
	return d, cfgPath
}

func TestApplyGeneratedConfig_SwapAndRestart(t *testing.T) {
	d, cfgPath := tunApplyDaemon(t, "/bin/true") // check-проба: exit 0
	var lines []string
	cur, _ := os.ReadFile(cfgPath)
	gen, err := buildTunSingBoxConfig(cur, []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	d.applyGeneratedConfig(gen, func(s string) { lines = append(lines, s) })
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, gen) {
		t.Fatal("конфиг на диске не совпал со сгенерированным — swap не состоялся")
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "пересобран") {
		t.Errorf("хочу громкий лог пересборки: %v", lines)
	}
	if _, err := os.Stat(cfgPath + ".new"); !os.IsNotExist(err) {
		t.Error(".new артефакт остался после подмены")
	}
}

func TestApplyGeneratedConfig_CheckRejects(t *testing.T) {
	d, cfgPath := tunApplyDaemon(t, "/bin/false") // check-проба: exit 1
	var lines []string
	cur, _ := os.ReadFile(cfgPath)
	d.applyGeneratedConfig(cur, func(s string) { lines = append(lines, s) })
	// живой конфиг не тронут; .new убран; отказ громкий
	b, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(b, cur) {
		t.Fatal("check-отказ должен оставить живой конфиг байт-в-байт")
	}
	if _, err := os.Stat(cfgPath + ".new"); !os.IsNotExist(err) {
		t.Error(".new не убран после check-отказа")
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "check отверг") {
		t.Errorf("check-отказ обязан быть громким: %v", lines)
	}
}
