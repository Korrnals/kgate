package daemon

// configgen_test — контент-ассерты генератора sing-box tun-режима (kgate-009,
// ADR-0002 п.2/5/14). sing-box binary в тестах НЕ вызывается: структурные
// ассерты по unmarshal скелетных примеров и маршрутной матрицы.

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// testSkeleton — shipped-шаблон из examples (тот же скелет, что кладёт deploy
// на чистый роутер; подписочный merge отличается только outbounds/final).
func testSkeleton(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("шаблон examples/etc/sing-box/config.json: %v", err)
	}
	return b
}

// tunRule — урезанная view route-правила для структурных ассертов.
type tunRule struct {
	SourceIPCIDR []string `json:"source_ip_cidr"`
	Network      []string `json:"network"`
	RuleSet      []string `json:"rule_set"`
	Outbound     string   `json:"outbound"`
	Action       string   `json:"action"`
	ClashMode    string   `json:"clash_mode"`
	IPIsPrivate  bool     `json:"ip_is_private"`
}

type tunConfigView struct {
	Inbounds []struct {
		Type          string   `json:"type"`
		Tag           string   `json:"tag"`
		Listen        string   `json:"listen"`
		ListenPort    int      `json:"listen_port"`
		InterfaceName string   `json:"interface_name"`
		Inet4Address  []string `json:"inet4_address"`
		Inet6Address  []string `json:"inet6_address"`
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
		CIDR4: "192.168.1.0/24", CIDR6: "fd72:1a2b::/64",
		IPv6: "tunnel", Protocols: "all", Split: "geo", RU: "direct",
	}
}

func rulesWithSource(v tunConfigView, src string) []tunRule {
	var out []tunRule
	for _, r := range v.Route.Rules {
		if len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == src {
			out = append(out, r)
		}
	}
	return out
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
	out, err := buildTunSingBoxConfig(skel, nil)
	if err != nil {
		t.Fatalf("легаси-путь вернул ошибку: %v", err)
	}
	if !bytes.Equal(out, skel) {
		t.Fatalf("легаси-вывод НЕ байт-в-байт: %d vs %d байт", len(out), len(skel))
	}
}

func TestBuildTunConfig_TunSkeleton(t *testing.T) {
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{baseSeg()})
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
				t.Errorf("mtu = %d, хочу %d", in.MTU, tunMTU)
			}
			if len(in.Inet4Address) != 1 || in.Inet4Address[0] != tunInetAddress4 {
				t.Errorf("inet4_address = %v, хочу [%s]", in.Inet4Address, tunInetAddress4)
			}
			if len(in.Inet6Address) != 1 || in.Inet6Address[0] != "fd5a:1f:5401::1/126" {
				t.Errorf("inet6_address = %v, хочу [fd5a:1f:5401::1/126] (ULA ратифицирован)", in.Inet6Address)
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

func TestBuildTunConfig_TCPSegmentNetworkRules(t *testing.T) {
	seg := baseSeg()
	seg.Protocols = model.ProtocolsTCP // split geo, ru direct — дефолт
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg})
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4)
	if len(gr) != 3 {
		t.Fatalf("tcp-сегмент: %d правил с source %s, хочу 3 (geo tcp ×2 + udp direct):\n%s", len(gr), seg.CIDR4, out)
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
	// ru-ось ДО общего category-ru→direct (ADR-0002 п.14)
	matIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 1 && len(r.RuleSet) == 1 && r.RuleSet[0] == geositeRURuleSet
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
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg})
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4)
	if len(gr) != 1 {
		t.Fatalf("ru=tunnel сегмент: %d правил с source %s, хочу 1 (catch-all):\n%s", len(gr), seg.CIDR4, out)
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
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg})
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	gr := rulesWithSource(v, seg.CIDR4)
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
	out, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{seg})
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}
	v := unmarshalGen(t, out)
	devIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == "192.168.1.50/32"
	})
	segIdx := ruleIndex(v, func(r tunRule) bool {
		return len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == seg.CIDR4
	})
	if devIdx < 0 || segIdx < 0 || devIdx > segIdx {
		t.Fatalf("/32 устройства (idx %d) обязано стоять СТРОЖЕ сегментного (idx %d) — выше по порядку", devIdx, segIdx)
	}
	dr := v.Route.Rules[devIdx]
	if dr.Outbound != "hy2-out" || len(dr.Network) != 0 || len(dr.RuleSet) != 0 {
		t.Errorf("ru=tunnel устройство: хочу голый catch-all в tun, получено %+v", dr)
	}
}

func TestBuildTunConfig_IdempotentRebuild(t *testing.T) {
	segs := []tunSegmentInput{baseSeg()}
	gen1, err := buildTunSingBoxConfig(testSkeleton(t), segs)
	if err != nil {
		t.Fatalf("первая генерация: %v", err)
	}
	// пересборка ИЗ сгенерированного (тик за тиком на живом роутере)
	gen2, err := buildTunSingBoxConfig(gen1, segs)
	if err != nil {
		t.Fatalf("перегенерация из сгенерированного: %v", err)
	}
	if !bytes.Equal(gen1, gen2) {
		t.Fatalf("пересборка не идемпотентна:\n--- gen1 ---\n%s\n--- gen2 ---\n%s", gen1, gen2)
	}
}

func TestBuildTunConfig_FailClosed(t *testing.T) {
	if _, err := buildTunSingBoxConfig([]byte("{broken"), []tunSegmentInput{baseSeg()}); err == nil {
		t.Error("битый скелет обязан дать ошибку")
	}
	bad := map[string]any{"route": map[string]any{}}
	b, _ := json.Marshal(bad)
	if _, err := buildTunSingBoxConfig(b, []tunSegmentInput{baseSeg()}); err == nil {
		t.Error("скелет без rule_set обязан дать ошибку (geo-правила не собираются)")
	}
	seg := baseSeg()
	seg.CIDR4 = ""
	b2, _ := json.Marshal(map[string]any{
		"route": map[string]any{"rule_set": []map[string]string{
			{"tag": geositeRURuleSet}, {"tag": geoipRURuleSet},
		}},
	})
	// скелет с ПОЛНЫМ набором rule_set: ошибка обязана прийти именно от
	// пустой подсети, а не от отсутствующего тега
	if _, err := buildTunSingBoxConfig(b2, []tunSegmentInput{seg}); err == nil {
		t.Error("сегмент без v4-подсети обязан дать ошибку (fail-closed)")
	} else if !strings.Contains(err.Error(), "без v4-подсети") {
		t.Errorf("ошибка не называет причину (v4-подсеть): %v", err)
	}
	seg2 := baseSeg()
	seg2.Iface = ""
	if _, err := buildTunSingBoxConfig(b2, []tunSegmentInput{seg2}); err == nil {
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

const ifaceRender = `        interface Bridge0
             type: bridge
          description: "Home"
        ip address: 192.168.1.1/24
      ipv6 address: fd72:1a2b:c3d4::1/64
      ipv6 address: fe80::1/10 (link-local, auto)
`

func testTunDaemon(t *testing.T, hotspot, iface string) *Daemon {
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
		switch cmd {
		case policy.ShowHotspotCmd:
			return hotspot
		case "show interface Bridge0":
			return iface
		default:
			return ""
		}
	}
	return d
}

func TestResolveTunSegments_Seams(t *testing.T) {
	d := testTunDaemon(t, hotspotRender, ifaceRender)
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
	if s.CIDR4 != "192.168.1.0/24" {
		t.Errorf("CIDR4 = %q, хочу сетевую форму 192.168.1.0/24", s.CIDR4)
	}
	if s.CIDR6 != "fd72:1a2b:c3d4::/64" {
		t.Errorf("CIDR6 = %q, хочу fd72:1a2b:c3d4::/64 (link-local fe80::/10 пропускается)", s.CIDR6)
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
	d := testTunDaemon(t, hotspotRender, ifaceRender)
	d.cfg.Policies.SegmentBindings["Home"] = model.SegmentPolicy{Policy: policy.PolicyNoVPN}
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender)); err == nil {
		t.Error("NO-VPN сегмент в tun.segments обязан дать ошибку (ADR-0002 п.14)")
	}
	// подсеть не резолвится
	d = testTunDaemon(t, hotspotRender, "мусор без адресов")
	if _, _, err := d.resolveTunSegments(policy.ParseHotspot(hotspotRender)); err == nil {
		t.Error("сегмент без v4-подсети обязан дать ошибку (fail-closed)")
	}
	// offline-устройство → предупреждение, сегмент собирается
	d = testTunDaemon(t, hotspotRender, ifaceRender)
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

func TestNDMIfaceSubnets_Parse(t *testing.T) {
	d := testTunDaemon(t, "", ifaceRender)
	c4, c6 := d.ndmIfaceSubnets("Bridge0")
	if c4 != "192.168.1.0/24" || c6 != "fd72:1a2b:c3d4::/64" {
		t.Errorf("parse: v4=%q v6=%q", c4, c6)
	}
	d.ndmcFn = func(cmd string) string { return "ERR(pty): no such" }
	if c4, c6 := d.ndmIfaceSubnets("Bridge0"); c4 != "" || c6 != "" {
		t.Errorf("exec-сбой ndmc обязан дать пустой резолв: %q %q", c4, c6)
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
	gen, err := buildTunSingBoxConfig(cur, []tunSegmentInput{baseSeg()})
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
