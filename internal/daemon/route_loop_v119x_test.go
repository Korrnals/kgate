package daemon

// route_loop_v119x_test — инварианты anti-loop guard'а (нога route-loop
// v1.19.x; петли 866b7a56 + 81a8ce16):
//   - легаси-публичный uplink: рендер байт-в-байт как до ноги (guard инертен);
//   - uplink=RFC1918: bind_interface на ноду + синтетика uplink-direct +
//     pin-правило СТАЛЬШЕ catch-all ip_is_private;
//   - tun-пул/mesh (declared throws + utkg-ноги): throw action:reject
//     раньше catch-all — ре-инжект не доходит до direct;
//   - идемпотентность пересборки (скелет = выход прошлого рендера);
//   - loud-счётчик summarizeTunGuard (off / counts / pending при потере iface).
//
// K6 24.12: guard-формы (pin/throw) рендерятся через ip_cidr + source-маркер
// 0.0.0.0/0 — dest_ip не существует upstream (пробы трёх ядер 24.12 отвергли
// поле), верси-гейт P1/sbcaps снят с пути рендера: полная anti-loop защита
// на ВСЕХ ядрах, легаси-ветки «нулевой guard на старом ядре» больше нет.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/model"
)

// skelWithServer — меняет server outbound'а с тегом tag (мутация фикстуры
// через map: порядок/прочие ключи скелета не трогаются).
func skelWithServer(t *testing.T, skel []byte, tag, server string) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(skel, &cfg); err != nil {
		t.Fatalf("скелет-фикстура не парсится: %v", err)
	}
	obs, _ := cfg["outbounds"].([]any)
	found := false
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if tg, _ := m["tag"].(string); tg == tag {
			m["server"] = server
			found = true
		}
	}
	if !found {
		t.Fatalf("outbound %q в фикстуре нет", tag)
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// skelWithoutCatchAll — скелет без правила ip_is_private (другая среда —
// guard-блок вставлять не перед чем).
func skelWithoutCatchAll(t *testing.T, skel []byte) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(skel, &cfg); err != nil {
		t.Fatal(err)
	}
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	var kept []any
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if p, _ := m["ip_is_private"].(bool); p {
			continue
		}
		kept = append(kept, r)
	}
	route["rules"] = kept
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func guardRuleIndexes(v tunConfigView) (pin, throw, catchIdx int) {
	pin, throw, catchIdx = -1, -1, -1
	for i, r := range v.Route.Rules {
		if catchIdx < 0 && r.IPIsPrivate {
			catchIdx = i
		}
		if len(r.SourceIPCIDR) != 1 || r.SourceIPCIDR[0] != guardAnySource {
			continue
		}
		switch {
		case r.Outbound == uplinkDirectTag && pin < 0:
			pin = i
		case r.Action == "reject" && throw < 0:
			throw = i
		}
	}
	return
}

func countTag(v tunConfigView, tag string) int {
	n := 0
	for _, ob := range v.Outbounds {
		if ob.Tag == tag {
			n++
		}
	}
	return n
}

func boundOf(v tunConfigView, tag string) string {
	for _, ob := range v.Outbounds {
		if ob.Tag == tag {
			return ob.BindInterface
		}
	}
	return ""
}

// Легаси: публичный/hostname uplink, пустая декларация — вывод
// buildTunSingBoxConfigGuarded обязан совпасть с buildTunSingBoxConfigFull
// байт-в-байт даже с непустым iface (hostname — не литерал, пин невестим).
func TestRouteLoopGuard_LegacyPublicInert(t *testing.T) {
	skel := testSkeleton(t)
	segs := []tunSegmentInput{baseSeg()}
	base, err := buildTunSingBoxConfigFull(skel, segs, nil, tunMTU, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, guard := range map[string]tunGuardInput{
		"zero":    {},
		"iface":   {UplinkIface: "eth3"},
		"ifaceIP": {UplinkIface: "eth3", PrivateThrows: nil},
	} {
		out, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", guard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(out, base) {
			t.Errorf("%s: легаси-рендер изменился — guard НЕ инертен для публичного uplink", name)
		}
		if s := summarizeTunGuard(out); s != "off" {
			t.Errorf("%s: хочу off, получил %q", name, s)
		}
	}
}

// uplink=RFC1918 (192.168.67.178, как в карточке 81a8ce16) + живой iface:
// пин ноды, синтетика, правило раньше catch-all, utkg-ноги в throw.
func TestRouteLoopGuard_PrivateUplinkPins(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	out, err := buildTunSingBoxConfigGuarded(skel, []tunSegmentInput{baseSeg()}, nil, tunMTU, "",
		tunGuardInput{UplinkIface: "eth3"})
	if err != nil {
		t.Fatal(err)
	}
	v := unmarshalGen(t, out)
	if got := boundOf(v, "hy2-out"); got != "eth3" {
		t.Errorf("hy2-out bind_interface = %q, хочу eth3 (outer-dial мимо main default)", got)
	}
	if n := countTag(v, uplinkDirectTag); n != 1 {
		t.Errorf("uplink-direct outbound = %d шт, хочу 1", n)
	}
	if got := boundOf(v, uplinkDirectTag); got != "eth3" {
		t.Errorf("uplink-direct bind = %q, хочу eth3", got)
	}
	pin, throw, catchIdx := guardRuleIndexes(v)
	if pin < 0 {
		t.Fatalf("pin-правило нет в рендере:\n%s", out)
	}
	if pin >= catchIdx {
		t.Errorf("pin-правило rules[%d] НЕ раньше catch-all rules[%d] (first match wins — правило мертво)", pin, catchIdx)
	}
	if dst := v.Route.Rules[pin].IPCIDR; len(dst) != 1 || dst[0] != "192.168.67.178/32" {
		t.Errorf("pin ip_cidr = %v", dst)
	}
	if throw < 0 || throw >= catchIdx {
		t.Errorf("throw-правило (utkg-ноги) отсутствует/после catch-all: throw=%d catch=%d", throw, catchIdx)
	} else {
		want := map[string]bool{"10.54.1.0/30": false, "fd5a:1f:5401::/126": false}
		for _, d := range v.Route.Rules[throw].IPCIDR {
			if _, ok := want[d]; ok {
				want[d] = true
			}
		}
		for c, ok := range want {
			if !ok {
				t.Errorf("собственная utkg-нога %s не в throw-наборе (self-loop hairpin)", c)
			}
		}
	}
	if s := summarizeTunGuard(out); s != "throw=2 pin=1 iface=eth3" {
		t.Errorf("loud-счётчик = %q, хочу throw=2 pin=1 iface=eth3", s)
	}
}

// mesh/tun-пулы провайдера из карточки 866b7a56: декларация throws →
// reject-правило раньше catch-all, пулы НЕ уезжают ни в direct, ни в tun.
func TestRouteLoopGuard_MeshPoolsNotReinjected(t *testing.T) {
	skel := testSkeleton(t)
	out, err := buildTunSingBoxConfigGuarded(skel, []tunSegmentInput{baseSeg()}, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	v := unmarshalGen(t, out)
	pin, throw, catchIdx := guardRuleIndexes(v)
	if pin >= 0 {
		t.Errorf("pin-правило без private-uplink не должно рендериться")
	}
	if throw < 0 || throw >= catchIdx {
		t.Fatalf("throw-правило нет/после catch-all: throw=%d catch=%d", throw, catchIdx)
	}
	r := v.Route.Rules[throw]
	if r.Action != "reject" || r.Outbound != "" {
		t.Errorf("форма throw-правила: action=%q outbound=%q, хочу terminal reject без outbound", r.Action, r.Outbound)
	}
	want := []string{"10.1.10.0/24", "10.54.1.0/30", "192.168.4.0/24", "fd5a:1f:5401::/126"}
	if strings.Join(r.IPCIDR, " ") != strings.Join(want, " ") {
		t.Errorf("ip_cidr = %v, хочу канон+sorted %v", r.IPCIDR, want)
	}
	// матрица цела: relay-гранула (geo-оси = geosite+geoip пара) не тронута
	base, err := buildTunSingBoxConfig(testSkeleton(t), []tunSegmentInput{baseSeg()}, tunMTU)
	if err != nil {
		t.Fatal(err)
	}
	if n, n0 := len(rulesWithSource(v, relayLoopbackCIDR)), len(rulesWithSource(unmarshalGen(t, base), relayLoopbackCIDR)); n != n0 {
		t.Errorf("relay-гранул %d, в baseline без guard %d — матрица сдвинулась", n, n0)
	}
	if s := summarizeTunGuard(out); s != "throw=4 pin=n/a iface=none" {
		t.Errorf("loud-счётчик = %q, хочу честную форму pin=n/a (литералов нет — pin неприменим)", s)
	}
}

// Идемпотентность: скелет = выход прошлого рендера → байт-в-байт тот же
// выход; ни дублей синтетики, ни накопления guard-правил.
func TestRouteLoopGuard_Idempotent(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	guard := tunGuardInput{PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"}, UplinkIface: "eth3"}
	segs := []tunSegmentInput{baseSeg()}
	r1, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", guard)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := buildTunSingBoxConfigGuarded(r1, segs, nil, tunMTU, "", guard)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r1, r2) {
		t.Errorf("пересборка по собственному выходу НЕ байт-в-байт (%d vs %d байт)", len(r1), len(r2))
	}
	v := unmarshalGen(t, r2)
	if n := countTag(v, uplinkDirectTag); n != 1 {
		t.Errorf("дубль uplink-direct: %d", n)
	}
	pin, throw, catch := 0, 0, 0
	for _, r := range v.Route.Rules {
		if len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == guardAnySource {
			if r.Outbound == uplinkDirectTag {
				pin++
			}
			if r.Action == "reject" {
				throw++
			}
		}
		if r.IPIsPrivate {
			catch++
		}
	}
	if pin != 1 || throw != 1 || catch != 1 {
		t.Errorf("после пересборки: pin=%d throw=%d catch=%d, хочу 1/1/1", pin, throw, catch)
	}
}

// Потеря iface: bind/синтетика/pin-правило СНИМАЮТСЯ (устаревший bind к
// мёртвому iface хуже отсутствия пина), throw-нога по декларации живёт,
// pending-счётчик горит громко.
func TestRouteLoopGuard_IfaceLossStripsAndShouts(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	r1, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", tunGuardInput{UplinkIface: "eth3"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := buildTunSingBoxConfigGuarded(r1, segs, nil, tunMTU, "", tunGuardInput{})
	if err != nil {
		t.Fatal(err)
	}
	v := unmarshalGen(t, r2)
	if got := boundOf(v, "hy2-out"); got != "" {
		t.Errorf("hy2-out сохранил bind %q при потере iface", got)
	}
	if n := countTag(v, uplinkDirectTag); n != 0 {
		t.Errorf("uplink-direct не снят: %d шт", n)
	}
	pin, throw, _ := guardRuleIndexes(v)
	if pin >= 0 || throw >= 0 {
		t.Errorf("guard-правила не сняты: pin=%d throw=%d", pin, throw)
	}
	if s := summarizeTunGuard(r2); s != "throw=0 pin=0 iface=none pending=1" {
		t.Errorf("хочу pending-вербу, получил %q", s)
	}
}

// Нет catch-all в скелете — перекрывать нечего: bind ноды ставится
// (outer-dial чинится независимо), синтетика/правила НЕ заводятся.
func TestRouteLoopGuard_NoCatchAllNoSynth(t *testing.T) {
	skel := skelWithoutCatchAll(t, skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178"))
	out, err := buildTunSingBoxConfigGuarded(skel, []tunSegmentInput{baseSeg()}, nil, tunMTU, "",
		tunGuardInput{UplinkIface: "eth3", PrivateThrows: []string{"192.168.4.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	v := unmarshalGen(t, out)
	if got := boundOf(v, "hy2-out"); got != "eth3" {
		t.Errorf("bind ноды должен пережить отсутствие catch-all: %q", got)
	}
	if n := countTag(v, uplinkDirectTag); n != 0 {
		t.Errorf("синтетика без цели не заводится: %d шт", n)
	}
	pin, throw, _ := guardRuleIndexes(v)
	if pin >= 0 || throw >= 0 {
		t.Errorf("guard-правил без catch-all быть не должно: pin=%d throw=%d", pin, throw)
	}
}

// Коллизия declared-пула с подсетью сегмента — fail-closed до записи.
func TestRouteLoopGuard_ThrowSegmentCollisionFailClosed(t *testing.T) {
	_, err := buildTunSingBoxConfigGuarded(testSkeleton(t), []tunSegmentInput{baseSeg()}, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"192.168.1.0/24"}})
	if err == nil || !strings.Contains(err.Error(), "пересекается") {
		t.Fatalf("хочу fail-closed на коллизию с сегментом, получил %v", err)
	}
}

// K6 (поле 24.12: dest_ip не существует upstream — пробы трёх ядер
// отвергли поле; верси-гейт P1/sbcaps снят): guard-формы рендерятся
// ВСЕГДА назначением через ip_cidr + source-маркер 0.0.0.0/0 — ни одного
// dest_ip-ключа в рендере, точный набор ключей обеих форм; «нулевой
// guard на старом ядре» (легаси-ветка P1, ADR-0002 п.17 golden) больше
// не существует — на всех ядрах один guarded-рендер.
func TestRouteLoopGuard_GuardFormsIPCIDR(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	out, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "",
		tunGuardInput{
			PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"},
			UplinkIface:   "eth3",
		})
	if err != nil {
		t.Fatal(err)
	}
	// несуществующее поле не эмитится ни под каким видом
	if strings.Contains(string(out), `"dest_ip"`) {
		t.Fatalf("guarded-рендер несёт dest_ip (поле не существует upstream):\n%s", out)
	}
	v := unmarshalGen(t, out)
	pin, throw, catchIdx := guardRuleIndexes(v)
	if pin < 0 || throw < 0 || pin >= catchIdx || throw >= catchIdx {
		t.Fatalf("guard-формы не встали перед catch-all: pin=%d throw=%d catch=%d", pin, throw, catchIdx)
	}
	// точная форма pin-правила: source-маркер + ip_cidr + outbound
	if got := v.Route.Rules[pin]; got.SourceIPCIDR == nil || len(got.IPCIDR) != 1 || got.Outbound != uplinkDirectTag || got.Action != "" {
		t.Errorf("pin-форма уехала: %+v", got)
	}
	if len(v.Route.Rules[throw].IPCIDR) != 4 {
		t.Errorf("throw-форма: ip_cidr %v, хочу 4 пула", v.Route.Rules[throw].IPCIDR)
	}
	// ключи обеих форм — ровно контракт (лишних полей нет)
	for _, i := range []int{pin, throw} {
		m := rawRuleMap(t, out, i)
		for k := range m {
			switch k {
			case "source_ip_cidr", "ip_cidr", "outbound", "action":
			default:
				t.Errorf("правило %d несёт посторонний ключ %q (%v)", i, k, m)
			}
		}
		if _, ok := m["ip_cidr"]; !ok {
			t.Errorf("правило %d без ip_cidr — K6-форма сломана: %v", i, m)
		}
	}
	if s := summarizeTunGuard(out); s != "throw=4 pin=1 iface=eth3" {
		t.Errorf("loud-счётчик = %q, хочу throw=4 pin=1 iface=eth3", s)
	}
}

// rawRuleMap — правило i отрендеренного конфига как сырая map (проверка
// точного набора ключей без view-фильтра).
func rawRuleMap(t *testing.T, gen []byte, i int) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(gen, &cfg); err != nil {
		t.Fatalf("рендер не парсится: %v", err)
	}
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	if i >= len(rules) {
		t.Fatalf("правила %d нет в рендере (%d шт)", i, len(rules))
	}
	m, _ := rules[i].(map[string]any)
	if m == nil {
		t.Fatalf("правило %d не объект", i)
	}
	return m
}

// Real-check golden (env-gate KGATE_SINGBOX_BIN, паттерн
// TestGoldenConfig_RealSingBoxCheck): K6 24.12 — guarded-рендер
// (ip_cidr-форма, полная anti-loop защита) ОБЯЗАН проходить check на
// ЛЮБОМ ядре: dest_ip не существует upstream (пробы 24.12 отвергли поле
// на 1.14.10/1.14.11/1.15.0-beta.6), ip_cidr+source форма field-verified
// на всех трёх (1.14.10 — прецедент real-check К4). Тест гоняется
// против каждого бинаря из матрицы (KGATE_SINGBOX_BIN).
func TestGoldenConfig_GuardIPCIDR_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	guarded, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "",
		tunGuardInput{
			PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"},
			UplinkIface:   "eth3",
		})
	if err != nil {
		t.Fatalf("генерация guarded: %v", err)
	}
	if strings.Contains(string(guarded), `"dest_ip"`) {
		t.Fatalf("guarded-рендер несёт несуществующее поле dest_ip:\n%s", guarded)
	}
	// форма (K6-д): ip_cidr+source (guardAnySource) — pin и throw перед catch-all
	v := unmarshalGen(t, guarded)
	pin, throw, catchIdx := guardRuleIndexes(v)
	if pin < 0 || throw < 0 || pin >= catchIdx || throw >= catchIdx {
		t.Fatalf("guard-формы не встали перед catch-all: pin=%d throw=%d catch=%d", pin, throw, catchIdx)
	}
	path := filepath.Join(t.TempDir(), "guarded-ipcidr.json")
	if err := os.WriteFile(path, guarded, 0600); err != nil {
		t.Fatal(err)
	}
	if check := sh(shQuote(bin) + " check -c " + shQuote(path)); strings.HasPrefix(check, "ERR(") {
		t.Fatalf("guarded-рендер (ip_cidr) отвергнут реальным check (ядро %s): %s", semverToken(sh(shQuote(bin)+" version")), check)
	}
}

// Кривая форма, дожившая до рендера (мимо Validate) — тоже fail-closed.
func TestRouteLoopGuard_BadCIDRFailClosed(t *testing.T) {
	_, err := buildTunSingBoxConfigGuarded(testSkeleton(t), []tunSegmentInput{baseSeg()}, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"192.168.4.0"}})
	if err == nil || !strings.Contains(err.Error(), "не CIDR") {
		t.Fatalf("хочу fail-closed на кривую форму, получил %v", err)
	}
}

func TestSummarizeTunGuard_OffOnGarbage(t *testing.T) {
	if s := summarizeTunGuard([]byte("{не json")); s != "off" {
		t.Errorf("битый вход: %q, хочу off", s)
	}
}

// F1 (карточка bc5e68c3): формулировка обязана различать причины pin=0 —
// «нечего pinить» (pin=n/a, честное состояние) vs «пин потребован, но не
// лег» (pending-форма, деградация).
func TestSummarizeTunGuard_PinCauseForms(t *testing.T) {
	segs := []tunSegmentInput{baseSeg()}
	// (1) нет приватных литералов, throws по декларации → pin=n/a
	out, err := buildTunSingBoxConfigGuarded(testSkeleton(t), segs, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"192.168.4.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if s := summarizeTunGuard(out); s != "throw=3 pin=n/a iface=none" {
		t.Errorf("без литералов: %q, хочу throw=3 pin=n/a iface=none (пул + 2 utkg-ноги)", s)
	}
	// (2) литерал есть, iface не разрешён → pending-форма (pin=0 не n/a)
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	out2, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", tunGuardInput{})
	if err != nil {
		t.Fatal(err)
	}
	if s := summarizeTunGuard(out2); s != "throw=0 pin=0 iface=none pending=1" {
		t.Errorf("литерал без iface: %q, хочу pending-форму", s)
	}
	// (3) литерал + живой iface → pin лег, числовая форма
	out3, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "",
		tunGuardInput{UplinkIface: "eth3"})
	if err != nil {
		t.Fatal(err)
	}
	if s := summarizeTunGuard(out3); s != "throw=2 pin=1 iface=eth3" {
		t.Errorf("литерал + iface: %q, хочу throw=2 pin=1 iface=eth3", s)
	}
}

// F1 (карточка bc5e68c3): apply-отказ — причина «нечем применить» — обязан
// гореть в route_guard маркером apply=*, а не молча-старым счётчиком
// рендера. Три класса отказа: write / check / swap.
func TestApplyGeneratedConfig_StoresApplyCause(t *testing.T) {
	gen := []byte("{\"outbounds\":[],\"route\":{\"rules\":[]}}\n")
	want := summarizeTunGuard(gen) // «off» — счётчик рендера как база маркера

	newDaemon := func(configPath string) *Daemon {
		d := &Daemon{cfg: &model.Config{}}
		d.cfg.Daemon.SingBoxConfig = configPath
		d.cfg.Daemon.SingBoxBin = "/opt/sbin/sing-box"
		return d
	}
	// (1) check отверг (класс инцидента 24.12: unknown field; K6 — класс
	// остался, поле в примере актуальное — dest_ip больше не эмитится)
	dir := t.TempDir()
	d := newDaemon(filepath.Join(dir, "config.json"))
	d.shRunFn = func(string) string { return "ERR(exit status 1): FATAL decode: unknown field \"ip_cidr\"" }
	d.applyGeneratedConfig(gen, func(string) {})
	if got := d.routeGuardStatus(); got != want+" apply=check-rejected" {
		t.Errorf("check-reject: %q, хочу %q", got, want+" apply=check-rejected")
	}
	// (2) запись не удалась
	d2 := newDaemon(filepath.Join(dir, "no-such-dir", "config.json"))
	d2.shRunFn = func(string) string { return "ok" }
	d2.applyGeneratedConfig(gen, func(string) {})
	if got := d2.routeGuardStatus(); got != want+" apply=write-failed" {
		t.Errorf("write-fail: %q, хочу %q", got, want+" apply=write-failed")
	}
	// (3) подмена не удалась (цель rename — каталог: write .new проходит,
	// swap падает)
	dirPath := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(dirPath, 0700); err != nil {
		t.Fatal(err)
	}
	d3 := newDaemon(dirPath)
	d3.shRunFn = func(string) string { return "ok" }
	d3.applyGeneratedConfig(gen, func(string) {})
	if got := d3.routeGuardStatus(); got != want+" apply=swap-failed" {
		t.Errorf("swap-fail: %q, хочу %q", got, want+" apply=swap-failed")
	}
}

// Status.RouteGuard: до первого рендера — честный «off», после Store —
// summary последнего рендера как есть (nil-safe atomic, без блокировок).
func TestRouteGuardStatus_DefaultOffRenders(t *testing.T) {
	var d Daemon
	if got := d.routeGuardStatus(); got != "off" {
		t.Errorf("до тика: %q, хочу off", got)
	}
	d.routeGuard.Store("throw=4 pin=1 iface=eth3")
	if got := d.routeGuardStatus(); got != "throw=4 pin=1 iface=eth3" {
		t.Errorf("status = %q", got)
	}
}
