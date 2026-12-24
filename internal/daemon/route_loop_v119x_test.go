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
	if dst := v.Route.Rules[pin].DestIP; len(dst) != 1 || dst[0] != "192.168.67.178/32" {
		t.Errorf("pin dest_ip = %v", dst)
	}
	if throw < 0 || throw >= catchIdx {
		t.Errorf("throw-правило (utkg-ноги) отсутствует/после catch-all: throw=%d catch=%d", throw, catchIdx)
	} else {
		want := map[string]bool{"10.54.1.0/30": false, "fd5a:1f:5401::/126": false}
		for _, d := range v.Route.Rules[throw].DestIP {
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
	if strings.Join(r.DestIP, " ") != strings.Join(want, " ") {
		t.Errorf("dest_ip = %v, хочу канон+sorted %v", r.DestIP, want)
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

// P1 (поле 24.12: sing-box 1.14.10 не знает route-rule поле dest_ip —
// check отвергал каждый пересбор, apply конфиг-части мёртв): NoDestIP
// обязан дать ЛЕГАСИ-РЕНДЕР «нулевой guard» БАЙТ-В-БАЙТ (ADR-0002 п.17
// golden) — ни dest_ip-правил, ни пинов, ни синтетики, артефакты прошлого
// guarded-рендера сняты; даже кривая декларация не должна мертвить
// легаси-рендер старого ядра (ноль применяется до fail-closed-разбора).
func TestRouteLoopGuard_NoDestIPLegacyGolden(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	base, err := buildTunSingBoxConfigFull(skel, segs, nil, tunMTU, "")
	if err != nil {
		t.Fatal(err)
	}
	guard := tunGuardInput{
		PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"},
		UplinkIface:   "eth3",
		NoDestIP:      true,
	}
	out, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", guard)
	if err != nil {
		t.Fatalf("легаси-рендер старого ядра отказал: %v", err)
	}
	if !bytes.Equal(out, base) {
		t.Errorf("легаси-рендер НЕ байт-в-байт нулевой guard (%d vs %d байт) — контракт ADR-0002 п.17 golden нарушен", len(out), len(base))
	}
	v := unmarshalGen(t, out)
	pin, throw, _ := guardRuleIndexes(v)
	if pin >= 0 || throw >= 0 {
		t.Errorf("guard-артефакты при NoDestIP: pin=%d throw=%d, хочу -1/-1", pin, throw)
	}
	if n := countTag(v, uplinkDirectTag); n != 0 {
		t.Errorf("синтетика при NoDestIP: %d шт", n)
	}
	if got := boundOf(v, "hy2-out"); got != "" {
		t.Errorf("bind пережил NoDestIP: %q (артефакты прошлого guarded-рендера обязаны сниматься)", got)
	}
	// summary легаси-рендера честно кричит pending: приватный литерал в
	// фиде есть, а пин его невозможен (старое ядро) — деградация шумит,
	// не маскируется «off» (форма F1 «пин потребован, но не лег»)
	if s := summarizeTunGuard(out); s != "throw=0 pin=0 iface=none pending=1" {
		t.Errorf("summary легаси-рендера: %q, хочу pending-форму (литерал без пина обязан шуметь)", s)
	}
	for _, r := range v.Route.Rules {
		if len(r.DestIP) > 0 {
			t.Errorf("поле dest_ip в легаси-рендере: правило %+v", r)
		}
	}
	// кривая декларация не мертвит легаси-рендер старого ядра
	out2, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"не-CIDR"}, NoDestIP: true})
	if err != nil {
		t.Errorf("fail-closed-валидация throws пробила легаси-рендер старого ядра: %v", err)
	} else if !bytes.Equal(out2, base) {
		t.Errorf("легаси-рендер с кривой декларацией уехал от golden")
	}
}

// Real-check golden (env-gate KGATE_SINGBOX_BIN, паттерн
// TestGoldenConfig_RealSingBoxCheck): оба рендера против реального движка —
// легаси-рендер обязан проходить check на ЛЮБОМ ядре; guarded-рендер —
// на ядре с dest_ip и ОБЯЗАН отвергаться на старом (воспроизведение
// инцидента 24.12: unknown field «dest_ip», check-reject каждые ~15с).
func TestGoldenConfig_DestIPGate_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	guard := tunGuardInput{
		PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"},
		UplinkIface:   "eth3",
	}
	guarded, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", guard)
	if err != nil {
		t.Fatalf("генерация guarded: %v", err)
	}
	legacyG := guard
	legacyG.NoDestIP = true
	legacy, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", legacyG)
	if err != nil {
		t.Fatalf("генерация легаси: %v", err)
	}
	writeCheck := func(b []byte, name string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return sh(shQuote(bin) + " check -c " + shQuote(path))
	}
	// (1) легаси-рендер: check обязан пропускать на любом ядре (golden)
	if check := writeCheck(legacy, "legacy.json"); strings.HasPrefix(check, "ERR(") {
		t.Fatalf("легаси-рендер отвергнут реальным check: %s", check)
	}
	// (2) guarded-рендер: по версии бинаря — ожидаем pass/reject (инцидент)
	ver := semverToken(sh(shQuote(bin) + " version"))
	supported := destIPSupportedVerdict(ver)
	check := writeCheck(guarded, "guarded.json")
	if supported {
		if strings.HasPrefix(check, "ERR(") {
			t.Fatalf("ядро %s поддерживает dest_ip, но guarded-рендер отвергнут: %s", ver, check)
		}
	} else if !strings.HasPrefix(check, "ERR(") {
		t.Fatalf("ядро %s НЕ поддерживает dest_ip, но guarded-рендер прошёл check — инцидент 24.12 не воспроизводится, гейт слеп", ver)
	}
}

// destIPSupportedVerdict — вердикт порога (sbcaps.go), используется здесь
// без Daemon-состояния: golden-тест различает ожидание pass/reject по
// версии проверяемого бинаря.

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
	// (1) check отверг (класс инцидента 24.12: unknown field)
	dir := t.TempDir()
	d := newDaemon(filepath.Join(dir, "config.json"))
	d.shRunFn = func(string) string { return "ERR(exit status 1): FATAL decode: unknown field \"dest_ip\"" }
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
