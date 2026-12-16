package daemon

// routes_discovery_test — discovery живого состояния для kill-слоя (b)
// (kgate-014 → kgate-017): разбор живого rule-листинга через netlink-структуры
// (марки ndm-политик 100–105), union по семействам, WAN-iface из main default
// route и fail-closed контракт killInput (пустой discovery → WARN + честная
// деградация). Фейки дают netlink.Rule/Route — те же структуры, что декодирует
// прод-discovery (netlinkDiscovery).

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"kgate/internal/model"
)

// testCIDR — CIDR для фейк-маршрутов (Dst default-маршрута — nil; непустой Dst
// — «не default»).
func testCIDR(cidr string) *net.IPNet {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return ipnet
}

// fakeDisc — фейк-дискавери: правила семейств + main-таблица + имена линков.
type fakeDisc struct {
	r4, r6     []netlink.Rule
	err4, err6 error
	main       []netlink.Route
	mainErr    error
	names      map[int]string
}

func (f *fakeDisc) discovery() routeDiscovery {
	return routeDiscovery{
		rules: func(fam routeFamily) ([]netlink.Rule, error) {
			if fam == famV6 {
				return f.r6, f.err6
			}
			return f.r4, f.err4
		},
		main: func() ([]netlink.Route, error) { return f.main, f.mainErr },
		name: func(index int) string { return f.names[index] },
	}
}

// TestDiscoverNdmMarks_FieldFact — поле-факт 16.12 (Ultra, kgate-017):
// ndm-политики держат fwmark 0xffffaaa/0xffffaab/0xffffaac → таблицы
// 4096/4098/4100; discovery читает марки из структурных полей (hex-рендер),
// диапазон 100–105, без-fwmark и вне диапазона не дают марок.
func TestDiscoverNdmMarks_FieldFact(t *testing.T) {
	mask := uint32(0x7f00000)
	d := &fakeDisc{
		r4: []netlink.Rule{
			{Priority: 100, Mark: 0xffffaaa, Table: 4096},
			{Priority: 101, Mark: 0xffffaab, Table: 4098},
			{Priority: 102, Mark: 0xffffaac, Table: 4100},
			{Priority: 103, Table: 1007},                   // без fwmark — не даёт марки
			{Priority: 200, Mark: 0xdeadbeef, Table: 1999}, // вне 100–105
			{Priority: 0, Table: 0},                        // служебное
		},
		r6: []netlink.Rule{
			{Priority: 100, Mark: 0xffffaaa, Table: 4096},              // дубликат v4 — dedupe
			{Priority: 101, Mark: 0x7100000, Mask: &mask, Table: 1005}, // hex+mask несётся целиком
		},
	}
	marks := discoverNdmMarks(d.discovery())
	want := "0x7100000/0x7f00000 0xffffaaa 0xffffaab 0xffffaac"
	if got := strings.Join(marks, " "); got != want {
		t.Fatalf("discoverNdmMarks = [%s], хочу [%s] (union v4+v6, dedupe, sort, hex-рендер поля)", got, want)
	}
}

// TestDiscoverNdmMarks_Degraded — ERR-семейство пропускается, живой листинг
// даёт валидный набор; оба мертвы → пусто (fail-closed, без выдумок).
func TestDiscoverNdmMarks_Degraded(t *testing.T) {
	d := &fakeDisc{
		err4: errors.New("netlink: no such process"),
		r6:   []netlink.Rule{{Priority: 102, Mark: 0x7300000, Table: 1007}},
	}
	if marks := discoverNdmMarks(d.discovery()); len(marks) != 1 || marks[0] != "0x7300000" {
		t.Errorf("v4 мёртв: discovery = %v, хочу [0x7300000]", marks)
	}
	both := &fakeDisc{err4: errors.New("x"), err6: errors.New("y")}
	if marks := discoverNdmMarks(both.discovery()); len(marks) != 0 {
		t.Errorf("оба семейства мертвы: discovery = %v, хочу пусто", marks)
	}
}

// TestMarkTokenOK — charset-барьер: в sh-верб iptables проходит только
// консервативный fwmark-токен (0x-hex / decimal, опционально /mask).
func TestMarkTokenOK(t *testing.T) {
	for _, ok := range []string{"0x7000000", "0X7F", "35651584", "0x7100000/0x7f00000", "100/255"} {
		if !markTokenOK(ok) {
			t.Errorf("markTokenOK(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "0x", "deadbeef", "0x70;00", "0x7`", "/32", "0x70/0x", "0x70 00", "mark", "0x70 00/32"} {
		if markTokenOK(bad) {
			t.Errorf("markTokenOK(%q) = true — дыра в charset-барьере", bad)
		}
	}
}

func TestDiscoverWanIface(t *testing.T) {
	cases := []struct {
		name  string
		main  []netlink.Route
		names map[int]string
		want  string
	}{
		{"ethernet", []netlink.Route{{LinkIndex: 5, Dst: nil}}, map[int]string{5: "eth3"}, "eth3"},
		{"pppoe", []netlink.Route{{LinkIndex: 9, Dst: nil}}, map[int]string{9: "ppp0"}, "ppp0"},
		{"subnet-first", []netlink.Route{
			{LinkIndex: 2, Dst: testCIDR("192.168.1.0/24")}, // не default
			{LinkIndex: 5, Dst: nil},
		}, map[int]string{5: "eth3"}, "eth3"},
		{"no-default", []netlink.Route{
			{LinkIndex: 2, Dst: testCIDR("192.168.1.0/24")},
		}, map[int]string{2: "Bridge0"}, ""},
		{"no-name", []netlink.Route{{LinkIndex: 77, Dst: nil}}, nil, ""},
	}
	for _, tc := range cases {
		d := &fakeDisc{main: tc.main, names: tc.names}
		if got := discoverWanIface(d.discovery()); got != tc.want {
			t.Errorf("%s: discoverWanIface = %q, хочу %q", tc.name, got, tc.want)
		}
	}
	// нечитаемая main — fail-closed ""
	d := &fakeDisc{mainErr: errors.New("netlink: refused")}
	if got := discoverWanIface(d.discovery()); got != "" {
		t.Errorf("mainErr: discoverWanIface = %q, хочу \"\"", got)
	}
}

// TestNetlinkRuleFromLive — строгая реконструкция del-правила из канонического
// хвоста (фолбэк без payload-идентичности): from/to/fwmark+mask/lookup.
func TestNetlinkRuleFromLive(t *testing.T) {
	l := liveRule{fam: famV4, pref: 7900, tail: "from 192.168.1.0/24 to 192.168.1.0/24 lookup main"}
	nr, err := netlinkRuleFromLive(l)
	if err != nil {
		t.Fatalf("netlinkRuleFromLive: %v", err)
	}
	if nr.Priority != 7900 || nr.Table != 254 || nr.Src == nil || nr.Dst == nil {
		t.Errorf("реконструкция %+v — не то", nr)
	}
	mask := uint32(0x7f00000)
	nr, err = netlinkRuleFromLive(liveRule{fam: famV6, pref: 100, tail: fmt.Sprintf("from all fwmark 0x%x/0x%x lookup 1005", 0x7100000, mask)})
	if err != nil {
		t.Fatalf("netlinkRuleFromLive(mask): %v", err)
	}
	if nr.Mark != 0x7100000 || nr.Mask == nil || *nr.Mask != mask || nr.Table != 1005 {
		t.Errorf("реконструкция fwmark/mask %+v — не то", nr)
	}
	// неизвестный селектор — отказ (del не строится, тик повторит)
	if _, err := netlinkRuleFromLive(liveRule{fam: famV4, pref: 7900, tail: "from all garbage selector"}); err == nil {
		t.Error("неизвестный селектор обязан отказывать реконструкцию")
	}
}

// TestKillInput_FailClosedWarn — контракт fail-closed killInput (kgate-014):
// пустой discovery → оба WARN, log-once per состояние; восстановление
// молчит и снимает warn-состояние; рецидив шумит снова. С валидным
// discovery — марки и WAN доезжают до ksKill без WARN.
func TestKillInput_FailClosedWarn(t *testing.T) {
	logs := &logcap{}
	d := &Daemon{cfg: &model.Config{}} // ksKillWarned лениво инициализируется

	// 1) оба источника мертвы: WARN ×2, пустой kill-вход
	bad := &fakeDisc{err4: errors.New("x"), err6: errors.New("y")}
	kill := d.killInput(logs.add, bad.discovery())
	if kill.Wan != "" || len(kill.Marks) != 0 {
		t.Fatalf("деградация дала kill-вход %+v, хочу пустой", kill)
	}
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("ожидались оба WARN, лог: %v", logs.lines)
	}
	// 2) повтор на том же состоянии — log-once, новых строк нет
	d.killInput(logs.add, bad.discovery())
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("log-once нарушен, лог: %v", logs.lines)
	}
	// 3) восстановление: марки+WAN доезжают, WARN молчит
	good := &fakeDisc{
		r4:    []netlink.Rule{{Priority: 100, Mark: 0x7000000, Table: 1004}},
		r6:    []netlink.Rule{{Priority: 105, Mark: 0x7200000, Table: 1009}},
		main:  []netlink.Route{{LinkIndex: 5, Dst: nil}},
		names: map[int]string{5: "eth3"},
	}
	kill = d.killInput(logs.add, good.discovery())
	if kill.Wan != "eth3" || len(kill.Marks) != 2 {
		t.Fatalf("восстановление дало %+v, хочу wan=eth3, 2 марки (union v4+v6 с dedupe)", kill)
	}
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("восстановление зашумело лог: %v", logs.lines)
	}
	// 4) рецидив после восстановления — WARN снова (состояние сменилось)
	d.killInput(logs.add, bad.discovery())
	if logs.count("kill-слой(b)") != 4 {
		t.Fatalf("рецидив не залогирован, лог: %v", logs.lines)
	}
	// содержательный WARN по маркам: fail-closed формулировка
	if !logs.has("ndm-fwmark не обнаружены") || !logs.has("исключение пустое") {
		t.Errorf("WARN по маркам не содержит контракт fail-closed: %v", logs.lines)
	}
}

// TestKillInput_WanIsTun — discovery вернул tun-интерфейс как WAN: WARN с
// внятной причиной, kill-вход без Wan (генератор не построит aim-верб).
func TestKillInput_WanIsTun(t *testing.T) {
	logs := &logcap{}
	d := &Daemon{cfg: &model.Config{}}
	d.cfg.Tun.KillSwitch = model.KillSwitchStrict
	disc := &fakeDisc{
		r4:    []netlink.Rule{{Priority: 100, Mark: 0x7000000, Table: 1004}},
		main:  []netlink.Route{{LinkIndex: 7, Dst: nil}},
		names: map[int]string{7: tunIface},
	}
	kill := d.killInput(logs.add, disc.discovery())
	if kill.Wan != tunIfaceName || len(kill.Marks) != 1 {
		t.Fatalf("kill-вход %+v — неожиданный", kill)
	}
	if !logs.has(tunIfaceName + " — REJECT на tun недопустим") {
		t.Errorf("WARN не назвал причину tun: %v", logs.lines)
	}
	// генератор на таком входе REJECT не строит
	script := killswitchScript4(ksSegs(), kill, true)
	if strings.Contains(script, "--reject-with "+ksRejectHost4) {
		t.Error("kill-REJECT построен с aim=tun")
	}
}
