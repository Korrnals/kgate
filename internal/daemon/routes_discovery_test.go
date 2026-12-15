package daemon

// routes_discovery_test — discovery живого состояния для kill-слоя (b)
// (kgate-014, ADR-0002 п.6b): разбор листинга `ip rule` (марки ndm-политик
// 100–105), union по семействам, WAN-iface из main default route и
// fail-closed контракт killInput (пустой discovery → WARN + честная деградация).

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// ndmRuleListing — реалистичный ландшафт `ip rule show` v4: ndm-политики
// (100–105: hex, hex+mask, decimal, правило без fwmark), мусор за границами
// диапазона, служебные.
const ndmRuleListing = `0:	from all lookup local
90:	from 192.168.50.0/24 lookup 1001
100:	from all fwmark 0x7000000 lookup 1004
101:	from all fwmark 0x7100000/0x7f00000 lookup 1005
102:	from all fwmark 35651584 lookup 1006
103:	from all iif Bridge2 lookup 1007
105:	from all fwmark 0x7000000 lookup 1004
200:	from all fwmark 0xdeadbeef lookup 1999
32766:	from all lookup main
32767:	from all lookup default
`

func TestParseNdmMarks(t *testing.T) {
	marks := parseNdmMarks(ndmRuleListing)
	want := []string{"0x7000000", "0x7100000/0x7f00000", "35651584"}
	if len(marks) != len(want) {
		t.Fatalf("parseNdmMarks = %v, хочу %v", marks, want)
	}
	for i, m := range want {
		if marks[i] != m {
			t.Errorf("parseNdmMarks[%d] = %q, хочу %q", i, marks[i], m)
		}
	}
	// пустой листинг и мусор — пустой набор, не паника
	if got := parseNdmMarks(""); len(got) != 0 {
		t.Errorf("пустой листинг дал %v", got)
	}
	if got := parseNdmMarks("ERR(exit status 1): boom"); len(got) != 0 {
		t.Errorf("ERR-поверхность дала %v", got)
	}
}

// TestMarkTokenOK — charset-барьер: в sh-верб проходит только консервативный
// fwmark-токен (0x-hex / decimal, опционально /mask).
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

// fakeRuleRunner — seam `ip`: v4/v6 листинги и main route по вербу.
type fakeRuleRunner struct {
	rules4, rules6, main string
	verbs                []string
}

func (f *fakeRuleRunner) run(script string) string {
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f.verbs = append(f.verbs, line)
		switch {
		case strings.HasSuffix(line, " rule") && !strings.Contains(line, " -6 "):
			return f.rules4
		case strings.HasSuffix(line, " rule"):
			return f.rules6
		case strings.HasSuffix(line, " route show table main"):
			return f.main
		}
	}
	return ""
}

func TestDiscoverNdmMarks(t *testing.T) {
	f := &fakeRuleRunner{
		rules4: ndmRuleListing,
		rules6: "100:\tfrom all fwmark 0x7000000 lookup 1004\n105:\tfrom all fwmark 0x7200000 lookup 1009\n",
	}
	marks := discoverNdmMarks(f.run, "/opt/sbin/ip")
	// union обоих семейств, dedupe (0x7000000 в обоих), sort
	want := "0x7000000 0x7100000/0x7f00000 0x7200000 35651584"
	if got := strings.Join(marks, " "); got != want {
		t.Fatalf("discoverNdmMarks = [%s], хочу [%s]", got, want)
	}
	// читаются ОБА семейства
	if len(f.verbs) != 2 || !strings.Contains(f.verbs[0], " rule") || !strings.Contains(f.verbs[1], " -6 rule") {
		t.Errorf("discovery прочитало вербы %v — ожидались v4+но-флаг и -6", f.verbs)
	}
}

// TestDiscoverNdmMarks_Degraded — ERR-семейство пропускается, живой листинг
// даёт валидный набор; оба мертвы → пусто (fail-closed, без выдумок).
func TestDiscoverNdmMarks_Degraded(t *testing.T) {
	f := &fakeRuleRunner{rules4: "ERR(exit status 1): boom", rules6: "102:\tfrom all fwmark 0x7300000 lookup 1007\n"}
	if marks := discoverNdmMarks(f.run, "/opt/sbin/ip"); len(marks) != 1 || marks[0] != "0x7300000" {
		t.Errorf("v4 мёртв: discovery = %v, хочу [0x7300000]", marks)
	}
	both := &fakeRuleRunner{rules4: "ERR(1): x", rules6: "ERR(1): y"}
	if marks := discoverNdmMarks(both.run, "/opt/sbin/ip"); len(marks) != 0 {
		t.Errorf("оба семейства мертвы: discovery = %v, хочу пусто", marks)
	}
}

func TestDiscoverWanIface(t *testing.T) {
	cases := []struct {
		name, main, want string
	}{
		{"ethernet", "default via 10.10.0.1 dev eth3\n192.168.1.0/24 dev Bridge0 proto kernel\n", "eth3"},
		{"no-via", "default dev eth3 scope link\n", "eth3"},
		{"pppoe", "default dev ppp0\n10.10.0.1 dev ppp0 proto kernel scope link src 10.10.0.5\n", "ppp0"},
		{"no-default", "192.168.1.0/24 dev Bridge0 proto kernel scope link src 192.168.1.1\n", ""},
		{"err", "ERR(exit status 1): boom", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		f := &fakeRuleRunner{main: tc.main}
		if got := discoverWanIface(f.run, "/opt/sbin/ip"); got != tc.want {
			t.Errorf("%s: discoverWanIface = %q, хочу %q", tc.name, got, tc.want)
		}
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
	bad := &fakeRuleRunner{rules4: "ERR(1): x", rules6: "ERR(1): y", main: ""}
	kill := d.killInput(logs.add, bad.run)
	if kill.Wan != "" || len(kill.Marks) != 0 {
		t.Fatalf("деградация дала kill-вход %+v, хочу пустой", kill)
	}
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("ожидались оба WARN, лог: %v", logs.lines)
	}
	// 2) повтор на том же состоянии — log-once, новых строк нет
	d.killInput(logs.add, bad.run)
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("log-once нарушен, лог: %v", logs.lines)
	}
	// 3) восстановление: марки+WAN доезжают, WARN молчит
	good := &fakeRuleRunner{rules4: ndmRuleListing, rules6: "100:\tfrom all fwmark 0x7000000 lookup 1004\n",
		main: "default via 10.10.0.1 dev eth3\n"}
	kill = d.killInput(logs.add, good.run)
	if kill.Wan != "eth3" || len(kill.Marks) != 3 {
		t.Fatalf("восстановление дало %+v, хочу wan=eth3, 3 марки (union v4+v6 с dedupe)", kill)
	}
	if logs.count("kill-слой(b)") != 2 {
		t.Fatalf("восстановление зашумело лог: %v", logs.lines)
	}
	// 4) рецидив после восстановления — WARN снова (состояние сменилось)
	d.killInput(logs.add, bad.run)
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
	f := &fakeRuleRunner{rules4: "100:\tfrom all fwmark 0x7000000 lookup 1004\n", main: "default dev utkg\n"}
	kill := d.killInput(logs.add, f.run)
	if kill.Wan != tunIfaceName || len(kill.Marks) != 1 {
		t.Fatalf("kill-вход %+v — неожиданный", kill)
	}
	if !logs.has(tunIfaceName + " — REJECT на tun недопустим") {
		t.Errorf("WARN не назвал причину tun: %v", logs.lines)
	}
	// генератор на таком входе REJECT не строит
	script := killswitchScript4(ksSegs(), kill)
	if strings.Contains(script, "--reject-with "+ksRejectHost4) {
		t.Error("kill-REJECT построен с aim=tun")
	}
}
