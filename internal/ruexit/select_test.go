package ruexit

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kgate/internal/subscribe"
)

func TestSelectInterface_ProbeNotHardcodedWAN(t *testing.T) {
	names := []string{"eth3", "ppp0", "utkg", "wg0", "lo"}
	probe := func(n string) bool { return n == "ppp0" }
	got, err := SelectInterface(names, probe, "")
	if err != nil {
		t.Fatal(err)
	}
	if got != "ppp0" {
		t.Fatalf("got %q, want ppp0 (eth3 мёртв — не хардкод WAN)", got)
	}
	if IsVPNInterface("eth3") || IsVPNInterface("ppp0") {
		t.Fatal("eth3/ppp не VPN: их судит проба")
	}
	if !IsVPNInterface("utkg") || !IsVPNInterface("wg0") {
		t.Fatal("utkg и wg — не direct-исход")
	}
}

func TestSelectInterface_StickyThenRebind(t *testing.T) {
	names := []string{"ppp0", "usb0"}
	probe := func(n string) bool { return n == "ppp0" || n == "usb0" }
	got, err := SelectInterface(names, probe, "ppp0")
	if err != nil || got != "ppp0" {
		t.Fatalf("sticky: %q %v", got, err)
	}
	probe = func(n string) bool { return n == "usb0" }
	got, err = SelectInterface(names, probe, "ppp0")
	if err != nil || got != "usb0" {
		t.Fatalf("rebind: %q %v", got, err)
	}
}

func TestSelectInterface_NoneIsError(t *testing.T) {
	_, err := SelectInterface([]string{"eth3", "ppp0", "utkg"}, func(string) bool { return false }, "")
	if err == nil || !strings.Contains(err.Error(), "живого не-VPN интерфейса нет") {
		t.Fatalf("want honest fail, got %v", err)
	}
}

func TestPathHealthy_SingleTCPIsNotHealth(t *testing.T) {
	// Поле 2026-12-21 11:57 UTC: 10 TCP-успехов к 77.88.55.242 при мёртвых сайтах.
	if PathHealthy(map[string]bool{"ya.ru": true}) {
		t.Fatal("один TCP не здоровье")
	}
	if PathHealthy(map[string]bool{"ya.ru": true, "lenta.ru": false}) {
		t.Fatal("набор с мёртвым сайтом не здоровье")
	}
	if !PathHealthy(map[string]bool{"ya.ru": true, "lenta.ru": true}) {
		t.Fatal("оба зелёные — путь жив")
	}
}

func TestEnable_RefusesWithoutURI(t *testing.T) {
	st := State{}
	_, _, err := Apply(st, "on", "auto", "", nil)
	if err == nil || err.Error() != AccountMissing {
		t.Fatalf("want %q, got %v", AccountMissing, err)
	}
	if st.Enabled {
		t.Fatal("отказ не должен включать режим")
	}
}

func TestEnable_DoesNotFallBackToNL(t *testing.T) {
	_, res, err := Apply(State{}, "on", NodeCloud, "", func(Front) bool { return true })
	if err == nil {
		t.Fatalf("без учётки не включаем, result=%+v", res)
	}
	if strings.Contains(err.Error(), "sub-proxy") || strings.Contains(strings.ToLower(err.Error()), "nl") {
		t.Fatal("отказ не должен предлагать NL")
	}
}

func TestAuto_SkipsDeadAndBegetDown(t *testing.T) {
	fronts := []Front{
		{Name: NodeBeget, Address: BegetAddr, Port: 443, CDNHY2: "down", Note: BegetNote},
		{Name: NodeCloud, Address: CloudAddr, Port: 443},
		{Name: "legacy-beget", Address: DeadBegetIP, Port: 443},
	}
	// beget прямой TCP «жив», но cdn hy2 down — auto его не берёт.
	probe := func(f Front) bool { return f.Name == NodeBeget || f.Name == NodeCloud }
	got, err := SelectNode(fronts, NodeAuto, "", probe)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != NodeCloud || got.Address == DeadBegetIP || got.Address == BegetAddr {
		t.Fatalf("auto выбрал %q %s", got.Name, got.Address)
	}
	// sticky cloud.ru держится, даже если beget вдруг стал eligible — нет, beget не eligible.
	got, err = SelectNode(fronts, NodeAuto, NodeCloud, probe)
	if err != nil || got.Name != NodeCloud {
		t.Fatalf("sticky: %+v %v", got, err)
	}
	// оба мёртвые — ошибка, не beget.
	_, err = SelectNode(fronts, NodeAuto, "", func(Front) bool { return false })
	if err == nil || !strings.Contains(err.Error(), "нет здорового узла") {
		t.Fatalf("want no healthy, got %v", err)
	}
}

func TestAuto_DoesNotMidFlowSwitch(t *testing.T) {
	fronts := DefaultFronts()
	// cloud.ru жив. sticky cloud.ru не прыгает.
	probe := func(f Front) bool { return f.Name == NodeCloud }
	got, err := SelectNode(fronts, NodeAuto, NodeCloud, probe)
	if err != nil || got.Name != NodeCloud {
		t.Fatalf("%+v %v", got, err)
	}
	calls := 0
	probe = func(f Front) bool {
		calls++
		return f.Name == NodeCloud
	}
	_, _ = SelectNode(fronts, NodeAuto, NodeCloud, probe)
	// sticky жив — другие узлы не пробуются (нет mid-flow выбора).
	if calls != 1 {
		t.Fatalf("sticky probe calls = %d, want 1", calls)
	}
}

func TestRewrite_KeepsAccountHidesItFromError(t *testing.T) {
	const secret = "hysteria2://acct:not-a-secret@cdn.example:443/?sni=ru.example"
	out, err := RewriteServer(secret, CloudAddr, 443)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "not-a-secret") || !strings.Contains(out, CloudAddr) {
		t.Fatal("учётка должна сохраниться, хост — смениться")
	}
	if strings.Contains(out, "cdn.example") {
		t.Fatal("хост CDN не должен остаться при явном фронте")
	}
	_, err = RewriteServer("", CloudAddr, 443)
	if err == nil || strings.Contains(err.Error(), "not-a-secret") || err.Error() != AccountMissing {
		t.Fatalf("отказ без эха секрета: %v", err)
	}
}

func TestApplyOn_WritesFrontNotNL(t *testing.T) {
	st, res, err := Apply(State{}, "on", NodeAuto, "hysteria2://acct:pw@cdn.example:443/", func(f Front) bool {
		return f.Name == NodeCloud
	})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || st.Sticky != NodeCloud || res.Mode != ModeOn {
		t.Fatalf("state=%+v res=%+v", st, res)
	}
	if !strings.Contains(st.URI, CloudAddr) || strings.Contains(res.Address, "pw") {
		t.Fatal("ответ не должен нести секрет; yaml-uri — адрес выбранного фронта")
	}
	if res.Account != "задана" {
		t.Fatalf("account=%q", res.Account)
	}
}

func TestWriteFile_DoesNotLeakOtherSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	const other = "panel-secret-value"
	body := "panel:\n  password: " + other + "\nhost: 192.0.2.1\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	st := State{
		URI:     "hysteria2://acct:local-secret@cdn.example:443/",
		Enabled: true,
		Node:    NodeAuto,
		Sticky:  NodeCloud,
	}
	if err := WriteFile(path, st); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.Contains(text, other) {
		t.Fatal("чужое поле yaml потеряно")
	}
	if !strings.Contains(text, CloudAddr) && !strings.Contains(text, "176.109.101.84") {
		t.Fatal("декларация фронта не записана")
	}
	if !strings.Contains(text, BegetNote) {
		t.Fatal("пометка beget не записана")
	}
	if strings.Contains(text, DeadBegetIP) {
		t.Fatal("мёртвый адрес beget не должен попасть в yaml")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
}

// Поле/SRE: hop-список портов в authority — штатная форма (ADR-0030/0033),
// subscribe.Parse его ест; голый url.Parse отвергал — дефект гейта, убран.
func TestRewrite_KeepsPortHopping(t *testing.T) {
	const secret = "hysteria2://acct%3Apw@cdn.example:443,20000-50000/?obfs=salamander&obfs-password=obfspw&sni=cdn.example"
	out, err := RewriteServer(secret, CloudAddr, 443)
	if err != nil {
		t.Fatalf("hop-учётка отвергнута: %v", err)
	}
	if !strings.Contains(out, CloudAddr+":443,20000-50000") {
		t.Fatalf("hop-список потерян: %s", out)
	}
	nodes, err := subscribe.Parse([]byte(out))
	if err != nil || len(nodes) != 1 {
		t.Fatalf("subscribe.Parse результата: %v", err)
	}
	if nodes[0].Outbound["server"] != CloudAddr {
		t.Fatalf("server: %+v", nodes[0].Outbound["server"])
	}
	if nodes[0].Outbound["server_port"] != 443 {
		t.Fatalf("server_port: %+v", nodes[0].Outbound["server_port"])
	}
	want := []string{"443:443", "20000:50000"}
	if !reflect.DeepEqual(nodes[0].ServerPorts, want) {
		t.Fatalf("ServerPorts = %v, want %v", nodes[0].ServerPorts, want)
	}
	if !reflect.DeepEqual(nodes[0].Outbound["server_ports"], want) {
		t.Fatalf("outbound server_ports: %+v", nodes[0].Outbound["server_ports"])
	}
	// продуктовый on с hop-учёткой проходит, hop-список доезжает до yaml-uri
	st, _, err := Apply(State{}, "on", NodeCloud, secret, func(f Front) bool { return f.Name == NodeCloud })
	if err != nil || !st.Enabled {
		t.Fatalf("on с hop-учёткой: %v", err)
	}
	if !strings.Contains(st.URI, "20000-50000") {
		t.Fatalf("hop-список не доехал до st.URI: %s", st.URI)
	}
}

func TestRewrite_Negatives(t *testing.T) {
	// голый текст без схемы/base64 — громкий отказ, режим не включается
	st, _, err := Apply(State{}, "on", NodeAuto, "просто какой-то текст без схемы", nil)
	if err == nil || st.Enabled {
		t.Fatalf("голый текст принят: err=%v enabled=%v", err, st.Enabled)
	}
	if !strings.Contains(err.Error(), "не разбирается") {
		t.Fatalf("текст отказа: %v", err)
	}
	// пустой пароль — громкий отказ
	_, res, err := Apply(State{}, "on", NodeCloud, "hysteria2://@"+CloudAddr+":443/", func(Front) bool { return true })
	if err == nil || res.Mode == ModeOn {
		t.Fatalf("учётка без пароля принята: err=%v res=%+v", err, res)
	}
	if !strings.Contains(err.Error(), "нет пароля") {
		t.Fatalf("текст отказа: %v", err)
	}
}
