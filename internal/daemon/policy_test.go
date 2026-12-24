package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"kgate/internal/policy"
)

// policyFixtureHotspot mirrors the design's ground truth for `show ip hotspot`:
// two segments (Bridge0=Home, Bridge1=LAN), a bound host, an unbound host
// (empty policy = honest default), an inactive host and a duplicate hostname.
const policyFixtureHotspot = `
          interface: Bridge0
             description: "Home"
                  active: yes

                hostname: "pixel-phone"
                     mac: 5c:eb:f6:aa:bb:01
                      ip: 192.168.1.52
                  policy: VPN
                   active: yes

                hostname: "smart-tv"
                     mac: aa:bb:cc:dd:ee:ff
                      ip: 192.168.2.20
                  policy:
                   active: yes

                hostname: "vacuum"
                     mac: 50:8f:4c:aa:bb:03
                  policy:
                   active: no

          interface: Bridge1
             description: "LAN"
                  active: yes

                hostname: "dup"
                     mac: aa:bb:cc:dd:ee:10
                  policy:
                   active: yes

                hostname: "dup"
                     mac: aa:bb:cc:dd:ee:11
                  policy:
                   active: yes
`

const policyFixturePolicies = `
             name: VPN
             name: NO-VPN
`

// policySetFake — динамический ndm-сеанс поверх fakeNDM для set-путей (К3
// PV-перечитка): bind/unbind-вербы пишут СИНТЕТИЧЕСКИЙ running-config — живой
// ndm применяет верб синхронно, и перечитка обязана это видеть (статический
// фейк делал бы каждый успешный set «разошедшимся»). Статический ответ
// responses["show running-config"], выставленный тестом явно, имеет
// приоритет (золотые/крупные фикстуры остаются статическими). stuck — хаос
// §6: верб «принят», running-config НЕ изменился (перечитка разойдётся →
// sync-откат).
type policySetFake struct {
	*fakeNDM
	binds map[string]string // mac lower → политика (синтетический running-config)
	segs  map[string]string // ndm-имя сегмента → политика
	stuck bool
}

func (f *policySetFake) mutatingVerb(cmd string) bool {
	for _, p := range []string{"ip hotspot host ", "ip hotspot policy ", "no ip hotspot host ", "no ip hotspot policy "} {
		if strings.HasPrefix(cmd, p) {
			return true
		}
	}
	return false
}

func (f *policySetFake) run(cmd string) string {
	if f.mutatingVerb(cmd) {
		f.cmds = append(f.cmds, cmd)
		if f.failOn[cmd] { // отказ верба — синтетическое состояние не трогает
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]"
		}
		if f.stuck {
			return "OK"
		}
		f.apply(cmd)
		return "OK"
	}
	if cmd == policy.ShowRunningConfigCmd {
		if _, ok := f.responses[cmd]; ok { // статическая фикстура — приоритет
			return f.fakeNDM.run(cmd)
		}
		f.cmds = append(f.cmds, cmd) // синтетический рендер тоже в журнал (пины последовательностей)
		return f.renderRunCfg()
	}
	return f.fakeNDM.run(cmd)
}

func (f *policySetFake) apply(cmd string) {
	p := strings.Fields(cmd)
	switch {
	case strings.HasPrefix(cmd, "ip hotspot host "): // host <mac> policy <name>
		f.binds[strings.ToLower(p[3])] = p[5]
	case strings.HasPrefix(cmd, "no ip hotspot host "): // no ip hotspot host <mac> policy
		delete(f.binds, strings.ToLower(p[4]))
	case strings.HasPrefix(cmd, "ip hotspot policy "): // policy <seg> <name>
		f.segs[p[3]] = p[4]
	case strings.HasPrefix(cmd, "no ip hotspot policy "): // no ip hotspot policy <seg>
		delete(f.segs, p[4])
	}
}

// renderRunCfg — детерминированный рендер синтетического running-config
// (парсеры бегают строками-regex'ами: форма полей — как в живых фикстурах).
func (f *policySetFake) renderRunCfg() string {
	var b strings.Builder
	b.WriteString("ip hotspot\n")
	for _, s := range sortedMapKeys(f.segs) {
		b.WriteString(" policy " + s + " " + f.segs[s] + "\n")
	}
	for _, m := range sortedMapKeys(f.binds) {
		b.WriteString(" host " + m + " policy " + f.binds[m] + "\n")
	}
	b.WriteString("!\n")
	return b.String()
}

func sortedMapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func policyTestDaemon(t *testing.T) (*Daemon, *policySetFake) {
	t.Helper()
	d, fake := testDaemon(t, "203.0.113.10")
	// v1.19.2 D1: фиксация set-* пишет baseline/декларацию рядом с
	// SourcePath — тестам нужен temp (иначе baseline шёл бы в прод-путь
	// /opt/etc/kgate, недоступный для записи вне роутера, и каждый тест
	// получал бы ложный persist_error).
	sp := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(sp, []byte("host: 192.0.2.1\nserver_ip: 203.0.113.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.cfg.SourcePath = sp
	fake.responses = map[string]string{
		"show ip hotspot": policyFixtureHotspot,
		"show ip policy":  policyFixturePolicies,
	}
	sf := &policySetFake{fakeNDM: fake, binds: map[string]string{}, segs: map[string]string{}}
	d.ndmcFn = sf.run // перечитка PV (К3) видит эффект вербов — см. policySetFake
	return d, sf
}

// assertCmds — пин журнала ndm-команд (сеанс-агностик: fakeNDM и
// policySetFake несут одинаковое поле cmds).
func assertCmds(t *testing.T, cmds []string, want []string, label string) {
	t.Helper()
	if len(cmds) != len(want) {
		t.Fatalf("%s: cmds = %v, want %v", label, cmds, want)
	}
	for i := range want {
		if cmds[i] != want[i] {
			t.Fatalf("%s: cmds[%d] = %q, want %q (all: %v)", label, i, cmds[i], want[i], cmds)
		}
	}
}

func TestPolicySetDevice_ByHostname_BindsVPN(t *testing.T) {
	d, fake := policyTestDaemon(t)
	// pixel-phone is ALREADY VPN in the fixture → bind NO-VPN (a VPN bind
	// would hit the idempotent path, wave-1 C6)
	out, err := d.policySetDevice("pixel-phone", "NO-VPN")
	if err != nil {
		t.Fatalf("set device: %v", err)
	}
	if out["ndmc"] != "ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN" {
		t.Errorf("ndmc = %v", out["ndmc"])
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot",
		"show running-config",
		"show ip policy",
		"ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN",
		"system configuration save",
		"show running-config", // PV-перечитка (К3): явный биндинг = заявленному
	}, "bind-vpn")
}

func TestPolicySetDevice_None_UnbindAttrForm(t *testing.T) {
	d, fake := policyTestDaemon(t)
	// truth table 08.11 (live router): unbind is the prefix no-form, NOT `no ... policy <NAME>`.
	// pixel-phone is bound (VPN) in the fixture — unbinding smart-tv would now
	// hit the idempotent path (wave-1 C6) and write nothing.
	if _, err := d.policySetDevice("5c:eb:f6:aa:bb:01", "none"); err != nil {
		t.Fatalf("unbind: %v", err)
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot",
		"show running-config",
		"no ip hotspot host 5c:eb:f6:aa:bb:01 policy",
		"system configuration save",
		"show running-config", // PV-перечитка (К3): явного биндинга больше нет
	}, "unbind")
}

func TestPolicySetDevice_RejectsUnknownPolicy(t *testing.T) {
	d, fake := policyTestDaemon(t)
	if _, err := d.policySetDevice("pixel-phone", "DIRECT"); err == nil {
		t.Fatal("unknown policy enum must fail")
	} else if !isClientPolicyErr(err) {
		t.Errorf("enum violation must be a user error, got: %v", err)
	}
	assertCmds(t, fake.cmds, nil, "reject-enum") // enum checked first: no ndmc traffic at all
}

func TestPolicySetDevice_PolicyObjectMissing(t *testing.T) {
	d, fake := policyTestDaemon(t)
	fake.responses["show ip policy"] = "" // v2 deploy not applied
	_, err := d.policySetDevice("smart-tv", "NO-VPN")
	if err == nil || !strings.Contains(err.Error(), "не найдена") || !isClientPolicyErr(err) {
		t.Fatalf("missing policy object must be a user error, got: %v", err)
	}
	assertCmds(t, fake.cmds, []string{"show ip hotspot", "show running-config", "show ip policy"}, "missing-policy")
}

func TestPolicySetDevice_MissingHost(t *testing.T) {
	d, _ := policyTestDaemon(t)
	_, err := d.policySetDevice("ghost", "VPN")
	if err == nil || !strings.Contains(err.Error(), "не найдено") {
		t.Fatalf("unknown host must fail with a named error, got: %v", err)
	}
	// ambiguous hostname must name the MACs
	_, err = d.policySetDevice("dup", "VPN")
	if err == nil || !strings.Contains(err.Error(), "aa:bb:cc:dd:ee:11") {
		t.Fatalf("ambiguous hostname must name MACs, got: %v", err)
	}
}

func TestPolicySetDevice_NdmcFailure(t *testing.T) {
	d, fake := policyTestDaemon(t)
	fake.failOn = map[string]bool{"ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN": true}
	if _, err := d.policySetDevice("pixel-phone", "NO-VPN"); err == nil ||
		!strings.Contains(err.Error(), "system failed") {
		t.Fatalf("ndm rejection must surface, got: %v", err)
	}
}

func TestPolicySetSegment_ByName(t *testing.T) {
	d, fake := policyTestDaemon(t)
	out, err := d.policySetSegment("Home", "NO-VPN") // by description
	if err != nil {
		t.Fatalf("set segment: %v", err)
	}
	if out["ndmc"] != "ip hotspot policy Home NO-VPN" {
		t.Errorf("ndmc = %v", out["ndmc"])
	}
	if _, err := d.policySetSegment("bridge1", "VPN"); err != nil { // by token
		t.Fatalf("unbind segment: %v", err)
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot", "show running-config", "show ip policy", "ip hotspot policy Home NO-VPN", "system configuration save", "show running-config",
		"show ip hotspot", "show running-config", "show ip policy", "ip hotspot policy LAN VPN", "system configuration save", "show running-config",
	}, "segment")
}

// policyFixtureHotspotAssociation mirrors the live 4.x association render
// (kgate-001, structure verbatim from the 13.11 capture, values sanitized):
// `interface:` empty with identity on id:/name:/description: sub-lines.
const policyFixtureHotspotAssociation = `
             host:
                  mac: aa:bb:cc:dd:ee:01
                   ip: 192.168.1.51
             hostname: tv-box
                 name: tv-box

            interface:
                       id: Bridge0
                     name: Home
              description: WLAN

           registered: yes
               policy: VPN
               active: yes

             host:
                  mac: aa:bb:cc:dd:ee:02
                   ip: 192.168.3.11
             hostname: device-1
                 name: device-1

            interface:
                       id: Bridge2
                     name: Bridge2
              description: SMART

           registered: yes
               policy: NO-VPN
               active: yes
`

// policyFixtureRunCfgSegmentBinds: the running-config `ip hotspot` block with
// segment binds (the daemon's overlay source) — ndm names, not descriptions.
const policyFixtureRunCfgSegmentBinds = `ip hotspot
    policy Home VPN
    policy Bridge2 NO-VPN
    host aa:bb:cc:dd:ee:01 policy NO-VPN
!

interface Bridge0
!

ip policy VPN
!
ip policy NO-VPN
!`

func TestPolicySetSegment_AssociationRender(t *testing.T) {
	d, fake := policyTestDaemon(t)
	fake.responses = map[string]string{
		"show ip hotspot": policyFixtureHotspotAssociation,
		"show ip policy":  policyFixturePolicies,
	}
	// синтетический running-config (policySetFake) засеян формой живой
	// фикстуры policyFixtureRunCfgSegmentBinds: статический ответ здесь
	// не годится — PV-перечитка обязана видеть эффект вербов
	fake.segs = map[string]string{"Home": "VPN", "Bridge2": "NO-VPN"}
	fake.binds = map[string]string{"aa:bb:cc:dd:ee:01": "NO-VPN"}
	// idempotence from the running-config overlay: Home already VPN —
	// the three shows only, no bind verb, no flash save
	out, err := d.policySetSegment("Home", "VPN")
	if err != nil {
		t.Fatalf("set segment already-bound: %v", err)
	}
	if out["already"] != true || out["ndmc"] != "(уже привязан — ndmc-записей не было)" {
		t.Errorf("already-path: already=%v ndmc=%v (overlay idempotence failed)", out["already"], out["ndmc"])
	}
	// by ndm name, divergent bind: the verb carries the ndm name, NOT the
	// bridge id, NOT the description
	out, err = d.policySetSegment("Home", "NO-VPN")
	if err != nil {
		t.Fatalf("set segment by ndm name: %v", err)
	}
	if out["ndmc"] != "ip hotspot policy Home NO-VPN" {
		t.Errorf("ndmc = %v (want the ndm-name verb form)", out["ndmc"])
	}
	// unbind by bridge-id alias: resolves to the ndm name for the verb;
	// truth table 08.11: the prefix no-form
	out, err = d.policySetSegment("bridge0", "none")
	if err != nil {
		t.Fatalf("unbind segment by id alias: %v", err)
	}
	if out["ndmc"] != "no ip hotspot policy Home" {
		t.Errorf("ndmc = %v", out["ndmc"])
	}
	// second alias surface: by description, already bound via overlay
	out, err = d.policySetSegment("SMART", "NO-VPN")
	if err != nil {
		t.Fatalf("set segment by description alias: %v", err)
	}
	if out["already"] != true {
		t.Errorf("already = %v (overlay idempotence failed)", out["already"])
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot", "show running-config", "show ip policy", // (1) already: вербов не было, PV не нужен
		"show ip hotspot", "show running-config", "show ip policy", "ip hotspot policy Home NO-VPN", "system configuration save", "show running-config", // (2) bind + PV
		"show ip hotspot", "show running-config", "no ip hotspot policy Home", "system configuration save", "show running-config", // (3) none → policyExists skipped + PV
		"show ip hotspot", "show running-config", "show ip policy", // (4) already
	}, "segment-association")
}

// kgate-001 regression: the OLD parser produced Segment.Name == "" on the
// association render — set-segment failed with «сегмент ... не найден» (by
// name) or «segment: "" содержит недопустимые символы» (by description). The
// miss error must now be LOUD about what ndm actually showed.
func TestPolicySetSegment_UnknownSegment_LoudMiss(t *testing.T) {
	d, _ := policyTestDaemon(t)
	_, err := d.policySetSegment("ghost", "VPN")
	if err == nil {
		t.Fatal("unknown segment must fail")
	}
	for _, want := range []string{"ghost", "не найден", "ndm показал"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("loud miss must contain %q, got: %v", want, err)
		}
	}
}

func TestPolicyAllVPN_ActiveOnly_SkipsBound(t *testing.T) {
	d, fake := policyTestDaemon(t)
	out, err := d.policyAllVPN()
	if err != nil {
		t.Fatalf("all-vpn: %v", err)
	}
	// active unbound: smart-tv + 2×dup; pixel-phone already VPN; vacuum inactive
	if out["bound"] != 3 || out["skipped"] != 2 || out["total"] != 5 {
		t.Errorf("summary = %v", out)
	}
	assertCmds(t, fake.cmds, []string{
		"show ip policy", "show ip hotspot", "show running-config",
		"ip hotspot host aa:bb:cc:dd:ee:ff policy VPN",
		"ip hotspot host aa:bb:cc:dd:ee:10 policy VPN",
		"ip hotspot host aa:bb:cc:dd:ee:11 policy VPN",
		"system configuration save",
		"show running-config", // PV-перечитка фазы-1 (К3, TL §8.5)
	}, "all-vpn")
}

func TestPolicyAllDirect_UnbindsAllBound(t *testing.T) {
	d, fake := policyTestDaemon(t)
	out, err := d.policyAllDirect()
	if err != nil {
		t.Fatalf("all-direct: %v", err)
	}
	// only pixel-phone is bound; unbound + inactive are skipped
	if out["unbound"] != 1 || out["skipped"] != 4 || out["total"] != 5 {
		t.Errorf("summary = %v", out)
	}
	assertCmds(t, fake.cmds, []string{
		"show ip hotspot",
		"show running-config",
		"no ip hotspot host 5c:eb:f6:aa:bb:01 policy",
		"system configuration save",
		"show running-config", // PV-перечитка фазы-1 (К3, TL §8.5)
	}, "all-direct")
}

func TestPolicyList_Shape(t *testing.T) {
	d, _ := policyTestDaemon(t)
	rep, err := d.policyList()
	if err != nil {
		t.Fatal(err)
	}
	pols, _ := rep["policies"].([]string)
	if len(pols) != 2 || pols[0] != "VPN" || pols[1] != "NO-VPN" {
		t.Errorf("policies = %v", rep["policies"])
	}
	if hosts := rep["hosts"].([]hostView); len(hosts) != 5 {
		t.Errorf("hosts = %d", len(hosts))
	}
	if segs := rep["segments"].([]segmentView); len(segs) != 2 || segs[1].Name != "LAN" || segs[1].Id != "Bridge1" {
		t.Errorf("segments = %+v", rep["segments"])
	}
}

func TestPolicyHandlers_HTTP(t *testing.T) {
	d, _ := policyTestDaemon(t)
	mux := http.NewServeMux()
	d.registerPolicyHandlers(mux, func(string) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// GET list: 200 + JSON shape
	resp, err := http.Get(srv.URL + "/api/v1/policy/list")
	if err != nil {
		t.Fatal(err)
	}
	var rep policyListReplyShape
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatalf("list decode: %v", err)
	}
	resp.Body.Close()
	if rep.Policies[0] != "VPN" || len(rep.Hosts) != 5 || len(rep.Segments) != 2 {
		t.Errorf("list reply: %+v", rep)
	}

	// GET segments: 200
	if resp, err = http.Get(srv.URL + "/api/v1/policy/segments"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("segments: %v %v", resp, err)
	}
	resp.Body.Close()

	// GET on a mutating endpoint: 405 (POST-only, wave-1 C2), no mutation
	if resp, err = http.Get(srv.URL + "/api/v1/policy/set-device"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET set-device must 405: %v %v", resp, err)
	}
	resp.Body.Close()

	// POST set-device bad enum: 400
	resp, err = http.Post(srv.URL+"/api/v1/policy/set-device", "application/json",
		strings.NewReader(`{"target":"pixel-phone","policy":"DIRECT"}`))
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("bad enum must 400: %v %v", resp, err)
	}
	resp.Body.Close()

	// POST set-device: 200 + resolved host
	resp, err = http.Post(srv.URL+"/api/v1/policy/set-device", "application/json",
		strings.NewReader(`{"target":"pixel-phone","policy":"NO-VPN"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("set-device: %v %v", resp, err)
	}
	var set map[string]any
	json.NewDecoder(resp.Body).Decode(&set)
	resp.Body.Close()
	if set["policy"] != "NO-VPN" || set["ndmc"] != "ip hotspot host 5c:eb:f6:aa:bb:01 policy NO-VPN" {
		t.Errorf("set-device reply: %v", set)
	}

	// POST all-vpn / all-direct: 200
	for _, ep := range []string{"all-vpn", "all-direct"} {
		resp, err = http.Post(srv.URL+"/api/v1/policy/"+ep, "application/json", strings.NewReader("{}"))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", ep, resp, err)
		}
		resp.Body.Close()
	}
}

// policyListReplyShape mirrors the client's view structs without importing them.
type policyListReplyShape struct {
	Policies []string `json:"policies"`
	Hosts    []struct {
		Hostname string `json:"hostname"`
		Policy   string `json:"policy"`
		Active   bool   `json:"active"`
	} `json:"hosts"`
	Segments []struct {
		Name  string `json:"name"`
		Hosts int    `json:"hosts"`
	} `json:"segments"`
}

// wave-1 C1: ndmc down на show-командах — это 500-grade ошибка, а не «успех»
// с пустой таблицей (bound=0/total=0 была тихая деградация).
func TestPolicyViews_NdmcFailed_IsError(t *testing.T) {
	d, _ := policyTestDaemon(t)
	d.ndmcFn = func(cmd string) string {
		if cmd == "show ip hotspot" || cmd == "show ip policy" {
			return "[C] ndm: Cli::Main: system failed [0xcffd00d9]"
		}
		return ""
	}
	if _, err := d.policyList(); err == nil {
		t.Fatal("policyList при упавшем ndmc должен возвращать ошибку (500), а не пустую таблицу")
	}
	if _, err := d.hotspotTable(); err == nil {
		t.Fatal("hotspotTable при упавшем ndmc должен возвращать ошибку")
	}
	if _, err := d.policyNames(); err == nil {
		t.Fatal("policyNames при упавшем ndmc должен возвращать ошибку")
	}
}

// wave-1 C2: mutating endpoints POST-only; GET (линк-превью/краулер) — 405,
// мутация не выполняется вовсе.
func TestPolicyMutate_GET_Rejected405(t *testing.T) {
	d, fake := policyTestDaemon(t)
	mux := http.NewServeMux()
	d.registerPolicyHandlers(mux, func(string) {})
	for _, path := range []string{"/api/v1/policy/all-vpn", "/api/v1/policy/all-direct", "/api/v1/policy/set-device"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: code = %d, want 405", path, rec.Code)
		}
	}
	for _, c := range fake.cmds {
		if strings.HasPrefix(c, "ip hotspot") || c == "system configuration save" {
			t.Fatalf("GET по мутирующему endpoint выполнил ndmc-запись: %v", fake.cmds)
		}
	}
}

// wave-1 C6: повторный set того же устройства на ту же политику — уже
// привязан: ни bind-верба, ни ndm-save (лишние save носят flash). Первому
// set-кругу (К3) хватает динамического policySetFake: PV-перечитка видит
// эффект верба, второй set выходит через already без PV (мутации нет).
func TestPolicySetDevice_Idempotent_NoRewrite(t *testing.T) {
	d, fake := policyTestDaemon(t)
	if _, err := d.policySetDevice("smart-tv", "VPN"); err != nil {
		t.Fatal(err)
	}
	nBindFirst := 0
	nSaveFirst := 0
	for _, c := range fake.cmds {
		if strings.HasPrefix(c, "ip hotspot host") {
			nBindFirst++
		}
		if c == "system configuration save" {
			nSaveFirst++
		}
	}
	if nBindFirst != 1 || nSaveFirst != 1 {
		t.Fatalf("первый set: bind=%d save=%d, want 1/1 (%v)", nBindFirst, nSaveFirst, fake.cmds)
	}
	fake.cmds = nil
	out, err := d.policySetDevice("smart-tv", "VPN")
	if err != nil {
		t.Fatal(err)
	}
	if out["already"] != true {
		t.Fatalf("повторный set: already = %v, want true (out=%v)", out["already"], out)
	}
	assertCmds(t, fake.cmds, []string{"show ip hotspot", "show running-config", "show ip policy"}, "повторный set не должен писать в ndm")
}

// kgate-002: оверлей на большом running-config (golden-фикстура 30.8 КБ,
// привязки в хвосте — зоне клипа non-tty ndmc). smart-tv приходит из
// `show ip hotspot` с ПУСТЫМ policy — заполнить его может только хвост
// running-config; регрессия kgate-001 (клип) делала ровно это невозможным.
func TestHotspotTable_LargeRunningConfigOverlay(t *testing.T) {
	raw, err := os.ReadFile("../policy/testdata/running-config-large.golden")
	if err != nil {
		t.Fatalf("golden fixture: %v", err)
	}
	d, fake := policyTestDaemon(t)
	fake.responses["show running-config"] = string(raw)
	tbl, err := d.hotspotTable()
	if err != nil {
		t.Fatalf("hotspotTable: %v", err)
	}
	bound := 0
	smartTV := false
	for _, h := range tbl.Hosts {
		if h.Policy != "" {
			bound++
		}
		if h.MAC == "aa:bb:cc:dd:ee:ff" && h.Policy == "VPN" {
			smartTV = true
		}
	}
	if !smartTV {
		t.Errorf("smart-tv не получил политику из хвоста running-config (оверлей слеп)")
	}
	// bound==2 точно: pixel-phone — своя VPN из show ip hotspot (golden его
	// MAC не содержит), smart-tv — заполнен оверлеем ИЗ ХВОСТА golden.
	// Оверлей мапит привязки golden только на хостов живой таблицы (6 шт.) —
	// полный парсинг 201 привязок pin'уется в policy-тесте golden-фикстуры.
	if bound != 2 {
		t.Errorf("bound=%d, want 2 (оверлей замапил не то или не всё)", bound)
	}
}
