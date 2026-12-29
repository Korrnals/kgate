package daemon

// dnsapi_test — C4b (вишлист №4/№7): GET /api/v1/dns (chain из кэша +
// пины декларации), GET /api/v1/dns/probe (сеам пробы, ноль сокетов),
// POST /api/v1/dns/hosts (идемпотентность, вербы, фиксация обеих деклараций).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// countCmds — счётчик verb'ов fakeNDM по префиксу (локальный хелпер теста).
func countCmds(cmds []string, prefix string) int {
	n := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// countMutations — мутационные verb'ы dns-hosts (pin/unpin); show/save не считаются.
func countMutations(cmds []string) int {
	return countCmds(cmds, "ip host ") + countCmds(cmds, "no ip host ")
}

// dnsAPITestDaemon — демон с temp-yaml (SourcePath) и fake-ndm.
func dnsAPITestDaemon(t *testing.T, runCfg string) (*Daemon, *fakeNDM) {
	t.Helper()
	d, fake := testDaemon(t, "203.0.113.10")
	sp := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(sp, []byte("host: 192.0.2.1\nserver_ip: 203.0.113.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.cfg.SourcePath = sp
	fake.responses["show running-config"] = runCfg
	return d, fake
}

// TestDNSView_UnmanagedHosts — nil-монитор (unmanaged): dns_state честный,
// chain omit, пины декларации отдаются как есть (наблюдение = кэш+декларация).
func TestDNSView_UnmanagedHosts(t *testing.T) {
	d, _ := dnsAPITestDaemon(t, "")
	d.cfg.DNS.Hosts = map[string]string{"nas.lan": "192.168.1.10"}
	rep := d.dnsView(time.Now())
	if rep.DNSState != "unmanaged" || rep.DNSChain != nil {
		t.Fatalf("unmanaged-форма испорчена: state=%q chain=%+v", rep.DNSState, rep.DNSChain)
	}
	if len(rep.Hosts) != 1 || rep.Hosts["nas.lan"] != "192.168.1.10" {
		t.Fatalf("hosts = %+v", rep.Hosts)
	}
}

// TestDNSView_ManagedChainListenCache — управляемый монитор: chain несёт
// listen (tracked-живость движка) и cache (рендерные параметры serve-stale).
func TestDNSView_ManagedChainListenCache(t *testing.T) {
	d, _ := dnsAPITestDaemon(t, "")
	d.cfg.DNS.Upstreams = []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel},
	}
	d.cfg.Host = "192.168.1.1"
	d.dnsH = newDNSHealthMonitor(d.cfg, d.ndm, func(string) {})
	state, chain := d.dnsStateAndChain(time.Now())
	if chain == nil {
		t.Fatalf("chain nil при живом мониторе (state=%q)", state)
	}
	if chain.DnsIn.Mode != "detour" || chain.DnsIn.Addr != "192.168.1.1:5354" {
		t.Fatalf("dns_in = %+v", chain.DnsIn)
	}
	// тестовый демон mgr без живого движка: aliveRead ложь → listen «no»
	// (честнее «unknown»: detour-конфиг есть, живость известна и отрицательна).
	if chain.DnsIn.Listen != "no" {
		t.Fatalf("listen = %q, ждали no (движка нет)", chain.DnsIn.Listen)
	}
	if chain.Cache.Mode != "optimistic" || chain.Cache.Capacity != dnsCacheCapacity || chain.Cache.ServeStale != "yes" {
		t.Fatalf("cache = %+v", chain.Cache)
	}
	// легаси-декларация (без detour) — cache в honest legacy-форме
	d.cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "77.88.8.8", Proto: model.DNSProtoUDP}}
	_, chain = d.dnsStateAndChain(time.Now())
	if chain.Cache.Mode != "legacy" || chain.Cache.ServeStale != "no" {
		t.Fatalf("legacy cache = %+v", chain.Cache)
	}
}

// TestDNSProbe_NdnAlwaysDnsInDetourOnly — ndn-плечо пробуется всегда,
// dns-in только в detour-режиме; порядок ndn → dns-in.
func TestDNSProbe_NdnAlwaysDnsInDetourOnly(t *testing.T) {
	orig := dnsProbeQueryFn
	defer func() { dnsProbeQueryFn = orig }()

	var got []string
	dnsProbeQueryFn = func(addr, name string, timeout time.Duration) (time.Duration, []string, error) {
		got = append(got, addr)
		if name != "ya.ru" {
			t.Errorf("проба не того имени: %q", name)
		}
		switch addr {
		case "127.0.0.1:53":
			return 12 * time.Millisecond, []string{"77.88.8.8"}, nil
		case "192.168.1.1:5354":
			return 40 * time.Millisecond, []string{"77.88.8.8", "77.88.44.8"}, nil
		}
		return 0, nil, nil
	}

	d, _ := dnsAPITestDaemon(t, "")
	// легаси: только ndn-плечо
	rep := d.dnsProbe("ya.ru")
	if !rep.Ndn.Ok || rep.DnsIn != nil {
		t.Fatalf("легаси: ndn=%+v dns_in=%+v", rep.Ndn, rep.DnsIn)
	}
	if len(got) != 1 || got[0] != "127.0.0.1:53" {
		t.Fatalf("легаси: адреса проб = %v", got)
	}
	// detour: обе ноги, порядок ndn → dns-in
	d.cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}}
	d.cfg.Host = "192.168.1.1"
	got = nil
	rep = d.dnsProbe("ya.ru")
	if !rep.DetourMode {
		t.Fatal("detour_mode=false при detour-декларации")
	}
	if rep.DnsIn == nil || !rep.DnsIn.Ok || len(rep.DnsIn.IPs) != 2 {
		t.Fatalf("dns_in = %+v", rep.DnsIn)
	}
	if len(got) != 2 || got[0] != "127.0.0.1:53" || got[1] != "192.168.1.1:5354" {
		t.Fatalf("detour: адреса проб = %v", got)
	}
}

// TestDNSProbe_BrokenBridge — detour заявлен, мост не разрешён: нога с Err,
// не omit (плечо обязано быть измерено/объяснено).
func TestDNSProbe_BrokenBridge(t *testing.T) {
	orig := dnsProbeQueryFn
	defer func() { dnsProbeQueryFn = orig }()
	dnsProbeQueryFn = func(string, string, time.Duration) (time.Duration, []string, error) {
		return time.Millisecond, []string{"1.2.3.4"}, nil
	}
	d, _ := dnsAPITestDaemon(t, "")
	d.cfg.DNS.Upstreams = []model.DNSUpstream{{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel}}
	d.cfg.Host = "127.0.2.1" // loopback — DNSBridgeHost отклоняет
	rep := d.dnsProbe("ya.ru")
	if rep.DnsIn == nil || rep.DnsIn.Ok || !strings.Contains(rep.DnsIn.Err, "мост") {
		t.Fatalf("сломанный мост: dns_in = %+v", rep.DnsIn)
	}
}

// TestDNSProbeHandler_BadDomain — валидация домена на границе (400).
func TestDNSProbeHandler_BadDomain(t *testing.T) {
	d, _ := dnsAPITestDaemon(t, "")
	mux := http.NewServeMux()
	d.registerDNSHandlers(mux, func(string) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/v1/dns/probe?domain=" + "не домен!")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("битый домен = HTTP %d, ждали 400", resp.StatusCode)
	}
}

// TestDNSHostsSet_PinIdempotentUnpin — полный цикл пина: verb+save+обе
// декларации; повторный пин того же IP — already без вербов; unpin; unpin
// несуществующего — already без вербов.
func TestDNSHostsSet_PinIdempotentUnpin(t *testing.T) {
	d, fake := dnsAPITestDaemon(t, "ip host old.lan 192.168.1.99\nip hotspot ...\n")
	logger := func(string) {}

	// 1. pin новой записи: verb `ip host` + save + декларация на диске и в памяти
	rep, err := d.dnsHostsSet(logger, "nas.lan", "192.168.1.10", false)
	if err != nil {
		t.Fatal(err)
	}
	if rep["verb"] != "ip host nas.lan 192.168.1.10" {
		t.Fatalf("verb = %v", rep["verb"])
	}
	if d.cfg.DNS.Hosts["nas.lan"] != "192.168.1.10" {
		t.Fatalf("память не зеркалит пин: %+v", d.cfg.DNS.Hosts)
	}
	b, rerr := os.ReadFile(d.cfg.SourcePath)
	if rerr != nil || !strings.Contains(string(b), "nas.lan: 192.168.1.10") {
		t.Fatalf("декларация не записана: %v %s", rerr, b)
	}
	if n := countCmds(fake.cmds, "ip host nas.lan"); n != 1 {
		t.Fatalf("verb nas.lan исполнен %d раз", n)
	}
	// ndm принял verb — running-config отражает запись (fake применяет эффект)
	fake.responses["show running-config"] = "ip host old.lan 192.168.1.99\nip host nas.lan 192.168.1.10\n"

	// 2. идемпотентный повтор: already, ноль МУТАЦИОННЫХ вербов (show-чтение
	// живого состояния легально и счёт cmds растит — верб нет)
	before := countCmds(fake.cmds, "ip host ")
	rep, err = d.dnsHostsSet(logger, "nas.lan", "192.168.1.10", false)
	if err != nil {
		t.Fatal(err)
	}
	if rep["already"] != true || rep["verb"] != nil {
		t.Fatalf("повтор пина: %v", rep)
	}
	if countCmds(fake.cmds, "ip host ") != before {
		t.Fatalf("идемпотентный пин послал вербы")
	}

	// 3. unpin: verb `no ip host` + снятие из декларации и памяти
	rep, err = d.dnsHostsSet(logger, "nas.lan", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if rep["verb"] != "no ip host nas.lan" {
		t.Fatalf("unpin verb = %v", rep["verb"])
	}
	if _, ok := d.cfg.DNS.Hosts["nas.lan"]; ok {
		t.Fatalf("unpin не снял из памяти: %+v", d.cfg.DNS.Hosts)
	}
	b, _ = os.ReadFile(d.cfg.SourcePath)
	if strings.Contains(string(b), "nas.lan") {
		t.Fatalf("unpin не снял из декларации: %s", b)
	}

	// 4. unpin несуществующего: already, ноль мутационных вербов (show-чтение легально)
	before = countMutations(fake.cmds)
	rep, err = d.dnsHostsSet(logger, "ghost.lan", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if rep["already"] != true {
		t.Fatalf("unpin несуществующего: %v", rep)
	}
	if countMutations(fake.cmds) != before {
		t.Fatalf("unpin несуществующего послал вербы")
	}
}

// TestDNSHostsSet_NdmDownRefuseVerb — ndm не ответил на show running-config:
// отказ ДО verb'а (живое состояние не проверить — вслепую не мутацируем).
func TestDNSHostsSet_NdmDownRefuseVerb(t *testing.T) {
	d, fake := dnsAPITestDaemon(t, "")
	fake.responses["show running-config"] = "ERR(ndmc timeout)\n"
	_, err := d.dnsHostsSet(func(string) {}, "nas.lan", "192.168.1.10", false)
	if err == nil || !strings.Contains(err.Error(), "show running-config") {
		t.Fatalf("ndm вниз: err = %v", err)
	}
	if countCmds(fake.cmds, "ip host") != 0 {
		t.Fatalf("verb ушёл при мёртвом ndm")
	}
}

// TestDNSHostsHandler_ShapeAndGuards — HTTP-поверхность: 405 у GET (postOnly),
// 400 у не-IPv4, 200 + JSON у пина.
func TestDNSHostsHandler_ShapeAndGuards(t *testing.T) {
	d, _ := dnsAPITestDaemon(t, "")
	mux := http.NewServeMux()
	d.registerDNSHandlers(mux, func(string) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// GET мутирующего endpoint'а — 405 (postOnly)
	resp, err := http.Get(srv.URL + "/api/v1/dns/hosts")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /dns/hosts = %d, ждали 405", resp.StatusCode)
	}

	// не-IPv4 — 400 до мутаций
	resp2, err := http.Post(srv.URL+"/api/v1/dns/hosts", "application/json",
		strings.NewReader(`{"host":"nas.lan","ip":"не адрес"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 400 {
		t.Fatalf("не-IPv4 = %d, ждали 400", resp2.StatusCode)
	}

	// честный пин — 200 + JSON-ответ с verb
	resp3, err := http.Post(srv.URL+"/api/v1/dns/hosts", "application/json",
		strings.NewReader(`{"host":"nas.lan","ip":"192.168.1.10"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != 200 {
		t.Fatalf("пин = %d, ждали 200", resp3.StatusCode)
	}
	var rep map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep["verb"] != "ip host nas.lan 192.168.1.10" {
		t.Fatalf("ответ handler'а: %v", rep)
	}
}

// TestDNSHostsHandler_DotlessBarrier_C16 — барьер входа /api/v1/dns/hosts
// унифицирован на «dns.hosts требует dnsFqdnOK (точку)» (круг 12 security
// F-3-класс / C16 A11; твин TestDNSHostWriterValidatorTwin_C16 в decl):
// dotless-pin = осиротевший redirect, который dnsUnbindScript не снимает,
// а следующий deploy краснеет на Config.Validate — reject на границе 400
// ДО мутационного круга. Снятие dotless-наследия (remove/unpin) легально
// и не кирпичится (cleanup-путь token-уровня). Тест КРАСЕН на базе
// f2a7559 (dotless проходил как 200).
func TestDNSHostsHandler_DotlessBarrier_C16(t *testing.T) {
	d, fake := dnsAPITestDaemon(t, "")
	mux := http.NewServeMux()
	d.registerDNSHandlers(mux, func(string) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	post := func(body string) int {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/v1/dns/hosts", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	// dotless-pin — 400 до вербов.
	if code := post(`{"host":"localhost","ip":"192.168.1.99"}`); code != 400 {
		t.Fatalf("dotless-pin: HTTP %d, ждали 400 (dns.hosts = fqdn с точкой, twin writer↔validator)", code)
	}
	if n := countMutations(fake.cmds); n != 0 {
		t.Fatalf("dotless-pin всё-таки мутировал ndm (cmds=%d)", n)
	}
	// dotless-unpin — проходец (снятие пре-фиксного наследия): не 400.
	if code := post(`{"host":"localhost","remove":true}`); code == 400 {
		t.Fatal("dotless-unpin отбит барьером пина — dotless-наследие не вычистить с той же ручки; снятие обязано оставаться token-уровня")
	}
	// контроль: точечный пин живёт как прежде.
	if code := post(`{"host":"nas.lan","ip":"192.168.1.10"}`); code != 200 {
		t.Fatalf("fqdn-pin после добавления барьера: HTTP %d, ждали 200", code)
	}
	// C17: punycode-метка — легальный fqdn (charset dnsFqdnOK), а >253 —
	// reject (единый потолок барьера на границе).
	if code := post(`{"host":"xn--80ak6aa92e.com","ip":"192.168.1.11"}`); code != 200 {
		t.Fatalf("punycode-pin: HTTP %d, ждали 200", code)
	}
	if code := post(`{"host":"` + strings.Repeat("a", 250) + `.lab","ip":"192.168.1.12"}`); code != 400 {
		t.Fatalf("pin с host 254 байта: HTTP %d, ждали 400 (потолок 253, C17)", code)
	}
}

// TestDNSHostsHandler_RemoveWithStaleIP_C17 — A29 (круг 13): unpin с
// застиранным ip в теле ({remove:true, ip:"…"}) не должен ПИСАТЬ значение в
// декларацию: ndm-верб снятия + удаление из памяти сходились, а
// decl-адопт получал непустой ip и заводил запись заново — тихий re-bind
// снятого на следующем деплое (диск-память расходились). Граница
// нормализует remove ⇒ ip=="" (клиент DNSUnpin пустоту шлёт всегда — дыра
// была только на прямом API-контуре). КРАСНО на 73159c7 (декларация
// содержала запись после remove).
func TestDNSHostsHandler_RemoveWithStaleIP_C17(t *testing.T) {
	d, _ := dnsAPITestDaemon(t, "ip host nas.lan 192.168.1.10\n")
	mux := http.NewServeMux()
	d.registerDNSHandlers(mux, func(string) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	code := func(body string) int {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/v1/dns/hosts", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	// пин (декларация получает запись), затем снятие со stale-ip.
	if c := code(`{"host":"nas.lan","ip":"192.168.1.10"}`); c != 200 {
		t.Fatalf("pin: HTTP %d", c)
	}
	if c := code(`{"host":"nas.lan","ip":"192.168.1.10","remove":true}`); c != 200 {
		t.Fatalf("remove+stale-ip: HTTP %d, ждали 200 (снятие легально)", c)
	}
	if _, ok := d.cfg.DNS.Hosts["nas.lan"]; ok {
		t.Fatalf("память не зеркалит снятие: %+v", d.cfg.DNS.Hosts)
	}
	b, rerr := os.ReadFile(d.cfg.SourcePath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(b), "nas.lan") {
		t.Fatalf("remove:true со stale-ip воскресил запись в декларации (тихий re-bind на след. деплое):\n%s", b)
	}
}

// TestDNSHostsSet_UnpinStaleDeclaration_C18 — P2-1 (круг 14): unpin записи,
// которая есть в декларации, но уже отсутствует в running-config (ручной
// `no ip host` на роутере / сброс ndm / оборванный деплой). ndm-верб и
// policySave пропускаются (already:true честен), НО декларация и память
// обязаны сойтись: прежний ранний return оставлял запись в kgate.yaml, и
// следующий деплой тихо re-bind-ил снятый redirect. Plant-вектор
// TestDNSHostsSet_PinIdempotentUnpin step4 (ghost.lan absent в обоих) этот
// случай НЕ покрывал.
func TestDNSHostsSet_UnpinStaleDeclaration_C18(t *testing.T) {
	d, fake := dnsAPITestDaemon(t, "") // running-config без записей
	if err := os.WriteFile(d.cfg.SourcePath,
		[]byte("host: 192.0.2.1\nserver_ip: 203.0.113.10\ndns:\n  hosts:\n    nas.lan: 192.168.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.cfg.DNS.Hosts = map[string]string{"nas.lan": "192.168.1.10"}
	before := countMutations(fake.cmds)
	rep, err := d.dnsHostsSet(func(string) {}, "nas.lan", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if rep["already"] != true {
		t.Fatalf("записи нет в ndm — already обязан быть проставлен: %v", rep)
	}
	if countMutations(fake.cmds) != before {
		t.Fatalf("под пустым running-config ушёл ndm-верб: %v", fake.cmds)
	}
	if _, ok := d.cfg.DNS.Hosts["nas.lan"]; ok {
		t.Fatalf("unpin не снял запись из памяти: %+v", d.cfg.DNS.Hosts)
	}
	b, rerr := os.ReadFile(d.cfg.SourcePath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(b), "nas.lan") {
		t.Fatalf("unpin не снял запись из декларации — тихий re-bind на следующем деплое (C18 P2-1):\n%s", b)
	}
}
