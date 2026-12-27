package deploy

// dnsupstreams_ndm51c_test — deploy-близнец парсера (truth table едина,
// шапка dnsupstreams.go): блочная секция dns-proxy в running-config ndm
// 5.01.C (поле 27.12, KN-1810) обязана читаться и в bind-дельте стадии —
// иначе каждый deploy перевыставляет весь набор add-вербов.

import (
	"strings"
	"testing"
)

func TestParseUpstreamIDs_Ndm51cBlock(t *testing.T) {
	rc := "service dns-proxy\n" +
		"dns-proxy\n" +
		"    rebind-protect auto\n" +
		"    tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki <pin-b64>\n" +
		"    tls upstream 8.8.8.8 853 sni dns.google spki <pin-b64>\n" +
		"    https upstream https://1.1.1.1/dns-query dnsm\n" +
		"!\n" +
		"interface eth3\n" +
		"    tls upstream 9.9.9.9 853\n" + // чужая секция — не наша
		"!\n" +
		"ip name-server 77.88.8.8\n" +
		"dns-proxy tls upstream 5.5.5.5 8853\n" // плоская форма — регрессия
	ids := parseUpstreamIDs(rc)
	want := []string{
		"dot:1.1.1.1:853", "dot:8.8.8.8:853", "doh:https://1.1.1.1/dns-query",
		"udp:77.88.8.8", "dot:5.5.5.5:8853",
	}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("блочная форма (deploy): ids=%v, want %v", ids, want)
	}
}

// Bind-дельта на сошедшемся блоке 5.01.C — пуста (прежде: весь набор вербов
// на каждый apply).
func TestDNSUpstreamsPlan_Ndm51cBlockConverged(t *testing.T) {
	rc := "dns-proxy\n" +
		"    tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"    https upstream https://dns.google/dns-query dnsm\n!\n" +
		"ip name-server 77.88.8.8\n"
	if plan := DNSUpstreamsPlan(rc, upstreamsFixture(), ""); len(plan) != 0 {
		t.Fatalf("ожидался no-op на блочном рендере, получили: %v", dnsVerbsCmds(plan))
	}
}
