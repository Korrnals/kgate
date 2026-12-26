package client

// doctor_dns_tun_test — C4b (вишлист №8, хвост слайса v1.18.0): doctor меряет
// dns-in→туннель→апстрим (bridge:5354 canary) в detour-режиме; в легаси плеча
// нет и строки нет.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// dnsTunRun — doctor на detour-конфиге с моками DNS-проб.
func dnsTunRun(t *testing.T, detour bool, dnsInProbe func(string, time.Duration) (time.Duration, error)) (string, int) {
	t.Helper()
	c := dnsTestConfig(t)
	if detour {
		c.DNS.Upstreams = append(c.DNS.Upstreams, model.DNSUpstream{
			Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel, Priority: 3,
		})
		c.Host = "192.168.1.1" // мост валиден
	}
	deps := okDeps()
	deps.ndnProbe = func(time.Duration) (time.Duration, error) { return 5 * time.Millisecond, nil }
	deps.dnsProbe = func(model.DNSUpstream, time.Duration) (time.Duration, error) { return 9 * time.Millisecond, nil }
	deps.dnsInProbe = dnsInProbe
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	return buf.String(), code
}

func TestDoctorDnsIn_TunLegOK(t *testing.T) {
	var gotAddr string
	out, code := dnsTunRun(t, true, func(addr string, _ time.Duration) (time.Duration, error) {
		gotAddr = addr
		return 15 * time.Millisecond, nil
	})
	if code != 0 {
		t.Fatalf("здоровая цепь валит exit (%d):\n%s", code, out)
	}
	if gotAddr != "192.168.1.1:5354" {
		t.Fatalf("проба не по мосту: %q", gotAddr)
	}
	if !strings.Contains(out, "dns: dns-in (tun) 192.168.1.1:5354") ||
		!strings.Contains(out, "dns-in→туннель→апстрим") {
		t.Fatalf("dns-in-строка не та:\n%s", out)
	}
}

func TestDoctorDnsIn_TunLegDead_FAIL(t *testing.T) {
	// ndnproxy жив (onRouter=true) → мёртвый dns-in = настоящий FAIL
	out, code := dnsTunRun(t, true, func(string, time.Duration) (time.Duration, error) {
		return 0, errors.New("i/o timeout")
	})
	if code != 1 {
		t.Fatalf("мёртвое туннельное плечо не валит exit (%d):\n%s", code, out)
	}
	if !strings.Contains(out, "FAIL dns: dns-in (tun)") {
		t.Fatalf("нет FAIL-строки dns-in:\n%s", out)
	}
}

func TestDoctorDnsIn_LegacyNoRow(t *testing.T) {
	// без detour плеча нет — dnsInProbe не зовётся, строки нет
	calls := 0
	out, code := dnsTunRun(t, false, func(string, time.Duration) (time.Duration, error) {
		calls++
		return 0, nil
	})
	if code != 0 || calls != 0 {
		t.Fatalf("легаси: dnsInProbe звался %d раз, code=%d:\n%s", calls, code, out)
	}
	if strings.Contains(out, "dns: dns-in") {
		t.Fatalf("легаси несёт dns-in-строку:\n%s", out)
	}
}

func TestDoctorDnsIn_BrokenBridgeWarn(t *testing.T) {
	// detour заявлен, мост невалиден (loopback) — WARN без пробы
	c := dnsTestConfig(t)
	c.DNS.Upstreams = append(c.DNS.Upstreams, model.DNSUpstream{
		Server: "1.1.1.1", Proto: model.DNSProtoDOT, Detour: model.DNSDetourTunnel, Priority: 3,
	})
	c.Host = "127.0.2.1" // loopback — DNSBridgeHost отклоняет
	deps := okDeps()
	deps.ndnProbe = func(time.Duration) (time.Duration, error) { return 5 * time.Millisecond, nil }
	deps.dnsProbe = func(model.DNSUpstream, time.Duration) (time.Duration, error) { return 9 * time.Millisecond, nil }
	deps.dnsInProbe = func(string, time.Duration) (time.Duration, error) {
		t.Fatal("проба по невалидному мосту не должна зваться")
		return 0, nil
	}
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	out := buf.String()
	if code != 0 || !strings.Contains(out, "WARN dns: dns-in (tun)") || !strings.Contains(out, "не разрешён") {
		t.Fatalf("сломанный мост: code=%d:\n%s", code, out)
	}
}
