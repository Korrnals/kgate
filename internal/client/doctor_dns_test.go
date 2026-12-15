package client

// doctor_dns_test — kgate-015: блок «DNS / резолверы» doctor'а. Read-only
// пробы; деградация ВНЕ роутера — WARN (не валит exit), на роутере
// недоступный апстрим — FAIL.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// dnsDoctorRun — doctor на конфиге с декларацией апстримов и мок-пробами.
func dnsDoctorRun(t *testing.T, c *model.Config, ndnErr error, ndnLat time.Duration, probe func(up model.DNSUpstream, timeout time.Duration) (time.Duration, error)) (string, int) {
	t.Helper()
	deps := okDeps()
	deps.ndnProbe = func(timeout time.Duration) (time.Duration, error) {
		return ndnLat, ndnErr
	}
	deps.dnsProbe = probe
	var buf bytes.Buffer
	code := runDoctor(c, deps, &buf)
	return buf.String(), code
}

// dnsTestConfig — базовый doctor-конфиг (живой sing-box скелет для соседних
// проверок) + декларация апстримов.
func dnsTestConfig(t *testing.T) *model.Config {
	t.Helper()
	c := doctorTestConfig(t)
	c.Panel.Password = "" // панель не проверяем — блок только про DNS
	c.DNS = model.DNS{
		Upstreams: []model.DNSUpstream{
			{Server: "77.88.8.8", Proto: model.DNSProtoUDP, Priority: 2},
			{Server: "1.1.1.1", Proto: model.DNSProtoDOT, Port: 853, SNI: "cloudflare-dns.com", Priority: 1},
		},
	}
	return c
}

// Вне роутера (ndnproxy не отвечает): ndnproxy и недоступные апстримы —
// WARN, exit 0 (doctor не падает, паттерн tc0Checks).
func TestDoctorDNS_OutsideRouter_DegradeWarn(t *testing.T) {
	out, code := dnsDoctorRun(t, dnsTestConfig(t), errors.New("connection refused"), 0,
		func(model.DNSUpstream, time.Duration) (time.Duration, error) {
			return 0, errors.New("i/o timeout")
		})
	if code != 0 {
		t.Fatalf("вне роутера doctor валит exit (%d):\n%s", code, out)
	}
	if !strings.Contains(out, "--- DNS / резолверы ---") {
		t.Fatalf("нет заголовка блока:\n%s", out)
	}
	if !strings.Contains(out, "WARN dns: ndnproxy") || !strings.Contains(out, "не роутер") {
		t.Fatalf("ndnproxy вне роутера не WARN:\n%s", out)
	}
	if strings.Contains(out, "FAIL dns:") {
		t.Fatalf("апстримы вне роутера не должны FAIL:\n%s", out)
	}
}

// На роутере (ndnproxy ответил): недоступный апстрим = настоящий FAIL (exit 1),
// здоровый — OK с латентностью.
func TestDoctorDNS_OnRouter_UpstreamDead_FAIL(t *testing.T) {
	calls := 0
	out, code := dnsDoctorRun(t, dnsTestConfig(t), nil, 12*time.Millisecond,
		func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
			calls++
			if up.Proto == model.DNSProtoUDP {
				return 0, errors.New("i/o timeout")
			}
			return 30 * time.Millisecond, nil
		})
	if code != 1 {
		t.Fatalf("на роутере мёртвый апстрим должен валить exit (got %d):\n%s", code, out)
	}
	if !strings.Contains(out, "FAIL dns: udp 77.88.8.8") {
		t.Fatalf("нет FAIL по udp-апстриму:\n%s", out)
	}
	if !strings.Contains(out, "OK   dns: dot 1.1.1.1") {
		t.Fatalf("нет OK по живому DoT-апстриму:\n%s", out)
	}
	if calls != 2 {
		t.Fatalf("проб вызовано %d, want 2 (каждый декларативный апстрим независимо)", calls)
	}
}

// Деградация по порогу (latency ≥ degraded_ms) — WARN с вербальным вердиктом.
func TestDoctorDNS_OnRouter_DegradedLatency_WARN(t *testing.T) {
	c := dnsTestConfig(t)
	c.DNS.Health.DegradedMs = 100
	out, code := dnsDoctorRun(t, c, nil, 150*time.Millisecond,
		func(model.DNSUpstream, time.Duration) (time.Duration, error) {
			return 1800 * time.Millisecond, nil
		})
	if code != 0 {
		t.Fatalf("degraded latency не должен валить exit:\n%s", out)
	}
	if !strings.Contains(out, "WARN dns: udp 77.88.8.8") || !strings.Contains(out, "degraded (порог 100ms)") {
		t.Fatalf("нет вербального degraded-вердикта:\n%s", out)
	}
	if !strings.Contains(out, "WARN dns: ndnproxy") {
		t.Fatalf("ndnproxy сверх порога не WARN:\n%s", out)
	}
}

// Легаси (секция пуста): одна OK-строка, DNS-пробы не вызываются.
func TestDoctorDNS_Unmanaged(t *testing.T) {
	probes := 0
	deps := okDeps()
	deps.ndnProbe = func(time.Duration) (time.Duration, error) {
		probes++
		return time.Millisecond, nil
	}
	deps.dnsProbe = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		probes++
		return time.Millisecond, nil
	}
	var buf bytes.Buffer
	code := runDoctor(doctorTestConfig(t), deps, &buf)
	if probes != 0 {
		t.Fatalf("легаси: probes=%d — секция пуста, DNS-проб быть не должно", probes)
	}
	if code != 0 || !strings.Contains(buf.String(), "dns: upstreams") || !strings.Contains(buf.String(), "unmanaged") {
		t.Fatalf("легаси: code=%d, без unmanaged-строки:\n%s", code, buf.String())
	}
}
