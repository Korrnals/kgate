package daemon

// osc_axis_invariants_v1192_test.go — К5-hardening п.2 (daemon-нога):
// живые поверхности проб toggle под отказами транспорта/ndmc обязаны давать
// непустые human-причины (поле 24.12: оси падали с [FAIL] и ПУСТОЙ причиной
// ×3 — ndmc-таймауты под load 14–21). Исполнитель (osc.RunPV/EnsureDetail)
// страхует границу; здесь пинится, что живые пробы демона на всех красных
// путях причину несут.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// TestToggleProbes_TransportFailsNeverSilent — все шесть осей toggle под
// полным ndm-хаосом (ERR-поверхность) + транспорт-сбой delay-пробы + красные
// dns-оси: каждая красная ось несёт непустую причину; sentinel-поверхности
// остаются опознаваемыми (PV×БЮДЖЕТ не сломан).
func TestToggleProbes_TransportFailsNeverSilent(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up", nowBroken: true}
	d, _ := oscToggleDaemon(t, f)
	d.dnsH = oscDNSMonitor(t, false, false) // dns-in и ndnproxy красные (с причинами монитора)
	// egress: транспорт-сбой пробы (сетевая ошибка, не 50x)
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		return 0, nil, fmt.Errorf("dial tcp 127.0.0.1:9: connection refused")
	}

	pre := d.snapshotHealth("toggle", time.Now())
	preEgress := osc.Axis{OK: true, Detail: "delay=1ms"}
	probes := d.toggleProbes(true, true, pre, preEgress, d.oscEgressTag())

	alive := func(name string, ax osc.Axis) {
		t.Helper()
		if ax.OK {
			t.Fatalf("ось %s обязана быть красной в хаосе: %+v", name, ax)
		}
		if strings.TrimSpace(ax.Detail) == "" {
			t.Fatalf("ось %s вернула FAIL с ПУСТОЙ причиной (поле 24.12)", name)
		}
	}
	alive("dns-in", probes.DNSIn())
	alive("ndnproxy", probes.NdnProxy())
	alive("bindings", probes.Bindings())
	alive("ndm", probes.NDM())
	alive("proxy0", probes.Proxy0())
	eg := probes.Egress()
	alive("egress", eg)

	// сквозной путь исполнителя: полный PV в хаосе — ни одной пустой причины,
	// ndm-ось несёт sentinel-префикс пробы (поверхность ERR дошла без потери)
	res := osc.RunPV(toggleOSCAxes, probes, nil)
	for _, ax := range res.Axes {
		if ax.OK || strings.TrimSpace(ax.Detail) == "" {
			t.Fatalf("ось %s: ok=%v причина=%q — пустая причина в хаосе", ax.Name, ax.OK, ax.Detail)
		}
	}
	if nd := res.Axis(osc.AxisNDM); !strings.HasPrefix(nd.Detail, "sentinel: ERR(") {
		t.Fatalf("ndm-ось в хаосе потеряла sentinel-поверхность: %q", nd.Detail)
	}
}
