package deploy

import (
	"testing"

	"kgate/internal/model"
)

// h13_standby_skip_test.go — H13 (поле 31.12): безусловный verify standby
// ронял здоровый деплой rc=1 на чистой установке с нулём VPN-привязок
// (финальный вердикт волны сам классифицирует отсутствие standby как
// «fallback-режим легитимен»). Регресс на счётчике живых VPN-привязок:
// known=false (osc не снят / захват деградировал) или n>0 — verify остаётся
// fail-closed (класс KN-1810: привязанное устройство без standby = дыра).

func h13Runner(t *testing.T, bindings map[string]string, bindErr string, taken bool) *Runner {
	t.Helper()
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, false)
	r.osc.taken = taken
	r.osc.bindErr = bindErr
	r.osc.bindings = bindings
	return r
}

func TestH13_LiveVPNBindingsCount(t *testing.T) {
	cases := []struct {
		name      string
		bindings  map[string]string
		bindErr   string
		taken     bool
		wantN     int
		wantKnown bool
	}{
		{"osc не снят — unknown", map[string]string{"aa:bb": "VPN"}, "", false, 0, false},
		{"захват деградировал — unknown", map[string]string{"aa:bb": "VPN"}, "рендер hotspot — текст ошибки", true, 0, false},
		{"все NO-VPN — ноль", map[string]string{"aa:bb": "NO-VPN", "cc:dd": "none"}, "", true, 0, true},
		{"один VPN", map[string]string{"aa:bb": "VPN", "cc:dd": "NO-VPN"}, "", true, 1, true},
		{"legacy VPN-TV считается", map[string]string{"aa:bb": "VPN-TV"}, "", true, 1, true},
		{"DIRECT-NOVPN не VPN", map[string]string{"aa:bb": "DIRECT-NOVPN"}, "", true, 0, true},
		{"сегментные тоже считаются", map[string]string{"Home": "VPN"}, "", true, 1, true},
	}
	for _, tc := range cases {
		r := h13Runner(t, tc.bindings, tc.bindErr, tc.taken)
		n, known := r.liveVPNBindingsCount()
		if n != tc.wantN || known != tc.wantKnown {
			t.Fatalf("%s: got (%d,%v), want (%d,%v)", tc.name, n, known, tc.wantN, tc.wantKnown)
		}
	}
}
