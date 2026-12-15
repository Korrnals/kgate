package daemon

// relay_assert_test — loopback-ассерт релея (kgate-009, ADR-0002 п.8):
// конфиг с 0.0.0.0/не-loopback = громкий отказ bind (fail-closed), тик-ассерт
// логирует однократно.

import (
	"net"
	"strings"
	"testing"

	"kgate/internal/model"
)

func assertCfg(listen string) *model.Config {
	cfg := &model.Config{}
	cfg.Daemon.RelayListen = listen
	cfg.Daemon.RelayUpstream = "127.0.0.1:1080"
	cfg.Daemon.Log = "/dev/null"
	return cfg
}

func TestRelayListen_RefusesNonLoopback(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := strings.SplitN(free.Addr().String(), ":", 2)[1]
	free.Close()

	for _, addr := range []string{
		"0.0.0.0:" + port, // wildcard bind
		":" + port,        // пустой host = wildcard
		"192.168.1.10:" + port,
	} {
		d := &Daemon{cfg: assertCfg(addr)}
		if err := d.relayListen(addr, d.cfg.Daemon.RelayUpstream); err == nil {
			t.Errorf("relay listen %q: bind обязан быть отклонён (fail-closed, ADR-0002 п.8)", addr)
		} else if !strings.Contains(err.Error(), "ADR-0002 п.8") && !strings.Contains(err.Error(), "loopback") && !strings.Contains(err.Error(), "wildcard") {
			t.Errorf("relay listen %q: отказ не называет причину: %v", addr, err)
		}
	}
}

func TestRelayListen_LoopbackBinds(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	addr := free.Addr().String()
	free.Close()
	d := &Daemon{cfg: assertCfg(addr)}
	if err := d.relayListen(addr, d.cfg.Daemon.RelayUpstream); err != nil {
		t.Fatalf("легитимный loopback bind отклонён: %v", err)
	}
	if !d.relayAlive() {
		t.Error("релей на 127.0.0.1 не поднялся")
	}
}

func TestRelayAssertTick_LogsOnce(t *testing.T) {
	var lines []string
	logger := func(s string) { lines = append(lines, s) }
	d := &Daemon{cfg: assertCfg("0.0.0.0:1090")}
	d.relayAssertTick(logger)
	d.relayAssertTick(logger)
	if len(lines) != 1 || !strings.Contains(lines[0], "АССЕРТ loopback") {
		t.Errorf("тик-ассерт: хочу 1 громкую строку, получено %v", lines)
	}
	lines = nil
	d.cfg.Daemon.RelayListen = "127.0.0.1:1090"
	d.relayAssertTick(logger)
	if len(lines) != 0 {
		t.Errorf("loopback-конфиг не должен логировать: %v", lines)
	}
}

func TestRelayLoopbackAddr_Table(t *testing.T) {
	ok := []string{"127.0.0.1:1090", "127.0.0.5:1090", "localhost:1090", "[::1]:1090"}
	bad := []string{"0.0.0.0:1090", ":1090", "192.168.1.1:1090", "fd72::1:1090", "localhostx:1090"}
	for _, addr := range ok {
		if err := relayLoopbackAddr(addr); err != nil {
			t.Errorf("%q: должен проходить: %v", addr, err)
		}
	}
	for _, addr := range bad {
		if err := relayLoopbackAddr(addr); err == nil {
			t.Errorf("%q: должен быть отклонён", addr)
		}
	}
}
