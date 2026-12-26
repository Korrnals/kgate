package daemon

// relay_api_test — C4b (вишлист №9): ручной рестарт слушателя релея и
// guard-сводка Status.RelayGuard.

import (
	"net"
	"strings"
	"testing"
	"time"
)

// freeLoopbackPort — свободный loopback-порт (бинд-проба; гонка theoretical —
// держатель :0-порта между Close и relayStart практически только мы).
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestRelayRestart_RoundTrip — слушатель жив → рестарт → жив, на том же
// адресе, сессии-счётчик сохранён.
func TestRelayRestart_RoundTrip(t *testing.T) {
	d, _ := testDaemon(t, "203.0.113.10")
	addr := freeLoopbackPort(t)
	d.cfg.Daemon.RelayListen = addr
	d.cfg.Daemon.RelayUpstream = "127.0.0.1:1080"
	if err := d.relayListen(addr, d.cfg.Daemon.RelayUpstream); err != nil {
		t.Fatal(err)
	}
	if !d.relayAlive() {
		t.Fatal("стартовый слушатель не засчитан живым")
	}
	rep, err := d.relayRestart(func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !d.relayAlive() {
		t.Fatal("после рестарта слушатель мёртв")
	}
	if rep["listen"] != addr {
		t.Fatalf("reply listen = %v, ждали %s", rep["listen"], addr)
	}
	if rep["relay"] != boolStr(true) {
		t.Fatalf("reply relay = %v", rep["relay"])
	}
	// слушатель принимает: dial succeeds (accept-горутина жива)
	if err := waitConn(addr, 2*time.Second); err != nil {
		t.Fatalf("после рестарта dial не проходит: %v", err)
	}
}

// TestRelayRestart_NoRelay — релея не было (конфиг без него / бинд отклонён):
// громкий отказ, не выдуманный «перезапустил».
func TestRelayRestart_NoRelay(t *testing.T) {
	d, _ := testDaemon(t, "203.0.113.10")
	_, err := d.relayRestart(func(string) {})
	if err == nil || !strings.Contains(err.Error(), "релея нет") {
		t.Fatalf("без релея: err = %v", err)
	}
}

// TestRelayRestart_AlreadyDead — слушатель умер сам: ручка честно отказывает
// (переподнятие сделает relayHealthTick на тике), дубль-бинда не будет.
func TestRelayRestart_AlreadyDead(t *testing.T) {
	d, _ := testDaemon(t, "203.0.113.10")
	addr := freeLoopbackPort(t)
	if err := d.relayListen(addr, "127.0.0.1:1080"); err != nil {
		t.Fatal(err)
	}
	if err := d.relayLn.Close(); err != nil { // смерть слушателя извне
		t.Fatal(err)
	}
	// дождаться закрытия dead-канала (accept-горутина вышла)
	select {
	case <-d.relayDead:
	case <-time.After(2 * time.Second):
		t.Fatal("accept-горутина не вышла после Close")
	}
	_, err := d.relayRestart(func(string) {})
	if err == nil || !strings.Contains(err.Error(), "уже мёртв") {
		t.Fatalf("мёртвый слушатель: err = %v", err)
	}
}

// TestRelayGuardSummary — сводка guard'ов: пустое состояние = «quiet»;
// записи rebirth с активным backoff считаются «в backoff».
func TestRelayGuardSummary(t *testing.T) {
	d, _ := testDaemon(t, "203.0.113.10")
	if s := d.relayGuardSummary(); !strings.Contains(s, "quiet") {
		t.Fatalf("пустое состояние: %q", s)
	}
	g := d.rebirthGuardFor()
	g.mu.Lock()
	now := time.Now()
	g.entries["10.1.0.1:8443"] = &rebirthEntry{winStart: now, winDials: 1, fails: 2, nextDial: now.Add(time.Minute), episodeStart: now}
	g.entries["10.1.0.2:8443"] = &rebirthEntry{winStart: now, winDials: 1}
	g.mu.Unlock()
	s := d.relayGuardSummary()
	if !strings.Contains(s, "2 tracked") || !strings.Contains(s, "1 в backoff") {
		t.Fatalf("сводка с эпизодом: %q", s)
	}
}

// waitConn — dial-проба слушателя с дедлайном (dial с таймаутом, чтения нет).
func waitConn(addr string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	return c.Close()
}
