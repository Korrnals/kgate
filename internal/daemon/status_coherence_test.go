package daemon

// status_coherence_test — регрессии семьи b83f0d40 («учётка врёт», поле 23.12):
// liveness релея и тройка Proxy0/Stack/Debug должны быть когерентны в момент
// status, а не мигать от point-in-time проб под load.

import (
	"net"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// TestRelayAlive_TrackedLiveness — relayAlive читает ОТСЛЕЖИВАЕМОЕ состояние
// слушателя (relayDead-канал), а не свежий dial: живой слушатель = running,
// закрытый dead-канал = DEAD БЕЗ переподнятия, never-started = DEAD. Прежний
// dial к живому листенеру под load/EMFILE давал ложный DEAD (мигание).
func TestRelayAlive_TrackedLiveness(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("свободный порт: %v", err)
	}
	addr := free.Addr().String()
	free.Close()

	d := &Daemon{cfg: assertCfg(addr)}
	// never-started: слушателя нет — честно DEAD (как dial к пустому порту).
	if d.relayAlive() {
		t.Fatal("relayAlive без поднятого слушателя должен быть DEAD")
	}
	if err := d.relayListen(addr, d.cfg.Daemon.RelayUpstream); err != nil {
		t.Fatalf("старт релея: %v", err)
	}
	if !d.relayAlive() {
		t.Fatal("живой слушатель (dead-канал открыт) должен быть running")
	}
	// смерть слушателя: accept-горутина закрывает dead-канал — relayAlive
	// обязан увидеть DEAD сразу, без relayHealthTick и без dial'а.
	d.relayMu.Lock()
	ln := d.relayLn
	d.relayMu.Unlock()
	ln.Close()
	waitDeadCh(t, registeredDead(d), 2*time.Second)
	if d.relayAlive() {
		t.Fatal("мёртвый слушатель (dead-канал закрыт) должен быть DEAD до переподнятия")
	}
}

// TestStatus_Proxy0SingleRender — Proxy0/Stack/Debug выводятся из ОДНОГО
// рендера show interface Proxy0 (1 ndm-вызов, не 3): когерентны внутри ответа
// даже если ndm на последующих вызовах вернул бы другое (breaker_cutoff /
// дрейф). Старый код звал show interface Proxy0 трижды — тройка могла разойтись.
func TestStatus_Proxy0SingleRender(t *testing.T) {
	cfg := &model.Config{}
	cfg.DNS.AAAA = "deny"
	cfg.Daemon.RelayListen = "127.0.0.1:1"
	d := New(cfg)
	proxyCalls := 0
	d.ndmcFn = func(verb string) string {
		if verb == "show ip route" {
			return "10.0.0.0/32 dev eth3\n"
		}
		if verb == "show interface Proxy0" {
			proxyCalls++
			if proxyCalls == 1 {
				return "        state: up\n     connected: yes"
			}
			// последующие вызовы «дрейфуют» — статус не должен их видеть
			return "state: unknown"
		}
		return ""
	}
	d.shFn = func(script string) string {
		switch {
		case strings.HasPrefix(script, `echo "dns rules:`):
			return "dns rules: 2"
		case strings.HasPrefix(script, `grep "open files"`):
			return "open files            8192"
		case strings.HasPrefix(script, `cat /proc/uptime`):
			return "1337.42 4321.00"
		}
		return ""
	}
	d.clashModeFn = func() string { return "rule" }

	st := d.status()
	if proxyCalls != 1 {
		t.Fatalf("show interface Proxy0 вызван %d раз, хочу 1 (когерентная тройка из одного рендера)", proxyCalls)
	}
	if st.Proxy0 != "state: up" {
		t.Fatalf("Proxy0 = %q, хочу state: up (первый рендер)", st.Proxy0)
	}
	if st.Stack != "proxy0" {
		t.Fatalf("Stack = %q, хочу proxy0 — когерентно Proxy0=up (не fallback от дрейфнувшего 2-го вызова)", st.Stack)
	}
	if !strings.Contains(st.Debug, "state: up") {
		t.Fatalf("Debug = %q, хочу тот же рендер state: up", st.Debug)
	}
}
