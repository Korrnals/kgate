package daemon

// osc_running_v1192_test.go — К5-hardening п.4 (design F4): между вербом и
// вердиктом status.osc показывает "running" (+ osc_taken_at), а не предыдущий
// вердикт — CLI-таймаут отправляет оператора в статус, и он обязан видеть
// «круг идёт» (весь круг до ~12 мин). Прерванный круг восстанавливает
// прежнее значение — "running" не залипает.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// oscStatusReady — полей mgr для d.status() (aliveRead(procs[0]) паникует
// на пустом procManager fixture'а testDaemon).
func oscStatusReady(d *Daemon) { d.mgr = newProcManager(d.cfg) }

// TestStatus_OscRunningBetweenVerbAndVerdict — egress-сеам блокирует PV:
// статус, снятый ВНУТРИ круга, несёт osc="running" с осмысленным taken_at
// (и НЕ предыдущий вердикт); по завершении круга поле заменяется вердиктом.
func TestStatus_OscRunningBetweenVerbAndVerdict(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	oscStatusReady(d)
	m := oscDNSMonitor(t, false, true)
	d.dnsH = m
	// прежний вердикт — «зелёный прошлый круг»: если бы running-маркера не
	// было, оператор внутри круга видел бы именно его (полевой дефект F4)
	d.setLastOsc(0) // 0 = osc.VerdictGreen
	// честная физика зелёного круга: туннель поднялся — детур ожил (кэш
	// монитора подтянулся на вербе, образец TestToggleCircle_Green)
	f.onVerb = func() {
		m.mu.Lock()
		m.dnsInOK = true
		m.dnsInAt = time.Now()
		m.mu.Unlock()
	}
	if st := d.status(); st.Osc != "green" {
		t.Fatalf("база: osc=%q, хочу green", st.Osc)
	}

	release := make(chan struct{})
	blockOnce := false
	d.entryProbeGet = func(string, time.Duration) (int, []byte, error) {
		if !blockOnce {
			blockOnce = true
			<-release // PV-проба egress висит — круг в полёте
		}
		return 200, []byte(`{"delay":20}`), nil
	}

	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"on"}`))
		d.toggleHandler()(rec, req)
		done <- rec.Code
	}()

	deadline := time.Now().Add(2 * time.Second)
	var mid string
	var midTakenAt string
	for time.Now().Before(deadline) {
		st := d.status()
		if st.Osc == "running" {
			mid, midTakenAt = st.Osc, st.OscTakenAt
			break
		}
		time.Sleep(time.Millisecond)
	}
	if mid != "running" {
		t.Fatalf("внутри круга osc=%q, хочу running (полевой дефект F4: оператор видел предыдущий вердикт)", mid)
	}
	if midTakenAt == "" || strings.Contains(midTakenAt, "0001") {
		t.Fatalf("osc_taken_at внутри круга пуст/нулевой: %q", midTakenAt)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("зелёный круг обязан завершиться 200")
	}
	st := d.status()
	if st.Osc != "green" {
		t.Fatalf("после круга osc=%q, хочу green (замена вердиктом)", st.Osc)
	}
	// taken_at второго состояния не пиним: RFC3339 с точностью до секунды —
	// быстрый круг укладывается в ту же секунду; контракт несёт сам переход
	_ = midTakenAt
}

// TestStatus_OscRunningClearedOnInterruptedCircle — ndmc отклонил верб
// (прерванный круг, 500): поле osc возвращается в прежнее значение, "running"
// не залипает.
func TestStatus_OscRunningClearedOnInterruptedCircle(t *testing.T) {
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down"}
	d, _ := oscToggleDaemon(t, f)
	oscStatusReady(d)
	d.dnsH = oscDNSMonitor(t, false, true)
	d.setLastOsc(0) // прежний круг был зелёным

	f.nowBroken = true // верб toggle отклонят ERR-поверхностью
	code, _ := oscToggleOn(t, d, "on")
	if code != 500 {
		t.Fatalf("отклонённый верб обязан дать 500: %d", code)
	}
	if st := d.status(); st.Osc != "green" {
		t.Fatalf("после прерванного круга osc=%q, хочу прежний green (running не залипает)", st.Osc)
	}

	// и без прежнего вердикта: "" (кругов завершённых не было)
	d2, _ := oscToggleDaemon(t, f)
	oscStatusReady(d2)
	f2 := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: down", nowBroken: true}
	d2.ndmcFn = f2.run
	d2.dnsH = oscDNSMonitor(t, false, true)
	code, _ = oscToggleOn(t, d2, "on")
	if code != 500 {
		t.Fatalf("отклонённый верб обязан дать 500: %d", code)
	}
	if st := d2.status(); st.Osc != "" {
		t.Fatalf("без завершённых кругов osc=%q, хочу пусто", st.Osc)
	}
}
