package client

// toggle_heartbeat_v1196_test.go — E4-F5 (KN-1810, mipsel 28.12): при API>45c
// `kgate toggle on` молчал >4 минуты: POST OSC-круга блокировал клиента до
// вердикта, stdout — ни строчки (оператор/полевой протокол не отличали
// «круг идёт» от «клиент висит»). Фикс — heartbeat-строки ожидания по
// фазам: проба статуса между тиками («жду API… проба k/N» при недоступном
// статусе; «PV-круг идёт …» при osc=running), семья лестницы API-first
// waitOscAxesAPI (1e2d35b). POST остаётся ОДНИМ (мутирующий запрос не
// ретраится — круг идемпотен только целиком).

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// captureStdoutClient — снимает stdout вокруг fn (тот же приём, что
// captureStdout в deploy).
func captureStdoutClient(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	os.Stdout = old
	w.Close()
	out := <-done
	return out
}

func TestToggle_Heartbeat_RunningRound(t *testing.T) {
	oldEvery, oldTimeout, oldWait, oldMargin := toggleBeatEvery, toggleBeatProbeTimeout, ToggleOscWait, ToggleOscMargin
	toggleBeatEvery = 20 * time.Millisecond
	toggleBeatProbeTimeout = time.Second
	ToggleOscWait = 5 * time.Second
	ToggleOscMargin = time.Second
	t.Cleanup(func() {
		toggleBeatEvery, toggleBeatProbeTimeout = oldEvery, oldTimeout
		ToggleOscWait, ToggleOscMargin = oldWait, oldMargin
	})

	release := make(chan struct{})
	var statusHits int32
	var releaseOnce sync.Once
	c := oscTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/toggle":
			<-release
			fmt.Fprint(w, `{"ndmc":"ok","proxy0":"up","osc":"green","osc_report":"✓ PV","osc_budget":"60s"}`)
		case "/api/v1/status":
			n := atomic.AddInt32(&statusHits, 1)
			if n == 1 {
				// бюджет не объявлен (первая проба toggleBudget) — ждём fallback-окно
				fmt.Fprint(w, `{"proxy0":"down"}`)
				return
			}
			fmt.Fprintf(w, `{"osc":"running","osc_taken_at":%q}`, time.Now().Add(-90*time.Second).Format(time.RFC3339))
			// QA-Q7: release по СЧЁТЧИКУ statusHits (было time.Sleep(150ms)
			// при beat-таймере 20ms — ratio 7.5:1 под загрузкой CI/mipsel
			// сжимается, heartbeat не успевал напечататься, тест флапал).
			// 3-я проба статуса = две heartbeat-строки уже синхронно
			// напечатаны в тике (вывод идёт после возврата хендлера, а
			// вердикт — только после select-итерации), порядок heartbeat →
			// вердикт детерминирован без привязки к wall clock.
			if n >= 3 {
				releaseOnce.Do(func() { close(release) })
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	out := captureStdoutClient(t, func() {
		if rc := Toggle(c, "on"); rc != 0 {
			t.Errorf("зелёный круг: rc=%d, want 0", rc)
		}
	})
	if !strings.Contains(out, "круг идёт") {
		t.Fatalf("нет heartbeat-строк PV-круга при долгом ожидании:\n%s", out)
	}
	if !strings.Contains(out, "проба 1/") {
		t.Fatalf("heartbeat без счётчика проб k/N:\n%s", out)
	}
	// вердикт печатается ПОСЛЕ heartbeats (иначе «буферизован до вердикта»)
	if strings.Index(out, "круг идёт") > strings.Index(out, "✓ PV") && strings.Contains(out, "✓ PV") {
		t.Fatalf("heartbeat опоздал за вердикт:\n%s", out)
	}
}

func TestToggle_Heartbeat_ApiSilent(t *testing.T) {
	oldEvery, oldTimeout, oldWait, oldMargin := toggleBeatEvery, toggleBeatProbeTimeout, ToggleOscWait, ToggleOscMargin
	toggleBeatEvery = 20 * time.Millisecond
	toggleBeatProbeTimeout = 30 * time.Millisecond
	ToggleOscWait = 5 * time.Second
	ToggleOscMargin = time.Second
	t.Cleanup(func() {
		toggleBeatEvery, toggleBeatProbeTimeout = oldEvery, oldTimeout
		ToggleOscWait, ToggleOscMargin = oldWait, oldMargin
	})

	release := make(chan struct{})
	var statusHits int32
	var releaseOnce sync.Once
	c := oscTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/toggle":
			<-release
			fmt.Fprint(w, `{"ndmc":"ok","proxy0":"up","osc":"green","osc_report":"✓ PV"}`)
		case "/api/v1/status":
			n := atomic.AddInt32(&statusHits, 1)
			if n == 1 {
				fmt.Fprint(w, `{}`) // бюджет не объявлен
				return
			}
			// статус висит дольше бюджета пробы = «жду API»
			// W2-6 (quality, каскад-Е C4): release по СЧЁТЧИКУ arrivals
			// вместо time.Sleep(200ms) (тот же sleep-класс, что снят в
			// RunningRound precedent QA-Q7: ratio beat/timeout сжимается под
			// загрузкой CI/mipsel — heartbeat не успевал напечататься, тест
			// флакал). heartbeat-петля синхронна: проба k тайматится, строка
			// печатается, и только затем стартует проба k+1 ⇒arrival №4 =
			// «жду API…» минимум двух beats уже в stdout (arrival 2 = beat1,
			// arrival 3 = beat2).
			if n >= 4 {
				releaseOnce.Do(func() { close(release) })
			}
			<-release
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	out := captureStdoutClient(t, func() { Toggle(c, "on") })
	if !strings.Contains(out, "жду API… проба") {
		t.Fatalf("нет строки «жду API… проба k/N» при недоступном статусе:\n%s", out)
	}
	// вердикт — после heartbeats (иначе «буферизован до вердикта»)
	if i := strings.Index(out, "✓ PV"); i >= 0 && strings.Contains(out[:i], "жду API… проба") == false {
		t.Fatalf("вердикт доехал раньше первой heartbeat-строки:\n%s", out)
	}
}

// Быстрый круг — ни одной лишней строки heartbeat (таймер не успевает
// тикнуть; вывод побайтно прежний).
func TestToggle_Heartbeat_FastRoundSilent(t *testing.T) {
	oldEvery := toggleBeatEvery
	toggleBeatEvery = 30 * time.Second
	t.Cleanup(func() { toggleBeatEvery = oldEvery })

	c := oscTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/toggle":
			fmt.Fprint(w, `{"ndmc":"ok","proxy0":"up","osc":"green","osc_report":"✓ PV","osc_budget":"10s"}`)
		case "/api/v1/status":
			fmt.Fprint(w, `{"osc_budget":"10s"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	out := captureStdoutClient(t, func() {
		if rc := Toggle(c, "on"); rc != 0 {
			t.Errorf("rc=%d, want 0", rc)
		}
	})
	if strings.Contains(out, "проба") || strings.Contains(out, "жду API") {
		t.Fatalf("быстрый круг эмитит heartbeat:\n%s", out)
	}
}
