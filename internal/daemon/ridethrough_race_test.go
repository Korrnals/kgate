package daemon

// Тест-пины гонки окна close (P3 v1.18.11): пустое чтение стейта = окно
// записи (os.WriteFile truncate-before-write), НЕ битый стейт. Пусто в окне
// close = не-FAIL (скромная строка, файл остаётся писателю). Детерминированный
// пин + bounded-хаммер для -race. Хост-независимость — как в
// ridethrough_test.go (t.TempDir + fakeNDM).

import (
	"os"
	"strings"
	"sync"
	"testing"

	"kgate/internal/policy"
)

// Детерминированный пин: пустой стейт в окне close → nil-ошибка, файл
// сохранён, скромная строка, НОЛЬ ndm-вызовов (разбор не доходит до живых
// чтений — False-FAIL «удали вручную» потерял бы захват).
func TestRideThroughClose_EmptyStateDeferredNotFail(t *testing.T) {
	d, fake, dir := rtTestDaemon(t, "state: up")
	path := d.rideThroughPath()
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("пустой стейт в окне записи = не FAIL, got: %v", err)
	}
	if _, serr := os.Stat(path); serr != nil {
		t.Fatalf("файл окна снят на пустом чтении (писатель не доехал): %v", serr)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "чтение попало в окно записи") {
		t.Fatalf("нет скромной строки о гонке: %v", logs)
	}
	if strings.Contains(joined, "удалю вручную") || strings.Contains(joined, "не разбирается") {
		t.Fatalf("ложный FAIL-нарратив на пустом стейте: %v", logs)
	}
	if len(fake.cmds) != 0 {
		t.Fatalf("пустое чтение не должно ходить в ndm: %v", fake.cmds)
	}
	_ = dir
}

// После того как писатель доехал (полный стейт) — обычный close закрывает
// окно: возврат по классам, save, файл снят.
func TestRideThroughClose_EmptyThenFull_ClosesOnNextPass(t *testing.T) {
	d, fake, _ := rtTestDaemon(t, "state: up")
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed // отпечаток окна: оба NO-VPN
	path := d.rideThroughPath()

	// фаза гонки: читатель поймал пустой файл
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("пустой стейт: %v", err)
	}
	// писатель доехал
	state := policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN, "aa:bb:cc:dd:ee:02": policy.PolicyNone},
		OpenedAt: policy.NowUTC(),
	}
	b, merr := policy.MarshalRideThroughState(state)
	if merr != nil {
		t.Fatal(merr)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	logs = nil
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("полный стейт: %v", err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("файл окна не снят после честного close: %v", serr)
	}
	if n := rtVerbCount(fake, "host aa:bb:cc:dd:ee:01 policy VPN"); n != 1 {
		t.Fatalf("возврат laptop = %d, want 1 (%v)", n, fake.cmds)
	}
}

// Bounded-хаммер гонки (пин для -race): писатель циклически пустой/полный
// стейт, читатель — close. По завершении: полный стейт + последний close =
// файл снят, ни одна ошибка не была «пустым FAIL».
func TestRideThroughClose_EmptyRaceHammer(t *testing.T) {
	d, fake, _ := rtTestDaemon(t, "state: up")
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	path := d.rideThroughPath()
	full, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN, "aa:bb:cc:dd:ee:02": policy.PolicyNone},
		OpenedAt: policy.NowUTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, full, 0o644); err != nil {
		t.Fatal(err)
	}
	var logs []string
	var mu sync.Mutex
	logger := func(s string) { mu.Lock(); logs = append(logs, s); mu.Unlock() }

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // писатель: truncate-before-write как os.WriteFile
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = os.WriteFile(path, []byte(""), 0o644)
			_ = os.WriteFile(path, full, 0o644)
		}
		close(stop)
	}()
	go func() { // читатель (тик/close) в том же окне
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = d.rideThroughClose(logger)
			}
		}
	}()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(logs, "\n")
	if strings.Contains(joined, "удалю вручную") {
		t.Fatalf("ложный «удали вручную» на пустом чтении: %v", logs)
	}
	// финальная сходимость: кто бы ни был последним (писатель-full или
	// снявший окно читатель), честный close доводит до снятого файла
	if err := d.rideThroughClose(rtLogger(&logs)); err != nil {
		t.Fatalf("финальный close: %v", err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatal("файл окна не снят финальным close")
	}
}
