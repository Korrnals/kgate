package daemon

// ridethrough_partial_v1192_test.go — К5-hardening п.7 (quality F6, класс
// 24.12): окно ride-through больше не роняет захват на обрезанном теле.
//   - писатель демона — tmp+rename (truncate-then-write окно устранено);
//   - читатель (rideThroughClose) на обрезанном-но-непустом теле делает
//     РЕТРАЙ-ОДНО-ЧТЕНИЕ с короткой паузой: тело дозрело → скромное
//     отложение превращается в нормальное закрытие; не дозрело → громкий
//     FAIL остаётся (настоящая порча), файл не сносится.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/policy"
)

func rtValidStateBody() []byte {
	b, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
		OpenedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC).Format(time.RFC3339),
	})
	if err != nil {
		panic(err)
	}
	return b
}

// TestRideThroughOpen_WriterLeavesNoTmpTails — писатель окна tmp+rename:
// после открытия в каталоге окна нет tmp-хвостов (truncate-окно устранено).
func TestRideThroughOpen_WriterLeavesNoTmpTails(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	if err := d.rideThroughOpen(rtLogger(&[]string{})); err != nil {
		t.Fatalf("rideThroughOpen: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") && strings.HasPrefix(e.Name(), policy.RideThroughStateFile) {
			t.Fatalf("tmp-хвост окна остался: %s", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, policy.RideThroughStateFile)); err != nil {
		t.Fatalf("стейт окна не записан: %v", err)
	}
}

// TestRideThroughClose_PartialBodyRetriedThenCloses — обрезанное-но-непустое
// тело + писатель дописал в паузу ретрая → закрытие проходит НОРМАЛЬНО
// (скромное отложение не переросло в FAIL, захват возвращён, файл снят).
func TestRideThroughClose_PartialBodyRetriedThenCloses(t *testing.T) {
	d, fake, dir := rtTestDaemon(t, "state: up")
	// живое состояние = ОТКРЫТОЕ окно (ee:01 временно NO-VPN): захват
	// ee:01→VPN обязан вернуться вербом (фикстура rtRunCfgVPN уже «дома»)
	fake.responses[policy.ShowRunningConfigCmd] = rtRunCfgWindowed
	path := filepath.Join(dir, policy.RideThroughStateFile)
	valid := rtValidStateBody()
	if err := os.WriteFile(path, valid[:len(valid)/2], 0600); err != nil { // обрезанное непустое
		t.Fatal(err)
	}
	old := rideThroughRetryPause
	rideThroughRetryPause = func(time.Duration) {
		if err := os.WriteFile(path, valid, 0600); err != nil { // в паузе «писатель дописал»
			t.Errorf("переписать тело: %v", err)
		}
	}
	t.Cleanup(func() { rideThroughRetryPause = old })

	if err := d.rideThroughClose(rtLogger(&[]string{})); err != nil {
		t.Fatalf("дозревшее тело обязано закрыться без FAIL: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("файл окна не снят успешным закрытием: %v", err)
	}
	if n := rtVerbCount(fake, "policy VPN"); n == 0 {
		t.Fatalf("возврат захвата не исполнился (вербов VPN нет): %v", fake.cmds)
	}
}

// TestRideThroughClose_PartialBodyStillBroken_LoudFail — тело не дозрело
// (настоящая порча): громкий FAIL с «удали вручную», файл ОСТАВЛЕН
// (молча снимать потерей захвата запрещено).
func TestRideThroughClose_PartialBodyStillBroken_LoudFail(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	path := filepath.Join(dir, policy.RideThroughStateFile)
	valid := rtValidStateBody()
	if err := os.WriteFile(path, valid[:len(valid)/2], 0600); err != nil {
		t.Fatal(err)
	}
	old := rideThroughRetryPause
	rideThroughRetryPause = func(time.Duration) {} // тело не дозрело
	t.Cleanup(func() { rideThroughRetryPause = old })

	var logs []string
	err := d.rideThroughClose(rtLogger(&logs))
	if err == nil || !strings.Contains(err.Error(), "удалю вручную") {
		t.Fatalf("не дозревшее обрезанное тело обязано дать громкий FAIL: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("файл окна обязан остаться (потеря захвата недопустима): %v", err)
	}
}
