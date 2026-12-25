package daemon

// osc_state_hygiene_v1192_test.go — К5-hardening п.6 (security F1/F2/F3 +
// QA P2-5): гигиена артефакта osc-state.
//   F1: файл 0600 (health-снапшот не мирово-читаем);
//   F2: tmp через os.CreateTemp — предпосаженный симлинк на старом
//       фиксированном имени path+".tmp" больше не пишется насквозь
//       (регресс CWE-59-класса: прежний os.WriteFile(tmp, …) следовал
//       за симлинком и кромсал цель);
//   F3: GC не сносит артефакт ЖИВОГО круга — штамп deploy.epoch (GUARD
//       К5-core) держит gcOscStateTick; эффективный TTL считается от конца
//       круга. Тест «круг в полёте 6+ мин с тиками GC» сжат сеансами:
//       свежесть штампа решает, не реальная пауза.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
)

// TestOscState_Perms0600_NoFixedTmpSymlink — F1+F2: артефакт 0600; симлинк
// на старом фиксированном tmp-имени не пишется насквозь (жертва цела),
// после записи tmp-хвостов в каталоге нет.
func TestOscState_Perms0600_NoFixedTmpSymlink(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	logger := func(string) {}

	// жертва + симлинк на СТАРОМ фиксированном tmp-имени (атака CWE-59-класса)
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("K"), 0600); err != nil {
		t.Fatal(err)
	}
	fixedTmp := filepath.Join(dir, "osc-state-toggle.json.tmp")
	if err := os.Symlink(victim, fixedTmp); err != nil {
		t.Fatal(err)
	}

	s := d.snapshotHealth("toggle", time.Now())
	if err := d.writeOscState(s, logger); err != nil {
		t.Fatalf("writeOscState: %v", err)
	}

	path := filepath.Join(dir, "osc-state-toggle.json")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("артефакт не записан: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("артефакт %v, хочу 0600 (security F1: снапшот не мирово-читаем)", perm)
	}
	b, err := os.ReadFile(victim)
	if err != nil || string(b) != "K" {
		t.Fatalf("жертва симлинка кромсана (CWE-59 регресс): %q, %v", b, err)
	}
	if _, err := os.Lstat(fixedTmp); err != nil {
		t.Fatalf("симлинк-жертва должен был остаться (CreateTemp не пишет в чужое имя): %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		// посаженный симлинк атаки остаётся (его создал тест, не писатель)
		if e.Name() == "osc-state-toggle.json.tmp" {
			continue
		}
		if strings.Contains(e.Name(), ".tmp") && strings.HasPrefix(e.Name(), "osc-state-") {
			t.Fatalf("tmp-хвост osc-state остался в каталоге: %s", e.Name())
		}
	}
}

// TestGcOscStateTick_SkipsWhileMutationInFlight — F3: артефакт старше TTL,
// но круг мутации в полёте (штамп deploy.epoch свеж) → GC его НЕ сносит;
// после конца круга (штамп снят) обычный тик снимает просроченный.
func TestGcOscStateTick_SkipsWhileMutationInFlight(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	logger := func(string) {}

	stale := osc.Snapshot{Schema: osc.SnapshotSchema, Cmd: "toggle",
		TakenAt: time.Now().Add(-deployInFlightWindow - time.Minute).UTC().Format(time.RFC3339)}
	if err := d.writeOscState(stale, logger); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "osc-state-toggle.json")

	// круг в полёте (штамп GUARD'а) — GC молчит: артефакт жив
	if !d.beginMutationCircle() {
		t.Fatal("beginMutationCircle: штамп не взят")
	}
	d.gcOscStateTick(logger)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("артефакт ЖИВОГО круга снесён GC (security F3): %v", err)
	}
	// конец круга: штамп снят — просроченный артефакт снимается обычным тиком
	// (эффективный TTL от конца круга)
	d.endMutationCircle()
	d.gcOscStateTick(logger)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("просроченный артефакт не снят после конца круга: %v", err)
	}
}

// TestGcOscStateTick_DeployEpochAlsoDefers — тот же штамп ставит CLI-деплой:
// свежий deploy.epoch держит GC даже без круга демона (артефакт
// osc-state-deploy.json — rollback-источник CLI-круга).
func TestGcOscStateTick_DeployEpochAlsoDefers(t *testing.T) {
	d, _, dir := rtTestDaemon(t, "state: up")
	logger := func(string) {}

	stale := osc.Snapshot{Schema: osc.SnapshotSchema, Cmd: "deploy",
		TakenAt: time.Now().Add(-deployInFlightWindow - time.Minute).UTC().Format(time.RFC3339)}
	if err := d.writeOscState(stale, logger); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "osc-state-deploy.json")
	epoch := d.deployEpochPath()
	if err := os.WriteFile(epoch, []byte(fmt.Sprint(time.Now().Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(epoch) })

	d.gcOscStateTick(logger)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("артефакт деплоя снесён GC при свежем deploy.epoch (security F3): %v", err)
	}
	if !d.deployInFlight() {
		t.Fatalf("deployInFlight=false при свежем штампе — семантика сломана")
	}
}
