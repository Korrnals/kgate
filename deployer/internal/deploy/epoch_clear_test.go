package deploy

// epoch_clear_test — clear-on-done (v1.19.0 leg-1, архком 23.12 п.3b):
// CLI снимает deploy.epoch FINALLY по любому вердикту деплоя — успех,
// *GateFailure (откат/keep), отказ PushConfig; провал снятия — WARN, вердикт
// НЕ меняет (TTL ≤4.5 мин — crash-fallback, как при смерти CLI до снятия).
// «Деплой кончился = тик свободен» для четырёх потребителей маркера
// (flapSelfHeal / subscribeRefresh / entry_failover / ridethroughTick).
// Скрипт снятия запинен байт-в-байт против ЛИТЕРАЛА (паттерн
// TestHealthGate_ScriptsByteExact: константа против самой себя — тавтология).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/model"
)

const wantEpochClearScript = `rm -f /opt/etc/kgate/deploy.epoch`

// Точные дискриминаторы снятия (колесо 6 security P3-1): единый честный
// штамп в отказной ветке сам содержит rm -f строку — Contains-поиск шага
// снятия стал бы тавтологией (проходил бы на одном штампе). Снятие ищется
// и индексируется только равенством всего скрипта.
func ranScriptEqual(tr *fakeTransport, want string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, s := range tr.scripts {
		if s == want {
			return true
		}
	}
	return false
}

func scriptIndexEqual(tr *fakeTransport, want string) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for i, s := range tr.scripts {
		if s == want {
			return i
		}
	}
	return -1
}

func TestClearDeployEpoch_ScriptByteExact(t *testing.T) {
	if deployEpochClearScript != wantEpochClearScript {
		t.Fatalf("скрипт снятия маркера изменился против пина (rm -f идемпотентен, путь фиксирован):\n%s", deployEpochClearScript)
	}
}

// allRedProbe — всегда красная (все 12 попыток → GateFailure с откатом).
func allRedProbe() func() bool { return func() bool { return false } }

// backupRestoredTransport — отвечает «restored» на возврат бэкапа (чистый
// откат green→red), остальное — пусто/успех.
func backupRestoredTransport() *fakeTransport {
	return &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored", nil
		}
		return "", nil
	}}
}

func lastScript(tr *fakeTransport) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.scripts) == 0 {
		return ""
	}
	return tr.scripts[len(tr.scripts)-1]
}

// Зелёный вердикт: маркер записан ДО рестарта, снят ПОСЛЕ записи состояния
// (порядок: штамп → swap+рестарт → гейт → состояние → снятие).
func TestApplyConfigWithGate_Green_ClearsEpoch(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { return true }, func() bool { return true }, func() bool { return true }, confirmAlive); err != nil {
		t.Fatalf("живой гейт обязан пройти: %v", err)
	}
	if !ranScriptEqual(tr, wantEpochClearScript) {
		t.Fatalf("по зелёному вердикту маркер обязан быть снят: %v", tr.scripts)
	}
	assertEpochBeforeRestart(t, tr) // штамп ДО рестарт-цепочки (регресс P1)
	if idxStamp, idxClear := scriptIndex(tr, "date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$"), scriptIndexEqual(tr, wantEpochClearScript); idxStamp > idxClear {
		t.Fatalf("снятие обязано идти ПОСЛЕ штампа: stamp=%d clear=%d", idxStamp, idxClear)
	}
	if idxState, idxClear := scriptIndex(tr, "subscribe-state.json.new"), scriptIndexEqual(tr, wantEpochClearScript); idxState > idxClear {
		t.Fatalf("снятие — финальный шаг, после записи состояния: state=%d clear=%d", idxState, idxClear)
	}
	if r.deployEpochStamped {
		t.Fatal("после снятия флаг штампа обязан быть сброшен (идемпотентность повторного вызова)")
	}
}

// Красный вердикт (green→red, откат выполнен): маркер снят так же —
// «любой вердикт», не только успех.
func TestApplyConfigWithGate_GateFail_ClearsEpoch(t *testing.T) {
	withZeroGatePauses(t)
	tr := backupRestoredTransport()
	r := ndmTestRunner(t, tr)
	probes := 0
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return true },
		func() bool { probes++; return probes == 1 }, confirmAlive) // baseline зелёная, все пробы красные
	if err == nil {
		t.Fatal("green→red обязан вернуть *GateFailure")
	}
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("хочу *GateFailure: %v", err)
	}
	if !ranScriptContaining(tr, "config.json.bak") {
		t.Fatalf("зелёная база обязана дать откат: %v", tr.scripts)
	}
	if !ranScriptEqual(tr, wantEpochClearScript) {
		t.Fatalf("по FAILED-вердикту маркер обязан быть снят (откатанное окно не висло до TTL): %v", tr.scripts)
	}
}

// Отказ PushConfig (роутер не тронут свопом): штамп уже стоит — defer снимает
// его и на этой ветке (apply отменён, окна нет — держатель маркера умер).
func TestApplyConfigWithGate_PushConfigFail_ClearsEpoch(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "sing-box check") {
			return "ERR(invalid)", errors.New("check failed")
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return true }, func() bool { return true }, confirmAlive)
	if err == nil {
		t.Fatal("провал check обязан вернуть ошибку")
	}
	if !ranScriptEqual(tr, wantEpochClearScript) {
		t.Fatalf("отказ PushConfig после штампа обязан снять маркер: %v", tr.scripts)
	}
}

// dry-run: штамп не пишется (ветка !r.dry) — снятие не исполняется вообще.
func TestApplyConfigWithGate_Dry_NoStampNoClear(t *testing.T) {
	tr := &fakeTransport{}
	r := New(&model.Config{}, true)
	r.ssh = tr
	if err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return true }, func() bool { return true }, confirmAlive); err != nil {
		t.Fatalf("dry-run обязан пройти: %v", err)
	}
	if ranScriptContaining(tr, "deploy.epoch") {
		t.Fatalf("dry-run не трогает маркер (ни штампа, ни снятия): %v", tr.scripts)
	}
}

// Провал снятия — WARN, НЕ отказ вердикта: зелёный прогон остаётся зелёным
// (rc не меняется), failures не растёт (маркер погасит TTL).
func TestApplyConfigWithGate_ClearFailureKeepsVerdict(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if script == wantEpochClearScript {
			return "", errors.New("ssh: transport down")
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	if err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { return true }, func() bool { return true }, func() bool { return true }, confirmAlive); err != nil {
		t.Fatalf("провал снятия маркера не должен менять зелёный вердикт: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("снятие — не шаг вердикта, failures расти не должен: %d", r.Failures())
	}
}

// Повторное снятие — no-op (флаг сброшен): ни лишнего ssh-хопа, ни второго
// WARN; до штампа (например --only files/config) — тоже no-op.
func TestClearDeployEpoch_Idempotent(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.ClearDeployEpoch() // не ставили — тихо
	if len(tr.scripts) != 0 {
		t.Fatalf("без штампа снятие не ходит на роутер: %v", tr.scripts)
	}
	r.deployEpochStamped = true
	r.ClearDeployEpoch()
	r.ClearDeployEpoch()
	n := 0
	tr.mu.Lock()
	for _, s := range tr.scripts {
		if s == wantEpochClearScript {
			n++
		}
	}
	tr.mu.Unlock()
	if n != 1 {
		t.Fatalf("снятие ровно один раз на штамп, было %d: %v", n, tr.scripts)
	}
}

// Services() полного деплоя: штамп ставится и запоминается для снятия
// (носитель — internal/deployer/stages.go вызывает ClearDeployEpoch после
// PostDeployGate по любому вердикту автогейта); dry-run — не запоминается.
func TestServices_StampedForClearOnDone(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.Services()
	if !ranScriptContaining(tr, "date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$") {
		t.Fatalf("Services обязан ставить штамп атомарной refresh-формой (tmp+mv): %v", tr.scripts)
	}
	if !r.deployEpochStamped {
		t.Fatal("Services (не dry) обязан помечать штамп для FINALLY-снятия")
	}
	r.ClearDeployEpoch()
	if !ranScriptEqual(tr, wantEpochClearScript) {
		t.Fatalf("после Services снятие обязано исполнить rm -f: %v", tr.scripts)
	}
	if lastScript(tr) != wantEpochClearScript {
		t.Fatalf("снятие — последний ssh-ход деплоя: %q", lastScript(tr))
	}

	tr2 := &fakeTransport{}
	r2 := New(&model.Config{}, true)
	r2.ssh = tr2
	r2.Services()
	if r2.deployEpochStamped {
		t.Fatal("dry-run не ставит штамп — снятие не нужно")
	}
	r2.ClearDeployEpoch()
	if len(tr2.scripts) != 0 {
		t.Fatalf("dry-run не шлёт скриптов: %v", tr2.scripts)
	}
}
