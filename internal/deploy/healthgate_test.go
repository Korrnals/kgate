package deploy

// healthgate_test — post-swap health-gate CLI apply (тикет d28ee5d2): после
// swap+рестарта PushConfig — подтверждение подъёма + egress-проба через
// роутерный socks; мертво = автоматический откат (config.json.bak + рестарт),
// состояние подписки НЕ пишется (push-first), *GateFailure наружу.
// Сеамы waitUp/probe — параметры (client импортирует deploy — прод-замыкания
// живут в main), тесты подают моки; rollback-скрипты пиннуты байт-в-байт.
// Выломы проверены отдельно (мутации → красный → restore).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/model"
)

func withZeroProbePause(t *testing.T) {
	t.Helper()
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
}

// countingProbe — проба с журналом и скриптом зелёный/красный.
func countingProbe(script []bool) func() bool {
	i := 0
	return func() bool {
		v := script[min(i, len(script)-1)] // builtin min (go 1.21+)
		i++
		return v
	}
}

func countScripts(tr *fakeTransport, sub string) int {
	n := 0
	for _, s := range tr.scripts {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// ЛИТЕРАЛЫ байт-в-байт пинов (не константы кода!): сравнение записанного
// скрипта с тем же const — тавтология, мутация константы самосогласуется.
// Литерал в тесте кусается на любое изменение прод-константы.
const (
	wantRestoreScript = `if [ -f /opt/etc/sing-box/config.json.bak ]; then cp -f /opt/etc/sing-box/config.json.bak /opt/etc/sing-box/config.json.rollback && mv -f /opt/etc/sing-box/config.json.rollback /opt/etc/sing-box/config.json && echo restored; else echo NO-BACKUP; fi`
	wantRestartChain  = `/opt/etc/init.d/S99kgate stop && { sleep 1; /opt/etc/init.d/S99kgate start; } && /opt/etc/init.d/S99kgate status`
	wantEpochScript   = `mkdir -p /opt/etc/kgate && date +%s > /opt/etc/kgate/deploy.epoch`
	wantGateRemedy    = "если туннель не поднялся — kgate toggle on (супервизор уважает intent=down)"
)

// Байт-в-байт пин прод-констант против литералов: сдвиг скрипта отката,
// рестарт-цепочки (разделяемой с PushConfig) или epoch-штампа ловится здесь
// и в скрипт-пинах ниже.
func TestHealthGate_ScriptsByteExact(t *testing.T) {
	if configBackupRestoreScript != wantRestoreScript {
		t.Fatalf("скрипт возврата бэкапа изменился против пина (атомарность cp→.rollback→mv / маркеры):\n%s", configBackupRestoreScript)
	}
	if s99RestartChain != wantRestartChain {
		t.Fatalf("рестарт-цепочка изменилась против пина (верифицирующий recycle S99):\n%s", s99RestartChain)
	}
	if deployEpochScript != wantEpochScript {
		t.Fatalf("epoch-штамп изменился против пина (mkdir для subscribe-до-deploy + date > deploy.epoch):\n%s", deployEpochScript)
	}
	if gateRemedy != wantGateRemedy {
		t.Fatalf("remedy-строка изменилась против пина (операторский рецепт подъёма туннеля при принятом intent=down):\n%s", gateRemedy)
	}
}

func scriptIndex(tr *fakeTransport, sub string) int {
	for i, s := range tr.scripts {
		if strings.Contains(s, sub) {
			return i
		}
	}
	return -1
}

// P1 ре-ревью: epoch-штамп пишется ДО рестарта движка в каждом apply — окно
// deployInFlight обязано быть открыто заранее (порядок, не только факт).
func assertEpochBeforeRestart(t *testing.T, tr *fakeTransport) {
	t.Helper()
	epochIdx, restartIdx := scriptIndex(tr, "deploy.epoch"), scriptIndex(tr, wantRestartChain)
	if epochIdx < 0 || restartIdx < 0 || epochIdx > restartIdx {
		t.Fatalf("deploy.epoch обязан писаться ДО рестарт-цепочки: epoch=%d restart=%d, скрипты: %v", epochIdx, restartIdx, tr.scripts)
	}
}

// ГЛАВНЫЙ ПИН alive: 2 зелёных подряд → гейт пройден, состояние подписки
// ЗАПИСАНО (push-first: только после подтверждённого здоровья), отката нет.
func TestApplyConfigWithGate_HealthOKWritesState(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	waitUps := 0
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { waitUps++; return true },
		func() bool { probes++; return true })
	if err != nil {
		t.Fatalf("живой гейт обязан пройти: %v", err)
	}
	if probes != 2 {
		t.Fatalf("для streak=2 нужно ровно 2 пробы, было %d", probes)
	}
	if waitUps != 1 {
		t.Fatalf("ожидание подъёма один раз: %d", waitUps)
	}
	if !ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("health-ok обязан записать состояние подписки (push-first): %v", tr.scripts)
	}
	assertEpochBeforeRestart(t, tr) // P1 ре-ревью: штамп до рестарта
	// дискриминатор ИМЕННО отката — .rollback (config.json.bak входит и в
	// легитимный backup-шаг PushConfig)
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("при живом гейте отката быть не должно: %v", tr.scripts)
	}
}

// ГЛАВНЫЙ ПИН dead: пробы красные весь двор → откат (возврат бэкапа +
// рестарт) байт-в-байт, состояние НЕ записано, *GateFailure наружу.
func TestApplyConfigWithGate_DeadRollsBackStateNotWritten(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	probes := 0
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { return true },
		func() bool { probes++; return false })
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("мёртвый гейт обязан вернуть *GateFailure: %v (%T)", err, err)
	}
	if !strings.Contains(err.Error(), "прежний конфиг восстановлен") {
		t.Fatalf("текст ошибки обязан называть факт отката: %v", err)
	}
	// P2 ре-ревью: remedy для intent=down (стейл startedAt в красном окне —
	// flapSelfHeal уважает intent, Proxy0 сам не поднимется)
	if !strings.Contains(err.Error(), "kgate toggle on") {
		t.Fatalf("текст отката обязан нести remedy kgate toggle on: %v", err)
	}
	assertEpochBeforeRestart(t, tr) // P1 ре-ревью: штамп до рестарта
	// откат байт-в-байт: атомарный возврат бэкапа + верифицированный рестарт
	if !ranScriptContaining(tr, wantRestoreScript) {
		t.Fatalf("скрипт возврата бэкапа искажён (атомарность/маркеры): %v", tr.scripts)
	}
	if got := countScripts(tr, wantRestartChain); got != 2 {
		t.Fatalf("рестартов %d (PushConfig + откат), хочу 2: %v", got, tr.scripts)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("rollback НЕ должен писать состояние подписки (push-first): %v", tr.scripts)
	}
	if probes != gateProbeAttempts {
		t.Fatalf("проб %d, хочу всё окно %d", probes, gateProbeAttempts)
	}
}

// Отказ PushConfig (check на роутере) = роутер не тронут: гейт не стартует,
// состояние не пишется, ошибка БЕЗ GateFailure (CLI рендерит другой текст).
func TestApplyConfigWithGate_PushConfigFailNoGateNoState(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "sing-box check") {
			return "ERR(invalid)", errors.New("check failed")
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	probes := 0
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true },
		func() bool { probes++; return true })
	if err == nil {
		t.Fatal("провал check обязан вернуть ошибку")
	}
	var gf *GateFailure
	if errors.As(err, &gf) {
		t.Fatalf("отказ PushConfig не является GateFailure (роутер не тронут): %v", err)
	}
	if probes != 0 {
		t.Fatalf("гейт не должен стартовать при провале PushConfig: проб %d", probes)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("состояние при провале PushConfig не пишется: %v", tr.scripts)
	}
}

// Бэкапа нет (первый конфиг на чистом роутере) = откат невозможен: fail-loud,
// БЕЗ рестарта (слепой рестарт под видом отката оставил бы битый конфиг).
func TestApplyConfigWithGate_NoBackupCannotRollback(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "NO-BACKUP\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return false })
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("невозможный откат — тоже провал гейта (*GateFailure): %v (%T)", err, err)
	}
	if !strings.Contains(err.Error(), "ОТКАТ НЕВОЗМОЖЕН") || !strings.Contains(err.Error(), "config.json.bak") {
		t.Fatalf("текст обязан называть причину (нет бэкапа): %v", err)
	}
	if !strings.Contains(err.Error(), "kgate toggle on") {
		t.Fatalf("NO-BACKUP текст обязан нести remedy kgate toggle on: %v", err)
	}
	if got := countScripts(tr, wantRestartChain); got != 1 {
		t.Fatalf("рестартов %d (только PushConfig), откат без бэкапа рестартовать не должен: %v", got, tr.scripts)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("состояние не пишется и при невозможном откате: %v", tr.scripts)
	}
}

// Пустой вывод возврата (Entware-квирк транспорта) — НЕ успех: fail-loud
// «ОТКАТ НЕ УДАЛСЯ», рестарт не исполняется.
func TestApplyConfigWithGate_RestoreNotConfirmedNoRestart(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "", nil // пустой вывод = неубедительная проба
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return false })
	if err == nil || !strings.Contains(err.Error(), "ОТКАТ НЕ УДАЛСЯ") {
		t.Fatalf("пустой вывод возврата обязан быть fail-loud: %v", err)
	}
	if !strings.Contains(err.Error(), "kgate toggle on") {
		t.Fatalf("restore-not-confirmed обязан нести remedy kgate toggle on: %v", err)
	}
	if got := countScripts(tr, wantRestartChain); got != 1 {
		t.Fatalf("рестарт при неподтверждённом возврате недопустим: %d", got)
	}
}

// 4-й путь rollback (P2 ре-ревью): бэкап возвращён, но рестарт-цепочка
// провалилась — конфиг на диске ПРАВЫЙ, движок может не подняться на нём;
// fail-loud с remedy (супервизор поднимет движок, но туннель при принятом
// intent=down сам не встанет — рецепт оператору обязателен).
func TestApplyConfigWithGate_RestartNotConfirmedStillFails(t *testing.T) {
	withZeroProbePause(t)
	chainRuns := 0
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		if strings.Contains(script, "S99kgate") {
			chainRuns++
			if chainRuns == 2 { // 1-й — рестарт PushConfig, 2-й — рестарт отката
				return "", errors.New("ssh: restart chain failed")
			}
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true }, func() bool { return false })
	if err == nil || !strings.Contains(err.Error(), "рестарт НЕ подтверждён") {
		t.Fatalf("неподтверждённый рестарт отката обязан быть fail-loud: %v", err)
	}
	if !strings.Contains(err.Error(), "kgate toggle on") {
		t.Fatalf("restart-not-confirmed обязан нести remedy kgate toggle on: %v", err)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("состояние подписки при провале рестарта отката НЕ пишется (push-first): %v", tr.scripts)
	}
	if got := countScripts(tr, "config.json.rollback"); got != 1 {
		t.Fatalf("возврат бэкапа обязан был состояться до провала рестарта: %d: %v", got, tr.scripts)
	}
}

// dry-run: ничего не применялось — гейт не стартует (90s ожидания впустую),
// состояние не передаётся (dry-печатание без ssh), ошибки нет.
func TestApplyConfigWithGate_DrySkipsGate(t *testing.T) {
	tr := &fakeTransport{}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, true)
	r.ssh = tr
	calls := 0
	probe := func() bool { calls++; return true }
	if err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`), func() bool { return true }, probe); err != nil {
		t.Fatalf("dry-run обязан пройти без гейта: %v", err)
	}
	if calls != 0 {
		t.Fatalf("dry-run не должен пробовать egress: %d", calls)
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("dry-run не должен исполнять ssh: %v", tr.scripts)
	}
}

// Недоступный API — НЕ вердикт: waitUp=false при зелёном egress гейт ПАССАЕТ
// (ложный откат работающего конфига недопустим).
func TestPostSwapHealthGate_WaitUpFalseEgressAliveNoRollback(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	err := r.PostSwapHealthGate(func() bool { return false }, func() bool { probes++; return true })
	if err != nil {
		t.Fatalf("API-blind не должен валить живой конфиг: %v", err)
	}
	if probes != 2 {
		t.Fatalf("проб %d, хочу 2", probes)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("откат при живом egress недопустим: %v", tr.scripts)
	}
}

// Стрик сбрасывается красной (зеркало гейта демона): зелёный, красный,
// зелёный, красный — 2 подряд НИКОГДА не набираются → откат, все 4 попытки
// израсходованы (финальные зелёные через красную не спасают).
func TestPostSwapHealthGate_StreakResetsOnRed(t *testing.T) {
	withZeroProbePause(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	probe := countingProbe([]bool{true, false, true, false})
	err := r.PostSwapHealthGate(func() bool { return true }, probe)
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("стрік с разрывом обязан привести к откату: %v", err)
	}
	if got := countScripts(tr, wantRestartChain); got != 1 {
		t.Fatalf("рестарт отката: %d", got)
	}
}

// nil-сеамы — отказ ДО любых действий (тихий пропуск гейта недопустим).
func TestApplyConfigWithGate_NilSeamsRefused(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{}`), []byte(`{}`), nil, func() bool { return true })
	if err == nil || !strings.Contains(err.Error(), "сеамы waitUp/probe не поданы") {
		t.Fatalf("nil-сеам обязан отказывать до PushConfig: %v", err)
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("при отказе сеамов ssh не исполняется: %v", tr.scripts)
	}
	if err := r.PostSwapHealthGate(nil, nil); err == nil {
		t.Fatal("PostSwapHealthGate с nil-сеамами обязан отказывать")
	}
}
