package deploy

// healthgate_test — post-swap health-gate CLI apply (тикет d28ee5d2): после
// swap+рестарта PushConfig — окно бута демона + подтверждение подъёма +
// boot-tolerant egress-окно через роутерный socks; мертво при ЗЕЛЁНОЙ базе =
// автоматический откат (config.json.bak + рестарт), при КРАСНОЙ базе (кейс
// ротации) = новый конфиг оставлен; состояние подписки НЕ пишется (push-first),
// *GateFailure наружу. Сеамы daemonUp/waitUp/probe — параметры (client
// импортирует deploy — прод-замыкания живут в main), тесты подают моки;
// rollback-скрипты пиннуты байт-в-байт. Выломы проверены отдельно (мутации →
// красный → restore).
//
// Контракт окна обновлён под фикс гонки 23.12 (board 7219a991): пробы стартуют
// ПОСЛЕ окна бута (waitDaemonBoot), окно boot-tolerant (subGateProbeAttempts),
// pre-swap baseline-проба различает регрессию (green→red откат) и ротацию
// (red→red keep). Пины количества проб/рестартов ниже отражают НОВЫЙ контракт.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// withZeroGatePauses — нулевые паузы проб и окна бута + мгновенный дедлайн
// бута (паттерн gateTestRunner autogate_test.go): тесты не спят.
func withZeroGatePauses(t *testing.T) {
	t.Helper()
	oldProbe, oldPause, oldDeadline := gateProbePause, gateBootPause, gateBootDeadline
	gateProbePause, gateBootPause, gateBootDeadline = 0, 0, 10*time.Millisecond
	t.Cleanup(func() {
		gateProbePause, gateBootPause, gateBootDeadline = oldProbe, oldPause, oldDeadline
	})
}

// confirmAlive — дефолтный мок commit-confirm-фазы (п.7): handshake жив,
// решают существующие ниже egress-циклы. Существующие тесты пинят
// egress-матрицу при ПОДТВЕРЖДЁННОМ handshake; сама confirm-фаза пинется
// отдельными тестами Confirm* ниже (fake-часы confirmNow).
func confirmAlive() GateConfirm { return GateConfirm{Alive: true, Detail: "mock handshake"} }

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
	// Колесо 6 security P3-1: прежняя форма (голые mkdir+date без rc/read-back)
	// осознанно заменена на единую честную (алиас deployEpochStampScript):
	// оборванная запись читалась потребителями как «не окно» (пустое тело).
	// Колесо 8 design P3-1: запись переведена на tmp+mv (truncate-then-write
	// на живом файле оставлял «не окно» в окне между truncate и дозаполнением)
	// — форма РАСШИРЕНА осознанно, пин остаётся байт-в-байт, не ослаблен.
	wantEpochScript = `mkdir -p /opt/etc/kgate && date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$ && mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch && grep -q '[0-9]' /opt/etc/kgate/deploy.epoch && echo "deploy epoch stamped" || { rm -f /opt/etc/kgate/deploy.epoch /opt/etc/kgate/deploy.epoch.tmp.$$; echo "deploy epoch stamp FAILED"; exit 1; }`
	wantGateRemedy  = "если туннель не поднялся — kgate toggle on (супервизор уважает intent=down)"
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
		t.Fatalf("epoch-штамп изменился против пина (единая честная форма: mkdir-этап + tmp+mv-запись + read-back числом + FAILED/exit 1):\n%s", deployEpochScript)
	}
	if gateRemedy != wantGateRemedy {
		t.Fatalf("remedy-строка изменилась против пина (операторский рецепт подъёма туннеля при принятом intent=down):\n%s", gateRemedy)
	}
}

// TestDeployEpoch_SingleHonestFormatAcrossWriters — колесо 6 security P3-1 +
// колесо 8 design P3-1: у ВСЕХ писателей deploy.epoch один байт честной
// формы, и ни у кого нет ГОЛОГО truncate-write. apply (healthgate.go), второй
// круг/пере-штамп (osc_deploy.go restampDeployEpoch), rollback (rollback.go),
// reinstall-круг (reinstall.go) пишут через общий алиас deployEpochScript;
// полный деплой (взвод) — через сам deployEpochStampScript; inline-
// перезабиватели (Services в deploy.go, head стоп-скрипта в purge.go) —
// через deployEpochRefreshScript.
// (а) алиас байт-равен канону (константная тождественность — пин против
// будущего «своей» формы у отдельного писателя);
// (б) общий байт несёт все элементы честности: mkdir-этап (голый деплой без
// kit-каталога), tmp+mv-запись (обрыв не оставляет пустое/рваное тело),
// read-back строгим числом, FAILED-маркер и exit 1 (провал — отказ, не
// «успех с тихой дыркой»); refresh-байт — та же tmp+mv/read-back/exit-1
// дисциплина без mkdir (каталог создан входным взводом) и без «успешной»
// печати (молчаливый refresh — прежняя семантика inline-строки);
// (в) source-пин по ВСЕМ файлам-писателям (колесо 8: deploy.go и purge.go
// включены — раньше их «голые date» ловил только живой разбор оператора):
// нет вхождений epoch-записи БЕЗ tmp-формы и нет tmp-литералов вне строк
// определений констант — новый писатель обязан взять константу, а не
// скопировать строку (прецедент копирования в Services до 5C closed by
// design P2-1; дискриминатор «копия строки» сохранён и на tmp-форме).
func TestDeployEpoch_SingleHonestFormatAcrossWriters(t *testing.T) {
	if deployEpochScript != deployEpochStampScript {
		t.Fatalf("писатели разошлись по форме epoch (алиас ≠ канон):\nalias: %s\ncanon: %s", deployEpochScript, deployEpochStampScript)
	}
	for _, want := range []string{
		"mkdir -p /opt/etc/kgate && ",
		"date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$",
		"mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch",
		"grep -q '[0-9]' /opt/etc/kgate/deploy.epoch",
		`echo "deploy epoch stamped"`,
		`echo "deploy epoch stamp FAILED"`,
		"exit 1",
	} {
		if !strings.Contains(deployEpochStampScript, want) {
			t.Errorf("в единой форме epoch нет %q:\n%s", want, deployEpochStampScript)
		}
	}
	// refresh-константа: та же атомарность/честность, но без mkdir (входной
	// взвод обязан предшествовать — см. комментарий константы) и без
	// «успешной» печати (ветки failEpochstamp/«deploy epoch stamped» в
	// фейковом роутере различают взвод; молчаливый refresh — семантика
	// прежней inline-строки).
	for _, want := range []string{
		"date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$",
		"mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch",
		"grep -q '[0-9]' /opt/etc/kgate/deploy.epoch",
		`echo "deploy epoch refresh FAILED"`,
		"exit 1",
	} {
		if !strings.Contains(deployEpochRefreshScript, want) {
			t.Errorf("в refresh-форме epoch нет %q:\n%s", want, deployEpochRefreshScript)
		}
	}
	if strings.Contains(deployEpochRefreshScript, "mkdir") {
		t.Errorf("refresh не обязан нести mkdir — каталог создаёт входной взвод (провал взвода отказывает деплой до стадий):\n%s", deployEpochRefreshScript)
	}
	if strings.Contains(deployEpochRefreshScript, `"deploy epoch stamped"`) {
		t.Errorf("refresh не печатает успех взвода — фейковый роутер различает взвод/перезабив по этому маркеру:\n%s", deployEpochRefreshScript)
	}
	const lit = "date +%s > /opt/etc/kgate/deploy.epoch"
	for _, file := range []string{"healthgate.go", "rollback.go", "reinstall.go", "osc_deploy.go", "deploy.go", "purge.go"} {
		raw, err := os.ReadFile(filepath.Join(".", file))
		if err != nil {
			t.Fatalf("писатель %s не читается: %v", file, err)
		}
		for _, ln := range strings.Split(string(raw), "\n") {
			for off := 0; ; {
				i := strings.Index(ln[off:], lit)
				if i < 0 {
					break
				}
				i += off
				tail := ln[i+len(lit):]
				if !strings.HasPrefix(tail, ".tmp.$$") {
					t.Errorf("%s: голое truncate-write epoch (без tmp+mv) — писатель обязан взять честную константу (колесо 8 design P3-1): %s", file, ln)
				} else if !strings.HasPrefix(strings.TrimSpace(ln), "const deployEpoch") {
					t.Errorf("%s: копия строки epoch-записи вне определения константы — пиши через deployEpochStampScript/deployEpochRefreshScript (дискриминатор колеса 6 security P3-1 на tmp-форме): %s", file, ln)
				}
				off = i + len(lit)
			}
		}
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

// ГЛАВНЫЙ ПИН alive: baseline (1) + 2 зелёных подряд → гейт пройден, состояние
// подписки ЗАПИСАНО (push-first: только после подтверждённого здоровья),
// отката нет.
func TestApplyConfigWithGate_HealthOKWritesState(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	waitUps := 0
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { return true },
		func() bool { waitUps++; return true },
		func() bool { probes++; return true }, confirmAlive)
	if err != nil {
		t.Fatalf("живой гейт обязан пройти: %v", err)
	}
	if probes != 3 {
		t.Fatalf("baseline (1) + streak=2 = ровно 3 пробы, было %d", probes)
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

// ГЛАВНЫЙ ПИН dead (РЕГРЕССИЯ green→red): baseline зелёный, post-swap красные
// весь двор → откат (возврат бэкапа + рестарт) байт-в-байт, состояние НЕ
// записано, *GateFailure наружу.
func TestApplyConfigWithGate_DeadRollsBackStateNotWritten(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	probes := 0
	base := countingProbe([]bool{true, false}) // baseline зелёный, post-swap весь двор красный
	probe := func() bool { probes++; return base() }
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{"url":"https://sub.example.net/sub/x"}`),
		func() bool { return true },
		func() bool { return true },
		probe, confirmAlive)
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("мёртвый гейт обязан вернуть *GateFailure: %v (%T)", err, err)
	}
	if gf.ConfigKept {
		t.Fatal("green→red регрессия обязана ОТКАТИТЬ (ConfigKept=false), не оставить")
	}
	if probes != 1+subGateProbeAttempts {
		t.Fatalf("проб %d, хочу baseline (1) + всё окно %d", probes, subGateProbeAttempts)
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
}

// Отказ PushConfig (check на роутере) = роутер не тронут: гейт не стартует,
// состояние не пишется, ошибка БЕЗ GateFailure (CLI рендерит другой текст).
// baseline-проба — read-only egress ДО свопа, она исполняется и при отказе
// check (1 проба); собственно гейт (окно бута/waitUp/post-swap пробы) — нет.
func TestApplyConfigWithGate_PushConfigFailNoGateNoState(t *testing.T) {
	withZeroGatePauses(t)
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
		func() bool { return true },
		func() bool { probes++; return true }, confirmAlive)
	if err == nil {
		t.Fatal("провал check обязан вернуть ошибку")
	}
	var gf *GateFailure
	if errors.As(err, &gf) {
		t.Fatalf("отказ PushConfig не является GateFailure (роутер не тронут): %v", err)
	}
	if probes != 1 {
		t.Fatalf("только baseline-проба до свопа, гейт не стартует: проб %d", probes)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("состояние при провале PushConfig не пишется: %v", tr.scripts)
	}
}

// Бэкапа нет (первый конфиг на чистом роутере) = откат невозможен: fail-loud,
// БЕЗ рестарта (слепой рестарт под видом отката оставил бы битый конфиг).
// Сценарий регрессии: baseline зелёный.
func TestApplyConfigWithGate_NoBackupCannotRollback(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "NO-BACKUP\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true },
		func() bool { return true }, countingProbe([]bool{true, false}), confirmAlive)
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
// «ОТКАТ НЕ УДАЛСЯ», рестарт не исполняется. Сценарий регрессии.
func TestApplyConfigWithGate_RestoreNotConfirmedNoRestart(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "", nil // пустой вывод = неубедительная проба
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true },
		func() bool { return true }, countingProbe([]bool{true, false}), confirmAlive)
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
// fail-loud с remedy. Сценарий регрессии.
func TestApplyConfigWithGate_RestartNotConfirmedStillFails(t *testing.T) {
	withZeroGatePauses(t)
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
		func() bool { return true },
		func() bool { return true }, countingProbe([]bool{true, false}), confirmAlive)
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
// baseline-проба тоже не исполняется, состояние не передаётся, ошибки нет.
func TestApplyConfigWithGate_DrySkipsGate(t *testing.T) {
	tr := &fakeTransport{}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, true)
	r.ssh = tr
	calls := 0
	probe := func() bool { calls++; return true }
	if err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`), func() bool { return true }, func() bool { return true }, probe, confirmAlive); err != nil {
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
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	probes := 0
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return false }, func() bool { probes++; return true }, true, confirmAlive)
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
// зелёный, красный — 2 подряд НИКОГДА не набираются → откат (регрессия,
// baseline зелёный), всё boot-tolerant окно израсходовано.
func TestPostSwapHealthGate_StreakResetsOnRed(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	probe := countingProbe([]bool{true, false, true, false})
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true }, probe, true, confirmAlive)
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
	err := r.ApplyConfigWithGate([]byte(`{}`), []byte(`{}`), nil, func() bool { return true }, func() bool { return true }, confirmAlive)
	if err == nil || !strings.Contains(err.Error(), "сеамы daemonUp/waitUp/probe/confirm не поданы") {
		t.Fatalf("nil-сеам обязан отказывать до PushConfig: %v", err)
	}
	err = r.ApplyConfigWithGate([]byte(`{}`), []byte(`{}`), func() bool { return true }, func() bool { return true }, func() bool { return true }, nil)
	if err == nil || !strings.Contains(err.Error(), "сеамы daemonUp/waitUp/probe/confirm не поданы") {
		t.Fatalf("nil-сеам confirm обязан отказывать до PushConfig (тихий пропуск commit-confirm недопустим): %v", err)
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("при отказе сеамов ssh не исполняется: %v", tr.scripts)
	}
	if err := r.PostSwapHealthGate(nil, nil, nil, false, nil); err == nil {
		t.Fatal("PostSwapHealthGate с nil-сеамами обязан отказывать")
	}
}

// ---- фикс гонки 23.12 (board 7219a991) ----

// Окно бута ПРЕДШЕСТВУЕТ консультации waitUp и пробам: API оживает с 3-й
// пробы (бэкофф), waitUp вызывается ТОЛЬКО после этого; поздние зелёные
// (после красных проб прогрева) проходят — boot-tolerant окно покрывает бут.
func TestPostSwapHealthGate_BootWaitBeforeConsultAndLateGreens(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	daemonCalls := 0
	daemonUp := func() bool {
		daemonCalls++
		return daemonCalls >= 3 // API оживает с 3-й пробы
	}
	waitUp := func() bool {
		if daemonCalls < 3 {
			t.Fatal("waitUp вызван ДО окна бута — консультация обязана ждать API")
		}
		return true
	}
	// 6 красных проб прогрева, затем 2 зелёных — гейт проходит на 8-й
	probe := countingProbe([]bool{false, false, false, false, false, false, true, true})
	probes := 0
	err := r.PostSwapHealthGate(daemonUp, waitUp, func() bool { probes++; return probe() }, true, confirmAlive)
	if err != nil {
		t.Fatalf("поздние зелёные после прогрева обязаны пройти (boot-tolerant): %v", err)
	}
	if daemonCalls < 3 {
		t.Fatalf("окно бута обязано retry до ожил API: %d", daemonCalls)
	}
	if probes != 8 {
		t.Fatalf("проб %d, хочу 8 (6 красных прогрева + 2 зелёных)", probes)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("откат при прошедшем гейте недопустим: %v", tr.scripts)
	}
}

// Окно бута истекло (API так и не ожил) — НЕ вердикт: egress-пробы решают,
// живой конфиг не откатывается (контракт API-blind сохранён).
func TestPostSwapHealthGate_BootWindowExhaustedEgressDecides(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	err := r.PostSwapHealthGate(func() bool { return false }, func() bool { return false }, countingProbe([]bool{true, true}), true, confirmAlive)
	if err != nil {
		t.Fatalf("истёкшее окно бута не должно валить живой egress: %v", err)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("откат при живом egress недопустим: %v", tr.scripts)
	}
}

// Boot-tolerant окно покрывает ДЛИННЫЙ бут: 10 красных, затем 2 зелёных —
// проход на границе окна (subGateProbeAttempts). Прежнее окно 4 попыток
// откатило бы рабочий конфиг на 4-й красной (ложный FAIL 23.12).
func TestPostSwapHealthGate_LongBootWithinWindow(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	script := make([]bool, subGateProbeAttempts)
	for i := range script {
		script[i] = i >= subGateProbeAttempts-2 // последние 2 — зелёные
	}
	probes := 0
	base := countingProbe(script)
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true },
		func() bool { probes++; return base() }, true, confirmAlive)
	if err != nil {
		t.Fatalf("длинный бут в пределах окна обязан пройти: %v", err)
	}
	if probes != subGateProbeAttempts {
		t.Fatalf("проб %d, хочу всё окно %d", probes, subGateProbeAttempts)
	}
}

// red→red (кейс ротации, протокол 8d94ea2a): baseline красный + post-swap
// красный = регрессии НЕТ → новый конфиг ОСТАВЛЕН (ConfigKept=true), отката
// и рестарта отката НЕТ, состояние не пишется, громкий текст.
func TestApplyConfigWithGate_RedRedKeepsNoRollback(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil // не должен быть востребован
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`),
		func() bool { return true },
		func() bool { return true }, countingProbe([]bool{false}), confirmAlive)
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("red→red — провал гейта (*GateFailure): %v (%T)", err, err)
	}
	if !gf.ConfigKept {
		t.Fatal("red→red обязан ОСТАВИТЬ новый конфиг (ConfigKept=true): откат вернул бы причину ротации")
	}
	if !strings.Contains(err.Error(), "регрессии нет") || !strings.Contains(err.Error(), "ОСТАВЛЕН") {
		t.Fatalf("текст обязан называть keep-вердикт ротации: %v", err)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("red→red не должен откатывать: %v", tr.scripts)
	}
	if got := countScripts(tr, wantRestartChain); got != 1 {
		t.Fatalf("рестартов %d (только PushConfig), откат-рестарта быть не должно: %v", got, tr.scripts)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("состояние при непройденном гейте не пишется (push-first): %v", tr.scripts)
	}
}

// red→red на уровне PostSwapHealthGate (preAlive=false): keep без отката.
func TestPostSwapHealthGate_RedRedKeeps(t *testing.T) {
	withZeroGatePauses(t)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true }, countingProbe([]bool{false}), false, confirmAlive)
	var gf *GateFailure
	if !errors.As(err, &gf) || !gf.ConfigKept {
		t.Fatalf("preAlive=false + красный post-swap = keep: %v (%T)", err, err)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("keep не откатывает: %v", tr.scripts)
	}
}

// ---- commit-confirm-revert (п.7, архком 23.12) ----

// withConfirmClock — fake-часы окна подтверждения: confirmNow шагает на step
// при каждом вызове, пауза нулевая. Пин «решение за ≤15с seam-часами».
func withConfirmClock(t *testing.T, step time.Duration) *time.Time {
	t.Helper()
	oldNow, oldGap := confirmNow, confirmGap
	base := time.Unix(1766000000, 0)
	clk := base
	confirmNow = func() time.Time {
		v := clk
		clk = clk.Add(step)
		return v
	}
	confirmGap = 0
	t.Cleanup(func() { confirmNow, confirmGap = oldNow, oldGap })
	return &clk
}

// ГЛАВНЫЙ ПИН п.7: auth-отказ в окне handshake при ЗЕЛОНОЙ базе =
// АВТО-откат config.json.bak за ≤15с (решение принято в confirm-фазе —
// egress-цикл НЕ запускается: ноль probe-вызовов, состояние не записано,
// вердикт loud).
func TestPostSwapHealthGate_ConfirmAuthRefusedGreenBaseRollsBackWithinWindow(t *testing.T) {
	withZeroGatePauses(t)
	clockEnd := withConfirmClock(t, 5*time.Second)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "config.json.bak") {
			return "restored\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	calls := 0
	confirm := func() GateConfirm {
		calls++
		if calls == 1 {
			return GateConfirm{Detail: "socks: connection refused"} // не вердикт
		}
		return GateConfirm{AuthRefused: true, Detail: "socks5: auth method rejected"}
	}
	probes := 0
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true },
		func() bool { probes++; return true }, true, confirm)
	var gf *GateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("auth-отказ при живом прежнем обязан быть *GateFailure: %v (%T)", err, err)
	}
	if gf.ConfigKept {
		t.Fatal("зелёная база + auth-отказ: invariant — неподтверждённое поколение НЕ оставляется при живом прежнем")
	}
	// ≤15с seam-часами: 1-я проба t0, 2-я t0+5с — решение в окне
	if clockEnd.Sub(time.Unix(1766000000, 0)) > subConfirmWindow+10*time.Second {
		t.Fatalf("окно превышено (fake-часы ушли на %v > 15с + шаг)", clockEnd.Sub(time.Unix(1766000000, 0)))
	}
	if probes != 0 {
		t.Fatalf("решение принято в confirm-фазе — boot-tolerant egress-цикл не запускается (проб %d, хочу 0 = быстро, не ждём двор)", probes)
	}
	if !strings.Contains(err.Error(), "auth-отказ") || !strings.Contains(err.Error(), "commit-confirm") {
		t.Fatalf("текст обязан называть класс отказа: %v", err)
	}
	if !ranScriptContaining(tr, wantRestoreScript) {
		t.Fatalf("откат байт-в-байт (config.json.bak): %v", tr.scripts)
	}
	if ranScriptContaining(tr, `cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("reject-до-записи: состояние не пишется при непройденном confirm: %v", tr.scripts)
	}
}

// auth-отказ при КРАСНОЙ базе = громкий KEEP (кейс ротации 1.18.11: откат
// вернул бы причину) — не ломать матрицу, увязать.
func TestPostSwapHealthGate_ConfirmAuthRefusedRedBaseKeepsLoud(t *testing.T) {
	withZeroGatePauses(t)
	withConfirmClock(t, 5*time.Second)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true },
		countingProbe([]bool{true, true}), false,
		func() GateConfirm { return GateConfirm{AuthRefused: true, Detail: "auth rejected"} })
	var gf *GateFailure
	if !errors.As(err, &gf) || !gf.ConfigKept {
		t.Fatalf("red→red-увязка: auth-отказ при мёртвой базе = keep (*GateFailure, ConfigKept=true): %v (%T)", err, err)
	}
	if !strings.Contains(err.Error(), "ОСТАВЛЕН") || !strings.Contains(err.Error(), "была ли ротация") {
		t.Fatalf("keep обязан быть громким и нести вопрос выдаче: %v", err)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("keep не откатывает: %v", tr.scripts)
	}
}

// Окно вышло без живого handshake и без auth-вербa (долгий бут data-plane)
// — commit-confirm НЕ выносит ложного вердикта: решает boot-tolerant
// egress-окно (board 7219a991 не регрессирован).
func TestPostSwapHealthGate_ConfirmWindowExhaustedDefersToEgress(t *testing.T) {
	withZeroGatePauses(t)
	withConfirmClock(t, 10*time.Second)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true },
		countingProbe([]bool{true, true}), true,
		func() GateConfirm { return GateConfirm{Detail: "socks: i/o timeout"} })
	if err != nil {
		t.Fatalf("окно без вербa — не провал: решает egress-стрик (живой = pass): %v", err)
	}
	if countScripts(tr, "config.json.rollback") != 0 {
		t.Fatalf("отката по таймауту быть не должно (консервативный классификатор): %v", tr.scripts)
	}
}

// Живой handshake в окне — фаза пропущена далee без задержек, egress-стрик
// решает штатно (общая регрессия: обычный путь не замедлен).
func TestPostSwapHealthGate_ConfirmAlivePassesThrough(t *testing.T) {
	withZeroGatePauses(t)
	withConfirmClock(t, 5*time.Second)
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	confirmCalls := 0
	err := r.PostSwapHealthGate(func() bool { return true }, func() bool { return true },
		countingProbe([]bool{true, true}), true,
		func() GateConfirm { confirmCalls++; return GateConfirm{Alive: true, Detail: "exit-IP 203.0.113.9"} })
	if err != nil {
		t.Fatalf("живой confirm + живый egress = pass: %v", err)
	}
	if confirmCalls != 1 {
		t.Fatalf("живой handshake — одна проба, без ожидания окна: %d", confirmCalls)
	}
}
