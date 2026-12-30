package deploy

// deploy_window_gate_test — фикс-волна 4A design P2-1: взаимное исключение
// deploy↔reinstall durable-штампами. Реверс гейта (в): живой reinstall.window
// отказывает деплой с нулём мутаций; живой deploy.epoch отказывает reinstall
// (тесты в reinstall_test.go); протухшие оба — проходят.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestDeployWindowRefusal_Table — гейт входа деплоя по штампу reinstall.window
// (форма purgeWindowRefusal): живой strict/LEGACY штамп, чужой класс операции
// (op=deploy) и мусор — отказ; ABSENT/протухшие — пропуск; ошибка транспорта —
// отказ fail-closed. Отказ = ровно одно событие (read-only проба), мутаций
// ноль.
func TestDeployWindowRefusal_Table(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name       string
		body       string // "" = ABSENT
		transport  bool   // ошибка транспорта пробы
		wantRefuse string // "" = пропуск
	}{
		{
			name:       "живой strict",
			body:       fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1\n", now-60),
			wantRefuse: "ЖИВОЕ окно reinstall",
		},
		{
			name:       "живой LEGACY",
			body:       fmt.Sprintf("opened=%d\nop=reinstall\n", now-60),
			wantRefuse: "ЖИВОЕ окно reinstall",
		},
		{
			name:       "отрицательный возраст (часы писателя впереди)",
			body:       fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/b\n", now+3600),
			wantRefuse: "ЖИВОЕ окно reinstall",
		},
		{
			name:       "чужой op=deploy",
			body:       fmt.Sprintf("opened=%d\nop=deploy\nblue=/tmp/b\n", now-60),
			wantRefuse: "НЕПАРСИРУЕМЫЙ",
		},
		{
			name:       "мусор",
			body:       "total junk {{{\n",
			wantRefuse: "НЕПАРСИРУЕМЫЙ",
		},
		{
			name:       "протухший strict — пропуск (контракт 4A: протухшие проходят)",
			body:       fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-1\n", now-int64(2*ReinstallWindowTTL.Seconds())),
			wantRefuse: "",
		},
		{
			name:       "протухший LEGACY — пропуск",
			body:       fmt.Sprintf("opened=%d\nop=reinstall\n", now-int64(2*ReinstallWindowTTL.Seconds())),
			wantRefuse: "",
		},
		{name: "ABSENT", body: "", wantRefuse: ""},
		{name: "ошибка транспорта — fail-closed", transport: true, wantRefuse: "не прочитан"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := newReinstallRouter(t)
			rr.windowStampBody = tc.body
			rr.failWinprobe = tc.transport
			r := &Runner{color: false, ssh: rr}
			err := r.DeployWindowRefusal()
			if tc.wantRefuse == "" {
				if err != nil {
					t.Fatalf("пропуск ожидался, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantRefuse) {
				t.Fatalf("ожидался отказ (%s), got: %v", tc.wantRefuse, err)
			}
			// единственный шаг до отказа — read-only проба; ни одной мутации
			if len(rr.events) != 1 || rr.events[0] != "window-probe" {
				t.Fatalf("отказ произошёл не на пробе: %v", rr.events)
			}
			for _, e := range rr.events {
				if e == "window-arm" || e == "swap" || e == "stop" {
					t.Fatalf("мутация под живым окном: %v", rr.events)
				}
			}
			if r.Failures() == 0 {
				t.Error("отказ не поднят в failures (честность счётчика)")
			}
		})
	}
}

// TestDeployWindowRefusal_DryNoContact — dry-раннер не контактирует с
// роутером (конвенция deploy): гейт молчит, транспорта нет.
func TestDeployWindowRefusal_DryNoContact(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/b\n", time.Now().Unix())
	r := &Runner{dry: true, color: false, ssh: rr}
	if err := r.DeployWindowRefusal(); err != nil {
		t.Fatalf("dry не должен контактировать и отказывать: %v", err)
	}
	if len(rr.events) != 0 {
		t.Fatalf("dry выполнил скрипты: %v", rr.events)
	}
}

// TestDeployWindowRefusalTransportFailClosedVsReinstallFailOpen — асимметрия
// политик транспорта на одном входе: деплой (мутирующий верб) — отказ,
// координационный reinstall-гейт того же штампа — fail-open WARN (прецедент
// PurgeLeaseBusy/A1 #2 не тронут).
func TestDeployWindowRefusalTransportFailClosedVsReinstallFailOpen(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.failWinprobe = true
	r := &Runner{color: false, ssh: rr}
	if err := r.DeployWindowRefusal(); err == nil {
		t.Fatal("деплой при нечитаемом штампе обязан отказываться (fail-closed)")
	}
	if err := r.ReinstallWindowRefusal(); err != nil {
		t.Fatalf("reinstall остаётся fail-open на транспорте (пин A1 #2 сломан): %v", err)
	}
}

// ---- фикс-волна 5A design F2 (+ QA P3-1/nit): stale-strict ветка ----

// TestDeployWindowRefusal_StaleStrictLiveBlue_Refuses — протухший strict-штамп
// с ЖИВЫМ blue-асайдом обязан отказывать деплой: материал отката на диске —
// сторож ещё не выстрелил, и ADR-0005 §3 («тайм-аут ВСЕГДА откат») требует,
// чтобы гард догнал окно, а не чтобы деплой вошёл в середину разворота.
// Прежняя stale-ветка пропускала безусловно (красный пин до фикса).
func TestDeployWindowRefusal_StaleStrictLiveBlue_Refuses(t *testing.T) {
	rr := newReinstallRouter(t)
	blue := "/tmp/kgate-reinstall-blue-77"
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=%s\n", time.Now().Add(-2*ReinstallWindowTTL).Unix(), blue)
	rr.files[blue+"/kgate"] = "BLUE-BIN"
	err := (&Runner{color: false, ssh: rr}).DeployWindowRefusal()
	if err == nil || !strings.Contains(err.Error(), "blue-асайд") {
		t.Fatalf("ожидался отказ (протухший strict + живой материал), got: %v", err)
	}
	for _, e := range rr.events {
		if e == "window-arm" || e == "swap" || e == "stop" || e == "ndm-delta" {
			t.Fatalf("мутация под протухшим окном с материалом: %v", rr.events)
		}
	}
	if !rr.saw("blue-probe") {
		t.Errorf("проверка материала не выполнялась: %v", rr.events)
	}
}

// TestDeployWindowRefusal_StaleStrictNoMaterial_PassesWithLoudWarn — нет
// материала (нет ни одного члена поколения) → WARN-pass как прежде, НО
// печать обязана быть громкой и называть причину (фикс-волна 5A QA nit):
// текст «ПРОТУХШИЙ» + WARN-маркер пинятся строкой, а не только err==nil.
func TestDeployWindowRefusal_StaleStrictNoMaterial_PassesWithLoudWarn(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-78\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	r := &Runner{color: false, ssh: rr}
	out := captureStdout(t, func() {
		if err := r.DeployWindowRefusal(); err != nil {
			t.Fatalf("протухшее окно без материала обязано проходить: %v", err)
		}
	})
	for _, want := range []string{"WARN", "ПРОТУХШИЙ", "blue"} {
		if !strings.Contains(out, want) {
			t.Errorf("WARN на stale-pass не запинен текстом (нет %q):\n%s", want, out)
		}
	}
	if !rr.saw("blue-probe") {
		t.Errorf("материал не проверялся: %v", rr.events)
	}
}

// TestDeployWindowRefusal_StaleLegacyPassesWithoutBlueProbe — LEGACY-форма
// (без blue=) не имеет пути материала: probe blue НЕ вызывается, stale-pass
// как пинено раньше (проверка F2 — только для strict).
func TestDeployWindowRefusal_StaleLegacyPassesWithoutBlueProbe(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	if err := (&Runner{color: false, ssh: rr}).DeployWindowRefusal(); err != nil {
		t.Fatalf("протухший LEGACY проходит как прежде: %v", err)
	}
	if rr.saw("blue-probe") {
		t.Errorf("у LEGACY нет пути blue — зонд материала не вызывается: %v", rr.events)
	}
}

// TestDeployWindowRefusal_StaleStrictBlueProbeTransportFailClosed — нечитаемая
// проба материала при протухшем strict-штампе = отсутствие НЕ доказано →
// отказ (fail-closed, та же опасность «окно сторожа вот-вот выстрелит»).
func TestDeployWindowRefusal_StaleStrictBlueProbeTransportFailClosed(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-79\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	rr.failBlueprobe = true
	if err := (&Runner{color: false, ssh: rr}).DeployWindowRefusal(); err == nil {
		t.Fatal("нечитаемый зонд материала обязан отказывать (fail-closed)")
	}
}

// ---- фикс-волна 5A design F4: обратная дыра mutual exclusion на apply/rollback ----

// windowGateRespond — маршрутизатор для гейт-тестов apply/rollback: явный
// ответ на вход winprobe/синий зонд, остальное — inner.
func windowGateRespond(winprobe string, inner func(string) (string, error)) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, reinstallPhaseMarker+"winprobe") {
			if winprobe == "" {
				return "REINSTALL_WINDOW:ABSENT", nil
			}
			return winprobe + "\nREINSTALL_WINDOW:PRESENT", nil
		}
		if strings.Contains(script, "REINSTALL_BLUE:") {
			return "REINSTALL_BLUE:ABSENT", nil
		}
		if inner != nil {
			return inner(script)
		}
		return "", nil
	}
}

// TestApplyConfigWithGate_ReinstallWindowRefusesBeforeMutations — живой
// reinstall.window обязан отказывать CLI-apply ДО первой мутации: apply
// пишет deploy.epoch и перезапускает движок (мутирующий круг без
// survivor-окна), а прежний гейт жил только на deploy-входе — apply
// входил в чужое окно неотказуемым (обратная дыра семейства, 5A design F4).
// Отказ = ровно одна read-only проба в журнале; ни deploy.epoch, ни swap,
// ни сеамы не тронуты. Красный до фикса (гейта не было).
func TestApplyConfigWithGate_ReinstallWindowRefusesBeforeMutations(t *testing.T) {
	live := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-90\n", time.Now().Unix()-60)
	r := gateTestRunner(t, windowGateRespond(live, nil))
	seamCalls := 0
	seam := func() bool { seamCalls++; return true }
	err := r.ApplyConfigWithGate([]byte(`{"outbounds":[]}`), []byte(`{}`), seam, seam, seam, confirmAlive)
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЕ окно reinstall") {
		t.Fatalf("ожидался отказ по живому окну reinstall, got: %v", err)
	}
	tr := r.ssh.(*fakeTransport)
	if len(tr.scripts) != 1 || !strings.Contains(tr.scripts[0], reinstallPhaseMarker+"winprobe") {
		t.Fatalf("отказ произошёл не на первой read-only пробе: %d скриптов", len(tr.scripts))
	}
	if seamCalls != 0 {
		t.Error("сеамы вызваны до отказа — мутации/пробы под чужим окном")
	}
	if r.Failures() == 0 {
		t.Error("отказ не поднят в failures (честность счётчика)")
	}
}

// TestRollbackConfig_ReinstallWindowRefusesBeforeMutations — тот же choke
// на операторском откате: живой reinstall.window → отказ ДО pre-probe… нет:
// гейт стоит ПЕРВЫМ скриптом (до даже read-only pre-probe backup), отказ —
// ровно одна проба в журнале, ни intent, ни restore, ни рестарт. Красный
// до фикса.
func TestRollbackConfig_ReinstallWindowRefusesBeforeMutations(t *testing.T) {
	live := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-91\n", time.Now().Unix()-60)
	r := gateTestRunner(t, windowGateRespond(live, nil))
	err := r.RollbackConfig(seamUp, seamUp, seamUp)
	if err == nil || !strings.Contains(err.Error(), "ЖИВОЕ окно reinstall") {
		t.Fatalf("ожидался отказ по живому окну reinstall, got: %v", err)
	}
	if !strings.Contains(err.Error(), "откат") {
		t.Errorf("текст отказа обязан называть операцию (откат), got: %v", err)
	}
	tr := r.ssh.(*fakeTransport)
	if len(tr.scripts) != 1 || !strings.Contains(tr.scripts[0], reinstallPhaseMarker+"winprobe") {
		t.Fatalf("отказ произошёл не на первой read-only пробе: %d скриптов", len(tr.scripts))
	}
}

// TestReinstallWindowClassParitySurface — smoke-пин собственного разбора
// (классификация тела; кросс-пакетное равенство с демоном пинится на
// стороне daemon/reinstall_survivor_test.go, test-only импорт deploy).
func TestReinstallWindowClassParitySurface(t *testing.T) {
	if _, class := ClassifyReinstallWindowBody("opened=1\nop=reinstall\nblue=/opt/x\n"); class != WindowClassStrict {
		t.Fatalf("strict-форма не распознана: %s", class)
	}
	if _, class := ClassifyReinstallWindowBody("opened=1\nop=reinstall\n"); class != WindowClassLegacy {
		t.Fatalf("legacy-форма не распознана: %s", class)
	}
	if _, class := ClassifyReinstallWindowBody("opened=1\nop=rollback\nblue=/x\n"); class != WindowClassBroken {
		t.Fatalf("чужой op не признан broken: %s", class)
	}
}

// TestReinstallWindowGate_StaleBlue_UnclassifiedProbe_Refused — фикс-волна
// 5C security P3: blue-зонд с rc=0, но БЕЗ обоих маркеров (пусто/обрезано/
// мусор) — «материала нет» НЕ доказано. WARN-pass легален только при явном
// REINSTALL_BLUE:ABSENT; иначе = broken-проба → fail-closed отказ (та же
// дисциплина, что основного зонда: PRESENT без извлекаемого тела).
// Red до фикса: пустой вывод молча классифицировался как пустой асайд.
func TestReinstallWindowGate_StaleBlue_UnclassifiedProbe_Refused(t *testing.T) {
	cases := []struct {
		name string
		out  string
	}{
		{"empty", ""},
		{"truncated", "REINSTALL_BLUE:PRE"},
		{"garbage", "some router noise"},
	}
	stale := fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-92\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := newReinstallRouter(t)
			rr.windowStampBody = stale
			out := tc.out
			rr.blueProbeRaw = &out
			err := (&Runner{color: false, ssh: rr}).DeployWindowRefusal()
			if err == nil {
				t.Fatalf("blue-проба без маркеров (%q) пропущена как ABSENT — fail-closed нарушен (5C security P3)", tc.out)
			}
			if !strings.Contains(err.Error(), "НЕ классифицирован") {
				t.Errorf("отказ обязан называть непроклассифицированную пробу: %v", err)
			}
			if !strings.Contains(err.Error(), "отказан") {
				t.Errorf("отказ обязан блокировать вход: %v", err)
			}
		})
	}
}

// Явный ABSENT остаётся легальным WARN-pass (пин против регресса в сторону
// вечного кирпича: 5A design F2 semantics preserved).
func TestReinstallWindowGate_StaleBlue_ExplicitAbsent_StillPasses(t *testing.T) {
	rr := newReinstallRouter(t)
	rr.windowStampBody = fmt.Sprintf("opened=%d\nop=reinstall\nblue=/tmp/kgate-reinstall-blue-93\n", time.Now().Add(-2*ReinstallWindowTTL).Unix())
	absent := "REINSTALL_BLUE:ABSENT"
	rr.blueProbeRaw = &absent
	if err := (&Runner{color: false, ssh: rr}).DeployWindowRefusal(); err != nil {
		t.Fatalf("явный ABSENT обязан проходить (WARN-pass 5A F2): %v", err)
	}
}

// ---- фикс-волна 5C design P2-1: deploy.epoch на входе, до первой мутации ----

// TestDeployEpoch_StampedAtEntry_RefusesReinstallBeforeMutations — взвод
// штампа на входе: (а) скрипт-форма honest (rc/read-back, как 5C security
// P2); (б) reinstall на том же роутере отказывает по ЖИВОМУ deploy.epoch
// уже на этом моменте — не с Services, как раньше (файлы/конфиг/ndm шли
// минуты с пустым g1/g2 → «две пары рук на ndm»); (в) мутаций у взвода
// ноль; (г) FINALLY-снятие привязано к факту записи.
func TestDeployEpoch_StampedAtEntry_RefusesReinstallBeforeMutations(t *testing.T) {
	rr := newReinstallRouter(t)
	r := &Runner{color: false, ssh: rr}
	if err := r.StampDeployEpoch(); err != nil {
		t.Fatalf("взвод epoch на входе: %v", err)
	}
	if !r.deployEpochStamped {
		t.Fatal("штамп записан, но флаг снятия не выставлен — ClearDeployEpoch пропустит rm, reinstall останется кирпичом до TTL")
	}
	// порядок/состав событий: только координационная запись, ни одной мутации
	for _, e := range rr.events {
		switch e {
		case "epoch-stamp":
		default:
			t.Errorf("взвод epoch не обязан трогать %q (только запись штампа): %v", e, rr.events)
		}
	}
	// симметричный гейт reinstall (g1/g2): живой штамп виден пробе → отказ
	if err := r.DeployEpochRefusal(); err == nil || !strings.Contains(err.Error(), "ЖИВОЙ штамп deploy.epoch") {
		t.Fatalf("reinstall под ранним деплоем обязан отказывать по живому epoch: %v", err)
	}
	if !rr.saw("epoch-probe") {
		t.Errorf("проба epoch не выполнена: %v", rr.events)
	}
	// clear-on-done по факту записи: снятие + флаг сброшен
	r.ClearDeployEpoch()
	if !rr.saw("epoch-clear") {
		t.Errorf("FINALLY-снятие не выполнено: %v", rr.events)
	}
	if r.deployEpochStamped {
		t.Error("после ClearDeployEpoch флаг обязан быть сброшен (идемпотентность повторного вызова)")
	}
	if err := r.DeployEpochRefusal(); err != nil {
		t.Errorf("после снятия reinstall не должен отказывать: %v", err)
	}
}

// Форма скрипта — честный rc/печать (5A F1 / 5C P2 дисциплина), mkdir-этап
// (колесо 6 design P3-1: голый деплой без kit-каталога умирал «stamp FAILED»
// до стадий), tmp+mv-запись (колесо 8 design P3-1: обрыв truncate- дозаполнения
// не должен оставлять пустое тело = «не окно») и зеркалируемый путь; dry не
// контактирует; провал не выставляет флаг.
func TestDeployEpoch_StampScriptFormAndDryAndFail(t *testing.T) {
	for _, want := range []string{
		"mkdir -p /opt/etc/kgate && ",
		"date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$",
		"mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch",
		`grep -q '[0-9]' /opt/etc/kgate/deploy.epoch`,
		`echo "deploy epoch stamped"`,
		`rm -f /opt/etc/kgate/deploy.epoch`,
		`echo "deploy epoch stamp FAILED"`,
		`exit 1`,
	} {
		if !strings.Contains(deployEpochStampScript, want) {
			t.Errorf("в скрипте взвода epoch нет %q:\n%s", want, deployEpochStampScript)
		}
	}
	// dry — ноль обращений
	rr := newReinstallRouter(t)
	dry := &Runner{color: false, ssh: rr, dry: true}
	if err := dry.StampDeployEpoch(); err != nil {
		t.Fatalf("dry не контактирует: %v", err)
	}
	if len(rr.events) != 0 {
		t.Errorf("dry произвёл события: %v", rr.events)
	}
	// провал транспорта пробы взвода — отказ, флаг НЕ выставлен
	rr2 := newReinstallRouter(t)
	rr2.failEpochstamp = true
	r2 := &Runner{color: false, ssh: rr2}
	if err := r2.StampDeployEpoch(); err == nil {
		t.Fatal("провал записи штампа обязан отказывать вход (незаложированный вход без координации опаснее отказа)")
	}
	if r2.deployEpochStamped {
		t.Error("при провале взвода флаг снятия выставлен быть не может")
	}
}

// TestWindowGateOps_CommandsAreReal — фикс-волна 5C P3 (quality аддендум):
// ремеди-хинты гейта называют КОМАНДЫ CLI. «kgate subscribe apply» никогда
// не существовала (реальные verbs: add/update/remove/status; пин
// subscribe/subscribe_test.go:735 помнит прецедент UX-хвоста f1e759e8) —
// byte-пин на trio исключает возврат фантома в тексты отказов.
func TestWindowGateOps_CommandsAreReal(t *testing.T) {
	for _, op := range []windowGateOp{deployWindowOp, applyWindowOp, rollbackWindowOp} {
		switch op.cmd {
		case "kgate deploy", "kgate subscribe update", "kgate rollback":
		default:
			t.Errorf("windowGateOp называет несуществующую команду: %q", op.cmd)
		}
	}
	if applyWindowOp.cmd != "kgate subscribe update" {
		t.Errorf("apply-хинт должен вести на kgate subscribe update, got %q", applyWindowOp.cmd)
	}
}
