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
