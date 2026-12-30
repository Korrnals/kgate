package daemon

// supervisor_verdict_test — приёмка G5-3 (волна G, нога D; ночная находка
// v1.19.6): поле `supervisor` в /api/v1/verify при живом супервизоре
// печаталось `<nil>` (пустой ensure-отчёт → JSON null → клиентский pretty).
// Вердикт теперь непустой всегда и по фактическому штампу тика.

import (
	"strings"
	"testing"
	"time"
)

func TestSupervisorVerdict_Table(t *testing.T) {
	rep := []string{"sing-box: запущен заново (pidfile мёртв)"}
	if got := supervisorVerdict(rep, time.Now(), supervisorTickDefault); len(got) != 1 || got[0] != rep[0] {
		t.Fatalf("непустой ensure-отчёт обязан проходить насквозь: %v", got)
	}
	if got := supervisorVerdict(nil, time.Time{}, supervisorTickDefault); len(got) != 1 ||
		!strings.Contains(got[0], "первый тик супервизора с бута ещё не был") {
		t.Fatalf("nil-отчёт без тиков: %v", got)
	}
	if got := supervisorVerdict(nil, time.Now().Add(-2*time.Second), supervisorTickDefault); len(got) != 1 ||
		!strings.HasPrefix(got[0], "ok: все процессы живы") || !strings.Contains(got[0], "тик ") {
		t.Fatalf("живой тик: %v", got)
	}
	stale := time.Now().Add(-time.Hour)
	if got := supervisorVerdict(nil, stale, supervisorTickDefault); len(got) != 1 ||
		!strings.HasPrefix(got[0], "ГРОМКО: тики супервизора не обновлялись") {
		t.Fatalf("stale-тики обязаны звучать громко, а не «<nil>»: %v", got)
	}
}

func TestVerifySupervisor_NilSafeProjection(t *testing.T) {
	// пустой ensure (procs нет / mgr nil) + cfg nil (прецедент
	// TestVerifySupervisor_RaceWithTick): вердикт непустой, демона не роняет
	d := &Daemon{}
	if got := d.verifySupervisor(); len(got) == 0 || !strings.Contains(got[0], "первый тик") {
		t.Fatalf("verify при живом стеке без тиков: %v", got)
	}
	d.lastSupTick = time.Now()
	if got := d.verifySupervisor(); len(got) == 0 || !strings.HasPrefix(got[0], "ok: все процессы живы") {
		t.Fatalf("verify при живых тиках: %v", got)
	}
	d.lastSupTick = time.Now().Add(-time.Hour)
	if got := d.verifySupervisor(); len(got) == 0 || !strings.HasPrefix(got[0], "ГРОМКО") {
		t.Fatalf("verify при мёртвом тик-лупе: %v", got)
	}
	// непустой ensure-отчёт — форма строк не тронута (ре-гард на «не
	// переписывать отчёт»); фикстура proc — как в TestVerifySupervisor_RaceWithTick
	// (мёртвый pidfile → ensure пишет fast-death-ветку и возвращает строку)
	mgr := &procManager{procs: []*proc{{name: "verdict-probe", pidfile: "/nonexistent/for-sure"}}}
	d2 := &Daemon{mgr: mgr, lastSupTick: time.Now()}
	got := d2.verifySupervisor()
	for _, l := range got {
		if strings.HasPrefix(l, "ok:") || strings.HasPrefix(l, "ГРОМКО") {
			t.Fatalf("ensure-отчёт подменён вердиктом вместо pass-through: %v", got)
		}
	}
}
