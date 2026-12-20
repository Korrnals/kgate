package daemon

// Волна-13 (фикс-волна, внутренняя/демон-нога): source-scan пины решений
// фикс-раунда — стиль TestSubscribeRefresh_WiresSanitizeGuard (якоря +
// порядок в исходнике, без исполнения прод-кода).
//
//  1. старт-свип сирот shLedgerSweep — ровно ОДИН вызов и внутри Run ДО
//     первого тика (пин QA волны-13: правдоподобная мутация «периодический
//     свип на тике» групповым SIGKILL убивал бы живые in-flight вызовы —
//     они идеально валидируются журналом, это наши же деревья);
//  2. reboot идёт мимо шлюза d.ndm() СОЗНАТЕЛЬНО (перегрузка не должна
//     откладываться брейкером) — пин формы вызова: рефактор-«унификация»
//     через d.ndm() даёт тихий restart-loop (sentinel съедает вызов, handler
//     всё равно os.Exit(0) — демон перезапустился, роутер НЕТ).

import (
	"os"
	"strings"
	"testing"
)

func w13DaemonSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatalf("daemon.go не читается: %v", err)
	}
	return string(b)
}

// TestRun_WiresLedgerSweepOnceStartupOnly — старт-свип не превращается в
// периодический: один вызов, внутри Run, до тикера supervisorTick.
func TestRun_WiresLedgerSweepOnceStartupOnly(t *testing.T) {
	s := w13DaemonSource(t)
	if n := strings.Count(s, "shLedgerSweep("); n != 1 {
		t.Fatalf("вызовов shLedgerSweep( в daemon.go = %d, want ровно 1 (старт-свип сирот): периодический свип на тике групповым SIGKILL убивал бы живые in-flight sh-вызовы", n)
	}
	iRun := strings.Index(s, "func (d *Daemon) Run() error {")
	iSweep := strings.Index(s, "shLedgerSweep(")
	iTick := strings.Index(s, "for range tick.C {")
	if iRun < 0 || iSweep < 0 || iTick < 0 {
		t.Fatalf("якоря не найдены: run=%d sweep=%d tick=%d", iRun, iSweep, iTick)
	}
	if iSweep < iRun || iSweep > iTick {
		t.Fatalf("старт-свип обязан стоять внутри Run ДО первого тика: run=%d sweep=%d tick=%d", iRun, iSweep, iTick)
	}
}

// TestAPIReboot_NdmcBypassPin — «system reboot» вызывается именно через
// d.ndmc (мимо breaker'а/budget), и таких вызовов ровно один.
func TestAPIReboot_NdmcBypassPin(t *testing.T) {
	s := w13DaemonSource(t)
	if n := strings.Count(s, `d.ndm("system reboot")`); n != 0 {
		t.Fatalf("reboot пошёл через шлюз d.ndm(): %d вхождений — sentinel брейкера съест вызов, а handler всё равно выйдет: демон перезапустится, роутер не ребутится (тихий restart-loop)", n)
	}
	if n := strings.Count(s, `d.ndmc("system reboot")`); n != 1 {
		t.Fatalf("вызовов d.ndmc(\"system reboot\") = %d, want ровно 1 (сознательное исключение мимо breaker'а, обоснование в комментарии handler'а)", n)
	}
}
