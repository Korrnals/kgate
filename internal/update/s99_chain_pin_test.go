package update

// s99_chain_pin_test.go — BUG-S99: пин detached рестарт-цепочки self-update.
// Каждый элемент несёт поле-урок:
//   exec >> boot.log   — stdout detached иначе теряется целиком;
//   sleep 1 до stop    — updater сам comm=kgate, killall сражал его (rc=143);
//   stop && {…start}   — честный rc (BUG-S99), «;»-форма его глотала;
//   НЕ ПОДТВЕРЖДЁН + stop && start в совете — НЕ restart (legacy-S99:
//   usage с rc=0 = тихий NO-OP);
//   явный >> в ХВОСТЕ echo — ghost-fd: inherited exec-fd после капа boot.log
//   (tmp+mv в start) указывает на старый inode; пин по хвосту echo-строки —
//   подстрока «>> boot.log» удовлетворялась бы exec-строкой и была слепа
//   к сносу редиректа из вердикта.

import (
	"os"
	"strings"
	"testing"
)

func TestDetachedRestartChainPinned(t *testing.T) {
	src, err := os.ReadFile("update.go")
	if err != nil {
		t.Fatalf("update.go не читается: %v", err)
	}
	s := string(src)
	for _, must := range []string{
		`exec >> /opt/var/log/kgate-boot.log 2>&1`,                                         // verdict/детали не в никуда
		"update: перезапуск НЕ ПОДТВЕРЖДЁН (stop/start rc!=0)",                             // честный вердикт провала
		`сделай вручную: S99kgate stop && S99kgate start`,                                  // НЕ restart (legacy = usage rc=0)
		`if /opt/etc/init.d/S99kgate stop && { sleep 1; /opt/etc/init.d/S99kgate start; }`, // rc-гейты
		`S99kgate start" >> /opt/var/log/kgate-boot.log`,                                   // ghost-fd: переоткрытие в хвосте САМОЙ echo
	} {
		if !strings.Contains(s, must) {
			t.Errorf("update.go потерял элемент detached-цепочки: %q — рестарт после self-update снова невидим/нечестен", must)
		}
	}
	if strings.Contains(s, "S99kgate restart") {
		t.Errorf("совет/цепочка использует restart-верб — на legacy-S99 это usage с rc=0 (тихий NO-OP)")
	}
}
