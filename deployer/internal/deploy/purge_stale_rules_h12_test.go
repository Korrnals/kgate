package deploy

// purge_stale_rules_h12_test.go — H12 (волна H, поле 31.12): purge/destroy
// не имеют права сносить таблицы 5401-5404 при живых kernel-правилах,
// указывающих в них (класс блэкхола 31.12: правила старого поколения
// переживали снос → вся локалка → «host unreachable»). Регресс:
//  1. scan→del→re-scan=0: правила сняты busybox-safe (`ip rule del pref N`),
//     st.h12RulesCleared выставлен;
//  2. del не свёл счётчик к нулю за 6 проходов → ABORT до стопа стека
//     («ДО разрушений» в тексте, мутационных скриптов в журнале нет);
//  3. fib_rules нечитаем + верб недоступен → ABORT «НЕИЗМЕРИМЫ»;
//  4. верб доступен при нечитаемом fib_rules → гейт пропускается (верб —
//     авторитет, его свип и верификация остаются в kernel-фазе).
// Деструктивность окаймлена транспортным журналом fakeTransport.

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

const h12ScanTwoRules = "KSTALE_LINE=7900\nKSTALE_LINE=8000\nKSTALE=2\n"

// h12Runner — Runner с fakeTransport, отвечающим по маркерам скриптов
// (прецедент preflightRunner, payload_arch_test.go).
func h12Runner(t *testing.T, respond func(script string) (string, error)) (*Runner, *fakeTransport) {
	t.Helper()
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: respond}
	r.ssh = tr
	return r, tr
}

// TestH12_ClearsStaleRulesBeforeStop — happy path: scan нашёл 2 правила →
// del-проход свёл счётчик к 0 → nil, флаг выставлен.
func TestH12_ClearsStaleRulesBeforeStop(t *testing.T) {
	r, _ := h12Runner(t, func(script string) (string, error) {
		switch {
		case strings.Contains(script, "proc/net/fib_rules") && !strings.Contains(script, "rule del pref"):
			return h12ScanTwoRules, nil
		case strings.Contains(script, "rule del pref"):
			return "IPB=/opt/sbin/ip\nKDEL=7900=done1\nKDEL=7900=done2\nKSTALEA=0\n", nil
		}
		return "", nil
	})
	st := &purgeState{}
	if err := r.clearStalePolicyRulesGate(st); err != nil {
		t.Fatalf("валидный del-проход обязан пройти: %v", err)
	}
	if !st.h12RulesCleared {
		t.Fatal("флаг h12RulesCleared обязан быть выставлен")
	}
}

// TestH12_AbortsBeforeStopWhenDelFails — del не свёл счётчик к нулю за 6
// проходов → honest abort «ПРЕРВАН ДО разрушений»; стопа стека в журнале нет.
func TestH12_AbortsBeforeStopWhenDelFails(t *testing.T) {
	dels := 0
	r, tr := h12Runner(t, func(script string) (string, error) {
		if strings.Contains(script, "rule del pref") {
			dels++
			return "IPB=/opt/sbin/ip\nKDEL=7900=done0\nKSTALEA=2\nKSTALE_LINEA=7900\n", nil
		}
		if strings.Contains(script, "proc/net/fib_rules") {
			return h12ScanTwoRules, nil
		}
		return "", nil
	})
	st := &purgeState{}
	err := r.clearStalePolicyRulesGate(st)
	if err == nil {
		t.Fatal("ненизводимый остаток обязан уронить гейт")
	}
	if !strings.Contains(err.Error(), "ПРЕРВАН ДО разрушений") {
		t.Fatalf("отказ обязан быть честным abort-текстом: %v", err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if dels < 6 {
		t.Fatalf("del-проходы обязаны исчерпаться (6): %d", dels)
	}
	for _, s := range tr.scripts {
		if strings.Contains(s, "S99kgate stop") || strings.Contains(s, "verified dead") {
			t.Fatal("abort обязан случиться до стопа стека — мутационных скриптов в журнале быть не должно")
		}
	}
}

// TestH12_UnreadableFibRulesAborts — fib_rules нечитаем, верб недоступен →
// honest abort «НЕИЗМЕРИМЫ»; del-скрипт не запускался, стопа нет.
func TestH12_UnreadableFibRulesAborts(t *testing.T) {
	delRan := false
	r, tr := h12Runner(t, func(script string) (string, error) {
		switch {
		case strings.Contains(script, "rule del pref"):
			delRan = true
			return "IPB=none\n", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=unreadable\n", nil
		case strings.Contains(script, "purge-kernel"):
			return "KGPK=missing\n", nil
		}
		return "", nil
	})
	st := &purgeState{}
	err := r.clearStalePolicyRulesGate(st)
	if err == nil || !strings.Contains(err.Error(), "НЕИЗМЕРИМЫ") {
		t.Fatalf("нечитаемый fib_rules без верба обязан дать честный abort: %v", err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if delRan {
		t.Fatal("при нечитаемом fib_rules del-скрипт запускать запрещено")
	}
	for _, s := range tr.scripts {
		if strings.Contains(s, "S99kgate stop") {
			t.Fatal("abort обязан случиться до стопа стека")
		}
	}
}

// TestH12_VerbAvailableSkipsGate — fib_rules нечитаем, но верб доступен →
// гейт пропускается (авторитет верба), del не запускался.
func TestH12_VerbAvailableSkipsGate(t *testing.T) {
	delRan := false
	r, _ := h12Runner(t, func(script string) (string, error) {
		switch {
		case strings.Contains(script, "rule del pref"):
			delRan = true
			return "", nil
		case strings.Contains(script, "proc/net/fib_rules"):
			return "KSTALE=unreadable\n", nil
		case strings.Contains(script, "purge-kernel"):
			return "KGPK=ok\n", nil
		}
		return "", nil
	})
	st := &purgeState{}
	if err := r.clearStalePolicyRulesGate(st); err != nil {
		t.Fatalf("при живом вербе sh-гейт обязан пропуститься: %v", err)
	}
	if delRan {
		t.Fatal("при живом вербе del-скрипт не запускается")
	}
}
