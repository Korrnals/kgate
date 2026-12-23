package deploy

// Тесты CLI-окна ride-through (v1.18.9 б1): захват/unbind при открытии,
// возврат при закрытии, guard правки оператора, идемпотентность и маркерная
// дисциплина чтений. Мок-ssh fakeTransport; host-независимость (шов 433ae78c).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/policy"
)

// rtRunCfg — running-config с одним VPN-биндингом и одним NO-VPN.
const depRTCfg = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
 host aa:bb:cc:dd:ee:02 policy NO-VPN
!`

// depRTCfgClear — после исполнения unbind (окно открыто).
const depRTCfgClear = `!
ip hotspot
 policy Home VPN
!`

// depRTCfgOperator — оператор перевязал устройство в окне на NO-VPN.
const depRTCfgOperator = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
!`

// rtRespond маршрутизирует мок-ssh по подстрокам скриптов окна.
func rtRespond(openCfg string, stateBody string) func(string) (string, error) {
	return func(script string) (string, error) {
		switch {
		case strings.Contains(script, "cat "+rtStatePath): // fetch-state (close)
			if stateBody == "" {
				return rtStateMarker + "absent\n", nil
			}
			return rtStateMarker + "present\n" + stateBody, nil
		case strings.Contains(script, "show running-config"): // open-read / close current
			return rtStateMarker + "absent\n" + openCfg, nil
		}
		return "ok\n", nil
	}
}

func rtRunner(t *testing.T, respond func(string) (string, error)) *Runner {
	t.Helper()
	tr := &fakeTransport{respond: respond}
	return ndmTestRunner(t, tr)
}

func TestRideThroughOpen_CapturesAndUnbinds(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, ""))
	r.RideThroughOpen()
	if r.failures != 0 {
		t.Fatalf("открытие с провалами: %d", r.failures)
	}
	if len(trUploads(r)) != 1 {
		t.Fatalf("uploads = %d, want 1 (стейт окна)", len(trUploads(r)))
	}
	st, err := policy.ParseRideThroughState(trUploads(r)[0])
	if err != nil {
		t.Fatalf("стейт не разбирается: %v", err)
	}
	if len(st.Captured) != 1 || st.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN {
		t.Fatalf("захват неверен (только host-биндинги VPN): %+v", st.Captured)
	}
	if !ranScriptContaining(trScripts(r), "no ip hotspot host aa:bb:cc:dd:ee:01 policy") {
		t.Fatal("unbind-верб для VPN-устройства не выпущен")
	}
	if ranScriptContaining(trScripts(r), "no ip hotspot host aa:bb:cc:dd:ee:02 policy") {
		t.Fatal("NO-VPN устройство тронуто")
	}
	if !ranScriptContaining(trScripts(r), "system configuration save") {
		t.Fatal("running-config не сохранён")
	}
}

func TestRideThroughOpen_AlreadyOpenIsIdempotent(t *testing.T) {
	// окно уже открыто (демон/прошлый прогон): read-скрипт отвечает present
	r := rtRunner(t, func(script string) (string, error) {
		if strings.Contains(script, "show running-config") {
			return rtStateMarker + "present\n" + depRTCfg, nil
		}
		return "ok\n", nil
	})
	r.RideThroughOpen()
	if len(trUploads(r)) != 0 {
		t.Fatal("переоткрытие записало стейт (второй capture потерял бы привязки)")
	}
	if ranScriptContaining(trScripts(r), "no ip hotspot host") {
		t.Fatal("переоткрытие выпустило unbind-вербы")
	}
	if r.failures != 0 {
		t.Fatalf("идемпотентное открытие не должно быть провалом: %d", r.failures)
	}
}

func TestRideThroughOpen_NoVPNBindings(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfgClear, ""))
	r.RideThroughOpen()
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "no ip hotspot host") {
		t.Fatal("без VPN-привязок окно не открывается (ни стейта, ни вербов)")
	}
}

func TestRideThroughOpen_ReadWithoutMarker_Loud(t *testing.T) {
	r := rtRunner(t, func(string) (string, error) { return "мусор без маркера\n", nil })
	r.RideThroughOpen()
	if r.failures == 0 {
		t.Fatal("чтение без маркера — сбой транспорта, обязан быть громким (failures++)")
	}
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "no ip hotspot host") {
		t.Fatal("по мусорному чтению окно открывать нельзя")
	}
}

func TestRideThroughClose_RestoresFromState(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	// close: стейт есть; текущий running-config — unbound (unbind исполнялся)
	r := rtRunner(t, rtRespond(depRTCfgClear, string(stateBody)))
	r.RideThroughClose()
	if r.failures != 0 {
		t.Fatalf("закрытие с провалами: %d", r.failures)
	}
	if !ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") {
		t.Fatal("возвратный верб не выпущен")
	}
	if !ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("файл окна не снят")
	}
}

func TestRideThroughClose_SkipsOperatorRebind(t *testing.T) {
	stateBody, _ := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	r := rtRunner(t, rtRespond(depRTCfgOperator, string(stateBody)))
	r.RideThroughClose()
	if ranScriptContaining(trScripts(r), "host aa:bb:cc:dd:ee:01 policy VPN") {
		t.Fatal("правка оператора в окне перебита возвратом")
	}
	if !ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("файл окна не снят (нечего возвращать — окно закрывается)")
	}
}

func TestRideThroughClose_AbsentIsNoOp(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, ""))
	r.RideThroughClose()
	if r.failures != 0 {
		t.Fatalf("отсутствие окна — не провал: %d", r.failures)
	}
	if ranScriptContaining(trScripts(r), "rm -f") || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("no-op закрытие выпустило мутации")
	}
}

func TestRideThroughClose_CorruptStateNeverDeletes(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, "не-JSON мусор"))
	r.RideThroughClose()
	if r.failures == 0 {
		t.Fatal("битый стейт обязан быть громким (молча потерять захват недопустимо)")
	}
	if ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("битый стейт удалён вместе с захваченными привязками")
	}
}

func TestRideThroughClose_StateReadFail_Loud(t *testing.T) {
	r := rtRunner(t, func(string) (string, error) { return "мусор без маркера\n", nil })
	r.RideThroughClose()
	if r.failures == 0 {
		t.Fatal("чтение стейта без маркера — сбой транспорта, обязан быть громким")
	}
	if ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("по мусорному чтению файл окна удалён")
	}
}

func TestSplitRTRead(t *testing.T) {
	if st, _, err := splitRTRead(rtStateMarker + "absent\nbody"); err != nil || st != "absent" {
		t.Fatalf("absent: %q %v", st, err)
	}
	if st, body, err := splitRTRead(rtStateMarker + "present\n" + depRTCfg); err != nil || st != "present" || !strings.Contains(body, "policy VPN") {
		t.Fatalf("present: %q %q %v", st, body, err)
	}
	for _, bad := range []string{"", "мусор", rtStateMarker + "weird\n"} {
		if _, _, err := splitRTRead(bad); err == nil {
			t.Fatalf("splitRTRead(%q) обязан отказать", bad)
		}
	}
}

func TestRideThroughOpen_TransportUploadFail_NoWindow(t *testing.T) {
	respond := rtRespond(depRTCfg, "")
	tr := &fakeTransport{respond: respond, uploadErr: errors.New("ssh broken pipe")}
	r := ndmTestRunner(t, tr)
	r.RideThroughOpen()
	if len(tr.uploads) != 1 {
		t.Fatalf("upload попыток = %d, want 1", len(tr.uploads))
	}
	if ranScriptContaining(trScripts(r), "no ip hotspot host") {
		t.Fatal("unbind-вербы выпущены при непереданном стейте (крах посреди = осиротевшее окно без следа)")
	}
}

// ---- helpers ----

func trUploads(r *Runner) [][]byte { return r.ssh.(*fakeTransport).uploads }
func trScripts(r *Runner) *fakeTransport {
	return r.ssh.(*fakeTransport)
}
