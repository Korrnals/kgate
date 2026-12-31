package deploy

// Тесты CLI-окна ride-through (v1.18.9 б1; v1.18.10 — живые биндинги):
// захват ЖИВОЙ эффективной VPN-принадлежности (running-config ∪ рендер
// hotspot), временные NO-VPN-вербы, возврат по классам, guard правки
// оператора, fallback деградировавшего рендера, идемпотентность и маркерная
// дисциплина чтений. Урок поля 23.12: live-биндинг ≠ декларация —
// сегментно-наследованное устройство (iPhone-класс) обязано попасть в окно
// деплоя. Мок-ssh fakeTransport; host-независимость (шов 433ae78c).

import (
	"errors"
	"strings"
	"testing"

	"kgate/internal/policy"
)

// depRTCfg — running-config: Home=VPN (сегмент), ee:01 явный VPN, ee:02
// явный NO-VPN. ee:03 биндинга не имеет — его VPN из наследования сегмента.
const depRTCfg = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy VPN
 host aa:bb:cc:dd:ee:02 policy NO-VPN
!`

// depRTHotspot — design-рендер show ip hotspot (policy: пуст): все три
// хоста в Home.
const depRTHotspot = `
          interface: Bridge0
             description: "Home"
                  active: yes

                hostname: "laptop"
                     mac: aa:bb:cc:dd:ee:01
                      ip: 192.168.1.10
                  policy:
                   active: yes

                hostname: "builder"
                     mac: aa:bb:cc:dd:ee:02
                      ip: 192.168.1.72
                  policy:
                   active: yes

                hostname: "phone"
                     mac: aa:bb:cc:dd:ee:03
                      ip: 192.168.1.5
                  policy:
                   active: yes
`

// depRTCfgWindowed — окно открыто: временные NO-VPN-привязки (отпечаток окна).
const depRTCfgWindowed = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
 host aa:bb:cc:dd:ee:03 policy NO-VPN
!`

// depRTCfgOperator — оператор перевязал phone (наследованный класс) В окне
// на явный VPN.
const depRTCfgOperator = `!
ip hotspot
 policy Home VPN
 host aa:bb:cc:dd:ee:01 policy NO-VPN
 host aa:bb:cc:dd:ee:03 policy VPN
!`

// depRTCfgClear — легаси-состояние v1.18.9: host-биндингов нет (старое окно
// снимало их unbind-вербом).
const depRTCfgClear = `!
ip hotspot
 policy Home VPN
!`

// depRTCfgNoVPN — VPN нет нигде.
const depRTCfgNoVPN = `!
ip hotspot
 policy Bridge2 NO-VPN
!`

// depRTWedge — клин-текст ndm-core (registry ndmcGuardErrorSig).
const depRTWedge = `unable to connect to ndm (5 retries)`

// rtRespond маршрутизирует мок-ssh по подстрокам скриптов окна: fetch-state
// (close) отвечает маркером + стейт-телом; living-чтение (open / close-guard)
// — маркером + running-config + разделителем + рендером hotspot.
func rtRespond(openCfg, hotspot, stateBody string) func(string) (string, error) {
	return func(script string) (string, error) {
		switch {
		case strings.Contains(script, "cat "+rtStatePath): // fetch-state (close)
			if stateBody == "" {
				return rtStateMarker + "absent\n", nil
			}
			return rtStateMarker + "present\n" + stateBody, nil
		case strings.Contains(script, "show running-config"): // living-чтение
			return rtStateMarker + "absent\n" + openCfg + "\n" + rtLiveSeparator + "\n" + hotspot, nil
		}
		return "ok\n", nil
	}
}

func rtRunner(t *testing.T, respond func(string) (string, error)) *Runner {
	t.Helper()
	tr := &fakeTransport{respond: respond}
	return ndmTestRunner(t, tr)
}

// Захват окна деплоя из ЖИВЫХ биндингов: ee:01 (явный, декларация) + ee:03
// (сегментно-наследованный iPhone-класс, вне деклараций); ee:02 (явный
// NO-VPN) не трогается. Временный верб — NO-VPN (не unbind: под Home=VPN
// unbind падал обратно в наследование — окно-пустышка).
func TestRideThroughOpen_CapturesLiveAndBindsNoVPN(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, depRTHotspot, ""))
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
	if len(st.Captured) != 2 ||
		st.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN ||
		st.Captured["aa:bb:cc:dd:ee:03"] != policy.PolicyNone {
		t.Fatalf("захват неверен (live-биндинг ≠ декларация): %+v", st.Captured)
	}
	if !ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN") {
		t.Fatal("временный NO-VPN-верб для явно-VPN устройства не выпущен")
	}
	if !ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:03 policy NO-VPN") {
		t.Fatal("сегментно-наследованное устройство НЕ защищено окном деплоя (урок 23.12)")
	}
	if ranScriptContaining(trScripts(r), "no ip hotspot host") {
		t.Fatal("окно не должно снимать привязки unbind-вербом (под VPN-сегментом это пустышка)")
	}
	if ranScriptContaining(trScripts(r), "aa:bb:cc:dd:ee:02") {
		t.Fatal("NO-VPN устройство тронуто")
	}
	if !ranScriptContaining(trScripts(r), "system configuration save") {
		t.Fatal("running-config не сохранён")
	}
}

// FALLBACK (бриф v1.18.10): рендер hotspot деградировал (клин-текст ndmc) —
// захват сужается до host-биндингов running-config (поведение v1.18.9),
// окно открывается, провалов нет (WARN честный).
func TestRideThroughOpen_HotspotWedgeFallbackToBindings(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, depRTWedge, ""))
	r.RideThroughOpen()
	if r.failures != 0 {
		t.Fatalf("fallback-открытие не должно быть провалом: %d", r.failures)
	}
	if len(trUploads(r)) != 1 {
		t.Fatalf("uploads = %d, want 1", len(trUploads(r)))
	}
	st, err := policy.ParseRideThroughState(trUploads(r)[0])
	if err != nil {
		t.Fatalf("стейт: %v", err)
	}
	if len(st.Captured) != 1 || st.Captured["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN {
		t.Fatalf("fallback-захват шире host-биндингов: %+v", st.Captured)
	}
	if ranScriptContaining(trScripts(r), "aa:bb:cc:dd:ee:03") {
		t.Fatal("в fallback-режиме сегментно-наследованные устройства не видны — вербов быть не должно")
	}
}

// Fail-closed: running-config — клин-текст ndmc → окно НЕ открывается
// (захват по битому образцу слеп), громкий провал.
func TestRideThroughOpen_RunCfgWedgeFailClosed(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTWedge, depRTHotspot, ""))
	r.RideThroughOpen()
	if r.failures == 0 {
		t.Fatal("клин-текст running-config обязан быть громким (failures++)")
	}
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("по клин-образцу окно открывать нельзя")
	}
}

func TestRideThroughOpen_AlreadyOpenIsIdempotent(t *testing.T) {
	// окно уже открыто (демон/прошлый прогон): read-скрипт отвечает present
	r := rtRunner(t, func(script string) (string, error) {
		if strings.Contains(script, "show running-config") {
			return rtStateMarker + "present\n" + depRTCfg + "\n" + rtLiveSeparator + "\n" + depRTHotspot, nil
		}
		return "ok\n", nil
	})
	r.RideThroughOpen()
	if len(trUploads(r)) != 0 {
		t.Fatal("переоткрытие записало стейт (второй capture потерял бы классы)")
	}
	if ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("переоткрытие выпустило вербы")
	}
	if r.failures != 0 {
		t.Fatalf("идемпотентное открытие не должно быть провалом: %d", r.failures)
	}
}

func TestRideThroughOpen_NoVPNBindings(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfgNoVPN, "", ""))
	r.RideThroughOpen()
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("без VPN-устройств окно не открывается (ни стейта, ни вербов)")
	}
	if r.failures != 0 {
		t.Fatalf("пустое легитимное состояние — не провал: %d", r.failures)
	}
}

func TestRideThroughOpen_ReadWithoutMarker_Loud(t *testing.T) {
	r := rtRunner(t, func(string) (string, error) { return "мусор без маркера\n", nil })
	r.RideThroughOpen()
	if r.failures == 0 {
		t.Fatal("чтение без маркера — сбой транспорта, обязан быть громким (failures++)")
	}
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("по мусорному чтению окно открывать нельзя")
	}
}

// Обрезанный образец без разделителя секций — сбой транспорта (fail-closed):
// захват по обрезку слеп к сегментно-наследованным устройствам.
func TestRideThroughOpen_MissingSeparator_Loud(t *testing.T) {
	r := rtRunner(t, func(script string) (string, error) {
		if strings.Contains(script, "show running-config") {
			return rtStateMarker + "absent\n" + depRTCfg, nil // разделителя нет
		}
		return "ok\n", nil
	})
	r.RideThroughOpen()
	if r.failures == 0 {
		t.Fatal("вывод без разделителя секций обязан быть громким")
	}
	if len(trUploads(r)) != 0 || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("по обрезанному чтению окно открывать нельзя")
	}
}

// Легаси-окно v1.18.9: стейт только "VPN", текущих биндингов нет (старый
// временный верб был unbind) — возврат тем же rebind VPN.
func TestRideThroughClose_RestoresFromState(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rtRunner(t, rtRespond(depRTCfgClear, depRTHotspot, string(stateBody)))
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

// Возврат по классам (v1.18.10): явный класс → rebind VPN, наследованный →
// снятие временной NO-VPN-привязки.
func TestRideThroughClose_RestoresByClass(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{
			"aa:bb:cc:dd:ee:01": policy.PolicyVPN,
			"aa:bb:cc:dd:ee:03": policy.PolicyNone,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rtRunner(t, rtRespond(depRTCfgWindowed, depRTHotspot, string(stateBody)))
	r.RideThroughClose()
	if r.failures != 0 {
		t.Fatalf("закрытие с провалами: %d", r.failures)
	}
	if !ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") {
		t.Fatal("rebind VPN явного класса не выпущен")
	}
	if !ranScriptContaining(trScripts(r), "no ip hotspot host aa:bb:cc:dd:ee:03 policy") {
		t.Fatal("снятие временной привязки наследованного класса не выпущено")
	}
	if !ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("файл окна не снят")
	}
}

// Оператор в окне сильнее окна (регресс): phone перевязан оператором на
// явный VPN — снятие временной привязки не выпускается, окно закрывается.
func TestRideThroughClose_SkipsOperatorRebind(t *testing.T) {
	stateBody, _ := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:03": policy.PolicyNone},
	})
	r := rtRunner(t, rtRespond(depRTCfgOperator, depRTHotspot, string(stateBody)))
	r.RideThroughClose()
	if ranScriptContaining(trScripts(r), "host aa:bb:cc:dd:ee:03 policy") {
		t.Fatal("правка оператора в окне перебита возвратом")
	}
	if !ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("файл окна не снят (нечего возвращать — окно закрывается)")
	}
}

// H4 (v1.19.8, инцидент 30.12): закрытие окна деплоем — по egress-green,
// НЕ по автогейт-исходу «ЛЮБОЙ»: ПОДТВЕРЖДЁННО красная egress-проба держит
// окно открытым (устройства на direct) — возврат в мёртвый туннель запрещён.
// Файл окна не снимается, возвратных вербов нет, loud-строка передаёт закрытие
// тику демона.
func TestRideThroughClose_EgressRed_HoldsWindow(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rtRunner(t, rtRespond(depRTCfgWindowed, depRTHotspot, string(stateBody)))
	r.SetOscEgressProbe(func() bool { return false })
	r.RideThroughClose()
	if ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") {
		t.Fatal("возврат в мёртвый туннель выпущен (H4 запрещает)")
	}
	if ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("файл окна снят при красном egress — привязки потеряны без возврата")
	}
}

// Зелёная проба — закрытие штатное (тот же пин, что RestoresFromState, плюс
// отсутствие hold-ветки). Seam не подан (старый вызывающий) — легаси-закрытие:
// вердикта нет ≠ мёртв (доктрина alreadyUpEgressDead).
func TestRideThroughClose_EgressGreen_Closes(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rtRunner(t, rtRespond(depRTCfgWindowed, depRTHotspot, string(stateBody)))
	r.SetOscEgressProbe(func() bool { return true })
	r.RideThroughClose()
	if !ranScriptContaining(trScripts(r), "ip hotspot host aa:bb:cc:dd:ee:01 policy VPN") ||
		!ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatalf("зелёная проба не закрыла окно: %v", trScripts(r))
	}
}

func TestRideThroughClose_EgressSeamNil_LegacyClose(t *testing.T) {
	stateBody, err := policy.MarshalRideThroughState(policy.RideThroughState{
		Captured: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := rtRunner(t, rtRespond(depRTCfgWindowed, depRTHotspot, string(stateBody)))
	r.RideThroughClose()
	if !ranScriptContaining(trScripts(r), "rm -f "+rtStatePath) {
		t.Fatal("без seam окно не закрылось (легаси-семантика обязана жить)")
	}
}

func TestRideThroughClose_AbsentIsNoOp(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, depRTHotspot, ""))
	r.RideThroughClose()
	if r.failures != 0 {
		t.Fatalf("отсутствие окна — не провал: %d", r.failures)
	}
	if ranScriptContaining(trScripts(r), "rm -f") || ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("no-op закрытие выпустило мутации")
	}
}

func TestRideThroughClose_CorruptStateNeverDeletes(t *testing.T) {
	r := rtRunner(t, rtRespond(depRTCfg, depRTHotspot, "не-JSON мусор"))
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

func TestSplitRTLive(t *testing.T) {
	st, cfg, hot, err := splitRTLive(rtStateMarker + "absent\n" + depRTCfg + "\n" + rtLiveSeparator + "\n" + depRTHotspot)
	if err != nil || st != "absent" || !strings.Contains(cfg, "policy Home VPN") || !strings.Contains(hot, "aa:bb:cc:dd:ee:03") {
		t.Fatalf("полный образец: %q %q %q %v", st, cfg, hot, err)
	}
	// пустая секция hotspot легитимна (нет зарегистрированных хостов)
	if _, _, hot, err := splitRTLive(rtStateMarker + "absent\n" + depRTCfg + "\n" + rtLiveSeparator + "\n"); err != nil || hot != "" {
		t.Fatalf("пустой hotspot: %q %v", hot, err)
	}
	for _, bad := range []string{
		"",
		"мусор",
		rtStateMarker + "weird\n" + depRTCfg + "\n" + rtLiveSeparator,
		rtStateMarker + "absent\n" + depRTCfg, // без разделителя — обрезок транспорта
	} {
		if _, _, _, err := splitRTLive(bad); err == nil {
			t.Fatalf("splitRTLive(%q) обязан отказать", bad)
		}
	}
}

func TestRideThroughOpen_TransportUploadFail_NoWindow(t *testing.T) {
	respond := rtRespond(depRTCfg, depRTHotspot, "")
	tr := &fakeTransport{respond: respond, uploadErr: errors.New("ssh broken pipe")}
	r := ndmTestRunner(t, tr)
	r.RideThroughOpen()
	if len(tr.uploads) != 1 {
		t.Fatalf("upload попыток = %d, want 1", len(tr.uploads))
	}
	if ranScriptContaining(trScripts(r), "ip hotspot host") {
		t.Fatal("вербы выпущены при непереданном стейте (крах посреди = осиротевшее окно без следа)")
	}
}

// ---- helpers ----

func trUploads(r *Runner) [][]byte { return r.ssh.(*fakeTransport).uploads }
func trScripts(r *Runner) *fakeTransport {
	return r.ssh.(*fakeTransport)
}
