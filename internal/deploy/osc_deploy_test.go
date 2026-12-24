package deploy

// Тесты OSC деплоя (фаза-1, срез К2; спека §6): pre-HS снимается и
// выгружается артефактом (cmd=deploy), отказ транспорта = отмена до мутаций
// без --yes / громкий эскейп с --yes (TL §8.4); inter-stage снос биндингов
// NDM-стадией → auto-RESTORE громко; финальный гейт: оси красные при зелёной
// базе → откат по стадиям (ROLLED BACK), .bak нет → NO-BACKUP keep, красная
// база → red→red keep (OSC-6, ноль вербов отката); boot-окно осей без ложных
// красных (API демона поднимается — ретрай); CA-preflight: расхождение
// отпечатков = отказ ДО upload (ноль uploads).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/policy"
)

// oscTestRouter — маршрутизатор fake-транспорта по подстрокам скриптов
// (паттерн respondStack/respondProxy0 autogate_test).
type oscTestRouter struct {
	pre        string // вывод oscPreScript (маркер+runCfg+hotspot+tail)
	bakRestore string // вывод configBackupRestoreScript
	others     func(script string) (string, error)
}

func (rt *oscTestRouter) respond(script string) (string, error) {
	switch {
	case strings.Contains(script, oscPreMarker):
		return rt.pre, nil
	case strings.Contains(script, "config.json.bak"):
		return rt.bakRestore, nil
	case strings.Contains(script, "sha256sum"):
		return "KGATE_CA=absent", nil
	}
	if rt.others != nil {
		return rt.others(script)
	}
	return "ok\n", nil
}

// oscPreOutput — сборка вывода снапшота: running-config | hotspot | хвост.
func oscPreOutput(runCfg, hotspot string, bak, rt bool) string {
	tail := "KGATE_OSC_BAK=absent\n"
	if bak {
		tail = "KGATE_OSC_BAK=present\n"
	}
	if rt {
		tail += "KGATE_OSC_RT=present\n"
	} else {
		tail += "KGATE_OSC_RT=absent\n"
	}
	return oscPreMarker + "\n" + runCfg + "\n" + oscHotspotSplit + "\n" + hotspot + "\n" + oscTailSplit + "\n" + tail
}

// oscDetourConfig — конфиг с заведённым detour-мостом (host = LAN-литерал).
func oscDetourConfig() *model.Config {
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.DNS.Upstreams = []model.DNSUpstream{{
		Server: "192.0.2.53", Proto: model.DNSProtoUDP, Detour: model.DNSDetourTunnel,
	}}
	return c
}

// OscPreSnapshot: снапшот снят (биндинги=захват ride-through, bak/rt/мост),
// артефакт osc-state-deploy.json выгружен (cmd=deploy, схема К1).
func TestOscPreSnapshot_TakesAndUploadsArtifact(t *testing.T) {
	bridgeCfg := "ip name-server 192.0.2.1:5354\n" + depRTCfg
	rt := &oscTestRouter{pre: oscPreOutput(bridgeCfg, depRTHotspot, true, false)}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)

	if err := r.OscPreSnapshot(oscDetourConfig(), false); err != nil {
		t.Fatalf("OscPreSnapshot: %v", err)
	}
	if !r.osc.taken {
		t.Fatal("osc.taken должен быть взведён")
	}
	if len(r.osc.bindings) != 2 ||
		r.osc.bindings["aa:bb:cc:dd:ee:01"] != policy.PolicyVPN ||
		r.osc.bindings["aa:bb:cc:dd:ee:03"] != policy.PolicyNone {
		t.Fatalf("HS-захват = %+v, хочу ee:01=VPN (явный), ee:03=none (наследование)", r.osc.bindings)
	}
	if !r.osc.bakWas || r.osc.rtWas {
		t.Fatalf("bak/rt флаги: %v/%v, хочу true/false", r.osc.bakWas, r.osc.rtWas)
	}
	if !r.osc.bridgeWas {
		t.Fatalf("мост %q не опознан в running-config", r.osc.bridgeID)
	}
	// артефакт выгружен и разбирается схемой К1
	if len(tr.uploads) != 1 {
		t.Fatalf("uploads = %d, хочу 1 (артефакт osc-state): %v", len(tr.uploads), tr.scripts)
	}
	snap, err := osc.ParseSnapshot(tr.uploads[0])
	if err != nil {
		t.Fatalf("артефакт не разбирается схемой К1: %v", err)
	}
	if snap.Cmd != "deploy" || snap.Schema != osc.SnapshotSchema {
		t.Fatalf("артефакт cmd/schema = %q/%q", snap.Cmd, snap.Schema)
	}
	if len(snap.Bindings) != 2 {
		t.Fatalf("биндинги артефакта: %+v", snap.Bindings)
	}
}

// OscPreSnapshot: живое состояние не прочитано → БЕЗ --yes отказ ДО мутаций
// (ноль uploads/вербов), С --yes громкий эскейп «защита ослаблена» и
// продолжение без HS (osc.taken=false, TL §8.4).
func TestOscPreSnapshot_RefuseAndYesEscape(t *testing.T) {
	rt := &oscTestRouter{} // pre без маркера = сбой транспорта
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)

	err := r.OscPreSnapshot(oscDetourConfig(), false)
	if err == nil || !strings.Contains(err.Error(), "ОТМЕНЁН ДО мутаций") {
		t.Fatalf("без --yes обязан быть отказ до мутаций: %v", err)
	}
	if len(tr.uploads) != 0 {
		t.Fatalf("ноль uploads при отказе: %v", tr.scripts)
	}
	if r.osc.taken {
		t.Fatal("osc.taken не должен взводиться при отказе")
	}

	if err := r.OscPreSnapshot(oscDetourConfig(), true); err != nil {
		t.Fatalf("--yes эскейп обязан продолжить без HS: %v", err)
	}
	if r.osc.taken {
		t.Fatal("osc.taken при --yes-эскейпе остаётся false (защита ослаблена честно)")
	}
}

// OscInterStageBindings: NDM-стадия снесла привязки (живое пусто) →
// auto-RESTORE из HS-захвата громко: явный VPN-класс возвращён хост-вербом +
// save; none-класс (сегментное наследование) хост-верба не имеет — его
// возвращает СЛЕДУЮЩАЯ стадия Policies из декларации (перевязка несуществующего
// биндинга бессмысленна). failures не растут (restore подтверждён).
func TestOscInterStageBindings_AutoRestoresWipe(t *testing.T) {
	rt := &oscTestRouter{}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{
		"aa:bb:cc:dd:ee:01": policy.PolicyVPN,
		"aa:bb:cc:dd:ee:03": policy.PolicyNone,
	}
	// живое после NDM: биндингов нет ни явных, ни в рендере (снос обоих классов)
	rt.pre = oscPreOutput(depRTCfgClear, "", true, false)

	r.OscInterStageBindings()
	if r.Failures() != 0 {
		t.Fatalf("подтверждённый restore не должен растить failures: %d", r.Failures())
	}
	var all strings.Builder
	for _, s := range tr.scripts {
		all.WriteString(s + "\n")
	}
	for _, must := range []string{
		"ip hotspot host aa:bb:cc:dd:ee:01 policy VPN", // явный класс возвращён хост-вербом
		"system configuration save",                    // restore зафиксирован
	} {
		if !strings.Contains(all.String(), must) {
			t.Fatalf("restore-скрипт обязан нести %q:\n%s", must, all.String())
		}
	}
	if strings.Contains(all.String(), "aa:bb:cc:dd:ee:03") {
		t.Fatalf("none-класс не должен получить хост-верб (его вернёт стадия Policies из декларации):\n%s", all.String())
	}
}

// OscInterStageBindings: сверка сошлась (биндинги = HS) — ноль ndmc-записей
// (идемпотентность, flash не трогается).
func TestOscInterStageBindings_NoDrift_NoVerbs(t *testing.T) {
	rt := &oscTestRouter{pre: oscPreOutput(depRTCfg, depRTHotspot, true, false)}
	tr := &fakeTransport{respond: rt.respond}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN}

	r.OscInterStageBindings()
	for _, s := range tr.scripts {
		if strings.Contains(s, "ip hotspot host") || strings.Contains(s, "system configuration save") {
			t.Fatalf("сошедшаяся сверка не должна рождать вербы: %v", tr.scripts)
		}
	}
}

// Финальный гейт: оси OSC красные (dns-in) при зелёном proxy0+egress и
// зелёной базе → откат по стадиям §2 → конверт ROLLED BACK, rc≠0.
func TestPostDeployGate_OSCAxesRed_RollsBack(t *testing.T) {
	rt := &oscTestRouter{bakRestore: "restored\n", pre: oscPreOutput(depRTCfg, depRTHotspot, true, false)}
	tr := &fakeTransport{respond: rt.respond}
	r := gateTestRunner(t, rt.respond)
	r.ssh = tr
	r.osc.taken = true
	r.osc.bindings = map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN}
	r.SetOscPreAlive(true)
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema: osc.SnapshotSchema, Cmd: "deploy",
			NDM:      osc.Axis{OK: true, Detail: "ok"},
			DNSIn:    osc.Axis{Detail: "dns-in: answers=no, tick=ok"}, // красная ось
			NdnProxy: osc.Axis{OK: true, Detail: "healthy"},
			Bindings: map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN},
		}, nil
	})

	err := r.PostDeployGate(seamUp, seamUp, seamUp)
	if err == nil {
		t.Fatal("красная ось обязана уронить гейт (rc≠0)")
	}
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("ожидаюсь *DeployGateFailure: %T %v", err, err)
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRolledBack {
		t.Fatalf("конверт = %+v, хочу ROLLED BACK", r.lastOSC)
	}
	out := r.lastOSC.Render()
	if !strings.Contains(out, "=== OSC: ROLLED BACK ===") || !strings.Contains(out, "config.json.bak") {
		t.Fatalf("конверт отката обязан нести возврат конфига:\n%s", out)
	}
	// ретрай-тоггл не выполнялся: оси не чинятся тогглом
	if toggleCount(r) != 0 {
		t.Fatal("красные оси OSC не должны гонять автотоггл")
	}
}

// .bak нет (первый деплой) → NO-BACKUP громкий keep: откат НЕ маскируется,
// конверт ROLLBACK FAILED с ручным возвратом.
func TestPostDeployGate_OSCNoBackup_KeepLoud(t *testing.T) {
	rt := &oscTestRouter{bakRestore: "NO-BACKUP\n"}
	tr := &fakeTransport{respond: rt.respond}
	r := gateTestRunner(t, rt.respond)
	r.ssh = tr
	r.osc.taken = true
	r.osc.bindings = map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN}
	r.SetOscPreAlive(true)
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema: osc.SnapshotSchema, Cmd: "deploy",
			DNSIn: osc.Axis{Detail: "answers=no"}, // красная ось
		}, nil
	})

	err := r.PostDeployGate(seamUp, seamUp, seamUp)
	if err == nil {
		t.Fatal("NO-BACKUP keep обязан быть rc≠0")
	}
	if r.lastOSC == nil || r.lastOSC.Verdict != osc.VerdictRollbackFailed {
		t.Fatalf("конверт = %+v, хочу ROLLBACK FAILED", r.lastOSC)
	}
	out := r.lastOSC.Render()
	if !strings.Contains(out, "NO-BACKUP") || !strings.Contains(out, "ROLLBACK FAILED") {
		t.Fatalf("конверт обязан нести NO-BACKUP keep:\n%s", out)
	}
	// рестарт на «прежнем» конфиге при отсутствии .bak не исполняется
	for _, s := range tr.scripts {
		if strings.Contains(s, "S99kgate stop") {
			t.Fatalf("NO-BACKUP keep не должен рестартовать движок под видом отката: %v", tr.scripts)
		}
	}
}

// Красная база (egress был мёртв ДО деплоя) + красный гейт → red→red keep
// (OSC-6): ноль вербов отката, rc≠0 с диагнозом.
func TestPostDeployGate_OSCRedBase_KeepNoRollback(t *testing.T) {
	rt := &oscTestRouter{bakRestore: "restored\n"}
	tr := &fakeTransport{respond: rt.respond}
	r := gateTestRunner(t, rt.respond)
	r.ssh = tr
	r.osc.taken = true
	r.SetOscPreAlive(false) // egress ДО деплоя мёртв
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no"}}, nil
	})

	err := r.PostDeployGate(seamUp, seamUp, seamUp)
	if err == nil || !strings.Contains(err.Error(), "OSC-6") {
		t.Fatalf("red→red keep обязан нести диагноз OSC-6: %v", err)
	}
	if r.lastOSC != nil {
		t.Fatalf("keep не рождает конверт отката: %+v", r.lastOSC)
	}
	for _, s := range tr.scripts {
		if strings.Contains(s, "config.json.bak") || strings.Contains(s, "S99kgate stop") {
			t.Fatalf("red→red не должен откатывать (не откатывать причину): %v", tr.scripts)
		}
	}
}

// Boot-окно осей без ложных красных (урок 7219a991): API демона не отвечает
// первые пробы — ретрай в окне гейта, оси дозрели → зелёный.
func TestOscGateAxes_BootWindowNoFalseRed(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0 // нулевая пауза между попытками (паттерн gateTestRunner)
	t.Cleanup(func() { gateProbePause = old })
	tr := &fakeTransport{} // rt-окно absent
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	calls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		calls++
		if calls < 3 {
			return osc.Snapshot{}, fmt.Errorf("connection refused (бут демона)")
		}
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{},
		}, nil
	})
	ok, res := r.oscGateAxes()
	if !ok || !res.Green {
		t.Fatalf("оси, дозревшие в boot-окне, обязаны быть зелёными: %v %+v", ok, res)
	}
	if calls != 3 {
		t.Fatalf("попыток = %d, хочу 3 (ретрай окна, не одиночная проба)", calls)
	}
}

// oscGateAxes: HS-осей нет (--yes-эскейп) → оси пропущены громко, гейт
// решает proxy0+egress (защита ослаблена честно, TL §8.4).
func TestOscGateAxes_NoHS_SkipsLoud(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	ok, res := r.oscGateAxes()
	if !ok || !res.Green {
		t.Fatalf("без HS оси пропускаются (гейт решает proxy0+egress): %v", res)
	}
}

// CA-preflight: расхождение отпечатков = отказ ДО upload (ноль uploads);
// сходящиеся отпечатки = проход; неразбираемый вывод = fail-current отказ.
func TestOscCAPreflight(t *testing.T) {
	dir := t.TempDir()
	localCA := dir + "/ca.crt"
	if err := os.WriteFile(localCA, []byte("LOCAL-CA-BODY"), 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("LOCAL-CA-BODY"))
	localFP := hex.EncodeToString(sum[:])

	mk := func(routerOut string) (*Runner, *fakeTransport) {
		tr := &fakeTransport{respond: func(string) (string, error) { return routerOut, nil }}
		r := ndmTestRunner(t, tr)
		return r, tr
	}

	// чужой корень на роутере → отказ, ноль uploads
	r, tr := mk("deadbeef" + strings.Repeat("0", 56) + "  /opt/etc/kgate/ca.crt\n")
	if err := r.OscCAPreflight(localCA); err == nil {
		t.Fatal("расхождение отпечатков обязано отказать")
	}
	if len(tr.uploads) != 0 {
		t.Fatalf("CA-preflight отказ обязан случиться ДО upload: %v", tr.scripts)
	}

	// отпечатки сходятся → nil
	r, _ = mk(localFP + "  /opt/etc/kgate/ca.crt\n")
	if err := r.OscCAPreflight(localCA); err != nil {
		t.Fatalf("сходящиеся отпечатки должны проходить: %v", err)
	}

	// мусорный вывод sha256sum → fail-current отказ
	r, _ = mk("мусор без hex\n")
	if err := r.OscCAPreflight(localCA); err == nil {
		t.Fatal("неразбираемый отпечаток обязан отказать (fail-current)")
	}
}

// FINALLY: артефакт снят (rm -f osc-state-deploy.json), конверт доступен
// LastOSC для печати (печать в stdout — контракт main.go).
func TestOscFinally_ClearsArtifact(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	env := osc.RolledBack("тест", []osc.RollStep{{Desc: "шаг", Confirmed: true}})
	r.lastOSC = &env
	r.OscFinally()
	found := false
	for _, s := range tr.scripts {
		if strings.Contains(s, "rm -f /opt/etc/kgate/osc-state-deploy.json") {
			found = true
		}
	}
	if !found {
		t.Fatalf("FINALLY обязан снять артефакт: %v", tr.scripts)
	}
	if r.LastOSC() == nil {
		t.Fatal("LastOSC обязан возвращать конверт для FINALLY-печати")
	}
}
