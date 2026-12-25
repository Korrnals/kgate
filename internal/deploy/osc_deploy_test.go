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
	"time"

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
	oscPreStableSeams(t) // ожидание полноты (п.1.7) — сжатые сеансы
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
	oscPreStableSeams(t) // окно стабилизации — на тик-часах (90s окна не тянутся реально)
	// pre с маркером, но без тела: readState видит НЕпустой вывод (мгновенно,
	// без внутренних 2s/4s-ретраев пустого вывода), splitOscPre честно падает
	// «без разделителя» — модель сбоя транспорта для стабилизации
	rt := &oscTestRouter{pre: oscPreMarker + "\n"}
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

// Красная база (egress был мёртв ДО деплоя) + гейт не подтвердил туннель →
// red→red keep по оси egress (OSC-6): ноль вербов отката, rc≠0 с диагнозом;
// keep РЕНДЕРИТ конверт (каскад D-1: прежде красная база уходила в ошибку
// с lastOSC=nil — единый блок OSC-4 обязан быть всегда).
func TestPostDeployGate_OSCRedBase_KeepNoRollback(t *testing.T) {
	rt := &oscTestRouter{bakRestore: "restored\n"}
	tr := &fakeTransport{respond: rt.respond}
	r := gateTestRunner(t, rt.respond)
	r.ssh = tr
	r.osc.taken = true
	r.SetOscPreAlive(false) // egress ДО деплоя мёртв

	err := r.OscPostGateVerdict("туннель НЕ подтверждён и после автотоггла (proxy0/egress красные)", false, osc.VerifyResult{})
	if err == nil || !strings.Contains(err.Error(), "OSC-6") {
		t.Fatalf("red→red keep обязан нести диагноз OSC-6: %v", err)
	}
	// D-1: keep обязан родить громкий конверт с честным шагом «откат НЕ
	// выполнялся» (единый блок не-зелёного, OSC-4) — не пустой lastOSC
	if r.lastOSC == nil {
		t.Fatal("keep обязан рендерить конверт (D-1): lastOSC = nil")
	}
	if r.lastOSC.Verdict != osc.VerdictKept {
		t.Fatalf("конверт keep = %v, хочу KEPT-форму (К5-hardening п.5: keep = kept)", r.lastOSC.Verdict)
	}
	out := r.lastOSC.Render()
	for _, want := range []string{"откат НЕ выполнялся", "OSC-6", "red→red", "KEPT (причина не в мутации)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("конверт keep обязан нести %q:\n%s", want, out)
		}
	}
	for _, s := range tr.scripts {
		if strings.Contains(s, "config.json.bak") || strings.Contains(s, "S99kgate stop") {
			t.Fatalf("red→red не должен откатывать (не откатывать причину): %v", tr.scripts)
		}
	}
}

// D-1 per-axis матрица: pre красный (оси сняты captureOscPreAxes) + post
// красный при зелёном туннеле = keep-loud (OSC-5/6), откат НЕ выполнялся;
// pre зелёный + post красный = регрессия → откат по стадиям.
func TestOscMatrix_RedToRedVsRegression(t *testing.T) {
	redSnap := osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no (red на pre)"}} // preAxesKnown=true

	// red→red при зелёном туннеле → keep (ноль вербов отката)
	rt := &oscTestRouter{bakRestore: "restored\n"}
	tr := &fakeTransport{respond: rt.respond}
	r := gateTestRunner(t, rt.respond)
	r.ssh = tr
	r.osc.taken = true
	r.SetOscPreAlive(true)
	r.osc.preAxes, r.osc.preAxesKnown = redSnap, true
	post := osc.VerifyResult{Axes: []osc.AxisResult{
		{Name: osc.AxisDNSIn, OK: false, Detail: "dns-in: answers=no (red на pre)"},
	}}
	err := r.OscPostGateVerdict("оси OSC красные при зелёном туннеле", true, post)
	if err == nil || !strings.Contains(err.Error(), "OSC-6") {
		t.Fatalf("red→red обязан дать keep с OSC-6: %v", err)
	}
	if r.lastOSC == nil || !strings.Contains(r.lastOSC.Render(), "откат НЕ выполнялся") {
		t.Fatalf("keep обязан рендерить конверт с честным шагом: %+v", r.lastOSC)
	}
	for _, s := range tr.scripts {
		if strings.Contains(s, "config.json.bak") || strings.Contains(s, "S99kgate stop") {
			t.Fatalf("red→red не должен откатывать: %v", tr.scripts)
		}
	}

	// тот же post при ЗЕЛЁНОМ pre → регрессия → откат по стадиям (§2)
	rt2 := &oscTestRouter{bakRestore: "restored\n"}
	tr2 := &fakeTransport{respond: rt2.respond}
	r2 := gateTestRunner(t, rt2.respond)
	r2.ssh = tr2
	r2.osc.taken = true
	r2.SetOscPreAlive(true)
	greenPre := redSnap
	greenPre.DNSIn = osc.Axis{OK: true, Detail: "answers=yes"}
	r2.osc.preAxes, r2.osc.preAxesKnown = greenPre, true
	err = r2.OscPostGateVerdict("оси OSC красные при зелёном туннеле", true, post)
	var gf *DeployGateFailure
	if !errors.As(err, &gf) {
		t.Fatalf("регрессия обязана уронить гейт: %v", err)
	}
	if r2.lastOSC == nil || r2.lastOSC.Verdict != osc.VerdictRolledBack {
		t.Fatalf("регрессия обязана откатить (ROLLED BACK): %+v", r2.lastOSC)
	}
	if !strings.Contains(r2.lastOSC.Render(), "config.json.bak") {
		t.Fatalf("конверт отката обязан нести возврат конфига:\n%s", r2.lastOSC.Render())
	}
}

// Boot-окно осей без ложных красных (урок 7219a991): API демона не отвечает
// первые пробы — ретрай в окне гейта, оси дозрели → зелёный.
func TestOscGateAxes_BootWindowNoFalseRed(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0 // нулевая пауза между попытками (паттерн gateTestRunner)
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {} // settling — no-op
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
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

// ---- фикс P1-2: ось биндингов финального PV ----

// extra>0 при нулевом сносе = декларационная дельта деплоя (легально):
// ось ЗЕЛЁНАЯ с информационной строкой — прежде ось красилась против pre-HS
// и деплой, ДОБАВЛЯЮЩИЙ привязку, откатывался целиком (полуоткат: привязка
// выживала в ndm). Гейт зелёный → конверт «✓ PV».
func TestOscGateAxes_BindingsExtra_IsInfoNotRed(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{} // pre-HS: привязок не было
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{"aa:bb:cc:dd:ee:09": policy.PolicyVPN}, // +1 по декларации
		}, nil
	})
	ok, res := r.oscGateAxes()
	if !ok || !res.Green {
		t.Fatalf("декларационная дельта не должна красить ось биндингов (P1-2): %v %+v", ok, res)
	}
	ax := res.Axis(osc.AxisBindings)
	if !ax.OK || !strings.Contains(ax.Detail, "декларационная дельта") {
		t.Fatalf("ось биндингов обязана нести информационную строку дельты: %+v", ax)
	}
}

// Деградировавший pre-HS (bindErr) при нулевом сносе = ось «НЕДОКАЗУЕМА»:
// громкая warn-строка (не красная, не зелёная), гейт не красит, rollback
// не зовётся (NO-BACKUP-семантика громкости).
func TestOscGateAxes_BindingsDegradedHS_IsUnprovableWarn(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindErr = "рендер hotspot — текст ошибки ndmc: захват сужен до host-биндингов (сегментно-наследованные невидимы)"
	r.osc.bindings = map[string]string{}
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema:   osc.SnapshotSchema,
			NDM:      osc.Axis{OK: true},
			DNSIn:    osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{"aa:bb:cc:dd:ee:55": policy.PolicyNoVPN}, // сегментно-наследованный жив
		}, nil
	})
	ok, res := r.oscGateAxes()
	if !ok {
		t.Fatalf("недоказуемая ось не должна красить гейт (P1-2): %+v", res)
	}
	ax := res.Axis(osc.AxisBindings)
	if !ax.OK || !strings.Contains(ax.Detail, "НЕДОКАЗУЕМА") || !strings.Contains(ax.Detail, "pre-HS деградировал") {
		t.Fatalf("ось обязана быть честно недоказуемой: %+v", ax)
	}
}

// wiped>0 против pre-HS остаётся КРАСНЫМ (реальное доказательство сноса —
// rollback остаётся; зеркало межстадийной сверки).
func TestOscGateAxes_BindingsWiped_StillRed(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	oldSettle, oldSettleSleep := oscSettlePeriod, oscSettleSleep
	oscSettlePeriod, oscSettleSleep = 0, func(time.Duration) {}
	t.Cleanup(func() {
		gateProbePause = old
		oscSettlePeriod, oscSettleSleep = oldSettle, oldSettleSleep
	})
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{"aa:bb:cc:dd:ee:01": policy.PolicyVPN}
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{
			Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true},
			DNSIn: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true},
			Bindings: map[string]string{}, // снос
		}, nil
	})
	ok, res := r.oscGateAxes()
	if ok || res.Green {
		t.Fatalf("снос против pre-HS обязан красить ось: %v %+v", ok, res)
	}
	if !strings.Contains(res.Axis(osc.AxisBindings).Detail, "снесено") {
		t.Fatalf("ось обязана назвать снос: %+v", res.Axis(osc.AxisBindings))
	}
}

// ---- каскад D-2: settling-период ----

// Перед ФИНАЛЬНОЙ пробой осей — settling-пауза (прод 90s, К5-hardening п.3:
// dns-монитор с backoff до 15×60s за 50s не дозревал), повторная проба после
// паузы может дозреть до зелёного: ось ожила к финальной пробе → гейт
// зелёный (бут-окно при этом НЕ расширено: попыток как было). Проба идёт на
// прод-значении константы — пин 90s осознанной смене мешает молча.
func TestOscGateAxes_SettlingBeforeFinalAttempt(t *testing.T) {
	old := gateProbePause
	gateProbePause = 0
	var settled []time.Duration
	oldSleep := oscSettleSleep
	oscSettleSleep = func(d time.Duration) { settled = append(settled, d) }
	t.Cleanup(func() {
		gateProbePause = old
		oscSettleSleep = oldSleep
	})
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	r.osc.taken = true
	r.osc.bindings = map[string]string{}
	calls := 0
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		calls++
		if calls < gateProbeAttempts {
			return osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no (не дозрела)"}}, nil
		}
		return osc.Snapshot{Schema: osc.SnapshotSchema, NDM: osc.Axis{OK: true}, DNSIn: osc.Axis{OK: true},
			NdnProxy: osc.Axis{OK: true}, Bindings: map[string]string{}}, nil
	})
	ok, res := r.oscGateAxes()
	if !ok || !res.Green {
		t.Fatalf("оси, дозревшие к финальной пробе после settling, обязаны быть зелёными: %v %+v", ok, res)
	}
	if len(settled) != 1 || settled[0] != 90*time.Second {
		t.Fatalf("settling-пауза обязана случиться ровно один раз перед финальной пробой (прод 90s): %v", settled)
	}
	if calls != gateProbeAttempts {
		t.Fatalf("бут-окно не должно расширяться (попыток %d, хочу %d)", calls, gateProbeAttempts)
	}
}

// ---- каскад D-5: самоверификация отката ----

// Откат исполнен, повторные оси сошлись с PRE (в т.ч. оба красные) →
// ROLLED BACK с шагом самоверификации; оси после отката ХУЖЕ pre →
// ROLLBACK FAILED + manual.
func TestOscRollbackSelfVerify(t *testing.T) {
	// post==pre: pre dns-in красный, post красный → успех отката
	old := gateProbePause
	gateProbePause = 0
	t.Cleanup(func() { gateProbePause = old })
	r := ndmTestRunner(t, &fakeTransport{})
	r.osc.taken = true
	r.osc.preAxes = osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no (red на pre)"}}
	r.osc.preAxesKnown = true
	r.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no (red после отката)"},
			NDM: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}, Proxy0: osc.Axis{OK: false, Detail: "state: down"},
			Bindings: map[string]string{}}, nil
	})
	steps, worse, svManual := r.oscRollbackSelfVerify()
	if worse {
		t.Fatalf("post==pre (оба красные) не является «хуже pre» (D-5): %+v %v", steps, svManual)
	}
	if len(steps) == 0 || !strings.Contains(steps[0].Desc, "вернулся в pre") {
		t.Fatalf("шаг самоверификации обязан констатировать возврат в pre: %+v", steps)
	}

	// post хуже pre: pre dns-in зелёный, post красный → ROLLBACK FAILED-нога
	r2 := ndmTestRunner(t, &fakeTransport{})
	r2.osc.taken = true
	r2.osc.preAxes = osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{OK: true, Detail: "answers=yes"}}
	r2.osc.preAxesKnown = true
	r2.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{Schema: osc.SnapshotSchema, DNSIn: osc.Axis{Detail: "answers=no (после отката не ожил)"},
			NDM: osc.Axis{OK: true}, NdnProxy: osc.Axis{OK: true}}, nil
	})
	_, worse2, svManual2 := r2.oscRollbackSelfVerify()
	if !worse2 || len(svManual2) == 0 || !strings.Contains(svManual2[0], "dns-in") {
		t.Fatalf("post хуже pre обязан дать worse + manual с осью: %v %v", worse2, svManual2)
	}

	// оси не ожили в окне → шаг «не доказано», worse=false (вердикт держат
	// стадии), manual несёт диагностику
	r3 := ndmTestRunner(t, &fakeTransport{})
	r3.osc.taken = true
	r3.SetOscAxesFn(func() (osc.Snapshot, error) {
		return osc.Snapshot{}, fmt.Errorf("connection refused")
	})
	steps3, worse3, svManual3 := r3.oscRollbackSelfVerify()
	if worse3 {
		t.Fatalf("недоказанные оси — не «хуже pre»: %v", worse3)
	}
	if len(steps3) == 0 || !strings.Contains(steps3[0].Desc, "НЕ доказана") || len(svManual3) == 0 {
		t.Fatalf("недоказанная самоверификация обязана быть честной: %+v %v", steps3, svManual3)
	}
}
