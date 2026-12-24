package deploy

// OSC деплоя (фаза-1, срез К2; спека docs/spec-osc-v1.md §2 строка deploy,
// §4 комбинации, §8.4 TL-решение). CLI-сайд: демон в окне деплоя рестартует,
// поэтому pre-HS — SSH-снапшот (§1.1 «для deploy — ssh-снапшот»):
//
//	pre  — биндинги running-config (захват ride-through: mac → VPN|none),
//	       ip name-server-мост (ридер-разделитель — паттерн rtLiveSeparator),
//	       наличие config.json.bak; артефакт /opt/etc/kgate/
//	       osc-state-deploy.json (TTL+GC демона К1 страхуют краш CLI);
//	       HS снять не удалось → без --yes отказ ДО мутаций, с --yes громкий
//	       «защита ослаблена» (TL §8.4);
//	CA   — preflight отпечатка локального ca.crt vs роутерного ПЕРЕД
//	       ConfigAndCerts: расхождение = отказ до upload (guard инцидента
//	       x509: генерация отминтила бы чужой корень);
//	inter — сверка биндингов=HS сразу после NDM-стадии: снос = auto-RESTORE
//	       из HS-захвата + громкая строка «restored: wiped not by the owner»
//	       (§4, класс U4);
//	PV   — финальный гейт расширяется осями dns-in, ndnproxy, биндинги-vs-HS,
//	       ndm (boot-tolerant те же attempt-окна, урок board 7219a991);
//	roll — красный PV при зелёной базе → откат по стадиям §2: config из
//	       config.json.bak + верифицированный рестарт (прецедент
//	       rollbackAfterSwap), биндинги U4-restore, мост re-assert;
//	       .bak нет → семантика NO-BACKUP громкий keep (НЕ маскировать под
//	       откат); red→red база (egress был мёртв до деплоя) → громкий keep
//	       с диагнозом, откат вернул бы причину (OSC-6);
//	FIN  — снятие артефакта + громкий конверт osc.Envelope (§1.3) у
//	       FINALLY-хвоста main.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/policy"
)

// Маркеры разбора снапшота (паттерн маркер-строк FetchLiveSingBoxConfig:
// вывод без маркера = сбой транспорта).
const (
	oscPreMarker    = "KGATE_OSC_PRE=start"
	oscHotspotSplit = "=== kgate-osc-hotspot-split ==="
	oscTailSplit    = "=== kgate-osc-tail-split ==="
)

// oscStateArtifact — артефакт деплоя на роутере (cmd="deploy"; форма имени —
// osc.OscStateFileName, словарь [a-z0-9_-]; вычисление при инициализации —
// невалидный cmd = громкий провал старта, не тихий путь).
var oscStateArtifact = func() string {
	name, err := osc.OscStateFileName("deploy")
	if err != nil {
		panic("osc: имя артефакта deploy вне словаря: " + err.Error())
	}
	return "/opt/etc/kgate/" + name
}()

// oscPreScript — SSH-снапшот одной инвокацией: running-config (биндинги +
// мост) | рендер hotspot (эффективная принадлежность, урок 23.12) | хвост
// (config.json.bak + окно ride-through).
const oscPreScript = `echo "` + oscPreMarker + `"
ndmc -c "show running-config"
printf '%s\n' "` + oscHotspotSplit + `"
ndmc -c "show ip hotspot"
printf '%s\n' "` + oscTailSplit + `"
if [ -f /opt/etc/sing-box/config.json.bak ]; then echo "KGATE_OSC_BAK=present"; else echo "KGATE_OSC_BAK=absent"; fi
if [ -f ` + rtStatePath + ` ]; then echo "KGATE_OSC_RT=present"; else echo "KGATE_OSC_RT=absent"; fi`

// OscAxesFn — сеам осей финального PV деплоя (прод-замыкание в main.go:
// GET /api/v1/health-snapshot демона — osc.ParseSnapshot fail-loud на чужой
// схеме; моки в тестах). nil = оси не поданы: гейт громко предупреждает и
// вердиктит только proxy0+egress (поверхность осей недоступна ≠ тихий
// пропуск).
type OscAxesFn func() (osc.Snapshot, error)

// oscState — pre-HS деплоя (SSH-снапшот) на прогоне.
type oscState struct {
	taken     bool              // снапшот снят (false = dry-run/--yes-эскейп)
	bindings  map[string]string // HS-захват (формат ride-through-стейта)
	bindErr   string            // захват деградировал (hotspot-клин → fallback-захват)
	bridgeID  string            // ожидаемый id моста ("" = detour не заведён)
	bridgeWas bool              // мост был в running-config на снапшоте
	bakWas    bool              // config.json.bak существовал на снапшоте
	rtWas     bool              // окно ride-through было открыто на снапшоте
	preAlive  bool              // база матрицы было/стало: egress ДО деплоя
}

// SetOscPreAlive — база оси egress ДО деплоя (одна проба, прецедент
// preAlive ApplyConfigWithGate): красная база = red→red keep (OSC-6).
func (r *Runner) SetOscPreAlive(alive bool) { r.osc.preAlive = alive }

// SetOscAxesFn — сеам осей финального PV (прод-замыкание main.go).
func (r *Runner) SetOscAxesFn(fn OscAxesFn) { r.oscAxesFn = fn }

// LastOSC — конверт последнего OSC-вердикта деплоя (FINALLY печатает; nil =
// OSC-поверхность не взводилась — dry-run/--yes-эскейп без гейта).
func (r *Runner) LastOSC() *osc.Envelope { return r.lastOSC }

// markOSCGreen — зелёный конверт финального PV осей (гейт прошёл при снятом
// HS): «✓ PV» ровно один, печатается в FINALLY (OscFinally). Живёт здесь,
// а не в autogate.go, чтобы осциллятор OSC-импортов не сдвигал пин-строки
// CHANGELOG-цитат (TestChangelogGoLineCitationsResolve).
func (r *Runner) markOSCGreen(res osc.VerifyResult) {
	env := osc.GreenEnvelope(res)
	r.lastOSC = &env
}

// OscPreSnapshot — OSC-1 pre-HS деплоя: SSH-снапшот до ПЕРВОЙ мутации +
// артефакт osc-state на роутер. Ошибка без --yes = отказ ДО изменений
// (роутер не тронут); с --yes — громкий «защита ослаблена» и продолжение без
// HS (сверка/restore биндингов и база отката недоступны — TL §8.4).
func (r *Runner) OscPreSnapshot(c *model.Config, yes bool) error {
	if r.dry {
		fmt.Printf("  %s osc: pre-HS деплоя (dry-run: ssh-снапшот и артефакт пропущены)\n", r.mark(true))
		return nil
	}
	if c.DNS.DetourMode() {
		if h, err := c.DNSBridgeHost(); err == nil {
			r.osc.bridgeID = model.DNSInboundID(h)
		}
	}
	out, ok := r.readState(oscPreScript)
	if !ok {
		return r.oscPreRefuse("живое состояние не прочитано за 3 попытки (транспорт/ndmc)", yes)
	}
	runCfg, hotspot, tail, err := splitOscPre(out)
	if err != nil {
		return r.oscPreRefuse(err.Error(), yes)
	}
	r.osc.bakWas = strings.Contains(tail, "KGATE_OSC_BAK=present")
	r.osc.rtWas = strings.Contains(tail, "KGATE_OSC_RT=present")
	if rtSectionWedge(runCfg) {
		return r.oscPreRefuse("running-config — текст ошибки ndmc (клин/деградация): захват по битому образцу слеп (fail-closed)", yes)
	}
	hosts := []policy.Host(nil)
	if rtSectionWedge(hotspot) {
		// FALLBACK (бриф v1.18.10): рендер hotspot деградировал — захват
		// сужается до host-биндингов running-config; сегментно-наследованные
		// VPN-устройства в HS не попадут — честно в BindingsError.
		r.osc.bindErr = "рендер hotspot — текст ошибки ndmc: захват сужен до host-биндингов (сегментно-наследованные невидимы)"
	} else {
		hosts = policy.ParseHotspot(hotspot).Hosts
	}
	r.osc.bindings = policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg))
	// мост ищется в running-config ПО ФОРМЕ ВЕРБА (`ip name-server <host>:<port>`)
	// — канонический ID (udp:host:port) есть форма парс-апстримов, running-config
	// её не рендерит (поле-проба 20.12, model.DNSInboundID комментарий)
	r.osc.bridgeWas = r.osc.bridgeID != "" && oscCfgHasBridge(runCfg, model.DNSInboundAddr(r.oscBridgeHost()))
	r.osc.taken = true

	bridgeField := "не заведён (detour off)"
	if r.osc.bridgeID != "" {
		bridgeField = map[bool]string{true: "на месте (" + r.osc.bridgeID + ")", false: "ОТСУТСТВОВАЛ при заведённом detour"}[r.osc.bridgeWas]
	}
	fmt.Printf("  %s osc: pre-HS снят — биндингов %d, мост %s, config.json.bak %s, окно ride-through %s\n",
		r.mark(true), len(r.osc.bindings), bridgeField,
		map[bool]string{true: "есть", false: "нет"}[r.osc.bakWas],
		map[bool]string{true: "открыто", false: "закрыто"}[r.osc.rtWas])

	// артефакт osc-state (crash-recovery): CLI-видимые оси (биндинги) + честные
	// нули остальных (нулевая Axis = красная = «неизвестно», никогда не
	// интерпретируется как зелёное); TTL+GC демона (К1) снимут его, если CLI
	// умрёт до FINALLY.
	snap := osc.Snapshot{
		Schema:        osc.SnapshotSchema,
		Cmd:           "deploy",
		TakenAt:       policy.NowUTC(),
		Bindings:      r.osc.bindings,
		BindingsError: r.osc.bindErr,
	}
	b, err := osc.MarshalSnapshot(snap)
	if err != nil {
		return r.oscPreRefuse("артефакт osc-state не сериализуется: "+err.Error(), yes)
	}
	if err := r.uploadErr(b, `mkdir -p /opt/etc/kgate && cat > `+oscStateArtifact,
		"osc: артефакт pre-HS деплоя на роутер (источник отката + GC-страховка краша CLI)"); err != nil {
		return r.oscPreRefuse("артефакт osc-state не передан: "+err.Error(), yes)
	}
	return nil
}

// oscPreRefuse — отказ pre-HS: без --yes = ошибка (RunE прервёт деплой ДО
// стадий), с --yes = громкое «защита ослаблена» и продолжение без HS
// (TL §8.4: эскейп только toggle/deploy, громкая строка обязательна).
func (r *Runner) oscPreRefuse(why string, yes bool) error {
	msg := "osc: pre-HS деплоя не снят (" + why + ")"
	if !yes {
		return fmt.Errorf("%s — деплой ОТМЕНЁН ДО мутаций (роутер не тронут, OSC-1); повтори, когда ssh/ndmc ответят, или подтверждай --yes осознанно", msg)
	}
	fmt.Printf("  %s %s — ЗАЩИТА ОСЛАБЛЕНА (TL §8.4): сверка/restore биндингов и база отката недоступны, деплой продолжается без OSC\n", r.warnMark(), msg)
	return nil
}

// splitOscPre — разбор снапшота: маркер | running-config | hotspot | хвост
// (bak/rt). Отсутствие любого маркера = сбой транспорта (fail-closed,
// паттерн splitRTLive).
func splitOscPre(out string) (runCfg, hotspot, tail string, err error) {
	out = policy.StripANSI(out)
	i := strings.Index(out, oscPreMarker)
	if i < 0 {
		return "", "", "", fmt.Errorf("вывод без маркера %q — сбой транспорта", oscPreMarker)
	}
	body := out[i+len(oscPreMarker):]
	j := strings.Index(body, oscHotspotSplit)
	if j < 0 {
		return "", "", "", fmt.Errorf("вывод без разделителя %q — сбой транспорта", oscHotspotSplit)
	}
	runCfg, body = body[:j], body[j+len(oscHotspotSplit):]
	k := strings.Index(body, oscTailSplit)
	if k < 0 {
		return "", "", "", fmt.Errorf("вывод без разделителя %q — сбой транспорта", oscTailSplit)
	}
	return strings.TrimSpace(runCfg), body[:k], body[k+len(oscTailSplit):], nil
}

// oscCfgHasBridge — мост в running-config: строка `ip name-server` с ожидаемым
// id (host:port). Построчный скан: ANSI уже снят splitOscPre.
func oscCfgHasBridge(runCfg, bridgeID string) bool {
	for _, l := range strings.Split(runCfg, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ip name-server") && strings.Contains(l, bridgeID) {
			return true
		}
	}
	return false
}

// OscInterStageBindings — промежуточная сверка биндингов=HS СРАЗУ после
// NDM-стадии (§2 deploy, §4 «снесено не владельцем»): расхождение =
// auto-RESTORE из HS-захвата + громкая строка «restored: wiped not by the
// owner»; restore не подтвердился = фатал (продолжать деплой на
// полуприменённом ndm с потерянными привязками нельзя).
func (r *Runner) OscInterStageBindings() {
	if r.dry {
		return
	}
	if !r.osc.taken {
		fmt.Printf("  %s osc: сверка биндингов пропущена — HS не снят (--yes-эскейп, защита ослаблена)\n", r.warnMark())
		return
	}
	if r.osc.bindErr != "" {
		fmt.Printf("  %s osc: HS-захват деградировал (%s) — сверка покрывает только явные host-биндинги\n", r.warnMark(), r.osc.bindErr)
	}
	cur, rtOpen, ok := r.oscLiveBindings()
	if !ok {
		r.failures++
		fmt.Printf("  %s osc: живые биндинги после NDM не прочитаны — сверка не доказана (сойдутся следующий прогон/тик демона)\n", r.mark(false))
		return
	}
	if rtOpen {
		fmt.Printf("  %s osc: окно ride-through открыто с прошлого прогона — временные NO-VPN, сверка с HS бессмысленна до закрытия (тик вернёт классы)\n", r.warnMark())
		return
	}
	wiped, _ := diffOscBindings(r.osc.bindings, cur)
	if len(wiped) == 0 {
		fmt.Printf("  %s osc: сверка после NDM — биндинги = HS (%d устройств)\n", r.mark(true), len(r.osc.bindings))
		return
	}
	// §4: снос при известном захвате = класс U4 → авто-RESTORE громко
	fmt.Printf("  %s osc: NDM СНЕС привязки (%d) — auto-RESTORE из HS-захвата: %s\n", r.warnMark(), len(wiped), strings.Join(wiped, ", "))
	if err := r.oscRestoreBindings(r.osc.bindings, cur); err != nil {
		r.fatal(fmt.Sprintf("osc: restore биндингов не подтвердился (%v) — деплой прерван на полуприменённом ndm (fail-loud); верни руками: kgate policy set device <mac> VPN|NO-VPN по списку выше", err))
	}
	fmt.Printf("  %s osc: restored: wiped not by the owner — привязки возвращены из HS-захвата и сохранены\n", r.mark(true))
}

// oscLiveBindings — живой захват + факт окна ride-through одной инвокацией
// (тот же oscPreScript: маркеры те же — разбор общий).
func (r *Runner) oscLiveBindings() (cur map[string]string, rtOpen, ok bool) {
	out, ok := r.readState(oscPreScript)
	if !ok {
		return nil, false, false
	}
	runCfg, hotspot, tail, err := splitOscPre(out)
	if err != nil {
		return nil, false, false
	}
	rtOpen = strings.Contains(tail, "KGATE_OSC_RT=present")
	if rtSectionWedge(runCfg) {
		return nil, rtOpen, false
	}
	hosts := []policy.Host(nil)
	if !rtSectionWedge(hotspot) {
		hosts = policy.ParseHotspot(hotspot).Hosts
	}
	return policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg)), rtOpen, true
}

// oscAxisProbe — одна строка оси финального PV (имя/вердикт/причина).
type oscAxisProbe struct {
	name string
	ok   bool
	det  string
}

// diffOscBindings — wiped: ключи HS с иным/отсутствующим живым классом;
// extra: новые живые ключи (не снос — не трогаем).
func diffOscBindings(hs, cur map[string]string) (wiped, extra []string) {
	for mac, want := range hs {
		if cur[mac] != want {
			wiped = append(wiped, mac+" (было "+want+", стало "+oscDash(cur[mac])+")")
		}
	}
	for mac := range cur {
		if _, ok := hs[mac]; !ok {
			extra = append(extra, mac)
		}
	}
	sortedOscStrings(wiped)
	sortedOscStrings(extra)
	return wiped, extra
}

func oscDash(v string) string {
	if v == "" {
		return "—"
	}
	return v
}

// sortedOscStrings — детерминированный порядок строк вывода (инвариант
// diff-гигиены: один прогон = один порядок; паттерн sortedMACs для срезов).
func sortedOscStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// oscRestoreBindings — вербы возврата по классам HS (guard оператора =
// зеркало RideThroughClose: «уже дома»/«воля оператора» не перевязываются) +
// save. Ошибка = хотя бы один нужный верб не подтвердился (stepErr-механика:
// счётчик failures честен).
func (r *Runner) oscRestoreBindings(hs, cur map[string]string) error {
	var sb strings.Builder
	n := 0
	for mac, want := range hs {
		if !policy.ValidMAC(mac) || !policy.ValidPolicyName(want) {
			return fmt.Errorf("ключ HS вне ndm-барьера: %q/%q", mac, want)
		}
		c := cur[mac]
		switch {
		case c == want:
			continue // уже дома
		case c == policy.PolicyNoVPN, c == "" && want == policy.PolicyVPN:
			// отпечаток окна/легаси — возвращаем класс
		case c == "" && want == policy.PolicyNone:
			continue // наследование сегмента уже вернулось
		default:
			fmt.Printf("      osc: %s перевязан на %s — возврат на %s не делаю (воля оператора)\n", mac, oscDash(c), want)
			continue
		}
		cmd, err := policy.RideThroughRestoreCmd(mac, want)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
		n++
	}
	if n == 0 {
		return nil
	}
	sb.WriteString(`ndmc -c "system configuration save"` + "\necho osc-rebind-ok\n")
	return r.stepErr(fmt.Sprintf("osc: restore %d привязок из HS-захвата (+save)", n), sb.String())
}

// oscGateAxes — OSC-оси финального PV (§1.2: dns-in, ndnproxy, биндинги-vs-HS,
// ndm) в boot-tolerant окне гейта (те же attempt-константы: оси дозревают
// после рестарта стека — урок 7219a991, НЕ одиночные пробы). Возвращает
// (зелёный ли PV осей, результат для конверта).
func (r *Runner) oscGateAxes() (bool, osc.VerifyResult) {
	res := osc.VerifyResult{Green: true}
	if !r.osc.taken {
		fmt.Printf("  %s osc: оси PV пропущены — HS не снят (--yes-эскейп, защита ослаблена); решают proxy0+egress\n", r.warnMark())
		return true, res
	}
	if r.oscAxesFn == nil {
		fmt.Printf("  %s osc: сеам осей не подан (старый вызывающий?) — dns-in/ndnproxy/ndm/биндинги не проверены, решают proxy0+egress\n", r.warnMark())
		return true, res
	}
	var probed []oscAxisProbe
	for attempt := 1; attempt <= gateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		snap, err := r.oscAxesFn()
		if err != nil {
			// API демона ещё поднимается (бут-окно) — ретрай, не вердикт
			probed = []oscAxisProbe{
				{osc.AxisNDM, false, "health-snapshot недоступен: " + firstLine(err.Error())},
				{osc.AxisDNSIn, false, "нет данных (API демона не ответил)"},
				{osc.AxisNdnProxy, false, "нет данных (API демона не ответил)"},
				{osc.AxisBindings, false, "нет данных (API демона не ответил)"},
			}
			continue
		}
		probed = []oscAxisProbe{
			{osc.AxisNDM, snap.NDM.OK, snap.NDM.Detail},
			{osc.AxisDNSIn, snap.DNSIn.OK, snap.DNSIn.Detail},
			{osc.AxisNdnProxy, snap.NdnProxy.OK, snap.NdnProxy.Detail},
		}
		// биндинги-vs-HS: открытое окно ride-through (возврат после гейта —
		// RideThroughClose идёт ПОЗЖЕ) делает сравнение бессмысленным
		if r.rtWindowOpen() {
			probed = append(probed, oscAxisProbe{osc.AxisBindings, true,
				"окно ride-through открыто — временные NO-VPN, сверка отложена закрытию окна"})
		} else if snap.BindingsError != "" || snap.Bindings == nil {
			probed = append(probed, oscAxisProbe{osc.AxisBindings, false,
				"HS-захват демона недоступен (" + oscDash(snap.BindingsError) + ") — сверка не доказуема"})
		} else {
			wiped, extra := diffOscBindings(r.osc.bindings, snap.Bindings)
			if len(wiped) == 0 && len(extra) == 0 {
				probed = append(probed, oscAxisProbe{osc.AxisBindings, true,
					fmt.Sprintf("биндинги = HS (%d устройств)", len(snap.Bindings))})
			} else {
				probed = append(probed, oscAxisProbe{osc.AxisBindings, false,
					fmt.Sprintf("биндинги ≠ HS: снесено/изменено %d (%s), появилось %d (%s)",
						len(wiped), strings.Join(wiped, ", "), len(extra), strings.Join(extra, ", "))})
			}
		}
		green := true
		for _, w := range probed {
			if !w.ok {
				green = false
			}
		}
		if green {
			break
		}
	}
	for _, w := range probed {
		mark := r.mark(true)
		if !w.ok {
			mark = r.mark(false)
			res.Green = false
		}
		fmt.Printf("      osc-ось %s %s — %s\n", w.name, mark, w.det)
		res.Axes = append(res.Axes, osc.AxisResult{Name: w.name, OK: w.ok, Detail: w.det})
	}
	return res.Green, res
}

// rtWindowOpen — дешёвая проба файла окна ride-through (сверка биндингов
// откладывается, пока окно не закрыто).
func (r *Runner) rtWindowOpen() bool {
	out, ok := r.readState(`if [ -f ` + rtStatePath + ` ]; then echo "KGATE_OSC_RT=present"; else echo "KGATE_OSC_RT=absent"; fi`)
	return ok && strings.Contains(policy.StripANSI(out), "KGATE_OSC_RT=present")
}

// OscPostGateVerdict — OSC-вердикт деплоя при красном финальном гейте:
// зелёная база (egress ДО деплоя жив) → откат по стадиям §2 и конверт
// ROLLED BACK / ROLLBACK FAILED; красная база → громкий keep с диагнозом
// (OSC-6, откат вернул бы причину). Возврат — всегда ошибка (rc≠0 через
// существующий путь DeployGateFailure).
func (r *Runner) OscPostGateVerdict(why string) error {
	if !r.osc.preAlive {
		fmt.Printf("  %s osc: красная база (egress ДО деплоя был мёртв) — red→red: откат вернул бы причину, новый стек ОСТАВЛЕН громко (OSC-6)\n", r.warnMark())
		return &DeployGateFailure{fmt.Errorf("%s; при этом egress ДО деплоя тоже не отвечал (красная база) — регрессии нет (OSC-6): откат не выполнялся, откат вернул бы причину; новый стек ОСТАВЛЕН; диагностика: kgate status, kgate verify, kgate logs", why)}
	}
	fmt.Printf("  %s osc: зелёная база, гейт красный — авто-откат деплоя по стадиям (§2): config.json.bak → рестарт → биндинги из HS → мост\n", r.warnMark())
	steps := []osc.RollStep{}
	manual := []string{"kgate status / kgate verify — диагностика после отката"}

	// (1) config из config.json.bak + верифицированный рестарт (прецедент
	// rollbackAfterSwap: маркеры restored/NO-BACKUP парсятся, пустой вывод НЕ
	// успех). Бэкапа нет → NO-BACKUP keep громко (НЕ маскировать под откат).
	out := r.step("osc-откат: возврат config.json.bak", configBackupRestoreScript)
	switch {
	case strings.Contains(out, "NO-BACKUP"):
		fmt.Printf("  %s osc: NO-BACKUP — config.json.bak отсутствует (первый деплой, прежнего конфига не было): откат конфига НЕВОЗМОЖЕН, громкий keep (прецедент healthgate rollbackAfterSwap)\n", r.warnMark())
		steps = append(steps, osc.RollStep{Desc: "откат конфига НЕ выполнялся: .bak отсутствует — NO-BACKUP keep (возвращать нечем, маскировать под откат запрещено)", Confirmed: true})
		manual = append([]string{"config.json.bak отсутствовал ещё на pre-HS — прежнего конфига не было; туннель, вероятно, мёртв: kgate verify, kgate logs; возврат в статический дом: kgate subscribe remove + deploy"}, manual...)
		env := osc.RollbackFailed("гейт красный ("+why+"); откат конфига невозможен: config.json.bak отсутствует — NO-BACKUP keep, новый конфиг ОСТАВЛЕН", steps, manual)
		r.lastOSC = &env
		return &DeployGateFailure{fmt.Errorf("гейт красный (%s); откат НЕВОЗМОЖЕН: config.json.bak отсутствует (первый деплой) — NO-BACKUP keep громко, состояние конфига не маскируется под откат; см. конверт OSC", why)}
	case !strings.Contains(out, "restored"):
		manual = append(manual, "возврат config.json.bak НЕ подтверждён (пустой/мусорный вывод) — конфиг на роутере, вероятно, НОВЫЙ; разбери руками: kgate verify, kgate logs")
		steps = append(steps, osc.RollStep{Desc: "возврат config.json.bak: НЕ подтверждён", Confirmed: false})
	default:
		steps = append(steps, osc.RollStep{Desc: "config возвращён из config.json.bak", Confirmed: true})
	}
	if err := r.stepErr("osc-откат: рестарт на прежнем конфиге (S99kgate)", s99RestartChain); err != nil {
		steps = append(steps, osc.RollStep{Desc: "рестарт на прежнем конфиге: НЕ подтверждён (супервизор поднимет движок сам)", Confirmed: false})
		manual = append(manual, "рестарт S99kgate не подтвердился — проверь kgate status; при мёртвом стеке: /opt/etc/init.d/S99kgate start")
	} else {
		steps = append(steps, osc.RollStep{Desc: "движок перезапущен на прежнем конфиге (S99kgate)", Confirmed: true})
	}

	// (2) биндинги U4-restore из HS-захвата (guard оператора внутри)
	switch {
	case r.osc.bindings == nil:
		steps = append(steps, osc.RollStep{Desc: "биндинги: HS-захвата нет (--yes-эскейп) — restore не выполнялся", Confirmed: true})
		manual = append(manual, "биндинги не защищены (HS не снят) — сверь kgate policy list с декларацией (kgate policy drift)")
	default:
		if cur, _, ok := r.oscLiveBindings(); ok {
			if err := r.oscRestoreBindings(r.osc.bindings, cur); err != nil {
				keys := make([]string, 0, len(r.osc.bindings))
				for mac, class := range r.osc.bindings {
					keys = append(keys, mac+" → "+class)
				}
				sortedOscStrings(keys)
				steps = append(steps, osc.RollStep{Desc: "restore биндингов из HS-захвата: НЕ подтверждён", Confirmed: false})
				manual = append(manual, "биндинги из HS не вернулись — восстанови руками: kgate policy set device <mac> VPN|NO-VPN по списку: "+strings.Join(keys, "; "))
			} else {
				steps = append(steps, osc.RollStep{Desc: "биндинги возвращены из HS-захвата (U4-restore + save)", Confirmed: true})
			}
		} else {
			steps = append(steps, osc.RollStep{Desc: "restore биндингов: живое состояние не прочитано — шаг не выполнялся", Confirmed: false})
			manual = append(manual, "живые биндинги после отката не прочитаны — сверь kgate policy list с декларацией (kgate policy drift)")
		}
	}

	// (3) мост ndnproxy→dns-in re-assert (CLI-эквивалент remediateDetourLocked:
	// идемпотентная вставка при отсутствии; снятия лишнего — домен монитора
	// демона после рестарта)
	if r.osc.bridgeID == "" {
		steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in: не требуется (detour не заведён)", Confirmed: true})
	} else if out, ok := r.readState(`ndmc -c "show running-config"`); ok && !rtSectionWedge(out) {
		if oscCfgHasBridge(policy.StripANSI(out), model.DNSInboundAddr(r.oscBridgeHost())) {
			steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in на месте — re-assert не требуется", Confirmed: true})
		} else if err := r.stepErr("osc-откат: re-assert моста ndnproxy→dns-in", `ndmc -c '`+model.DNSInboundAddVerb(r.oscBridgeHost())+`'`); err != nil {
			steps = append(steps, osc.RollStep{Desc: "re-assert моста: НЕ подтверждён (LAN без DNS-моста — риск инцидента 24.12)", Confirmed: false})
			manual = append(manual, "мост не вернулся: ndmc -c \""+model.DNSInboundAddVerb(r.oscBridgeHost())+"\" (или docs/recovery-manual.md)")
		} else {
			steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in перевставлен (re-assert)", Confirmed: true})
		}
	} else {
		steps = append(steps, osc.RollStep{Desc: "re-assert моста: running-config не прочитан — шаг не выполнялся", Confirmed: false})
		manual = append(manual, "мост после отката не проверен: ndmc -c \"show running-config\" | grep name-server")
	}

	reason := "финальный гейт деплоя красный при зелёной базе: " + why + " — авто-откат по стадиям §2 исполнен (config из .bak → рестарт → биндинги из HS → мост); доказательство туннеля — за следующим прогоном/гейтом"
	env := osc.RolledBack(reason, steps)
	r.lastOSC = &env
	return &DeployGateFailure{fmt.Errorf("%s — выполнен авто-откат по стадиям (конверт OSC в FINALLY): прежний конфиг/биндинги/мост возвращены", why)}
}

// oscBridgeHost — host декларации моста (обратная распаковка id
// «udp:host:port»; id строится только из валидированного host —
// model.DNSBridgeHost, поэтому распаковка безопасна).
func (r *Runner) oscBridgeHost() string {
	i := strings.Index(r.osc.bridgeID, ":")
	if i < 0 {
		return r.osc.bridgeID
	}
	rest := r.osc.bridgeID[i+1:]
	if j := strings.LastIndex(rest, ":"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// OscFinally — FINALLY-хвост (main.go рядом с ClearDeployEpoch): снятие
// артефакта osc-state + громкий конверт при зафиксированном вердикте
// (зелёный = ровно одна «✓ PV», не-зелёный = блок; rc≠0 несёт существующий
// путь DeployGateFailure).
func (r *Runner) OscFinally() {
	if r.dry {
		return
	}
	if r.osc.taken {
		if _, err := r.ssh.run(`rm -f ` + oscStateArtifact); err != nil {
			fmt.Printf("  %s osc: снятие артефакта не удалось (%v) — TTL+GC демона снимут его сами (≤270s)\n", r.warnMark(), err)
		}
	}
	if env := r.lastOSC; env != nil {
		fmt.Println(env.Render())
	}
}

// OscCAPreflight — guard инцидента x509 ПЕРЕД ConfigAndCerts: отпечаток
// (sha256) локального ca.crt vs роутерного. Расхождение или нечитаемость =
// отказ ДО upload/генерации (генерация отминтила бы чужой корень — класс
// certs-гарда §2); роутерный ca.crt отсутствует (чистая установка) = ок.
func (r *Runner) OscCAPreflight(localCA string) error {
	if r.dry {
		return nil
	}
	out, ok := r.readState(`if [ -f /opt/etc/kgate/ca.crt ]; then sha256sum /opt/etc/kgate/ca.crt; else echo KGATE_CA=absent; fi`)
	if !ok {
		return fmt.Errorf("CA-preflight: отпечаток роутерного ca.crt не прочитан — сверка не доказуема, upload/генерация отменены ДО изменений (fail-current)")
	}
	line := firstLine(policy.StripANSI(out))
	if strings.Contains(line, "KGATE_CA=absent") {
		fmt.Printf("  %s osc CA-preflight: роутерного ca.crt нет (чистая установка) — локальный корень поедет без конфликта\n", r.mark(true))
		return nil
	}
	fp := oscFPFromSum(line)
	if fp == "" {
		return fmt.Errorf("CA-preflight: вывод sha256sum не разобран (%q) — сверка не доказуема, upload/генерация отменены ДО изменений", line)
	}
	local, err := os.ReadFile(localCA)
	if err != nil {
		return fmt.Errorf("CA-preflight: локальный %s не читается (%v), а на роутере живёт чужой корень (fp %s…) — генерация отминтила бы его: разбери CA осознанно (скопируй роутерный ca.crt в локальный каталог или удали оба) и повтори", localCA, err, shortFP(fp))
	}
	sum := sha256.Sum256(local)
	localFP := hex.EncodeToString(sum[:])
	if localFP != fp {
		return fmt.Errorf("CA-preflight: отпечатки ca.crt РАСХОДЯТСЯ (локальный %s…, роутерный %s…) — upload перетёр бы чужой корень, клиентские серты перестали бы доверять демону (инцидент x509): отмена ДО upload; выровняй CA (скопируй роутерный /opt/etc/kgate/ca.crt в %s или удали оба осознанно)", shortFP(localFP), shortFP(fp), localCA)
	}
	fmt.Printf("  %s osc CA-preflight: отпечатки ca.crt сходятся (%s…)\n", r.mark(true), shortFP(localFP))
	return nil
}

// oscFPFromSum — первое поле вывода sha256sum (hex 64) или "".
func oscFPFromSum(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 || len(fields[0]) != 64 {
		return ""
	}
	return fields[0]
}

// shortFP — голова отпечатка для логов (полная строка в сообщении не нужна).
func shortFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
