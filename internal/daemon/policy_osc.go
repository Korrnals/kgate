// policy_osc.go — policy set sync-откат (фаза-1 OSC, срез К3; спека
// docs/spec-osc-v1.md §2 строка policy set + TL §8.5). Круг set-команды:
//
//	PRE   — preValue читается ДО верба: эффективная политика цели (оверклей
//	        hotspotTable) + ЯВНАЯ форма running-config (источник отката:
//	        эффективный класс мог быть наследованием сегмента — обратным
//	        verb'ом его «восстанавливать» значило бы навсегда прижимать
//	        явный биндинг) + pre-состояние фиксации D1 (baseline-ключ,
//	        поддерево декларации);
//	MUT   — policyBind (как прежде) → persistPolicySet (D1, обе ветки);
//	PV    — live-перечитка running-config (прецедент verify dnshealth.go:
//	        сходимость обязательна): ЯВНЫЙ биндинг цели = заявленному
//	        (для none — отсутствие явного биндинга; наследование честно
//	        остаётся дефолтом). Bounded-ретрай 2 попытки — чтение не должно
//	        ловить транзитный клин ndmc и звать ложный откат;
//	ROLL  — перечитка не сошлась → ОБРАТНЫЙ верб прежней ЯВНОЙ формы РОВНО
//	        ОДИН + save + возврат фиксации (baseline/декларация) к pre —
//	        иначе следующий deploy/drift-restore воскресил бы ОТКЛОНЁННОЕ
//	        значение (baseline несёт отклонённое → классификация U4
//	        «снесено не владельцем», декларация → apply) — конверт ROLLED
//	        BACK (osc.Envelope), rc≠0 на CLI (OSC-4). Повторная перечитка
//	        верифицирует откат (OSC-3); не сошлась — ROLLBACK FAILED
//	        с «что вернуть руками».
//
// all-vpn/all-direct (TL §8.5): фаза-1 = ТОЛЬКО конверт со списком прежних
// значений по pre-списку — массовых обратных вербов НЕТ (бюджет
// ndmBudgetPerTick=32 не жечь; per-target откат — фаза-2).
//
// Провал ФИКСАЦИИ (persist_error, D1) откат верба НЕ зовёт (дисциплина D1:
// живая привязка уже работает) — ось фиксации честно красит конверт,
// вердикт не зелёный, rc≠0, но живое состояние = заявленному.
package daemon

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"kgate/internal/bindings"
	"kgate/internal/decl"
	"kgate/internal/osc"
	"kgate/internal/policy"
)

// policySetPVGap — пауза перед повторной попыткой перечитки (bounded-ретрай
// против транзитного клина ndmc). var — тестовый шов (паттерн PVAttemptGap).
var policySetPVGap = 1500 * time.Millisecond

// policySetPVAttempts — потолок попыток перечитки (первая + одна повторная).
const policySetPVAttempts = 2

// setPre — pre-состояние set-операции, снимается ДО верба. Всё, чем откат
// обязан возвращать мир: явная форма биндинга, baseline-ключ и поддерево
// декларации в их pre-виде (включая «записи не было» — откат обязан снимать
// строку, добавленную командой, а не оставлять фантом).
type setPre struct {
	// effective — эффективная политика цели из оверлея (нарратив конверта).
	effective string
	// explicit — ЯВНЫЙ биндинг running-config до верба ("" = явного не было:
	// обратный верб — no-форма, наследование возвращается само).
	explicit    string
	explicitHad bool
	// baseline — фиксация D1 до верба: значение ключа, жил ли файл, читался
	// ли он успешно (битый/нечитаемый baseline откат НЕ выдумывает —
	// «B неизвестен», §4).
	baselineVal     string
	baselineFileHad bool
	baselineKnown   bool
	// declNode — deep-copy поддерева записи декларации до верба (device item
	// / segment value; nil = записи не было). declKnown — файл читался и
	// разобран; иначе откат декларации честно отказывается.
	declNode  *yaml.Node
	declKnown bool
}

// setOp — параметры круга одной set-команды (то, что pre+верб+PV держат
// вместе от ветки already до конверта).
type setOp struct {
	kind    string // "device" | "segment"
	key     string // mac (lower) | ndm-имя сегмента — ключ ЯВНОЙ формы
	display string // человекочитаемое имя цели для конверта
	pol     string // запрошенное API-значение (VPN|NO-VPN|none)
	want    string // заявленная ЯВНАЯ форма ("" = none → отсутствие биндинга)
	already bool   // вербов не было (цель уже была заявленной, wave-1 C6)
	pre     setPre
}

// captureSetPre — снимок pre-состояния одной цели: явная форма (из того же
// чтения, что таблица — ноль лишних ndm-вызовов), baseline-ключ и поддерево
// декларации (файловые чтения: baseline и роутерный kgate.yaml).
func (d *Daemon) captureSetPre(k bindings.Key, effective string, hostBinds, segBinds map[string]string) setPre {
	pre := setPre{effective: effective}
	if k.IsDevice() {
		v, had := hostBinds[k.Raw()]
		pre.explicit, pre.explicitHad = v, had
	} else {
		v, had := segBinds[k.Raw()]
		pre.explicit, pre.explicitHad = v, had
	}
	// baseline (D1-слой): значение ключа + существование файла + разбор
	raw, err := os.ReadFile(d.policyBaselineFilePath())
	switch {
	case os.IsNotExist(err):
		pre.baselineFileHad, pre.baselineKnown = false, true
	case err != nil:
		pre.baselineKnown = false
	default:
		pre.baselineFileHad = true
		if b, perr := bindings.ParseBaseline(raw); perr != nil {
			pre.baselineKnown = false // бит — откат не выдумывает («B неизвестен»)
		} else {
			pre.baselineKnown = true
			if k.IsDevice() {
				pre.baselineVal = b.Devices[k.Raw()]
			} else {
				pre.baselineVal = b.Segments[k.Raw()]
			}
		}
	}
	// декларация: поддерево записи цели (deep-copy — файл живёт своей жизнью)
	if d.cfg != nil && d.cfg.SourcePath != "" {
		if yraw, rerr := os.ReadFile(d.cfg.SourcePath); rerr == nil {
			var root yaml.Node
			if uerr := yaml.Unmarshal(yraw, &root); uerr == nil &&
				root.Kind == yaml.DocumentNode && len(root.Content) > 0 &&
				root.Content[0].Kind == yaml.MappingNode {
				pre.declKnown = true
				pre.declNode = decl.DeepCopyNode(decl.FindDeclNode(root.Content[0], k))
			}
		}
	}
	return pre
}

// policySetPV — live-перечитка running-config (прецедент verify dnshealth.go):
// ЯВНЫЙ биндинг цели = заявленному. Ось одна — bindings; bounded-ретрай
// 2 попытки (транзитный клин ndmc ≠ расхождение — ложный откат хуже лишней
// секунды). want == "" → заявлено отсутствие явного биндинга (none).
func (d *Daemon) policySetPV(kind, key, want string) osc.AxisResult {
	var ax osc.Axis
	for attempt := 1; ; attempt++ {
		ax = d.policySetPVTry(kind, key, want)
		if ax.OK || attempt >= policySetPVAttempts {
			return osc.AxisResult{Name: osc.AxisBindings, OK: ax.OK, Detail: ax.Detail, Attempts: attempt}
		}
		if policySetPVGap > 0 {
			time.Sleep(policySetPVGap)
		}
	}
}

// policySetPVTry — одна попытка перечитки (exec-сбой чтения = ось красная
// с причиной: «не доказано» ≠ зелёная задаром, OSC-2).
func (d *Daemon) policySetPVTry(kind, key, want string) osc.Axis {
	out := d.ndm(policy.ShowRunningConfigCmd)
	if ndmExecFailed(out) {
		return osc.Axis{Detail: "running-config не перечитан (ndmc не ответил): " + firstLine(policy.StripANSI(out))}
	}
	if kind == "device" {
		cur, had := policy.ParseHotspotBindings(out)[key]
		return bindingAxis(key, want, cur, had)
	}
	cur, had := policy.ParseSegmentBindings(out)[key]
	return bindingAxis(key, want, cur, had)
}

// bindingAxis — вердикт одной перечитки по ЯВНОЙ форме: заявленный биндинг
// стоит / заявленного нет. Наследование сегмента осью не считается: оно —
// дефолт, а не эффект верба.
func bindingAxis(key, want, cur string, had bool) osc.Axis {
	switch {
	case want == "" && !had:
		return osc.Axis{OK: true, Detail: fmt.Sprintf("перечитка: явного биндинга %s нет (заявлено none) — сошлось", key)}
	case want != "" && had && cur == want:
		return osc.Axis{OK: true, Detail: fmt.Sprintf("перечитка: %s = %s — сошлось", key, cur)}
	default:
		return osc.Axis{Detail: fmt.Sprintf("перечитка не сошлась: %s живая ЯВНАЯ форма = %s, заявлено %s",
			key, liveBindingShape(cur, had), wantShape(want))}
	}
}

// liveBindingShape — человекочитаемая форма живого биндинга для причин.
func liveBindingShape(cur string, had bool) string {
	if !had {
		return "нет (наследование/дефолт)"
	}
	return cur
}

// wantShape — человекочитаемая форма заявленного.
func wantShape(want string) string {
	if want == "" {
		return "none (явного биндинга быть не должно)"
	}
	return want
}

// attachSetEnvelope — osc-поля ответа set/all-* (Verdict маршалится строкой
// словаря, osc_report — рендер §1.3; CLI несёт вербатим и маппит rc, OSC-4).
func attachSetEnvelope(out map[string]any, env osc.Envelope) {
	out["osc"] = env.Verdict
	out["osc_report"] = env.Render()
}

// fixationAxes — оси фиксации D1 из статусов persistPolicySet (красная ось —
// только ОШИБКА; «пропущено» — честный n/a, не провал). ОСИ ОТКАТ НЕ ЗОВУТ:
// живая привязка уже работает (дисциплина D1), но зелёным не заметаются.
func fixationAxes(out map[string]any) []osc.AxisResult {
	ax := func(name, status string) osc.AxisResult {
		ok := !strings.HasPrefix(status, "ОШИБКА")
		return osc.AxisResult{Name: name, OK: ok, Detail: status, Attempts: 1}
	}
	base, _ := out["baseline"].(string)
	decl, _ := out["declaration"].(string)
	return []osc.AxisResult{ax("baseline", base), ax("declaration", decl)}
}

// policySetFinish — OSC-хвост set-команды: PV-перечитка → конверт; расхождение
// перечитки = sync-откат (уже с выполненным persist — откат возвращает и
// фиксацию). already-ветка (вербов не было) — зелёный конверт с честной
// осью «мутации не было»; провал фиксации — не-зелёный keep с persist_error.
func (d *Daemon) policySetFinish(out map[string]any, op setOp) {
	if op.already {
		res := osc.VerifyResult{Axes: []osc.AxisResult{{
			Name: osc.AxisBindings, OK: true, Attempts: 0,
			Detail: "вербов не было — цель уже была заявленной (fresh-чтение set-команды); PV-перечитка не требуется (мутации нет)",
		}}, Green: true}
		attachSetEnvelope(out, osc.GreenEnvelope(res))
		return
	}

	pv := d.policySetPV(op.kind, op.key, op.want)
	if pv.OK {
		axes := append([]osc.AxisResult{pv}, fixationAxes(out)...)
		green := true
		for _, a := range axes {
			if !a.OK {
				green = false
			}
		}
		if green {
			attachSetEnvelope(out, osc.GreenEnvelope(osc.VerifyResult{Axes: axes, Green: true}))
			return
		}
		// перечитка сошлась, фиксация не полная: keep — откат верба не вернул
		// бы фиксацию (D1: провал записи не откатывает применённый верб)
		reason := fmt.Sprintf("policy set %s %s → %s: живая привязка сошлась с заявленной, но фиксация (baseline/декларация) не полная — ось фиксации красная",
			op.kind, op.display, op.pol)
		steps := []osc.RollStep{{Desc: "откат НЕ выполнялся: живое состояние = заявленному, откатывать нечего; чини фиксацию (persist_error)", Confirmed: true}}
		manual := []string{
			"kgate policy list — живое состояние; повтори команду после починки записи (идемпотентно)",
		}
		attachSetEnvelope(out, osc.RollbackFailed(reason, steps, manual))
		return
	}

	// перечитка НЕ сошлась при выполненном вербе и (возможно) фиксации —
	// sync-откат: обратный верб прежней явной формы + save + возврат фиксации
	env := d.policySetRollback(out, op, pv.Detail)
	attachSetEnvelope(out, env)
}

// policySetRollback — ОБРАТНЫЙ верб прежней ЯВНОЙ формы РОВНО ОДИН + save +
// возврат фиксации к pre + повторная перечитка (OSC-3: откат верифицирует
// себя). Возвращает ROLLED BACK или ROLLBACK FAILED.
func (d *Daemon) policySetRollback(out map[string]any, op setOp, pvDetail string) osc.Envelope {
	reason := fmt.Sprintf("policy set %s %s → %s: live-перечитка не сошлась (%s) — верб ndm не подтвердился живым состоянием, авто-откат к прежнему значению (OSC-3)",
		op.kind, op.display, op.pol, pvDetail)
	var steps []osc.RollStep
	manual := []string{"kgate policy list — живое состояние; kgate verify"}

	// (а) обратный верб РОВНО ОДИН — прежняя ЯВНАЯ форма (не эффективный
	// класс: явный биндинг поверх наследования — это изменение семантики)
	revCmd, err := setBindCmd(op.kind, op.key, preExplicitWant(op))
	if err == nil {
		err = d.policyBind(revCmd)
	}
	verbOK := err == nil
	steps = append(steps, osc.RollStep{Desc: "обратный верб прежней явной формы (" + revCmd + ")", Confirmed: verbOK})
	if !verbOK {
		manual = append(manual, "обратный верб НЕ подтверждён ("+firstLine(err.Error())+") — верни прежнее значение руками: kgate policy set "+op.display+" "+op.preManualValue())
	}

	// (б) save — flash-фиксация отката (спека: обратный policyBind + save)
	saveOut := d.policySave()
	steps = append(steps, osc.RollStep{Desc: "system configuration save", Confirmed: !ndmcFailed(saveOut)})

	// (в) фиксация (D1) к pre-состоянию: baseline/декларация, понёсшие
	// отклонённое значение, иначе воскресли бы на следующем deploy/drift.
	// Поля baseline/declaration перезаписываются итогом отката (ответ несёт
	// ФИНАЛЬНОЕ состояние слоёв, конверт — историю).
	baseDesc, baseOK := d.revertPolicyBaseline(op.preKey(), op.pre)
	steps = append(steps, osc.RollStep{Desc: baseDesc, Confirmed: baseOK})
	declDesc, declOK := d.revertPolicyDeclaration(op.preKey(), op.pre)
	steps = append(steps, osc.RollStep{Desc: declDesc, Confirmed: declOK})
	out["baseline"], out["declaration"] = baseDesc, declDesc
	if !baseOK || !declOK {
		mergePersistError(out, "откат фиксации не полная — см. шаги конверта")
	}

	// повторная перечитка: откат сам верифицируется (OSC-3). PV2 зелёный =
	// живое состояние = pre (даже если промежуточный шаг не подтвердился —
	// он честно помечен); шаг без подтверждения = конверт несёт и manual.
	pv2 := d.policySetPV(op.kind, op.key, preExplicitWant(op))
	steps = append(steps, osc.RollStep{Desc: "повторная перечитка: " + pv2.Detail, Confirmed: pv2.OK})
	if pv2.OK {
		env := osc.RolledBack(reason, steps)
		if !verbOK || !baseOK || !declOK {
			env.Manual = manual
		}
		return env
	}
	manual = append(manual,
		"перечитка после отката НЕ сошлась — верни прежнее значение руками: kgate policy set "+op.display+" "+op.preManualValue())
	return osc.RollbackFailed(reason, steps, manual)
}

// preExplicitWant — заявленная форма для верификации отката: та же явная
// форма, что была до команды.
func preExplicitWant(op setOp) string { return op.pre.explicit }

// preManualValue — значение для ручного восстановления (API-словарь:
// "" → none).
func (op setOp) preManualValue() string {
	if op.pre.explicitHad {
		return op.pre.explicit
	}
	return policy.PolicyNone
}

// preKey — ключ фиксации из op (device/segment).
func (op setOp) preKey() bindings.Key {
	if op.kind == "device" {
		return bindings.DeviceKey(op.key)
	}
	return bindings.SegmentKey(op.key)
}

// setBindCmd — генератор bind/no-верба по виду цели.
func setBindCmd(kind, key, val string) (string, error) {
	if kind == "device" {
		return policy.BindDeviceCmd(key, val)
	}
	return policy.BindSegmentCmd(key, val)
}

// mergePersistError — дозапись причины в persist_error (поля D1 не теряются).
func mergePersistError(out map[string]any, note string) {
	cur, _ := out["persist_error"].(string)
	if cur == "" {
		out["persist_error"] = note
		return
	}
	out["persist_error"] = cur + "; " + note
}

// ---- all-vpn / all-direct (фаза-1, TL §8.5) ----

// allPVResult — ось перечитки массового круга + список разошедшихся.
type allPVResult struct {
	axis     osc.AxisResult
	diverged []string // "mac (живое: форма)" — для конверта/manual
}

// policyAllPrev — pre-список прежних значений по вербнутым хостам (конверт
// фазы-1: восстановление руками из списка, без массовых вербов).
func policyAllPrev(changedMACs []string, hostBinds map[string]string) []string {
	sorted := append([]string(nil), changedMACs...)
	sort.Strings(sorted)
	out := make([]string, 0, len(sorted))
	for _, mac := range sorted {
		_, had := hostBinds[mac]
		out = append(out, mac+" → "+liveBindingShape(hostBinds[mac], had))
	}
	return out
}

// policyAllPV — перечитка после массовых вербов: каждый ПЕРЕВЯЗАННЫЙ хост
// обязан нести заявленную ЯВНУЮ форму (тот же bounded-ретрай, что set-PV).
func (d *Daemon) policyAllPV(changedMACs []string, want string) allPVResult {
	var (
		ax       osc.Axis
		diverged []string
	)
	for attempt := 1; ; attempt++ {
		ax, diverged = d.policyAllPVTry(changedMACs, want)
		if ax.OK || attempt >= policySetPVAttempts {
			return allPVResult{
				axis:     osc.AxisResult{Name: osc.AxisBindings, OK: ax.OK, Detail: ax.Detail, Attempts: attempt},
				diverged: diverged,
			}
		}
		if policySetPVGap > 0 {
			time.Sleep(policySetPVGap)
		}
	}
}

// policyAllPVTry — одна попытка перечитки массового круга (список разошедшихся
// — для конверта/manual).
func (d *Daemon) policyAllPVTry(changedMACs []string, want string) (osc.Axis, []string) {
	out := d.ndm(policy.ShowRunningConfigCmd)
	if ndmExecFailed(out) {
		return osc.Axis{Detail: "running-config не перечитан (ndmc не ответил): " + firstLine(policy.StripANSI(out))}, nil
	}
	binds := policy.ParseHotspotBindings(out)
	var diverged []string
	for _, mac := range changedMACs {
		cur, had := binds[mac]
		ok := want == "" && !had || want != "" && had && cur == want
		if !ok {
			diverged = append(diverged, mac+" (живое: "+liveBindingShape(cur, had)+")")
		}
	}
	if len(diverged) == 0 {
		return osc.Axis{OK: true, Detail: fmt.Sprintf("перечитка: %d/%d перевязанных сошлись", len(changedMACs), len(changedMACs))}, nil
	}
	return osc.Axis{Detail: fmt.Sprintf("перечитка не сошлась у %d из %d: %s",
		len(diverged), len(changedMACs), strings.Join(diverged, ", "))}, diverged
}

// policyAllFinish — OSC-хвост all-vpn/all-direct (фаза-1, TL §8.5):
// зелёный конверт при сходимости; расхождение = громкий конверт со списком
// прежних значений БЕЗ массовых обратных вербов (бюджет ndmBudgetPerTick=32
// не жечь; per-target откат — фаза-2 при подтверждённом бюджете).
func policyAllFinish(out map[string]any, res allPVResult, changedMACs []string, hostBinds map[string]string, want, cmdName string, verbErrs []string) {
	if res.axis.OK {
		attachSetEnvelope(out, osc.GreenEnvelope(osc.VerifyResult{Axes: []osc.AxisResult{res.axis}, Green: true}))
		return
	}
	// фаза-1: конверт со списком прежних значений, откат НЕ выполнялся
	reason := fmt.Sprintf("policy %s: live-перечитка не сошлась (%s) — массовый обратный верб в фазе-1 не выполняется (бюджет ndmBudgetPerTick=32, TL §8.5); прежние значения в списке ниже, per-target откат — фаза-2",
		cmdName, res.axis.Detail)
	steps := []osc.RollStep{{Desc: "откат НЕ выполнялся: фаза-1 all-* без массовых обратных вербов (per-target откат — фаза-2)", Confirmed: true}}
	manual := []string{"kgate policy list — живое состояние"}
	for _, mac := range changedMACs {
		for _, d := range res.diverged {
			if strings.HasPrefix(d, mac+" ") {
				manual = append(manual, "kgate policy set device "+mac+" "+manualValueFor(hostBinds[mac]))
				break
			}
		}
	}
	for _, e := range verbErrs {
		manual = append(manual, "верб отклонён ndm: "+e)
	}
	attachSetEnvelope(out, osc.RollbackFailed(reason, steps, manual))
}

// manualValueFor — значение для ручного восстановления (API-словарь).
func manualValueFor(explicit string) string {
	if explicit != "" {
		return explicit
	}
	return policy.PolicyNone
}
