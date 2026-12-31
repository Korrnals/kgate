package daemon

// policy-v2 API: /api/v1/policy/* (docs/dev/policy-v2-design.md).
// The daemon executes ndm verbs via the ndmc seam; the binding source of
// truth is `show ip hotspot` (running-config does NOT reflect host binds).
// Mutating verbs are idempotent: a set to the ALREADY-BOUND policy sends no
// ndmc writes at all (no bind verb, no flash save); all-vpn/all-direct skip
// hosts whose binding already matches. Fixation (v1.19.2 D1, policy_persist.go):
// every successful set-* records the outcome in policy-baseline.json and
// adopts the line into the router kgate.yaml (change-only file writes; the
// already-bound branch still sends zero ndmc verbs).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"kgate/internal/bindings"
	"kgate/internal/osc"
	"kgate/internal/policy"
	"kgate/internal/ruexit"
)

// policyUserErr marks 400-grade failures (bad enum, unknown device/segment/
// policy, malformed body) as opposed to 500-grade ndm rejections.
type policyUserErr struct{ msg string }

func (e policyUserErr) Error() string { return e.msg }

func userErrf(format string, a ...any) error {
	return policyUserErr{msg: fmt.Sprintf(format, a...)}
}

func isClientPolicyErr(err error) bool {
	_, ok := err.(policyUserErr)
	return ok
}

// hotspotTable queries and parses the live binding table. A ndmc failure is
// NOT silently parsed into an empty table (wave-1 C1: that surfaced as a
// "healthy" bound=0/total=0 response while ndmc was down) — callers must
// surface the error as a 500.
//
// Bindings come from `show running-config` (field E2E 2026-11-11: the
// firmware renders `policy:` EMPTY in the global `show ip hotspot`; on the
// 13.11 association render the per-association policy: is effective/display
// state, not the binding — either way the config is the source of truth).
// The overlay fills Host.Policy and — since kgate-001 — Segment.Policy
// (`policy <seg> <VPN|NO-VPN>` lines), which drive the list views, the
// active column and the set-path idempotence checks.
func (d *Daemon) hotspotTable() (policy.Table, error) {
	tbl, _, _, err := d.hotspotTableFull()
	return tbl, err
}

// hotspotTableFull — hotspotTable с сырыми ЯВНЫМИ биндингами running-config.
// Оверклей затирает класс явного биндинга эффективным значением; set-кругу
// (К3) нужна и явная форма — источник отката («эффективный VPN» мог быть
// наследованием сегмента, а не host-биндингом). Та же пара чтений, ноль
// лишних ndm-вызовов.
func (d *Daemon) hotspotTableFull() (policy.Table, map[string]string, map[string]string, error) {
	return hotspotTableOverlay(d.ndm)
}

// hotspotTableOverlay — ЕДИНАЯ пара чтений (show ip hotspot + show
// running-config) с биндинг-оверлеем; сеам для route-engine hosts (v1.19.8
// H8: живой гард ru-exit обязан видеть живую политику, а не дисплейный
// ассоциационный рендер) и для Daemon.hotspotTableFull (та же пара чтений,
// ноль расходящихся копий оверлея). Ошибки — прежняя формулировка
// hotspotTableFull (wave-1 C1/wave-2 F5 семантика сохранена бит-в-бит).
func hotspotTableOverlay(ndm func(string) string) (policy.Table, map[string]string, map[string]string, error) {
	out := ndm(policy.ShowHotspotCmd)
	if ndmExecFailed(out) { // wave-2 F5: SHOW-путь — только exec-сбой, не вербальный матч
		return policy.Table{}, nil, nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowHotspotCmd, strings.TrimSpace(out))
	}
	tbl := policy.ParseHotspot(out)

	cfg := ndm(policy.ShowRunningConfigCmd)
	if ndmExecFailed(cfg) {
		return policy.Table{}, nil, nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowRunningConfigCmd, strings.TrimSpace(cfg))
	}
	bindings := policy.ParseHotspotBindings(cfg)
	segBinds := policy.ParseSegmentBindings(cfg)
	applyRunCfgOverlay(&tbl, bindings, segBinds)
	return tbl, bindings, segBinds, nil
}

// applyRunCfgOverlay — ЕДИНЫЙ оверлей привязок running-config на рендер
// show ip hotspot (host-явные > display; сегментные — тем же проходом).
// Носители: hotspotTableOverlay (полная пара чтений) и policy-drift
// (already-read running-config, без второго show). Семантика — прежняя
// инлайн-петля hotspotTableFull (бит-в-бит тот же порядок применения).
func applyRunCfgOverlay(tbl *policy.Table, hostBinds, segBinds map[string]string) {
	for i := range tbl.Hosts {
		if p, ok := hostBinds[strings.ToLower(tbl.Hosts[i].MAC)]; ok {
			tbl.Hosts[i].Policy = p
		}
	}
	for i := range tbl.Segments {
		if p, ok := segBinds[tbl.Segments[i].Name]; ok {
			tbl.Segments[i].Policy = p
		}
	}
}

// policyNames lists the policy objects ndm currently knows (error surface:
// wave-1 C1, same as hotspotTable).
func (d *Daemon) policyNames() ([]string, error) {
	out := d.ndm(policy.ShowPolicies)
	if ndmExecFailed(out) { // wave-2 F5: SHOW-путь — только exec-сбой, не вербальный матч
		return nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowPolicies, strings.TrimSpace(out))
	}
	return policy.ParsePolicies(out), nil
}

// policyExists reports whether the ndm policy object exists. An ndmc failure
// is PROPAGATED (wave-2 F7): swallowing it into "false" made set-device/
// set-segment answer "политика не найдена — сначала kgate deploy" while ndmc
// was actually down — callers surface it as a 500 instead.
func (d *Daemon) policyExists(name string) (bool, error) {
	ns, err := d.policyNames()
	if err != nil {
		return false, err
	}
	for _, n := range ns {
		if n == name {
			return true, nil
		}
	}
	return false, nil
}

// validTarget checks the API policy enum (VPN|NO-VPN|none).
func validTarget(name string) bool {
	for _, p := range policy.ValidPolicies() {
		if p == name {
			return true
		}
	}
	return false
}

// policyBind executes a bind/unbind verb and translates the ndm failure
// surface ("system failed"/"invalid"/exec ERR) into an error.
func (d *Daemon) policyBind(cmd string) error {
	out := d.ndm(cmd)
	if ndmcFailed(out) {
		return fmt.Errorf("ndmc отклонил %q: %s", cmd, strings.TrimSpace(out))
	}
	return nil
}

// policySave persists the running-config after successful mutations
// (mirrors the toggle handler: /opt intent aside, ndm state must survive
// reboot). Best effort — the save output is returned for observability.
func (d *Daemon) policySave() string {
	return strings.TrimSpace(d.ndm(policy.SaveCmd))
}

// ---- views ----

type hostView struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Segment  string `json:"segment"`
	Policy   string `json:"policy"` // "" = unbound: honest default (ISP)
	Active   bool   `json:"active"`
}

type segmentView struct {
	Name        string `json:"name"` // ndm-имя сегмента (глагольный токен `policy Home VPN`), НЕ bridge-id
	Id          string `json:"id"`   // интерфейсный токен (Bridge0…) — алиас резолва
	Description string `json:"description"`
	Policy      string `json:"policy"` // "" = unbound
	Active      bool   `json:"active"`
	Hosts       int    `json:"hosts"`
}

func hostViews(tbl policy.Table) []hostView {
	out := make([]hostView, 0, len(tbl.Hosts))
	for _, h := range tbl.Hosts {
		out = append(out, hostView{
			Hostname: h.Hostname, IP: h.IP, MAC: h.MAC,
			Segment: h.Segment, Policy: h.Policy, Active: h.Active,
		})
	}
	return out
}

func segmentViews(tbl policy.Table) []segmentView {
	counts := map[string]int{}
	active := map[string]bool{}
	for _, h := range tbl.Hosts {
		if h.Segment != "" {
			counts[h.Segment]++
			if h.Active {
				active[h.Segment] = true
			}
		}
	}
	out := make([]segmentView, 0, len(tbl.Segments))
	for _, s := range tbl.Segments {
		// association render (kgate-001) carries no segment-level active:
		// line — the segment is honest-active when any of its hosts is.
		act := s.Active || active[s.Name]
		out = append(out, segmentView{
			Name: s.Name, Id: s.Id, Description: s.Description,
			Policy: s.Policy, Active: act, Hosts: counts[s.Name],
		})
	}
	return out
}

// ---- operations ----

// policyList serves the live table: policies + hosts + segments.
func (d *Daemon) policyList() (map[string]any, error) {
	tbl, err := d.hotspotTable()
	if err != nil {
		return nil, err
	}
	names, err := d.policyNames()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"policies": names,
		"hosts":    hostViews(tbl),
		"segments": segmentViews(tbl),
	}, nil
}

// policySetDevice binds target (MAC|hostname) to VPN|NO-VPN or unbinds
// ("none"). Errors name the missing piece: unknown device, unknown policy
// object (v2 deploy not applied), ndm rejection. OSC-круг (К3, policy_osc.go):
// preValue ДО верба → верб → persist (D1) → live-перечитка → конверт;
// расхождение перечитки = sync-откат (OSC-3), rc-семантика на CLI.
func (d *Daemon) policySetDevice(target, pol string) (map[string]any, error) {
	if !validTarget(pol) {
		return nil, userErrf("policy: %q — разрешены VPN|NO-VPN|none", pol)
	}
	tbl, hostBinds, segBinds, err := d.hotspotTableFull()
	if err != nil {
		return nil, err
	}
	h, err := policy.ResolveHost(tbl, target)
	if err != nil {
		return nil, policyUserErr{msg: err.Error()}
	}
	bind := pol
	if pol == policy.PolicyNone {
		bind = ""
	} else if exists, err := d.policyExists(pol); err != nil {
		return nil, err // ndmc down → 500 с ndm-поверхностью (wave-2 F7)
	} else if !exists {
		return nil, userErrf("политика %s не найдена в ndm (show ip policy) — сначала kgate deploy: ndm-commands.sh v2 создаёт VPN/NO-VPN", pol)
	}
	key := strings.ToLower(h.MAC)
	op := setOp{
		kind: "device", key: key, display: h.Hostname + " (" + key + ")",
		pol: pol, want: bind,
		pre: d.captureSetPre(bindings.DeviceKey(key), h.Policy, hostBinds, segBinds),
	}
	// idempotence (wave-1 C6): the binding already matches — no bind verb,
	// no flash save (each ndm-save wears the flash). Фиксация (v1.19.2 D1)
	// идёт и на этой ветке: успех утилиты = намерение владельца, baseline и
	// декларация обязаны его нести, даже если ndm писать не пришлось.
	if h.Policy == bind {
		op.already = true
		out := map[string]any{
			"resolved": map[string]string{
				"hostname": h.Hostname, "mac": h.MAC, "ip": h.IP, "segment": h.Segment,
			},
			"policy": pol, "ndmc": "(уже привязан — ndmc-записей не было)", "save": "", "already": true,
		}
		if pol == policy.PolicyNoVPN {
			if line := d.exitDevicesUnlistNoVPN(tbl, key); line != "" {
				out["exit_devices"] = line
			}
		}
		d.persistPolicySet(out, bindings.DeviceKey(key), bind, pol)
		d.policySetFinish(out, op)
		return out, nil
	}
	cmd, err := policy.BindDeviceCmd(h.MAC, bind)
	if err != nil {
		return nil, err
	}
	if err := d.policyBind(cmd); err != nil {
		return nil, err
	}
	out := map[string]any{
		"resolved": map[string]string{
			"hostname": h.Hostname, "mac": h.MAC, "ip": h.IP, "segment": h.Segment,
		},
		"policy": pol,
		"ndmc":   cmd,
		"save":   d.policySave(),
	}
	if pol == policy.PolicyNoVPN {
		if line := d.exitDevicesUnlistNoVPN(tbl, key); line != "" {
			out["exit_devices"] = line
		}
	}
	d.persistPolicySet(out, bindings.DeviceKey(key), bind, pol)
	d.policySetFinish(out, op)
	return out, nil
}

// exitDevicesUnlistNoVPN — config-гигиена «ru-exit не перебивает политику»
// (v1.19.8 H8, вариант «а», инцидент core-51 31.12): на `policy set device
// … NO-VPN` устройство, состоящее в ru_exit.exit_devices, АВТОМАТИЧЕСКИ
// снимается из списка — демону некуда встать интерактивом [k/r/a] (tty нет,
// интерактив живёт на deploy-стороне), это детерминированная ветка
// «non-tty — снимает с loud». Снятие: yaml через ЕДИНОГО писателя
// ruexit.SetExitDevices (персист ДО памяти — дисциплина ru-ветки: отказ
// записи не расходит память с диском), память демона, Nudge route-engine
// (правила снимаются без ожидания тика; гранулы — на ближайшем рендере).
// Совпадение списка — через host-таблицу (алиасы имён), не строковое.
// Возврат: loud-строка в ответ (пусто — устройства в списке нет).
// Отказ записи НЕ отменяет применённый NO-VPN-верб (привязка старше
// списка: правило 97 и так подавлено живым гардом) — честная строка.
func (d *Daemon) exitDevicesUnlistNoVPN(tbl policy.Table, mac string) string {
	if d.cfg == nil || len(d.cfg.Subscription.RUExit.ExitDevices) == 0 {
		return ""
	}
	cur := d.cfg.Subscription.RUExit.ExitDevices
	kept := make([]string, 0, len(cur))
	removed := ""
	for _, n := range cur {
		if strings.EqualFold(n, mac) {
			removed = n
			continue
		}
		if hh := hostByName(tbl, n); hh != nil && normMAC(hh.MAC) == normMAC(mac) {
			removed = n
			continue
		}
		kept = append(kept, n)
	}
	if removed == "" {
		return ""
	}
	if d.cfg.SourcePath != "" {
		if err := ruexit.SetExitDevices(d.cfg.SourcePath, kept); err != nil {
			return "ru-exit: устройство " + strconv.Quote(removed) + " НЕ снято из exit_devices — список не записан: " + err.Error() +
				"; правило 97 подавлено живым гардом, синхронизируй yaml (kgate ru devices remove " + removed + ")"
		}
	}
	d.cfg.Subscription.RUExit.ExitDevices = kept
	d.routeEng.Nudge()
	return "ru-exit: устройство " + strconv.Quote(removed) + " снято из exit_devices автоматически — NO-VPN живая политика, ru-exit её не перебивает (v1.19.8 H8); правила/гранулы сняты, декларация синхронизирована"
}

// policySetSegment binds target (bridge/ap token or description) to
// VPN|NO-VPN or unbinds ("none"). Segment bind covers the whole segment;
// per-device binds override it (ndm semantics). OSC-круг — см. policySetDevice.
func (d *Daemon) policySetSegment(target, pol string) (map[string]any, error) {
	if !validTarget(pol) {
		return nil, userErrf("policy: %q — разрешены VPN|NO-VPN|none", pol)
	}
	tbl, hostBinds, segBinds, err := d.hotspotTableFull()
	if err != nil {
		return nil, err
	}
	s, err := policy.ResolveSegment(tbl, target)
	if err != nil {
		return nil, policyUserErr{msg: err.Error()}
	}
	bind := pol
	if pol == policy.PolicyNone {
		bind = ""
	} else if exists, err := d.policyExists(pol); err != nil {
		return nil, err // ndmc down → 500 с ndm-поверхностью (wave-2 F7)
	} else if !exists {
		return nil, userErrf("политика %s не найдена в ndm (show ip policy) — сначала kgate deploy: ndm-commands.sh v2 создаёт VPN/NO-VPN", pol)
	}
	op := setOp{
		kind: "segment", key: s.Name, display: s.Name + " (" + s.Description + ")",
		pol: pol, want: bind,
		pre: d.captureSetPre(bindings.SegmentKey(s.Name), s.Policy, hostBinds, segBinds),
	}
	// idempotence (wave-1 C6): see policySetDevice (фиксация v1.19.2 D1 —
	// тоже на обеих ветках)
	if s.Policy == bind {
		op.already = true
		out := map[string]any{
			"resolved": map[string]string{"name": s.Name, "description": s.Description},
			"policy":   pol, "ndmc": "(уже привязан — ndmc-записей не было)", "save": "", "already": true,
		}
		d.persistPolicySet(out, bindings.SegmentKey(s.Name), bind, pol)
		d.policySetFinish(out, op)
		return out, nil
	}
	cmd, err := policy.BindSegmentCmd(s.Name, bind)
	if err != nil {
		return nil, err
	}
	if err := d.policyBind(cmd); err != nil {
		return nil, err
	}
	out := map[string]any{
		"resolved": map[string]string{"name": s.Name, "description": s.Description},
		"policy":   pol,
		"ndmc":     cmd,
		"save":     d.policySave(),
	}
	d.persistPolicySet(out, bindings.SegmentKey(s.Name), bind, pol)
	d.policySetFinish(out, op)
	return out, nil
}

// policyAllVPN binds EVERY ACTIVE host to VPN (design §CLI: all-vpn).
// Already-bound and offline hosts are skipped without ndmc writes; per-host
// ndm rejections are collected, not fatal — the summary stays honest.
// OSC фаза-1 (TL §8.5): после вербов — live-перечитка; расхождение = конверт
// со списком прежних значений по pre-списку, БЕЗ массовых обратных вербов
// (бюджет ndmBudgetPerTick=32 не жечь; per-target откат — фаза-2).
func (d *Daemon) policyAllVPN() (map[string]any, error) {
	exists, err := d.policyExists(policy.PolicyVPN)
	if err != nil {
		return nil, err // ndmc down → 500 с ndm-поверхностью (wave-2 F7)
	}
	if !exists {
		return nil, userErrf("политика VPN не найдена в ndm — сначала kgate deploy (ndm-commands.sh v2)")
	}
	tbl, hostBinds, _, err := d.hotspotTableFull()
	if err != nil {
		return nil, err
	}
	bound, skipped := 0, 0
	var errs []string
	var changedMACs []string
	for _, h := range tbl.Hosts {
		if !h.Active || h.Policy == policy.PolicyVPN {
			skipped++
			continue
		}
		cmd, err := policy.BindDeviceCmd(h.MAC, policy.PolicyVPN)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			errs = append(errs, h.MAC+": "+err.Error())
			continue
		}
		changedMACs = append(changedMACs, strings.ToLower(h.MAC))
		bound++
	}
	if bound > 0 {
		d.policySave()
	}
	out := map[string]any{
		"policy": policy.PolicyVPN, "bound": bound, "skipped": skipped,
		"total": len(tbl.Hosts), "errors": errs, "saved": bound > 0,
		"prev": policyAllPrev(changedMACs, hostBinds),
	}
	policyAllFinish(out, d.policyAllPV(changedMACs, policy.PolicyVPN), changedMACs, hostBinds, policy.PolicyVPN, "all-vpn", errs)
	return out, nil
}

// policyAllDirect unbinds EVERY bound host (design §CLI: all-direct) —
// including offline ones, whose stale binds would silently re-apply later.
// Unbound hosts are skipped without ndmc writes. OSC фаза-1 — см. policyAllVPN.
func (d *Daemon) policyAllDirect() (map[string]any, error) {
	tbl, hostBinds, _, err := d.hotspotTableFull()
	if err != nil {
		return nil, err
	}
	unbound, skipped := 0, 0
	var errs []string
	var changedMACs []string
	for _, h := range tbl.Hosts {
		if h.Policy == "" {
			skipped++
			continue
		}
		cmd, err := policy.BindDeviceCmd(h.MAC, "")
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			errs = append(errs, h.MAC+": "+err.Error())
			continue
		}
		changedMACs = append(changedMACs, strings.ToLower(h.MAC))
		unbound++
	}
	if unbound > 0 {
		d.policySave()
	}
	out := map[string]any{
		"policy": policy.PolicyNone, "unbound": unbound, "skipped": skipped,
		"total": len(tbl.Hosts), "errors": errs, "saved": unbound > 0,
		"prev": policyAllPrev(changedMACs, hostBinds),
	}
	policyAllFinish(out, d.policyAllPV(changedMACs, ""), changedMACs, hostBinds, "", "all-direct", errs)
	return out, nil
}

// ---- HTTP wiring ----

// registerPolicyHandlers wires /api/v1/policy/* into the mTLS mux.
// GET: list, segments (read-only). POST (JSON body): set-device, set-segment;
// no body: all-vpn, all-direct. Every mutating endpoint is POST-only
// (wave-1 C2): a GET — including link-preview/crawler traffic — is refused
// 405 before any wrap runs, so a mutation can never fire blind.
func (d *Daemon) registerPolicyHandlers(mux *http.ServeMux, logger func(string)) {
	writeErr := func(w http.ResponseWriter, err error, code int) {
		logger("policy: ОШИБКА " + err.Error())
		http.Error(w, err.Error(), code)
	}
	mutate := func(wrap func(r *http.Request) (map[string]any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeErr(w, policyUserErr{msg: "метод " + r.Method + " запрещён: endpoint мутирует — используй POST"}, http.StatusMethodNotAllowed)
				return
			}
			// GUARD (каскад-ревью, спека §4): мутация при открытом круге
			// (deploy-окно / toggle / другой set) = отказ ДО вербов — ноль
			// ndmc-вызовов, ноль записей baseline/декларации. Baseline-писатели
			// (recordPolicyBinding, read-modify-write) исполняются внутри круга
			// — сериализованы тем же circleMu.
			if !d.beginMutationCircle() {
				logger("policy: ОТКАЗАН " + r.URL.Path + " — открыт другой круг мутации (deploy-окно или предыдущий круг не завершён)")
				http.Error(w, "policy set отложен: открыт другой круг мутации (deploy на роутере или toggle/policy set ещё идёт) — вторая мутация при открытом окне запрещена (§4); повтори после завершения", http.StatusConflict)
				return
			}
			defer d.endMutationCircle()
			out, err := wrap(r)
			if err != nil {
				code := http.StatusInternalServerError
				if isClientPolicyErr(err) {
					code = http.StatusBadRequest
				}
				writeErr(w, err, code)
				return
			}
			// honest log line for both verb shapes (wave-1 C5: all-vpn/
			// all-direct carry bound/unbound, not "ndmc")
			summary := fmt.Sprintf("%v", out["ndmc"])
			if b, ok := out["bound"]; ok {
				summary = fmt.Sprintf("bound=%v skipped=%v total=%v", b, out["skipped"], out["total"])
			} else if u, ok := out["unbound"]; ok {
				summary = fmt.Sprintf("unbound=%v skipped=%v total=%v", u, out["skipped"], out["total"])
			}
			// отказ фиксации (v1.19.2 D1) — в лог ГРОМКО: утилита применена,
			// но персистентный слой не обновлён (молчать не право)
			if pe, ok := out["persist_error"].(string); ok && pe != "" {
				summary += " | PERSIST ОШИБКА: " + pe
			}
			// OSC-вердикт не-зелёный (К3 sync-откат/keep фиксации) — в лог
			// ГРОМКО: rc≠0 на CLI обязан иметь daemon-след
			if v, ok := out["osc"].(osc.Verdict); ok && v != osc.VerdictGreen {
				rep, _ := out["osc_report"].(string)
				summary += " | OSC " + v.String() + ": " + firstLine(rep)
			}
			logger("policy: " + r.URL.Path + " " + summary)
			// fallback-режим: ndm-привязка не маршрутизирует (Proxy0 мёртв) —
			// синхронизируем iptables-правила под живую таблицу hotspot
			if d.proxyUnavailable() {
				d.fallbackApply(logger)
			}
			json.NewEncoder(w).Encode(out)
		}
	}
	withBody := func(fn func(target, pol string) (map[string]any, error)) func(r *http.Request) (map[string]any, error) {
		return func(r *http.Request) (map[string]any, error) {
			var in struct {
				Target string `json:"target"`
				Policy string `json:"policy"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				return nil, userErrf("ожидаю JSON {\"target\":..., \"policy\":\"VPN|NO-VPN|none\"}: %v", err)
			}
			return fn(in.Target, in.Policy)
		}
	}

	mux.HandleFunc("/api/v1/policy/list", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.policyList()
		if err != nil {
			writeErr(w, err, http.StatusInternalServerError) // ndmc down = 500, не пустая таблица (wave-1 C1)
			return
		}
		json.NewEncoder(w).Encode(out)
	})
	// read-only снапшот дрейфа (area-6, Т-1Б): сырые снимки live/baseline/
	// rejected для клиентской классификации — см. policy_drift.go.
	mux.HandleFunc("/api/v1/policy/drift", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.policyDriftSnapshot()
		if err != nil {
			writeErr(w, err, http.StatusInternalServerError) // ndmc down = 500, не пустой снимок (wave-1 C1)
			return
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/api/v1/policy/segments", func(w http.ResponseWriter, r *http.Request) {
		tbl, err := d.hotspotTable()
		if err != nil {
			writeErr(w, err, http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"segments": segmentViews(tbl)})
	})
	mux.HandleFunc("/api/v1/policy/set-device", mutate(withBody(d.policySetDevice)))
	mux.HandleFunc("/api/v1/policy/set-segment", mutate(withBody(d.policySetSegment)))
	mux.HandleFunc("/api/v1/policy/all-vpn", mutate(func(r *http.Request) (map[string]any, error) {
		return d.policyAllVPN()
	}))
	mux.HandleFunc("/api/v1/policy/all-direct", mutate(func(r *http.Request) (map[string]any, error) {
		return d.policyAllDirect()
	}))
}
