// Declarative hotspot policies (1.8.0): секция policies в kgate.yaml
// применяется стадией Policies() ПОСЛЕ ndm-стадии (там ndm-commands.sh
// создаёт политики VPN/NO-VPN) и снимается destroy'ом ДО удаления политик
// (ndm отказывается удалять `no ip policy`, пока остаются привязки).
//
// Правила (живьём проверено, нарушения = инцидент):
//   - ключи policies.segments — ndm-имена интерфейсов РОВНО как в
//     running-config (`policy Home VPN`), НЕ description («WLAN»): резолв
//     описаний kgate не используется (bug 3de63d9e — show отдаёт description,
//     ndm-имя резолвится в пустоту); применяется напрямую;
//   - источник истины по привязкам — running-config (`show ip hotspot` на
//     KeeneticOS 4.x рендерит policy: пустым), тот же, что у демона;
//   - идемпотентность: привязка, уже совпадающая с декларацией, НЕ порождает
//     ndmc-записи (no-op при повторном apply — flash не изнашивается).
package deploy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// policyVerb — один ndmc-верб дельты с человеческой подписью для консоли.
type policyVerb struct {
	label string
	cmd   string
}

// segment-привязки парсятся в internal/policy.ParseSegmentBindings — тот же
// regex, что у демона (kgate-001: единый источник истины по `policy <seg>
// <VPN|NO-VPN>` линиям running-config); ANSI/CRLF strip встроен туда.

// VERBAL-FAIL: живой ndmc в tty возвращает rc=0 даже на invalid-вербах —
// отказ виден ТОЛЬКО вербально (truth table 08.11: "no such command" —
// error[7405600], argument parse error — error[7405602], плюс "system
// failed"). Применяется к выводу каждого верба apply-цикла.

// policyObjectRE — наличие объекта политики в `show ip policy`
// (табличный формат KeeneticOS 4.x: `policy, name = VPN, description = ...`).
// Альтернативы name:/policy <name> — совместимость со старыми рендерами.
var policyObjectRE = func(name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	return regexp.MustCompile(`(?m)(^|[ \t])policy,[ \t]*name[ \t]*=[ \t]*` + q + `([ \t]?,|$)|(^|[ \t])name:[ \t]*` + q + `([ \t]|$)|(^|[ \t])policy[ \t]+` + q + `([ \t]|$)`)
}

// segmentBindings парсит running-config в map(ndm-имя → политика) —
// делегат policy.ParseSegmentBindings (kgate-001: единый парсер).
func segmentBindings(runCfg string) map[string]string {
	return policy.ParseSegmentBindings(runCfg)
}

// createRecipe — вербы полного создания ndm-политики (зеркало
// ndm-commands.sh: описание для дропдауна веб-морды + permit/no permit
// рецепт policy-v2: туннель = permit Proxy0, эскейп = permit ISP).
func createRecipe(name string) []policyVerb {
	switch name {
	case policy.PolicyVPN:
		return []policyVerb{
			{"создание политики VPN", "ip policy VPN"},
			{"описание политики VPN", `ip policy VPN description "Туннель - весь трафик идет через VPN"`},
			{"permit Proxy0 (VPN)", "ip policy VPN permit global Proxy0"},
			{"no permit ISP (VPN)", "ip policy VPN no permit global ISP"},
		}
	case policy.PolicyNoVPN:
		return []policyVerb{
			{"создание политики NO-VPN", "ip policy NO-VPN"},
			{"описание политики NO-VPN", `ip policy NO-VPN description "Напрямую - весь трафик идет через провайдера, минуя VPN"`},
			{"permit ISP (NO-VPN)", "ip policy NO-VPN permit global ISP"},
			{"no permit Proxy0 (NO-VPN)", "ip policy NO-VPN no permit global Proxy0"},
		}
	}
	return nil
}

// PolicyPlan возвращает дельту: только те ndmc-вербы, которых не хватает для
// схождения живого состояния с декларацией. Сегменты обходятся по
// отсортированным ключам — план детерминирован (одинаковый конфиг = одинаковый
// план, тестируемость и честный diff в логе). Уже совпадающие привязки и
// существующие политики вербов не порождают.
func PolicyPlan(runCfg, ipPolicy string, want model.Policies) []policyVerb {
	var plan []policyVerb
	// 1. гарантия существования политик VPN/NO-VPN (штатно их создаёт
	// ndm-commands.sh ndm-стадии; рецепты здесь — IaC-страховка)
	for _, name := range []string{policy.PolicyVPN, policy.PolicyNoVPN} {
		if !policyObjectRE(name).MatchString(ipPolicy) {
			plan = append(plan, createRecipe(name)...)
		}
	}
	// 2. сегментные привязки (детерминированный порядок)
	segs := make([]string, 0, len(want.Segments))
	for seg := range want.Segments {
		segs = append(segs, seg)
	}
	sort.Strings(segs)
	current := segmentBindings(runCfg)
	for _, seg := range segs {
		pol := want.Segments[seg]
		if current[seg] == pol {
			continue // уже сходится — ndmc-записи не будет
		}
		// "none" — CLI/API-сентинел Снятия привязки, НЕ ndm-политика: верб —
		// префикс no-форма (каскад P2: `ip hotspot policy Home none` — ndm
		// parse error; форма зеркалит policy.BindSegmentCmd демона).
		bind := pol
		if bind == policy.PolicyNone {
			bind = ""
		}
		cmd, err := policy.BindSegmentCmd(seg, bind)
		if err != nil {
			continue // валидация токена — не должен срабатывать на конфиге, прошедшем Validate; невалидный сегмент в план не попадает
		}
		plan = append(plan, policyVerb{
			label: fmt.Sprintf("сегмент %s → %s", seg, pol),
			cmd:   cmd,
		})
	}
	// 3. device-привязки (ParseHotspotBindings нормализует MAC в lower)
	bindings := policy.ParseHotspotBindings(runCfg)
	for _, d := range want.Devices {
		mac := strings.ToLower(strings.TrimSpace(d.MAC))
		if bindings[mac] == d.Policy {
			continue
		}
		// "none" → no-форма (см. сегментные привязки выше, каскад P2)
		bind := d.Policy
		if bind == policy.PolicyNone {
			bind = ""
		}
		cmd, err := policy.BindDeviceCmd(mac, bind)
		if err != nil {
			continue // невалидный MAC в план не попадает (Validate конфига его уже отфильтровал)
		}
		plan = append(plan, policyVerb{
			label: fmt.Sprintf("устройство %s → %s", mac, d.Policy),
			cmd:   cmd,
		})
	}
	return plan
}

// showSeparator — маркер разделения двух show-выводов за один ssh-заход
// (дельта считается в Go: та же функция, что покрыта тестами).
const showSeparator = "=== kgate-show-split ==="

// splitShows режет вывод `rc; sep; pol` на running-config и show ip policy.
func splitShows(out string) (runCfg, ipPolicy string, err error) {
	// ANSI-муусор: ndmc рендерит \x1b[K-префиксы на строках — без strip оба
	// парсера слепы и план считает ВСЁ расходящимся (пере-apply + лишний save).
	out = policy.StripANSI(out)
	i := strings.Index(out, showSeparator)
	if i < 0 {
		return "", "", fmt.Errorf("вывод ssh без маркера %q — транспорт или ndmc сломаны", showSeparator)
	}
	return out[:i], out[i+len(showSeparator):], nil
}

// Policies — декларативная стадия: считает дельту по живому состоянию и
// исполняет ТОЛЬКО недостающие вербы, затем один save (если было что писать).
func (r *Runner) Policies() {
	fmt.Println("→ deploy: hotspot policies (declarative)")
	if err := r.c.Policies.Validate(); err != nil {
		r.fatal("конфиг policies: " + err.Error())
	}
	if len(r.c.Policies.Segments) == 0 && len(r.c.Policies.Devices) == 0 {
		fmt.Printf("  %s секция policies пуста — hotspot-привязки не декларированы (fail-safe прямой дефолт сохранён)\n", r.mark(true))
		return
	}
	if r.dry {
		fmt.Printf("  %s policies (dry-run: %d сегментных и %d device-привязок декларировано — план не считается, роутер не трогается)\n",
			r.mark(true), len(r.c.Policies.Segments), len(r.c.Policies.Devices))
		return
	}
	// чтение живого состояния через общий ретрай-хелпер (readState): 3 попытки,
	// бэкофф 2s/4s, пустой вывод = провал попытки (полевой кейс 2026-11-12).
	runCfg, ipPolicy := "", ""
	if out, ok := r.readState(`ndmc -c "show running-config"; printf '%s\n' "` + showSeparator + `"; ndmc -c "show ip policy"`); ok {
		var err error
		runCfg, ipPolicy, err = splitShows(out)
		if err != nil {
			runCfg, ipPolicy = "", ""
		}
	}
	if runCfg == "" && ipPolicy == "" {
		r.failures++
		fmt.Printf("  %s чтение живого состояния (show running-config / show ip policy): не удалось за 2 попытки — транспорт или ndmc перегружены\n", r.mark(false))
		return
	}
	plan := PolicyPlan(runCfg, ipPolicy, r.c.Policies)
	if len(plan) == 0 {
		fmt.Printf("  %s состояние сходится — ndmc-записей не было (no-op, flash не тронут)\n", r.mark(true))
		return
	}
	applied := 0
	for _, v := range plan {
		out, err := r.ssh.run(`ndmc -c '` + v.cmd + `'`)
		if err != nil || ndmcVerbFailed(out) {
			r.failures++
			fmt.Printf("  %s %s: верб отклонён ndm (rc/verbal): %v %q\n", r.mark(false), v.label, err, strings.TrimSpace(out))
			continue
		}
		applied++
		fmt.Printf("  %s %s\n", r.mark(true), v.label)
	}
	if applied == 0 {
		return // все вербы провалились — save бессмысленен
	}
	if out, err := r.ssh.run(`ndmc -c "system configuration save"`); err != nil || ndmcSaveFailed(out) {
		r.failures++
		fmt.Printf("  %s system configuration save — привязки НЕ зафиксированы (воскреснут при ребуте)\n", r.mark(false))
	}
}

// ndmcVerbFailed — вербальная поверхность отказа: ndmc в tty отдаёт rc=0
// даже на invalid-вербах, ошибка видна только текстом (error[...], "system
// failed", "no such command"). Тот же паттерн, что ndmcSaveFailed.
func ndmcVerbFailed(out string) bool {
	o := strings.ToLower(out)
	return strings.Contains(o, "error[") || strings.Contains(o, "system failed") || strings.Contains(o, "no such command")
}

// ndmcSaveFailed — ndmc-сбой может прийти и вербальной поверхностью
// ("system failed"), не только exit-кодом ssh (та же гигиена, что у демона).
func ndmcSaveFailed(out string) bool {
	o := strings.ToLower(out)
	return strings.Contains(o, "system failed") || strings.Contains(o, "error")
}

// policiesUnbindScript рендерит destroy-скрипт: снимает РОВНО декларированные
// привязки (`no policy` верб безопасен и на несуществующей привязке), чтобы
// удаление политик не блокировалось и re-apply после destroy восстанавливал
// заявленное состояние с нуля.
func policiesUnbindScript(p model.Policies) string {
	var b strings.Builder
	segs := make([]string, 0, len(p.Segments))
	for seg := range p.Segments {
		segs = append(segs, seg)
	}
	sort.Strings(segs)
	for _, seg := range segs {
		fmt.Fprintf(&b, "ndmc -c \"no ip hotspot policy %s\"\n", seg) // truth table 08.11: prefix no-form, значение в no-вербе = parse error
	}
	for _, d := range p.Devices {
		fmt.Fprintf(&b, "ndmc -c \"no ip hotspot host %s policy\"\n", strings.ToLower(strings.TrimSpace(d.MAC)))
	}
	b.WriteString("echo \"declarative bindings unbound\"\n")
	return b.String()
}

// policiesDeclared — есть ли хоть одна декларативная привязка.
func policiesDeclared(p model.Policies) bool {
	return len(p.Segments) > 0 || len(p.Devices) > 0
}
