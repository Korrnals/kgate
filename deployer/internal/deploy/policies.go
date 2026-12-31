// Declarative hotspot policies (1.8.0 → policy-drift-diff): секция policies
// в kgate.yaml применяется стадией Policies() ПОСЛЕ ndm-стадии (там
// ndm-commands.sh создаёт политики VPN/NO-VPN) и снимается destroy'ом ДО
// удаления политик (ndm отказывается удалять `no ip policy`, пока остаются
// привязки).
//
// Правила (живьём проверено, нарушения = инцидент):
//   - ключи policies.segments — ndm-имена интерфейсов РОВНО как в
//     running-config (`policy Home VPN`), НЕ description («WLAN»): резолв
//     описаний kgate не используется (bug 3de63d9e — show отдаёт description,
//     ndm-имя резолвится в пустоту); применяется напрямую;
//   - источник истины по привязкам — running-config (`show ip hotspot` на
//     KeeneticOS 4.x рендерит policy: пустым), тот же, что у демона;
//   - дрейф (спека policy-drift-diff): три снимка per-ключ (D декларация,
//     B baseline /opt/etc/kgate/policy-baseline.json, L live) классифицируются
//     ЧИСТОЙ функцией internal/bindings.Classify; декларационные дельты (C1)
//     применяются тихо, живое состояние, написанное НЕ kgate (U1/U2/U3/U4)
//     или отклонённое ndm (K1), — только по явному решению оператора
//     (дифф-таблица + [k/r/a]; НИКОГДА не перезаписывать молча);
//   - baseline записывается ТОЛЬКО после успешного apply (пост-чтение
//     running-config) и только при изменении содержимого (flash-износ);
//   - идемпотентность: привязка, уже совпадающая с декларацией (C0), не
//     порождает ndmc-записей (no-op при повторном apply).
package deploy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// policyVerb — один ndmc-верб дельты с человеческой подписью для консоли.
type policyVerb struct {
	label string
	cmd   string
	// key — ключ привязки для записи отказов в deploy.result (класс K1 на
	// следующем прогоне); "" у рецептов создания политик — их отказ в K1 не
	// пишется (политики — IaC-страховка, не привязка).
	key bindings.Key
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

// createRecipe — вербы полного создания ndm-политики (зеркало
// ndm-commands.sh: описание для дропдауна веб-морды + permit/no permit
// рецепт policy-v2: туннель = permit Proxy0, эскейп = permit ISP).
func createRecipe(name string) []policyVerb {
	switch name {
	case policy.PolicyVPN:
		return []policyVerb{
			{"создание политики VPN", "ip policy VPN", ""},
			{"описание политики VPN", `ip policy VPN description "Туннель - весь трафик идет через VPN"`, ""},
			{"permit Proxy0 (VPN)", "ip policy VPN permit global Proxy0", ""},
			{"no permit ISP (VPN)", "ip policy VPN no permit global ISP", ""},
		}
	case policy.PolicyNoVPN:
		return []policyVerb{
			{"создание политики NO-VPN", "ip policy NO-VPN", ""},
			{"описание политики NO-VPN", `ip policy NO-VPN description "Напрямую - весь трафик идет через провайдера, минуя VPN"`, ""},
			{"permit ISP (NO-VPN)", "ip policy NO-VPN permit global ISP", ""},
			{"no permit Proxy0 (NO-VPN)", "ip policy NO-VPN no permit global Proxy0", ""},
		}
	}
	return nil
}

// bindVerb — ndm-верб привязки ключа к значению декларации: Ø (и "none")
// → no-форма снятия БЕЗ значения (полевой контракт truth table 08.11:
// значение в no-вербе = argument parse error[7405602]; формы зеркалят
// policy.BindDeviceCmd/BindSegmentCmd демона).
func bindVerb(k bindings.Key, target string) (policyVerb, error) {
	if k.IsDevice() {
		cmd, err := policy.BindDeviceCmd(k.Raw(), target)
		if err != nil {
			return policyVerb{}, err
		}
		return policyVerb{key: k, label: fmt.Sprintf("устройство %s → %s", k.Raw(), displayPolicy(target)), cmd: cmd}, nil
	}
	cmd, err := policy.BindSegmentCmd(k.Raw(), target)
	if err != nil {
		return policyVerb{}, err
	}
	return policyVerb{key: k, label: fmt.Sprintf("сегмент %s → %s", k.Raw(), displayPolicy(target)), cmd: cmd}, nil
}

// displayPolicy — значение для подписи верба: Ø = «нет привязки».
func displayPolicy(v string) string {
	if v == "" {
		return "нет привязки"
	}
	return v
}

// buildPolicyPlan — вербы плана: рецепты существования политик (штатно их
// создаёт ndm-commands.sh ndm-стадии; рецепты здесь — IaC-страховка) +
// C1-строки ПЕРЕСЧИТАННОЙ классификации (декларационная дельта, тихий apply).
// U/K/UB-строки сюда не попадают: их решает оператор, revert-решения
// добавляются в план отдельным хвостом стадии (см. Policies). warn — колбэк
// консольного предупреждения (nil-безопасно для чистых тестов): ошибка
// построения C1-верба не может пройти молча (ревью P2-1) — декларационная
// строка, исчезнувшая без следа, выглядела бы как применённая.
func buildPolicyPlan(rows []bindings.Row, ipPolicy string, warn func(string)) []policyVerb {
	var plan []policyVerb
	for _, name := range []string{policy.PolicyVPN, policy.PolicyNoVPN} {
		if !policyObjectRE(name).MatchString(ipPolicy) {
			plan = append(plan, createRecipe(name)...)
		}
	}
	for _, row := range rows {
		if row.Class != bindings.ClassC1 {
			continue
		}
		v, err := bindVerb(row.Key, bindings.NormalizePolicy(row.D))
		if err != nil {
			// валидация токена верба: декларация прошла Policies.Validate —
			// сюда не доходим; битый токен в план не тащим (fail-safe против
			// мусора в ndmc-командах), но факт пропуска — громкий
			if warn != nil {
				warn(fmt.Sprintf("декларационная дельта %s %s: верб не построен: %v — строка пропущена", row.Key.Type(), row.Key.Raw(), err))
			}
			continue
		}
		plan = append(plan, v)
	}
	sortPolicyPlan(plan)
	return plan
}

// sortPolicyPlan — детерминизм плана: рецепты первыми, привязки по ключу
// (одинаковый конфиг = одинаковый план, честный diff в логе).
func sortPolicyPlan(plan []policyVerb) {
	sort.SliceStable(plan, func(i, j int) bool {
		ri, rj := plan[i].key == "", plan[j].key == ""
		if ri != rj {
			return ri
		}
		if ri && rj {
			return false
		}
		return plan[i].key < plan[j].key
	})
}

// revertFailure — revert-решение, для которого верб не построился (токен вне
// ndm-валидации): стадия превращает его в failures + WARN + deploy.result,
// чтобы явное решение оператора не исчезало молча (ревью P2-1).
type revertFailure struct {
	Key    bindings.Key
	Reason string
}

// revertPlan — вербы revert-решений + список отказов построения (в
// детерминированном порядке ключей). Валидацию декларация прошла, поэтому в
// проде список отказов пуст — ветка покрывает мусор из-под чужих рук.
func revertPlan(drift []bindings.Row, decisions map[bindings.Key]policyDecision) ([]policyVerb, []revertFailure) {
	var plan []policyVerb
	var failed []revertFailure
	for _, row := range drift {
		if decisions[row.Key] != decisionRevert {
			continue
		}
		v, err := bindVerb(row.Key, bindings.NormalizePolicy(row.D))
		if err != nil {
			failed = append(failed, revertFailure{Key: row.Key, Reason: fmt.Sprintf("верб не построен: %v", err)})
			continue
		}
		// реставрация U4 (автоматический дефолт v1.19.2 D3 или явный revert):
		// ключ возвращает запись, которую снес НЕ kgate — громкая подпись в
		// строке применения (разрешение дефолта — resolveDrift). K7-B,
		// доктрина владельца (e3cf2421): значение реставрации — device-явная
		// декларация (первая нога цепочки восстановления device-явная →
		// сегментная → дефолтная); снос ПО ВОЛЕ владельца (policy set none)
		// сюда не доходит — после set+adopt декларация несёт none и строка
		// U4 не образуется вовсе.
		if row.Class == bindings.ClassU4 {
			v.label += " — восстановлено: снесено не владельцем (device-явная декларация; цепочка восстановления: явная → сегментная → дефолтная)"
		}
		plan = append(plan, v)
	}
	sort.SliceStable(failed, func(i, j int) bool { return failed[i].Key < failed[j].Key })
	return plan, failed
}

// Разделители секций одного ssh-захода чтения состояния (дельта считается
// в Go: та же функция, что покрыта тестами). Маркеры гарантируют непустой
// вывод для ретрая readState даже когда baseline/deploy.result отсутствуют.
const (
	showSeparator     = "=== kgate-show-split ==="
	baselineSeparator = "=== kgate-baseline-split ==="
	resultSeparator   = "=== kgate-deployresult-split ==="
)

// baselinePath / resultPath — файлы на роутере (спека policy-drift-diff):
// baseline — «что kgate сам записал», deploy.result — отказы ndm последнего
// деплоя (класс K1).
const (
	// baselinePath — единая константа с писателем демона (v1.19.2 D1):
	// разъезд пути = два несходящихся baseline, хуже отсутствия файла.
	// resultPath — та же дисциплина для читателей deploy.result
	// (bindings.DeployResultPath): путь вынесен в bindings для read-only
	// снапшота дрейфа демона (area-6), alias сохранён для policyStateScript.
	baselinePath = bindings.BaselinePath
	resultPath   = bindings.DeployResultPath
)

// policyStateScript — один заход: running-config, show ip policy, baseline,
// deploy.result. Отсутствующие файлы — легитимное состояние (первый деплой;
// opkg-деплой baseline/deploy.result не писал), поэтому каждый cat под
// `|| true` (идиома чтения baseline, policies.go save-путь): rc=1 busybox cat
// на отсутствующем файле не должен ронять весь `;`-заход — полевой кейс
// 19.12 (Ultra): обоих файлов нет, цепочка отдавала rc=1, ssh-Run возвращал
// ошибку и readStateRetrying ВЫБРАСЫВАЛ корректный вывод (все маркеры были!)
// и ретраил впустую 3× → «не удалось за 3 попытки». Guard именно на каждый
// cat, не хвостовой `true`: rc цепочки = rc последнего стейтмента, и
// маскировать обязан только «файла нет» (пустая секция — штатный случай для
// splitPolicyState), а провалы ndmc-чтений остаются fail-loud.
func policyStateScript() string {
	return `ndmc -c "show running-config"; printf '%s\n' "` + showSeparator + `"; ndmc -c "show ip policy"; printf '%s\n' "` + baselineSeparator + `"; cat ` + baselinePath + ` 2>/dev/null || true; printf '%s\n' "` + resultSeparator + `"; cat ` + resultPath + ` 2>/dev/null || true`
}

// splitPolicyState режет вывод на четыре секции. ANSI-мусор вычищается
// первым: ndmc рендерит \x1b[K-префиксы на строках — без strip оба парсера
// слепы и план считает ВСЁ расходящимся (пере-apply + лишний save).
func splitPolicyState(out string) (runCfg, ipPolicy, baselineRaw, resultRaw string, err error) {
	out = policy.StripANSI(out)
	i1 := strings.Index(out, showSeparator)
	i2 := strings.Index(out, baselineSeparator)
	i3 := strings.Index(out, resultSeparator)
	if i1 < 0 || i2 < 0 || i3 < 0 || !(i1 < i2 && i2 < i3) {
		return "", "", "", "", fmt.Errorf("вывод ssh без маркеров секций %q/%q/%q — транспорт или ndmc сломаны", showSeparator, baselineSeparator, resultSeparator)
	}
	// JSON-секции тримятся: отсутствующий файл даёт ПУСТУЮ секцию (между
	// маркерами только \n) — это «файла нет», а не битый JSON
	return out[:i1],
		strings.TrimSpace(out[i1+len(showSeparator) : i2]),
		strings.TrimSpace(out[i2+len(baselineSeparator) : i3]),
		strings.TrimSpace(out[i3+len(resultSeparator):]),
		nil
}

// readPolicyState — чтение живого состояния + baseline + deploy.result через
// общий ретрай-хелпер (readState): 3 попытки, бэкофф 2s/4s, пустой вывод =
// провал попытки (полевой кейс 2026-11-12).
func (r *Runner) readPolicyState() (rc, ipPolicy, baselineRaw, resultRaw string, ok bool) {
	out, good := r.readState(policyStateScript())
	if !good {
		return "", "", "", "", false
	}
	rc, ipPolicy, baselineRaw, resultRaw, err := splitPolicyState(out)
	if err != nil {
		return "", "", "", "", false
	}
	return rc, ipPolicy, baselineRaw, resultRaw, true
}

// Policies — декларативная стадия с классификацией дрейфа: читает live +
// baseline + deploy.result, классифицирует (bindings.DeclaredSnapshot /
// bindings.LiveSnapshot), дрейф-строки решает оператор ДО ndmc-вербов,
// исполняет план (декларационные дельты + revert-решения), один save, запись
// baseline (успешный apply) и deploy.result (вердикт этого прогона).
func (r *Runner) Policies() {
	fmt.Println("→ deploy: hotspot policies (declarative, drift-aware)")
	// v1.19.2 D1 (mergeRouterPolicies, по образцу ru_exit-merge): локальный
	// конфиг без секции policies принимает роутерный источник истины —
	// иначе стадия не увидела бы утилитных привязок вовсе, и их снос не
	// доехал бы до дрейф-таблицы (D=Ø → строки нет → нечего реставрировать).
	r.mergeRouterPolicies(&r.c.Policies)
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
	rc, ipPolicy, baselineRaw, resultRaw := "", "", "", ""
	if rc, ipPolicy, baselineRaw, resultRaw, _ = r.readPolicyState(); rc == "" && ipPolicy == "" {
		r.failures++
		fmt.Printf("  %s чтение живого состояния (running-config, baseline, deploy.result): не удалось за 3 попытки (2 ретрая, бэкофф 2s/4s) — транспорт или ndmc перегружены\n", r.mark(false))
		return
	}

	baseline, baselineErr := bindings.ParseBaseline([]byte(baselineRaw))
	baselineKnown := baselineErr == nil && strings.TrimSpace(baselineRaw) != ""
	if !baselineKnown {
		reason := "файл отсутствует (первый деплой?)"
		if baselineErr != nil {
			reason = baselineErr.Error()
		}
		fmt.Printf("  %s baseline (%s) неизвестен: %s — по расходящимся строкам решения = keep по умолчанию\n", r.warnMark(), baselinePath, reason)
	}
	prevResult, resultErr := bindings.ParseDeployResult([]byte(resultRaw))
	if resultErr != nil {
		fmt.Printf("  %s deploy.result (%s) не читается: %v — класс K1 не учитывается в этом прогоне\n", r.warnMark(), resultPath, resultErr)
	}

	// 1. классификация дрейфа и решения оператора ДО ndmc-вербов
	live := bindings.LiveSnapshot(rc)
	rows := bindings.Classify(bindings.Snapshots{
		D: bindings.DeclaredSnapshot(r.c.Policies),
		B: baseline.Snapshot(),
		L: live,
		// битый baseline = «B неизвестен» (спека): не выдумывать B
		BaselineKnown: baselineKnown,
	}, prevResult.Rejected)
	drift := bindings.DecisionRows(rows)
	decisions := map[bindings.Key]policyDecision{}
	adoptUpdates := map[bindings.Key]string{}
	if len(drift) > 0 {
		printDriftTable(drift)
		// E3-A (волна E, поле 28.12): отличаем «baseline отсутствует/бит»
		// от «живое пусто сразу после purge» по post-purge маркеру. Читаем
		// ТОЛЬКО при неизвестном baseline: известный baseline сам различает
		// руки и снос (U1/U4), маркер при нём — наследие прерванного
		// цикла, трогать дефолт не должен. Read-once: маркер снят по
		// успешному исходу стадии (новые отказы — маркер жив: следующий
		// прогон обязан enforce-ить дальше; TTL гасит осиротевший).
		if !baselineKnown && r.readPurgeMarker() {
			r.purgeFresh = true
			markerBefore := r.failures
			defer func() {
				if r.purgeFresh && r.failures == markerBefore {
					r.deletePurgeMarker()
				}
				r.purgeFresh = false
			}()
		}
		decisions = r.resolveDrift(drift)
		updates, err := r.applyAdoptions(drift, decisions, live)
		if err != nil {
			r.failures++
			fmt.Printf("  %s adopt не удался: %v — стадия остановлена (полусысновлённой декларации не будет)\n", r.mark(false), err)
			return
		}
		adoptUpdates = updates
		// v1.19.8 H8 (И3): итог решений по devic-строкам с живой NO-VPN
		// синхронизируется с ru_exit.exit_devices — deployed-расхождение
		// класса core-51 не переживает deploy (loud, см. policies_drift.go).
		r.syncExitDevicesAfterDrift(drift, decisions, live)
	}

	// 2. пересчёт плана в том же прогоне: ин-мемори декларация уже с
	// adopt-правками (adopt-строки стали C0), C1-строки — тихая
	// декларационная дельта; revert-решения добавляются хвостом (их класс
	// остаётся U — декларацию оператор не менял)
	before := r.failures
	rejectedNow := bindings.NewDeployResult()
	rows2 := bindings.Classify(bindings.Snapshots{
		D:             bindings.DeclaredSnapshot(r.c.Policies),
		B:             baseline.Snapshot(),
		L:             live,
		BaselineKnown: baselineKnown,
	}, prevResult.Rejected)
	plan := buildPolicyPlan(rows2, ipPolicy, func(msg string) {
		fmt.Printf("  %s %s\n", r.warnMark(), msg)
	})
	revVerbs, revFailed := revertPlan(drift, decisions)
	for _, f := range revFailed {
		// P2-1: явное решение оператора не исчезает молча — отказ построения
		// верба = провал стадии + запись в deploy.result (ключ следующий
		// прогон покажет с причиной, а не потеряет)
		r.failures++
		fmt.Printf("  %s revert %s %s: %s\n", r.mark(false), f.Key.Type(), f.Key.Raw(), f.Reason)
		rejectedNow.Rejected[f.Key] = f.Reason
	}
	plan = append(plan, revVerbs...)
	sortPolicyPlan(plan)

	// 3. apply-цикл: только вербы плана, отказы — в deploy.result (K1)
	if len(plan) == 0 {
		switch {
		case len(adoptUpdates) > 0:
			// adopt без вербов: живое не менялось — пост-чтение не нужно,
			// B' = baseline с adopt-обновлениями (Ø усыновления U4 удаляет ключ)
			b2 := baselineCopy(baseline, baselineKnown)
			for k, v := range adoptUpdates {
				b2.Set(k, v)
			}
			r.writeBaselineIfChanged(b2, baselineRaw)
		case r.failures > before:
			// revert-вербы не построились — отказ уже отрапорчен ✗; молчаливый
			// [OK]-итог недопустим
		case len(drift) > 0:
			fmt.Printf("  %s дрейф сохранён по решениям оператора (keep) — живое состояние не тронуто\n", r.mark(true))
		default:
			fmt.Printf("  %s состояние сходится — ndmc-записей не было (no-op, flash не тронут)\n", r.mark(true))
		}
		r.writeDeployResult(rejectedNow, prevResult, resultRaw, resultErr != nil)
		return
	}

	applied := 0
	for _, v := range plan {
		out, err := r.ssh.run(`ndmc -c '` + v.cmd + `'`)
		if err != nil || ndmcVerbFailed(out) {
			r.failures++
			fmt.Printf("  %s %s: верб отклонён ndm (rc/verbal): %v %q\n", r.mark(false), v.label, err, strings.TrimSpace(out))
			if v.key != "" {
				rejectedNow.Rejected[v.key] = trimVerbReason(out, err)
			}
			continue
		}
		applied++
		fmt.Printf("  %s %s\n", r.mark(true), v.label)
	}
	if applied > 0 {
		if out, err := r.ssh.run(`ndmc -c "system configuration save"`); err != nil || ndmcSaveFailed(out) {
			r.failures++
			fmt.Printf("  %s system configuration save — привязки НЕ зафиксированы (воскреснут при ребуте)\n", r.mark(false))
		}
	}
	// 4. baseline — ТОЛЬКО после успешного apply (спека): пост-чтение
	// running-config как источник B', запись при изменении (flash-износ).
	// Частичный отказ (failures вырос) — baseline не пишем: успешно
	// применённые ключи перепроверятся следующим деплоем (сходятся с
	// декларацией = C0), отказавшие попадут в K1.
	if r.failures != before {
		fmt.Printf("  %s применение с отказами — baseline не записан (успешные ключи перепроверятся следующим деплоем)\n", r.warnMark())
	} else if applied > 0 {
		// bare readState — остаточный класс (микро-раунд-7 перечисляет все
		// такие места в dnshosts.go, блок контент-гварда). Известный дефект
		// poisoned-baseline (кандидат гварда следующего состава): клин на
		// ЭТОМ пост-чтении → LiveSnapshot пуст → nextBaseline пишет
		// «absent»-состояние в baseline → writeBaselineIfChanged персистит
		// отравленный baseline → следующий деплой тихо ревертирует ручное
		// состояние. (Барьер миграции: стадия выше уже на readStateValidated,
		// но ЭТО чтение — отдельный заход, вне дельты раунда.)
		post, ok := r.readState(`ndmc -c "show running-config"`)
		if !ok {
			fmt.Printf("  %s пост-чтение running-config не удалось — baseline не записан (следующий деплой перепроверит дрейф)\n", r.warnMark())
		} else {
			// P1-1: keep-решения ЭТОГО прогона исключаются из свипа — иначе свип
			// записал бы ручное состояние как «kgate-запись», и следующий деплой
			// классифицировал бы его C1 и МОЛЧА ревертировал (решение keep
			// испарилось бы без таблицы и вопроса). Прежнее baseline-значение
			// сохраняется: U1 остаётся U1, U4 остаётся U4.
			keepKeys := map[bindings.Key]bool{}
			for _, row := range drift {
				if decisions[row.Key] == decisionKeep {
					keepKeys[row.Key] = true
				}
			}
			b2 := nextBaseline(baselineCopy(baseline, baselineKnown),
				bindings.DeclaredSnapshot(r.c.Policies),
				bindings.LiveSnapshot(policy.StripANSI(post)),
				keepKeys)
			r.writeBaselineIfChanged(b2, baselineRaw)
		}
	}
	r.writeDeployResult(rejectedNow, prevResult, resultRaw, resultErr != nil)
}

// baselineCopy — стартовое B' = известный baseline (иначе пустой: битый
// baseline не наследуется — «B неизвестен» означает писать с нуля).
func baselineCopy(b bindings.Baseline, known bool) bindings.Baseline {
	out := bindings.NewBaseline()
	if !known {
		return out
	}
	for mac, pol := range b.Devices {
		out.Devices[mac] = pol
	}
	for seg, pol := range b.Segments {
		out.Segments[seg] = pol
	}
	return out
}

// nextBaseline — B' после успешного apply: по управляемым ключам
// (декларация ∪ прежний baseline) берётся ФАКТИЧЕСКОЕ состояние пост-чтения
// (ndm мог «принять» верб с отклонением — baseline отражает реальность, а
// не намерение; расхождение следующий деплой перепримет как C1 тихо).
// keep — ключи keep-решений ЭТОГО прогона (P1-1): они исключаются из свипа,
// прежнее baseline-значение сохраняется (для отсутствующих в baseline —
// сохраняется отсутствие): иначе ручное состояние, сохранённое решением
// оператора, записалось бы как kgate-запись и следующий деплой молча
// ревертировал бы его как C1 (U1 → C1-тихий верб без таблицы и вопроса;
// U4 → C1-тихий apply).
func nextBaseline(b bindings.Baseline, decl, postLive bindings.Snapshot, keep map[bindings.Key]bool) bindings.Baseline {
	managed := map[bindings.Key]bool{}
	for k := range decl {
		managed[k] = true
	}
	for k := range b.Snapshot() {
		managed[k] = true
	}
	for k := range managed {
		if keep[k] {
			continue
		}
		b.Set(k, postLive[k])
	}
	return b
}

// writeBaselineIfChanged — запись baseline только при изменении содержимого
// (flash-износ: Keenetic пишет в один NAND; идемпотентный повторный деплой
// файла не трогает).
func (r *Runner) writeBaselineIfChanged(b bindings.Baseline, oldRaw string) {
	data, err := b.JSON()
	if err != nil {
		r.failures++
		fmt.Printf("  %s рендер baseline: %v — baseline не записан\n", r.mark(false), err)
		return
	}
	if strings.TrimSpace(oldRaw) == strings.TrimSpace(string(data)) {
		fmt.Printf("  %s baseline без изменений (flash не тронут)\n", r.mark(true))
		return
	}
	r.upload(data, `mkdir -p /opt/etc/kgate && cat > `+baselinePath, "запись policy-baseline.json (что kgate само записало)")
}

// writeDeployResult — вердикт ЭТОГО прогона («deploy.result последнего
// деплоя»): отказы перезаписываются, прошлые протухают; запись только при
// изменении содержимого (flash-износ). Файл не создаётся на чистом роутере
// без отказов (нечего фиксировать); битый прошлый файл форсирует запись
// (иначе битость жила бы вечно).
func (r *Runner) writeDeployResult(dr bindings.DeployResult, prev bindings.DeployResult, oldRaw string, prevCorrupt bool) {
	data, err := dr.JSON()
	if err != nil {
		r.failures++
		fmt.Printf("  %s рендер deploy.result: %v — не записан\n", r.mark(false), err)
		return
	}
	if !prevCorrupt {
		if strings.TrimSpace(oldRaw) == strings.TrimSpace(string(data)) {
			return // содержимое то же — файл не трогаем
		}
		if strings.TrimSpace(oldRaw) == "" && len(dr.Rejected) == 0 {
			return // файла нет и отказов нет — нечего создавать (flash не трогаем)
		}
	}
	r.upload(data, `mkdir -p /opt/etc/kgate && cat > `+resultPath, "запись deploy.result (отказы ndm последнего деплоя)")
}

// ndmcAckWedgeFailed — клин-осведомлённая нога ack-ов (аддендум W8-quality,
// микро-раунд-7): в окне клина ndm-core верб/show отдаёт текст «unable to
// connect … (N retries)» при rc=0 ssh и БЕЗ error[/system failed — прежние
// сигнатуры ack принимали клин за успех: applied++ зелёная строка → save
// ack-ился → деплой ЗЕЛЁНЫЙ при ничем не применённых декларациях. Registry
// тот же, что у контент-гварда show-чтений (ndmcGuardErrorSig, dnshosts.go);
// микро-раунд-8: тело делегирует единой ноге ndmcGuardErrorHit (один случай
// регистра на оба потребителя registry).
func ndmcAckWedgeFailed(out string) bool {
	return ndmcGuardErrorHit(out)
}

// ndmcVerbFailed — вербальная поверхность отказа: ndmc в tty отдаёт rc=0
// даже на invalid-вербах, ошибка видна только текстом (error[...], "system
// failed", "no such command") плюс клин-текст ndm-core (ndmcAckWedgeFailed).
// Тот же паттерн, что ndmcSaveFailed.
func ndmcVerbFailed(out string) bool {
	o := strings.ToLower(out)
	return strings.Contains(o, "error[") || strings.Contains(o, "system failed") ||
		strings.Contains(o, "no such command") || ndmcAckWedgeFailed(o)
}

// ndmcSaveFailed — ndmc-сбой может прийти и вербальной поверхностью
// ("system failed"), не только exit-кодом ssh, плюс клин-текст ndm-core
// (в его тексте слова «error» нет — потому отдельная нога; та же гигиена,
// что у демона).
func ndmcSaveFailed(out string) bool {
	o := strings.ToLower(out)
	return strings.Contains(o, "system failed") || strings.Contains(o, "error") ||
		ndmcAckWedgeFailed(o)
}

// verbReasonLimit — предел причины в рунах (не байтах): байтовая обрезка
// s[:157] рвала UTF-8-руну посередине (ревью P3-6) — в deploy.result попадал
// бы невалидный байтовый хвост.
const verbReasonLimit = 160

// trimVerbReason — вербальная причина отказа для deploy.result/K1: вывод
// ndmc чистится от ANSI и сжимается до одной строки ограниченной длины (в
// рунах; rune-safe обрезка — ревью P3-6) — файл читается человеком в
// дифф-таблице.
func trimVerbReason(out string, err error) string {
	s := strings.Join(strings.Fields(policy.StripANSI(out)), " ")
	if s == "" && err != nil {
		s = "ssh: " + err.Error()
	}
	if s == "" {
		s = "верб отклонён (без вербального вывода)"
	}
	if runes := []rune(s); len(runes) > verbReasonLimit {
		s = string(runes[:verbReasonLimit-3]) + "..."
	}
	return s
}

// ---- destroy ----

// fetchBaselineForDestroy — baseline читается ДО rm -rf /opt/etc/kgate (шаг
// удаления файлов идёт позже): kgate управляет ключами D∪B — отвязать только
// декларацию мало: ключ, выпавший из декларации, но живущий в baseline,
// остался бы привязан и заблокировал бы `no ip policy` (ndm отказывает, пока
// на политике привязки) — destroy краснел бы и требовал рук. Ошибка чтения
// не фейлит destroy: декларированные ключи отвяжутся, остаток видит
// cleanliness-гейт (fail-loud на шаге контроля).
func (r *Runner) fetchBaselineForDestroy() bindings.Baseline {
	out, err := r.ssh.run(`cat ` + baselinePath + ` 2>/dev/null || true`)
	if err != nil {
		fmt.Printf("  %s baseline не читается (%v) — отвязываются только декларированные ключи\n", r.warnMark(), err)
		return bindings.NewBaseline()
	}
	b, perr := bindings.ParseBaseline([]byte(policy.StripANSI(out)))
	if perr != nil {
		fmt.Printf("  %s baseline битый (%v) — отвязываются только декларированные ключи\n", r.warnMark(), perr)
		return bindings.NewBaseline()
	}
	return b
}

// policiesUnbindScript рендерит destroy-скрипт: снимает ВСЕ ключи под
// управлением kgate (декларация ∪ baseline; `no policy` верб безопасен и на
// несуществующей привязке), чтобы удаление политик не блокировалось и
// re-apply после destroy восстанавливало заявленное состояние с нуля.
// Токены, не прошедшие ndm-валидацию, пропускаются ГРОМКО (каскад волна-2 —
// та же россыпь, что у dns-билдеров): в baseline они могут попасть только
// из-под чужих рук, а невалидный токен в ndmc-вербе — parse error или
// инъекция (fail-safe против мусора); echo-строка маркера печатается в
// консоль step'ом, сами токены в скрипт не попадают ни в каком виде.
func policiesUnbindScript(p model.Policies, b bindings.Baseline) string {
	var build strings.Builder
	segs := map[string]bool{}
	for seg := range p.Segments {
		segs[seg] = true
	}
	for seg := range b.Segments {
		segs[seg] = true
	}
	macs := map[string]bool{}
	for _, d := range p.Devices {
		macs[strings.ToLower(strings.TrimSpace(d.MAC))] = true
	}
	for mac := range b.Devices {
		macs[strings.ToLower(strings.TrimSpace(mac))] = true
	}
	for i, seg := range sortedKeys(segs) {
		if !policy.ValidPolicyName(seg) {
			// сегмент не ndm-токен — в верб не попадает (инъекция/parse error)
			fmt.Fprintf(&build, "echo \"UNSAFE-SKIP policies: сегмент #%d вне ndm-токен-барьера — верб снятия пропущен\"\n", i+1)
			continue
		}
		fmt.Fprintf(&build, "ndmc -c \"no ip hotspot policy %s\"\n", seg) // truth table 08.11: prefix no-form, значение в no-вербе = parse error
	}
	for i, mac := range sortedKeys(macs) {
		if !policy.ValidMAC(mac) {
			// MAC не по форме — в верб не попадает
			fmt.Fprintf(&build, "echo \"UNSAFE-SKIP policies: mac #%d вне формы MAC — верб снятия пропущен\"\n", i+1)
			continue
		}
		fmt.Fprintf(&build, "ndmc -c \"no ip hotspot host %s policy\"\n", mac)
	}
	build.WriteString("echo \"declarative bindings unbound\"\n")
	return build.String()
}

// sortedKeys — отсортированные ключи set'а (детерминизм destroy-скрипта).
func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// policiesDeclared — есть ли хоть одна декларативная привязка.
func policiesDeclared(p model.Policies) bool {
	return len(p.Segments) > 0 || len(p.Devices) > 0
}
