package daemon

// policy-drift read-only снапшот (area-6, кейс сноса 24.12 №1 / протокол
// Т-1Б): GET /api/v1/policy/drift отдаёт клиенту ТРИ сырых снимка привязок —
// L live (running-config через bindings.LiveSnapshot — те же парсеры, что у
// hotspotTable/policy list), B baseline (policy-baseline.json — писатель
// policy_persist.go) и rejected (deploy.result последнего деплоя, класс K1).
//
// Классификация — НЕ здесь: декларация D живёт в kgate.yaml НА НОУТБУКЕ
// (роутерный kgate.yaml — adopt-зеркало демона и может отставать), поэтому
// bindings.Classify исполняет клиент (internal/client/policy_drift.go) —
// чистая функция от снимков, тот же классификатор, что у deploy-стадии.
// Эндпоинт ничего не мутирует: один ndmc-чтение (show running-config) и два
// чтения файлов; ndmc-сбой = 500 (wave-1 C1: сбой не должен выглядеть
// «здоровым» пустым снимком), битый baseline/deploy.result — ПОЛЕ в ответе
// (baseline_error/result_error), не 500: классификация продолжается как
// «B неизвестен» (UB) — та же семантика fail-soft, что у deploy-стадии
// (policies.go: baselineErr → baselineKnown=false + WARN, K1 пропускается).

import (
	"fmt"
	"os"
	"strings"

	"kgate/internal/bindings"
	"kgate/internal/policy"
)

// policyDriftSnapshot — три снимка + флаги известности. Ключи всех карт —
// bindings.Key (префиксы dev:/seg:), значения — фактические ndm-политики
// (VPN|NO-VPN) или вербальная причина отказа (rejected).
func (d *Daemon) policyDriftSnapshot() (map[string]any, error) {
	runCfg := d.ndm(policy.ShowRunningConfigCmd)
	if ndmExecFailed(runCfg) {
		return nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowRunningConfigCmd, strings.TrimSpace(runCfg))
	}
	out := map[string]any{
		"live":           bindings.LiveSnapshot(runCfg),
		"baseline":       bindings.Snapshot{},
		"baseline_known": false,
		"baseline_error": "",
		"rejected":       bindings.Snapshot{},
		"result_error":   "",
		// нестандартный SourcePath: демону state виден в своём каталоге,
		// деплой пишет константами — клиент/оператор обязан это видеть
		// (аудит 1.19.6 D1-5: слепота drift/UB/K1 больше не молчаливая)
		"state_dir_warn": d.stateDirDivergence(),
	}
	b, known, baseErrMsg, rejected, resultErrMsg := d.readBaselineAndResult()
	out["baseline_known"] = known
	if baseErrMsg != "" {
		out["baseline_error"] = baseErrMsg // B неизвестен (не открывается/бит): UB
	}
	if len(b.Devices)+len(b.Segments) > 0 {
		out["baseline"] = b.Snapshot() // пустой известный файл = «первый деплой»
	}
	if resultErrMsg != "" {
		out["result_error"] = resultErrMsg // K1 не учитывается (как в deploy: resultErr → WARN)
	} else if rejected != nil {
		out["rejected"] = rejected // map[Key]string → Snapshot (единый тип в ответе)
	}
	// v1.19.8 H8 (И3): ru-exit-дрейф списка против живого — declared VPN ∧
	// live NO-VPN (тот же exitDevicesDrift, что у ruPublic). Live = overlay
	// УЖЕ прочитанного running-config на show ip hotspot; вторая ndmc-читка
	// (hotspot) — только при непустом exit_devices (пустой список = ноль
	// лишних вызовов, та же дисциплина сеама hosts). Read-only, мутаций нет.
	if d.cfg != nil && len(d.cfg.Subscription.RUExit.ExitDevices) > 0 {
		hs := d.ndm(policy.ShowHotspotCmd)
		if ndmExecFailed(hs) {
			out["exit_devices_drift_error"] = fmt.Sprintf("ndmc не ответил на %q: %s", policy.ShowHotspotCmd, strings.TrimSpace(hs))
		} else {
			tbl := policy.ParseHotspot(hs)
			applyRunCfgOverlay(&tbl, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg))
			if lines := exitDevicesDrift(d.cfg, tbl); len(lines) > 0 {
				out["exit_devices_drift"] = lines
			}
		}
	}
	return out, nil
}

// readBaselineAndResult — чтение baseline + deploy.result с различением
// причин («файла нет» ≠ «не открывается» ≠ «битый»); ЕДИНЫЙ источник для
// policyDriftSnapshot и bootPolicyDrift (K7-B) — одна семантика fail-soft на
// обеих поверхностях. known=true = файл прочитан и разобран (в т.ч. пустой —
// «первый деплой»); baseErrMsg/resultErrMsg непусты = слой честно неизвестен.
// Слои читаются НЕЗАВИСИМО: битый baseline не выключает K1 (deploy.result).
func (d *Daemon) readBaselineAndResult() (b bindings.Baseline, known bool, baseErrMsg string, rejected bindings.Snapshot, resultErrMsg string) {
	b = bindings.NewBaseline()
	raw, rerr := os.ReadFile(d.policyBaselineFilePath())
	switch {
	case rerr != nil && !os.IsNotExist(rerr):
		baseErrMsg = rerr.Error() // читается, но не открылся: B неизвестен
	case rerr == nil:
		pb, perr := bindings.ParseBaseline(raw)
		if perr != nil {
			baseErrMsg = perr.Error() // битый: B неизвестен, чинит kgate deploy
			break
		}
		b, known = pb, true
	}
	// deploy.result лежит рядом с baseline (ЕДИНЫЙ источник путей state:
	// policyDeployResultPath, аудит 1.19.6 D1-5 — инлайн-конкатенаций больше
	// нет; расхождение каталога с деплой-константами кричит state_dir_warn).
	resultRaw, resErr := os.ReadFile(d.policyDeployResultPath())
	if resErr != nil {
		return b, known, baseErrMsg, nil, ""
	}
	dr, perr := bindings.ParseDeployResult(resultRaw)
	if perr != nil {
		return b, known, baseErrMsg, nil, perr.Error()
	}
	return b, known, baseErrMsg, bindings.Snapshot(dr.Rejected), ""
}

// bootPolicyDrift — boot-доклад дрейфа привязок (K7-B, улика Т-3: биндинги,
// не пережившие ребут/реаквацию ndm-компонента, до К7-B молчали в логе
// загрузки и всплывали только на первом deploy). Read-only: классификация
// через bindings.Classify (тот же, что deploy и policy drift), решения —
// через ЕДИНУЮ матрицу авторазрешения bindings.DefaultResolutions (U4 →
// реставрация, остальное keep); НИ ОДНОГО верба/записи здесь — restore-вербы
// остаются доменом deploy (таблица дрейфа, решения оператора). Захват —
// через гейт полноты с ретрай-окном (ndm после ребута дочитывает таблицу).
// ndmc-сбой = громкая строка и пропуск (boot не должен падать из-за доклада).
func (d *Daemon) bootPolicyDrift(logger func(string)) {
	_, binds, segBinds, hsNote, err := d.rideThroughLiveChecked(logger, hsCaptureAttempts-1)
	if err != nil {
		logger("boot-drift: живое состояние политик не прочитано — классификация пропущена (" + firstLine(err.Error()) + ")")
		return
	}
	live := bindings.Snapshot{}
	for mac, pol := range binds {
		live[bindings.DeviceKey(mac)] = pol
	}
	for seg, pol := range segBinds {
		live[bindings.SegmentKey(seg)] = pol
	}
	decl := bindings.Snapshot{}
	if d.cfg != nil {
		decl = bindings.DeclaredSnapshot(d.cfg.Policies)
	}
	b, known, baseErrMsg, rejected, _ := d.readBaselineAndResult()
	if w := d.stateDirDivergence(); w != "" {
		logger("boot-drift: " + w) // D1-5: нестандартный SourcePath — слепота к деплой-файлам кричит, не молчит
	}
	rows := bindings.Classify(bindings.Snapshots{
		D:             decl,
		B:             b.Snapshot(),
		L:             live,
		BaselineKnown: known,
	}, rejected)
	if baseErrMsg != "" {
		logger("boot-drift: baseline не читается — авторство привязок неотличимо (класс UB, решения keep): " + baseErrMsg)
	}
	decisions := bindings.DecisionRows(rows)
	if len(decisions) == 0 {
		if len(rows) == 0 {
			logger("boot-drift: дрейфа привязок нет (декларация/baseline/живое сходятся)")
		} else {
			logger(fmt.Sprintf("boot-drift: строк, требующих решения, нет — %d строк сходятся (C0/C1 штатно решает deploy тихо)", len(rows)))
		}
		return
	}
	counts := map[bindings.Class]int{}
	for _, r := range rows {
		counts[r.Class]++
	}
	// сводка: класс → счёт (детерминированный порядок перечисления)
	summary := make([]string, 0, len(counts))
	for _, c := range []bindings.Class{bindings.ClassC0, bindings.ClassC1, bindings.ClassU1, bindings.ClassU2, bindings.ClassU3, bindings.ClassU4, bindings.ClassK1, bindings.ClassUB} {
		if counts[c] > 0 {
			summary = append(summary, c.String()+"="+fmt.Sprint(counts[c]))
		}
	}
	logger(fmt.Sprintf("boot-drift: %d строк дрейфа, из них %d требуют решения (%s)", len(rows), len(decisions), strings.Join(summary, ", ")))
	if hsNote != "" {
		logger(fmt.Sprintf("boot-drift: %s — вердикты U4 могут быть ложными (таблица ndm могла быть неполной)", hsNote))
	}
	resolutions := bindings.DefaultResolutions(rows)
	for _, r := range decisions {
		switch resolutions[r.Key] {
		case bindings.ResRestore:
			logger(fmt.Sprintf("boot-drift: %s %s: D=%s B=%s L=%s [%s] — следующий deploy РЕСТАВРИРУЕТ из декларации (цепочка: device-явная → сегментная → дефолтная; согласен со сносом — kgate policy set %s none)",
				r.Key.Type(), r.Key.Raw(), dashBoot(r.D), dashBoot(r.B), dashBoot(r.L), r.Class.String(), r.Key.Raw()))
		default:
			logger(fmt.Sprintf("boot-drift: %s %s: D=%s B=%s L=%s [%s] — keep по умолчанию (решение оператора: kgate deploy / kgate policy drift)",
				r.Key.Type(), r.Key.Raw(), dashBoot(r.D), dashBoot(r.B), dashBoot(r.L), r.Class.String()))
		}
	}
}

// dashBoot — Ø-форма значения для boot-строк (пустой снимок = тире).
func dashBoot(v string) string {
	if v == "" {
		return "Ø"
	}
	return v
}
