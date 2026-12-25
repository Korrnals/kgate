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
	"path/filepath"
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
	}
	// baseline и deploy.result лежат рядом с исходником конфига демона
	// (та же дисциплина путей, что policyBaselineFilePath: на роутере —
	// каталог SourcePath = /opt/etc/kgate, совпадает с deploy-константами).
	baseDir := filepath.Dir(d.policyBaselineFilePath())
	raw, rerr := os.ReadFile(d.policyBaselineFilePath())
	switch {
	case rerr != nil && !os.IsNotExist(rerr):
		out["baseline_error"] = rerr.Error() // читается, но не открылся: B неизвестен
	case rerr == nil:
		b, perr := bindings.ParseBaseline(raw)
		switch {
		case perr != nil:
			out["baseline_error"] = perr.Error() // битый: B неизвестен, чинит kgate deploy
		case strings.TrimSpace(string(raw)) != "":
			out["baseline"] = b.Snapshot()
			out["baseline_known"] = true // пустой файл = «первый деплой», известен и пуст
		default:
			out["baseline_known"] = true
		}
	}
	resultRaw, resErr := os.ReadFile(filepath.Join(baseDir, filepath.Base(bindings.DeployResultPath)))
	if resErr == nil {
		dr, perr := bindings.ParseDeployResult(resultRaw)
		if perr != nil {
			out["result_error"] = perr.Error() // K1 не учитывается (как в deploy: resultErr → WARN)
		} else {
			out["rejected"] = bindings.Snapshot(dr.Rejected) // map[Key]string → Snapshot (единый тип в ответе)
		}
	}
	return out, nil
}
