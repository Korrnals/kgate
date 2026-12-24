// envelope.go — громкий конверт исхода операции (§1.3 спеки OSC):
//   - зелёный = ровно одна строка «✓ PV» (инвариант, пинен тестом);
//   - не-зелёный = единый блок ROLLED BACK / ROLLBACK FAILED (причина +
//     что сделано + проверить + что вернуть руками);
//   - rc≠0 — семантика CLI-уровня: ExitCode() 0 только у зелёного, CLI
//     обязан маппить не-зелёный вердикт в rc≠0 (OSC-4).
package osc

import (
	"fmt"
	"strings"
)

// Verdict — исход операции с точки зрения OSC.
type Verdict int

const (
	VerdictGreen          Verdict = iota // доказано «не сломано» (OSC-2)
	VerdictRolledBack                    // PV красный при зелёном pre → откат (OSC-3)
	VerdictRollbackFailed                // откат не подтвердился — громкий провал
)

// String — строковая форма вердикта (JSON-поле osc ответов toggle/deploy в
// фазе-2, логи).
func (v Verdict) String() string {
	switch v {
	case VerdictGreen:
		return "green"
	case VerdictRolledBack:
		return "rolled_back"
	case VerdictRollbackFailed:
		return "rollback_failed"
	}
	return "unknown"
}

// MarshalJSON/UnmarshalJSON — вердикт в JSON живёт строкой ("green" |
// "rolled_back" | "rollback_failed"), не числом: читаемость логов/status
// важнее байтов.
func (v Verdict) MarshalJSON() ([]byte, error) { return []byte(`"` + v.String() + `"`), nil }

func (v *Verdict) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	switch s {
	case "green":
		*v = VerdictGreen
	case "rolled_back":
		*v = VerdictRolledBack
	case "rollback_failed":
		*v = VerdictRollbackFailed
	default:
		return fmt.Errorf("osc: вердикт %q вне словаря green|rolled_back|rollback_failed", s)
	}
	return nil
}

// RollStep — один шаг отката и его ПОДТВЕРЖДЕНИЕ (§1.3: «каждый
// с подтверждением» — неподтверждённый шаг честно помечается).
type RollStep struct {
	Desc      string
	Confirmed bool
}

// Envelope — конверт громкого отчёта. Собирается исполнителем команды
// (toggle/deploy/policy set — срезы К2/К3), рендер — общий (Render).
type Envelope struct {
	Verdict Verdict
	// Reason — причина: ОДНО предложение человеческим языком (§1.3).
	Reason string
	// Steps — шаги отката, каждый с подтверждением (пусто у зелёного).
	Steps []RollStep
	// Check — строка «проверить: …» ("" = дефолт kgate verify / kgate status).
	Check string
	// Manual — «что вернуть руками»: команды или docs/recovery-manual.md §N.
	// Обязателен и конкретен для ROLLBACK FAILED (§1.3; пустой = громкий
	// маркер нарушения контракта в рендере).
	Manual []string
}

// GreenEnvelope — зелёный конверт из результата PV: одна строка «✓ PV» со
// списком проверенных осей (порядок = порядок VerifyResult.Axes).
func GreenEnvelope(res VerifyResult) Envelope {
	names := make([]string, 0, len(res.Axes))
	for _, a := range res.Axes {
		names = append(names, a.Name)
	}
	return Envelope{Verdict: VerdictGreen, Reason: strings.Join(names, ", ")}
}

// RolledBack — конверт авто-отката (OSC-3/OSC-4).
func RolledBack(reason string, steps []RollStep) Envelope {
	return Envelope{Verdict: VerdictRolledBack, Reason: reason, Steps: steps}
}

// RollbackFailed — конверт неподавшегося отката: manual («что вернуть
// руками») ОБЯЗАТЕЛЕН и конкретен (§1.3, прецедент NO-BACKUP healthgate).
func RollbackFailed(reason string, steps []RollStep, manual []string) Envelope {
	return Envelope{Verdict: VerdictRollbackFailed, Reason: reason, Steps: steps, Manual: manual}
}

// defaultCheck — дефолтная строка «проверить».
const defaultCheck = "kgate verify / kgate status"

// ExitCode — rc-семантика CLI-уровня (OSC-4: rc≠0 у любого не-зелёного).
// CLI обязан вызвать и маппить: 0 только у доказанного «не сломано».
func (e Envelope) ExitCode() int {
	if e.Verdict == VerdictGreen {
		return 0
	}
	return 1
}

// Render — текст конверта (§1.3). Зелёный — ровно одна строка «✓ PV»;
// не-зелёный — блок с обязательными секциями; пустая обязательная секция =
// громкий маркер нарушения контракта (не молчаливый пропуск).
func (e Envelope) Render() string {
	if e.Verdict == VerdictGreen {
		return fmt.Sprintf("✓ PV: %s — не сломано (OSC-2)", e.Reason)
	}

	head := "=== OSC: ROLLED BACK ==="
	if e.Verdict == VerdictRollbackFailed {
		head = "=== OSC: ROLLBACK FAILED ==="
	}
	var b strings.Builder
	b.WriteString(head + "\n")
	b.WriteString("причина: " + nonEmpty(e.Reason, "(причина не записана — контракт OSC-4 нарушен)") + "\n")

	b.WriteString("что сделано:\n")
	if len(e.Steps) == 0 {
		b.WriteString("  - (шаги отката не записаны — контракт OSC-4 нарушен)\n")
	}
	for _, s := range e.Steps {
		mark := "подтверждено"
		if !s.Confirmed {
			mark = "НЕ подтверждено"
		}
		b.WriteString("  - " + s.Desc + " (" + mark + ")\n")
	}

	b.WriteString("проверить: " + nonEmpty(e.Check, defaultCheck) + "\n")

	b.WriteString("вручную (если откат неполный):\n")
	if len(e.Manual) == 0 {
		// D-3 (каскад-ревью, полевой случай с пустым блоком): секция «вручную»
		// всегда рендерится — у ROLLED BACK пустота ЛЕГАЛЬНА (откат полный,
		// ручных шагов нет) и означает ЯВНЫМ маркером отсутствия; у ROLLBACK
		// FAILED пустота = нарушение контракта (manual обязателен и конкретен).
		if e.Verdict == VerdictRolledBack {
			b.WriteString("  - (ручных шагов не требуется — откат полный; при расхождении живого состояния см. docs/recovery-manual.md)\n")
		} else {
			b.WriteString("  - (что вернуть руками НЕ УКАЗАНО — контракт OSC-4 нарушен; см. docs/recovery-manual.md)\n")
		}
	}
	for _, m := range e.Manual {
		b.WriteString("  - " + m + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// nonEmpty — значение или громкий маркер пустоты.
func nonEmpty(s, marker string) string {
	if strings.TrimSpace(s) == "" {
		return marker
	}
	return s
}
