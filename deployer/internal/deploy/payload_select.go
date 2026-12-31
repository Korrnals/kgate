// payload_select.go — L6 (волна H, срез v1.19.8): закрытие Known gaps ноги H6
// — mipsel-payload в релизном embed-цикле. Деплойер несёт ДВЕ ветки payload:
// arm64 (payload.tgz, тег kgate_real_payload) и mipsel (payload-mipsel.tgz,
// тег kgate_real_payload_mipsel); выбор ветки — по arch цели из пробы
// (preflight «arch: <uname -m>» / reinstall g3b uname). Член mipsel-тара
// называется kgate-arm64 (H6-гейт payload_arch.go читает ELF и пинует это
// имя — НЕ переименовывать), поэтому filesUntarScript/staging-скрипт
// не параметризуются arch'ом: различается только ТО, какие байты уезжают в
// /tmp/payload.tgz (селектор здесь), а раскладка слотов одна для обеих веток.
//
// Честные ветки отказа (пины не ослаблены — это надстройка над H6-мостом):
//   - целевая ветка не вшита (тег отсутствовал при сборке) → Payload как
//     fallback, и решает прежний путь: ELF-гейт payloadArchMismatchFor
//     (INC-1712-инструкция opkg/build-mipsel) или stub-fatal Files() —
//     ровно то поведение, что пинили тесты H6;
//   - live-ветка в бинаре ЕСТЬ, но не под эту цель (mipsel-only бинарь
//     против aarch64) → громкий отказ до первой мутации (stub под видом
//     «не заглушки» на роутер не едет);
//   - arch цели не читан/вне матрицы → H6-гейт (fail-loud: вслепую сверять
//     нельзя).
package deploy

import (
	"fmt"
)

// payloadBranchPlaceholder — тот же критерий 1 MiB, что payloadIsPlaceholder,
// применённый к произвольной ветке (45B-заглушка/nil — стека нет).
func payloadBranchPlaceholder(b []byte) bool { return len(b) < 1<<20 }

// payloadAnyBranchReal — в бинаре вшита хотя бы одна live-ветка (L6:
// build-mipsel несёт только mipsel, релизный двухветочный — обе).
func payloadAnyBranchReal() bool {
	return !payloadBranchPlaceholder(Payload) || !payloadBranchPlaceholder(PayloadMipsel)
}

// payloadForTarget — выбор embed-тгза по arch цели: mipsle → PayloadMipsel
// (когда ветка вшита), иначе arm64-слот Payload. Fallback на Payload при
// отсутствующей mipsel-ветке СОХРАНЯЕТ мост H6: отказ отдаёт прежний
// ELF-гейт/stub-fatal с их запиненными текстами. Второй результат —
// want-arch цели ("" — не читан/вне матрицы: решает H6-гейт).
func payloadForTarget(probeOut string) (sel []byte, want string) {
	want = mapRouterArch(routerArchFromOutput(probeOut))
	if want == "mipsle" && !payloadBranchPlaceholder(PayloadMipsel) {
		return PayloadMipsel, want
	}
	return Payload, want
}

// payloadBranchMissingMsg — отказ «live-ветка под цель не вшита»: ветка для
// цели-заглушка, но другая ветка в бинаре живая (mipsel-only бинарь против
// aarch64-цели — build-mipsel-деплойер на aarch64-роутере). "" — отказа нет
// (в т.ч. stub-only бинарь: адрес отказа — прежний stub-fatal Files()).
func payloadBranchMissingMsg(sel []byte, want string) string {
	if !payloadBranchPlaceholder(sel) || want == "" || !payloadAnyBranchReal() {
		return ""
	}
	return fmt.Sprintf("деплойер не несёт live-payload под цель %s (arm64-слот — заглушка, mipsel-слот %s) — передача payload ОТМЕНЕНА до первой мутации; для aarch64-цели: make payload (-tags kgate_real_payload) или релизный бинарь, для mipsel: make build-mipsel (payload-mipsel embed)",
		want, map[bool]string{true: "вшит", false: "не вшит"}[!payloadBranchPlaceholder(PayloadMipsel)])
}

// payloadBranchHint — хвост stub-fatal: в бинаре есть live-ветка, но НЕ под
// эту цель (например arch цели не читан и arm64-слот — заглушка при вшитой
// mipsel). Без live-веток (stub-only релиз) — пусто, прежний текст.
func payloadBranchHint() string {
	if !payloadAnyBranchReal() {
		return ""
	}
	return " — в этом бинаре есть live-payload другой ветки (mipsel: make payload-mipsel/build-mipsel; arm64: make payload): собери деплойер под arch цели"
}

// payload — байты, уезжающие на роутер: ветка, выбранная preflight/reinstall
// g3b (payloadSel), либо основной слот Payload (селекция не выполнялась —
// dry, --only без preflight, старые тестовые пути).
func (r *Runner) payload() []byte {
	if r.payloadSel != nil {
		return r.payloadSel
	}
	return Payload
}

// selectPayloadForTarget — решение preflight/g3b: записать выбранную ветку
// и вернуть готовый текст отказа ("" — отказа нет). После выбора обязан
// отработать ELF-гейт payloadArchMismatchFor(r.payload(), probe) — селектор
// не снимает стража H6, он лишь отдаёт гейту ТЕ байты, что поедут.
func (r *Runner) selectPayloadForTarget(probeOut string) string {
	sel, want := payloadForTarget(probeOut)
	if msg := payloadBranchMissingMsg(sel, want); msg != "" {
		return msg
	}
	if !payloadBranchPlaceholder(sel) {
		r.payloadSel = sel
	}
	return ""
}
