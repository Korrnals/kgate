package deploy

// preflight_gate_scope_h10_test.go — H10 (волна H, полевой инцидент 31.12):
// гейт L6/H6 — страж ПЕРЕДАЧИ payload, а не общий вход Preflight. Полевая
// приёмка показала обратное: `kgate purge` на бинаре с обрезанным embed
// умирал в preflight («архитектура встроенного payload не читается … EOF»)
// до первой фазы снятия — удаление стека оказалось заблокировано тем, что
// удаление не использует. Регресс закрепляет обе стороны развязки:
//   - SkipPayloadGate (destroy/purge call-sites): проба выполняется, payload
//     не выбирается, не сверяется, fatal невозможен на битых байтах;
//   - transfer-пути (флаг не выставлен): те же битые байты по-прежнему
//     красные — страж не ослаблен (пины TestPreflight_* в силе).

import (
	"strings"
	"testing"
)

func TestH10_SkipPayloadGateSurvivesCorruptedPayload(t *testing.T) {
	oldP, oldM := Payload, PayloadMipsel
	t.Cleanup(func() { Payload, PayloadMipsel = oldP, oldM })
	// как в поле: embed больше 1 MiB (не заглушка), но не читается (EOF на
	// tar-члене после усечения)
	Payload = []byte(strings.Repeat("x", 2<<20))
	PayloadMipsel = nil

	r, tr := preflightRunner(t, "aarch64")
	r.SkipPayloadGate = true
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("снятие под SkipPayloadGate не имеет права fatal'ить на битом embed: %s", out)
	}
	if r.payloadSel != nil {
		t.Fatal("SkipPayloadGate обязан не выполнять селекцию (payloadSel остался nil)")
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 {
		t.Fatalf("под skip ничего не передаётся: %d upload", len(tr.uploads))
	}
	if len(tr.scripts) != 1 || !strings.Contains(tr.scripts[0], "uname -m") {
		t.Fatalf("проба preflight обязана остаться единственной операцией: %q", tr.scripts)
	}
}

func TestH10_TransferPathStillGatesCorruptedPayload(t *testing.T) {
	oldP, oldM := Payload, PayloadMipsel
	t.Cleanup(func() { Payload, PayloadMipsel = oldP, oldM })
	Payload = []byte(strings.Repeat("x", 2<<20))
	PayloadMipsel = nil

	r, tr := preflightRunner(t, "aarch64")
	// флаг НЕ выставлен — deploy/reinstall путь
	out, died := fatalQuiet(t, r.Preflight)
	if !died {
		t.Fatalf("transfer-путь обязан краснеть на нечитаемом payload: %s", out)
	}
	if !strings.Contains(out, "не читается") {
		t.Fatalf("отказ обязан быть честным (нечитаемый ELF), не заглушечным: %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 || len(tr.scripts) != 1 {
		t.Fatalf("отказ обязан случаться до первой передачи: scripts=%q uploads=%d", tr.scripts, len(tr.uploads))
	}
}
