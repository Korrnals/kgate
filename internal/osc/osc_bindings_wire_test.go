package osc

// Провод bindings-оси (полевой фикс №3, класс (б)): демон ответил валидным
// снапшотом с ПУСТЫМ захватом (мир реально 0 привязок — pre-HS подтвердил),
// omitempty на Bindings выбросил карту из JSON → клиент nil → «HS-захват
// недоступен (—)» → матрица «снос против pre-HS» → откат пустого мира.

import (
	"fmt"
	"strings"
	"testing"
)

// Исполнимая проба триажа и её же regression-pin провода: пустой захват
// обязан ехать как "bindings":{} и приезжать non-nil {}.
func TestMarshalSnapshot_EmptyBindingsOnWire(t *testing.T) {
	b, err := MarshalSnapshot(Snapshot{
		Schema: SnapshotSchema, Cmd: "api", TakenAt: "2026-12-27T12:00:00Z",
		Bindings: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"bindings":{}`) {
		t.Fatalf("пустой захват обязан ехать по проводу (\"bindings\":{}), omitempty съел ключ: %s", b)
	}
	snap, err := ParseSnapshot(b)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Bindings == nil {
		t.Fatal("round-trip: пустой захват обязан приезжать non-nil {} (класс (б): мир 0 привязок читался как «захват недоступен»)")
	}
	if len(snap.Bindings) != 0 {
		t.Fatalf("round-trip: %+v", snap.Bindings)
	}
	// API-конверт (HealthSnapshotResponse) — те же теги struct: тот же контракт
	env := fmt.Sprintf(`{"schema":%q,"snapshot":%s}`, SnapshotSchema, b)
	snap2, err := ParseSnapshotEnvelope([]byte(env))
	if err != nil {
		t.Fatal(err)
	}
	if snap2.Bindings == nil {
		t.Fatal("envelope round-trip: пустой обязан приезжать non-nil {}")
	}
}
