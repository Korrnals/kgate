package daemon

// Пин демон-сеама (полевой фикс №3, класс (б)): пустые рендеры ndm — мир
// реально 0 привязок — snapshotHealth обязан держать Bindings non-nil
// (CaptureRideThrough) и BindingsError пустым, а провод обязан нести
// «bindings":{}» (omitempty снят с поля; до фикса ключ съедался и клиент
// читал пустой мир как «захват недоступен» → ложный откат).

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/osc"
	"kgate/internal/policy"
)

func TestSnapshotHealth_EmptyWorldBindingsNonNil(t *testing.T) {
	d, fake := testDaemon(t, "203.0.113.10")
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	fake.responses = map[string]string{
		policy.ShowHotspotCmd:       "", // пустой рендер hotspot
		policy.ShowRunningConfigCmd: "", // пустой running-config
		"show interface Proxy0":     "state: up",
	}

	s := d.snapshotHealth("deploy", time.Now())

	if s.BindingsError != "" {
		t.Fatalf("пустые рендеры — не ошибка захвата: %q", s.BindingsError)
	}
	if s.Bindings == nil {
		t.Fatal("CaptureRideThrough обязан держать non-nil карту на пустом мире (nil = нарушенный контракт провода)")
	}
	if len(s.Bindings) != 0 {
		t.Fatalf("пустой мир обязан дать пустой захват: %+v", s.Bindings)
	}
	// провод: артефакт
	b, err := osc.MarshalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"bindings":{}`) {
		t.Fatalf("провод артефакта обязан нести пустой захват: %s", b)
	}
	// провод: API-конверт (HealthSnapshotResponse — те же теги struct)
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"bindings":{}`) {
		t.Fatalf("провод API-снапшота обязан нести пустой захват: %s", raw)
	}
}
