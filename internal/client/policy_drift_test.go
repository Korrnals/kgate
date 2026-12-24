package client

// area-6 (Т-1Б) тесты: golden вывода `kgate policy drift`, WARN
// presence/absence для `policy list`, rc=0-семантика (дрейф ≠ ошибка),
// decode 404/500. Транспорт api() не подменяется (дисциплина client_test) —
// тестируются чистые сеамы decodePolicyDrift/policyDriftRows/driftReport/
// writePanelDriftWarn; MAC в фикстурах вымышленные (RFC 7084-стиль).

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// goldenUpdate — регенерация golden-файлов: go test -run TestGoldenPolicyDriftOutput -update
var goldenUpdate = flag.Bool("update", false, "переписать golden-файлы фактическим выводом")

// driftGoldenConfig — декларация ноутбука: две host-записи + два сегмента.
func driftGoldenConfig() model.Policies {
	return model.Policies{
		Devices: []model.DevicePolicy{
			{MAC: "11:22:33:44:55:66", Policy: "VPN"},
			{MAC: "5c:eb:f6:aa:bb:01", Policy: "VPN"},
		},
		Segments: map[string]string{"Home": "VPN", "Bridge0": "VPN"},
	}
}

// driftGoldenReply — снимок демона live-vs-declared (fixture Т-1Б):
//   - dev:11:22… — декларирован и был записан (baseline), живого нет → U4 (снос);
//   - dev:5c:eb… — живое = декларации → C0 (совпадает);
//   - dev:aa:bb… — kgate писал (baseline), декларацию сняли → C1 (вне декларации);
//   - seg:Bridge2 — панельная привязка (ни baseline, ни декларации) → U3 (Т-1Б);
//   - seg:Home — декларирован, живого нет, baseline Ø → C1;
//   - seg:Bridge0 — декларирован, верб применения отклонён ndm → K1 (L≠D —
//     иначе d==l съедает строку раньше K1, порядок проверки Classify).
func driftGoldenReply() policyDriftReply {
	return policyDriftReply{
		Live: bindings.Snapshot{
			bindings.DeviceKey("5c:eb:f6:aa:bb:01"): "VPN",
			bindings.DeviceKey("aa:bb:cc:dd:ee:ff"): "VPN",
			bindings.SegmentKey("Bridge2"):          "NO-VPN",
		},
		Baseline: bindings.Snapshot{
			bindings.DeviceKey("11:22:33:44:55:66"): "VPN",
			bindings.DeviceKey("aa:bb:cc:dd:ee:ff"): "VPN",
		},
		BaselineKnown: true,
		Rejected: bindings.Snapshot{
			bindings.SegmentKey("Bridge0"): "",
		},
	}
}

func driftGoldenRows() []bindings.Row {
	return policyDriftRows(driftGoldenConfig(), driftGoldenReply())
}

// GOLDEN: полный stdout `kgate policy drift` (шапка + таблица + подсказки).
// Формат tabwriter (2,4,2) детерминирован, включая выравнивающие пробелы —
// golden живёт в testdata/policy_drift.golden (создаётся/обновляется
// `go test ./internal/client -run TestGoldenPolicyDriftOutput -update`);
// ручная правка golden — осознанный контракт (доки и скрипты владельца).
func TestGoldenPolicyDriftOutput(t *testing.T) {
	var buf bytes.Buffer
	driftReport(&buf, &bytes.Buffer{}, driftGoldenRows(), driftGoldenReply())
	golden := filepath.Join("testdata", "policy_drift.golden")
	if *goldenUpdate {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("golden-файл %s отсутствует — запусти go test ./internal/client -run TestGoldenPolicyDriftOutput -update: %v", golden, err)
	}
	if buf.String() != string(want) {
		t.Fatalf("golden drift-вывода разошёлся:\n=== got ===\n%s\n=== want ===\n%s", buf.String(), want)
	}
	// порядок строк детерминирован (dev: перед seg:, лексикографически) —
	// закреплён байт-сравнением выше; здесь — smoke на присутствие классов
	for _, class := range []string{"U4", "C0", "C1", "K1", "U3"} {
		if !strings.Contains(buf.String(), class) {
			t.Errorf("в golden-выводе нет класса %s", class)
		}
	}
}

func TestGoldenPolicyDriftOutput_Empty(t *testing.T) {
	var buf bytes.Buffer
	driftReport(&buf, &bytes.Buffer{}, nil, policyDriftReply{})
	got := buf.String()
	if !strings.Contains(got, "привязок нет ни в декларации, ни в baseline, ни в живом running-config") {
		t.Fatalf("пустое состояние не отрендерилось честной констатацией:\n%s", got)
	}
	if strings.Contains(got, "ОБЪЕКТ") {
		t.Fatalf("пустая таблица не должна печататься:\n%s", got)
	}
}

// WARN presence: живое вне декларации → громкие блоки в stderr, РАСЩЕПЛЁННЫЕ
// по авторству (каскад P1-3): aa:bb (baseline знает) — утилитная фиксация со
// своей формулировкой; Bridge2 (вне всего) — панель ndm с прежним
// предупреждением о тихом сносе.
func TestPanelDriftWarn_Present(t *testing.T) {
	var buf bytes.Buffer
	writePanelDriftWarn(&buf, driftGoldenRows())
	got := buf.String()
	if !strings.Contains(got, "[WARN] 1 панельная привязка вне декларации — панель ndm не фиксируется утилитой") {
		t.Fatalf("панельный WARN-заголовок не громкий/не тот:\n%q", got)
	}
	if !strings.Contains(got, "[WARN] 1 панельная привязка вне декларации, но в baseline — утилитная фиксация") {
		t.Fatalf("утилитная фиксация обязана иметь СВОЙ заголовок (P1-3: «ни kgate.yaml, ни baseline» для ключа из baseline лжёт):\n%q", got)
	}
	for _, want := range []string{
		"• устройство aa:bb:cc:dd:ee:ff — live VPN (класс C1",
		"• сегмент Bridge2 — live NO-VPN (класс U3",
		"kgate deploy --adopt-user",
		"kgate policy drift",
		"kgate policy set <объект> none",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("в WARN нет %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "aa:bb:cc:dd:ee:ff — live VPN (класс C1") && strings.Contains(got, "и молча сносится") && strings.Index(got, "aa:bb:cc:dd:ee:ff") < strings.Index(got, "и молча сносится") && strings.Count(got, "[WARN]") != 2 {
		t.Errorf("расщепление по авторству сломано:\n%s", got)
	}
	// WARN НЕ должен попадать в stdout-канал данных: писатель передаётся
	// явным образом, проверяем что вызов с C0-строками пишет ноль байт.
}

// WARN absence: чистое соответствие (все строки C0) → ноль байт в stderr.
func TestPanelDriftWarn_Absent_WhenClean(t *testing.T) {
	clean := policyDriftRows(
		model.Policies{
			Devices:  []model.DevicePolicy{{MAC: "aa:bb:cc:dd:ee:ff", Policy: "VPN"}},
			Segments: map[string]string{"Home": "VPN"},
		},
		policyDriftReply{
			Live: bindings.Snapshot{
				bindings.DeviceKey("aa:bb:cc:dd:ee:ff"): "VPN",
				bindings.SegmentKey("Home"):             "VPN",
			},
			BaselineKnown: true,
		},
	)
	var buf bytes.Buffer
	writePanelDriftWarn(&buf, clean)
	if buf.Len() != 0 {
		t.Fatalf("чистое соответствие не должно рождать WARN:\n%s", buf.String())
	}
}

// rc=0-семантика: дрейф (даже полный) НЕ является ошибкой команды — ошибка
// только на сломанном транспорте/демоне. Пайплайн decode→classify→render
// с валидным телом обязан завершиться err=nil (RunE вернёт nil → rc=0).
func TestPolicyDrift_RCZero_OnFindings(t *testing.T) {
	body := []byte(`{"live":{"dev:aa:bb:cc:dd:ee:ff":"VPN","seg:Bridge2":"NO-VPN"},` +
		`"baseline":{"dev:aa:bb:cc:dd:ee:ff":"VPN"},"baseline_known":true,` +
		`"baseline_error":"","rejected":{},"result_error":""}`)
	rep, err := decodePolicyDrift(200, body)
	if err != nil {
		t.Fatalf("валидный снимок не должен давать ошибку: %v", err)
	}
	rows := policyDriftRows(driftGoldenConfig(), rep)
	var out, errBuf bytes.Buffer
	driftReport(&out, &errBuf, rows, rep) // дрейф-отчёт не возвращает ошибку — это сам контракт rc=0
	if errBuf.Len() != 0 {
		t.Errorf("WARN нечитаемых слоёв не ожидался: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "панельные привязки вне декларации") {
		t.Errorf("дрейф-отчёт потерял панельные строки:\n%s", out.String())
	}
}

// rc=1-семантика: сломанный транспорт/демон — громкая ошибка (RunE → exit 1).
func TestPolicyDrift_DecodeErrors(t *testing.T) {
	if _, err := decodePolicyDrift(404, []byte("404 page not found")); err == nil || !strings.Contains(err.Error(), "старше клиента") {
		t.Errorf("404 = демон старше клиента, err = %v", err)
	}
	if _, err := decodePolicyDrift(500, []byte("ndmc не ответил")); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("500 должен быть громким: %v", err)
	}
	if _, err := decodePolicyDrift(200, []byte("<html>")); err == nil {
		t.Error("не-JSON должен быть громким")
	}
}

func TestRUPuralPanelBindings(t *testing.T) {
	cases := map[int]string{
		1: "1 панельная привязка", 2: "2 панельные привязки", 5: "5 панельных привязок",
		11: "11 панельных привязок", 12: "12 панельных привязок", 14: "14 панельных привязок",
		21: "21 панельная привязка", 22: "22 панельные привязки", 25: "25 панельных привязок",
		101: "101 панельная привязка", 111: "111 панельных привязок",
	}
	for n, want := range cases {
		if got := ruPluralPanelBindings(n); got != want {
			t.Errorf("ruPluralPanelBindings(%d) = %q, want %q", n, got, want)
		}
	}
}
