package deploy

// policies_doctrine_k7b_test.go — доктрина владельца 25.12 (карточка
// e3cf2421): «деплой всегда приводит к дефолтному состоянию; дефолты —
// политика СЕГМЕНТА устройства в приоритете, иначе политика по умолчанию;
// пользователь сам перенастроит». Применение к стадии Policies:
//
//   - U4-реставрация рендерит device-явную декларацию (первая нога цепочки
//     восстановления device-явная → сегментная → дефолтная);
//   - снос ПО ВОЛЕ владельца (kgate policy set <объект> none) деплой НЕ
//     возвращает: после set+adopt декларация несёт sentinel none → D=Ø,
//     устройство наследует сегментную политику; сегмента нет — дефолтную
//     (ndm-семантика «нет явного биндинга = наследование»), и НИКАКИХ
//     host-вербов для этого ключа план не строит.
//
// Полевой контекст: Т-4-хвост v1.19.2 (laptop-yaml decl старых значений
// давал C1 «применится тихо» на только что сделанный set none) закрыт
// клиентским adopt (K7-B, internal/client/policy_set.go); здесь закреплена
// семантика Восстановления на стадии deploy.

import (
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

const doctrineMAC = "3c:0b:ad:46:11:22" // вымышленный (RFC 7084-стиль)

// ipPolicyBoth — `show ip policy` с существующими объектами VPN/NO-VPN:
// рецепты создания в план не попадают, план = только привязки.
const ipPolicyBoth = "policy, name = VPN, description = ...\npolicy, name = NO-VPN, description = ...\n"

// classifyWith — D/B/L → decision-строки стадии.
func classifyWith(t *testing.T, p model.Policies, d, b, l bindings.Snapshot) ([]bindings.Row, []bindings.Row) {
	t.Helper()
	rows := bindings.Classify(bindings.Snapshots{
		D:             bindings.DeclaredSnapshot(p),
		B:             b,
		L:             l,
		BaselineKnown: true,
	}, nil)
	return rows, bindings.DecisionRows(rows)
}

// РЕГРЕСС ДОКТРИНЫ (главная нога): device-биндинг снят владельцем
// (policy set none → decl: none, baseline: Ø, live: Ø), сегмент имеет
// политику → деплой НЕ возвращает биндинг (host-вербов нет), устройство
// наследует сегментную политику (верб сегмента — декларационная дельта C1).
func TestDoctrine_OwnerSetNone_InheritsSegment(t *testing.T) {
	p := model.Policies{
		Segments: map[string]string{"Home": "VPN"},
		Devices:  []model.DevicePolicy{{MAC: doctrineMAC, Policy: "none"}},
	}
	rows, decisions := classifyWith(t, p, nil,
		bindings.Snapshot{}, // baseline: set none удалил ключ
		bindings.Snapshot{}) // live: привязки нет
	for _, r := range decisions {
		if r.Key.Raw() == doctrineMAC {
			t.Fatalf("снесённый по воле владельца ключ требует решения (класс %s) — доктрина сломана: %+v", r.Class.String(), r)
		}
	}
	plan := buildPolicyPlan(rows, ipPolicyBoth, nil)
	for _, v := range plan {
		if v.key == bindings.DeviceKey(doctrineMAC) {
			t.Fatalf("план содержит host-верб для снесённого владельцем ключа — деплой возвращает биндинг вопреки доктрине: %+v", v)
		}
	}
	foundSegment := false
	for _, v := range plan {
		if v.key == bindings.SegmentKey("Home") {
			foundSegment = true
		}
	}
	if !foundSegment {
		t.Fatalf("сегментная политика не применяется (план: %+v) — устройство останется без наследования", plan)
	}
}

// То же при ОТСУТСТВУЮЩЕМ сегменте: ни одного верба привязок — устройство
// получает дефолтную политику (прямой путь ndm), «пользователь сам
// перенастроит».
func TestDoctrine_OwnerSetNone_NoSegment_DefaultDirect(t *testing.T) {
	p := model.Policies{
		Devices: []model.DevicePolicy{{MAC: doctrineMAC, Policy: "none"}},
	}
	rows, decisions := classifyWith(t, p, nil, bindings.Snapshot{}, bindings.Snapshot{})
	if len(decisions) != 0 {
		t.Fatalf("ожидались ноль decision-строк, есть: %+v", decisions)
	}
	plan := buildPolicyPlan(rows, ipPolicyBoth, nil)
	if len(plan) != 0 {
		t.Fatalf("сегмента нет и сноса по воле — план привязок обязан быть пуст (дефолтная политика ndm), план: %+v", plan)
	}
}

// U4-реставрация рендерит DEVICE-ЯВНУЮ декларацию (первая нога цепочки
// восстановления) и несёт доктринальную подпись в строке применения.
func TestDoctrine_U4Restore_RendersDeviceExplicit(t *testing.T) {
	// Прямая U4-строка: декларация NO-VPN (device-явная), baseline NO-VPN,
	// живое пропало.
	drift := []bindings.Row{{
		Key: bindings.DeviceKey(doctrineMAC), D: "NO-VPN", B: "NO-VPN", L: "",
		Class: bindings.ClassU4,
	}}
	// матрица авторазрешения (единый источник с boot-drift): U4 → restore.
	res := bindings.DefaultResolutions(drift)
	if res[bindings.DeviceKey(doctrineMAC)] != bindings.ResRestore {
		t.Fatal("матрица авторазрешения обязана реставрировать U4 (D3)")
	}
	plan, failed := revertPlan(drift, map[bindings.Key]policyDecision{
		bindings.DeviceKey(doctrineMAC): decisionRevert,
	})
	if len(failed) != 0 || len(plan) != 1 {
		t.Fatalf("revertPlan: plan=%+v failed=%+v", plan, failed)
	}
	want, err := policy.BindDeviceCmd(doctrineMAC, "NO-VPN")
	if err != nil {
		t.Fatal(err)
	}
	if plan[0].cmd != want {
		t.Fatalf("U4-реставрация рендерит не device-явную декларацию: %q ≠ %q", plan[0].cmd, want)
	}
	if !strings.Contains(plan[0].label, "восстановлено: снесено не владельцем") ||
		!strings.Contains(plan[0].label, "device-явная декларация") {
		t.Fatalf("нет доктринальной подписи цепочки восстановления: %q", plan[0].label)
	}
}

// СНОС ПО ВОЛЕ не доходит до матрицы реставрации ВООБЩЕ: set none + adopt
// даёт D=Ø → ключ без live/baseline не образует строки (классификатор).
func TestDoctrine_OwnerWill_NeverReapplied(t *testing.T) {
	// Ничья строка (D=B=L=Ø) — set-none'd ключ после adopt.
	rows := bindings.Classify(bindings.Snapshots{
		D:             bindings.Snapshot{bindings.DeviceKey(doctrineMAC): ""},
		B:             bindings.Snapshot{},
		L:             bindings.Snapshot{},
		BaselineKnown: true,
	}, nil)
	if len(rows) != 0 {
		t.Fatalf("ничей ключ обязан не давать строк (деплой молчит → наследование ndm): %+v", rows)
	}
	// И с известным baseline-хвостом (до-адоптное поле): D=Ø, B=VPN, L=Ø —
	// это C0 (живое сходится с декларацией), а НЕ U4-реставрация.
	rows = bindings.Classify(bindings.Snapshots{
		D:             bindings.Snapshot{bindings.DeviceKey(doctrineMAC): ""},
		B:             bindings.Snapshot{bindings.DeviceKey(doctrineMAC): "VPN"},
		L:             bindings.Snapshot{},
		BaselineKnown: true,
	}, nil)
	if len(rows) != 1 || rows[0].Class != bindings.ClassC0 {
		t.Fatalf("снос по воле (D=Ø, L=Ø) обязан сходиться как C0, получили: %+v", rows)
	}
	if len(bindings.DecisionRows(rows)) != 0 {
		t.Fatalf("C0 не требует решения, а попытка решения = ре-апплей вопреки доктрине: %+v", rows)
	}
}

// Матрица DefaultResolutions — единый источник: U4 → restore, прочие
// decision-классы → keep (deploy resolveDrift и boot-drift демона ходят в
// неё; расхождение поверхностей = возвращённый класс бага поверхностей).
func TestDoctrine_DefaultResolutions_Matrix(t *testing.T) {
	rows := []bindings.Row{
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:01"), Class: bindings.ClassU4},
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:02"), Class: bindings.ClassU1},
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:03"), Class: bindings.ClassU2},
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:04"), Class: bindings.ClassU3},
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:05"), Class: bindings.ClassUB},
		{Key: bindings.DeviceKey("aa:bb:cc:00:00:06"), Class: bindings.ClassK1},
		{Key: bindings.SegmentKey("Home"), Class: bindings.ClassC1},
	}
	res := bindings.DefaultResolutions(rows)
	for _, r := range rows {
		want := bindings.ResKeep
		if r.Class == bindings.ClassU4 {
			want = bindings.ResRestore
		}
		if res[r.Key] != want {
			t.Fatalf("%s (класс %s): resolution=%s, want %s", r.Key, r.Class.String(), res[r.Key], want)
		}
	}
}
