package bindings

import (
	"strings"
	"testing"
)

const (
	macA = "54:ae:bc:9c:de:bf" // lower-normalized, как из ParseHotspotBindings
	macB = "34:f3:9a:b5:13:19"
	segA = "Home"
	segB = "Bridge2"
)

// snap — литеральный конструктор снимка из пар "ключ, значение".
func snap(pairs ...string) Snapshot {
	s := Snapshot{}
	for i := 0; i+1 < len(pairs); i += 2 {
		s[Key(pairs[i])] = pairs[i+1]
	}
	return s
}

// classBy — карта классов результата классификации по строковому ключу.
func classBy(t *testing.T, rows []Row) map[string]Row {
	t.Helper()
	m := map[string]Row{}
	for _, r := range rows {
		if _, dup := m[string(r.Key)]; dup {
			t.Fatalf("дубликат ключа %s в классификации", r.Key)
		}
		m[string(r.Key)] = r
	}
	return m
}

// Таблица ВСЕХ классов (спека): по одному случаю на класс + ключевые
// под-случаи (свежее применение, ndm-снёс при D==B, отказ ndm на сошедшемся).
func TestClassify_AllClasses(t *testing.T) {
	cases := []struct {
		name       string
		d, b, l    Snapshot
		baselineOK bool
		rejected   map[Key]string
		key        string
		want       Class
		wantNote   string // "" = не проверяем
	}{
		{
			name:       "C0: живое == декларации (baseline разъехался — не важен)",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "NO-VPN"),
			l:          snap("dev:"+macA, "VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassC0,
		},
		{
			name:       "C1: декларация изменилась, живое = kgate-запись",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "NO-VPN"),
			l:          snap("dev:"+macA, "NO-VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassC1,
		},
		{
			name:       "C1: свежее применение (kgate ещё не писал, live пуст)",
			d:          snap("dev:"+macA, "VPN"),
			b:          Snapshot{},
			l:          Snapshot{},
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassC1,
		},
		{
			name:       "C1: снятие — декларация отвязала то, что писала сама",
			d:          Snapshot{},
			b:          snap("dev:"+macA, "VPN"),
			l:          snap("dev:"+macA, "VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassC1,
		},
		{
			name:       "U1: ручное изменение (kgate писал NO-VPN, руки перекинули на VPN)",
			d:          snap("dev:"+macA, "NO-VPN"),
			b:          snap("dev:"+macA, "NO-VPN"),
			l:          snap("dev:"+macA, "VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassU1,
		},
		{
			name:       "U2: конфликт — руки писали вне baseline, декларация декларировала вне живого",
			d:          snap("dev:"+macA, "VPN"),
			b:          Snapshot{},
			l:          snap("dev:"+macA, "NO-VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassU2,
		},
		{
			name:       "U2: декларация отвязала, руки перекинули на другую политику",
			d:          Snapshot{},
			b:          snap("dev:"+macA, "VPN"),
			l:          snap("dev:"+macA, "NO-VPN"),
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassU2,
		},
		{
			name:       "U3: ручное добавление вне декларации",
			d:          Snapshot{},
			b:          Snapshot{},
			l:          snap("seg:"+segA, "NO-VPN"),
			baselineOK: true,
			key:        "seg:" + segA,
			want:       ClassU3,
		},
		{
			name:       "U4: ручное удаление (писали, живого нет)",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "VPN"),
			l:          Snapshot{},
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassU4,
		},
		{
			name:       "U4: «ndm снёс» при D==B сворачивается сюда же (не отличать)",
			d:          snap("seg:"+segA, "NO-VPN"),
			b:          snap("seg:"+segA, "NO-VPN"),
			l:          Snapshot{},
			baselineOK: true,
			key:        "seg:" + segA,
			want:       ClassU4,
		},
		{
			name:       "U4: декларация и baseline расходятся, живое пропало",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "NO-VPN"),
			l:          Snapshot{},
			baselineOK: true,
			key:        "dev:" + macA,
			want:       ClassU4,
		},
		{
			name:       "K1: ndm отклонил верб прошлого деплоя — перекрывает U4",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "VPN"),
			l:          Snapshot{},
			baselineOK: true,
			rejected:   map[Key]string{"dev:" + macA: "error[7405602]: argument parse"},
			key:        "dev:" + macA,
			want:       ClassK1,
			wantNote:   "error[7405602]: argument parse",
		},
		{
			name:       "K1: пустая причина отказа — класс ставит сам факт (плюс пометка об изменившейся декларации: l==b, d≠b — ревью P3-2)",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "NO-VPN"),
			l:          snap("dev:"+macA, "NO-VPN"),
			baselineOK: true,
			rejected:   map[Key]string{"dev:" + macA: ""},
			key:        "dev:" + macA,
			want:       ClassK1,
			wantNote:   "верб применения отклонён ndm (deploy.result); декларация тоже изменилась",
		},
		{
			name:       "K1 не перекрывает C0: после отказа состояние сошлось само",
			d:          snap("dev:"+macA, "VPN"),
			b:          snap("dev:"+macA, "VPN"),
			l:          snap("dev:"+macA, "VPN"),
			baselineOK: true,
			rejected:   map[Key]string{"dev:" + macA: "error[7405600]"},
			key:        "dev:" + macA,
			want:       ClassC0,
		},
		{
			name:       "UB: baseline неизвестен, живое расходится с декларацией",
			d:          snap("dev:"+macA, "VPN"),
			b:          Snapshot{},
			l:          snap("dev:"+macA, "NO-VPN"),
			baselineOK: false,
			key:        "dev:" + macA,
			want:       ClassUB,
		},
		{
			name:       "UB не смотрит на rejected: безопасность выше подсказки",
			d:          snap("dev:"+macA, "VPN"),
			b:          Snapshot{},
			l:          Snapshot{},
			baselineOK: false,
			rejected:   map[Key]string{"dev:" + macA: "error[7405600]"},
			key:        "dev:" + macA,
			want:       ClassUB,
		},
		{
			name:       "C0 при неизвестном baseline: сошлось — вопросов нет",
			d:          snap("dev:"+macA, "VPN"),
			b:          Snapshot{},
			l:          snap("dev:"+macA, "VPN"),
			baselineOK: false,
			key:        "dev:" + macA,
			want:       ClassC0,
		},
	}
	for _, c := range cases {
		rows := Classify(Snapshots{D: c.d, B: c.b, L: c.l, BaselineKnown: c.baselineOK}, c.rejected)
		m := classBy(t, rows)
		row, ok := m[c.key]
		if !ok {
			t.Fatalf("[%s] ключ %s не попал в классификацию: %v", c.name, c.key, rows)
		}
		if row.Class != c.want {
			t.Fatalf("[%s] класс = %s, want %s", c.name, row.Class, c.want)
		}
		if c.wantNote != "" && row.Note != c.wantNote {
			t.Fatalf("[%s] note = %q, want %q", c.name, row.Note, c.wantNote)
		}
	}
}

// Отсутствующие ключи: пустые/частичные снимки не порождают фантомных строк.
func TestClassify_MissingKeys(t *testing.T) {
	// всё пусто → ни одной строки
	if rows := Classify(Snapshots{D: Snapshot{}, B: Snapshot{}, L: Snapshot{}, BaselineKnown: true}, nil); len(rows) != 0 {
		t.Fatalf("пустые снимки дали строки: %v", rows)
	}
	// декларирован, но нигде больше не существует (свежий деплой) → C1, не U4
	rows := Classify(Snapshots{
		D:             snap("dev:"+macA, "NO-VPN", "seg:"+segA, "VPN"),
		B:             Snapshot{},
		L:             Snapshot{},
		BaselineKnown: true,
	}, nil)
	m := classBy(t, rows)
	if len(m) != 2 {
		t.Fatalf("ожидались ровно 2 строки, получили %v", rows)
	}
	if m["dev:"+macA].Class != ClassC1 || m["seg:"+segA].Class != ClassC1 {
		t.Fatalf("свежее применение должно быть C1: %v", rows)
	}
	// baseline-ключ без декларации и живого: D==L==Ø — схождение с Ø-декларацией,
	// вопрос оператору не требуется (снято руками ещё ДО деплоя)
	rows = Classify(Snapshots{
		D:             Snapshot{},
		B:             snap("dev:"+macB, "VPN"),
		L:             Snapshot{},
		BaselineKnown: true,
	}, nil)
	if rows := DecisionRows(rows); len(rows) != 0 {
		t.Fatalf("снятое руками ДО деплоя, отвязанное в декларации — не вопрос оператору: %v", rows)
	}
}

// binding-persist v1.19.2 (D3, кейс поля 23.12): «ничья привязка» — НЕ про
// L=Ø, B≠Ø: ключ с kgate-записью не выпадает через nothing-skip
// (bindings.go, «d=="" && b=="" && l==""») и доживает до U4 — то есть после
// первой же утилитной операции снос чинится (дефолт авторазрешения —
// реставрация, deploy/policies_drift.go). Чистое web-действие до первой
// утилитной операции (D=B=L=Ø после сноса) skip'ом ВЫПАДАЕТ — зафиксированная
// граница защиты (docs/admin/operations.md), это не волшебство.
func TestClassify_U4AfterUtilityIsNeverNothingSkipped(t *testing.T) {
	rows := Classify(Snapshots{
		D:             snap("dev:"+macA, "VPN"),                     // задекларировано
		B:             snap("dev:"+macA, "VPN", "dev:"+macB, "VPN"), // kgate писал оба (set-*/apply)
		L:             Snapshot{},                                   // компонент снёс всё живое
		BaselineKnown: true,
	}, nil)
	m := classBy(t, rows)
	// снесённая kgate-запись: U4, требует решения (авторежим — реставрация)
	row, ok := m["dev:"+macA]
	if !ok || row.Class != ClassU4 || !row.NeedsDecision() {
		t.Fatalf("L=Ø, B≠Ø, D≠Ø должен быть видим как U4: %v", rows)
	}
	// тот же снос для ключа ВНЕ декларации: D==L==Ø — C0 (строка не
	// выпадает, но и не реставрируется: декларация ничего не просит)
	if c, ok := m["dev:"+macB]; !ok || c.Class != ClassC0 {
		t.Fatalf("undeclared-ключ должен остаться видимым (C0), не выпасть: %v", rows)
	}
	// настоящая «ничья привязка» (ключ ни в одном снимке) — вне вывода
	if _, ok := m["dev:11:22:33:44:55:66"]; ok {
		t.Fatalf("пустой ключ не должен порождать строку: %v", rows)
	}
}

// Детерминизм и сортировка: dev: перед seg:, внутри — алфавит.
func TestClassify_DeterministicOrder(t *testing.T) {
	d := snap("dev:"+macA, "VPN", "dev:"+macB, "VPN", "seg:"+segA, "VPN", "seg:"+segB, "VPN")
	l := snap("dev:"+macA, "NO-VPN", "dev:"+macB, "NO-VPN", "seg:"+segA, "NO-VPN", "seg:"+segB, "NO-VPN")
	s := Snapshots{D: d, B: Snapshot{}, L: l, BaselineKnown: false}
	a := Classify(s, nil)
	b := Classify(s, nil)
	if len(a) != len(b) {
		t.Fatalf("разная длина классификаций")
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("классификация недетерминирована: %v vs %v", a, b)
		}
	}
	prev := ""
	for _, r := range a {
		if string(r.Key) < prev {
			t.Fatalf("ключи не отсортированы: %s после %s", r.Key, prev)
		}
		prev = string(r.Key)
	}
	if !strings.HasPrefix(string(a[len(a)-1].Key), "seg:") {
		t.Fatalf("seg:-ключи должны идти после dev:, порядок: %v", a)
	}
}

// NormalizePolicy: сентинел none — Ø; остальное проходит как есть.
func TestNormalizePolicy(t *testing.T) {
	if NormalizePolicy("none") != "" {
		t.Fatal("none должен нормализоваться в Ø")
	}
	if NormalizePolicy("") != "" {
		t.Fatal("пустое должно остаться Ø")
	}
	if NormalizePolicy("VPN") != "VPN" || NormalizePolicy("NO-VPN") != "NO-VPN" {
		t.Fatal("фактические политики проходят без изменений")
	}
}

// Key: нормализация MAC в lower, род, валидация.
func TestKey(t *testing.T) {
	if DeviceKey("54:AE:BC:9C:DE:BF") != DeviceKey(macA) {
		t.Fatal("MAC не нормализован в lower")
	}
	k := DeviceKey(macA)
	if !k.IsDevice() || k.Raw() != macA || k.Type() != "устройство" {
		t.Fatalf("ключ устройства сломан: %v", k)
	}
	sk := SegmentKey("Home")
	if sk.IsDevice() || sk.Raw() != "Home" || sk.Type() != "сегмент" {
		t.Fatalf("ключ сегмента сломан: %v", sk)
	}
	if err := k.Validate(); err != nil {
		t.Fatalf("валидный MAC отвергнут: %v", err)
	}
	for _, bad := range []Key{"Home", "dev:", "seg:", "dev:not-a-mac"} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("битый ключ %q должен отвергаться", bad)
		}
	}
}

// NeedsDecision: вопросы — только U/K/UB.
func TestNeedsDecision(t *testing.T) {
	for _, c := range []struct {
		class Class
		want  bool
	}{{ClassC0, false}, {ClassC1, false}, {ClassU1, true}, {ClassU2, true},
		{ClassU3, true}, {ClassU4, true}, {ClassK1, true}, {ClassUB, true}} {
		r := Row{Class: c.class}
		if r.NeedsDecision() != c.want {
			t.Fatalf("класс %s: NeedsDecision = %v, want %v", c.class, r.NeedsDecision(), c.want)
		}
	}
}
