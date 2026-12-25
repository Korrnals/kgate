// Package bindings — модель дрейфа декларативных policy-привязок (спека
// policy-drift-diff, срез S1): три снимка per-ключ (D декларация, B baseline,
// L live), ЧИСТЫЙ классификатор классов C0/C1/U1/U2/U3/U4/K1 и JSON-модели
// baseline/deploy.result.
//
// Зачем: деплой ранее молча перезаписывал ЛЮБОЕ живое состояние декларацией
// (PolicyPlan), уничтожая ручные привязки владельца — «kgate deploy» после
// ручного перекидывания устройства на NO-VPN тихо возвращал VPN. Классификатор
// отличает «kgate сам записал» (baseline — что kgate последним успешным
// применением записал в running-config) от «писала рука человека», и каждое
// перезаписывание живого состояния требует явного решения оператора:
// НИКОГДА не перезаписывать молча.
//
// Пакет без I/O: чтение снимков (kgate.yaml, running-config через парсеры
// internal/policy) и файловый транспорт baseline/deploy.result —
// ответственность deploy-стадии (срез S2). Классификатор — чистая функция
// от снимков, тестируется таблицей на все классы.
package bindings

import (
	"fmt"
	"sort"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// Key — ключ привязки в едином пространстве: MAC устройства (lower-normalized,
// как его отдаёт ParseHotspotBindings) с префиксом "dev:" или ndm-имя сегмента
// (РОВНО как в running-config, не description — bug 3de63d9e) с префиксом
// "seg:". Префикс делает род ключа самодеским в baseline/deploy.result и
// исключает коллизию пространств при сортировке.
type Key string

const (
	DevicePrefix  = "dev:"
	SegmentPrefix = "seg:"
)

// DeviceKey / SegmentKey — конструкторы ключей. MAC нормализуется в lower
// здесь же (единая точка): живой парсер тоже отдаёт lower, декларация — нет.
func DeviceKey(mac string) Key   { return Key(DevicePrefix + strings.ToLower(strings.TrimSpace(mac))) }
func SegmentKey(name string) Key { return Key(SegmentPrefix + strings.TrimSpace(name)) }

// IsDevice — род ключа.
func (k Key) IsDevice() bool { return strings.HasPrefix(string(k), DevicePrefix) }

// Raw — значение без префикса: MAC или ndm-имя сегмента (для ndm-вербов
// и правки kgate.yaml).
func (k Key) Raw() string {
	if k.IsDevice() {
		return strings.TrimPrefix(string(k), DevicePrefix)
	}
	return strings.TrimPrefix(string(k), SegmentPrefix)
}

// Type — человекочитаемый род ключа для дифф-таблицы.
func (k Key) Type() string {
	if k.IsDevice() {
		return "устройство"
	}
	return "сегмент"
}

// Validate — ключ обязан нести префикс и непустое значение: битый ключ в
// baseline/deploy.result = битые данные, а не «нет привязки» (fail-loud:
// потребитель трактует ошибку парсинга как «B неизвестен», а не молча
// выбрасывает строки).
func (k Key) Validate() error {
	if !k.IsDevice() && !strings.HasPrefix(string(k), SegmentPrefix) {
		return fmt.Errorf("ключ %q без префикса %s/%s", string(k), DevicePrefix, SegmentPrefix)
	}
	if k.Raw() == "" {
		return fmt.Errorf("пустое значение ключа %q", string(k))
	}
	if k.IsDevice() && !policy.ValidMAC(k.Raw()) {
		return fmt.Errorf("ключ %q: MAC не похож на aa:bb:cc:dd:ee:ff", string(k))
	}
	return nil
}

// Snapshot — снимок привязок: ключ → фактическая политика (VPN|NO-VPN).
// Отсутствие ключа = Ø = привязки нет; декларационный сентинел "none"
// нормализуется в Ø до классификации (NormalizePolicy): в running-config
// «привязка none» не существует, unbind — отсутствие строки.
type Snapshot map[Key]string

// Snapshots — три снимка одного состояния per-ключ:
//
//	D — декларация (kgate.yaml policies.devices/segments);
//	B — baseline («что kgate сам записал», /opt/etc/kgate/policy-baseline.json);
//	L — live (show running-config через ParseHotspotBindings/ParseSegmentBindings).
//
// BaselineKnown=false — baseline-файл отсутствует или не читается: B не факт,
// классификатор не имеет права выдумывать «kgate сам записал» и помечает
// расходящиеся строки как ClassUB («B неизвестен», решение = keep по умолчанию).
type Snapshots struct {
	D, B, L       Snapshot
	BaselineKnown bool
}

// Class — класс дрейфа строки (спека policy-drift-diff).
type Class int

const (
	// ClassC0 — L==D: живое совпадает с декларацией, no-op (baseline не важен:
	// применять нечего, даже если B разъехался — например после set-* демона).
	ClassC0 Class = iota
	// ClassC1 — L==B, D≠B: живое = то, что kgate сам записал, декларация с тех
	// пор изменилась. Штатная декларационная дельта — применяется ТИХО (это не
	// перезаписывание чужого: живое было написано самим kgate). Сюда же попадает
	// свежее применение (B=Ø, L=Ø, D≠Ø) — первый деплой не задаёт вопросов.
	ClassC1
	// ClassU1 — L≠B, D==B: живое отклонилось от того, что kgate записал,
	// декларация не менялась — ручное изменение. Требует решения.
	ClassU1
	// ClassU2 — L≠B, D≠B, L≠D: менялись и руки, и декларация — конфликт.
	ClassU2
	// ClassU3 — L≠Ø, D=Ø, B=Ø: живая привязка, которой kgate не писал и которой
	// нет в декларации — ручное добавление.
	ClassU3
	// ClassU4 — D≠Ø, B≠Ø, L=Ø: привязка была (kgate записывал), живое пропало —
	// ручное удаление; «ndm снёс» (прошивка/сброс) сознательно НЕ отличать —
	// сворачивается сюда (спека). Разрешение по умолчанию авторежима (non-tty/
	// --yes без bulk-флагов) с v1.19.2 — РЕСТАВРАЦИЯ декларации, не keep:
	// снос kgate-записи без ведома утилиты — штатный слепок поля (компонент
	// «Клиент прокси», реаквация ndm), а не воля владельца; разрешение — в
	// deploy/policies_drift.go (resolveDrift), границы — docs/admin/operations.md.
	ClassU4
	// ClassK1 — ключ в deploy.result последнего деплоя: ndm ОТКЛОНИЛ верб
	// применения. Не ручное действие — K1 перекрывает U-класс (иначе отказ ndm
	// выглядел бы как «ручное удаление» и вводил оператора в заблуждение).
	ClassK1
	// ClassUB — baseline неизвестен (нет/битый файл) при L≠D: различить
	// «декларация изменилась» от «руки» невозможно — решение по умолчанию keep.
	ClassUB
)

// String — короткий код класса для дифф-таблицы и лога.
func (c Class) String() string {
	switch c {
	case ClassC0:
		return "C0"
	case ClassC1:
		return "C1"
	case ClassU1:
		return "U1"
	case ClassU2:
		return "U2"
	case ClassU3:
		return "U3"
	case ClassU4:
		return "U4"
	case ClassK1:
		return "K1"
	case ClassUB:
		return "UB"
	}
	return "?"
}

// Human — человекочитаемая расшифровка класса (вторая колонка дифф-таблицы).
func (c Class) Human() string {
	switch c {
	case ClassC0:
		return "сходится с декларацией"
	case ClassC1:
		return "декларация изменилась — применится тихо"
	case ClassU1:
		return "ручное изменение"
	case ClassU2:
		return "конфликт: менялись и руки, и декларация"
	case ClassU3:
		return "ручное добавление (вне декларации)"
	case ClassU4:
		return "ручное удаление (или ndm снёс)"
	case ClassK1:
		return "отклонён ndm при прошлом деплое"
	case ClassUB:
		return "baseline неизвестен — решение по умолчанию keep"
	}
	return "?"
}

// Row — одна строка классификации: ключ, значения трёх снимков ("" = Ø) и класс.
type Row struct {
	Key     Key
	D, B, L string
	Class   Class
	// Note — причина для K1 (текст вербального отказа ndm из deploy.result)
	// и прочие пояснения; пусто для остальных классов.
	Note string
}

// NeedsDecision — строка требует явного решения оператора: все U-классы, K1
// и «B неизвестен». C0/C1 решаются молча (no-op / штатный тихий apply).
func (r Row) NeedsDecision() bool {
	return r.Class != ClassC0 && r.Class != ClassC1
}

// NormalizePolicy приводит декларационное значение к пространству снимков:
// "none" — CLI/API-сентинел снятия привязки, НЕ ndm-политика (верб — no-форма,
// в running-config привязка исчезает) → Ø. Пустое входное тоже Ø.
func NormalizePolicy(v string) string {
	if v == policy.PolicyNone {
		return ""
	}
	return v
}

// DeclaredSnapshot — D-снимок из декларации kgate.yaml: MAC нормализуется
// в lower (DeviceKey), сентинел "none" → Ø (NormalizePolicy): unbind-интент
// в живом running-config выражается ОТСУТСТВИЕМ привязки. Чистая функция —
// общая для deploy-стадии и read-only доктора (единая нормализация).
func DeclaredSnapshot(p model.Policies) Snapshot {
	s := Snapshot{}
	for seg, pol := range p.Segments {
		s[SegmentKey(seg)] = NormalizePolicy(pol)
	}
	for _, d := range p.Devices {
		s[DeviceKey(d.MAC)] = NormalizePolicy(d.Policy)
	}
	return s
}

// ClonePolicies — глубокая копия декларации policies (maps и срез devices
// независимы). Нужна обоим мержам v1.19.2: deploy-merge роутерной секции в
// рендер не должен алиасить ноутбучный конфиг в памяти (shallow-копия
// Config разделяет maps/slice), и наоборот — писатель yaml-адопта демона.
func ClonePolicies(p model.Policies) model.Policies {
	out := model.Policies{IPv6: p.IPv6}
	if p.Segments != nil {
		out.Segments = make(map[string]string, len(p.Segments))
		for k, v := range p.Segments {
			out.Segments[k] = v
		}
	}
	if p.SegmentBindings != nil {
		out.SegmentBindings = make(map[string]model.SegmentPolicy, len(p.SegmentBindings))
		for k, v := range p.SegmentBindings {
			out.SegmentBindings[k] = v
		}
	}
	if p.Devices != nil {
		out.Devices = make([]model.DevicePolicy, len(p.Devices))
		copy(out.Devices, p.Devices)
	}
	return out
}

// LiveSnapshot — L-снимок из running-config (парсеры internal/policy — те же,
// что у демона: единый источник истины по привязкам; сегменты — ndm-имена,
// устройства — lower MAC).
func LiveSnapshot(runCfg string) Snapshot {
	s := Snapshot{}
	for seg, pol := range policy.ParseSegmentBindings(runCfg) {
		s[SegmentKey(seg)] = pol
	}
	for mac, pol := range policy.ParseHotspotBindings(runCfg) {
		s[DeviceKey(mac)] = pol
	}
	return s
}

// Classify — ЧИСТАЯ функция классификации дрейфа: на входе три снимка и
// rejected (ключ → вербальная причина отказа ndm из deploy.result последнего
// деплоя), на выходе детерминированно отсортированный список строк (по строковому
// ключу: dev: перед seg:). Ключи с D==B==L==Ø (ничьё) не попадают в вывод.
//
// Порядок проверки per-ключ (каждый шаг видит инварианты предыдущих):
//  1. L==D            → C0 (сошлось; в т.ч. после усыновления/чужого set-*)
//  2. B неизвестен     → UB (различать «декларация изменилась» и «руки» нечем)
//  3. ключ в rejected  → K1 (перекрывает U-классы: отказ ndm — не ручное действие)
//  4. L==B            → C1 (живое = kgate-запись: штатный тихий apply декларации,
//     сюда же попадает свежее применение B=Ø, L=Ø, D≠Ø и снятие B≠Ø, L=Ø,
//     D=Ø — «kgate писал, декларация отвязала»)
//  5. L=Ø, D≠Ø, B≠Ø    → U4 (ДО проверки D==B: «ndm снёс» при D==B сворачивается
//     сюда же — не отличать, спека)
//  6. D==B            → U1 (руки отклонили kgate-запись); ветка D==B==Ø при L≠Ø
//     выделена в U3 (ручное добавление — у adopt особая механика)
//  7. остаток          → U2 (менялись и руки, и декларация)
func Classify(s Snapshots, rejected map[Key]string) []Row {
	keys := map[Key]bool{}
	for k := range s.D {
		keys[k] = true
	}
	for k := range s.B {
		keys[k] = true
	}
	for k := range s.L {
		keys[k] = true
	}
	for k := range rejected {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, string(k))
	}
	sort.Strings(sorted)

	rows := make([]Row, 0, len(sorted))
	for _, ks := range sorted {
		k := Key(ks)
		d, b, l := s.D[k], s.B[k], s.L[k]
		if d == "" && b == "" && l == "" && !hasKey(rejected, k) {
			continue // ничья привязка: нет ни в декларации, ни в baseline, ни в живом
		}
		row := Row{Key: k, D: d, B: b, L: l}
		switch {
		case d == l:
			row.Class = ClassC0 // отработало бы и дальше, но L==D — финал в любом случае
		case !s.BaselineKnown:
			row.Class = ClassUB
		case hasKey(rejected, k):
			// K1: причина может быть пустой (парсер deploy.result не обязан её
			// хранить) — класс ставит сам факт отказа, текст только поясняет.
			// Классификацию K1 не меняем (ревью P3-2), но когда отклонённый верб
			// был ТИХИМ apply изменившейся декларации (l==b, d≠b), оператор в
			// интерактивном resolve обязан видеть полный расклад — иначе повтор
			// отклонённого верба выглядит единственной опцией.
			row.Class = ClassK1
			row.Note = rejected[k]
			if row.Note == "" {
				row.Note = "верб применения отклонён ndm (deploy.result)"
			}
			if l == b && d != b {
				row.Note += "; декларация тоже изменилась"
			}
		case l == b:
			row.Class = ClassC1
		case l == "" && d != "" && b != "":
			row.Class = ClassU4
		case d == b:
			if d == "" {
				row.Class = ClassU3
			} else {
				row.Class = ClassU1
			}
		default:
			row.Class = ClassU2
		}
		rows = append(rows, row)
	}
	return rows
}

// hasKey — presence-проверка независимо от значения (rejected с пустой
// причиной всё ещё K1).
func hasKey(m map[Key]string, k Key) bool {
	_, ok := m[k]
	return ok
}

// Resolution — авто-решение по одной дрейф-строке БЕЗ оператора (единая
// матрица для deploy resolveDrift и boot-drift демона: одна семантика на
// всех поверхностях, K7-B).
type Resolution int

const (
	// ResKeep — живое не трогать (U1/U2/U3/UB/K1: руки, конфликт, «B
	// неизвестен», отказ ndm — без явного решения не переписываются).
	ResKeep Resolution = iota
	// ResRestore — вернуть декларацию (U4: привязка была записана kgate,
	// живое исчезло без ведома утилиты — ndm-снос/реаквация компонента,
	// не воля владельца).
	ResRestore
)

// String — короткий код для логов (boot-drift демона).
func (r Resolution) String() string {
	if r == ResRestore {
		return "restore"
	}
	return "keep"
}

// DefaultResolutions — матрица АВТОРАЗРЕШЕНИЯ дрейфа без оператора
// (v1.19.2 D3 + доктрина владельца 25.12, карточка e3cf2421): U4 —
// реставрация из декларации (цепочка восстановления: device-явная →
// сегментная → дефолтная; значение U4-строки — device-явная декларация),
// остальные строки — keep. СНОС ПО ВОЛЕ владельца (kgate policy set
// <объект> none) в эту матрицу не попадает ВООБЩЕ: после set+adopt
// декларация несёт sentinel none → D=Ø, и ключ либо не даёт строки
// (D=B=L=Ø), либо сходится (C0) — снесённое по воле наследует сегмент/
// дефолт автоматически, деплой его НЕ возвращает.
func DefaultResolutions(rows []Row) map[Key]Resolution {
	out := make(map[Key]Resolution, len(rows))
	for _, r := range rows {
		if r.Class == ClassU4 {
			out[r.Key] = ResRestore
			continue
		}
		out[r.Key] = ResKeep
	}
	return out
}

// DecisionRows — только строки, требующие решения оператора (дифф-таблица
// деплой-стадии). Порядок сохранён (детерминизм консоли).
func DecisionRows(rows []Row) []Row {
	out := make([]Row, 0, len(rows))
	for _, r := range rows {
		if r.NeedsDecision() {
			out = append(out, r)
		}
	}
	return out
}
