// Package osc — Operations Safety Contract (спека docs/spec-osc-v1.md,
// дизайн-гат ТехЛида 24.12): чистая модель каркаса безопасности операций.
// Директива владельца: «утилита не должна позволять что-то сломать;
// операция, после которой всё ломается, обязана сама откатиться и громко
// сообщить».
//
// Пакет БЕЗ I/O (паттерн internal/bindings): живые поверхности (ndm, кэш
// мониторов DNS, canary ndnproxy, файлы intent/config.json) приходят СЕАМАМИ
// (PVProbes, clock) от исполнителей — демон (daemon.snapshotHealth), CLI
// (клиентская нога фазы-2). Здесь живут только типы и решения:
//
//   - Snapshot — health-снапшот по осям §1.1 (proxy0+класс чтения,
//     dns_in+ndn+upstreams, ndnproxy canary, ndm/breaker sentinel, биндинги
//     живые, intent, sha256 живого config.json, route_guard apply-маркер);
//   - VerifyResult/AxisResult — результат post-verify по осям §1.2;
//   - ClassifyTransition/Decide — классификация было/стало (OSC-5: частичный
//     успех — не успех; red→red не регрессия; OSC-6 — не откатывать причину);
//   - Envelope/Verdict — рендер громкого конверта §1.3 (ROLLED BACK /
//     ROLLBACK FAILED, rc≠0-семантика на CLI-уровне).
package osc

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SnapshotSchema — версия схемы health-снапшота (поле schema в JSON и в
// ответе GET /api/v1/health-snapshot). Меняется при ЛЮБОМ изменении набора
// осей §1.1 — потребители (CLI фазы-2, rollback-исполнитель К2/К3) обязаны
// отказываться от чужой схемы (ParseSnapshot fail-loud), не додумывать.
const SnapshotSchema = "kgate.osc-snapshot/1"

// Axis — вердикт одной оси: зелёная/красная + человеческое пояснение.
// Красная ось ОБЯЗАНА нести причину (Detail) — «не доказано» ≠ «сломано
// молча» (OSC-2).
type Axis struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// UpstreamAxis — одна строка оси upstreams (id + state-машина монитора).
type UpstreamAxis struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// Snapshot — health-снапшот по осям §1.1 спеки. Снимается ДО мутации
// (OSC-1 pre-flight) и служит источником (а) сравнения PV «биндинги = HS» и
// (б) отката (формат Bindings = захват ride-through: mac → VPN|none —
// тот же формат, что у policy.RideThroughState.Captured). Порядок полей —
// контракт golden-схемы (internal/osc/testdata/golden-snapshot.json):
// менять поле = обновлять golden осознанно. Golden-фикстура несёт НАСЕЛЁННЫЙ
// bindings — снятие omitempty (v1.19.6) меняет только провод ПУСТОГО захвата
// ("bindings":{} вместо отсутствия ключа), байты golden не меняются
// (пересмотр осознанный, пустой провод запиннен osc_bindings_wire_test).
type Snapshot struct {
	Schema  string `json:"schema"`   // всегда SnapshotSchema (ParseSnapshot проверяет)
	Cmd     string `json:"cmd"`      // имя мутирующей команды (toggle|deploy|…), "api" для read-only ноги
	TakenAt string `json:"taken_at"` // RFC3339 UTC момент снятия

	// Proxy0 — состояние интерфейса + КЛАСС чтения (ndmread.go): «state: up»
	// от битого рендера отличается классом read=garbage — снапшот обязан
	// различать (урок task:pty-robust-v119x).
	Proxy0 Axis `json:"proxy0"`
	// DNSIn — dns-in (кэш монитора, НОЛЬ живых проб; stale = красный).
	DNSIn Axis `json:"dns_in"`
	// NdnProxy — canary ndnproxy (LAN не теряет DNS ни при каком исходе —
	// инцидент 24.12); кэш монитора, ноль живых проб.
	NdnProxy Axis `json:"ndnproxy"`
	// Upstreams — state-машины декларативных апстримов (кэш монитора).
	Upstreams []UpstreamAxis `json:"upstreams,omitempty"`
	// NDM — ndm/breaker sentinel: ERR-поверхность (сентинел breaker'а
	// ndm_budget.go в т.ч.) = красная с причиной. Мутация вслепую запрещена
	// (§4: ndm breaker до старта = pre-flight отказ).
	NDM Axis `json:"ndm"`
	// Bindings — живой захват VPN-принадлежности (policy.CaptureRideThrough:
	// running-config host-биндинги ∪ рендер hotspot): mac → VPN|none.
	// Источник отката (в) «re-bind из HS-захвата» (§2 toggle). omitempty
	// ЗАПРЕЩЁН (полевой фикс №3 v1.19.6, класс (б)): пустой захват — валидный
	// мир «0 привязок», omit съедал ключ из JSON → клиент nil → «HS-захват
	// недоступен (—)» → матрица «снос против pre-HS» → откат пустого мира.
	Bindings map[string]string `json:"bindings"`
	// BindingsError — захват не удался (ndm не ответил на show-пары):
	// снапшот обязателен, биндинги честно «неизвестны» — потребитель
	// (pre-flight) решает: отказ или --yes-эскейп (TL §8.4).
	BindingsError string `json:"bindings_error,omitempty"`
	// BindingsNote — захват удался, но НЕПОЛНЫЙ (K7-B, улика Т-3: pre-HS
	// после ребута видел 2/6 биндингов — гейт полноты rideThroughLiveChecked
	// не дополз до ожидания декларация ∪ baseline): сверка биндингов будет
	// неполной, потребители обязаны не читать пустоту как «привязок нет».
	// Пусто = полнота сошлась (или ожидания не было).
	BindingsNote string `json:"bindings_note,omitempty"`
	// Intent — операторский intent-файл: "up" | "down" | "" (файла нет).
	Intent string `json:"intent"`
	// ConfigSHA256 — sha256 живого config.json; "" = не посчитан (честно:
	// consumer pre-flight не примет пустоту как «конфиг совпадает»).
	ConfigSHA256 string `json:"config_sha256"`
	// RouteGuard — summary anti-loop guard'а последнего рендера
	// (summarizeTunGuard): маркер apply=* = инфраструктура применить
	// отказала (нога F1) — ось красная, зелёным НЕ заметается.
	RouteGuard string `json:"route_guard"`
	// ApplyMarker — RouteGuard содержит " apply=" (apply=write-failed |
	// check-rejected | swap-failed). PV «route_guard не в apply=*» идёт по
	// этому биту.
	ApplyMarker bool `json:"apply_marker"`
}

// MarshalSnapshot — каноничная сериализация артефакта osc-state. Ошибка —
// только от json (Snapshot не содержит несериализуемого): вызывающий
// (writeOscState) громчит наверх.
func MarshalSnapshot(s Snapshot) ([]byte, error) {
	if s.Schema == "" {
		s.Schema = SnapshotSchema // защита от ручной сборки без схемы
	}
	return json.Marshal(s)
}

// ParseSnapshot — разбор АРТЕФАКТА osc-state (голая форма Snapshot):
// чужая или пустая schema = ОШИБКА (fail-loud): rollback-исполнитель не
// имеет права интерпретировать снапшот неизвестной схемы как «старую
// добрую». НЕ принимает API-конверт {schema, snapshot}: schema-чек пройдёт
// по верхнему полю, а оси (ключ snapshot) молча потеряются → zero-value →
// ложный маркер OSC-2 (полевой класс «оси пустые», v1.19.5; regression-pin
// osc_envelope_test.go) — конверт разбирает ParseSnapshotEnvelope.
func ParseSnapshot(b []byte) (Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return Snapshot{}, fmt.Errorf("osc: снапшот не разбирается: %w", err)
	}
	if s.Schema != SnapshotSchema {
		return Snapshot{}, fmt.Errorf("osc: схема снапшота %q не поддерживается (ожидаю %s)", s.Schema, SnapshotSchema)
	}
	return s, nil
}

// ParseSnapshotEnvelope — разбор API-конверта GET /api/v1/health-snapshot
// (HealthSnapshotResponse{schema, snapshot}, daemon.go; контракт запинен
// osc_state_test.go). Схема конверта обязательна и канонична; ключ
// «snapshot» ОБЯЗАТЕЛЕН — его отсутствие/нечитаемость = fail-loud ошибка
// (тихий пропуск оставил бы zero-value оси с nil-ошибкой — полевой класс
// «оси пустые»). Пустое тело snapshot (нет taken_at и ни одной причины
// осей) — тоже fail-loud: легальной пустоты нет (daemon.go ставит taken_at
// безусловно). Внутри — обычный ParseSnapshot артефактной формы.
func ParseSnapshotEnvelope(b []byte) (Snapshot, error) {
	var env struct {
		Schema   string          `json:"schema"`
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return Snapshot{}, fmt.Errorf("osc: конверт health-snapshot не разбирается: %w", err)
	}
	if env.Schema != SnapshotSchema {
		return Snapshot{}, fmt.Errorf("osc: схема конверта %q не поддерживается (ожидаю %s)", env.Schema, SnapshotSchema)
	}
	if len(env.Snapshot) == 0 {
		return Snapshot{}, fmt.Errorf("osc: в конверте health-snapshot нет ключа snapshot — оси потеряны, ответ не соответствует контракту (полевой класс «оси пустые»)")
	}
	s, err := ParseSnapshot(env.Snapshot)
	if err != nil {
		return Snapshot{}, err
	}
	// Свёртка эвристики пустоты в парсер (re-review A1, P3-1): легальной
	// пустоты нет — демон ставит taken_at БЕЗУСЛОВНО (daemon.go
	// snapshotHealth), а красные оси несут причины (EnsureDetail на границе
	// исполнителя). Валидная схема без taken_at и без единой причины =
	// тело snapshot пустое/битое → fail-loud, а не zero-value с
	// nil-ошибкой (класс «оси пустые»).
	if SnapshotLooksEmpty(s) {
		return Snapshot{}, fmt.Errorf("osc: тело snapshot в конверте пустое/битое (нет taken_at и ни одной причины осей) — демон обязан ставить taken_at безусловно; ответ не соответствует контракту")
	}
	return s, nil
}

// SnapshotLooksEmpty — guard defense-in-depth: валидный по схеме снапшот,
// у которого НЕТ taken_at и ни одна ось не несёт ни вердикта, ни причины.
// Реальный снапшот демона всегда несёт taken_at (snapshotHealth ставит
// now) и населённые оси (EnsureDetail на границе исполнителя) — пустота
// = контракт нарушен (класс ловушки «оси пустые», v1.19.5), потребитель
// трактуёт как ошибку пробы (ретрай-ветка), не рендерит маркер OSC-2.
func SnapshotLooksEmpty(s Snapshot) bool {
	if strings.TrimSpace(s.TakenAt) != "" {
		return false
	}
	for _, a := range []Axis{s.Proxy0, s.DNSIn, s.NdnProxy, s.NDM} {
		if a.OK || strings.TrimSpace(a.Detail) != "" {
			return false
		}
	}
	return true
}

// SnapshotAge — возраст снапшота по TakenAt. Битый taken_at = ошибка:
// свежесть неизвестна ≠ свеж (fail-closed, потребитель решает).
func SnapshotAge(s Snapshot, now time.Time) (time.Duration, error) {
	t, err := time.Parse(time.RFC3339, s.TakenAt)
	if err != nil {
		return 0, fmt.Errorf("osc: taken_at %q не разбирается: %w", s.TakenAt, err)
	}
	return now.Sub(t), nil
}

// SnapshotFresh — снапшот жив (возраст ≤ ttl)? Битый taken_at = несвеж
// (fail-closed: TTL-артефакт с неизвестным возрастом откат-источником быть
// не может).
func SnapshotFresh(s Snapshot, now time.Time, ttl time.Duration) bool {
	age, err := SnapshotAge(s, now)
	if err != nil {
		return false
	}
	return age >= 0 && age <= ttl
}

// OscStateFileName — каноничное ИМЯ артефакта osc-state (без каталога):
// osc-state-<cmd>.json. cmd ограничен [a-z0-9_-]+ — имя попадает в путь
// рядом с intent-файлом, чужой символ = отказ (path-traversal guard), а не
// санитизация вслепую.
func OscStateFileName(cmd string) (string, error) {
	for _, r := range cmd {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return "", fmt.Errorf("osc: cmd %q вне [a-z0-9_-] — имя артефакта не строю", cmd)
		}
	}
	if cmd == "" {
		return "", fmt.Errorf("osc: пустой cmd — имя артефакта не строю")
	}
	return "osc-state-" + cmd + ".json", nil
}
