// JSON-модели двух файлов на роутере (спека policy-drift-diff, срез S1):
//
//	/opt/etc/kgate/policy-baseline.json — baseline B(k) «что kgate сам записал»:
//	  перезаписывается ТОЛЬКО успешным apply политик деплоя (пост-чтение
//	  running-config), успешными policy set-* вызовами демона (v1.19.2,
//	  binding-persist D1: internal/daemon/policy_persist.go — идемпотентно,
//	  change-only) и adopt'ом. Файл — единственный способ отличить C1 (штатная
//	  декларационная дельта, тихий apply) от U1 (руки, спросить).
//	/opt/etc/kgate/deploy.result — ключи, отклонённые ndm при ПОСЛЕДНЕМ деплое
//	  (класс K1). Перезаписывается каждым прогоном deploy-стадии Policies:
//	  «последнего деплоя» = протухшие отказы не преследуют оператора.
//
// Запись обоих файлов — только при изменении содержимого (flash-износ:
// Keenetic пишет в один и тот же NAND). Для этого рендер детерминирован:
// encoding/json сортирует ключи map, поля — фиксированный порядок структуры,
// поэтому byte-equality старого и нового рендера честно отражает «изменилось».
package bindings

import (
	"encoding/json"
	"fmt"
	"sort"

	"kgate/internal/policy"
)

// BaselinePath — путь baseline-файла на роутере. Единая константа для обоих
// писателей (deploy-стадия Policies и демон policy set-*, v1.19.2): разъезд
// пути = два несходящихся baseline, хуже отсутствия файла.
const BaselinePath = "/opt/etc/kgate/policy-baseline.json"

// DeployResultPath — путь deploy.result на роутере (отказы ndm последнего
// деплоя, класс K1). Единая константа читателей (deploy-стадия Policies и
// read-only снапшот дрейфа демона /api/v1/policy/drift, area-6): та же
// дисциплина, что BaselinePath выше, — разъезд пути = два разных множества
// «отказов последнего деплоя», K1-класс перестаёт быть фактом.
const DeployResultPath = "/opt/etc/kgate/deploy.result"

// Baseline — содержимое policy-baseline.json. Значения — ТОЛЬКО фактические
// привязки VPN|NO-VPN (unbound-ключи в файл не попадают: B=Ø кодируется
// отсутствием ключа — «kgate последним успешным apply записал отсутствие
// привязки»). Раздельные карты devices/segments делают схему самодеской и
// дают прямой путь в Snapshot.
type Baseline struct {
	Devices  map[string]string `json:"devices"`  // MAC lower → политика
	Segments map[string]string `json:"segments"` // ndm-имя сегмента → политика
}

// NewBaseline — пустой baseline с инициализированными картами (nil-карты
// рендерились бы в null и ломали byte-equality сравнение «изменилось ли»).
func NewBaseline() Baseline {
	return Baseline{Devices: map[string]string{}, Segments: map[string]string{}}
}

// Empty — baseline пуст (ни одной записи).
func (b Baseline) Empty() bool {
	return len(b.Devices) == 0 && len(b.Segments) == 0
}

// JSON — детерминированный рендер (sorted keys — см. мотивацию в шапке файла).
func (b Baseline) JSON() ([]byte, error) {
	return json.Marshal(b)
}

// Snapshot — B-снимок из baseline (ключи с префиксами). Вызывается только для
// ИЗВЕСТНОГО baseline; неизвестный кодируется BaselineKnown=false на снимках.
func (b Baseline) Snapshot() Snapshot {
	s := Snapshot{}
	for mac, pol := range b.Devices {
		s[DeviceKey(mac)] = pol
	}
	for seg, pol := range b.Segments {
		s[SegmentKey(seg)] = pol
	}
	return s
}

// Set — точечное обновление записи (adopt: B(k) := живое). Пустая политика
// (Ø) УДАЛЯЕТ ключ: baseline хранит только фактические привязки.
func (b Baseline) Set(k Key, policy string) {
	if k.IsDevice() {
		if policy == "" {
			delete(b.Devices, k.Raw())
			return
		}
		b.Devices[k.Raw()] = policy
		return
	}
	if policy == "" {
		delete(b.Segments, k.Raw())
		return
	}
	b.Segments[k.Raw()] = policy
}

// ParseBaseline разбирает содержимое baseline-файла. Пустой вход — легитимный
// «файла нет» (первый деплой): возвращает пустой baseline БЕЗ ошибки — решает
// отсутствием «известности» потребитель. Битый JSON или мусорные значения —
// ошибка: потребитель обязан трактовать её как «B неизвестен» + WARN, а не
// выдумывать B (fail-loud).
//
// MAC-ключи канонизируются (lower) В ТОЧКЕ ЧТЕНИЯ тем же DeviceKey, которым
// пишут Set/свип/классификация (ревью P3-R3): рукописный «54:AE:…» прошёл бы
// Key.Validate (ValidMAC регистр-нечувствителен) и осел в карте сырым —
// baselineCopy+Set записали бы рядом lower-двойника, которого свип не
// обновляет, и верхнерегистровый призрак жил бы в файле вечно. Канонизация
// здесь делает baseline в памяти каноничным для всех потребителей; файл
// перепишется один раз (следующий успешный apply, дисциплина «при изменении»).
func ParseBaseline(data []byte) (Baseline, error) {
	b := NewBaseline()
	if len(data) == 0 {
		return b, nil
	}
	if err := json.Unmarshal(data, &b); err != nil {
		return NewBaseline(), fmt.Errorf("baseline: %w", err)
	}
	devices := make(map[string]string, len(b.Devices))
	for mac, pol := range b.Devices {
		// форма ключа валидируется тем же Key.Validate, что и deploy.result
		// (ревью P2-2): MAC не по форме — это битые данные, а не «нет записи»;
		// потребитель трактовал бы такой baseline как достоверный
		k := DeviceKey(mac)
		if err := k.Validate(); err != nil {
			return NewBaseline(), fmt.Errorf("baseline: devices: %w", err)
		}
		if !validBindingValue(pol) {
			return NewBaseline(), fmt.Errorf("baseline: devices[%q]: политика %q — разрешены VPN|NO-VPN", mac, pol)
		}
		devices[k.Raw()] = pol // lower-канон — см. мотивацию в шапке функции
	}
	b.Devices = devices
	for seg, pol := range b.Segments {
		if err := SegmentKey(seg).Validate(); err != nil {
			return NewBaseline(), fmt.Errorf("baseline: segments: %w", err)
		}
		// сегмент обязан быть ndm-токеном: имя уходит в вербы (`no ip hotspot
		// policy <seg>`) — токен вне [A-Za-z0-9_-] это parse error или инъекция
		if !policy.ValidPolicyName(seg) {
			return NewBaseline(), fmt.Errorf("baseline: segments[%q]: имя не ndm-токен (буквы/цифры/_/-)", seg)
		}
		if !validBindingValue(pol) {
			return NewBaseline(), fmt.Errorf("baseline: segments[%q]: политика %q — разрешены VPN|NO-VPN", seg, pol)
		}
	}
	return b, nil
}

// validBindingValue — значение baseline-привязки: только фактические ndm-
// политики (VPN|NO-VPN); "none" и пустое в файле не существуют (unbind =
// отсутствие ключа — см. Baseline).
func validBindingValue(v string) bool {
	return v == policy.PolicyVPN || v == policy.PolicyNoVPN
}

// DeployResult — содержимое deploy.result: ключи, отклонённые ndm при
// ПОСЛЕДНЕМ прогоне deploy-стадии Policies (класс K1) и вербальная причина.
// Эпохи/времени в файле НЕТ: он перезаписывается каждым прогоном, а «когда»
// даёт mtime; временная метка в JSON ломала бы byte-equality «изменилось ли»
// и заставляла бы писать файл на каждом прогоне (flash-износ).
type DeployResult struct {
	Rejected map[Key]string `json:"rejected"` // ключ → причина (вербальный отказ ndm)
}

// NewDeployResult — пустой результат (все вербы приняты).
func NewDeployResult() DeployResult {
	return DeployResult{Rejected: map[Key]string{}}
}

// JSON — детерминированный рендер.
func (dr DeployResult) JSON() ([]byte, error) {
	return json.Marshal(dr)
}

// Equal — содержательное сравнение (для дисциплины «пишем только при
// изменении»).
func (dr DeployResult) Equal(other DeployResult) bool {
	if len(dr.Rejected) != len(other.Rejected) {
		return false
	}
	for k, v := range dr.Rejected {
		ov, ok := other.Rejected[k]
		if !ok || ov != v {
			return false
		}
	}
	return true
}

// ParseDeployResult разбирает deploy.result. Пустой вход = файла нет / прошлый
// прогон без отказов — пустой результат без ошибки. Битый JSON или ключи без
// префиксов — ошибка (потребитель: WARN + K1 не учитывает — подсказка не имеет
// права вести за собой неверные классы).
func ParseDeployResult(data []byte) (DeployResult, error) {
	dr := NewDeployResult()
	if len(data) == 0 {
		return dr, nil
	}
	if err := json.Unmarshal(data, &dr); err != nil {
		return NewDeployResult(), fmt.Errorf("deploy.result: %w", err)
	}
	keys := make([]string, 0, len(dr.Rejected))
	for k := range dr.Rejected {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	for _, ks := range keys {
		if err := Key(ks).Validate(); err != nil {
			return NewDeployResult(), fmt.Errorf("deploy.result: %w", err)
		}
	}
	return dr, nil
}
