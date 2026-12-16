package bindings

import (
	"bytes"
	"testing"
)

// Round-trip baseline: парс → рендер байт-в-байт (детерминизм — основа
// дисциплины «запись только при изменении», flash-износ).
func TestBaselineRoundTrip(t *testing.T) {
	b := NewBaseline()
	b.Set(DeviceKey(macA), "NO-VPN")
	b.Set(SegmentKey(segA), "VPN")
	data, err := b.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	parsed, err := ParseBaseline(data)
	if err != nil {
		t.Fatalf("ParseBaseline: %v", err)
	}
	again, _ := parsed.JSON()
	if !bytes.Equal(data, again) {
		t.Fatalf("рендер недетерминирован:\n%s\n%s", data, again)
	}
	// отсортированные ключи в байтах (обнаруживается глазами в diff'е файла)
	if !bytes.Contains(data, []byte(`"devices":{"`)) {
		t.Fatalf("неожиданная форма JSON: %s", data)
	}
}

// Set с Ø удаляет ключ: baseline хранит только фактические привязки.
func TestBaselineSetDelete(t *testing.T) {
	b := NewBaseline()
	b.Set(DeviceKey(macA), "VPN")
	b.Set(DeviceKey(macA), "") // unbind
	if !b.Empty() {
		t.Fatalf("Ø-запись не удалена: %v", b.Devices)
	}
	b.Set(SegmentKey(segA), "NO-VPN")
	if b.Empty() || b.Segments[segA] != "NO-VPN" {
		t.Fatalf("сегментная запись потеряна: %v", b.Segments)
	}
}

// Snapshot: раздельные карты → префиксные ключи.
func TestBaselineSnapshot(t *testing.T) {
	b := NewBaseline()
	b.Devices[macA] = "NO-VPN"
	b.Segments[segA] = "VPN"
	s := b.Snapshot()
	if s[DeviceKey(macA)] != "NO-VPN" || s[SegmentKey(segA)] != "VPN" {
		t.Fatalf("снимок baseline сломан: %v", s)
	}
	if len(s) != 2 {
		t.Fatalf("лишние ключи в снимке: %v", s)
	}
}

// Пустой/отсутствующий вход — легитимный «файла нет», без ошибки.
func TestParseBaseline_Empty(t *testing.T) {
	for _, in := range [][]byte{nil, []byte("")} {
		b, err := ParseBaseline(in)
		if err != nil {
			t.Fatalf("пустой baseline не должен быть ошибкой: %v", err)
		}
		if !b.Empty() {
			t.Fatalf("пустой baseline должен быть Empty: %v", b)
		}
	}
}

// Битый baseline — громкая ошибка: потребитель обязан перейти в «B неизвестен».
func TestParseBaseline_Corrupt(t *testing.T) {
	for _, in := range []string{
		"{not json",
		`{"devices":{"aa:bb:cc:dd:ee:ff":"MUSIC"}}`, // мусорное значение политики
		`{"segments":{"Home":"none"}}`,              // none не живёт в baseline
		`{"devices":{"":"VPN"}}`,                    // пустой MAC
		`{"segments":{"":"VPN"}}`,                   // пустое имя сегмента
		`{"devices":{"not-a-mac":"VPN"}}`,           // MAC не по форме (ревью P2-2)
		`{"segments":{"Bad\";rm -rf":"VPN"}}`,       // сегмент не ndm-токен (ревью P2-2)
		`{"segments":{"Home.wifi":"VPN"}}`,          // точка вне ndm-токена
	} {
		if _, err := ParseBaseline([]byte(in)); err == nil {
			t.Fatalf("битый baseline %q принят без ошибки", in)
		}
	}
}

// Ревью P3-R3: рукописный mixed-case MAC канонизируется в lower ПРИ ЧТЕНИИ.
// Без канонизации baselineCopy+Set записали бы рядом lower-двойника, которого
// свип не обновляет, — верхнерегистровый призрак жил бы в файле вечно.
func TestParseBaselineCanonicalizesMACCase(t *testing.T) {
	b, err := ParseBaseline([]byte(`{"devices":{"54:AE:BC:9C:DE:BF":"VPN"},"segments":{}}`))
	if err != nil {
		t.Fatalf("mixed-case MAC обязан читаться (ValidMAC регистр-нечувствителен): %v", err)
	}
	if b.Devices[macA] != "VPN" || len(b.Devices) != 1 {
		t.Fatalf("ключ не канонизирован в lower: %v", b.Devices)
	}
	// классификация: снимок несёт тот же lower-ключ
	s := b.Snapshot()
	if s[DeviceKey(macA)] != "VPN" || len(s) != 1 {
		t.Fatalf("снимок после канонизации сломан: %v", s)
	}
	// свип: Set поверх канонизированного baseline НЕ плодит двойника
	b.Set(DeviceKey("54:AE:BC:9C:DE:BF"), "NO-VPN")
	if len(b.Devices) != 1 || b.Devices[macA] != "NO-VPN" {
		t.Fatalf("Set создал дубликат ключа: %v", b.Devices)
	}
}

// Round-trip deploy.result + сравнение Equal (дисциплина записи).
func TestDeployResultRoundTrip(t *testing.T) {
	dr := NewDeployResult()
	dr.Rejected[DeviceKey(macA)] = "error[7405602]: argument parse error"
	dr.Rejected[SegmentKey(segA)] = "system failed"
	data, err := dr.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	parsed, err := ParseDeployResult(data)
	if err != nil {
		t.Fatalf("ParseDeployResult: %v", err)
	}
	if !dr.Equal(parsed) || !parsed.Equal(dr) {
		t.Fatalf("Equal сломано: %v vs %v", dr, parsed)
	}
	again, _ := parsed.JSON()
	if !bytes.Equal(data, again) {
		t.Fatalf("рендер недетерминирован:\n%s\n%s", data, again)
	}
	if parsed.Rejected[DeviceKey(macA)] != "error[7405602]: argument parse error" {
		t.Fatalf("причина потери: %v", parsed.Rejected)
	}
}

// Пустой deploy.result — прошлый прогон без отказов (или файла нет).
func TestParseDeployResult_Empty(t *testing.T) {
	dr, err := ParseDeployResult(nil)
	if err != nil || len(dr.Rejected) != 0 {
		t.Fatalf("пустой deploy.result: %v %v", dr, err)
	}
}

// Битый deploy.result: мусор JSON / ключи без префиксов / MAC не по форме —
// ошибка (потребитель: WARN, K1 не учитывает).
func TestParseDeployResult_Corrupt(t *testing.T) {
	for _, in := range []string{
		"no json here",
		`{"rejected":{"Home":"error[7405600]"}}`,          // ключ без префикса
		`{"rejected":{"dev:not-a-mac":"error[7405600]"}}`, // MAC не по форме
		`{"rejected":{"dev:":"error[7405600]"}}`,          // пустое значение ключа
	} {
		if _, err := ParseDeployResult([]byte(in)); err == nil {
			t.Fatalf("битый deploy.result %q принят без ошибки", in)
		}
	}
}

// Equal на разных объёмах и причинах.
func TestDeployResultEqual(t *testing.T) {
	a := NewDeployResult()
	a.Rejected[DeviceKey(macA)] = "x"
	b := NewDeployResult()
	if a.Equal(b) {
		t.Fatal("разные объёмы не должны быть Equal")
	}
	b.Rejected[DeviceKey(macA)] = "y"
	if a.Equal(b) {
		t.Fatal("разные причины не должны быть Equal")
	}
	b.Rejected[DeviceKey(macA)] = "x"
	if !a.Equal(b) {
		t.Fatal("одинаковое содержимое должно быть Equal")
	}
	b.Rejected[SegmentKey(segA)] = "z"
	if a.Equal(b) {
		t.Fatal("лишний ключ не должен быть Equal")
	}
}
