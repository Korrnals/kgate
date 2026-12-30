package client

// ru_devices_list_test.go — KGATE/P35 (ночной полигон F-1): «kgate ru
// devices list» обязан печатать ТЕКУЩИЙ СПИСОК exit_devices (как обещает
// help), а не байт-идентичный родительский режим-view (`kgate ru`).
// Прежняя реализация: action "list" делегировал в RUStatus — обещанного
// вывода не существовало вовсе.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestFormatRUDevicesTable(t *testing.T) {
	nonEmpty := formatRUDevices([]byte(`{"mode":"on","exit_devices":["abyss","phone"]}`))
	if !strings.Contains(nonEmpty, "exit_devices: 2 устройств") || !strings.Contains(nonEmpty, "abyss") || !strings.Contains(nonEmpty, "phone") {
		t.Fatalf("непустой список не отрендерился: %s", nonEmpty)
	}
	// dedicated view НЕ есть режим-view: родительских секций тут быть не должно
	for _, parentMarker := range []string{"режим:", "узел:", "узлы:"} {
		if strings.Contains(nonEmpty, parentMarker) {
			t.Errorf("list-view содержит родительский блок %q (класс P35):\n%s", parentMarker, nonEmpty)
		}
	}
	empty := formatRUDevices([]byte(`{"mode":"off","exit_devices":[]}`))
	if !strings.Contains(empty, "список пуст") || !strings.Contains(empty, "RU напрямую") {
		t.Fatalf("пустой список не виден честной констатацией: %s", empty)
	}
	// поле отсутствует (легаси-демон) — громкая констатация, не пустой вывод
	legacy := formatRUDevices([]byte(`{"mode":"off"}`))
	if !strings.Contains(legacy, "поле не отдаётся демоном") {
		t.Fatalf("легаси-ответ без честной строки: %s", legacy)
	}
	// не-JSON (мусор) — как есть, без украшений (прецедент formatRU)
	raw := formatRUDevices([]byte("не json"))
	if raw != "не json" {
		t.Fatalf("не-JSON обязан печататься как есть: %q", raw)
	}
}

// Сквозной behavioral-ассерт приёмки: вывод list ≠ вывод kgate ru на ОДНОМ
// и том же демоне (mTLS-httptest), и в list — обещанный список.
func TestRUDevicesList_DiffersFromParentView(t *testing.T) {
	body := `{"mode":"on","node":"auto","account":"не задана","iface":"eth3",` +
		`"exit_devices":["kids-tv","core-51"],` +
		`"fronts":[{"name":"cloud.ru","address":"176.109.101.84","auto":true}]}`
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ru" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, body)
	}))
	listOut := captureStdout(t, func() { RUDevices(c, "list", "") })
	statusOut := captureStdout(t, func() { RUStatus(c) })
	if strings.TrimSpace(listOut) == strings.TrimSpace(statusOut) {
		t.Fatalf("вывод `ru devices list` байт-идентичен родителю (репро P35):\n%s", listOut)
	}
	if !strings.Contains(listOut, "kids-tv") || !strings.Contains(listOut, "core-51") {
		t.Fatalf("list не печатает обещанный список exit_devices:\n%s", listOut)
	}
	if strings.Contains(listOut, "режим:") {
		t.Fatalf("list уехал в родительский режим-view:\n%s", listOut)
	}
	// родительский view остаётся полным (регрессия против обратного «исправления»)
	if !strings.Contains(statusOut, "режим:") || !strings.Contains(statusOut, "ru-exit:") {
		t.Fatalf("kgate ru потерял режим-view/строку списка:\n%s", statusOut)
	}
}
