package policy

// RIDE-THROUGH (v1.18.9, нога B — snx 3560b9ca): поле 8 дней journal'ом
// доказало «смерти SNX-транспортов только в окна kgate-операций»: рестарт
// стека убивает путь политики VPN, а долгоживущие транспорты (SNX к
// vpn-gw-1.komus.net) не автореконнектятся. Механизм: на окно рестарта
// VPN-устройства ВРЕМЕННО перепривязываются на direct (unbind — честный
// дефолт policy-v2 = ISP), после подтверждённого подъёма возвращаются.
//
// Этот файл — чистая модель окна: выбор VPN-устройств из живой таблицы и
// стейт-конверт (захваченные привязки). Верб-генерация — существующие
// BindDeviceCmd/BindSegmentCmd; исполнители — daemon (toggle/tick) и
// deploy CLI (окно рестарта Services).
//
// Нога-D-координация волны v1.18.9: нога D (ux-tails) владеет enforce-
// поверхностью policy/; настоящий файл добавляет НЕЗАВИСИМЫЕ ride-through
// функции (общих символов нет) — «разные функции в policy/ допустимы,
// документируй» (бриф ноги B).
//
// Граница v1 (осознанная): захватываются ТОЛЬКО host-биндинги (`host <MAC>
// policy VPN` в running-config). Сегментные VPN-биндинги (`policy <seg> VPN`)
// не трогаются: переворот сегмента двигает ВСЕ устройства сегмента, а
// поле-доказанный класс жертв — host-bound транспорты. Таблица демона
// (hotspotTable) сегментную политику на Host.Policy не наследует — хост под
// сегментным биндингом в VPNBoundHosts не попадёт. Follow-up: сегментное
// окно отдельным тикетом.

import (
	"encoding/json"
	"fmt"
	"time"
)

// RideThroughStateFile — каноничное ИМЯ файла окна (без каталога): демон
// кладёт его рядом с intent-файлом (/opt/etc/kgate/ridethrough.json), deploy
// CLI кладёт туда же. Один формат — два писателя: крах CLI посреди окна
// закрывает тик демона после рестарта (boot/tick recovery), штатно окно
// закрывает тот, кто открыл.
const RideThroughStateFile = "ridethrough.json"

// RideThroughState — захваченные привязки на момент открытия окна.
// Restore = rebind каждого MAC на его захваченную политику (v1 — всегда VPN:
// захват только VPN-bound, но формат хранит политику честно — если завтра
// появятся сегментные/NO-VPN окна, исполнитель отката не меняется).
type RideThroughState struct {
	// Captured — mac (lowercase, как отдаёт ParseHotspotBindings) → имя
	// политики, которое было у устройства до окна.
	Captured map[string]string `json:"captured"`
	// OpenedAt — UTC RFC3339 момент открытия (диагностика: кто/когда оставил
	// окно; исполнитель отката содержимое не интерпретирует).
	OpenedAt string `json:"opened_at,omitempty"`
}

// MarshalRideThroughState сериализует стейт окна (пишется ДО отunbind-вербов —
// крах посреди окна обязан оставлять восстановимый след).
func MarshalRideThroughState(s RideThroughState) ([]byte, error) {
	if len(s.Captured) == 0 {
		return nil, fmt.Errorf("ride-through: пустой стейт окна сериализовать нельзя (окно без устройств не открывается)")
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("ride-through: стейт окна не сериализуется: %w", err)
	}
	return b, nil
}

// ParseRideThroughState разбирает стейт окна с роутера. Битый/чужой JSON —
// ошибка: исполнитель отката НЕ удаляет файл по недоразумению (молча потерять
// захваченные привязки = недопустимо), loud surface наверх.
func ParseRideThroughState(b []byte) (RideThroughState, error) {
	var s RideThroughState
	if err := json.Unmarshal(b, &s); err != nil {
		return RideThroughState{}, fmt.Errorf("ride-through: стейт окна не разбирается: %w", err)
	}
	if len(s.Captured) == 0 {
		return RideThroughState{}, fmt.Errorf("ride-through: стейт окна без захваченных устройств")
	}
	for mac := range s.Captured {
		if !ValidMAC(mac) {
			return RideThroughState{}, fmt.Errorf("ride-through: в стейте окна MAC %q не похож на MAC — стейт отбракован", mac)
		}
	}
	return s, nil
}

// VPNBoundHosts отбирает из живой таблицы устройства с host-биндингом на
// политику VPN (см. границу v1 в шапке файла). Хосты без MAC пропускаются:
// мусор ndm-рендера не должен рождать bind-вербы.
func VPNBoundHosts(tbl Table) []Host {
	out := []Host{}
	for _, h := range tbl.Hosts {
		if h.Policy == PolicyVPN && h.MAC != "" && ValidMAC(h.MAC) {
			out = append(out, h)
		}
	}
	return out
}

// NowUTC — часы окна (var — сеам тестов: детерминированный OpenedAt).
var NowUTC = func() string { return time.Now().UTC().Format(time.RFC3339) }
