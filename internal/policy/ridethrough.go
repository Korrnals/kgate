package policy

// RIDE-THROUGH (v1.18.9 нога B — snx 3560b9ca; v1.18.10 — живые биндинги):
// поле 8 дней journal'ом доказало «смерти SNX-транспортов только в окна
// kgate-операций»: рестарт стека убивает путь политики VPN, а долгоживущие
// транспорты (SNX к vpn-gw-1.komus.net) не автореконнектятся. Механизм: на
// окно рестарта VPN-устройства ВРЕМЕННО переводятся на direct, после
// подтверждённого подъёма возвращаются.
//
// УРОК ПОЛЯ 23.12 (v1.18.10): v1 строил окно из явных host-биндингов
// (`host <MAC> policy VPN` в running-config) и снимал их unbind-вербом. На
// живой политике с сегментным биндингом (`policy Home VPN`) это молча не
// работает ДВОЯКО: (1) устройство без host-биндинга — iPhone, VPN через
// наследование сегмента — окну невидимо; (2) unbind явного биндинга
// НЕ выводит устройство на direct — оно падает обратно в VPN-наследование
// сегмента (ТВ/core-51 в Home оставались в VPN на всё окно). Окно защищало
// только декларации, совпадающие с живыми host-биндингами вне VPN-сегментов.
//
// ФИКС v1.18.10 — окно строится из ЖИВОЙ эффективной VPN-принадлежности
// (CaptureRideThrough): running-config host-биндинги ∪ эффективный `policy:`
// association-рендера ∪ вывод сегментного наследования (design-рендер с
// пустым `policy:` + `policy <seg> VPN`). Временный верб окна — явный
// `host <MAC> policy NO-VPN` (привязка устройства перекрывает сегмент —
// документированный приоритет ndm, поле проверило 22.12): uniform для обоих
// классов, работает и под VPN-сегментом, и вне его. Возврат — из стейта
// окна (снимок ПРЕД-оконных host-биндингов): явный класс → rebind VPN,
// наследованный класс (none) → снятие временной привязки (наследование
// сегмента возвращается само).
//
// YAML-декларация — НЕ самостоятельный источник захвата: она входит в окно
// через свою живую материализацию (running-config host-биндинги, которые
// держит декларативная стадия Policies) и как fallback при деградировавшем
// чтении рендера hotspot (захват сужается до host-биндингов = поведение
// v1.18.9). Захват «из декларации в обход живого» запрещён осознанно:
// возврат такого окна молча применил бы декларацию поверх операторского
// keep-дрейфа (деплой не меняет policy-стейт молча).
//
// Этот файл — чистая модель окна: захват (классы), стейт-конверт, вербы
// открытия/возврата. Исполнители — daemon (toggle/tick) и deploy CLI (окно
// рестарта Services); verb-генерация — существующие BindDeviceCmd.
//
// Нога-D-координация волны v1.18.9: нога D (ux-tails) владеет enforce-
// поверхностью policy/; настоящий файл добавляет НЕЗАВИСИМЫЕ ride-through
// функции (общих символов нет) — «разные функции в policy/ допустимы,
// документируй» (бриф ноги B).
//
// Границы (осознанные): САМИ сегментные биндинги окно не переворачивает
// (переворот сегмента двигает ВСЕ устройства сразу, включая NO-VPN-
// исключения — вместо этого per-host временные привязки); OFFLINE-устройство
// под VPN-сегментом без host-биндинга неперечислимо (его нет ни в рендере
// hotspot, ни в running-config) — защита появляется, когда устройство
// регистрируется; движковые крэши — НЕ окно (анти-шторм ndm, отдельный
// тикет).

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

// RideThroughState — снимок ПРЕД-оконных host-биндингов захваченных
// устройств. Возврат = восстановить каждый MAC в его записанное состояние
// (RideThroughRestoreCmd): "VPN" → явный rebind VPN; "none" → снятие
// временной NO-VPN-привязки (устройство возвращается в наследование
// сегмента, каким оно было до окна).
//
// Совместимость: файлы окон v1.18.9 несут только "VPN" (захват явных
// биндингов, временный верб — unbind) — новый исполнитель закрывает их
// честно: отсутствие биндинга в окне для класса "VPN" = легаси-unbind,
// возврат тем же rebind VPN (см. guard'ы исполнителей).
type RideThroughState struct {
	// Captured — mac (lowercase, как отдаёт ParseHotspotBindings) →
	// пред-оконный host-биндинг: PolicyVPN ("VPN") = явная привязка;
	// PolicyNone ("none") = привязки не было (эффективный VPN через
	// наследование сегмента).
	Captured map[string]string `json:"captured"`
	// OpenedAt — UTC RFC3339 момент открытия (диагностика: кто/когда оставил
	// окно; исполнитель отката содержимое не интерпретирует).
	OpenedAt string `json:"opened_at,omitempty"`
}

// MarshalRideThroughState сериализует стейт окна (пишется ДО временных
// NO-VPN-вербов — крах посреди окна обязан оставлять восстановимый след).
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
// захваченные привязки = недопустимо), loud surface наверх. Значения политик
// валидируются ndm-барьером (из стейта они попадают в вербы возврата).
func ParseRideThroughState(b []byte) (RideThroughState, error) {
	var s RideThroughState
	if err := json.Unmarshal(b, &s); err != nil {
		return RideThroughState{}, fmt.Errorf("ride-through: стейт окна не разбирается: %w", err)
	}
	if len(s.Captured) == 0 {
		return RideThroughState{}, fmt.Errorf("ride-through: стейт окна без захваченных устройств")
	}
	for mac, pol := range s.Captured {
		if !ValidMAC(mac) {
			return RideThroughState{}, fmt.Errorf("ride-through: в стейте окна MAC %q не похож на MAC — стейт отброшен", mac)
		}
		if !ValidPolicyName(pol) {
			return RideThroughState{}, fmt.Errorf("ride-through: в стейте окна политика %q у %s вне ndm-барьера — стейт отброшен", pol, mac)
		}
	}
	return s, nil
}

// CaptureRideThrough строит захват окна из ЖИВЫХ источников (урок поля
// 23.12 — см. шапку файла). Возвращает map(mac → пред-оконный host-биндинг):
// PolicyVPN = явная привязка `host <mac> policy VPN`; PolicyNone = привязки
// нет, эффективный VPN через наследование/рендер.
//
//   - hosts — хосты рендера `show ip hotspot` (association-рендер несёт
//     эффективный Policy, design-рендер — пустой Policy + привязку Segment);
//   - bindings — `host <mac> policy <NAME>` из running-config (источник
//     явных привязок; покрывает и OFFLINE-устройства, которых нет в
//     рендере hotspot);
//   - segBinds — `policy <seg> <VPN|NO-VPN>` из running-config (вывод
//     сегментного наследования для design-рендера с пустым policy:).
//
// Правила класса (явный биндинг ВСЕГДА перекрывает рендер — приоритет ndm):
//  1. bindings[mac] == VPN → захват "VPN" (даже без строки в hosts — offline);
//  2. bindings[mac] существует и != VPN → НЕ захват (устройство не в VPN);
//  3. биндинга нет: hosts-Policy == VPN (association-рендер) ИЛИ
//     segBinds[hosts-Segment] == VPN (design-рендер) → захват "none";
//  4. прочее — не захват.
//
// Мусор рендера (пустой/невалидный MAC) не рождает верб. active=false
// (спящие зарегистрированные) захватываются: устройство может проснуться
// в окне — защищаем по регистрации, не по активности.
func CaptureRideThrough(hosts []Host, bindings, segBinds map[string]string) map[string]string {
	out := map[string]string{}
	for mac, pol := range bindings {
		if pol == PolicyVPN && ValidMAC(mac) {
			out[mac] = PolicyVPN // явный биндинг: offline или online — неважно
		}
	}
	for _, h := range hosts {
		if h.MAC == "" || !ValidMAC(h.MAC) {
			continue // мусор ndm-рендера не должен рождать bind-вербы
		}
		if _, explicit := bindings[h.MAC]; explicit {
			continue // явный биндинг уже решён правилом 1/2 — рендер не перекрывает его
		}
		inherited := h.Policy == PolicyVPN ||
			(h.Policy == "" && h.Segment != "" && segBinds[h.Segment] == PolicyVPN)
		if inherited {
			out[h.MAC] = PolicyNone // эффективный VPN без host-биндинга (наследование)
		}
	}
	return out
}

// RideThroughOpenCmd — временный верб окна: явная привязка NO-VPN (direct).
// Uniform для обоих классов: host-привязка перекрывает сегментное
// наследование, поэтому верб выводит на direct и устройство под VPN-
// сегментом (урок 23.12: голый unbind падал обратно в VPN сегмента).
// Требует существующего в ndm объекта политики NO-VPN (создают
// ndm-commands.sh/Policies; отказ ndm исполнители поверхают громко).
func RideThroughOpenCmd(mac string) (string, error) {
	return BindDeviceCmd(mac, PolicyNoVPN)
}

// RideThroughRestoreCmd — верб возврата из стейта окна: captured == "none"
// → снятие временной привязки (prefix no-form; наследование сегмента
// возвращается само), иначе → явная привязка в captured-политику (v1.18.10:
// "VPN"; формат честен и к будущим классам окон).
func RideThroughRestoreCmd(mac, captured string) (string, error) {
	if captured == PolicyNone {
		return BindDeviceCmd(mac, "")
	}
	return BindDeviceCmd(mac, captured)
}

// NowUTC — часы окна (var — сеам тестов: детерминированный OpenedAt).
var NowUTC = func() string { return time.Now().UTC().Format(time.RFC3339) }
