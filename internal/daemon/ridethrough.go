package daemon

// RIDE-THROUGH rebind window (v1.18.9, нога B — б1, snx 3560b9ca): на окно
// рестарта/выключения стека VPN-устройства временно перепривязываются на
// direct и возвращаются после подъёма. Поле: смерти SNX-транспортов
// кластеризуются ТОЛЬКО в окна kgate-операций (deploy/toggle), транспорты не
// автореконнектятся — устройство, просевшее в мёртвый путь политики VPN,
// теряет долгоживущие сессии.
//
// ОКНО (кто открывает/закрывает):
//   - toggle off → open ДО опускания Proxy0 (устройства уходят на direct,
//     переживают выключенный туннель); toggle on → close ПОСЛЕ успешного
//     подъёма (возврат в VPN);
//   - deploy CLI открывает окно СВОЙ (до рестарта Services, ssh-путь,
//     internal/deploy/ridethrough.go) и закрывает после финального автогейта;
//     крах CLI посреди окна закрывает rideThroughTick: демон после
//     рестарта (S99) видит файл окна и возвращает привязки при Proxy0 up;
//   - rideThroughTick в supervisorTick — гарантия закрытия для ВСЕХ окон
//     (в т.ч. toggle off при отклонённом ndm-вербе — окно закрылось бы
//     зря: тик вернёт всё на место за один интервал).
//
// CRASH-SAFETY: стейт-файл (policy.RideThroughStateFile, рядом с intent)
// пишется ДО отunbind-вербов; восстановление идемпотентно (ndm «set to the
// ALREADY-BOUND policy» не пишет вообще). Провал отдельных возвратов НЕ
// удаляет файл — тик повторит; неудачно исчезнувшим из hotspot устройствам
// строка снимается один раз (ретрай никогда не поможет).
//
// ГРАНИЦЫ (осознанные, v1): захват только host-биндингов VPN (сегментные —
// follow-up, шапка internal/policy/ridethrough.go); ride-through открывают
// только ОПЕРАЦИИ (toggle/deploy) — движковые крэши НЕ окно (флап-шторм
// ndm-записей хуже болезни; тикет отдельно); вердикт «поднялся» — Proxy0 up
// (здоровье туннеля ведут DNS-FAILOVER/RU-FAILOVER — их домен).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kgate/internal/policy"
)

// rideThroughPath — файл окна рядом с intent-файлом (тот же каталог, что и
// deploy.epoch): /opt/etc/kgate/ridethrough.json в проде; intentPath-сеам
// тестов переносит и его.
func (d *Daemon) rideThroughPath() string {
	return filepath.Join(filepath.Dir(d.intentFile()), policy.RideThroughStateFile)
}

// rideThroughOpen открывает окно: захват host-биндингов VPN → стейт-файл →
// unbind-вербы (direct) → save. Идемпотентно: открытое окно НЕ пере-
// захватывается (второй capture записал бы «direct» как исходное состояние —
// привязки были бы потеряны навсегда). Нет VPN-устройств — окна нет (и
// файла нет: tick/close честно ничего не делают). Ошибка открытия НЕ блокирует
// toggle (окно — оптимизация отказоустойчивости; читатель верба решает сам).
func (d *Daemon) rideThroughOpen(logger func(string)) error {
	path := d.rideThroughPath()
	if _, err := os.Stat(path); err == nil {
		logger("ride-through: окно уже открыто — повторный захват не делаю (идемпотентность)")
		return nil
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		return fmt.Errorf("таблица hotspot недоступна: %w", err)
	}
	hosts := policy.VPNBoundHosts(tbl)
	if len(hosts) == 0 {
		return nil // VPN-устройств нет — окно не нужно
	}
	state := policy.RideThroughState{Captured: map[string]string{}, OpenedAt: policy.NowUTC()}
	for _, h := range hosts {
		state.Captured[h.MAC] = policy.PolicyVPN
	}
	b, err := policy.MarshalRideThroughState(state)
	if err != nil {
		return err
	}
	// ФАЙЛ ПЕРЕД ВЕРБАМИ (crash-safety): крах после файла и до/посреди вербов
	// оставляет восстановимый след — тик вернёт привязки при Proxy0 up.
	if err := os.WriteFile(path, b, 0644); err != nil {
		return fmt.Errorf("стейт-файл окна не записан (%s): %w — окно НЕ открыто, вербы не делаю", path, err)
	}
	rebound, failed := 0, 0
	for _, h := range hosts {
		cmd, err := policy.BindDeviceCmd(h.MAC, "") // direct = unbind (prefix no-form)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			failed++
			logger(fmt.Sprintf("ride-through: %s (%s) НЕ переведён на direct: %v — возврат тиком всё равно вернёт (идемпотентно)", h.Hostname, h.MAC, err))
			continue
		}
		rebound++
	}
	if rebound > 0 {
		d.policySave()
	}
	if failed == len(hosts) {
		// ни один unbind не прошёл: устройства всё ещё в VPN — окно бессодержательно,
		// файл снимаем (не оставлять ложное «открытое окно» на ровном месте)
		os.Remove(path)
		return fmt.Errorf("ride-through: ни одно из %d устройств не переведено на direct — окно откачено", len(hosts))
	}
	logger(fmt.Sprintf("ride-through: окно открыто — %d/%d VPN-устройств на direct на время рестарта стека (файл %s)",
		rebound, len(hosts), path))
	return nil
}

// rideThroughClose закрывает окно: возврат захваченных привязок → save →
// удаление файла. Guard оператора: захваченный mac восстанавливается ТОЛЬКО
// если он сейчас unbound — правку привязки, сделанную В окне, окно не
// перебивает (громкая строка). Файл при частичном провале ОСТАЁТСЯ — тик
// повторит (ретрай безопасен: ndm set-to-bound не пишет).
func (d *Daemon) rideThroughClose(logger func(string)) error {
	path := d.rideThroughPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil // окна нет — идемпотентное закрытие (no-op)
	}
	state, err := policy.ParseRideThroughState(raw)
	if err != nil {
		// битый стейт молча удалять НЕЛЬЗЯ (потеря захваченных привязок):
		// громко каждый раз, пока оператор не разберётся
		return fmt.Errorf("%w — файл окна оставлен, удалю вручную после разбора", err)
	}
	tbl, err := d.hotspotTable()
	if err != nil {
		return fmt.Errorf("таблица hotspot недоступна — возврат отложен до следующего тика: %w", err)
	}
	current := map[string]string{}
	for _, h := range tbl.Hosts {
		current[h.MAC] = h.Policy
	}
	restored, skipped, dropped, failed := 0, 0, 0, 0
	for mac, pol := range state.Captured {
		cur, known := current[mac]
		if known && cur != "" {
			// оператор перевязал устройство ПОСЛЕ открытия окна — его воля сильнее окна
			skipped++
			logger(fmt.Sprintf("ride-through: %s уже перевязан в окне на %s — возврат на %s не делаю", mac, cur, pol))
			continue
		}
		cmd, err := policy.BindDeviceCmd(mac, pol)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			if !known {
				// устройство исчезло из hotspot — ретрай не поможет: снимаю строку с окна
				dropped++
				logger(fmt.Sprintf("ride-through: %s исчез из hotspot, ndm отклонил возврат (%v) — строка снята с окна", mac, err))
				continue
			}
			failed++
			logger(fmt.Sprintf("ride-through: возврат %s на %s не прошёл: %v — тик повторит", mac, pol, err))
			continue
		}
		restored++
	}
	if failed > 0 {
		return fmt.Errorf("возврат не завершён: %d из %d устройств не вернулись (файл окна оставлен, тик повторит)", failed, len(state.Captured))
	}
	if restored > 0 {
		d.policySave()
	}
	os.Remove(path)
	logger(fmt.Sprintf("ride-through: окно закрыто — возвращено %d, пропущено (перевязаны в окне) %d, снято (исчезли) %d",
		restored, skipped, dropped))
	return nil
}

// rideThroughTick — тиковая гарантия закрытия: файл окна есть + deploy не в
// окне + Proxy0 up → закрыть. Дешёво при закрытом окне (один os.Stat).
func (d *Daemon) rideThroughTick(logger func(string)) {
	if _, err := os.Stat(d.rideThroughPath()); err != nil {
		return // окна нет
	}
	if d.deployInFlight() {
		return // deploy-окно: закроет CLI после автогейта (или тик — после окна)
	}
	if !strings.Contains(d.proxyState(), "state: up") {
		return // туннель ещё не поднялся — устройства честно остаются на direct
	}
	if err := d.rideThroughClose(logger); err != nil {
		logger("ride-through: закрытие не завершено (ретрай на следующем тике): " + err.Error())
	}
}
