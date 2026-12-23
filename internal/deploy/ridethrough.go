package deploy

// RIDE-THROUGH CLI-окно деплоя (v1.18.9, нога B — б1, snx 3560b9ca): полный
// деплой останавливает ВЕСЬ стек (S99kgate stop — демон и движок), поэтому
// daemon-side окно протянуть не может — его открывает/закрывает CLI по ssh.
// Открытие — ДО остановки стека (перед Services), закрытие — после финального
// автогейта (PostDeployGate), ЛЮБОГО его исхода: деплой не имеет права
// молча менять policy-стейт (инвариант declarative-стадий).
//
// Стейт-файл — ТОТ ЖЕ формат, что у демона (policy.RideThroughStateFile,
// /opt/etc/kgate/): крах CLI посреди окна оставляет файл, и демон после
// рестарта (S99 start в Services) закрывает окно тиком (rideThroughTick)
// при Proxy0 up. Двойное закрытие (CLI + тик) безопасно: отсутствующий файл
// = идемпотентный no-op; паразитные повторные bind-вербы ndm исполняет без
// записи (set to the ALREADY-BOUND policy).
//
// Граница v1: захват только host-биндингов VPN (см. шапку
// internal/policy/ridethrough.go — сегментные окна follow-up).

import (
	"fmt"
	"strings"

	"kgate/internal/policy"
)

// rtStatePath — файл окна на роутере (каталог intent/deploy.epoch — один
// домен /opt/etc/kgate; монтируется до условий окна).
const rtStatePath = "/opt/etc/kgate/" + policy.RideThroughStateFile

// rtStateMarker — маркер состояния файла окна в выводе (канон маркер-строки —
// FetchLiveSingBoxConfig: вывод без маркера = сбой транспорта).
const rtStateMarker = "KGATE_RT_STATE="

// rideThroughReadScript читает маркер присутствия файла окна и running-config
// одной ssh-инвокацией (open: «уже открыто?» + захват; close: текущие
// привязки для guard'а оператора).
const rideThroughReadScript = `if [ -f ` + rtStatePath + ` ]; then echo "` + rtStateMarker + `present"; else echo "` + rtStateMarker + `absent"; fi
ndmc -c "show running-config"`

// rideThroughFetchStateScript читает стейт окна для закрытия.
const rideThroughFetchStateScript = `if [ -f ` + rtStatePath + ` ]; then echo "` + rtStateMarker + `present"; cat ` + rtStatePath + `; else echo "` + rtStateMarker + `absent"; fi`

// RideThroughOpen открывает окно ride-through: захват VPN-привязок из
// running-config → стейт-файл на роутер → unbind-вербы → save. Идемпотентно
// (файл уже есть = окно уже открыто демоном/предыдущим прогоном — не
// переоткрывать: второй capture записал бы direct как исходное состояние).
// Провалы громкие, но НЕ фатальны для деплоя (failures растёт — итоговая
// строка «С ОШИБКАМИ» честна), устройства при провале остаются в VPN как
// прежде (без окна, легаси-поведение).
func (r *Runner) RideThroughOpen() {
	if r.dry {
		fmt.Printf("  %s ride-through: окно рестарта (dry-run: захват/перепривязка пропущены)\n", r.mark(true))
		return
	}
	out, ok := r.readState(rideThroughReadScript)
	if !ok {
		r.failures++
		fmt.Printf("  %s ride-through: running-config не прочитан (%q) — окно НЕ открыто, VPN-устройства переживают рестарт как прежде (без пути)\n", r.mark(false), strings.TrimSpace(firstLine(out)))
		return
	}
	state, body, err := splitRTRead(out)
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — окно НЕ открыто\n", r.mark(false), err)
		return
	}
	if state == "present" {
		fmt.Printf("  %s ride-through: окно уже открыто (файл %s есть) — не переоткрываю (идемпотентность)\n", r.warnMark(), rtStatePath)
		return
	}
	captured := vpnBindings(body)
	if len(captured) == 0 {
		fmt.Printf("  %s ride-through: VPN-привязок нет — окно рестарта не нужно\n", r.mark(true))
		return
	}
	st := policy.RideThroughState{Captured: captured, OpenedAt: policy.NowUTC()}
	b, err := policy.MarshalRideThroughState(st)
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — окно НЕ открыто\n", r.mark(false), err)
		return
	}
	// стейт-файл ДО вербов (crash-safety): провал передачи = отмена открытия
	// ДО любых ndmc-записей (окна нет — устройства в VPN как прежде).
	if err := r.uploadErr(b, `mkdir -p /opt/etc/kgate && cat > `+rtStatePath,
		fmt.Sprintf("ride-through: стейт окна (%d устройств) на роутер", len(captured))); err != nil {
		fmt.Printf("  %s ride-through: стейт не передан (%v) — окно НЕ открыто\n", r.warnMark(), err)
		return
	}
	var sb strings.Builder
	macs := sortedMACs(captured)
	for _, mac := range macs {
		if !policy.ValidMAC(mac) { // defense-in-depth: ключи уже regex-валидны
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %q вне ndm-барьера MAC\"\n", mac))
			continue
		}
		cmd, err := policy.BindDeviceCmd(mac, "")
		if err != nil {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %v\"\n", err))
			continue
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
	}
	sb.WriteString("ndmc -c 'system configuration save'\necho rt-open-ok\n")
	if err := r.stepErr(fmt.Sprintf("ride-through: %d VPN-устройств → direct (окно рестарта)", len(macs)), sb.String()); err != nil {
		fmt.Printf("  %s ride-through: перепривязка не подтвердлена (%v) — VPN-устройства переживают рестарт как прежде (без пути)\n", r.warnMark(), err)
		return
	}
	fmt.Printf("  %s ride-through: окно открыто — %d устройств на direct, возврат после автогейта (или тиком демона)\n", r.mark(true), len(macs))
}

// RideThroughClose закрывает окно: возврат захваченных привязок (только
// устройств, которые сейчас unbound — правки оператора в окне сильнее),
// save, удаление файла. Отсутствующий файл — честный no-op (окно не
// открывалось или уже закрыто тиком демона). Возврат выполняется при ЛЮБОМ
// исходе гейта: деплой не меняет policy-стейт молча.
func (r *Runner) RideThroughClose() {
	if r.dry {
		fmt.Printf("  %s ride-through: закрытие окна (dry-run: возврат пропущен)\n", r.mark(true))
		return
	}
	out, ok := r.readState(rideThroughFetchStateScript)
	if !ok {
		r.failures++
		fmt.Printf("  %s ride-through: стейт окна не прочитан (%q) — файл %s мог остаться с захваченными привязками: проверь на роутере\n", r.mark(false), strings.TrimSpace(firstLine(out)), rtStatePath)
		return
	}
	state, body, err := splitRTRead(out)
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — файл окна НЕ удалён, привязки не потеряны\n", r.mark(false), err)
		return
	}
	if state == "absent" {
		fmt.Printf("  %s ride-through: окна нет (не открывалось или закрыто демоном) — восстанавливать нечего\n", r.mark(true))
		return
	}
	st, err := policy.ParseRideThroughState([]byte(body))
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — файл окна НЕ удалён (молча потерять захват недопустимо)\n", r.mark(false), err)
		return
	}
	// текущие привязки — guard оператора: ВСЕ host-биндинги running-config
	// (не только VPN — перевязка на NO-VPN в окне выглядит пустотой, если
	// фильтровать; daemon-версия видит полную таблицу — здесь паритет)
	curOut, ok := r.readState(rideThroughReadScript)
	current := map[string]string{}
	if ok {
		if _, cfgBody, cerr := splitRTRead(curOut); cerr == nil {
			current = policy.ParseHotspotBindings(cfgBody)
		}
	}
	var sb strings.Builder
	restored := 0
	for _, mac := range sortedMACs(st.Captured) {
		pol := st.Captured[mac]
		if !policy.ValidMAC(mac) || !policy.ValidPolicyName(pol) {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %q/%q вне ndm-барьера\"\n", mac, pol))
			continue
		}
		if current[mac] != "" {
			fmt.Printf("      ride-through: %s перевязан в окне на %s — возврат на %s не делаю (воля оператора)\n", mac, current[mac], pol)
			continue
		}
		cmd, err := policy.BindDeviceCmd(mac, pol)
		if err != nil {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %v\"\n", err))
			continue
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
		restored++
	}
	sb.WriteString("ndmc -c 'system configuration save'\nrm -f " + rtStatePath + "\necho rt-close-ok\n")
	if err := r.stepErr(fmt.Sprintf("ride-through: возврат %d устройств в VPN, снятие окна", restored), sb.String()); err != nil {
		fmt.Printf("  %s ride-through: возврат не подтвердлён (%v) — файл окна оставлен, тик демона повторит (идемпотентно)\n", r.warnMark(), err)
		return
	}
	fmt.Printf("  %s ride-through: окно закрыто — возвращено %d устройств\n", r.mark(true), restored)
}

// splitRTRead разделяет вывод rideThroughRead-скриптов: маркер-строка +
// тело (стейт-JSON или running-config). Чтение без маркера = сбой транспорта.
func splitRTRead(out string) (state, body string, err error) {
	out = policy.StripANSI(out)
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), rtStateMarker) {
		return "", "", fmt.Errorf("вывод без маркера %q — сбой транспорта", rtStateMarker)
	}
	state = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), rtStateMarker))
	if state != "present" && state != "absent" {
		return "", "", fmt.Errorf("неизвестное состояние окна %q", state)
	}
	return state, strings.Join(lines[1:], "\n"), nil
}

// vpnBindings — host-биндинги VPN из running-config (mac → имя политики).
// Это map-форма VPNBoundHosts (Table-форма демона): CLI парсит сырой
// running-config без полной таблицы hotspot.
func vpnBindings(runCfg string) map[string]string {
	out := map[string]string{}
	for mac, pol := range policy.ParseHotspotBindings(runCfg) {
		if pol == policy.PolicyVPN {
			out[mac] = pol
		}
	}
	return out
}

// sortedMACs — детерминированный порядок вербов (инвариант diff-гигиены
// консольного вывода: один прогон = один порядок).
func sortedMACs(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for mac := range m {
		out = append(out, mac)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
