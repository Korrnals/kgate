package deploy

// RIDE-THROUGH CLI-окно деплоя (v1.18.9 нога B — б1, snx 3560b9ca;
// v1.18.10 — живые биндинги): полный деплой останавливает ВЕСЬ стек
// (S99kgate stop — демон и движок), поэтому daemon-side окно протянуть не
// может — его открывает/закрывает CLI по ssh. Открытие — ДО остановки стека
// (перед Services), закрытие — после финального автогейта (PostDeployGate),
// ЛЮБОГО его исхода: деплой не имеет права молча менять policy-стейт
// (инвариант декларативных стадий).
//
// УРОК ПОЛЯ 23.12 (фикс v1.18.10 — «живые биндинги»): захват v1 читал
// только `host <MAC> policy VPN` из running-config — живой iPhone (VPN
// через наследование сегмента `policy Home VPN`, вне деклараций) окну был
// невидим и умирал в окнах деплоя; unbind явного биндинга под VPN-сегментом
// молча ронял устройство обратно в наследование (окно-пустышка). Теперь
// захват = ЖИВАЯ эффективная VPN-принадлежность (policy.CaptureRideThrough:
// running-config host-биндинги ∪ рендер `show ip hotspot`), временный верб
// окна — явный `host <MAC> policy NO-VPN` (перекрывает наследование
// сегмента), возврат — по классу из стейта ("VPN" → rebind VPN; "none" →
// снятие временной привязки, наследование возвращается само). Чтение
// living-состояния — ОДНА ssh-инвокация (running-config + show ip hotspot
// под разделителем); клин-текст ndmc в секции hotspot сужает захват до
// host-биндингов (fallback = поведение v1.18.9, громкий WARN), в секции
// running-config — окно не открывается (fail-closed).
//
// Стейт-файл — ТОТ ЖЕ формат, что у демона (policy.RideThroughStateFile,
// /opt/etc/kgate/): крах CLI посреди окна оставляет файл, и демон после
// рестарта (S99 start в Services) закрывает окно тиком (rideThroughTick)
// при Proxy0 up + egress-green (H4 v1.19.8: инцидент 30.12 — возврат по
// admin-up в мёртвый туннель; закрытие и здесь, и на тике — по зелёной
// пробе). Двойное закрытие (CLI + тик) безопасно: отсутствующий файл
// = идемпотентный no-op; легаси-стейты v1.18.9 (только "VPN") новый
// исполнитель закрывает честно (guard в daemon/ridethrough.go), паразитные
// повторные bind-вербы ndm исполняет без записи (set to the ALREADY-BOUND
// policy).
//
// Границы: сами сегментные биндинги окно не переворачивает; offline-
// устройство под VPN-сегментом без host-биндинга неперечислимо (шапка
// internal/policy/ridethrough.go).

import (
	"crypto/sha256"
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

// rtLiveSeparator — разделитель секций living-чтения (running-config |
// show ip hotspot): образец без разделителя = сбой транспорта (fail-closed,
// паттерн splitPolicyState).
const rtLiveSeparator = "=== kgate-rt-hotspot-split ==="

// rideThroughReadScript читает маркер присутствия файла окна, running-config
// и рендер hotspot одной ssh-инвокацией (open: «уже открыто?» + захват из
// ЖИВЫХ биндингов; close: текущие привязки для guard'а оператора).
const rideThroughReadScript = `if [ -f ` + rtStatePath + ` ]; then echo "` + rtStateMarker + `present"; else echo "` + rtStateMarker + `absent"; fi
ndmc -c "show running-config"
printf '%s\n' "` + rtLiveSeparator + `"
ndmc -c "show ip hotspot"`

// rideThroughFetchStateScript читает стейт окна для закрытия.
const rideThroughFetchStateScript = `if [ -f ` + rtStatePath + ` ]; then echo "` + rtStateMarker + `present"; cat ` + rtStatePath + `; else echo "` + rtStateMarker + `absent"; fi`

// RideThroughOpen открывает окно ride-through: захват ЖИВОЙ эффективной
// VPN-принадлежности (host-биндинги running-config ∪ рендер hotspot —
// сегментно-наследованные устройства включены, урок 23.12) → стейт-файл на
// роутер → временные NO-VPN-вербы (direct) → save. Идемпотентно (файл уже
// есть = окно уже открыто демоном/предыдущим прогоном — не переоткрывать:
// второй capture записал бы временные NO-VPN-привязки как исходное
// состояние). Провалы громкие, но НЕ фатальны для деплоя (failures растёт —
// итоговая строка «С ОШИБКАМИ» честна), устройства при провале остаются в
// VPN как прежде (без окна, легаси-поведение).
func (r *Runner) RideThroughOpen() {
	if r.dry {
		fmt.Printf("  %s ride-through: окно рестарта (dry-run: захват/перепривязка пропущены)\n", r.mark(true))
		return
	}
	out, ok := r.readState(rideThroughReadScript)
	if !ok {
		r.failures++
		fmt.Printf("  %s ride-through: живое состояние не прочитано (%q) — окно НЕ открыто, VPN-устройства переживают рестарт как прежде (без пути)\n", r.mark(false), strings.TrimSpace(firstLine(out)))
		return
	}
	state, runCfg, hotspot, err := splitRTLive(out)
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — окно НЕ открыто\n", r.mark(false), err)
		return
	}
	if state == "present" {
		fmt.Printf("  %s ride-through: окно уже открыто (файл %s есть) — не переоткрываю (идемпотентность)\n", r.warnMark(), rtStatePath)
		return
	}
	if rtSectionWedge(runCfg) {
		r.failures++
		fmt.Printf("  %s ride-through: running-config — текст ошибки ndmc (клин/деградация) — окно НЕ открыто (fail-closed: захват по битому образцу слеп)\n", r.mark(false))
		return
	}
	hosts := []policy.Host(nil)
	if rtSectionWedge(hotspot) {
		// FALLBACK (бриф v1.18.10): рендер hotspot деградировал — захват
		// сужается до host-биндингов running-config (поведение v1.18.9).
		// Честно громко: сегментно-наследованные устройства в этом окне
		// не видны.
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			"ride-through: рендер hotspot — текст ошибки ndmc — захват сужен до host-биндингов running-config (сегментно-наследованные VPN-устройства невидимы)"))
	} else {
		hosts = policy.ParseHotspot(hotspot).Hosts
	}
	captured := policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg))
	if len(captured) == 0 {
		fmt.Printf("  %s ride-through: VPN-устройств нет (ни явных, ни сегментно-наследованных) — окно рестарта не нужно\n", r.mark(true))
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
	// ПЕРЕДАЧА ЧЕРЕЗ tmp+mv НА РОУТЕРЕ (К5-hardening п.7, quality F6):
	// прежний `cat > файл` = truncate-then-write на ЖИВОМ имени — читатель
	// (тик демона rideThroughClose / fetch-state) ловил обрезанное-но-
	// непустое тело. sha256-гвард: cat на раннем EOF канала выходит 0 с
	// частичным телом — mv исполняется только при сходящейся сумме, иначе
	// tmp снимается и живой файл не тронут.
	sum := fmt.Sprintf("%x", sha256.Sum256(b))
	if err := r.uploadErr(b,
		`mkdir -p /opt/etc/kgate && cat > `+rtStatePath+`.tmp && echo "`+sum+`  `+rtStatePath+`.tmp" | sha256sum -c - >/dev/null 2>&1 && mv -f `+rtStatePath+`.tmp `+rtStatePath+` || { rm -f `+rtStatePath+`.tmp; exit 1; }`,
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
		cmd, err := policy.RideThroughOpenCmd(mac)
		if err != nil {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %v\"\n", err))
			continue
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
	}
	sb.WriteString("ndmc -c 'system configuration save'\necho rt-open-ok\n")
	if err := r.stepErr(fmt.Sprintf("ride-through: %d VPN-устройств → direct (NO-VPN, окно рестарта)", len(macs)), sb.String()); err != nil {
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			fmt.Sprintf("ride-through: перепривязка не подтверждена (%v) — VPN-устройства переживают рестарт как прежде (без пути)", err)))
		return
	}
	fmt.Printf("  %s ride-through: окно открыто — %d устройств на direct (NO-VPN), в т.ч. сегментно-наследованных %d, возврат после автогейта (или тиком демона)\n",
		r.mark(true), len(macs), countCapturedClass(captured, policy.PolicyNone))
	// H7 (v1.19.8, п.2): роспись окна построчно — «MAC | имя | политика |
	// источник захвата»; имена берутся из hotspot-рендера (на fallback-ветке
	// захвата их нет — честный «—»).
	rtNames := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if h.Hostname != "" {
			rtNames[strings.ToLower(strings.TrimSpace(h.MAC))] = h.Hostname
		}
	}
	for _, mac := range macs {
		src := "явная host-привязка"
		if captured[mac] == policy.PolicyNone {
			src = "наследование сегмента"
		}
		fmt.Println(objectRow(mac, rtNames[mac], captured[mac], src))
	}
}

// RideThroughClose закрывает окно: возврат захваченных привязок ПО КЛАССАМ
// (стейт v1.18.10: "VPN" → rebind VPN; "none" → снятие временной привязки —
// наследование сегмента возвращается само). Guard оператора (класс-
// осведомлённый, зеркало daemon/ridethrough.go): временная NO-VPN-привязка —
// отпечаток окна; любая ДРУГАЯ текущая привязка = правка оператора В окне,
// она сильнее окна. Легаси-окна v1.18.9 (стейт "VPN", биндинг в окне отсутствует
// — старый верб был unbind) закрываются тем же rebind VPN. Отсутствующий
// файл — честный no-op (окно не открывалось или уже закрыто тиком демона).
// Возврат выполняется при ЛЮБОМ исходе гейта, КРОМЕ подтверждённо мёртвого
// egress (H4 v1.19.8): деплой не меняет policy-стейт молча, но и не возвращает
// устройства в мёртвый туннель — при красной egress-пробе окно ОСТАЁТСЯ
// (устройства на direct), закрытие передаётся тику демона с зелёной пробой.
// Seam пробы — тот же oscEgressProbeF, что у самоверификации отката (D-5);
// не подан (старый вызывающий) — вердикта нет, закрытие как прежде.
func (r *Runner) RideThroughClose() {
	if r.dry {
		fmt.Printf("  %s ride-through: закрытие окна (dry-run: возврат пропущен)\n", r.mark(true))
		return
	}
	// H4 gate — ДО любых чтений/вербов окна: красная проба = окно живёт.
	if r.oscEgressProbeF != nil && !r.oscEgressProbeF() {
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			"ride-through: egress-проба красная — возврат НЕ делаем, окно остаётся открытым (устройства на direct; возврат в мёртвый туннель — класс инцидента 30.12, H4 v1.19.8). Закрытие — зелёной пробой: тик демона (rideThroughTick) или kgate toggle после починки туннеля."))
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
	if strings.TrimSpace(body) == "" {
		// P3 v1.18.11 (гонка окна close): файл есть, тело ещё пишется
		// (truncate-before-write демона/cli-upload) — это НЕ битый стейт и не
		// провал: ложный [FAIL] здесь звал бы «проверь на роутере» на ровном
		// месте. Скромная строка, файл остаётся — тик демона закроет окно
		// при Proxy0 up (crash-safety-путь).
		fmt.Printf("  %s ride-through: стейт окна пуст (чтение попало в окно записи) — возврат отложен тику демона (Proxy0 up + egress-green → close; H4 v1.19.8)\n", r.warnMark())
		return
	}
	st, err := policy.ParseRideThroughState([]byte(body))
	if err != nil {
		r.failures++
		fmt.Printf("  %s ride-through: %v — файл окна НЕ удалён (молча потерять захват недопустимо)\n", r.mark(false), err)
		return
	}
	// текущие привязки — guard оператора: host-биндинги running-config
	// (класс-осведомлённый guard различает отпечаток окна NO-VPN, легаси-
	// unbind и волю оператора — см. шапку). Чтение деградировало — guard
	// слепой по текущим привязкам, но громкий: возврат всё равно идемпотентен
	// (ndm set-to-bound не пишет), а провал вербов оставит файл тикам.
	current := map[string]string{}
	curOut, ok := r.readState(rideThroughReadScript)
	if ok {
		if _, cfgBody, _, cerr := splitRTLive(curOut); cerr == nil && !rtSectionWedge(cfgBody) {
			current = policy.ParseHotspotBindings(cfgBody)
		} else {
			fmt.Printf("  %s ride-through: текущие привязки не прочитаны (%v) — guard оператора слепой, возврат по стейту окна\n", r.warnMark(), cerr)
		}
	} else {
		fmt.Printf("  %s ride-through: чтение текущих привязок не удалось — guard оператора слепой, возврат по стейту окна\n", r.warnMark())
	}
	var sb strings.Builder
	restored, home, skipped := 0, 0, 0
	for _, mac := range sortedMACs(st.Captured) {
		want := st.Captured[mac]
		if !policy.ValidMAC(mac) || !policy.ValidPolicyName(want) {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %q/%q вне ndm-барьера\"\n", mac, want))
			continue
		}
		cur := current[mac]
		switch {
		case cur == policy.PolicyNoVPN:
			// отпечаток временной привязки окна — возвращаем класс
		case cur == "" && want == policy.PolicyVPN:
			// легаси-окно v1.18.9 (временный верб был unbind) — возврат rebind
		case cur == want:
			home++ // уже дома (идемпотентный повтор закрытия) — верба не нужно
			continue
		case cur == "" && want == policy.PolicyNone:
			home++ // временную привязку сняли — наследование сегмента уже вернулось
			continue
		default:
			skipped++
			fmt.Printf("      ride-through: %s перевязан в окне на %s — возврат на %s не делаю (воля оператора)\n", mac, cur, want)
			continue
		}
		cmd, err := policy.RideThroughRestoreCmd(mac, want)
		if err != nil {
			sb.WriteString(fmt.Sprintf("echo \"UNSAFE-SKIP ride-through: %v\"\n", err))
			continue
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
		restored++
	}
	sb.WriteString("ndmc -c 'system configuration save'\nrm -f " + rtStatePath + "\necho rt-close-ok\n")
	if err := r.stepErr(fmt.Sprintf("ride-through: возврат %d устройств в VPN, снятие окна", restored), sb.String()); err != nil {
		fmt.Printf("  %s ride-through: возврат не подтверждён (%v) — файл окна оставлен, тик демона повторит (идемпотентно)\n", r.warnMark(), err)
		return
	}
	fmt.Printf("  %s ride-through: окно закрыто — возвращено %d устройств (уже дома %d, воля оператора %d)\n", r.mark(true), restored, home, skipped)
}

// splitRTRead разделяет вывод rideThroughFetchStateScript: маркер-строка +
// тело (стейт-JSON). Чтение без маркера = сбой транспорта.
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

// splitRTLive разделяет вывод rideThroughReadScript на три части: маркер
// состояния файла + running-config + рендер hotspot. Отсутствие маркера ИЛИ
// разделителя = сбой транспорта (fail-closed, паттерн splitPolicyState):
// захват по обрезанному образцу слеп к сегментно-наследованным устройствам.
func splitRTLive(out string) (state, runCfg, hotspot string, err error) {
	out = policy.StripANSI(out)
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), rtStateMarker) {
		return "", "", "", fmt.Errorf("вывод без маркера %q — сбой транспорта", rtStateMarker)
	}
	state = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), rtStateMarker))
	if state != "present" && state != "absent" {
		return "", "", "", fmt.Errorf("неизвестное состояние окна %q", state)
	}
	body := strings.Join(lines[1:], "\n")
	i := strings.Index(body, rtLiveSeparator)
	if i < 0 {
		return "", "", "", fmt.Errorf("вывод без разделителя %q — сбой транспорта", rtLiveSeparator)
	}
	return state, body[:i], strings.TrimSpace(body[i+len(rtLiveSeparator):]), nil
}

// rtSectionWedge — секция living-чтения несёт текст ошибки ndmc (клин
// ndm-core 20.12, registry ndmcGuardErrorSig) или вербальный отказ — такой
// образец не парсится, а распознаётся как деградация (секция hotspot →
// fallback-захват; секция running-config → fail-closed).
func rtSectionWedge(section string) bool {
	o := strings.ToLower(section)
	return ndmcGuardErrorHit(o) || strings.Contains(o, "system failed") || strings.Contains(o, "error[")
}

// countCapturedClass — число строк захвата данного класса (диагностика в
// строке открытия: сколько устройств защищены от сегментного наследования).
func countCapturedClass(captured map[string]string, class string) int {
	n := 0
	for _, v := range captured {
		if v == class {
			n++
		}
	}
	return n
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
