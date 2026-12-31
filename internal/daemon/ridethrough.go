package daemon

// RIDE-THROUGH rebind window (v1.18.9 нога B — б1, snx 3560b9ca; v1.18.10 —
// живые биндинги): на окно рестарта/выключения стека VPN-устройства временно
// переводятся на direct и возвращаются после подъёма. Поле: смерти
// SNX-транспортов кластеризуются ТОЛЬКО в окна kgate-операций (deploy/
// toggle), транспорты не автореконнектятся — устройство, просевшее в мёртвый
// путь политики VPN, теряет долгоживущие сессии.
//
// УРОК ПОЛЯ 23.12 (фикс v1.18.10 — «живые биндинги»): окно v1 считало только
// явные host-биндинги VPN и снимало их unbind-вербом. Живой iPhone (VPN
// через наследование сегмента `policy Home VPN`, вне деклараций) окну был
// невидим, а unbind устройств ПОД VPN-сегментом молча ронял их обратно в
// наследование — окно не защищало никого в Home. Теперь:
//   - захват — ЖИВАЯ эффективная VPN-принадлежность (policy.CaptureRideThrough:
//     running-config host-биндинги ∪ рендер `show ip hotspot` — эффективный
//     policy: association-рендера ИЛИ сегментное наследование design-рендера);
//   - временный верб окна — явный `host <MAC> policy NO-VPN` (перекрывает
//     наследование сегмента; uniform для обоих классов захвата);
//   - стейт-файл хранит ПРЕД-оконный host-биндинг класса ("VPN" = явная
//     привязка, "none" = наследование) — возврат восстанавливает каждый
//     класс честно (rebind VPN / снятие временной привязки).
//
// ОКНО (кто открывает/закрывает):
//   - toggle off → open ДО опускания Proxy0 (устройства уходят на direct,
//     переживают выключенный туннель); toggle on → close ПОСЛЕ успешного
//     подъёма и egress-green пробы (возврат в VPN; H4 v1.19.8 — admin-up при
//     красной пробе окно держит, возврат в мёртвый туннель запрещён);
//   - deploy CLI открывает окно СВОЙ (до рестарта Services, ssh-путь,
//     internal/deploy/ridethrough.go) и закрывает после финального автогейта
//     при зелёной egress-пробе (H4); крах CLI посреди окна закрывает
//     rideThroughTick: демон после рестарта (S99) видит файл окна и возвращает
//     привязки при Proxy0 up + egress-green;
//   - rideThroughTick в supervisorTick — гарантия закрытия для ВСЕХ окон
//     (в т.ч. toggle off при отклонённом ndm-вербе — окно закрылось бы
//     зря: тик вернёт всё на место за один интервал).
//
// CRASH-SAFETY: стейт-файл (policy.RideThroughStateFile, рядом с intent)
// пишется ДО временных вербов; восстановление идемпотентно (ndm «set to the
// ALREADY-BOUND policy» не пишет вообще). Провал отдельных возвратов НЕ
// удаляет файл — тик повторит; неудачно исчезнувшим из hotspot устройствам
// строка снимается один раз (ретрай никогда не поможет).
//
// GUARD ОПЕРАТОРА (класс-осведомлённый): временная NO-VPN-привязка окна —
// его собственный отпечаток; любая ДРУГАЯ текущая привязка = правка
// оператора В окне, она сильнее окна (громкая строка, возврата нет).
// Легаси-окна v1.18.9 (стейт "VPN" + unbind-верб, биндинга в окне нет)
// закрываются тем же rebind VPN. Известная грань (документирована):
// собственная ручная NO-VPN-привязка оператора в окне неотличима от
// временной привязки окна — окно её снимет (прежний guard имел зеркальную
// неоднозначность для ручного unbind).
//
// ГРАНИЦЫ (осознанные): сами сегментные биндинги окно не переворачивает
// (per-host временные привязки вместо этого — шапка internal/policy/
// ridethrough.go); offline-устройство под VPN-сегментом без host-биндинга
// неперечислимо; ride-through открывают только ОПЕРАЦИИ (toggle/deploy) —
// движковые крэши НЕ окно (флап-шторм ndm-записей хуже болезни; тикет
// отдельно); вердикт «поднялся» — Proxy0 up + egress-green (H4 v1.19.8:
// админ-ап при мёртвом egress — инцидентный класс 30.12, возврат по нему
// запрещён; здоровье туннеля ведут DNS-FAILOVER/RU-FAILOVER — их домен,
// рантайм-деградацию мёртвого up — dead-egress контур daemon.go H3).

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kgate/internal/bindings"
	"kgate/internal/policy"
)

// rideThroughRetryPause — пауза ретрая чтения стейта окна (К5-hardening п.7):
// обрезанное-но-непустое тело читается повторно ОДИН раз после паузы —
// писатель (старый демон/CLI truncate-then-write) успевает дописать.
// сеам-функция (паттерн PVSleep: тесты подменяют — в паузе «дописывают»).
var (
	rideThroughRetryPauseValue = 200 * time.Millisecond
	rideThroughRetryPause      = func(d time.Duration) { time.Sleep(d) }
)

// ---- Полнота HS-захвата (K7-B, улика Т-3: pre-HS после ребута видел 2/6
// биндингов — ndm дочитывал таблицу hotspot, захват ушёл неполным) ----

// hsCaptureAttempts — потолок попыток захвата при неполной таблице. Полное
// окно — только там, где сон допустим (открытие окна рестарта, boot-drift);
// snapshotHealth ходит БЕЗ ретраев (per-API сон = latency статуса).
const hsCaptureAttempts = 3

// hsCaptureGap — пауза между попытками захвата (ndm дочитывает таблицу
// hotspot). var — тестовый шов (паттерн PVSleep, как policySetPVGap: тесты
// обнуляют и считают попытки по чтениям running-config).
var hsCaptureGap = 2 * time.Second

// expectedExplicitBindings — ожидание ЯВНЫХ биндингов для гейта полноты:
// декларация (ключи с фактической ndm-политикой; sentinel none = Ø — явного
// биндинга не ждём) ∪ baseline («что kgate сам записал»; нечитаемый baseline
// честно сужает ожидание до декларации — гейт не выдумывает).
func (d *Daemon) expectedExplicitBindings() map[bindings.Key]bool {
	expected := map[bindings.Key]bool{}
	if d.cfg != nil {
		for k, v := range bindings.DeclaredSnapshot(d.cfg.Policies) {
			if v != "" {
				expected[k] = true
			}
		}
	}
	raw, err := os.ReadFile(d.policyBaselineFilePath())
	if err != nil {
		return expected
	}
	if b, perr := bindings.ParseBaseline(raw); perr == nil {
		for k := range b.Snapshot() {
			expected[k] = true
		}
	}
	return expected
}

// hsCapturePresent — сколько ожидаемых явных биндингов видно в захвате
// (running-config: host-биндинги ∪ сегментные).
func hsCapturePresent(binds, segBinds map[string]string, expected map[bindings.Key]bool) int {
	n := 0
	for k := range expected {
		if k.IsDevice() {
			if _, ok := binds[k.Raw()]; ok {
				n++
			}
			continue
		}
		if _, ok := segBinds[k.Raw()]; ok {
			n++
		}
	}
	return n
}

// rideThroughLiveChecked — rideThroughLive + ГЕЙТ ПОЛНОТЫ (K7-B): захват
// сравнивается с ожиданием явных биндингов (декларация ∪ baseline); неполный
// захват при retries>1 доулавливается паузами (ndm дочитывает таблицу после
// ребута), не доползли — ГРОМКИЙ WARN в лог + note в ответе (потребители
// показывают честно, вместо немого 2/6). retries=0 — одна попытка без сна
// (snapshotHealth). Нулевое ожидание (нет декларации/baseline) — гейт мёртв,
// поведение легаси.
func (d *Daemon) rideThroughLiveChecked(logger func(string), retries int) (hosts []policy.Host, binds, segBinds map[string]string, note string, err error) {
	expected := d.expectedExplicitBindings()
	total := len(expected)
	attempts := retries + 1
	for attempt := 1; ; attempt++ {
		hosts, binds, segBinds, err = d.rideThroughLive()
		if err != nil {
			return nil, nil, nil, "", err
		}
		got := hsCapturePresent(binds, segBinds, expected)
		if total == 0 || got == total {
			if attempt > 1 && logger != nil {
				logger(fmt.Sprintf("HS-захват: полнота восстановлена на попытке %d — %d/%d явных биндингов", attempt, got, total))
			}
			return hosts, binds, segBinds, "", nil
		}
		if attempt >= attempts {
			note = fmt.Sprintf("HS-захват неполный: %d/%d явных биндингов захвачено", got, total)
			if logger != nil {
				logger(fmt.Sprintf("[WARN] %s (ожидание из декларации/baseline) — ndm, возможно, ещё не дочитал таблицу (улика Т-3: pre-HS после ребута видел 2/6); сверка биндингов будет неполной", note))
			}
			return hosts, binds, segBinds, note, nil
		}
		if hsCaptureGap > 0 {
			time.Sleep(hsCaptureGap)
		}
	}
}

// rideThroughPath — файл окна рядом с intent-файлом (тот же каталог, что и
// deploy.epoch): /opt/etc/kgate/ridethrough.json в проде; intentPath-сеам
// тестов переносит и его.
func (d *Daemon) rideThroughPath() string {
	return filepath.Join(filepath.Dir(d.intentFile()), policy.RideThroughStateFile)
}

// rideThroughLive — живые источники захвата/guard'а одним набором чтений:
// рендер `show ip hotspot` (хосты: эффективный policy:/сегментная привязка)
// + running-config (host-биндинги и сегментные биндинги — источник истины
// привязок, шапка internal/daemon/policy.go). НЕ hotspotTable(): её overlay
// заменяет эффективный Policy биндингом и теряет класс устройства, а здесь
// классы — суть захвата (урок 23.12). SHOW-путь: только exec-сбой (wave-2 F5).
func (d *Daemon) rideThroughLive() (hosts []policy.Host, bindings, segBinds map[string]string, err error) {
	out := d.ndm(policy.ShowHotspotCmd)
	if ndmExecFailed(out) {
		return nil, nil, nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowHotspotCmd, strings.TrimSpace(out))
	}
	cfg := d.ndm(policy.ShowRunningConfigCmd)
	if ndmExecFailed(cfg) {
		return nil, nil, nil, fmt.Errorf("ndmc не ответил на %q: %s", policy.ShowRunningConfigCmd, strings.TrimSpace(cfg))
	}
	tbl := policy.ParseHotspot(out)
	return tbl.Hosts, policy.ParseHotspotBindings(cfg), policy.ParseSegmentBindings(cfg), nil
}

// rideThroughOpen открывает окно: захват ЖИВОЙ эффективной VPN-принадлежности
// → стейт-файл → временные NO-VPN-вербы (direct) → save. Идемпотентно:
// открытое окно НЕ перзахватывается (второй capture записал бы временные
// NO-VPN-привязки как исходное состояние — классы были бы потеряны навсегда).
// Нет VPN-устройств — окна нет (и файла нет: tick/close честно ничего не
// делают). Ошибка открытия НЕ блокирует toggle (окно — оптимизация
// отказоустойчивости; читатель верба решает сам).
func (d *Daemon) rideThroughOpen(logger func(string)) error {
	path := d.rideThroughPath()
	if _, err := os.Stat(path); err == nil {
		logger("ride-through: окно уже открыто — повторный захват не делаю (идемпотентность)")
		return nil
	}
	hosts, bindings, segBinds, _, err := d.rideThroughLiveChecked(logger, hsCaptureAttempts-1)
	if err != nil {
		return fmt.Errorf("живое состояние политик недоступно: %w", err)
	}
	captured := policy.CaptureRideThrough(hosts, bindings, segBinds)
	if len(captured) == 0 {
		return nil // VPN-устройств нет (ни явных, ни сегментно-наследованных) — окно не нужно
	}
	names := map[string]string{}
	for _, h := range hosts {
		if h.MAC != "" {
			names[h.MAC] = h.Hostname
		}
	}
	state := policy.RideThroughState{Captured: captured, OpenedAt: policy.NowUTC()}
	b, err := policy.MarshalRideThroughState(state)
	if err != nil {
		return err
	}
	// ФАЙЛ ПЕРЕД ВЕРБАМИ (crash-safety): крах после файла и до/посреди вербов
	// оставляет восстановимый след — тик вернёт привязки при Proxy0 up.
	// ЗАПИСЬ ЧЕРЕЗ tmp+rename (К5-hardening п.7, quality F6): прежний
	// os.WriteFile = truncate-then-write — читатель (rideThroughClose) ловил
	// обрезанное-но-непустое тело и ронял громкий FAIL с «удали вручную»
	// (потеря захвата, класс 24.12).
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("стейт-файл окна: tmp в %s не создан: %w — окно НЕ открыто, вербы не делаю", filepath.Dir(path), err)
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("стейт-файл окна не записан (%s): %w — окно НЕ открыто, вербы не делаю", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("стейт-файл окна не закрыт (%s): %w — окно НЕ открыто, вербы не делаю", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("стейт-файл окна не переименован (%s → %s): %w — окно НЕ открыто, вербы не делаю", tmp, path, err)
	}
	macs := make([]string, 0, len(captured))
	for mac := range captured {
		macs = append(macs, mac)
	}
	sort.Strings(macs) // детерминированный порядок вербов/лога
	rebound, failed := 0, 0
	for _, mac := range macs {
		label := mac
		if names[mac] != "" {
			label = names[mac] + " (" + mac + ")"
		}
		cmd, err := policy.RideThroughOpenCmd(mac)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			failed++
			logger(fmt.Sprintf("ride-through: %s НЕ переведён на direct (NO-VPN): %v — устройство останется в VPN на окно; возврат тиком всё равно сойдётся (идемпотентно)", label, err))
			continue
		}
		rebound++
	}
	if rebound > 0 {
		d.policySave()
	}
	if failed == len(macs) {
		// ни один временный верб не прошёл: устройства всё ещё в VPN — окно
		// бессодержательно, файл снимаем (не оставлять ложное «открытое окно»
		// на ровном месте)
		os.Remove(path)
		return fmt.Errorf("ride-through: ни одно из %d устройств не переведено на direct — окно откачено", len(macs))
	}
	logger(fmt.Sprintf("ride-through: окно открыто — %d/%d VPN-устройств на direct (NO-VPN) на время рестарта стека, в т.ч. сегментно-наследованных %d (файл %s)",
		rebound, len(macs), countClass(captured, policy.PolicyNone), path))
	return nil
}

// rideThroughClose закрывает окно: возврат захваченных привязок по классам →
// save → удаление файла. Guard оператора (класс-осведомлённый, шапка файла):
// возврат только если текущий host-биндинг = отпечаток окна (NO-VPN) или
// легаси-состояние v1.18.9 (класс "VPN" без биндинга — старое окно снимало
// привязку unbind-вербом). Любая другая привязка = воля оператора, громкая
// строка, возврата нет. Файл при частичном провале ОСТАЁТСЯ — тик повторит
// (ретрай безопасен: ndm set-to-bound не пишет).
func (d *Daemon) rideThroughClose(logger func(string)) error {
	path := d.rideThroughPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil // окна нет — идемпотентное закрытие (no-op)
	}
	if strings.TrimSpace(string(raw)) == "" {
		// P3 v1.18.11 (гонка окна close): пустое чтение = truncate-before-write
		// (os.WriteFile НЕ атомарен; тик/.toggle-on поймал файл в момент,
		// когда open/cli-upload обрезал его, но ещё не записал тело). Это НЕ
		// битый стейт: громкий FAIL здесь ложен, а совет «удали вручную»
		// потерял бы захваченные привязки. Скромная строка, файл остаётся
		// писателю — следующий тик/close прочитает полное тело.
		logger("ride-through: стейт окна пуст (чтение попало в окно записи) — закрытие отложено до следующего тика")
		return nil
	}
	state, err := policy.ParseRideThroughState(raw)
	if err != nil {
		// К5-hardening п.7 (quality F6): обрезанное-но-непустое тело — это
		// «поймали окно записи» (писатель старого демона/CLI ещё в пути),
		// не битый стейт: громкий FAIL с «удали вручную» терял захваченные
		// привязки (класс 24.12). РЕТРАЙ-ОДНО-ЧТЕНИЕ с короткой паузой;
		// не сошлось — тогда уже громко (настоящая порча, файл оставлен).
		rideThroughRetryPause(rideThroughRetryPauseValue)
		if raw2, rerr := os.ReadFile(path); rerr == nil {
			if s2, perr := policy.ParseRideThroughState(raw2); perr == nil {
				state, err = s2, nil
			}
		}
	}
	if err != nil {
		// битый стейт молча удалять НЕЛЬЗЯ (потеря захваченных привязок):
		// громко каждый раз, пока оператор не разберётся
		return fmt.Errorf("%w — файл окна оставлен, удалю вручную после разбора", err)
	}
	hosts, bindings, _, err := d.rideThroughLive()
	if err != nil {
		return fmt.Errorf("живое состояние политик недоступно — возврат отложен до следующего тика: %w", err)
	}
	known := map[string]bool{}
	for _, h := range hosts {
		if h.MAC != "" {
			known[h.MAC] = true
		}
	}
	macs := make([]string, 0, len(state.Captured))
	for mac := range state.Captured {
		macs = append(macs, mac)
	}
	sort.Strings(macs) // детерминированный порядок вербов/лога (итоговая строка стабильна)
	restored, skipped, home, dropped, failed := 0, 0, 0, 0, 0
	for _, mac := range macs {
		want := state.Captured[mac]
		cur := bindings[mac]
		switch {
		case cur == policy.PolicyNoVPN:
			// отпечаток временной привязки окна — возвращаем класс
		case cur == "" && want == policy.PolicyVPN:
			// легаси-окно v1.18.9 (временный верб был unbind) — возврат rebind
		case cur == want:
			// уже дома (ретрай после частичного провала) — верба не нужно
			home++
			continue
		case cur == "" && want == policy.PolicyNone:
			// временную привязку сняли в окне — наследование сегмента уже
			// вернулось само; возврата не нужно
			home++
			continue
		default:
			// оператор перевязал устройство ПОСЛЕ открытия окна — его воля сильнее окна
			skipped++
			logger(fmt.Sprintf("ride-through: %s перевязан в окне на %s — возврат на %s не делаю (воля оператора)", mac, cur, want))
			continue
		}
		cmd, err := policy.RideThroughRestoreCmd(mac, want)
		if err == nil {
			err = d.policyBind(cmd)
		}
		if err != nil {
			if !known[mac] {
				// устройство исчезло из hotspot — ретрай не поможет: снимаю строку с окна
				dropped++
				logger(fmt.Sprintf("ride-through: %s исчез из hotspot, ndm отклонил возврат (%v) — строка снята с окна", mac, err))
				continue
			}
			failed++
			logger(fmt.Sprintf("ride-through: возврат %s на %s не прошёл: %v — тик повторит", mac, want, err))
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
	logger(fmt.Sprintf("ride-through: окно закрыто — возвращено %d, уже дома %d, пропущено (перевязаны в окне) %d, снято (исчезли) %d",
		restored, home, skipped, dropped))
	return nil
}

// rideThroughTick — тиковая гарантия закрытия: файл окна есть + deploy не в
// окне + Proxy0 up + egress-green (H4 v1.19.8) → закрыть. Дешёво при закрытом
// окне (один os.Stat); egress-проба — только на пороге закрытия (admin-up окно
// уже держит, probe ≤5s добавляется лишь к up-тикам).
//
// H4 (v1.19.8, инцидент 30.12): закрытие по admin-up возвращало устройства в
// МЁРТВЫЙ туннель — ровно то состояние, в котором инцидент воспроизводится.
// Критерий закрытия — egress-green: ПОДТВЕРЖДЁННО красная проба (тот же seam
// egressProbeFn, тот же floor endpoint) держит окно открытым (устройства
// честно остаются на direct) с loud-строкой ожидания log-once на эпизод;
// зелёная или вердикта нет (seam nil/адрес пуст) — закрытие как прежде
// («неизвестно ≠ мёртв», доктрина alreadyUpEgressDead: вечное незакрываемое
// окно хуже).
func (d *Daemon) rideThroughTick(logger func(string)) {
	if _, err := os.Stat(d.rideThroughPath()); err != nil {
		return // окна нет
	}
	if d.deployInFlight() {
		return // deploy-окно: закроет CLI после автогейта (или тик — после окна)
	}
	if !strings.Contains(d.proxyState(), "state: up") {
		d.rtEgHoldWarned = false // окно до подъёма — следующий hold обязан звенеть снова
		return                   // туннель ещё не поднялся — устройства честно остаются на direct
	}
	if d.egressConfirmedRed() {
		if !d.rtEgHoldWarned {
			d.rtEgHoldWarned = true
			logger("ride-through: Proxy0 up, но egress-проба красная — окно НЕ закрываю, устройства остаются на direct (возврат в мёртвый туннель — класс инцидента 30.12; H4 v1.19.8). Закрытие — зелёной пробой на следующем тике.")
		}
		return
	}
	d.rtEgHoldWarned = false
	if err := d.rideThroughClose(logger); err != nil {
		logger("ride-through: закрытие не завершено (ретрай на следующем тике): " + err.Error())
	}
}

// countClass — число строк захвата данного класса (диагностика в строке
// открытия: сколько устройств защищены от сегментного наследования).
func countClass(captured map[string]string, class string) int {
	n := 0
	for _, v := range captured {
		if v == class {
			n++
		}
	}
	return n
}
