// Разрешение дрейфа policy-привязок в deploy-стадии Policies (спека
// policy-drift-diff, срез S2): дифф-таблица U/K-строк, построчные вопросы
// [k]ивое/[r]евернуть/[a]оптим в tty, bulk-флаги --keep-user /
// --enforce-declaration / --adopt-user, adopt-правка kgate.yaml через
// yaml.Node. Принцип стадии: НИКОГДА не перезаписывать живое состояние
// молча — каждое расходящееся значение требует явного решения оператора.
package deploy

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"kgate/internal/bindings"
	"kgate/internal/decl"
	"kgate/internal/model"
	"kgate/internal/policy"
	"kgate/internal/ruexit"
)

// PolicyResolution — bulk-решение по ВСЕМ дрейф-строкам сразу (спека:
// флаги взаимоисключающие). Нулевое значение = интерактивный режим (в tty
// построчные вопросы; вне tty — fail-safe keep-user + таблица + WARN).
type PolicyResolution int

const (
	ResolveInteractive        PolicyResolution = iota
	ResolveKeepUser                            // --keep-user: живое не трогать
	ResolveEnforceDeclaration                  // --enforce-declaration: вернуть декларацию
	ResolveAdoptUser                           // --adopt-user: усыновить живое в декларацию
)

// ParsePolicyResolution — совместимость bulk-флагов: два и более = ошибка
// (оператор не выразил ОДНО намерение; угадывать нельзя).
func ParsePolicyResolution(keep, enforce, adopt bool) (PolicyResolution, error) {
	given := 0
	for _, v := range []bool{keep, enforce, adopt} {
		if v {
			given++
		}
	}
	switch {
	case given == 0:
		return ResolveInteractive, nil
	case given > 1:
		return ResolveInteractive, fmt.Errorf("флаги --keep-user/--enforce-declaration/--adopt-user взаимоисключающие — выбери одно разрешение дрейфа")
	case keep:
		return ResolveKeepUser, nil
	case enforce:
		return ResolveEnforceDeclaration, nil
	default:
		return ResolveAdoptUser, nil
	}
}

// policyDecision — решение по одной дрейф-строке.
type policyDecision int

const (
	decisionKeep policyDecision = iota
	decisionRevert
	decisionAdopt
)

// adoptEdit — одно adopt-изменение декларации: ключ привязки и значение,
// уходящее в поле policy kgate.yaml (живая привязка; для U4 — сентинел
// "none" = unbind-интент).
type adoptEdit struct {
	Key       bindings.Key
	DeclValue string
}

// SetPolicyResolution — bulk-разрешение дрейфа из CLI-флагов.
func (r *Runner) SetPolicyResolution(res PolicyResolution) { r.resolution = res }

// SetAutoYes — --yes: деплой для скриптов, вопросы невозможны → keep-user
// (спека: НИКОГДА не перезаписывать молча — keep + таблица в выводе).
func (r *Runner) SetAutoYes(v bool) { r.autoYes = v }

// SetConfigPath — путь kgate.yaml на ноутбуке; обязателен для adopt.
func (r *Runner) SetConfigPath(p string) { r.cfgPath = p }

// SetPolicyStdin — тестовый шов: подмена stdin и флага «это терминал»
// (интерактивный режим в тестах со строковым reader'ом).
func (r *Runner) SetPolicyStdin(in io.Reader, tty bool) {
	r.stdin = in
	r.stdinTTY = tty
	r.stdinScanner = nil // новый источник — старый сканнер больше не валиден
}

// printDriftTable — дифф-таблица дрейфа перед ndmc-вербами: ключ (MAC/сегмент),
// род, декларация, baseline, живое, класс (+ примечание для K1/UB). Печатается
// ВСЕГДА, когда есть дрейф — и в tty, и при bulk-флагах, и в non-tty keep
// (оператор скрипта обязан видеть, что он preserve'ит). Колонка BASELINE —
// ключевое свидетельство для U1/U2 (ревью P3-5): «kgate это записало» против
// «писала рука человека» отличить по декларации и живому нельзя.
func printDriftTable(rows []bindings.Row) {
	fmt.Println("  обнаружен дрейф policy-привязок (решение до ndmc-вербов):")
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "    MAC/СЕГМЕНТ\tТИП\tДЕКЛАРАЦИЯ\tBASELINE\tЖИВОЕ\tКЛАСС\tПРИМЕЧАНИЕ")
	for _, row := range rows {
		note := ""
		switch {
		case row.Note != "":
			note = row.Note
		case row.Class == bindings.ClassUB:
			note = "baseline отсутствует/бит"
		}
		fmt.Fprintf(w, "    %s\t%s\t%s\t%s\t%s\t%s %s\t%s\n",
			row.Key.Raw(), row.Key.Type(), dashOrVal(row.D), dashOrVal(row.B), dashOrVal(row.L),
			row.Class.String(), row.Class.Human(), note)
	}
	w.Flush()
}

// dashOrVal — пустое значение снимка (Ø = привязки нет) печатается тире.
func dashOrVal(v string) string {
	if v == "" {
		return "—"
	}
	return v
}

// ---- E3-A: чтение/потребление post-purge маркера (писатель — purge.go) ----

// parsePurgeMarker — вердикт по содержимому маркера: present=файл есть;
// fresh=доверять (прочитан штамп, возраст в окне [0, purgeMarkerTTL]);
// reason=текст для громкой строки, когда present ∧ ¬fresh. Отрицательный
// возраст (часы писателя вразнобой с читателем) — НЕ свежесть: enforce по
// недоказуемому сигналу хуже прежнего keep.
func parsePurgeMarker(raw string, now time.Time) (present, fresh bool, reason string) {
	// StripANSI внутри парсера — defense-in-depth (PTY-мусор \x1b[K полевых
	// чтений); вызывающий тоже снимает — идемпотентно.
	out := strings.TrimSpace(policy.StripANSI(raw))
	if out == "" {
		return false, false, "" // файла нет (cat >/dev/null || true даёт пустоту) — тихо, как прежде
	}
	for _, line := range strings.Split(out, "\n") {
		v := strings.TrimSpace(line)
		if !strings.HasPrefix(v, "purged-at: ") {
			continue
		}
		stamp := strings.TrimSpace(strings.TrimPrefix(v, "purged-at: "))
		t, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			return true, false, fmt.Sprintf("штамп %q не читается как RFC3339", stamp)
		}
		age := now.Sub(t)
		switch {
		case age < 0:
			return true, false, fmt.Sprintf("штамп из будущего (%s, skew %v) — часы вразнобой, маркер не достоверен", stamp, -age)
		case age > purgeMarkerTTL:
			return true, false, fmt.Sprintf("протух (возраст %v > TTL %v)", age.Round(time.Second), purgeMarkerTTL)
		}
		return true, true, ""
	}
	return true, false, fmt.Sprintf("нет строки «purged-at:» в %q — маркер битый/чужой", strings.TrimSpace(out))
}

// readPurgeMarker — вызывается из Policies() при ДРЕЙФЕ и НЕизвестном
// baseline (тот самый полевой кейс: после purge baseline снесён вместе с
// /opt/etc/kgate, живое пусто). true = маркер свежий: дефолт авторазрешения
// — enforce декларации. Битый/протухший маркер — громкая строка + снятие
// (мусор не должен жить вечно); отсутствие — тихо, бит-в-бит прежнее
// поведение; транспортная ошибка — ГРОМКО и без enforce (fail-safe к
// прежнему поведению: маркер обязан быть доказан, а не предположен).
func (r *Runner) readPurgeMarker() bool {
	// Идемпотентная форма чтения — тот же idiom, что cat baseline:
	// отсутствие файла не ошибка транспорта (`|| true`).
	out, err := r.ssh.run(`cat ` + purgeMarkerPath + ` 2>/dev/null || true`)
	if err != nil {
		fmt.Printf("  %s маркер post-purge (%s) не прочитан (%v) — дефолт дрейфа как прежде (keep)\n", r.warnMark(), purgeMarkerPath, err)
		return false
	}
	present, fresh, reason := parsePurgeMarker(policy.StripANSI(out), time.Now())
	if !present {
		return false
	}
	if fresh {
		return true
	}
	fmt.Printf("  %s маркер post-purge (%s) не годен: %s — дефолт дрейфа как прежде (keep), маркер снят\n", r.warnMark(), purgeMarkerPath, reason)
	r.deletePurgeMarker()
	return false
}

// deletePurgeMarker — снятие потреблённого/негодного маркера (read-once
// дисциплина E3-A). Провал — громкий warn без красного вердикта: следующий
// прогон либо прочтёт свежий (повторный enforce — законно, состояние не
// доведено до конца), либо упрётся в TTL и снимется сам.
func (r *Runner) deletePurgeMarker() {
	out, err := r.ssh.run(`rm -f ` + purgeMarkerPath + ` && echo PURGE-MARKER:CLEARED`)
	if err != nil || !strings.Contains(policy.StripANSI(out), "PURGE-MARKER:CLEARED") {
		fmt.Printf("  %s маркер post-purge НЕ снят (%v: %s) — при следующем дрейфе он будет учтён ещё раз (или упрётся в TTL %v)\n",
			r.warnMark(), err, strings.TrimSpace(out), purgeMarkerTTL)
	}
}

// resolveDrift — раздача решений по всем дрейф-строкам (спека): tty и без
// bulk-флага → построчные вопросы; bulk-флаг → одно решение всем; non-tty
// или --yes → auto keep-user (таблица уже напечатана + WARN). E3-A: при
// свежем post-purge маркере (r.purgeFresh) авто-дефолт вне tty —
// enforce-декларации вместо keep; в tty — построчные вопросы с Enter=revert
// и громким баннером; bulk-флаги старше маркера (воля оператора).
func (r *Runner) resolveDrift(drift []bindings.Row) map[bindings.Key]policyDecision {
	decisions := make(map[bindings.Key]policyDecision, len(drift))
	interactive := r.stdinTTY && !r.autoYes && r.resolution == ResolveInteractive
	if !interactive {
		def := decisionKeep
		switch r.resolution {
		case ResolveEnforceDeclaration:
			def = decisionRevert
		case ResolveAdoptUser:
			def = decisionAdopt
		}
		// E3-A (поле 28.12): свежий post-purge маркер меняет АВТО-дефолт
		// keep→revert при ОТСУТСТВИИ bulk-флага (ResolveInteractive — и
		// --yes остаётся в этой ветке, флаг намерения не подан): пустое/
		// расходящееся живое после purge — разрушенное purge состояние,
		// а не руки владельца; keep консервировал именно это разрушение.
		// --keep-user (воля старше маркера) и --enforce-declaration
		// (тот же вердикт явно) не затронуты — флагом задан def ≠ keep
		// или явный keep.
		if def == decisionKeep && r.purgeFresh && r.resolution == ResolveInteractive {
			def = decisionRevert
		}
		// binding-persist v1.19.2 (D3, аудит 7711424d, поле 23.12): дефолт
		// АВТОРАЗРЕШЕНИЯ (non-tty/--yes без bulk-флагов) для U4-строк —
		// реставрация, не keep. U4 = D≠Ø ∧ B≠Ø ∧ L=Ø: привязку писал kgate
		// (baseline — свидетельство), и живое исчезло без ведома утилиты;
		// типичный источник — не рука владельца, а ndm (реаквация компонента
		// «Клиент прокси», прошивка/сброс). Прежний keep-дефолт делал тезис
		// «следующий Policies-прогон восстановит из декларации» ЛОЖНЫМ:
		// стадия сохраняла снос. U1/U2 (живая правка, которая ВЕЗДЕ видна
		// как воля) и UB (B неизвестен — различать нечем) остаются keep;
		// явный --keep-user перекрывает реставрацию (воля оператора —
		// старше), bulk-флаги работают как прежде. В tty-диалоге дефолт
		// Enter=keep не меняется: там решение принимает человек построчно.
		// K7-B: сама матрица — bindings.DefaultResolutions (единый источник
		// с boot-drift демона; снос по воле владельца в неё не попадает —
		// доктрина e3cf2421).
		autoMatrix := bindings.DefaultResolutions(drift)
		autoU4 := def == decisionKeep && r.resolution == ResolveInteractive
		u4Restored := 0
		for _, row := range drift {
			if autoU4 && autoMatrix[row.Key] == bindings.ResRestore {
				decisions[row.Key] = decisionRevert
				u4Restored++
				continue
			}
			decisions[row.Key] = def
		}
		switch def {
		case decisionKeep:
			if r.resolution == ResolveKeepUser {
				fmt.Printf("  %s --keep-user: дрейф сохранён как есть, живое состояние не трогается\n", r.mark(true))
			} else if kept := len(drift) - u4Restored; kept > 0 {
				fmt.Printf("  %s stdin — не терминал (или --yes): %d строк сохранено как есть (keep-user); таблица выше — для ручного разбора\n", r.warnMark(), kept)
			} else {
				fmt.Printf("  %s stdin — не терминал (или --yes): keep-строк не осталось после реставрации U4\n", r.warnMark())
			}
			if u4Restored > 0 {
				fmt.Printf("  %s U4: %d привязок снесено при известном baseline — по умолчанию реставрируются из декларации (восстановлено: снесено не владельцем); --keep-user отменяет\n", r.warnMark(), u4Restored)
			}
		case decisionRevert:
			if r.resolution == ResolveEnforceDeclaration {
				fmt.Printf("  %s --enforce-declaration: %d строк будет возвращено к декларации\n", r.mark(true), len(drift))
			} else {
				// E3-A: enforce включил маркер, НЕ флаг — ГРОМКОЕ
				// предупреждение скриптованному оператору (field 28.12:
				// keep по умолчанию после purge оставлял сеть без политик;
				// молча переключать дефолт нельзя — видно должно быть).
				fmt.Printf("  %s post-purge маркер (%s) свежий: %d строк по умолчанию ВОЗВРАЩАЮТСЯ К ДЕКЛАРАЦИИ (enforce) — пустое живое после purge разрушено purge, а не руками; kgate deploy --keep-user отменяет\n", r.warnMark(), purgeMarkerPath, len(drift))
			}
		case decisionAdopt:
			fmt.Printf("  %s --adopt-user: %d строк будет усыновлено в %s\n", r.mark(true), len(drift), r.cfgPath)
		}
		return decisions
	}
	if r.purgeFresh {
		fmt.Printf("  %s post-purge маркер (%s) свежий: живое после purge разрушено purge, а не руками владельца — Enter теперь ОТВЕЧАЕТ ДЕКЛАРАЦИЕЙ (revert); ручное защищается клавишей [k]\n", r.warnMark(), purgeMarkerPath)
	}
	for _, row := range drift {
		decisions[row.Key] = r.promptDecision(row)
	}
	return decisions
}

// promptDecision — построчный вопрос оператору ([k]ивое/[r]евернуть/[a]оптим,
// Enter = keep — дефолт спеки). Три невалидных ответа → keep с WARN: опечатка
// не должна ронять деплой, но и не должна молча ревертировать.
// E3-A: при свежем post-purge маркере Enter = REVERT (дефолт спеки защищал
// руки; после purge рук не было — защита консервировала разрушение).
// Формулировка вопроса и все прочие ветки бит-в-бит прежние.
func (r *Runner) promptDecision(row bindings.Row) policyDecision {
	enterDefault := "оставить как есть"
	if r.purgeFresh {
		enterDefault = "вернуть декларацию — post-purge"
	}
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Printf("  ? %s %s: декларация %q, живое %q — [k]ивое / [r]евернуть / [a]оптим (Enter = %s): ",
			row.Key.Type(), row.Key.Raw(), dashOrVal(row.D), dashOrVal(row.L), enterDefault)
		if r.stdinScanner == nil {
			r.stdinScanner = bufio.NewScanner(r.stdin)
		}
		if !r.stdinScanner.Scan() {
			fmt.Printf("\n    %s stdin закрыт — keep (fail-safe)\n", r.warnMark())
			return decisionKeep
		}
		switch strings.ToLower(strings.TrimSpace(r.stdinScanner.Text())) {
		case "k":
			return decisionKeep
		case "":
			if r.purgeFresh {
				return decisionRevert
			}
			return decisionKeep
		case "r":
			return decisionRevert
		case "a":
			return decisionAdopt
		}
		fmt.Printf("    %s не понял ответ — введи k (оставить), r (вернуть декларацию) или a (усыновить)\n", r.warnMark())
	}
	fmt.Printf("    %s три невалидных ответа — keep (fail-safe)\n", r.warnMark())
	return decisionKeep
}

// applyAdoptions — исполнение adopt-решений: точечная правка kgate.yaml
// (yaml.Node, меняется только поле policy; для U3 — добавление записи с
// дефолтами матрицы) + синхронная правка ин-мемори декларации, чтобы план
// пересчитался в том же прогоне. Отказ правки = отказ стадии (fail-loud):
// полусысновлённый yaml недопустим.
func (r *Runner) applyAdoptions(drift []bindings.Row, decisions map[bindings.Key]policyDecision, live bindings.Snapshot) (map[bindings.Key]string, error) {
	var edits []adoptEdit
	for _, row := range drift {
		if decisions[row.Key] != decisionAdopt {
			continue
		}
		if r.cfgPath == "" {
			return nil, fmt.Errorf("adopt требует путь kgate.yaml (SetConfigPath) — точечная правка невозможна")
		}
		edits = append(edits, adoptEdit{Key: row.Key, DeclValue: adoptDeclValue(row, live)})
	}
	if len(edits) == 0 {
		return nil, nil
	}
	if err := adoptIntoYaml(r.cfgPath, edits); err != nil {
		return nil, err
	}
	for _, e := range edits {
		applyAdoptToPolicies(&r.c.Policies, e)
	}
	fmt.Printf("  %s усыновлено строк: %d (%s: декларация := живое; план пересчитывается)\n", r.mark(true), len(edits), r.cfgPath)
	return adoptBaselineUpdates(edits, live), nil
}

// adoptDeclValue — значение для декларации: живая привязка; для U4 (живого
// нет) — сентинел "none" (unbind-интент в kgate.yaml).
func adoptDeclValue(row bindings.Row, live bindings.Snapshot) string {
	if v := live[row.Key]; v != "" {
		return v
	}
	return policy.PolicyNone
}

// adoptBaselineUpdates — B(k) := живое для усыновлённых ключей (baseline
// становится «kgate это записало» — на повторном деплое строка = C0, ноль
// вопросов). Возвращает точечные обновления; запись файла — стадия.
func adoptBaselineUpdates(edits []adoptEdit, live bindings.Snapshot) map[bindings.Key]string {
	updates := make(map[bindings.Key]string, len(edits))
	for _, e := range edits {
		updates[e.Key] = live[e.Key] // Ø для U4-adopt: ключ уйдёт из baseline
	}
	return updates
}

// applyAdoptToPolicies — ин-мемори зеркало adoptIntoYaml: тот же файл, та же
// семантика. Оси routing-матрицы при усыновлении ИСКЛЮЧАЮЩЕЙ политики
// (NO-VPN/none) очищаются: матрица осмысленна только в туннеле (ADR-0002
// п. 14), а невалидная комбинация «NO-VPN + оси» сломала бы СЛЕДУЮЩУЮ
// загрузку kgate.yaml (decodeSegmentPolicy/decodeDevice её отвергают).
func applyAdoptToPolicies(p *model.Policies, e adoptEdit) {
	if e.Key.IsDevice() {
		mac := e.Key.Raw()
		for i := range p.Devices {
			if strings.ToLower(strings.TrimSpace(p.Devices[i].MAC)) != mac {
				continue
			}
			p.Devices[i].Policy = e.DeclValue
			if e.DeclValue == policy.PolicyNoVPN || e.DeclValue == policy.PolicyNone {
				p.Devices[i].Protocols, p.Devices[i].Split, p.Devices[i].RU = "", "", ""
			}
			return
		}
		// U3: ручное добавление — запись с дефолтами матрицы (оси пусты = inherit)
		p.Devices = append(p.Devices, model.DevicePolicy{MAC: mac, Policy: e.DeclValue})
		return
	}
	seg := e.Key.Raw()
	if p.Segments == nil {
		p.Segments = map[string]string{}
	}
	p.Segments[seg] = e.DeclValue
	if p.SegmentBindings != nil {
		sp := p.SegmentBindings[seg]
		sp.Policy = e.DeclValue
		if e.DeclValue == policy.PolicyNoVPN || e.DeclValue == policy.PolicyNone {
			sp.IPv6, sp.Protocols, sp.Split, sp.RU = "", "", "", ""
		}
		p.SegmentBindings[seg] = sp
	}
}

// adoptIntoYaml — точечная правка kgate.yaml. Тело — в ЕДИНОМ ДОМЕ
// декларации internal/decl (K7-B): до К7-B это была зеркальная копия
// adopt-правки демона с расползающейся семантикой; теперь set-* (демон и
// клиент) и deploy --adopt-user ходят в один API — поверхности декларации
// перестают расходиться (полевой факт Т-4). applyAdoptToPolicies остаётся
// ин-мемори зеркалом (тот же файл, та же семантика).
func adoptIntoYaml(path string, edits []adoptEdit) error {
	for _, e := range edits {
		if _, err := decl.AdoptPolicyLine(path, e.Key, e.DeclValue); err != nil {
			return err
		}
	}
	return nil
}

// syncExitDevicesAfterDrift — v1.19.8 H8 (И3, инцидент core-51 31.12):
// итог дрейф-решений обязан доехать до ru_exit.exit_devices. Источник
// правды — живая политика ∩ декларация: устройство, чьё разрешённое
// пост-решение значение NO-VPN (keep/adopt → live, revert → декларация),
// НЕ может остаться в списке exit_devices — правило 97 на роутере и так
// подавлено живым гардом демона (routes_exit.go), а пережившая deploy
// строка списка законсервирует deployed-расхождение (именно оно и было
// корнем: yaml «VPN» при живом NO-VPN). Снятие: kgate.yaml ноутбука
// единым писателя ruexit.SetExitDevices (тот же барьер валидации имён) +
// зеркало в памяти (r.c — дальше по стадиям/плану ходит по нему).
// Конфликт — loud, молчаливый adopt списка недопустим; живой таблица
// нечитаема — дрейф НЕ угадывается (список остаётся, WARN).
func (r *Runner) syncExitDevicesAfterDrift(drift []bindings.Row, decisions map[bindings.Key]policyDecision, live bindings.Snapshot) {
	if r.c == nil || len(r.c.Subscription.RUExit.ExitDevices) == 0 {
		return
	}
	noVPN := map[string]bool{}
	for _, row := range drift {
		if !row.Key.IsDevice() {
			continue
		}
		truth := live[row.Key]
		if decisions[row.Key] == decisionRevert {
			truth = row.D
		}
		if truth == policy.PolicyNoVPN {
			noVPN[strings.ToLower(strings.TrimSpace(row.Key.Raw()))] = true
		}
	}
	if len(noVPN) == 0 {
		return
	}
	// имя → MAC: exit_devices несёт hostname-токены, дрейф — MAC-ключи;
	// мост — живая host-таблица (одна ndmc-читка, только при дрейфе; тот же
	// идиом верба, что у стадии: r.ssh.run несёт shell-скрипт `ndmc -c …`).
	raw, cls := readNdmShow(func(script string) (string, error) {
		return r.ssh.run(`ndmc -c '` + script + `'`)
	}, policy.ShowHotspotCmd)
	if cls != policy.ReadOK {
		fmt.Printf("  %s ru-exit-сверка не выполнена (%s: класс чтения %s) — записи exit_devices остались; разбери после починки ndm (kgate policy drift)\n",
			r.warnMark(), policy.ShowHotspotCmd, cls)
		return
	}
	tbl := policy.ParseHotspot(raw)
	kept := make([]string, 0, len(r.c.Subscription.RUExit.ExitDevices))
	removed := make([]string, 0, 2)
	for _, name := range r.c.Subscription.RUExit.ExitDevices {
		mac := ""
		if h, err := policy.ResolveHost(tbl, name); err == nil {
			mac = strings.ToLower(strings.TrimSpace(h.MAC))
		}
		if mac != "" && noVPN[mac] {
			removed = append(removed, name)
			continue
		}
		kept = append(kept, name)
	}
	if len(removed) == 0 {
		return
	}
	if r.cfgPath != "" {
		if err := ruexit.SetExitDevices(r.cfgPath, kept); err != nil {
			fmt.Printf("  %s ru_exit.exit_devices НЕ синхронизирован (%v) — записи для %v мертвы (живой NO-VPN), сними руками или повтори deploy\n",
				r.mark(false), err, removed)
			return
		}
	}
	r.c.Subscription.RUExit.ExitDevices = kept
	where := "декларация ноутбука не задана — снято только в памяти прогона"
	if r.cfgPath != "" {
		where = r.cfgPath
	}
	for _, name := range removed {
		fmt.Printf("  %s ru-exit: устройство %q снято из exit_devices — живая политика %s после разрешения дрейфа, ru-exit её не перебивает (И3-синхронизация; %s)\n",
			r.mark(true), name, policy.PolicyNoVPN, where)
	}
}
