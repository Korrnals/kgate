package daemon

// binding-persist v1.19.2 (D1): фиксация результата `kgate policy set
// device|segment` (демон) в ОБОИХ персистентных слоях сразу — «действие
// через утилиту = сразу в источнике истины + baseline» (правило владельца
// «все действия идемпотентны и фиксируются», аудит 7711424d):
//
//   - /opt/etc/kgate/policy-baseline.json — контракт baseline.go:5
//     («перезаписывается успешными policy set-* вызовами демона») был
//     заявлен и НЕ реализован: без записи baseline снос биндинга компонентом
//     (U4) нечем было доказать, и drift-стадия молча keep'ила потерю;
//   - секция policies роутерного kgate.yaml — точечный adopt строки
//     (прецеденты: persistRU ru_bind.go — писатель SourcePath демона;
//     adoptIntoYaml deploy/policies_drift.go — та же дисциплина yaml.Node:
//     структура и комментарии файла переживают правку, меняется ТОЛЬКО
//     поле policy; при исключающей политике NO-VPN/none routing-оси
//     удаляются — «NO-VPN + оси» отвергает следующая загрузка kgate.yaml).
//
// Идемпотентность: baseline пишется только при изменении содержимого
// (flash-износ — та же дисциплина, что writeBaselineIfChanged в deploy);
// adopt-правка yaml пропускается, когда строка уже несёт целевое значение
// (повтор команды = ноль записей). Провал записи — громкий (persist_error в
// ответе и в логе), но НЕ откатывает применённый ndm-верб: живая привязка
// уже работает; честнее вернуть правду с предупреждением, чем соврать
// ошибкой или молча потерять фиксацию.
//
// Граница (docs/admin/operations.md, «drift-diff»): фиксация — НАМЕРЕНИЕ
// утилиты по ОДНОМУ ключу; чистые web-действия, которые утилита ни разу не
// трогала (ключ не в baseline и не в декларации), невидимы классификатору
// («ничья привязка») и не защищаются ничем — это не волшебство.

import (
	"os"
	"path/filepath"
	"strings"

	"kgate/internal/bindings"
	"kgate/internal/decl"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// policyBaselineFilePath / policyDeployResultPath — ЕДИНЫЙ источник путей
// state-файлов (аудит контрактов 1.19.6 D1-5): базовое имя — из
// bindings-констант (писатель/читатель deploy — ровно те же имена), каталог —
// каталог исходника конфига демона (тот же приём, что persistRU →
// ruexit.WriteFile(SourcePath): на роутере SourcePath =
// /opt/etc/kgate/kgate.yaml → пути совпадают с deploy-константами БУКВАЛЬНО;
// тесты и dev-прогоны управляют ими через SourcePath, отдельного seam-поля
// не заводим — pin-дисциплина daemon.go). SourcePath пуст (конфиг не из
// файла) — прод-пути как дефолт. НЕ выводить новые пути state-файлов иначе,
// чем через эту пару (вместо инлайн-конкатенаций — симметрия защищена пином
// TestStatePaths_EqualityWithBindings).
func (d *Daemon) policyBaselineFilePath() string {
	if d.cfg != nil && d.cfg.SourcePath != "" {
		return filepath.Join(filepath.Dir(d.cfg.SourcePath), filepath.Base(bindings.BaselinePath))
	}
	return bindings.BaselinePath
}

func (d *Daemon) policyDeployResultPath() string {
	if d.cfg != nil && d.cfg.SourcePath != "" {
		return filepath.Join(filepath.Dir(d.cfg.SourcePath), filepath.Base(bindings.DeployResultPath))
	}
	return bindings.DeployResultPath
}

// stateDirDivergence — честный WARN при нестандартном SourcePath (D1-5):
// демону state-файлы видны в Dir(SourcePath), деплой пишет константами
// /opt/etc/kgate — при расхождении каталогов drift/UB/K1 слепнут (читают
// другой каталог) и раньше молчали об этом. Пусто = каталоги совпадают.
func (d *Daemon) stateDirDivergence() string {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return ""
	}
	if filepath.Dir(d.cfg.SourcePath) == filepath.Dir(bindings.BaselinePath) {
		return ""
	}
	return "пути state производны от SourcePath (" + filepath.Dir(d.cfg.SourcePath) + "), а деплой пишет константами (" + filepath.Dir(bindings.BaselinePath) + ") — drift/UB/K1 видят только каталог демона"
}

// persistPolicySet — фиксация успешного set-* в baseline + декларацию
// роутерного kgate.yaml + in-memory конфиг. k — нормализованный ключ
// привязки, bindVal — фактическая ndm-политика (VPN|NO-VPN|"" = unbind),
// polAPI — значение API (VPN|NO-VPN|none) для декларации. Статусы пишутся
// в ответ (baseline/declaration), отказ записи дополнительно в persist_error.
func (d *Daemon) persistPolicySet(out map[string]any, k bindings.Key, bindVal, polAPI string) {
	baseline := d.recordPolicyBinding(k, bindVal)
	declaration := d.adoptPolicyIntoYaml(k, polAPI)
	out["baseline"] = baseline
	out["declaration"] = declaration
	// отказ — громко: отдельным полем (mutate-лог тянет его в строку демона,
	// CLI печатает весь map)
	var errs []string
	if strings.HasPrefix(baseline, "ОШИБКА") {
		errs = append(errs, "baseline: "+strings.TrimPrefix(baseline, "ОШИБКА: "))
	}
	if strings.HasPrefix(declaration, "ОШИБКА") {
		errs = append(errs, "declaration: "+strings.TrimPrefix(declaration, "ОШИБКА: "))
	}
	if len(errs) > 0 {
		out["persist_error"] = "фиксация не полная — " + strings.Join(errs, "; ")
	}
}

// recordPolicyBinding — baseline := результат set (идемпотентно,
// change-only). Возвращает человекочитаемый статус; "ОШИБКА: ..."
// дублируется в out["persist_error"] вызывающим map.
func (d *Daemon) recordPolicyBinding(k bindings.Key, bindVal string) string {
	path := d.policyBaselineFilePath()
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "ОШИБКА: baseline не читается: " + err.Error()
	}
	b, perr := bindings.ParseBaseline(raw)
	if perr != nil {
		// битый baseline = «B неизвестен» (спека S1): НЕ перезаписывать —
		// частичная запись выдумала бы kgate-авторство за остальные ключи.
		return "ОШИБКА: baseline битый — не тронут (чинит kgate deploy): " + perr.Error()
	}
	b.Set(k, bindVal)
	data, jerr := b.JSON()
	if jerr != nil {
		return "ОШИБКА рендера baseline: " + jerr.Error()
	}
	if strings.TrimSpace(string(raw)) == strings.TrimSpace(string(data)) {
		return "без изменений (flash не тронут)"
	}
	if werr := os.WriteFile(path, data, 0o600); werr != nil {
		return "ОШИБКА записи baseline: " + werr.Error()
	}
	return "записан"
}

// adoptPolicyIntoYaml — adopt строки привязки в секцию policies роутерного
// kgate.yaml + in-memory зеркало. Правка — через ЕДИНЫЙ дом декларации
// (internal/decl, K7-B): тот же API, которым клиент адоптирует НОУТБУЧНЫЙ
// yaml и которым правит deploy --adopt-user — поверхности set/drift/deploy
// перестают расходиться (полевой факт Т-4). Возвращает статус для ответа.
func (d *Daemon) adoptPolicyIntoYaml(k bindings.Key, polAPI string) string {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return "пропущено: локальный yaml не задан (SourcePath пуст)"
	}
	changed, err := decl.AdoptPolicyLine(d.cfg.SourcePath, k, polAPI)
	if err != nil {
		return "ОШИБКА: " + err.Error()
	}
	d.applyPolicyToMemory(k, polAPI)
	if !changed {
		return "kgate.yaml: уже задекларировано (без записи)"
	}
	return "kgate.yaml: " + k.Type() + " " + k.Raw() + " → " + polAPI
}

// applyPolicyToMemory — in-memory зеркало adopt'а (диск — ДО памяти:
// прецедент ru-cred-sync «при отказе записи yaml память не должна
// расходиться с диском»). Влияет на следующий рендер матрицы (configgen).
func (d *Daemon) applyPolicyToMemory(k bindings.Key, pol string) {
	if d.cfg == nil {
		return
	}
	p := &d.cfg.Policies
	if p.Segments == nil {
		p.Segments = map[string]string{}
	}
	if k.IsDevice() {
		mac := k.Raw()
		for i := range p.Devices {
			if strings.ToLower(strings.TrimSpace(p.Devices[i].MAC)) == mac {
				p.Devices[i].Policy = pol
				if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
					p.Devices[i].Protocols, p.Devices[i].Split, p.Devices[i].RU = "", "", ""
				}
				return
			}
		}
		p.Devices = append(p.Devices, model.DevicePolicy{MAC: mac, Policy: pol})
		return
	}
	seg := k.Raw()
	p.Segments[seg] = pol
	if p.SegmentBindings != nil {
		sp := p.SegmentBindings[seg]
		sp.Policy = pol
		if pol == policy.PolicyNoVPN || pol == policy.PolicyNone {
			sp.IPv6, sp.Protocols, sp.Split, sp.RU = "", "", "", ""
		}
		p.SegmentBindings[seg] = sp
	}
}

// ---- revert фиксации (К3 sync-откат, спека §2 строка policy set) ----
// Отклонённый верб (перечитка не сошлась) обязан уносить с собой и фиксацию:
// baseline, понёсший отклонённое значение, на следующем deploy дал бы
// классификацию U4 «снесено не владельцем» и авто-RESTORE ОТКЛОНЁННОГО
// значения; декларация — re-apply его же. Возврат — к pre-состоянию,
// снятому ДО верба (policy_osc.go captureSetPre), включая «записи не было»
// (строка/файл, созданные командой, снимаются, а не остаются фантомами).

// revertPolicyBaseline — baseline к pre-состоянию ключа. Возвращает
// человекочитаемый шаг конверта и подтверждённость.
func (d *Daemon) revertPolicyBaseline(k bindings.Key, pre setPre) (string, bool) {
	if !pre.baselineKnown {
		return "baseline НЕ возвращён: pre-чтение не удалось/бит — не выдумываю («B неизвестен», §4)", false
	}
	path := d.policyBaselineFilePath()
	if !pre.baselineFileHad {
		// файла до команды не было — он создан persistPolicySet этой команды:
		// откат = снять файл целиком (пустой фантомbaseline не оставлять)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "baseline-файл, созданный командой, НЕ снят: " + err.Error(), false
		}
		return "baseline-файл, созданный командой, снят (записи до команды не было)", true
	}
	st := d.recordPolicyBinding(k, pre.baselineVal)
	if strings.HasPrefix(st, "ОШИБКА") {
		return "baseline НЕ возвращён к прежнему значению ключа (" + st + ")", false
	}
	return "baseline возвращён к прежнему значению ключа (" + st + ")", true
}

// revertPolicyDeclaration — строка декларации к pre-поддереву (или снята,
// если записи не было). Память после диска (ру-cred-sync дисциплина).
func (d *Daemon) revertPolicyDeclaration(k bindings.Key, pre setPre) (string, bool) {
	if d.cfg == nil || d.cfg.SourcePath == "" {
		return "декларация не задействована (SourcePath пуст)", true
	}
	if !pre.declKnown {
		return "декларация НЕ возвращена: pre-чтение kgate.yaml не удалось — не выдумываю", false
	}
	if pre.declNode == nil {
		changed, err := decl.RemovePolicyLine(d.cfg.SourcePath, k)
		if err != nil {
			return "строка декларации, добавленная командой, НЕ снята: " + err.Error(), false
		}
		if !changed {
			return "строки декларации нет (и до команды не было)", true
		}
		return "строка декларации, добавленная командой, снята (" + d.reloadPoliciesFromDisk() + ")", true
	}
	changed, err := decl.RestorePolicyNode(d.cfg.SourcePath, k, pre.declNode)
	if err != nil {
		return "декларация НЕ возвращена к прежнему поддереву: " + err.Error(), false
	}
	if !changed {
		return "декларация уже несёт прежнее поддерево записи (без записи)", true
	}
	return "декларация возвращена к прежнему поддереву записи (" + d.reloadPoliciesFromDisk() + ")", true
}

// reloadPoliciesFromDisk — зеркало adoptPolicyIntoYaml «память после диска»
// для revert-ветки: диск восстановлен поддеревом целиком (оси, формы) —
// память перечитывается, а не реконструируется по полям. Ошибка громкая
// (в описание шага), не тихая.
func (d *Daemon) reloadPoliciesFromDisk() string {
	cfg, err := model.Load(d.cfg.SourcePath)
	if err != nil {
		return "память НЕ перечитана с диска: " + err.Error() + " — перезапусти демон"
	}
	d.cfg.Policies = cfg.Policies
	return "память перечитана с диска"
}

// Правка декларации (adopt/remove/restore/поиск узла) — в ЕДИНОМ ДОМЕ
// internal/decl (K7-B): демон, клиент и deploy ходят в один API. Здесь
// остаются только демон-специфичные обвязки (пути SourcePath, in-memory
// зеркало, revert-статусы).
