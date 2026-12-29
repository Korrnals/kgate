// reinstall_survivor.go — survivor-гард окна reinstall (волна kgate 1.19.6,
// фаза P3 контракта ADR-0005 / архком KGATE/P3): авто-откат живёт НА РОУТЕРЕ
// (в демоне), не на клиенте — канал SSH и есть то, что рвётся вместе с
// операцией (ADR-0005 «Решение» п.3).
//
// МЕХАНИКА (тики демона, прецеденты: ridethrough.go — стейт-файл как ДАННЫЕ +
// тик; osc_state.go — TTL+GC тиком; deployInFlight — окно молчания
// супервизора). P2-нога (internal/deploy/reinstall.go) взводит штамп окна
// /opt/etc/kgate/reinstall.window ДО первой shared-state мутации и снимает
// clear-on-done по ЛЮБОМУ вердикту окна. Штамп несёт: opened (unix-секунда
// взвода ОКНА — точка w0 P2, НЕ входа в зелёную фазу: зелёная фаза длится
// минуты и в TTL не укладывается; каскад A1 #1), op=reinstall (класс
// операции), blue (путь blue-aside — писатель знает путь точно; сторож не
// деривирует артефактные пути константой, которая разъехалась бы с переездом
// persist в P4).
//
//	ТИК: штамп есть → форма валидна → чужое окно молчит → TTL истёк → ОГОНЬ.
//	Здоровая операция снимает штамп clear-on-done раньше TTL (вердикт гейта
//	≤10 мин по числам приёмки ADR) — ложных срабатываний нет.
//
// TTL ЖЁСТКО В КОДЕ (инвариант ADR: не из конфига): 12 мин = полный вердикт
// гейта ≤10 мин + 2 мин запаса на хвост после вердикта (teardown/save/client-kit
// до defer-снятия штампа); откат обязан уложиться в оставшиеся до ≤15 мин
// (суммарно без человека) ~3 мин — restore (стоп+восстановление+старт+verify)
// занимает десятки секунд. TTL = 720s < 900s — САМО выстреливание раньше
// истечения конверта.
//
// АРИФМЕТИКА КОНВЕРТА (design P3-3, фикс-волна 3A) — честно, с паузой
// молчания. Момент выстрела — НЕ только opened+TTL: гар ждёт и чужого живого
// deploy.epoch (ветка «чужое окно молчит»), т.е.
//
//	fire = max(opened + 720, last restampDeployEpoch + 270),
//	конверт ≤900с ⇒ УСЛОВИЕ: последний restamp ≤ opened + 630с.
//
// Писатель P2 выполняет его по построению: restampDeployEpoch стоит ПЕРЕД
// осями вердикта (reinstallAxes, F5) и после вердикта больше не берётся, а
// полный вердикт гейта укладывается в ≤600с (число приёмки ADR-0005) —
// запас до 630с. Движение restamp-дисциплины (повторный ре-штамп в хвосте
// save/teardown, перенос осей за вердикт) ломает условие: выстрел уезжает за
// opened+900 и конверт «≤15 мин без человека» перестаёт держаться. Это
// контракт писателя, сторож его не проверяет (штамп-эпоха чужая) — правки
// internal/deploy/reinstall.go в окрестности restamp обязаны сверяться с
// этим абзацем.
//
// ИСПОЛНИТЕЛЬ ОТКАТА — DETACHED-скрипт, порождаемый демоном (setsid), а не
// inline-код тика: шаг «стоп стека (verified dead)» убивает и сам демон
// (`kgate serve` в скоупе стопа) — инлайн-исполнитель умер бы посреди
// отката; sh() сверх того держит потолок 35s на вызов, а restore с poll-стартом
// идёт дольше. Скрипт пишется демоном в persistent /opt/etc/kgate
// (tmp+rename, 0700) из компилированных констант («restore компилирован» —
// ADR: логика возврата приносит persistent-бинарь, а не артефакты операции,
// которые она удалит); его stdout/stderr — в persistent survivor.log.
// Скрипт НЕspawned через журнал sh() как долгоживущий: спавн идёт мгновенным
// setsid-выстрелом, исполнитель переживает смерть демона и не попадает под
// старт-свип sh_ledger (его нет в журнале).
//
// SINGLE-SHOT (вето: один restore на штамп, никакого цикла автооткатов):
// первый акт исполнителя — снятие штампа через RENAME-CLAIM с hash-гвардом
// (security P3-1, фикс-волна 3A): штамп атомарно перемещается в свой
// claim-файл ($STAMP.taken.$$ у исполнителя, path+".taken" у гарда), сверка
// sha256 и удаление идут ПО CLAIM. Прежняя форма «сверка по пути → rm/Remove»
// была неатомарна: re-arm между сверкой и удалением лишал НОВОЕ окно гарда
// (rm бил по чужому свежему штампу). Демон передаёт sha256 тела, НА КОТОРОЕ
// стрелял; при несовпадении авторизация отозвана и чужой свежий штамп
// возвращается на original ЭКСКЛЮЗИВНО (ln/link: занятый слот — возврат
// отменён, claim снят, свежая печать не затёрта; фикс-волна 4A P3-3/F8
// закрыл гонку «проверка свободна → mv поверх прилетевшей печати») —
// исполнитель выходит НИЧЕГО не удаляя из чужого.
// Таким образом: (а) повторный тик после отката = no-op
// (штампа нет); (б) свежий re-arm никогда не съедается выстрелом по старому
// штампу и не gets откачан чужим асайдом — и, в отличие от прежней формы,
// переживает гонку re-arm↔снятие с целым гардом; (в) даже гибель исполнителя
// посреди restore не возобновляет стрельбу (штамп снят первым актом; гибель
// ровно между rename и rm claim — осознанный остаток: штамп с original при
// этом уже снят, окно закрыто, ложного отката нет). Снятие штампа делает
// демон-сторона (порождённый демоном исполнитель / сам гар в ветке без
// асайда) — mTLS API в триггере не участвует (вето ADR).
//
// ВЕТКА БЕЗ МАТЕРИАЛА: асайда нет/пуст при истёкшем TTL = своп не начинался
// (blue на диске; в окне свопа асайд наполняется ДО перезаписи живых файлов)
// или green подтверждён и асайд снесён (w7 — после save-дельт, каскад A1 #6;
// штамп не снялся из-за смерти CLI). Откат невозможен и не нужен — гар
// громко логирует развилку, снимает штамп (hash-гвард тот же) и оставляет
// присмотр обычному супервизору.
// Ребут посреди окна (tmpfs-асайд умер, штамп в /opt пережил) распознаётся
// по аптайму машины меньше возраста штампа (каскад A1 #7) и логируется
// ОТДЕЛЬНОЙ громкой веткой — это НЕ «откат не требуется»: на диске может
// стоять неподтверждённый green, путь восстановления назван в логе
// (restore из персистентного тара с digest-пином; принятый residual риск
// tmpfs, оговорка в banner P0). Аптайм нечитаем — консервативный общий
// текст (ветка ребута недоказуема).
//
// STATE = ДАННЫЕ, НЕ КОМАНДЫ (вето): тело штампа только парсится; битая/
// чужая форма (op≠reinstall, не-цифры в opened, небезопасная форма blue,
// неизвестные ключи) = fail-loud лог БЕЗ отката (прецедент ridethrough:
// битый стейт молча не удаляют). С волны 4A (design P3-2) «без отката»
// больше не означает «бессрочно»: такая форма логируется ОДИН РАЗ на тело
// (first-seen щеколда по sha256 тела — прецедент LEGACY-ветки ниже) и
// ПОТРЕБЛЯЕТСЯ ГРОМКО по grace-константе bootSurvivorForeignGrace (20 мин
// с первого обнаружения, памяти демона): вечный logger+return каждые 15 с
// с вечной заморозкой гарда — отказ гарда по факту недоступности разбора,
// а не по опасности файла. Потребление = снятие файла БЕЗ отката (state —
// данные: их не интерпретируют), с печатью «авторазбор не делался».
// Рестарт демона сбрасывает щеколду честно (первый тик снова логирует).
// ИСКЛЮЧЕНИЕ (каскад A1 #9): LEGACY-формат собственной руки (промежуточный
// P2-коммит: валидные opened+op, blue отсутствует) — не «битая форма», а
// мёртвый артефакт, который строгий парс отвергает БЕССРОЧНО и логировал
// бы каждые 15 с: одноразовый лог (щеколда) + потребление после TTL с
// громкой печатью.
// blue дополнительно валидируется формой абсолютного пути без
// shell-метасимволов и «..» — путь идёт аргументом в исполнитель, а не
// склейкой в команду.
//
// ЧУЖОЕ ОКНО МОЛЧИТ: пока deployInFlight() (штамп deploy.epoch свеж —
// идёт deploy/apply/круг мутации демона), гар не стреляет: живая операция
// владеет машиной, две пары рук на одни файлы недопустимы (каскад P2-18).
// Здоровому reinstall это не мешает: он сам не держит deploy.epoch дольше
// фаз мутаций (restamp — только перед осями), clear-on-done снимает штамп
// окна раньше TTL. Худший случай (смерть CLI сразу после restampDeployEpoch
// осей) откладывает выстрел на ≤270s. Честно (колесо 6 quality P3-4): при
// арифметике конверта выше (last restamp ≤ opened+630s) в ≤15 мин
// укладывается МОМЕНТ ОГНЯ, а завершение restore — сверху ещё бюджет
// restore (стоп+восстановление+старт+verify, десятки секунд). Факт, а не
// ссылка на ADR (колесо 8, nit quality-ноги: прежняя атрибуция «та же
// семантика, что в §3/§7 ADR-0005» была сильнее источника — §7 говорит про
// ОГОНЬ, развязки огонь/завершение в нём нет; §3 — инвариант «тайм-аут =
// откат», тоже не про эту арифметику): в штатном пути (fire на opened+720s)
// бюджет вмещается в остаток ~3 мин того же конверта, на краевой границе
// (restamp съел весь запас 630s) завершение может выйти за ≤15 мин на
// десятки секунд; прежняя формулировка смешивала момент выстрела с
// завершением исполнителя.
// deploy.epoch гар НЕ ПИШЕТ и НЕ СНИМАЕТ (чужая семантика супервизора —
// скоуп-гвард: только reinstall.window).
//
// СОГЛАСОВАНИЕ С МОЛЧАНИЕМ СУПЕРВИЗОРА (фикс-волна 3A, design P2/P3-3):
// молчание adoption/heal/круга мутации на всё окно reinstall обеспечивает
// САМ демон — flapSelfHeal, beginMutationCircle и лестницы переподъёма
// читают operationWindowOwns (deploy.epoch ИЛИ живой reinstall.window), а
// не возраст эпохи: прежняя дыра «epoch протух в хвосте окна (270с < 720с),
// супервизор заговорил» закрыта источником молчания = самим reinstall.window
// до его снятия/истечения TTL. Этот абзац про другое — молчание ГАРДА перед
// чужим deploy-окном; направленного изменения таймингов выстрела item 1 не
// меняет.
//
// ГРАНИЦЫ (осознанные): демон мёртв (смерть между w2-стопом и w4-стартом и
// дальше без рестарта) — тика нет, штамп ждёт следующего бута демона и
// отрабатывает тогда (гар стейтлесс к рестартам — «рестарт демона в окне»);
// ndm-дельты окна откат не разворачивает (one-shot ревербы, w7-save не был —
// флеш не фиксировал; ребут вернул бы pre-дельты); intent демон после отката
// уважает по своему обычному протоколу superviseProxy.

package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- константы гарда (TTL и класс — жёстко в коде, инвариант ADR) ----

const (
	// reinstallWindowStampFile — имя штампа окна (рядом с intent-файлом, тот
	// же каталог /opt/etc/kgate, что пишет P2-нога абсолютным путём).
	reinstallWindowStampFile = "reinstall.window"

	// reinstallWindowStampOpExpected — единственный класс операции, который
	// гар обслуживает (чужая форма = fail-loud без отката). Скоуп-гвард:
	// deploy.epoch — семантика супервизора, сюда не входит.
	reinstallWindowStampOpExpected = "reinstall"

	// reinstallSurvivorTTL — TTL окна reinstall, жёстко в коде (выбор
	// обоснован в шапке файла; НЕ из конфига — инвариант ADR-0005 §3).
	reinstallSurvivorTTL = 12 * time.Minute

	// reinstallSurvivorScriptName / reinstallSurvivorLogName — исполнитель
	// отката и его persistent журнал (каталог intent-файла = /opt/etc/kgate).
	reinstallSurvivorScriptName = "survivor-restore.sh"
	reinstallSurvivorLogName    = "survivor.log"
)

// reinstallSurvivorNowFn — источник времени тика (тестовый шов, паттерн
// PVSleep: тесты сдвигают «сейчас» вместо сна в 12 минут; TTL при этом
// остаётся честной константой).
var reinstallSurvivorNowFn = time.Now

// reinstallSurvivorRebootMargin — запас против рассинхрона часов
// (клиент-писатель штампа vs часы роутера) при детекте ребута: ребут
// доказан только когда аптайм МЕНЬШЕ возраста штампа с запасом. Ложный
// негатив (не заметили ребут) = старый общий текст — принятый остаток;
// ложный позитив исключается запасом.
const reinstallSurvivorRebootMargin = 2 * time.Minute

// reinstallSurvivorUptimeFn — аптайм машины (тестовый шов; прод — /proc/uptime).
// Нечитаем = false: ветка ребута недоказуема, честный общий текст.
var reinstallSurvivorUptimeFn = func() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(secs * float64(time.Second)), true
}

// reinstallSurvivorConsumeHook — тестовый шов гонки rename-claim (прод = nil;
// security P3-1): вызывается из reinstallSurvivorConsumeStamp сразу после
// перемещения штампа в claim, до сверки тела.
var reinstallSurvivorConsumeHook func(path, claimPath string)

// reinstallSurvivorLaunch — сеам запуска detached-исполнителя (прод —
// мгновенный setsid-выстрел через sh(); тесты подменяют и считают запуски,
// эмулируя первый акт исполнителя — снятие штампа).
var reinstallSurvivorLaunch = func(scriptPath, blueDir, stampSHA, stampPath, logPath string) error {
	cmd := fmt.Sprintf("setsid /bin/sh %s %s %s %s >> %s 2>&1 < /dev/null &",
		quoteShellArg(scriptPath), quoteShellArg(blueDir), quoteShellArg(stampSHA), quoteShellArg(stampPath), quoteShellArg(logPath))
	out := sh(cmd)
	if strings.HasPrefix(out, "ERR(") {
		return fmt.Errorf("spawn survivor-restore: %s", strings.TrimSpace(out))
	}
	return nil
}

// quoteShellArg — одинарные кавычки для аргументов спавна (blueDir уже
// валидирован формой без метасимволов, включая одиночную кавычку; scriptPath/
// stampSHA/logPath — константы гарда/каталога). Defense-in-depth, не единственная
// линия.
func quoteShellArg(s string) string { return "'" + s + "'" }

// ---- штамп окна: чтение КАК ДАННЫЕ ----

// reinstallWindowStamp — разобранное тело штампа (данные, не команды).
type reinstallWindowStamp struct {
	opened int64  // unix-секунда взвода (от неё TTL)
	blue   string // путь blue-aside (источник отката; форма валидирована)
}

// reinstallWindowStampPath — путь штампа рядом с intent-файлом (тот же
// каталог, что deploy.epoch/ridethrough.json; intentPath-сеам тестов
// переносит и его).
func (d *Daemon) reinstallWindowStampPath() string {
	return filepath.Join(d.windowStateDir(), reinstallWindowStampFile)
}

// safeReinstallWindowPath — форма пути отката: абсолютный, только
// [A-Za-z0-9._/-], без «..» (путь пойдёт АРГУМЕНТОМ исполнителя и
// одинарно-кавычкой в спавне; метасимволов и подъёма по дереву не допускаем).
func safeReinstallWindowPath(s string) bool {
	if s == "" || len(s) > 4096 || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '/':
		default:
			return false
		}
	}
	return true
}

// parseReinstallWindowStamp — строгий парс штампа (state = данные, не команды):
// ровно три известных ключа, op=reinstall, opened — положительная unix-секунда,
// blue — безопасная форма пути. Любое отклонение = ошибка с формулировкой
// «чужая/битая форма» (потребитель обязан fail-loud БЕЗ отката).
func parseReinstallWindowStamp(raw []byte) (reinstallWindowStamp, error) {
	var st reinstallWindowStamp
	body := strings.TrimSpace(string(raw))
	if body == "" {
		return st, fmt.Errorf("survivor: штамп окна пуст (чтение попало в окно записи или файл повреждён) — битая форма")
	}
	seen := map[string]bool{}
	for _, ln := range strings.Split(body, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok || k == "" || v == "" {
			return st, fmt.Errorf("survivor: строка штампа %q вне формы key=value — чужая/битая форма", ln)
		}
		if seen[k] {
			return st, fmt.Errorf("survivor: дублирующийся ключ %q в штампе — чужая/битая форма", k)
		}
		seen[k] = true
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return st, fmt.Errorf("survivor: opened=%q не unix-секунда — чужая/битая форма", v)
			}
			st.opened = n
		case "op":
			if v != reinstallWindowStampOpExpected {
				return st, fmt.Errorf("survivor: op=%q — чужой класс операции (жду %q); откат НЕ выполняется", v, reinstallWindowStampOpExpected)
			}
		case "blue":
			if !safeReinstallWindowPath(v) {
				return st, fmt.Errorf("survivor: blue=%q вне безопасной формы пути — откат НЕ выполняется (state — данные, не команды)", v)
			}
			st.blue = v
		default:
			return st, fmt.Errorf("survivor: неизвестный ключ %q в штампе — чужая форма", k)
		}
	}
	if !seen["opened"] || !seen["op"] || !seen["blue"] {
		return st, fmt.Errorf("survivor: штамп неполон (opened/op/blue: %v/%v/%v) — чужая/битая форма", seen["opened"], seen["op"], seen["blue"])
	}
	return st, nil
}

// reinstallSurvivorLegacyLogged — щеколда одноразового лога legacy-штампа
// (каскад A1 #9, класс engineguard B3: битый/промежуточный стейт не логируют
// каждые 15 с бессрочно). Ключ = отпечаток тела штампа, значение = «сейчас»
// первого обнаружения; per-process (рестарт демона даст один повторный лог —
// приемлемо, состояние не теряется). Фикс-волна 5A quality P3-3: латчи
// убираются при потреблении штампа и при исчезновении окна
// (survivorLatchesReset / delete в ветках ниже). Фикс-волна 5C design P3-1:
// карта с временами + единый cap (survivorLatchCap), как у foreign — без
// этого root-writer со свежими legacy-телами вечнил ожидание (каждое тело
// моложе TTL) и латч тек неограниченно. ПОЛНАЯ унификация once-щеколд
// (шесть вариантов в демоне) — кандидат отдельной волны, не здесь.
var reinstallSurvivorLegacyLogged = struct {
	sync.Mutex
	seen map[string]time.Time
}{seen: map[string]time.Time{}}

// survivorLatchCap — потолок обеих first-seen карт гарда — foreign и legacy
// (фикс-волна 5A quality P3-3, единый механизм с 5C design P3-1): файл
// штампа один, но ключ — sha256 тела; замещённые тела копились до рестарта
// демона. Сверх cap выпаривается самое старое first-seen: при чередующихся
// телах это честный повторный лог (два разных писателя — две находки),
// карта ограничена.
const survivorLatchCap = 16

// survivorLatchesReset — окно исчезло (clear-on-done, исполнитель, rm
// оператора): все first-seen записи относились к пропавшему файлу, новая
// форма = новый цикл с нуля. Вызывается на тике отсутствия (штатно — все
// три карты (legacy/foreign/нечитаемый-асайд) пусты, no-op под блокировками).
func survivorLatchesReset() {
	reinstallSurvivorLegacyLogged.Lock()
	for k := range reinstallSurvivorLegacyLogged.seen {
		delete(reinstallSurvivorLegacyLogged.seen, k)
	}
	reinstallSurvivorLegacyLogged.Unlock()
	reinstallSurvivorForeignSeen.Lock()
	for k := range reinstallSurvivorForeignSeen.first {
		delete(reinstallSurvivorForeignSeen.first, k)
	}
	reinstallSurvivorForeignSeen.Unlock()
	reinstallSurvivorAsideUnreadSeen.Lock()
	for k := range reinstallSurvivorAsideUnreadSeen.first {
		delete(reinstallSurvivorAsideUnreadSeen.first, k)
	}
	reinstallSurvivorAsideUnreadSeen.Unlock()
	reinstallSurvivorFutureStatSeen.Lock()
	for k := range reinstallSurvivorFutureStatSeen.first {
		delete(reinstallSurvivorFutureStatSeen.first, k)
	}
	reinstallSurvivorFutureStatSeen.Unlock()
}

// bootSurvivorForeignGrace — grace от первого обнаружения до потребления
// ЧУЖОЙ/БИТОЙ формы штампа; с фикс-волны 5C design P3-1 тот же порог
// второй линии у LEGACY-ветки (frozen legacy body не держит гард вечно).
// (фикс-волна 4A, design P3-2; арифметика
// поправлена фикс-волной 5A nit: TTL 720 с и конверт ≤900 с НЕ складываются
// — «720+900≤20м» было неверно, верх собственного окна живёт ≤900 с = 15 мин
// от взвода, конверт уже включает нижнюю границу TTL). 20 мин — с запасом
// над этим верхом; главное держится ФОРМОЙ: живое окно собственной руки в
// эту ветку не попадает (strict/legacy разбираются раньше), а гонка
// «пере-арм при потреблении» закрыта rename-claim с hash-гвардом (шапка —
// single-shot: свежая легитимная печать возвращается нетронутой).
// Пережившее grace тело — чужое/битое, гард более не обязан держать по нему
// бессрочный заморозок. var-сеам (тесты сдвигают;
// в конфиге сознательно НЕ бывает — инвариант «константы гарда в коде»).
// Отсчёт — по ПАМЯТИ демона (first-seen латч), не по mtime файла:
// busybox-статистика границ (прецедент поля) недоступна надёжно, а рестарт
// демона честно сбрасывает щеколду (первый тик логирует заново).
var bootSurvivorForeignGrace = 20 * time.Minute

// reinstallSurvivorForeignSeen — first-seen латч чужой/битой формы (класс
// engineguard B3 / прецедент legacy-щеколды выше): ключ = sha256 тела,
// значение = «сейчас» первого обнаружения. Новое тело = новый цикл
// (одноразовая печать + свой grace); потребление снимает запись.
var reinstallSurvivorForeignSeen = struct {
	sync.Mutex
	first map[string]time.Time
}{first: map[string]time.Time{}}

// reinstallSurvivorFutureStatSeen — C5 (design-2) once-латч четвертой ветки:
// «future-opened strict-штамп, mtime не читается» (выстрел без границы и
// молчание запрещены; одноразовая печать на тело, ретрай следующим тиком).
// Тот же тип/механика, что у карт выше; сброс — survivorLatchesReset.
var reinstallSurvivorFutureStatSeen = struct {
	sync.Mutex
	first map[string]time.Time
}{first: map[string]time.Time{}}

// reinstallSurvivorAsideUnreadSeen — once-латч печати «материал не прочитан»
// для ветки нечитаемого blue-асайда при выстреле гарда (колесо 7 design
// P3-2, закрытие колеса 8): штамп НЕ потребляется и висит, тик — каждые 15 с,
// без щеколды печать стала бы вечным спамом. Ключ = sha256 тела штампа (новое
// тело = новый одноразовый цикл), cap/eviction — общий survivorLatchCap,
// сброс — survivorLatchesReset при исчезновении окна (третья first-seen карта
// гарда; унификация шести once-щеколд — по-прежнему кандидат отдельной волны,
// см. комментарий reinstallSurvivorLegacyLogged).
var reinstallSurvivorAsideUnreadSeen = struct {
	sync.Mutex
	first map[string]time.Time
}{first: map[string]time.Time{}}

// survivorAsideUnreadFirstSeen — щеколда одноразовой печати по телу штампа:
// true = видим впервые (печатать), false = уже печатали (тишина до смены
// тела/исчезновения окна). Выпаривание сверх cap — самое старое first-seen,
// текущему ключу ничего не грозит (прецедент foreign-латча, 5A quality P3-3).
func survivorAsideUnreadFirstSeen(sum string, now time.Time) bool {
	reinstallSurvivorAsideUnreadSeen.Lock()
	defer reinstallSurvivorAsideUnreadSeen.Unlock()
	if _, seen := reinstallSurvivorAsideUnreadSeen.first[sum]; seen {
		return false
	}
	reinstallSurvivorAsideUnreadSeen.first[sum] = now
	if len(reinstallSurvivorAsideUnreadSeen.first) > survivorLatchCap {
		victim, victimAt := "", time.Time{}
		for k, v := range reinstallSurvivorAsideUnreadSeen.first {
			if k == sum {
				continue
			}
			if victim == "" || v.Before(victimAt) {
				victim, victimAt = k, v
			}
		}
		if victim != "" {
			delete(reinstallSurvivorAsideUnreadSeen.first, victim)
		}
	}
	return true
}

// legacyReinstallWindowStampBody — распознать LEGACY-формат штампа
// (промежуточный P2-коммит до расширения blue=): ровно ключи opened+op,
// op=reinstall, opened — валидная unix-секунда, blue ОТСУТСТВУЕТ, чужих
// ключей нет. Всё прочее (мусор, чужие ключи, чужой op) — не legacy: остаётся
// в strict-ветке fail-loud без потребления (прецедент «битый стейт не удаляют
// молча» для НАСТОЯЩЕ битых форм сохраняется).
func legacyReinstallWindowStampBody(raw []byte) (int64, bool) {
	var opened int64
	sawOpened, sawOp := false, false
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			return 0, false
		}
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return 0, false
			}
			opened, sawOpened = n, true
		case "op":
			if v != reinstallWindowStampOpExpected {
				return 0, false
			}
			sawOp = true
		case "blue":
			return 0, false // blue есть — это не legacy-форма (штатный парс разберёт или отвергнет)
		default:
			return 0, false // неизвестный ключ — чужая/битая форма, не legacy
		}
	}
	if !sawOpened || !sawOp {
		return 0, false
	}
	return opened, true
}

// survivorAsideMembersProbe — члены blue-aside с ЧЕСТНОЙ классификацией
// откосов stat (колесо 6 design P3-2): ENOENT члена = «материала нет»
// (штатно), прочая ошибка (EACCES/ENOTDIR/IO) = материал НЕ прочитан —
// наружу probeErr, вызывающий обязан fail-closed (WARN-pass на «членов нет»
// легален только при доказанном отсутствии; зеркало CLI-side windowGate,
// где непроклассифицированная проба асайда = отказ с 5C security P3).
// Оба потребителя fail-closed закрыты кругом колеса 7/8: routes-гейт
// (отказ, 2b67c78) и выстрел гарда (штамп НЕ потребляется, design P3-2 —
// прежний survivorAsideMembers глушил stat-ошибки в «материала нет» и
// consumption без отката против ADR-0005 §3).
func survivorAsideMembersProbe(blue string) (members [][2]string, probeErr error) {
	var out [][2]string
	for _, p := range reinstallSwapPairs {
		_, err := os.Stat(filepath.Join(blue, p[1]))
		switch {
		case err == nil:
			out = append(out, p)
		case errors.Is(err, os.ErrNotExist):
			// члена нет — штатно
		default:
			return nil, fmt.Errorf("stat %s: %w", filepath.Join(blue, p[1]), err)
		}
	}
	return out, nil
}

// reinstallSwapPairs — МАНИФЕСТ ПОКОЛЕНИЯ (зеркало internal/deploy/
// reinstall.go ReinstallSwapPairs, «поколение = 4 файла»). Демон-сторож не
// может импортировать deploy-пакет (клиентская поверхность в бинаре роутера
// не нужна), поэтому пары объявлены здесь. КАСКАД A1 #3: копий состава больше
// нет — потребители в этом пакете (survivorAsideMembersProbe, строки
// restore_member исполнителя) выводятся ИЗ ЭТОГО манифеста, а расхождение с
// первичником ловит парити-пин TestReinstallSwapManifestParityWithDeploy
// (test-only импорт deploy — бинарь демона не растёт). РАСХОЖДЕНИЕ С
// ПЕРВИЧНИКОМ = дефект волны: любое изменение состава поколения (в т.ч.
// переезд persist в P4) обязано править ОБЕ стороны. aside-имя совпадает с
// базой live-пути по построению свопа P2.
var reinstallSwapPairs = [][2]string{
	{"/opt/sbin/kgate", "kgate"},
	{"/opt/sbin/sing-box", "sing-box"},
	{"/opt/etc/ndm-commands.sh", "ndm-commands.sh"},
	{"/opt/etc/init.d/S99kgate", "S99kgate"},
}

// reinstallSurvivorMemberLines — строки restore_member исполнителя, ВЫВОДИМЫЕ
// из манифеста поколения (каскад A1 #3: третья рукописная копия состава в
// теле скрипта дрейфовала бы от манифеста; единственный источник состава в
// пакете — reinstallSwapPairs).
func reinstallSurvivorMemberLines() string {
	var b strings.Builder
	for _, p := range reinstallSwapPairs {
		fmt.Fprintf(&b, "restore_member %s %s\n", p[1], p[0])
	}
	return b.String()
}

// ---- тик гарда ----

// reinstallSurvivorTick — тиковая ветка гарда (вызывается из supervisorTick,
// после rideThroughTick). Дешёво при закрытом окне: одно os.ReadFile.
func (d *Daemon) reinstallSurvivorTick(logger func(string)) {
	path := d.reinstallWindowStampPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		// КАСКАД A1 #8: ENOENT = окна нет (штатный путь, тишина); ЛЮБАЯ
		// другая ошибка (EACCES/EISDIR/…) раньше глоталась молча — сторож
		// был тихо разоружён. Теперь громкий лог, ретрай следующим тиком.
		if os.IsNotExist(err) {
			// фикс-волна 5A quality P3-3: окна нет — записи first-seen
			// (legacy/foreign/нечитаемый-асайд) относились к исчезнувшему
			// телу; следующая форма = новый цикл с честной одноразовой
			// печатью.
			survivorLatchesReset()
		} else {
			logger(fmt.Sprintf("survivor: штамп окна %s не читается (%v) — гар разоружён на этот тик (ретрай следующим); не-ENOENT ошибка = права/FS, разбери", path, err))
		}
		return
	}
	st, err := parseReinstallWindowStamp(raw)
	if err != nil {
		// КАСКАД A1 #9: legacy-формат (промежуточный P2-коммит без blue=) —
		// не «битая форма», а штамп собственной руки с потерянным путём
		// асайда: одноразовый лог (щеколда) + потребление после TTL с печатью;
		// остаётся fail-loud без потребления.
		if opened, legacy := legacyReinstallWindowStampBody(raw); legacy {
			d.reinstallSurvivorLegacyStamp(path, raw, opened, logger)
			return
		}
		d.reinstallSurvivorForeignStamp(path, raw, err, logger)
		return // битая/чужая форма: БЕЗ отката (state — данные, не команды); одноразовая печать + потребление по grace (4A P3-2)
	}
	if d.deployInFlight() {
		return // чужое/живое окно супервизора владеет машиной — гар молчит до его снятия (шапка)
	}
	age := reinstallSurvivorNowFn().Sub(time.Unix(st.opened, 0))
	if age < 0 {
		// C5 (design-2, колесо-3): FUTURE-opened strict-штамп — часы тела
		// не доверены (та же категория, что S2/F6 у readWindowStamp), а
		// прежняя ветка `age < TTL` при отрицательном age вечнила ожидание
		// в обход доктрины «вечная блокировка запрещена» (писатель с
		// пере-армом/часами-вперёд глушил гард навсегда). Граница — mtime
		// файла (os.Stat, не busybox-sh — тот же шов, что у winUntrusted
		// читателей). Примитив целиком здесь не применим: fire-решению нужно
		// ЗНАЧЕНИЕ opened (конверт max(opened+TTL, restamp-шейк) — шапка
		// файла), поэтому к примитиву приводится именно age-решение, а
		// тело остаётся доверенным по форме.
		mt, serr := reinstallSurvivorStat(path)
		if serr != nil {
			if os.IsNotExist(serr) {
				return // штамп снят между чтением и stat — окно закрыто (clear-on-done)
			}
			// mtime не определяется (права/ФС): выстрел без границы
			// запрещён, молчание — тоже: одноразовая печать на тело,
			// ретрай следующим тиком (прецедент A1 #8 «гар не разоружён
			// тихо»).
			sum := fmt.Sprintf("%x", sha256.Sum256(raw))
			if survivorLatchOnce(&reinstallSurvivorFutureStatSeen, sum, reinstallSurvivorNowFn()) {
				logger(fmt.Sprintf("survivor: strict-штамп %s записан часами вперёд (opened на %s впереди), а mtime не читается (%v): гар НЕ стреляет и молчит не будет — граница окна не доказана, разбери права/ФС; одноразовая печать на тело (рестарт гарда сбрасывает)", path, (-age).Round(time.Second), serr))
			}
			return
		}
		mtAge := reinstallSurvivorNowFn().Sub(mt.ModTime())
		switch {
		case windowMTLive(mtAge, reinstallSurvivorTTL):
			// mtime живой по СИММЕТРИЧНОЙ границе (|mtAge| < TTL): операция
			// могла идти по ЧАСАМ ФАЙЛА — ждём (при mtAge ∈ (−TTL, 0) —
			// заведомо дольше opened+TTL при скачке вперёд: честная цена
			// недоверия часам тела; та же ветка winUntrustedLive у
			// читателей, общий seam windowMTLive — C8 design F-1).
			return
		case mtAge >= reinstallSurvivorTTL:
			// mtime старше TTL: штамп не трогали минимум TTL — окно закрыто,
			// чем бы ни врал opened. Выстрел по mtime-возрасту; причина
			// недоверия часам тела называется ГРОМКО (KGATE-дух: вердикт без
			// «почему» — не вердикт).
			logger(fmt.Sprintf("survivor: strict-штамп %s записан часами вперёд (opened впереди на %s), но mtime старше TTL %s (возраст файла %s): окно закрыто по границе файла, содержимому часовой метки не доверяю — выстреливаю (readWindowStamp-семантика winUntrusted/mtime-cap, C5 design-2)", path, (-age).Round(time.Second), reinstallSurvivorTTL, mtAge.Round(time.Second)))
			d.reinstallSurvivorFire(path, raw, st, mtAge, logger)
			return
		default:
			// C8 (design F-1): mtime ВПЕРЕДИ часов на ≥ TTL (часы ушли назад
			// после записи). Прежняя ветка (`mtAge < TTL`) ждала здесь до
			// wall=mtime+TTL, тогда как общий примитив на том же входе
			// объявляет окно ЗАКРЫТЫМ (winUntrustedDead): читатели уже
			// отпустили машину — она могла быть перенята другой рукой, и
			// auto-rollback по ней был бы «двойными руками» (ADR-0005
			// zero-outage). Поэтому именно НЕ выстрел с откатом, а ГРОМКОЕ
			// снятие владения: штамп потребляется rename-claim'ом без
			// исполнения restore, причина называется отдельной строкой.
			// Расходиться с читателем здесь гард не имеет права: граница —
			// тот же seam windowMTLive.
			if d.reinstallSurvivorConsumeStamp(path, raw, logger) {
				logger(fmt.Sprintf("survivor: strict-штамп %s записан часами вперёд (opened впереди на %s), а mtime впереди часов на %s ≥ TTL %s: окно признано мёртвым по симметричной mtime-границе (readWindowStamp winUntrustedDead, общий seam) — ОТКАТ НЕ ИСПОЛНЯЕТСЯ: часовая граница недоверена, машина после снятия окна читателями могла быть перенята (ADR-0005 zero-outage, «двойные руки»); штамп снят, исход операции разбери сам (kgate status/kgate verify; супервизор под присмотром), C8 design F-1", path, (-age).Round(time.Second), (-mtAge).Round(time.Second), reinstallSurvivorTTL))
			}
			return
		}
	}
	if age < reinstallSurvivorTTL {
		return // окно молодо: вердикт гейта обязан успеть, clear-on-done снимет штамп раньше TTL
	}
	d.reinstallSurvivorFire(path, raw, st, age, logger)
}

// reinstallSurvivorStat — seam mtime-границы future-ветки (тесты подменяют;
// прод — os.Stat).
var reinstallSurvivorStat = os.Stat

// survivorLatchOnce — одноразовая щеколда на тело штампа в первой
// first-seen-карте (тот же механизм cap/eviction, что у legacy/foreign/
// aside-unread; выпаривание самого старого при переполнении).
func survivorLatchOnce(latch *struct {
	sync.Mutex
	first map[string]time.Time
}, sum string, now time.Time) bool {
	latch.Lock()
	defer latch.Unlock()
	if _, seen := latch.first[sum]; seen {
		return false
	}
	latch.first[sum] = now
	if len(latch.first) > survivorLatchCap {
		victim, victimAt := "", now
		for k, v := range latch.first {
			if k == sum {
				continue
			}
			if victim == "" || v.Before(victimAt) {
				victim, victimAt = k, v
			}
		}
		if victim != "" {
			delete(latch.first, victim)
		}
	}
	return true
}

// reinstallSurvivorLegacyStamp — ветка legacy-штампа (каскад A1 #9): лог
// ОДИН РАЗ на тело штампа (щеколда по классу engineguard B3), после TTL —
// потребление с громкой печатью. Откат по legacy-штампу невозможен по
// построению (пути асайда в теле нет), ждать бессрочно нечего: после TTL
// окно заведомо закрыто, штамп — мёртвый артефакт; «битый стейт не удаляют
// молча» соблюдено ПЕЧАТЬЮ (потребление громко).
// Фикс-волна 5C design P3-1 (паритет с foreign после 5A): латч — карта с
// временами first-seen и единым cap (survivorLatchCap, выпаривание самого
// старого), потребление — по порогу max-по-факту: TTL от opened ИЛИ grace
// от первого обнаружения памятью. Без этого root-writer со свежим
// legacy-телом (открытый для записи /opt/etc/kgate = атакующий с root)
// вечнил ожидание и бесконечно наращивал латч.
func (d *Daemon) reinstallSurvivorLegacyStamp(path string, raw []byte, opened int64, logger func(string)) {
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	now := reinstallSurvivorNowFn()
	reinstallSurvivorLegacyLogged.Lock()
	firstAt, first := now, true
	if at, seen := reinstallSurvivorLegacyLogged.seen[sum]; seen {
		firstAt, first = at, false
	} else {
		reinstallSurvivorLegacyLogged.seen[sum] = now
		// 5C design P3-1: единый cap с foreign — выпаривание самого
		// старого first-seen (замещённые тела не текут).
		if len(reinstallSurvivorLegacyLogged.seen) > survivorLatchCap {
			victim, victimAt := "", now
			for k, v := range reinstallSurvivorLegacyLogged.seen {
				if k == sum {
					continue
				}
				if victim == "" || v.Before(victimAt) {
					victim, victimAt = k, v
				}
			}
			if victim != "" {
				delete(reinstallSurvivorLegacyLogged.seen, victim)
			}
		}
	}
	reinstallSurvivorLegacyLogged.Unlock()
	if first {
		logger(fmt.Sprintf("survivor: штамп окна %s в LEGACY-формате (P2-коммит без blue=): opened=%d, op=reinstall — откат по нему невозможен (пути асайда в теле нет); гар ждёт TTL %s, затем потребит штамп с печатью", path, opened, reinstallSurvivorTTL))
	}
	// Фикс-волна 5C design P3-1: ожидание ограничено НЕ только TTL от opened
	// (часы тела, которыми играет root-writer). То же тело, пролежавшее
	// дольше grace от ПЕРВОГО обнаружения памятью демона, потребляется как
	// foreign. Честному писателю не мешает: его fresh-окно раньше пересекает
	// TTL, а просроченный штамп готов к потреблению на первом же тике.
	age := now.Sub(time.Unix(opened, 0))
	if age < reinstallSurvivorTTL && now.Sub(firstAt) < bootSurvivorForeignGrace {
		return // окно заведомо может быть живым (для писателя без blue путь неизвестен) — ждём TTL/grace
	}
	if d.reinstallSurvivorConsumeStamp(path, raw, logger) {
		// фикс-волна 5A quality P3-3: тело потреблено — щеколда про него
		// больше не нужна (иначе повторное появление той же формы молчит,
		// а запись течёт до рестарта демона).
		reinstallSurvivorLegacyLogged.Lock()
		delete(reinstallSurvivorLegacyLogged.seen, sum)
		reinstallSurvivorLegacyLogged.Unlock()
		logger(fmt.Sprintf("survivor: LEGACY-штамп окна потреблён после TTL/grace (возраст %s; порог — TTL от opened или grace от first-seen, что раньше; снят с печатью — precedent «битый стейт не удаляют молча» сохранён логом выше; если окно было живым, оно уже закрылось или потеряно — проверь kgate status/kgate verify)", age.Round(time.Second)))
	}
}

// reinstallSurvivorForeignStamp — ветка ЧУЖОЙ/БИТОЙ формы штампа
// (фикс-волна 4A, design P3-2): до фикса — logger+return на КАЖДЫЙ тик
// (шум каждые 15 с вечно) и вечная заморозка гарда по одному и тому же
// телу. Теперь (прецедент legacy-щеколды B3-класса):
//   - одноразовая печать на тело (first-seen латч по sha256, память демона;
//     рестарт сбрасывает честно — первый тик нового процесса логирует);
//   - потребление БЕЗ ОТКАТА после bootSurvivorForeignGrace с громкой
//     строкой — файл снимается через тот же rename-claim (state — данные:
//     тело не интерпретируется, авторазбор не делается; «битый стейт не
//     удаляют молча» соблюдено ПЕЧАТЬЮ на первом обнаружении и печатью
//     потребления);
//   - между печатью и grace — тишина (окно чужой операции покрывается TTL
//     гарда/штатными ветками раньше; re-arm новым телом = новый цикл).
//
// Возврат consume=false (конкурент снял файл сам) — латч остаётся: тело на
// диске изменилось или исчезло, следующий тик решит по свежему чтению.
func (d *Daemon) reinstallSurvivorForeignStamp(path string, raw []byte, perr error, logger func(string)) {
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	now := reinstallSurvivorNowFn()
	reinstallSurvivorForeignSeen.Lock()
	firstAt, seen := reinstallSurvivorForeignSeen.first[sum]
	if !seen {
		reinstallSurvivorForeignSeen.first[sum] = now
		// фикс-волна 5A quality P3-3: замещённые тела не должны течь —
		// сверх cap выпаривается самое старое first-seen (не текущее).
		if len(reinstallSurvivorForeignSeen.first) > survivorLatchCap {
			victim, victimAt := "", time.Time{}
			for k, v := range reinstallSurvivorForeignSeen.first {
				if k == sum {
					continue
				}
				if victim == "" || v.Before(victimAt) {
					victim, victimAt = k, v
				}
			}
			if victim != "" {
				delete(reinstallSurvivorForeignSeen.first, victim)
			}
		}
	}
	reinstallSurvivorForeignSeen.Unlock()
	if !seen {
		logger(perr.Error() + " — штамп оставлен на месте, оператор разбирается (first-seen зафиксирован; без разбора форма будет потреблена гардом по grace " + bootSurvivorForeignGrace.String() + " с печатью, авторазбор не делался)")
		return
	}
	if now.Sub(firstAt) < bootSurvivorForeignGrace {
		return // щеколда: до grace тишина (не вечный лог каждые 15 с)
	}
	if d.reinstallSurvivorConsumeStamp(path, raw, logger) {
		reinstallSurvivorForeignSeen.Lock()
		delete(reinstallSurvivorForeignSeen.first, sum)
		reinstallSurvivorForeignSeen.Unlock()
		logger(fmt.Sprintf("survivor: чужая/битая форма окна потреблена по grace (%s с первого обнаружения) — гард разряжен, авторазбор не делался; файл снят БЕЗ отката (state — данные, не команды), присмотр за супервизором; если это была живая чужая операция — проверь kgate status", now.Sub(firstAt).Round(time.Second)))
	}
}

// reinstallSurvivorFire — выстрел гарда (один на штамп, см. шапку): ветка
// материала (detached restore), ветка без материала (громкая развилка +
// снятие штампа) или ветка НЕЧИТАЕМОГО материала (стат-ошибка ≠ ENOENT —
// колесо 7 design P3-2, закрытие круга колеса 8): штамп остаётся, TTL НЕ
// потребляется, одноразовая печать по телу (латч). Запуск/запись с провалом
// штамп НЕ снимают — следующий тик повторит (self-heal), двойной выстрел
// исключён hash-гвардом исполнителя.
func (d *Daemon) reinstallSurvivorFire(path string, raw []byte, st reinstallWindowStamp, age time.Duration, logger func(string)) {
	opened := time.Unix(st.opened, 0).UTC().Format(time.RFC3339)
	members, merr := survivorAsideMembersProbe(st.blue)
	if merr != nil {
		// «Отсутствия материала» ДОКАЗАТЬ нельзя: stat вернул не ENOENT, а
		// отказ (EACCES/ENOTDIR/IO) — под материалом может стоять живой
		// blue. Прежняя форма (survivorAsideMembers, глушившая ошибку в
		// пустоту) съедала TTL без отката против ADR-0005 §3 «тайм-аут
		// ВСЕГДА = откат»: расходился не момент, а сам факт разворота.
		// Честный исход — не потреблять и не откатывать вслепую; штамп
		// остаётся до ручного разбора (гейты-мутации на этом штампе уже
		// fail-closed своей веткой «не читается» — форма паритетная).
		sum := fmt.Sprintf("%x", sha256.Sum256(raw))
		if survivorAsideUnreadFirstSeen(sum, reinstallSurvivorNowFn()) {
			logger(fmt.Sprintf("survivor: окно reinstall открыто %s, TTL %s истёк (возраст %s), но материал не прочитан — штамп остаётся до ручного разбора: stat blue-асайда %s дал НЕ-ENOENT ошибку (%v); отсутствие материала отката не доказано, TTL не потреблён, откат не запускался вслепую (ADR-0005 §3); разбери права/ФС на %s; печать одноразовая на тело штампа (рестарт гарда сбрасывает)", opened, reinstallSurvivorTTL, age.Round(time.Second), st.blue, merr, st.blue))
		}
		return
	}
	if len(members) == 0 {
		// КАСКАД A1 #7: различить «откат не требуется» и «РЕБУТ ПОСРЕДИ ОКНА».
		// Ребут после взвода ⇔ аптайм машины меньше возраста штампа (с запасом
		// против рассинхрона часов): tmpfs-асайд погиб вместе с /tmp, на диске
		// может стоять неподтверждённый green с незафиксированными ndm-дельтами
		// — ЭТО НЕ «откат не требуется», путь восстановления = restore из
		// персистентного тара (digest-пин) или ручной разбор.
		up, upOK := reinstallSurvivorUptimeFn()
		if upOK && up+reinstallSurvivorRebootMargin < age {
			logger(fmt.Sprintf("survivor: окно reinstall открыто %s, TTL %s истёк (возраст %s), материала отката нет (%s нет/пуст) И аптайм машины %s меньше возраста штампа — РЕБУТ ПОСРЕДИ ОКНА: tmpfs-асайд погиб, на диске может стоять неподтверждённый green (ndm-дельты окна могли не зафиксироваться); ЭТО НЕ «ОТКАТ НЕ ТРЕБУЕТСЯ»: путь восстановления — RESTORE ИЗ ПЕРСИСТЕНТНОГО ТАРА (/opt/etc/kgate-backup, digest-пин в backup.state) или ручной разбор (kgate status/kgate verify, survivor.log); штамп снят, присмотр за супервизором", opened, reinstallSurvivorTTL, age.Round(time.Second), st.blue, up.Round(time.Second)))
		} else {
			logger(fmt.Sprintf("survivor: окно reinstall открыто %s, TTL %s истёк (возраст %s), но материал отката отсутствует (%s нет или пуст) — откат невозможен и не требуется: своп не начинался (blue на диске) или green подтверждён и асайд снесён; штамп снят, присмотр за супервизором; проверь kgate status/kgate verify, бэкап-тар и NVRAM-снапшот в /tmp (tmpfs)", opened, reinstallSurvivorTTL, age.Round(time.Second), st.blue))
		}
		d.reinstallSurvivorConsumeStamp(path, raw, logger)
		return
	}
	logger(fmt.Sprintf("survivor: ОТКАТ К BLUE ПО TTL (ADR-0005 P3): окно reinstall открыто %s, TTL %s истёк (возраст %s) — подтверждений замены нет (CLI потерян до clear-on-done), асайд %s несёт %d член(ов) поколения; запускаю ЛОКАЛЬНЫЙ restore (detached, без mTLS API)", opened, reinstallSurvivorTTL, age.Round(time.Second), st.blue, len(members)))
	dir := d.windowStateDir() // единый источник каталога штампов (4A F9)
	script := filepath.Join(dir, reinstallSurvivorScriptName)
	logPath := filepath.Join(dir, reinstallSurvivorLogName)
	if err := writeSurvivorScript(script); err != nil {
		logger(fmt.Sprintf("survivor: исполнитель %s не записан (%v) — штамп ОСТАЁТСЯ, тик повторит (self-heal)", script, err))
		return
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := reinstallSurvivorLaunch(script, st.blue, sum, path, logPath); err != nil {
		logger(fmt.Sprintf("survivor: запуск restore не удался (%v) — штамп ОСТАЁТСЯ, тик повторит (self-heal)", err))
		return
	}
	logger(fmt.Sprintf("survivor: restore запущен (журнал: %s) — штамп снимает исполнитель первым актом (hash-гвард от re-arm); после подъёма blue присмотр продолжит новый демон", logPath))
}

// returnSurvivorClaim — ЭКСКЛЮЗИВНЫЙ возврат claim на original (фикс-волна
// 4A, design P3-3 + security F8): os.Link создаёт original только когда
// слот СВОБОДЕН (EEXIST при занятом — стат-then-rename между проверкой и
// перемещением ЗАТИРАЛ свежий штамп чужого окна), после успеха unlink claim.
// Возврат: (возвращён ли, транспортная ошибка кроме EEXIST).
func returnSurvivorClaim(claim, path string) (bool, error) {
	if err := os.Link(claim, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil // слот занят свежей печатью — НЕ трогать
		}
		return false, err
	}
	if err := os.Remove(claim); err != nil {
		return true, fmt.Errorf("возвращённый claim %s не снят: %w", claim, err)
	}
	return true, nil
}

// reinstallSurvivorConsumeStamp — снятие штампа самим гардом (ветка без
// материала / legacy после TTL / grace-потребление 4A) через RENAME-CLAIM
// (security P3-1, фикс-волна 3A): прежняя форма ReadFile→Equal→Remove была
// неатомарна — re-arm между сверкой и удалением лишал НОВОЕ окно гарда
// (Remove бил по чужому свежему штампу). Теперь: os.Rename переносит
// владение в claim-файл, сверка и удаление идут по claim; при несовпадении
// (re-arm) чужое содержимое возвращается на original ЭКСКЛЮЗИВНО
// (os.Link+unlink, фикс-волна 4A P3-3/F8: стат-гонка mv-формы затирала
// слот) — при занятом слоте возврат ОТМЕНЁН, устаревший claim снят, чужой
// живой штамп не тронут. Возврат = снят ли авторизованный штамп (для печати
// потребления).
func (d *Daemon) reinstallSurvivorConsumeStamp(path string, raw []byte, logger func(string)) bool {
	claim := path + ".taken"
	if err := os.Rename(path, claim); err != nil {
		if !os.IsNotExist(err) {
			logger(fmt.Sprintf("survivor: штамп %s не перемещён в claim (%v) — потребление пропущено, тик повторит", path, err))
		}
		return false // исчез сам (съеден владельцем/исполнителем) — снимать нечего
	}
	// Тестовый шов гонки потребления (прод — nil): вызывается сразу после
	// взятия claim, ДО сверки — детерминированный пин ветки «слот занят ещё
	// более свежей печатью», которая иначе недостижима без injection.
	if reinstallSurvivorConsumeHook != nil {
		reinstallSurvivorConsumeHook(path, claim)
	}
	cur, err := os.ReadFile(claim)
	if err != nil {
		// claim не читается — содержимое не трогаем: эксклюзивно возвращаем
		// на original и оставляем тикам (ветка «не читается» их обработает
		// громко); занятый слот — возврат отменён, claim снят.
		if ok, rerr := returnSurvivorClaim(claim, path); rerr != nil {
			logger(fmt.Sprintf("survivor: claim %s не возвращён на original (%v) — разбери вручную", claim, rerr))
		} else if !ok {
			if rmErr := os.Remove(claim); rmErr != nil {
				logger(fmt.Sprintf("survivor: устаревший claim %s не снят (%v) — содержимое чужое, не трогай штампы", claim, rmErr))
			}
			logger("survivor: claim не читается, слот занят свежим окном — возврат отменён, claim снят")
		} else {
			logger(fmt.Sprintf("survivor: claim %s не читается (%v) — штамп возвращён на original, потребление пропущено", claim, err))
		}
		return false
	}
	if !bytes.Equal(cur, raw) {
		// re-arm между решением и снятием: в claim — чужой свежий штамп,
		// он уже чужое окно; оставляем его НЕТРОНУТЫМ: возвращаем на
		// original эксклюзивно (Link: свободный слот) либо, если слот занят
		// ещё более свежей печатью, снимаем устаревший claim — живой гард
		// лежит на path и не наш (mv-форма в этой гонке затирала path).
		ok, rerr := returnSurvivorClaim(claim, path)
		switch {
		case rerr != nil:
			logger(fmt.Sprintf("survivor: свежий штамп не возвращён на место (%v) — чужое окно без гарда, разбери вручную: %s", rerr, claim))
			return false
		case ok:
			logger("survivor: штамп изменился с момента решения (re-arm) — свежий возвращён на original эксклюзивно (link), авторизация отозвана")
		default:
			if rmErr := os.Remove(claim); rmErr != nil {
				logger(fmt.Sprintf("survivor: устаревший claim %s не снят (%v) — содержимое чужое, не трогай штампы", claim, rmErr))
				return false
			}
			logger("survivor: штамп изменился с момента решения (re-arm) — слот занят свежим окном — возврат отменён, claim снят; чужое живое окно на original не тронуто")
		}
		return false
	}
	if err := os.Remove(claim); err != nil {
		logger(fmt.Sprintf("survivor: штамп %s не снят (%v) — тик повторит", path, err))
		return false
	}
	return true
}

// writeSurvivorScript — исполнитель отката на диск (tmp+rename, 0700:
// содержимое — компилированные константы, но путь восстановления sensitive).
func writeSurvivorScript(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("tmp в %s: %w", filepath.Dir(path), err)
	}
	tmp := f.Name()
	if _, err := f.WriteString(reinstallSurvivorRestoreScript); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// reinstallSurvivorRestoreScript — DETACHED-исполнитель отката (семантика
// internal/deploy: reinstallStopScript verified-dead через ЕДИНЫЙ билдер
// StackStopVerifiedDeadScript (каскад A1 #10; здесь — своя копия тела БЕЗ
// deploy.epoch-рефреша: демон к этому моменту мёртв, супервизору молчать не
// от кого, и БЕЗ импорта deploy — сознательная связность, механика сверена
// парити-пином TestReinstallSurvivor_StopScriptParityWithDeploy) +
// reinstallRestoreScript (.new+mv+cmp) + reinstallStartScript (poll) + verify
// reinstallRestoreBlue). АРГУМЕНТЫ: $1 = blue-aside, $2 =
// sha256 тела штампа на момент выстрела, $3 = путь штампа.
//
// ПОРЯДОК ПЕРВЫХ АКТОВ (single-shot, шапка файла): hash-гвардованное снятие
// штампа ДО любых мутаций — re-arm между решением и запуском отзывает
// авторизацию (exit 0, ничего не тронуто). СТОП-САМОСОВМЕСТИМОСТЬ: cmdline
// исполнителя (/bin/sh …/survivor-restore.sh …) не несёт ни sing-box, ни
// «kgate serve», ни xray — скоуп-греп стопа его не матчит, исполнитель
// переживает собственный шаг стопа и доделывает restore.
//
// СНОС НЕ ВЫПОЛНЯЕТСЯ никогда (zero-teardown, как у P2): extra-копии blue
// остаются оператору до ребута; бэкап-тар/NVRAM-снапшот остаются в /tmp.
//
// VAR, не const (каскад A1 #3): секция restore_member собирается ИЗ
// манифеста поколения (reinstallSurvivorMemberLines) — рукописная копия
// состава в теле скрипта дрейфовала бы.
var reinstallSurvivorRestoreScript = `echo "survivor: исполнитель запущен ($(date '+%F %T')); args: blue=$1 stamp-sha=$2"
STAMP="$3"
# security P3-1 (фикс-волна 3A): потребление — rename-claim, а НЕ «сверка→rm»
# двумя шагами. Между hash-сверкой по пути и rm всегда влезает re-arm: rm бил
# по чужому свежему штампу и лишал новое окно гарда. mv атомарно переносит
# ВЛАДЕНИЕ в свой claim-файл (суффикс $$ — параллельные исполнители не бьются);
# сверка идёт по claim, удалается тоже только claim.
# Возврат при re-arm — ЭКСКЛЮЗИВНЫЙ ln, а не «[ ! -e ] && mv» (фикс-волна 4A
# design P3-3 / security F8): между тестом на свободность и mv успевает
# прилететь свежая печать, и mv затирает чужой живой штамп. ln падает на
# занятом слоте (busybox ash ln есть, тот же FS — линкуем, потом снимаем
# claim); занятый слот = возврат отменён, claim снят, чужое не тронуто.
TAKEN="$STAMP.taken.$$"
if mv "$STAMP" "$TAKEN" 2>/dev/null; then
  if echo "$2  $TAKEN" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$TAKEN"
    echo "survivor: штамп окна снят (single-shot consumption через rename-claim) — авторизация отката подтверждена"
  elif ln "$TAKEN" "$STAMP" 2>/dev/null; then
    rm -f "$TAKEN"
    echo "survivor: штамп окна изменился (re-arm чужой руки) — свежий возвращён на место эксклюзивно (ln), авторизация отозвана, НИЧЕГО не делаю"
    exit 0
  else
    rm -f "$TAKEN"
    echo "survivor: штамп окна изменился (re-arm) — слот занят свежим окном — возврат отменён, claim снят; чужой штамп оставлен нетронутым, авторизация отозвана, НИЧЕГО не делаю"
    exit 0
  fi
else
  echo "survivor: штамп окна исчез/не перемещается (съеден владельцем?) — авторизация отозвана, НИЧЕГО не делаю"
  exit 0
fi
BLUE="$1"
echo "survivor: шаг 1/4 — стоп стека (verified dead; демон-владелец умирает здесь, исполнитель продолжает)"
command -v pidof >/dev/null 2>&1 || { echo "survivor FATAL: pidof недоступен — смерть стека недоказуема (fail-closed), restore НЕ начинаю; восстанови blue руками из $BLUE"; exit 1; }
/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true
sleep 1
KGSCOPE='[s]ing-box|[k]gate serve|[x]ray'
KGPATHS='/opt/etc/kgate|/opt/etc/sing-box|/opt/sbin/kgate|/opt/sbin/sing-box'
for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do
  kill -9 "$p" 2>/dev/null || true
done
rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/kgate.pid
kgate_alive() {
  for p in $(pidof kgate sing-box xray 2>/dev/null); do
    CL=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) || continue
    case "$CL" in *sing-box*|*"kgate serve"*|*xray*) ;; *) continue ;; esac
    case "$CL" in */opt/etc/kgate*|*/opt/etc/sing-box*|*/opt/sbin/kgate*|*/opt/sbin/sing-box*) return 0 ;; esac
  done
  return 1
}
i=0
while [ $i -lt 10 ]; do
  kgate_alive || break
  for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do kill -9 "$p" 2>/dev/null || true; done
  sleep 1
  i=$((i+1))
done
if kgate_alive; then
  echo "survivor FATAL: пережили killall (живой движок kgate-скоупа) — стоп не подтверждён, restore НЕ начинаю; восстанови blue руками из $BLUE"
  exit 1
fi
echo "survivor: стек остановлен (verified dead) — шаг 2/4: restore blue из $BLUE (.new+mv, байт-verify)"
restore_member() {
  if [ -e "$BLUE/$1" ]; then
    cp -p "$BLUE/$1" "$2.new" && mv -f "$2.new" "$2" || { echo "survivor FATAL: restore $1 не удался — стек стоит; восстанови blue руками: файлы в $BLUE (каждый на своё место), путь управления :22/:222 жив"; exit 1; }
    cmp -s "$BLUE/$1" "$2" || { echo "survivor FATAL: $2 не совпал с асайдом (байт-verify) — восстанови blue руками из $BLUE"; exit 1; }
    echo "survivor: restored: $1 -> $2"
  fi
}
` + reinstallSurvivorMemberLines() + `echo "survivor: шаг 3/4 — старт blue (S99 start + poll status)"
/opt/etc/init.d/S99kgate start
i=0
while [ $i -lt 20 ]; do
  /opt/etc/init.d/S99kgate status >/dev/null 2>&1 && break
  sleep 1
  i=$((i+1))
done
/opt/etc/init.d/S99kgate status >/dev/null 2>&1 || echo "survivor: статус blue не подтвердился за 20s — супервизор нового демона продолжит подъём"
echo "survivor: шаг 4/4 — verify blue (стек жив + Proxy0 в running-config)"
if [ -f /opt/etc/sing-box/config.json ] && ps w | grep -q "[s]ing-box"; then
  echo "survivor: стек жив"
else
  echo "survivor: стек не читается живым — проверь kgate status"
fi
if ndmc -c "show interface Proxy0" 2>/dev/null | grep -q "state: up"; then
  echo "survivor: Proxy0 up в running-config"
else
  echo "survivor: Proxy0 в running-config не читается/не up (fallback-режим легитимен) — проверь ndmc"
fi
echo "survivor: ОТКАТ К BLUE ЗАВЕРШЁН (TTL-сторож ADR-0005 P3): restore + старт выполнены, байт-verify против асайда; снос НЕ выполнялся; бэкап-тар и NVRAM-снапшот остаются в /tmp (tmpfs — перенеси, если нужны дольше ребута); ndm-дельты окна во flash не зафиксированы (save не доходил — ребут вернёт pre-дельты)"
`
