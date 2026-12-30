package daemon

// loudroll.go — ГИГИЕНА ЛОГА: щеколда тик-повторов с окном и свёрткой
// (волна G, нога D, G5-1; поле v1.19.6: exit_devices-семья за окно дрейфа
// выдала 1479 строк / ~400 КБ в kgate.log — повторяющееся СОСТОЯНИЕ звучало
// полным блоком на каждый тик).
//
// ОДИН МЕХАНИЗМ (бриф G5: «приведи поверхность к одному механизму/стилю, не
// изобретая второго сломанного»). В репо уже живут:
//   - Daemon.ksWarnOnce/ksClearWarn/ksClearWarnPrefix (tun_apply.go) —
//     log-once за эпизод, восстановление молчит, повторный эпизод звучит
//     снова (после явного clear);
//   - engineguard.LoudTick (файловая щеколда состояния, v1.19.5 B3) — повтор
//     того же вердикта = ОДНА строка-повтор;
//   - KS4-watcher (ks_watch.go) — warn-once на эпизод через ksWarnOnce.
//
// loudTracker — то же семейное пространство ключей и та же дисциплина
// очистки, плюс окно свёртки: ≥loudRollWindow повторов одной сигнатуры
// подряд дают НЕ ноль строк, а одну свёртку «повторено ×M» на окно —
// состояние остаётся наблюдаемым (запрет «молчаливого пропуска» инцидента
// 2e7193f4 соблюдён: тик-повтор виден в логе, только сжат). Честная СМЕНА
// состояния (другая строка/причина) — новая эпизод-запись, звучит полным
// текстом сразу; выход из состояния (строка перестала генерироваться) —
// тихая очистка, следующий эпизод зазвучит снова.
//
// Носители — ОДИН трекер на структуру: Daemon.loudRoll (тик-контур,
// ksWarnRoll/ksLoudPass — тонкие обёртки) и routeEngine.loud (легаси-контур
// правил, e.exitDeviceHosts). Дисциплина вызова та же, что у ksWarnOnce:
// потребители живут под tickMu (supervisorTick/ksWatchCycle/verifySupervisor)
// или под e.mu (rebuild) — единый писатель на носитель, lock не вводится
// (паттерн ksKillWarned/warned).

import (
	"strconv"
	"strings"
)

// loudRollWindow — повторов одного состояния на свёртку (var — шов тестов;
// прод: 4 supervisor-тика = минута на дефолтном daemon.interval 15с).
var loudRollWindow = 4

// loudEpisode — состояние щеколды одного сигнатурного ключа: сколько
// повторов подавлено с последней эмиссии; last — текст последней полной
// эмиссии (смена текста под ключом = честная смена состояния → звучит сразу).
type loudEpisode struct {
	silent int
	last   string
}

// loudTracker — хранилище эпизодов (нулевое значение готово к работе;
// nil-карта — «эпизодов нет», не ошибка).
type loudTracker struct {
	ep map[string]*loudEpisode
}

// roll — громкая строка ПОВТОРЯЮЩЕГОСЯ состояния с фиксированным ключом
// семейства: первое появление (или смена текста под ключом) — полный msg;
// далее тишина, раз в loudRollWindow повторов — одна свёртка.
func (t *loudTracker) roll(logger func(string), key, msg string) {
	if t.ep == nil {
		t.ep = map[string]*loudEpisode{}
	}
	ep := t.ep[key]
	if ep == nil || ep.last != msg {
		t.ep[key] = &loudEpisode{last: msg}
		logger(msg)
		return
	}
	ep.silent++
	if ep.silent >= loudRollWindow {
		logger(msg + rollupSuffix(ep.silent))
		ep.silent = 0
	}
}

// pass — то же для СПИСКА строк одного прохода (exit_devices-семья warns):
// ключ = строка целиком (текст детерминирован состоянием: имя устройства +
// класс причины). Строки, пропавшие из списка с прошлого прохода, ТИХО
// снимают щеколду (состояние ушло — восстановление молчит, повторный
// эпизод зазвучит полным текстом).
func (t *loudTracker) pass(logger func(string), lines []string) {
	if len(lines) == 0 {
		// пустой проход = ни одного живого состояния: снять всё (симметрия
		// с reconciler'ом — эпизод закрыт, следующий зазвучит заново)
		t.ep = nil
		return
	}
	if t.ep == nil {
		t.ep = map[string]*loudEpisode{}
	}
	live := make(map[string]bool, len(lines))
	for _, ln := range lines {
		live[ln] = true
		ep := t.ep[ln]
		if ep == nil {
			t.ep[ln] = &loudEpisode{last: ln}
			logger(ln)
			continue
		}
		ep.silent++
		if ep.silent >= loudRollWindow {
			logger(ln + rollupSuffix(ep.silent))
			ep.silent = 0
		}
	}
	for k := range t.ep {
		if !live[k] {
			delete(t.ep, k) // состояние ушло — тихий ре-арм
		}
	}
}

// clear — закрыть эпизод по ключу (ре-арм: следующее появление звучит
// полным текстом).
func (t *loudTracker) clear(key string) { delete(t.ep, key) }

// clearPrefix — закрыть семейство cause-class-ключей (симметрия
// ksClearWarnPrefix).
func (t *loudTracker) clearPrefix(prefix string) {
	for k := range t.ep {
		if strings.HasPrefix(k, prefix+":") {
			delete(t.ep, k)
		}
	}
}

func rollupSuffix(n int) string {
	return " — повторено ×" + strconv.Itoa(n) + " (то же состояние, окно " +
		strconv.Itoa(loudRollWindow) + " тиков; смена состояния звучит сразу)"
}

// ---- обёртки Daemon (общая namespace-дисциплина с ksWarnOnce; очистка —
// ksClearWarn/ksClearWarnPrefix, они гасят обе щеколды одним вызовом) ----

func (d *Daemon) ksWarnRoll(logger func(string), key, msg string) { d.loudRoll.roll(logger, key, msg) }

func (d *Daemon) ksLoudPass(logger func(string), lines []string) { d.loudRoll.pass(logger, lines) }
