package deploy

// safetynet.go — H14 (волна H, v1.19.8): страховка «rollback-or-revert» для
// связей-рвущих операций. Правило владельца (дважды, 31.12): ЛЮБАЯ операция,
// способная разорвать сетевую связь (маршруты, интерфейсы, ndm-мутации,
// iptables, WAN-флапы, деплой/пурж), обязана идти под страховкой:
//   1. ДО мутации — план отката;
//   2. ПОСЛЕ мутации — пост-проверка живости;
//   3. проверка не прошла в бюджет T — автоматический НЕМЕДЛЕННЫЙ откат +
//      подтверждение восстановления;
//   4. канал отката НЕЗАВИСИМ от сломанной поверхности.
//
// Механика (arm-семантика «вооружить до мутации»): arm снимает претест-базу
// проб и запускает горутину-сторожа; сторож гонит пробы каждые probeInterval;
// единодушная потеря живости (все пробы красные, redRounds раундов подряд) в
// ХОДЕ мутации → немедленный откат; после сигнала завершения (Disarm) —
// пост-проверка в бюджете T (confirmBudget): нет регресса относительно базы →
// confirmed; устойчивый регресс или истечение T → откат; восстановление в
// revertBudget → rolled_back («связь восстановлена»), иначе — терминальный
// rollback_channel_dead (fail-loud, НЕ молча).
//
// Вердикт-таксономия (обязательна в логе каждой операции):
//   confirmed           — мутация подтверждена пост-пробами (не хуже базы);
//   rolled_back         — откат исполнен, пробы подтвердили возврат живости;
//   rollback_channel_dead — ни подтвердить, ни откатить (терминальная честная
//                         линия: требуй ручного вмешательства).
//
// Канал проб и отката — ОТДЕЛЬНОЕ ssh-соединение (новый sshRunner по тому же
// конфигу): ndmc-клин/ядовитый транспорт мутационной ноги не задевают канал
// страховки; полевой факт 31.12 — канал управления (Entware ssh) жив даже при
// мёртвом туннеле, поэтому пробы видят сломанную поверхность, пока откату
// есть чем дойти. ОГОВОРКА независимости v0: это независимость СОЕДИНЕНИЯ,
// не пути — LAN-обрыв до роутера хоронит оба канала; тогда вердикт честно
// rollback_channel_dead (см. тест).
//
// TERMINAL-линия будущего (v1, не реализовано здесь): локальный на роутере
// crond+marker-файл (/opt/etc/crontab, busybox crond, ndmq -p) — откат вообще
// без живого ssh (вооружение = запись маркера с T, снятие = удаление маркера
// до срабатывания). Нативный Keenetic fail-safe mode (с 3.9; таймер
// `system configuration fail-safe timer reboot <с>`, коридор 60–86400s,
// дефолт 180s — откат РЕБУТОМ к startup-config) — «последняя линия» на своём
// дефолте: наш armed-revert срабатывает раньше (T=60s — число вендора
// OpenWrt/LuCI), fail-safe не считается первичной защитой ndm-мутаций
// (ребут как откат сам рвёт сессии; поле-проверка механизма — на устройстве,
// отдельная проба).
//
// Пробы (по убыванию значимости; правило MikroTik-мануала: egress-зонд обязан
// идти через ИЗМЕНЁННУЮ поверхность — зонд egress ходит с main-таблицы, т.е.
// по той поверхности, куда смотрит текущий дефолт: для purge/destroy/ремонта
// это и есть изменяемая база; публичный адрес отвечает и при мёртвом туннеле,
// поэтому зонд туннеля «внутренний адрес дальнего конца» — v1, требуется
// знание топологии сегмента):
//   egress — ping цели с main-таблицы (busybox ping, rc);
//   stale  — /proc/net/fib_rules: правил со ссылками в 5401–5404 не стало
//            БОЛЬШЕ претест-базы (регресс класса 31.12: правила в пустые
//            таблицы; снижение/равенство — норма teardown; абсолютный
//            пост-контроль «правил=0» остаётся за вердиктом purge — H12/H5);
//   fwd    — /proc/sys/net/ipv4/ip_forward == 1;
//   dns    — nslookup явного резолвера через изменённую egress-поверхность
//            (30.12-класс DNS-bootstrap-блэкхола);
//   ctrl   — сам раунд-трип echo по независимому каналу (канал управления).
//
// ЧЕСТНОЕ ОГРАНИЧЕНИЕ v0: пробы исполняются НА РОУТЕРЕ — они доказывают
// живость роутера и его egress, но НЕ доказывают связность КЛИЕНТОВ за ним
// (полная связность доказывает deployer-сторонняя проба — deployer ходит на
// роутер по LAN и может проверить egress от своего лица; в v0 это остаётся
// за гейтами Ф0/Ф2 и вердиктом purge). Полевой факт 31.12 учтён: flow-offload
// Keenetic обходит netfilter OUTPUT для установленных UDP-флоу, поэтому
// iptables-пробы могут не видеть реальный путь — пробы v0 не полагаются на
// netfilter (ping/nslookup/fib_rules/ip_forward).
//
// SINGLE-FLIGHT: не более одного вооружённого SafetyNet на процесс (прецедент
// ограничения OpenWrt uci apply — один pending rollback). Второй arm при
// живом первом — fail-loud отказ вооружать; операция без страховки не
// выполняется (правило владельца).
//
// Откат (revert-план) — идемпотентный sh-скрипт по НЕЗАВИСИМОМУ транспорту.
// Типовая связка v0: interface Proxy0 up + снятие туннельного дефолта +
// возврат main-default на ISP (литералы routeBefore/Ф0-фактов; при живом
// netlink-вербе — авторитетный верб, директива архкома). Полный ndm-реверс
// снесённых политик/пинов сложен и НЕ входит в v0 — ограничение зафиксировано
// на каждой врезке. Отклонение от netlink-only в h14RevertRepairScript
// осознанное: строки-флип — ndm-объекты, верб формы «default via Proxy0» не
// выражает; директива архкома касается clean-операций purge, откат же
// возвращает ДО-мутационное ndm-состояние (recovery-скрипт, маркеры rc
// честные, отказ одной строки не рвёт остальные).

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- вердикты (таксономия commit-confirm/rollback) ----

// SafetyVerdict — терминальный вердикт страховки; строка попадает в лог и в
// ошибки вызывающего (пин-текст: тесты матчат literals).
type SafetyVerdict string

const (
	VerdictConfirmed           SafetyVerdict = "confirmed"
	VerdictRolledBack          SafetyVerdict = "rolled_back"
	VerdictRollbackChannelDead SafetyVerdict = "rollback_channel_dead"
)

// ---- пробы ----

// h14ProbeKind — вид пробы. Значения = суффиксы маркеров KSN_<KIND>=.
type h14ProbeKind string

const (
	h14ProbeEgress h14ProbeKind = "egress"
	h14ProbeStale  h14ProbeKind = "stale"
	h14ProbeFwd    h14ProbeKind = "fwd"
	h14ProbeDNS    h14ProbeKind = "dns"
)

// цели проб (named consts — не секреты, репозиторий публичный; смена цели —
// правка одного места, тесты пинают маркеры, не адреса).
const (
	h14EgressTarget = "1.1.1.1"
	h14DNSHost      = "one.one.one.one"
	h14DNSResolver  = "1.1.1.1"
)

// h14ProbeSet — набор проб для класса операции. ctrl (раунд-трип канала)
// исполняется всегда, в набор не входит.
type h14ProbeSet []h14ProbeKind

// build-набор: операции, СОЗДАЮЩИЕ стек (deploy NDM, ремонт дефолта) — правила
// в 5401-5404 при создании стек легитимен, stale-проба в наборе не участвует.
var h14ProbeSetBuild = h14ProbeSet{h14ProbeEgress, h14ProbeFwd, h14ProbeDNS}

// teardown-набор: операции СНОСА (purge-ревербы, destroy) — рост числа правил
// в 5401-5404 относительно базы = регресс класса 31.12.
var h14ProbeSetTeardown = h14ProbeSet{h14ProbeEgress, h14ProbeStale, h14ProbeFwd, h14ProbeDNS}

// h14Marker — маркер результата пробы в выводе скрипта.
func h14Marker(k h14ProbeKind) string { return "KSN_" + strings.ToUpper(string(k)) + "=" }

// h14CtrlScript — проба канала управления: сам раунд-трип и есть зонд
// (единичная ssh-инвокация по независимому транспорту).
func h14CtrlScript() string { return "echo KSN_CTRL=green" }

// h14EgressScript — egress роутера с main-таблицы (база/изменённая поверхность).
func h14EgressScript() string {
	return `PINGB=""
for b in /bin/ping /sbin/ping /usr/bin/ping /opt/bin/ping /opt/sbin/ping; do
  if [ -x "$b" ]; then PINGB="$b"; break; fi
done
if [ -z "$PINGB" ]; then echo "KSN_EGRESS=unmeasured"; exit 0; fi
if "$PINGB" -c 1 -W 3 ` + h14EgressTarget + ` >/dev/null 2>&1; then echo "KSN_EGRESS=green"; else echo "KSN_EGRESS=red"; fi`
}

// h14StaleScript — счётчик правил со ссылками в 5401-5404 (fib_rules;
// формат «<pref>: … lookup <t>» — тот же парс-класс, что H12).
func h14StaleScript() string {
	return `N=unreadable
if [ -r /proc/net/fib_rules ]; then
  N=0
  while IFS= read -r line; do
    case "$line" in
      *lookup\ 5401*|*lookup\ 5402*|*lookup\ 5403*|*lookup\ 5404*) N=$((N+1));;
    esac
  done < /proc/net/fib_rules
fi
echo "KSN_STALE=$N"
`
}

// h14FwdScript — инвариант forwarding (класс 31.12).
func h14FwdScript() string {
	return `echo "KSN_FWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unreadable)"`
}

// h14DNSScript — DNS-resolve через явный резолвер (мимо router-dnsmasq:
// измеряет способность egress-пути доставлять DNS; 30.12-класс
// DNS-bootstrap-блэкхола).
func h14DNSScript() string {
	return `NSB=""
for b in /opt/bin/nslookup /usr/bin/nslookup /bin/nslookup /usr/sbin/nslookup; do
  if [ -x "$b" ]; then NSB="$b"; break; fi
done
if [ -z "$NSB" ]; then echo "KSN_DNS=unmeasured"; exit 0; fi
if "$NSB" ` + h14DNSHost + ` ` + h14DNSResolver + ` >/dev/null 2>&1; then echo "KSN_DNS=green"; else echo "KSN_DNS=red"; fi`
}

// h14ProbeScript — скрипт пробы по виду.
func h14ProbeScript(k h14ProbeKind) string {
	switch k {
	case h14ProbeEgress:
		return h14EgressScript()
	case h14ProbeStale:
		return h14StaleScript()
	case h14ProbeFwd:
		return h14FwdScript()
	case h14ProbeDNS:
		return h14DNSScript()
	}
	return "echo KSN_UNKNOWN=unmeasured"
}

// h14ParseMarker — значение маркера из вывода пробы (санитизация вывода
// роутера — N3-класс: stripRouterControl до матчинга). Пусто = маркера нет
// (обрыв/клип) → проба классифицируется «не измерена», НЕ красная: ложный
// красный отката дороже честного «unmeasured».
func h14ParseMarker(out, marker string) string {
	for _, l := range strings.Split(stripRouterControl(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), marker); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ---- тайминги (поля структуры; пакетные дефолты — единая точка правды) ----

// h14Timing — прод-дефолты страховки. Числа: T=60s — дефолт вендора
// OpenWrt/LuCI (внутри вендорского коридора Junos 10m / IOS-XR, LuCI 60-300s);
// интервал проб 5s = 12 циклов на бюджет; таймаут пробы 10s; revertBudget 30s.
// Все значения — поля на экземпляре SafetyNet: тесты гоняют сторожа с
// сокращёнными интервалами без sleep 60s (h14TimingFor — сеам).
type h14Timing struct {
	probeInterval time.Duration // пауза между раундами проб
	probeTimeout  time.Duration // бюджет одной ssh-инвокации пробы
	confirmBudget time.Duration // T — бюджет пост-проверки мутации
	revertBudget  time.Duration // бюджет revert-скрипта И окно подтверждения восстановления
	redRounds     int           // подряд идущих регресс-раундов до отката (ложно-красный guard)
	maxWatch      time.Duration // TTL сторожа без disarm (мутация длиннее лимита → пост-проверка сейчас)
}

var h14DefaultTiming = h14Timing{
	probeInterval: 5 * time.Second,
	probeTimeout:  10 * time.Second,
	confirmBudget: 60 * time.Second,
	revertBudget:  30 * time.Second,
	redRounds:     2,
	maxWatch:      30 * time.Minute,
}

// h14TimingFor — сеам таймингов (тесты подменяют сокращёнными; t.Cleanup
// восстанавливает дефолт).
var h14TimingFor = func() h14Timing { return h14DefaultTiming }

// ---- транспорт страховки ----

// h14NetTransportFor — транспорт канала проб/отката. Прод (r.ssh — *sshRunner):
// НОВОЕ ssh-соединение по тому же конфигу — канал страховки независим от
// мутационного (правило владельца п.4). Легаси-фиксы (фик-транспорт вместо
// sshRunner) без оверрайда → nil = ИНЕРТНЫЙ сет: пробы не гоняются, вердикт
// confirmed — журналы старых тестов мутационного транспорта не загрязняются
// и реальные ssh-dial из тестов не уходят; активное поведение страховки в
// тестах доказывается переопределением ЭТОЙ переменной (второй фик — канал
// страховки, «журнал второго транспорта» — доказательство независимости).
var h14NetTransportFor = func(r *Runner) transport {
	if _, ok := r.ssh.(*sshRunner); ok {
		return newSSHRunner(r.c)
	}
	return nil
}

// ---- single-flight (один вооружённый сет на процесс) ----

var (
	h14NetMu     sync.Mutex
	h14NetActive *SafetyNet
)

// ---- спецификация страховки ----

// SafetyNetSpec — параметры страховки одной связи-рвущей операции.
type SafetyNetSpec struct {
	Title        string      // имя операции для лога/вердиктов
	RevertScript string      // идемпотентный sh-скрипт отката (независимый канал)
	ProbeSet     h14ProbeSet // набор проб (h14ProbeSetBuild / h14ProbeSetTeardown)
}

// SafetyNet — вооружённая страховка одной операции. Живёт от arm до
// терминального вердикта; методы nil-safe (dry-путь возвращает nil).
type SafetyNet struct {
	spec SafetyNetSpec
	tr   transport // независимый канал проб/отката (nil = инертный)

	logOK, logWarn, logFail func(string) // консольные линии (марки Runner)

	// тайминги — поля структуры (тестируемость с сокращёнными интервалами)
	probeInterval time.Duration
	probeTimeout  time.Duration
	confirmBudget time.Duration
	revertBudget  time.Duration
	redRounds     int
	maxWatch      time.Duration

	probeKinds h14ProbeSet

	// претест-база: снята синхронно ДО старта сторожа (happens-before через
	// go-спавн — чтений из других горутин нет, мьютекс не нужен)
	baseline   map[h14ProbeKind]string
	baselineOK bool

	mu      sync.Mutex
	verdict SafetyVerdict
	detail  string

	disarmCh   chan struct{}
	doneCh     chan struct{}
	finishOnce sync.Once
	disarmOnce sync.Once
}

// h14InertNet — сет без механики (dry-run / легаси-фик-транспорт): вердикт
// фиксирован confirmed, doneCh закрыт при создании — Disarm/Verdict завершаются
// немедленно, горутины нет, журналов не пишет.
func h14InertNet(detail string) *SafetyNet {
	done := make(chan struct{})
	close(done)
	return &SafetyNet{
		verdict:  VerdictConfirmed,
		detail:   detail,
		disarmCh: make(chan struct{}),
		doneCh:   done,
	}
}

// armSafetyNetH14 — вооружить страховку ДО мутации. Ошибки арма (single-flight,
// мёртвый канал проб ДО мутации) — fail-loud: вызывающий обязан прервать
// операцию (связь-рвущая мутация без страховки не выполняется — правило
// владельца). dry-run и легаси-фиксы → инертный сет (вердикт confirmed,
// журналов не пишет).
func (r *Runner) armSafetyNetH14(spec SafetyNetSpec) (*SafetyNet, error) {
	if r.dry {
		return h14InertNet("dry-run: мутаций нет, страховка не вооружается"), nil
	}
	tm := h14TimingFor()
	if spec.ProbeSet == nil {
		spec.ProbeSet = h14ProbeSetBuild
	}
	h14NetMu.Lock()
	if h14NetActive != nil {
		msg := fmt.Sprintf("single-flight H14: страховка «%s» уже вооружена — вторая связь-рвущая операция «%s» без завершения первой запрещена (прецедент uci apply: один pending rollback)",
			h14NetActive.spec.Title, spec.Title)
		h14NetMu.Unlock()
		fmt.Printf("  %s %s\n", r.mark(false), msg)
		return nil, fmt.Errorf("%s", msg)
	}
	tr := h14NetTransportFor(r)
	if tr == nil {
		h14NetMu.Unlock()
		// инертный сет: фик-транспорт без оверрайда H14 (легаси-тесты) —
		// см. h14NetTransportFor; прод-путь сюда не приходит
		return h14InertNet("инертный сет (фик-транспорт без оверрайда H14)"), nil
	}
	sn := &SafetyNet{
		spec:          spec,
		tr:            tr,
		probeInterval: tm.probeInterval,
		probeTimeout:  tm.probeTimeout,
		confirmBudget: tm.confirmBudget,
		revertBudget:  tm.revertBudget,
		redRounds:     tm.redRounds,
		maxWatch:      tm.maxWatch,
		probeKinds:    spec.ProbeSet,
		disarmCh:      make(chan struct{}),
		doneCh:        make(chan struct{}),
		logOK:         func(msg string) { fmt.Printf("  %s %s\n", r.mark(true), msg) },
		logWarn:       func(msg string) { fmt.Printf("  %s %s\n", r.warnMark(), msg) },
		logFail:       func(msg string) { fmt.Printf("  %s %s\n", r.mark(false), msg) },
	}
	h14NetActive = sn
	h14NetMu.Unlock()
	// претест-раунд: база живости ДО мутации, синхронно (база обязана быть
	// снята до первого мутирующего шага, иначе регресс не от чего считать).
	rd := sn.round()
	if !rd.ok {
		r.h14Release(sn)
		msg := "претест-раунд страховки не прошёл: канал проб не отвечает ДО мутации — страховка невозможна (ни доказать живость, ни откатить), связь-рвущая операция запрещена"
		fmt.Printf("  %s H14: %s\n", r.mark(false), msg)
		return nil, fmt.Errorf("%s", msg)
	}
	sn.baseline = rd.vals
	sn.baselineOK = true
	sn.logOK(fmt.Sprintf("H14 страховка «%s» вооружена: T=%v пробы=%v revert-бюджет=%v; база: %s",
		sn.spec.Title, sn.confirmBudget, sn.probeInterval, sn.revertBudget, sn.describeStates(sn.states(rd))))
	go sn.watch()
	return sn, nil
}

// h14Release — снятие с single-flight (вызывается на любом терминале сета).
func (r *Runner) h14Release(sn *SafetyNet) {
	h14NetMu.Lock()
	if h14NetActive == sn {
		h14NetActive = nil
	}
	h14NetMu.Unlock()
}

// ---- раунды проб ----

// h14Round — результат одного раунда: раунд-трип канала + сырые значения проб.
type h14Round struct {
	ok   bool
	vals map[h14ProbeKind]string
}

// round — один раунд: ctrl-зонд (сам раунд-трип), затем пробы набора по одной
// ssh-инвокации с бюджетом probeTimeout (бюджет-шов runBudgetSeam — прод
// режет зависшую пробу sess.Close, фик — plain run).
func (sn *SafetyNet) round() h14Round {
	rd := h14Round{vals: map[h14ProbeKind]string{}}
	if _, err := runBudgetSeam(sn.tr, h14CtrlScript(), sn.probeTimeout); err != nil {
		return rd // канал мёртв: ok=false, значения пусты
	}
	rd.ok = true
	for _, k := range sn.probeKinds {
		out, err := runBudgetSeam(sn.tr, h14ProbeScript(k), sn.probeTimeout)
		if err != nil {
			rd.vals[k] = "unreadable" // инвокация умерла при живом канале — не красная, честно «не измерено»
			continue
		}
		rd.vals[k] = h14ParseMarker(out, h14Marker(k))
	}
	return rd
}

// states — классификация раунда: green | red | unmeasured по каждой пробе.
// stale — база-относительная: красная ТОЛЬКО при росте счётчика относительно
// претеста (регресс 31.12); снижение/равенство — норма teardown.
func (sn *SafetyNet) states(rd h14Round) map[h14ProbeKind]string {
	st := map[h14ProbeKind]string{}
	for _, k := range sn.probeKinds {
		v := rd.vals[k]
		switch k {
		case h14ProbeEgress, h14ProbeDNS:
			switch v {
			case "green":
				st[k] = "green"
			case "red":
				st[k] = "red"
			default:
				st[k] = "unmeasured"
			}
		case h14ProbeFwd:
			switch v {
			case "1":
				st[k] = "green"
			case "0":
				st[k] = "red"
			default:
				st[k] = "unmeasured"
			}
		case h14ProbeStale:
			b := sn.baseline[k]
			if b == "unreadable" || b == "" || v == "unreadable" || v == "" {
				st[k] = "unmeasured"
				break
			}
			bi, berr := strconv.Atoi(b)
			vi, verr := strconv.Atoi(v)
			if berr != nil || verr != nil {
				st[k] = "unmeasured"
				break
			}
			if vi > bi {
				st[k] = "red"
			} else {
				st[k] = "green"
			}
		}
	}
	return st
}

// regressionOf — красные пробы, которые в претест-базе были зелёными: строго
// то, что мутация могла сломать. Красные/неизмеримые с претеста регрессом не
// считаются (класс G-ISP-D: ремонт ломаной базы не обязан красить претестовые
// красные, и откат «в сломанное до-мутационное» по ним не выполняется).
func (sn *SafetyNet) regressionOf(st map[h14ProbeKind]string) []h14ProbeKind {
	out := []h14ProbeKind{}
	for _, k := range sn.probeKinds {
		if st[k] == "red" && sn.baseline[k] != "" && sn.stateOfBaseline(k) == "green" {
			out = append(out, k)
		}
	}
	return out
}

// stateOfBaseline — претест-классификация одной пробы (база хранится сырыми
// значениями; классификация тем же свитчем, что states, минус stale-сравнение).
func (sn *SafetyNet) stateOfBaseline(k h14ProbeKind) string {
	v := sn.baseline[k]
	switch k {
	case h14ProbeEgress, h14ProbeDNS:
		if v == "green" {
			return "green"
		}
		if v == "red" {
			return "red"
		}
	case h14ProbeFwd:
		if v == "1" {
			return "green"
		}
		if v == "0" {
			return "red"
		}
	case h14ProbeStale:
		if v == "unreadable" || v == "" {
			return "unmeasured"
		}
		return "green" // счётчик прочитан на базе — стартовое состояние легитимно
	}
	return "unmeasured"
}

// describeStates — компактная честная строка состояния проб.
func (sn *SafetyNet) describeStates(st map[h14ProbeKind]string) string {
	parts := make([]string, 0, len(st))
	for _, k := range sn.probeKinds {
		parts = append(parts, fmt.Sprintf("%s=%s", k, st[k]))
	}
	return strings.Join(parts, " ")
}

// ---- сторож ----

// watch — горутина-сторож: фаза наблюдения (до disarm/TTL), затем
// пост-проверка. Единодушная потеря живости в ходе мутации (все пробы красные
// redRounds раундов подряд при живом канале и зелёной базе) → НЕМЕДЛЕННЫЙ
// откат (правило владельца), не дожидаясь завершения мутации.
func (sn *SafetyNet) watch() {
	defer sn.finish()
	redStreak := 0
	ttl := time.Now().Add(sn.maxWatch)
	for {
		rd := sn.round()
		st := sn.states(rd)
		// триггер наблюдения: ВСЕ пробы красные (бриф H14), канал жив
		// (откату есть чем дойти), в базе было что терять
		if rd.ok && sn.allRed(st) && sn.hasGreenBaseline() {
			redStreak++
			if redStreak == 1 {
				sn.logWarn("H14 «" + sn.spec.Title + "»: живость потеряна в ходе мутации (все пробы красные) — раунд 1/" + strconv.Itoa(sn.redRounds) + " до немедленного отката")
			}
			if redStreak >= sn.redRounds {
				sn.revertAndConfirm("живость потеряна в ходе мутации — немедленный откат")
				return
			}
		} else {
			redStreak = 0
		}
		select {
		case <-sn.disarmCh:
			sn.confirmPhase("мутация завершена")
			return
		case <-time.After(sn.probeInterval):
		}
		if time.Now().After(ttl) {
			sn.logWarn("H14 «" + sn.spec.Title + "»: лимит наблюдения " + sn.maxWatch.String() + " исчерпан — мутация длится дольше лимита, пост-проверка выполняется сейчас")
			sn.confirmPhase("TTL наблюдения")
			return
		}
	}
}

// confirmPhase — пост-проверка мутации в бюджете T (правило владельца:
// «проверка не прошла в бюджет T — автоматический немедленный откат»).
// Зелёный критерий — «не хуже претест-базы»: все зелёные ИЛИ без регресса
// (класс G-ISP-D: претестовые красные не блокируют подтверждение ремонта —
// успешность ремонта доказывает собственная перечитка гейта).
func (sn *SafetyNet) confirmPhase(why string) {
	deadline := time.Now().Add(sn.confirmBudget)
	redStreak := 0
	for {
		rd := sn.round()
		st := sn.states(rd)
		if rd.ok && len(sn.regressionOf(st)) == 0 {
			sn.setVerdict(VerdictConfirmed, why+": пост-пробы не хуже базы («"+sn.describeStates(st)+"»)")
			return
		}
		redStreak++
		if redStreak >= sn.redRounds {
			sn.logWarn("H14 «" + sn.spec.Title + "»: регресс живости после мутации не уходит (" + sn.describeStates(st) + ")")
			sn.revertAndConfirm("пост-проверка: регресс живости не уходит")
			return
		}
		if time.Now().After(deadline) {
			sn.revertAndConfirm("пост-проверка не подтвердилась за бюджет T=" + sn.confirmBudget.String())
			return
		}
		select {
		case <-time.After(sn.probeInterval):
		case <-sn.disarmCh:
		}
	}
}

// revertAndConfirm — откат по НЕЗАВИСИМОМУ транспорту + подтверждение
// восстановления повторными пробами в revertBudget.
func (sn *SafetyNet) revertAndConfirm(reason string) {
	sn.logWarn("H14 «" + sn.spec.Title + "»: ОТКАТ (" + reason + ") — идемпотентный revert-скрипт по независимому каналу")
	if _, err := runBudgetSeam(sn.tr, sn.spec.RevertScript, sn.revertBudget); err != nil {
		sn.setVerdict(VerdictRollbackChannelDead, fmt.Sprintf("откат не исполнился по независимому каналу (%v) — %s", err, "требуй ручного вмешательства"))
		return
	}
	deadline := time.Now().Add(sn.revertBudget)
	for {
		rd := sn.round()
		st := sn.states(rd)
		if rd.ok && len(sn.regressionOf(st)) == 0 {
			sn.setVerdict(VerdictRolledBack, "связь восстановлена — откат исполнен, пробы подтвердили возврат живости («"+sn.describeStates(st)+"»)")
			return
		}
		if time.Now().After(deadline) {
			sn.setVerdict(VerdictRollbackChannelDead, "откат исполнен, но живость не подтвердилась пробами за revertBudget="+sn.revertBudget.String()+" — требуй ручного вмешательства")
			return
		}
		time.Sleep(sn.probeInterval)
	}
}

// allRed — единодушная потеря: каждая проба набора красная.
func (sn *SafetyNet) allRed(st map[h14ProbeKind]string) bool {
	for _, k := range sn.probeKinds {
		if st[k] != "red" {
			return false
		}
	}
	return len(sn.probeKinds) > 0
}

// hasGreenBaseline — в претест-базе была хотя бы одна зелёная проба: есть что
// терять и чем доказывать восстановление (база «всё красное» — ремонтный
// класс G-ISP-D — автооткатом не обслуживается: откатывать в сломанное до-
// мутационное нечем и незачем; вердикт остаётся за гейтом ремонта).
func (sn *SafetyNet) hasGreenBaseline() bool {
	for _, k := range sn.probeKinds {
		if sn.stateOfBaseline(k) == "green" {
			return true
		}
	}
	return false
}

// ---- вердикт и завершение ----

// setVerdict — первый писатель выигрывает; терминальный вердикт печатается
// РОВНО ОДИН раз (в т.ч. брошенным без disarm сетом — молча не завершится).
func (sn *SafetyNet) setVerdict(v SafetyVerdict, detail string) {
	sn.mu.Lock()
	if sn.verdict != "" {
		sn.mu.Unlock()
		return
	}
	sn.verdict = v
	sn.detail = detail
	sn.mu.Unlock()
	switch v {
	case VerdictConfirmed:
		sn.logOK(fmt.Sprintf("H14 страховка «%s»: confirmed — %s", sn.spec.Title, detail))
	case VerdictRolledBack:
		sn.logWarn(fmt.Sprintf("H14 страховка «%s»: rolled_back — %s", sn.spec.Title, detail))
	default:
		sn.logFail(fmt.Sprintf("H14 страховка «%s»: rollback_channel_dead — %s", sn.spec.Title, detail))
	}
}

// finish — закрытие doneCh + снятие с single-flight (один раз).
func (sn *SafetyNet) finish() {
	sn.finishOnce.Do(func() { close(sn.doneCh) })
	h14NetMu.Lock()
	if h14NetActive == sn {
		h14NetActive = nil
	}
	h14NetMu.Unlock()
}

// Disarm — сигнал завершения мутации (успешный путь вызывающего): блокируется
// до терминального вердикта (пост-проверка в бюджете T / откат / канал мёртв)
// и возвращает его. Вызывающий обязан проверить вердикт: не-confirmed =
// продолжать операцию запрещено. Nil-safe (dry).
func (sn *SafetyNet) Disarm() SafetyVerdict {
	if sn == nil {
		return VerdictConfirmed
	}
	sn.disarmOnce.Do(func() { close(sn.disarmCh) })
	// лимит ожидания: подтверждение + откат + запас раундов; превышение —
	// дефект механики, трактуется честно (не молча)
	limit := sn.confirmBudget + sn.revertBudget + 6*sn.probeInterval + 5*time.Second
	select {
	case <-sn.doneCh:
	case <-time.After(limit):
		sn.setVerdict(VerdictRollbackChannelDead, "сторож не завершился в лимит ожидания — дефект механики страховки, трактуем как канал мёртв")
	}
	sn.mu.Lock()
	v := sn.verdict
	sn.mu.Unlock()
	return v
}

// StandDown — завершение на abort-пути вызывающего (мутация не удалась своим
// гейтом): та же механика — пост-проверка выполняется, откат сработает при
// регрессе; вердикт печатается сетом, вызывающий не обязан его ветвить.
func (sn *SafetyNet) StandDown() SafetyVerdict {
	return sn.Disarm()
}

// Verdict — прочитанный вердикт без блокировки (после Disarm/StandDown).
func (sn *SafetyNet) Verdict() SafetyVerdict {
	if sn == nil {
		return VerdictConfirmed
	}
	sn.mu.Lock()
	defer sn.mu.Unlock()
	return sn.verdict
}

// ---- типовые revert-планы v0 ----

// h14DefaultRevertScript — типовой откат teardown/build-мутаций: поднять
// Proxy0 (если объект ещё существует), снять туннельный дефолт, вернуть
// main-default на ISP. Литералы ISP — через авторитетный netlink-верб
// (verbScript — purgeVerbFixDefaultScript с routeBefore/Ф0-литералами;
// директива архкома: routing-поверхности — netlink); без верба/литералов —
// ndm-only форма (снятие туннельного дефолта возвращает ISP по приоритетной
// схеме 700<1200). Идемпотентно; отказ одной строки не рвёт остальные —
// recovery-скрипт ОБЯЗАН дойти до конца (маркеры rc честные).
// Честное ограничение v0: полный ndm-реверс снесённых политик/пинов/dns
// НЕ выполняется — откат восстанавливает базу (И1/И2), не стек.
func h14DefaultRevertScript(via, dev, verbScript string) string {
	var b strings.Builder
	b.WriteString("echo \"KSN-REVERT-BEGIN\"\n")
	b.WriteString(`ndmc -c "interface Proxy0 up" >/dev/null 2>&1; echo "KSN-REVERT proxy0-up rc=$?"
ndmc -c 'no ip route 0.0.0.0/0 Proxy0' >/dev/null 2>&1; echo "KSN-REVERT no-tun-default rc=$?"
`)
	if verbScript != "" {
		b.WriteString(verbScript + "\n")
	} else if via != "" || dev != "" {
		// ndm-форма литералов (токены валидированы билдером — инъекционный
		// барьер того же класса, что purgeCanonicalDefault/routeIfaceNameOK)
		verb := "ip route 0.0.0.0/0"
		if via != "" {
			verb += " " + via
		}
		if dev != "" {
			verb += " " + dev
		}
		b.WriteString(fmt.Sprintf("ndmc -c '%s' >/dev/null 2>&1; echo \"KSN-REVERT isp-default rc=$?\"\n", verb))
	}
	b.WriteString("echo \"KSN-REVERT-END\"\n")
	return b.String()
}

// h14RevertRepairScript — откат ремонта G-ISP-D: вернуть ТОЧНО те
// main-default-строки, что существовали ДО ремонта (DefLines верба,
// канонизированы purgeCanonicalDefault), ndm-формой; пустой претест-дефолт
// («none») — снятие внесённого дефолта по литералам ремонта. Отклонение от
// netlink-only осознанное: строки-флип — ndm-объекты, верб формы
// «default via Proxy0» не выражает; recovery возвращает до-мутационное
// ndm-состояние (см. шапку файла). Токены валидированы — инъекционный барьер.
func h14RevertRepairScript(defLines []string, via, dev string) string {
	var b strings.Builder
	b.WriteString("echo \"KSN-REVERT-BEGIN\"\n")
	n := 0
	for _, l := range defLines {
		row := purgeCanonicalDefault(l)
		if row == "" {
			continue // неканонизируемая строка — не интерполируется никогда
		}
		f := strings.Fields(row)
		rowVia, rowDev := "", ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "via" {
				rowVia = f[i+1]
			}
			if f[i] == "dev" {
				rowDev = f[i+1]
			}
		}
		if rowVia == "" && rowDev == "" {
			continue
		}
		if rowVia != "" {
			if ip := net.ParseIP(rowVia); ip == nil || ip.To4() == nil {
				continue
			}
		}
		if rowDev != "" && !routeIfaceNameOK(rowDev) {
			continue
		}
		verb := "ip route 0.0.0.0/0"
		if rowVia != "" {
			verb += " " + rowVia
		}
		if rowDev != "" {
			verb += " " + rowDev
		}
		b.WriteString(fmt.Sprintf("ndmc -c '%s' >/dev/null 2>&1; echo \"KSN-REVERT restore-default rc=$?\"\n", verb))
		n++
	}
	if n == 0 {
		// претест-дефолт не реконструирован (класс «none»): снять то, что
		// внёс ремонт (литералы ремонта валидированы на сайте врезки)
		verb := "no ip route 0.0.0.0/0"
		if via != "" {
			verb += " " + via
		}
		if dev != "" {
			verb += " " + dev
		}
		b.WriteString(fmt.Sprintf("ndmc -c '%s' >/dev/null 2>&1; echo \"KSN-REVERT no-default rc=$?\"\n", verb))
	}
	b.WriteString(`ndmc -c "interface Proxy0 up" >/dev/null 2>&1; echo "KSN-REVERT proxy0-up rc=$?"
echo "KSN-REVERT-END"
`)
	return b.String()
}

// h14ISPLiteralsFromFacts — ISP-литералы main-default из kernel-фактов Ф0-пробы
// (для revert-плана deploy NDM; st.routeBefore в deploy-стадии нет). Дефолт на
// туннельное семейство литералов не даёт (И1: туннель — не база) → ndm-only
// откат.
func h14ISPLiteralsFromFacts(f ispGateFacts) (via, dev string) {
	d, ok := f.activeDefault()
	if !ok {
		return "", ""
	}
	if kgateDefaultDevs(d.dev) {
		return "", "" // туннельный дефолт — не база (И1)
	}
	if gw := gwHexToIP(d.gwHex); gw != "" && gw != "0.0.0.0" {
		if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil {
			via = ip.String()
		}
	}
	if !kgateDefaultDevs(d.dev) && routeIfaceNameOK(d.dev) {
		dev = d.dev
	}
	return via, dev
}
