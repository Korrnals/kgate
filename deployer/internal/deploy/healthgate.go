package deploy

// healthgate — post-swap health-gate CLI apply (тикет d28ee5d2, второй P1
// приёмки 19.12; едет с subscribe-bootstrap в v1.17.2). Корень: первый
// `subscribe add` на живом роутере сменил конфиг (swap+рестарт «готово»),
// туннель не поднялся (тогда — hostname без резолва; завтра — любой битый
// фид) → strict kill-switch закрыл LAN → интернет владельца умер до ручного
// вмешательства. Daemon-refresh путь имеет health-gate (2 зелёных / откат,
// internal/daemon/subscribe_refresh.go) — CLI apply не имел.
//
// Гейт (по образцу демона): (0) окно бута демона (waitDaemonBoot, L4-паттерн
// autogate.go, board 7219a991 — гонка 23.12: пробы стреляли в поднимающийся
// data-plane, EOF×4 → ложный FAIL → откат РАБОЧЕГО поколения); (а) подтверждение
// подъёма через daemon mTLS API (client.WaitProxyUp, ≤90s — прецедент
// deploy-команды «ждём демона и подъём туннеля (до 90с)»); НЕДОСТУПНОСТЬ API
// вердиктом не является — решает egress-проба (ложный откат работающего
// конфига недопустим); (б) egress-проба через роутерный socks5
// (client.FetchExitIP — «127.0.0.1 на роутере» с ноутбука недостижим, роутерный
// socks слушает LAN-адрес): 2 зелёных ПОДРЯД (зеркало subAdoptGreenStreak
// демона — гейт от единичного флапа), boot-tolerant окно subGateProbeAttempts
// с паузой 5s (покрывает бут data-plane до ~60с). МЕРТВО → матрица было/стало
// (зеркало subscribeObserveTick демона, протокол 8d94ea2a): зелёная база
// (pre-swap baseline-проба) → АВТОМАТИЧЕСКИЙ откат: config.json.bak (оставляет
// PushConfig) → атомарный возврат → верифицированный рестарт S99 → *GateFailure
// наружу; красная база (кейс ротации: старый конфиг и есть причина) → новый
// конфиг ОСТАВЛЕН громко, откат вернул бы причину. Состояние подписки НЕ
// пишется в обоих случаях (push-first доктрина wave-1 MAJOR-4: состояние
// отражает только подтверждённый факт). ЖИВО → состояние пишется
// (ApplyConfigWithGate).
//
// Зависимости: waitUp/probe — ОБЯЗАТЕЛЬНЫЕ сеамы, прод-замыкания подаёт
// internal/deployer (client.WaitProxyUp / client.FetchExitIP): client импортирует
// deploy (doctor), обратная зависимость = цикл импортов, поэтому прод-ветки
// живут у вызывающего, а deploy несёт чистую логику гейта/отката (тесты
// подают моки тем же параметром).

import (
	"fmt"
	"strings"
	"time"
)

const (
	// GateWaitUpTimeout — потолок ожидания подтверждения подъёма (прецедент
	// deploy-команды (носитель — internal/deployer/stages.go, waitUp-замыкание
	// client.WaitProxyUp(c, GateWaitUpTimeout) «до 90с»);
	// экспортный: прод-замыкание waitUp живёт в internal/deployer.
	GateWaitUpTimeout = 90 * time.Second
	// gateGreenStreak — зелёных egress-проб ПОДРЯД для вердикта «жив»
	// (зеркало subAdoptGreenStreak демона: гейт от единичного флапа пробы).
	gateGreenStreak = 2
	// gateProbeAttempts — окно проб deploy-автогейта (streak + запас на
	// флап/прогрев движка); subscribe-путь живёт на subGateProbeAttempts.
	gateProbeAttempts = 4
	// subGateProbeAttempts — boot-tolerant окно проб subscribe-гейта (гонка
	// 23.12, board 7219a991): подъём data-plane после swap+рестарта занимает
	// до ~60с (AutoupDelay 25s + tick-отложенный спавн движка до 15s + бут
	// sing-box), а консультативный waitUp может вернуть true РАНЬШЕ готовности
	// (ndm admin «state: up» переживает рестарт, если down-верб S99 stop не
	// доехал до wedged core; «up» ≠ egress жив). Прежнее окно 4×5s ≈ 15-35с
	// истекало ДО подъёма → EOF×4 → ложный FAIL → откат РАБОЧЕГО поколения.
	// 12 попыток × 5s паузы ≈ 55-60с при быстрых отказах (EOF/refused) покрывают
	// штатный бут с запасом; 2 зелёных подряд по-прежнему обязательны. Худший
	// случай (каждая проба висит до 5s таймаута) ≈ 115с; полная сумма
	// худшего пути boot-wait ≤45 + рестарт + waitUp ≤90 + пробы ≤115 ≈ 250с
	// — деплой-окно deployInFlight 4.5 мин (270с, v1.19.0 leg-1 п.3a) покрывает
	// и его с запасом (прежние 180с — нет: поле 23.12, гонка health-гейта);
	// на зелёном пути окно не выбирается.
	subGateProbeAttempts = 12
)

// gateProbePause — пауза между пробами; var — сеам тестов (нулевая пауза).
var gateProbePause = 5 * time.Second

// ---- commit-confirm-revert (архком 23.12 п.7, инвариант 2 протокола 8d94ea2a
// / позиция PA b587fe0d: «живой handshake-probe 10-15с после apply,
// auth-failed → авто-откат на config.json.bak + loud») ----

// GateConfirm — вердикт одиночной handshake-пробы живого подключения в окне
// подтверждения коммита. Для подписочной ноды достаточно socks/egress-пробы
// (ратифицировано п.7) — прод-замыкание подаёт internal/deployer, тесты моки.
// AuthRefused = сервер отверг учётку НОВОГО поколения (явный auth-верб);
// Alive=false, AuthRefused=false — вердикта нет (бут data-plane/таймаут),
// решение остаётся boot-tolerant egress-циклу.
type GateConfirm struct {
	Alive       bool
	AuthRefused bool
	Detail      string
}

// subConfirmWindow — окно handshake-пробы после apply (10–15с, взята верхняя
// граница: решение о revert обязано созреть ДО того, как оператор начал
// гадать по 404-шторму). var — сеам тестов (не const: fake-часы двигают его
// целиком через confirmNow/confirmGap).
const subConfirmWindow = 15 * time.Second

// confirmNow/confirmGap — сеамы часов/паузы окна подтверждения (fake-часы в
// тестах пинят «откат за ≤15с»).
var (
	confirmNow = func() time.Time { return time.Now() }
	confirmGap = 5 * time.Second
)

// GateFailure — вердикт health-gate «НЕ ПРОЙДЕН»: конфиг был применён
// (swap+рестарт PushConfig состоялись), при возможности откачен на
// config.json.bak; состояние подписки НЕ записано. errors.As-различима от
// отказа PushConfig (роутер не тронут) — CLI рендерит разные тексты.
//
// ConfigKept — новый конфиг ОСТАЛСЯ на роутере (откат невозможен:
// config.json.bak отсутствовал; или возврат бэкапа не подтверждён): live на
// роутере = применённый merged. CLI обязан знать это ДО записи apply-копии
// (тикет f1e759e8, самострел порядка снятия копии): копия, отражающая живое,
// позволяет следующему deploy пройти гейт копии без ручной сверки; тихо
// устаревшая копия гарантированно роняла следующий deploy на «расхождении
// версий». Чистый откат и unconfirmed-restart (на диске прежний конфиг) —
// ConfigKept=false: копия обязана остаться прежней (= живому).
type GateFailure struct {
	Err        error
	ConfigKept bool
}

func (e *GateFailure) Error() string { return e.Err.Error() }
func (e *GateFailure) Unwrap() error { return e.Err }

// s99RestartChain — верифицирующий рестарт S99kgate (&&-цепочка с проверкой
// rc, cascade wave-2 QA): одна строка для PushConfig и для отката health-gate —
// рестарт отката обязан быть тем же ПОДТВЕРЖДЁННЫМ recycle, а не слепым start.
const s99RestartChain = `/opt/etc/init.d/S99kgate stop && { sleep 1; /opt/etc/init.d/S99kgate start; } && /opt/etc/init.d/S99kgate status`

// configBackupRestoreScript — атомарный возврат бэкапа, оставленного
// PushConfig (/opt/etc/sing-box/config.json.bak, условный: чистый роутер
// бэкапа не имеет). cp в .rollback + mv в том же каталоге = атомарная подмена
// (дисциплина writeConfigAtomic). Маркеры restored/NO-BACKUP парсит
// rollbackAfterSwap: пустой/мусорный вывод ( Entware-квирк транспорта) —
// НЕ успех, fail-loud.
const configBackupRestoreScript = `if [ -f /opt/etc/sing-box/config.json.bak ]; then cp -f /opt/etc/sing-box/config.json.bak /opt/etc/sing-box/config.json.rollback && mv -f /opt/etc/sing-box/config.json.rollback /opt/etc/sing-box/config.json && echo restored; else echo NO-BACKUP; fi`

// deployEpochScript — ВТОРОЙ КЛИЕНТСКИЙ ПИСАТЕЛЬ штампа: CLI-путь apply тоже
// рестартует движок, но штамп deploy.epoch писала только Services() полного
// деплоя (P1 ре-ревью d28ee5d2): демон с enabled auto_refresh мог
// фетчить+свапнуть конфиг ПОСРЕДИ CLI-apply/гейта (fast-path деградации
// стреляет на том же событии ротации) — ложные вердикты гейта в обе стороны;
// ложный зелёный записал бы state с FeedHash при чужом running-конфиге →
// no-change навсегда (тихая нулевая ротация). С колеса 6 (security P3-1)
// это алиас ЕДИНОЙ честной формы deployEpochStampScript (deploy.go): у
// apply/второго круга (restampDeployEpoch)/rollback/reinstall-круга тот же
// rc+read-back строгим числом, тот же mkdir-этап и та же tmp+mv-атомарность
// записи (колесо 8 design P3-1), что у полного деплоя — прежде эти писатели
// клали голую date-строку, и оборванная запись читалась потребителями как
// «не окно» (пустое тело). Байт-парити пин:
// TestDeployEpoch_SingleHonestFormatAcrossWriters.
const deployEpochScript = deployEpochStampScript

// gateRemedy — remedy-строка в текстах GateFailure (P2 ре-ревью d28ee5d2):
// в красном окне супервизор мог adopt intent=down (stale startedAt — CLI
// рестарт не обновляет singboxStartedAt демона), flapSelfHeal уважает
// intent=down и Proxy0 сам не поднимется. Epoch-штамп гасит окно супервизора;
// если intent всё же принят ранее — оператор поднимает туннель toggle'ом.
const gateRemedy = "если туннель не поднялся — kgate toggle on (супервизор уважает intent=down)"

// ApplyConfigWithGate — apply подписки ЦЕЛИКОМ: pre-swap baseline-проба →
// PushConfig (check → backup → swap → рестарт) → post-swap health-gate →
// состояние подписки НА РОУТЕР (push-first: только после подтверждённого
// здоровья гейтом). МЕРТВО → откат уже выполнен, состояние НЕ пишется,
// *GateFailure наружу (CLI отличает от отказа PushConfig «роутер не тронут»).
// dry-run: ничего не применялось — гейт пропускается (90s ожидания и пробы на
// живом роутере впустую), передача состояния печатается как прежде.
// daemonUp/waitUp/probe — обязательные сеамы (прод-замыкания internal/deployer / моки
// тестов); nil = отказ ДО любых действий: тихий пропуск гейта недопустим по
// построению.
//
// baseline (preAlive) — одна egress-проба ДО свопа через ТЕКУЩИЙ туннель:
// база матрицы было/стало (зеркало ратифицированной матрицы демона
// subscribe_refresh.go subscribeObserveTick, протокол 8d94ea2a). Красная база
// + красный post-swap = регрессии НЕТ (кейс ротации: старый конфиг и есть
// причина) — новый конверт ОСТАВЛЯЕТСЯ, откат вернул бы причину. Зелёная база
// + красный post-swap = регрессия применённого фида → откат.
func (r *Runner) ApplyConfigWithGate(merged, stateBytes []byte, daemonUp, waitUp, probe func() bool, confirm func() GateConfirm) error {
	if daemonUp == nil || waitUp == nil || probe == nil || confirm == nil {
		return fmt.Errorf("health-gate: сеамы daemonUp/waitUp/probe/confirm не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	preAlive := false
	if !r.dry {
		// фикс-волна 5A design F4: живой reinstall.window отказывает apply ДО
		// первой мутации. Обратная дыра семейства mutual exclusion: apply
		// пишет deploy.epoch (под ним reinstall отказывается), но окно
		// reinstall — ndm/файлы стека — apply не отказывало вовсе; то же
		// ядро, что на входе деплоя (windowGate), тексты операции — apply.
		if err := r.windowGate(applyWindowOp); err != nil {
			return err
		}
		// deploy-маркер ДО рестарта движка (P1 ре-ревью d28ee5d2): окно
		// deployInFlight ≤4.5 мин покрывает худший путь (штатно ~60-100с:
		// boot-wait ≤45s + waitUp ≤90s + boot-tolerant пробы ≤115s — сумма
		// ~250с; на зелёном пути boot-wait и waitUp возвращаются быстро).
		// FINALLY-снятие по любому вердикту — clear-on-done (v1.19.0 leg-1,
		// архком п.3b): defer ниже; TTL остаётся crash-fallback.
		// Провал записи — отмена apply ДО свопа: без маркера демон может
		// вмешаться в окно.
		if err := r.stepErr("deploy-маркер: супервизор/автообновление молчат ≤4.5 мин, снимаем по вердикту (deploy.epoch)", deployEpochScript); err != nil {
			return fmt.Errorf("deploy-маркер deploy.epoch не записан — apply отменён ДО свопа (без маркера демон может вмешаться в окно CLI-apply/гейта): %w", err)
		}
		// штамп жив с этой строки — снять обязан defer, каким бы ни был
		// вердикт (успех / *GateFailure / отказ PushConfig / паника)
		r.deployEpochStamped = true
		defer r.ClearDeployEpoch()
		// baseline-проба ДО свопа (read-only egress через текущий туннель):
		// база матрицы было/стало для confirm-or-revert (8d94ea2a). Одна проба,
		// не стрик: база лишь различает регрессию и ротационный red→red.
		preAlive = probe()
		if preAlive {
			fmt.Println("  baseline: egress ДО свопа жив — регрессия применённого фида будет откатана")
		} else {
			fmt.Printf("  %s baseline: egress ДО свопа не отвечает — красный post-swap НЕ будет считаться регрессией (кейс ротации: откат вернул бы причину)\n", r.warnMark())
		}
	}
	if err := r.PushConfig(merged); err != nil {
		return err // не GateFailure: роутер не тронут (или честный отказ свопа)
	}
	if r.dry {
		fmt.Println("  (dry-run) health-gate пропущен — ничего не применялось")
	} else if err := r.PostSwapHealthGate(daemonUp, waitUp, probe, preAlive, confirm); err != nil {
		return err // *GateFailure: откат выполнен (или задокументирован), состояние НЕ пишем
	}
	// состояние НА РОУТЕР (v1.17.0): владение прошлой подписки + hostname-пины
	// (subscribe-bootstrap) для daemon-side автообновления. Провал — не отмена
	// apply (конфиг применён и подтверждён гейтом), но громкий WARN:
	// автообновление останется в degraded-режиме до следующего apply.
	if err := r.PushSubscriptionState(stateBytes); err != nil {
		fmt.Println("WARN: состояние подписки не записано на роутер:", err)
		fmt.Println("      автообновление на роутере отложено (degraded) — повтори kgate subscribe update позже")
	}
	return nil
}

// PostSwapHealthGate — гейт ПОСЛЕ свопа+рестарта: (0) окно бута демона
// (waitDaemonBoot, L4-паттерн autogate.go — API обязан ожить после рестарта,
// прежде чем консультация waitUp что-то значит; НЕдоступность API вердиктом
// не является — решают пробы), (а) подтверждение подъёма через daemon mTLS
// API (консультация, не вердикт), (б) boot-tolerant egress-окно через роутерный
// socks5 — единственный решающий вердикт. Мертво → матрица было/стало:
// preAlive (зелёная база) → автоматический откат (rollbackAfterSwap);
// !preAlive (красная база, кейс ротации) → новый конфиг ОСТАВЛЕН громко
// (откат вернул бы причину). *GateFailure наружу в обоих случаях.
// daemonUp/waitUp/probe — обязательные сеамы (см. ApplyConfigWithGate).
func (r *Runner) PostSwapHealthGate(daemonUp, waitUp, probe func() bool, preAlive bool, confirm func() GateConfirm) error {
	if daemonUp == nil || waitUp == nil || probe == nil || confirm == nil {
		return fmt.Errorf("health-gate: сеамы daemonUp/waitUp/probe/confirm не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	// Окно бута (гонка 23.12, board 7219a991): после swap+рестарта S99 API
	// демона недоступен десятки секунд; прежний гейт начинал консультации и
	// пробы сразу — waitUp ловил stale ndm «state: up» и пробы стреляли в
	// поднимающийся data-plane (EOF×4 → ложный FAIL → откат рабочего конфига).
	// waitDaemonBoot ждёт API нового демона с бэкоффом (GateBootWait). На
	// зелёном пути API уже жив — первая проба успешна, нулевая задержка.
	fmt.Printf("→ health-gate: окно бута демона (API, до %v)…\n", gateBootDeadline)
	if !r.waitDaemonBoot(daemonUp) {
		fmt.Printf("  %s API демона не ожил за %v — вердиктом НЕ является, решают egress-пробы\n", r.warnMark(), gateBootDeadline)
	}
	fmt.Printf("→ health-gate: жду подтверждение подъёма (daemon mTLS API, до %v)…\n", GateWaitUpTimeout)
	raised := waitUp()
	if !raised {
		fmt.Printf("  %s демон не подтвердил подъём за 90s (API недоступен или движок не поднялся) — решает egress-проба\n", r.warnMark())
	}
	// commit-confirm-revert (п.7): handshake-проба живого подключения в окне
	// subConfirmWindow ПОСЛЕ подтверждения подъёма. Auth-отказ — однозначное
	// отвержение ПОКОЛЕНИЯ сервером: при живом прежнем (preAlive) откат
	// немедленный, не дожидаясь длинного egress-окна; при красной базе —
	// loud keep (матрица 1.18.11 red→red: откат вернул бы причину). Прочее
	// (таймауты бута) вердиктом не является — решает boot-tolerant цикл ниже
	// (board 7219a991: ложный FAIL в окне прогрева не смеёт откатывать
	// рабочее поколение).
	if err := r.commitConfirm(confirm, preAlive); err != nil {
		return err
	}
	fmt.Printf("→ health-gate: egress-проба через роутерный socks (%d зелёных подряд, boot-tolerant окно %d попыток)…\n", gateGreenStreak, subGateProbeAttempts)
	greens := 0
	for attempt := 1; attempt <= subGateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		if probe() {
			greens++
			if greens >= gateGreenStreak {
				fmt.Println("  ✓ egress жив — health-gate пройден (конфиг подписки подтверждён)")
				return nil
			}
			continue
		}
		greens = 0 // стрик сбрасывается красной (зеркало гейта демона)
		fmt.Printf("  ✗ проба %d/%d: egress не отвечает — повтор через %v\n", attempt, subGateProbeAttempts, gateProbePause)
	}
	why := fmt.Sprintf("egress-проба не дала %d зелёных подряд за %d попыток", gateGreenStreak, subGateProbeAttempts)
	if !raised {
		why = "туннель не поднялся (демон не подтвердил) и " + why
	}
	if !preAlive {
		// red→red (зеркало subscribeObserveTick демона, протокол 8d94ea2a):
		// прежний конфиг и сам был мёртв/неверифицируем — регрессии НЕТ, откат
		// вернул бы причину (кейс ротации: старый конверт auth-dead). Новый
		// конфиг ОСТАВЛЕН (check прошёл, recycle подтверждён), громко.
		return &GateFailure{
			Err:        fmt.Errorf("туннель не подтверждён (%s), но проба ДО свопа тоже красная — регрессии нет: прежний конфиг и сам мёртв (кейс ротации: откат вернул бы причину). Новый конфиг ОСТАВЛЕН на роутере; состояние подписки НЕ записано; диагностика: kgate verify, kgate logs; %s", why, gateRemedy),
			ConfigKept: true,
		}
	}
	kept, rerr := r.rollbackAfterSwap(why)
	return &GateFailure{Err: rerr, ConfigKept: kept}
}

// commitConfirm — окно handshake-пробы после apply (инвариант 2 протокола
// 8d94ea2a, п.7 архкома 23.12): НИКОГДА не оставлять применённым
// неподтверждённое ПОКОЛЕНИЕ при живом прежнем. Вердикты:
//
//	Alive       → nil (окно подтверждено, дальше штатный egress-стрик);
//	AuthRefused + preAlive  → АВТО-откат config.json.bak + *GateFailure
//	                          (новое поколение отвергнуто сервером, прежний
//	                          туннель жив — revert решает, loud);
//	AuthRefused + !preAlive → loud keep (*GateFailure, ConfigKept=true):
//	                          кейс ротации — прежние креды и есть причина
//	                          красной базы, откат вернул бы её (red→red keep
//	                          subscribe-гейта 1.18.11 не сломан, увязан);
//	иначе до истечения окна → повтор пробы; окно вышло без auth-верба →
//	nil — вердикт остаётся boot-tolerant egress-циклу (консервативно:
//	ложный откат рабочего поколения хуже молчания, board 7219a991).
//
// Состояние подписки при любом *GateFailure НЕ пишется (reject-до-записи,
// Security 5ead0d7f).
func (r *Runner) commitConfirm(confirm func() GateConfirm, preAlive bool) error {
	fmt.Printf("→ health-gate: commit-confirm handshake-проба (окно %v)…\n", subConfirmWindow)
	deadline := confirmNow().Add(subConfirmWindow)
	for {
		c := confirm()
		if c.Alive {
			fmt.Printf("  ✓ commit-confirm: живой handshake (%s)\n", c.Detail)
			return nil
		}
		if c.AuthRefused {
			why := "commit-confirm: auth-отказ живого подключения в окне " + subConfirmWindow.String() + " — выдача отвергла новое поколение (" + c.Detail + ")"
			if !preAlive {
				return &GateFailure{
					Err:        fmt.Errorf("%s, но проба ДО свопа тоже красная — регрессии нет: прежнее поколение и есть причина (кейс ротации: откат вернул бы её). Новый конфиг ОСТАВЛЕН; вопрос выдаче: была ли ротация; состояние подписки НЕ записано; %s", why, gateRemedy),
					ConfigKept: true,
				}
			}
			kept, rerr := r.rollbackAfterSwap(why)
			return &GateFailure{Err: rerr, ConfigKept: kept}
		}
		if !confirmNow().Before(deadline) {
			fmt.Printf("  %s commit-confirm: за %v нет ни живого handshake, ни auth-верба — вердикт остаётся egress-окну (boot-tolerant)\n", r.warnMark(), subConfirmWindow)
			return nil
		}
		time.Sleep(confirmGap)
	}
}

// rollbackAfterSwap — автоматический откат применённого фида: возврат
// config.json.bak (оставляет PushConfig) + верифицированный рестарт S99.
// Бэкапа нет (первый конфиг на чистом роутере — до apply конфига не было) или
// возврат не подтверждён — fail-loud БЕЗ рестарта: слепой рестарт под видом
// отката оставил бы битый конфиг «успешно откаченным». Ошибка всегда
// ненулевая: гейт провален — CLI не пишет состояние подписки. Второе
// значение — kept: новый конфиг ОСТАЛСЯ на роутере (см. GateFailure.ConfigKept,
// тикет f1e759e8 — порядок снятия apply-копии).
func (r *Runner) rollbackAfterSwap(why string) (bool, error) {
	fmt.Printf("  %s health-gate провален: %s — откатываю на прежний конфиг\n", r.warnMark(), why)
	out := r.step("откат: возврат config.json.bak", configBackupRestoreScript)
	switch {
	case strings.Contains(out, "NO-BACKUP"):
		// kept=true: конфиг на роутере — применённый merged, CLI обязан
		// обновить apply-копию под живое
		return true, fmt.Errorf("ОТКАТ НЕВОЗМОЖЕН: config.json.bak отсутствует — это был ПЕРВЫЙ конфиг на роутере (до apply конфига не было), прежнего состояния вернуть нечем; новый конфиг ОСТАВЛЕН, туннель, вероятно, мёртв (%s); диагностика: kgate verify, kgate logs; возврат в статический дом: kgate subscribe remove + deploy; %s", why, gateRemedy)
	case !strings.Contains(out, "restored"):
		// kept=true: возврат не подтверждён — на роутере остался новый
		return true, fmt.Errorf("ОТКАТ НЕ УДАЛСЯ: возврат config.json.bak не подтверждён (пустой/мусорный вывод — транспорт или cp) — конфиг остался НОВЫМ, разберись руками: kgate verify, kgate logs (%s); %s", why, gateRemedy)
	}
	if err := r.stepErr("рестарт на прежнем конфиге (S99kgate)", s99RestartChain); err != nil {
		// kept=false: прежний конфиг на диске (live = прежний) — копия
		// остаётся прежней, синхронизация не нужна
		return false, fmt.Errorf("прежний конфиг возвращён НА ДИСК, но рестарт НЕ подтверждён — супервизор демона поднимет движок на нём сам; проверь kgate status (%s); %s", why, gateRemedy)
	}
	fmt.Println("  ✓ откат выполнен: прежний конфиг возвращён, движок перезапущен")
	return false, fmt.Errorf("туннель не подтверждён (%s) — прежний конфиг восстановлен и движок перезапущен; состояние подписки НЕ записано; диагностика: kgate verify, kgate logs; %s", why, gateRemedy)
}
